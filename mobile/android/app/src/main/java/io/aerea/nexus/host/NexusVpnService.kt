// Ultra-Thin Android VpnService Host Adapter for Nexus-IO (Stage 4).
//
// Architectural invariants:
// - Rust (`libnexus_io.so`) owns 100% of WireGuard (`boringtun`), X-Wing-768 PQ PSKs,
//   shared-socket STUN, hole punching, NXRL opaque relay, OpenRaft learner, NexusDb, and IAM.
// - This Kotlin service ONLY bridges OS primitives that Android requires:
//   1. Creating/rebuilding the narrow per-peer `/32` & `/128` TUN fd (`VpnService.Builder`) —
//      NEVER capturing `0.0.0.0/0` or ordinary phone internet traffic.
//   2. Exposing `VpnService.protect(udpFd)` via JNI BEFORE Rust transmits packet #1.
//   3. Forwarding `ConnectivityManager.NetworkCallback` (Wi-Fi <-> 5G) transitions to Rust.
//   4. Reporting real Android OS telemetry (battery, thermal, background restriction,
//      peripherals, OS runtime permissions) to Rust's existing `NodeResources` fabric.
//   5. Handling Android 14 Foreground Service lifecycle, `onRevoke()`, and clean teardown.

package io.aerea.nexus.host

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.system.OsConstants
import android.util.Log
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

object NexusSharedHostRuntime {
    private const val TAG = "NexusSharedHostRuntime"

    @Volatile
    var hostHandle: Long = 0L

    /**
     * Canonical single-DB runtime initialization with strict configuration precedence (IO-D4):
     * 1. App-private platform config (`<filesDir>/nexus-mesh/host-config.json`), if present.
     * 2. Validated launch/enrollment `overrides` (e.g. from `NexusHostActivity` Intent extras).
     * 3. Validated defaults (`<filesDir>/nexus.db`, `mobile/app`, default mobile capability set).
     *
     * Security invariants:
     * - NEVER logs private keys (`mesh_privkey_b64`) or PEM material.
     * - NEVER writes transient launch credentials back to plaintext files.
     * - Rejects non-HTTPS non-loopback `mesh_api_url` overrides.
     */
    @Synchronized
    fun ensureInitialized(context: Context, overrides: JSONObject? = null): Long {
        if (hostHandle > 0L) {
            if (overrides != null && overrides.length() > 0) {
                Log.w(TAG, "Shared host runtime already initialized; ignoring late launch overrides")
            }
            return hostHandle
        }

        // Layer 3: Validated defaults (canonical single DB path: `<filesDir>/nexus.db`)
        val canonicalDbPath = File(context.filesDir, "nexus.db").absolutePath
        val initCfg = JSONObject()
            .put("app_id", context.packageName)
            .put("db_path", canonicalDbPath)
            .put("allowed_db_ns", "mobile")
            .put("allowed_db_name", "app")
            .put(
                "granted_capabilities",
                JSONArray(
                    listOf(
                        "hw.info",
                        "hw.audio",
                        "hw.camera",
                        "hw.sensor",
                        "hw.bus",
                        "os.ui",
                        "os.clipboard",
                        "db.read",
                        "db.write"
                    )
                )
            )

        // Layer 2: Validated launch/enrollment overrides (transient in-memory only)
        if (overrides != null) {
            applyValidatedHostOverrides(initCfg, overrides)
        }

        // Layer 1 (highest precedence): App-private persisted host-config.json
        val privateCfgFile = File(File(context.filesDir, "nexus-mesh"), "host-config.json")
        if (privateCfgFile.isFile && privateCfgFile.canRead()) {
            try {
                val diskCfg = JSONObject(privateCfgFile.readText(Charsets.UTF_8))
                applyValidatedHostOverrides(initCfg, diskCfg)
            } catch (e: Exception) {
                Log.w(TAG, "Ignoring unreadable host-config.json: ${e.message}")
            }
        }

        val h = NexusNativeAbi.hostInit(initCfg.toString().toByteArray(Charsets.UTF_8))
        if (h > 0L) {
            hostHandle = h
            Log.i(
                TAG,
                "Initialized NexusSharedHostRuntime (db=nexus.db, mesh_api_configured=${initCfg.has("mesh_api_url")})"
            )
        }
        return hostHandle
    }

    private fun applyValidatedHostOverrides(target: JSONObject, src: JSONObject) {
        src.optString("org_id", "").takeIf { it.isNotBlank() }?.let {
            target.put("org_id", it)
        }
        src.optString("allowed_db_ns", "").takeIf { it.isNotBlank() }?.let {
            target.put("allowed_db_ns", it)
        }
        src.optString("allowed_db_name", "").takeIf { it.isNotBlank() }?.let {
            target.put("allowed_db_name", it)
        }
        src.optJSONArray("granted_capabilities")?.takeIf { it.length() > 0 }?.let {
            target.put("granted_capabilities", it)
        }
        src.optString("mesh_api_url", "").takeIf { it.isNotBlank() }?.let { url ->
            val lower = url.lowercase()
            val allowed = lower.startsWith("https://")
                || lower.startsWith("http://127.0.0.1:")
                || lower.startsWith("http://localhost:")
            if (allowed) {
                target.put("mesh_api_url", url)
            } else {
                Log.w(TAG, "Rejected insecure non-loopback mesh_api_url override")
            }
        }
        src.optString("mesh_tls_ca_pem", "").takeIf { it.isNotBlank() }?.let {
            target.put("mesh_tls_ca_pem", it)
        }
        src.optString("mesh_key_id", "").takeIf { it.isNotBlank() }?.let {
            target.put("mesh_key_id", it)
        }
        src.optString("mesh_privkey_b64", "").takeIf { it.isNotBlank() }?.let {
            target.put("mesh_privkey_b64", it)
        }
    }
}

class NexusVpnService : VpnService() {
    companion object {
        private const val TAG = "NexusVpnService"
        private const val CHANNEL_ID = "nexus_mesh_vpn_channel"
        private const val NOTIF_ID = 7443
        const val ACTION_START = "io.aerea.nexus.host.ACTION_START_MESH_VPN"
        const val ACTION_STOP = "io.aerea.nexus.host.ACTION_STOP_MESH_VPN"
        const val ACTION_PREPARE_IDENTITY = "io.aerea.nexus.host.ACTION_PREPARE_IDENTITY"

        @Volatile
        var lastStatusSummary: String = "stopped"
    }

    private lateinit var vpnWorkerThread: HandlerThread
    private lateinit var vpnWorker: Handler
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var telemetryRunnable: Runnable? = null

    @Volatile
    private var localOverlayIpv4: String = ""

    @Volatile
    private var localOverlayIpv6: String = ""

    @Volatile
    private var installedPeerRoutes: Set<String> = emptySet()

    @Volatile
    private var localNodeId: String = "galaxy-a53"

    @Volatile
    private var meshRunning: Boolean = false

    override fun onCreate() {
        super.onCreate()
        vpnWorkerThread = HandlerThread("nexus-vpn-worker").apply { start() }
        vpnWorker = Handler(vpnWorkerThread.looper)
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        when (action) {
            ACTION_STOP -> {
                vpnWorker.post {
                    stopMeshLocked("user_stopped")
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_PREPARE_IDENTITY -> {
                vpnWorker.post { prepareIdentityOnly() }
                return START_NOT_STICKY
            }
            else -> {
                startForegroundCompat("Starting Nexus-IO PQ-WireGuard mesh...")
                vpnWorker.post { startMeshLocked() }
                return START_STICKY
            }
        }
    }

    private fun meshDir(): File = File(filesDir, "nexus-mesh").apply { mkdirs() }

    private fun prepareIdentityOnly() {
        try {
            val cfgFile = File(meshDir(), "mesh-config.json")
            if (!cfgFile.exists()) {
                Log.w(TAG, "mesh-config.json not found at ${cfgFile.absolutePath}")
                return
            }
            val cfg = JSONObject(cfgFile.readText(Charsets.UTF_8))
            val prepReq = JSONObject()
                .put("node_id", cfg.optString("node_id", "galaxy-a53"))
                .put("org_id", cfg.optString("org_id", "org-aerea"))
                .put("group_id", cfg.optString("group_id", "pool:aerea-mesh"))
                .put("data_dir", cfg.optString("data_dir", File(meshDir(), "data").absolutePath))
                .put("overlay_ula_prefix", cfg.optString("overlay_ula_prefix", ""))
                .put("occupied_ipv4", cfg.optJSONArray("occupied_ipv4") ?: JSONArray())
            val respBytes = NexusNativeAbi.hostPrepareOverlayIdentity(
                prepReq.toString().toByteArray(Charsets.UTF_8)
            )
            val respStr = String(respBytes, Charsets.UTF_8)
            File(meshDir(), "prepared-identity.json").writeText(respStr, Charsets.UTF_8)
            Log.i(TAG, "Prepared persistent mobile overlay identity: $respStr")
        } catch (e: Exception) {
            Log.e(TAG, "prepareIdentityOnly failed: ${e.message}", e)
        }
    }

    private fun startMeshLocked() {
        try {
            // Idempotent restart: cleanly tear down any previous instance first.
            if (meshRunning) {
                stopMeshLocked("restarting")
            }
            val cfgFile = File(meshDir(), "mesh-config.json")
            if (!cfgFile.exists()) {
                failClosed("Missing ${cfgFile.absolutePath}")
                return
            }
            val cfg = JSONObject(cfgFile.readText(Charsets.UTF_8))
            val dataDir = cfg.optString("data_dir", File(meshDir(), "data").absolutePath)
            localNodeId = cfg.optString("node_id", "galaxy-a53")

            // 1. Load or fail-closed verify persistent Rust overlay identity BEFORE building TUN!
            val prepReq = JSONObject()
                .put("node_id", localNodeId)
                .put("org_id", cfg.optString("org_id", "org-aerea"))
                .put("group_id", cfg.optString("group_id", "pool:aerea-mesh"))
                .put("data_dir", dataDir)
                .put("overlay_ula_prefix", cfg.optString("overlay_ula_prefix", ""))
                .put("occupied_ipv4", cfg.optJSONArray("occupied_ipv4") ?: JSONArray())
            val prepResp = JSONObject(
                String(
                    NexusNativeAbi.hostPrepareOverlayIdentity(prepReq.toString().toByteArray(Charsets.UTF_8)),
                    Charsets.UTF_8
                )
            )
            if (!prepResp.optBoolean("ok", false)) {
                failClosed("Overlay identity preparation failed: ${prepResp.optString("error")}")
                return
            }
            File(meshDir(), "prepared-identity.json").writeText(prepResp.toString(), Charsets.UTF_8)
            localOverlayIpv4 = prepResp.getString("overlay_ipv4")
            localOverlayIpv6 = prepResp.getString("overlay_ipv6")

            // 2. Build narrow per-peer TUN routes ONLY (NEVER 0.0.0.0/0 or ::/0!)
            val initialPeerRoutes = collectInitialPeerRoutes(cfg)
            val tunFd = establishNarrowTunFd(initialPeerRoutes)
            if (tunFd < 0) {
                failClosed("VpnService.Builder.establish() returned null (VPN consent missing or revoked)")
                return
            }

            // 3. Ensure Rust HostSession handle exists and start the genuine embedded NexusNodeDaemon!
            val handle = NexusSharedHostRuntime.ensureInitialized(applicationContext)
            if (handle <= 0L) {
                failClosed("Failed initializing Rust HostSession handle")
                return
            }

            val resources = collectAndroidResourceLabels()
            val runtimeInfo = collectHardwareTotals()
            val startCfg = JSONObject()
                .put("node_id", localNodeId)
                .put("cluster_file", cfg.getString("cluster_file"))
                .put("data_dir", dataDir)
                .put("region", cfg.optString("region", "mobile-android"))
                .put("cpu_cores", runtimeInfo.first)
                .put("ram_mb", runtimeInfo.second)
                .put("tls_cert_path", cfg.getString("tls_cert_path"))
                .put("tls_key_path", cfg.getString("tls_key_path"))
                .put("tls_ca_path", cfg.getString("tls_ca_path"))
                .put("overlay_wg_port", cfg.optInt("overlay_wg_port", 51820))
                .put("overlay_wg_interface", "tun0")
                .put("overlay_static_peers", cfg.optJSONObject("overlay_static_peers") ?: JSONObject())
                .put("overlay_relay_peer", cfg.optString("overlay_relay_peer", ""))
                .put("stun_server", cfg.optString("stun_server", ""))
                .put("initial_resource_labels", resources)

            // Rust calls `this.protect(udpFd)` BEFORE transmitting a single packet!
            // If `protect()` fails, Rust fails closed and returns `{ "ok": false, "error": "..." }`.
            val respBytes = NexusNativeAbi.hostStartMeshNode(
                handle,
                tunFd,
                this,
                startCfg.toString().toByteArray(Charsets.UTF_8)
            )
            val resp = JSONObject(String(respBytes, Charsets.UTF_8))
            if (!resp.optBoolean("ok", false)) {
                failClosed("Rust embedded node startup failed closed: ${resp.optString("error")}")
                return
            }

            meshRunning = true
            lastStatusSummary = "active ($localOverlayIpv4 | $localOverlayIpv6)"
            File(meshDir(), "mesh-status.json").writeText(resp.toString(), Charsets.UTF_8)
            updateNotification("Nexus Mesh Active: $localNodeId ($localOverlayIpv4)")
            registerNetworkCallback()
            scheduleResourceTelemetry()
            Log.i(TAG, "Nexus-IO embedded learner node ACTIVE: ${resp.toString()}")
        } catch (e: Exception) {
            failClosed("Exception starting Nexus mesh: ${e.message}")
            Log.e(TAG, "startMeshLocked error", e)
        }
    }

    private fun collectInitialPeerRoutes(cfg: JSONObject): List<String> {
        val out = linkedSetOf<String>()
        val explicit = cfg.optJSONArray("initial_peer_routes")
        if (explicit != null) {
            for (i in 0 until explicit.length()) {
                val ip = explicit.optString(i).trim()
                if (ip.isNotEmpty() && ip != localOverlayIpv4 && ip != localOverlayIpv6) {
                    out.add(ip)
                }
            }
        }
        val clusterPath = cfg.optString("cluster_file", "")
        if (clusterPath.isNotEmpty()) {
            val f = File(clusterPath)
            if (f.exists()) {
                try {
                    val cluster = JSONObject(f.readText(Charsets.UTF_8))
                    val nodes = cluster.optJSONObject("nodes")
                    if (nodes != null) {
                        val keys = nodes.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            if (k == localNodeId) continue
                            val n = nodes.optJSONObject(k) ?: continue
                            val v4 = n.optString("overlay_ipv4", "").trim()
                            val v6 = n.optString("overlay_ipv6", "").trim()
                            if (v4.isNotEmpty()) out.add(v4)
                            if (v6.isNotEmpty()) out.add(v6)
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Failed scanning cluster.json routes: ${e.message}")
                }
            }
        }
        return out.toList()
    }

    private fun establishNarrowTunFd(peerIps: List<String>): Int {
        if (localOverlayIpv4.isBlank() || localOverlayIpv6.isBlank()) return -1
        val builder = Builder()
            .setSession("Nexus-IO Mesh ($localNodeId)")
            .setMtu(1280)
            .setBlocking(false)
            .addAddress(localOverlayIpv4, 32)
            .addAddress(localOverlayIpv6, 128)
            .allowFamily(OsConstants.AF_INET)
            .allowFamily(OsConstants.AF_INET6)

        // Dynamic per-peer /32 and /128 host routes ONLY — never hijack phone internet traffic!
        val normalized = linkedSetOf<String>()
        for (rawIp in peerIps) {
            val ip = rawIp.trim()
            if (ip.isEmpty() || ip == localOverlayIpv4 || ip == localOverlayIpv6) continue
            try {
                val parsed = InetAddress.getByName(ip)
                when (parsed) {
                    is Inet4Address -> {
                        builder.addRoute(parsed, 32)
                        normalized.add(parsed.hostAddress ?: ip)
                    }
                    is Inet6Address -> {
                        builder.addRoute(parsed, 128)
                        normalized.add(parsed.hostAddress ?: ip)
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Skipping invalid peer route '$ip': ${e.message}")
            }
        }
        val pfd = builder.establish() ?: return -1
        installedPeerRoutes = normalized
        return pfd.detachFd()
    }

    /**
     * Called directly from Rust (`ffi_jni.rs`) whenever OpenRaft peer membership or overlay IPs
     * change (peer join, leave, address update, or revocation). Rebuilds narrow per-peer `/32` &
     * `/128` routes dynamically and returns the newly established detached `tunFd` for atomic swap,
     * or `-2` when the active `tun0` already carries the exact requested route set!
     */
    fun reconfigureVpnRoutes(routesJson: String): Int {
        return try {
            val arr = JSONArray(routesJson)
            val ips = mutableListOf<String>()
            val normalized = linkedSetOf<String>()
            for (i in 0 until arr.length()) {
                val raw = arr.getString(i).trim()
                if (raw.isEmpty() || raw == localOverlayIpv4 || raw == localOverlayIpv6) continue
                ips.add(raw)
                try {
                    normalized.add(InetAddress.getByName(raw).hostAddress ?: raw)
                } catch (_: Exception) {
                    normalized.add(raw)
                }
            }
            if (normalized == installedPeerRoutes && installedPeerRoutes.isNotEmpty()) {
                Log.i(TAG, "Dynamic VPN routes unchanged (${normalized.size} peer host routes) — keeping existing tun0")
                return -2
            }
            Log.i(TAG, "Dynamic VPN route update: ${ips.size} peer host route(s)")
            establishNarrowTunFd(ips)
        } catch (e: Exception) {
            Log.e(TAG, "reconfigureVpnRoutes failed: ${e.message}", e)
            -1
        }
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = connectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                vpnWorker.post { handleNetworkTransition("available") }
            }

            override fun onLost(network: Network) {
                vpnWorker.post { handleNetworkTransition("lost") }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val transport = describeTransport(caps)
                vpnWorker.post { pushMobileResources(transportOverride = transport) }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "Failed registering NetworkCallback: ${e.message}")
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            connectivityManager?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    private fun handleNetworkTransition(event: String) {
        if (!meshRunning) return
        val handle = NexusSharedHostRuntime.hostHandle
        if (handle <= 0L) return
        Log.i(TAG, "OS network transition ($event) -> re-protecting UDP socket & triggering STUN/roam")
        NexusNativeAbi.hostNotifyNetworkChanged(handle)
        pushMobileResources(transportOverride = null)
    }

    private fun scheduleResourceTelemetry() {
        telemetryRunnable?.let { vpnWorker.removeCallbacks(it) }
        val r = object : Runnable {
            override fun run() {
                if (!meshRunning) return
                pushMobileResources(transportOverride = null)
                vpnWorker.postDelayed(this, 15_000L)
            }
        }
        telemetryRunnable = r
        vpnWorker.postDelayed(r, 5_000L)
    }

    private fun pushMobileResources(transportOverride: String?) {
        val handle = NexusSharedHostRuntime.hostHandle
        if (handle <= 0L || !meshRunning) return
        val labels = collectAndroidResourceLabels(transportOverride)
        NexusNativeAbi.hostUpdateMobileResources(
            handle,
            labels.toString().toByteArray(Charsets.UTF_8)
        )
    }

    private fun collectHardwareTotals(): Pair<Int, Long> {
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(mi)
        val ramMb = (mi.totalMem / (1024L * 1024L)).coerceAtLeast(1024L)
        return Pair(cores, ramMb)
    }

    private fun describeTransport(caps: NetworkCapabilities?): String {
        if (caps == null) return "unknown"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
    }

    private fun collectAndroidResourceLabels(transportOverride: String? = null): JSONObject {
        val labels = JSONObject()
        labels.put("os", "android")
        labels.put("arch", Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a")
        labels.put("device_class", "mobile")
        labels.put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
        labels.put("android_sdk", Build.VERSION.SDK_INT.toString())
        labels.put("android_release", Build.VERSION.RELEASE ?: "14")
        labels.put("raft_role_hint", "learner")

        // Battery state
        val battIntent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = battIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = battIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val pct = if (level >= 0 && scale > 0) (level * 100) / scale else -1
        val status = battIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        if (pct >= 0) labels.put("battery_pct", pct.toString())
        labels.put("battery_charging", charging.toString())

        // Thermal state (API 29+)
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val thermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
            when (pm.currentThermalStatus) {
                PowerManager.THERMAL_STATUS_NONE -> "none"
                PowerManager.THERMAL_STATUS_LIGHT -> "light"
                PowerManager.THERMAL_STATUS_MODERATE -> "moderate"
                PowerManager.THERMAL_STATUS_SEVERE -> "severe"
                PowerManager.THERMAL_STATUS_CRITICAL -> "critical"
                PowerManager.THERMAL_STATUS_EMERGENCY -> "emergency"
                PowerManager.THERMAL_STATUS_SHUTDOWN -> "shutdown"
                else -> "unknown"
            }
        } else {
            "unsupported"
        }
        labels.put("thermal_status", thermal)

        // Background execution restriction (API 28+)
        val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val bgRestricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && am != null) {
            am.isBackgroundRestricted
        } else {
            false
        }
        labels.put("background_restricted", bgRestricted.toString())

        // Active physical transport (non-VPN)
        val transport = transportOverride ?: run {
            val active = connectivityManager?.activeNetwork
            describeTransport(connectivityManager?.getNetworkCapabilities(active))
        }
        labels.put("network_transport", transport)

        // Available physical peripherals + OS permission status
        val pkgMgr = packageManager
        val hwList = mutableListOf<String>()
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) hwList.add("camera")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_MICROPHONE)) hwList.add("microphone")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS)) hwList.add("gps")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)) hwList.add("ble")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_SENSOR_ACCELEROMETER)) hwList.add("accelerometer")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_SENSOR_GYROSCOPE)) hwList.add("gyroscope")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_NFC)) hwList.add("nfc")
        if (pkgMgr.hasSystemFeature(PackageManager.FEATURE_VULKAN_HARDWARE_LEVEL)) hwList.add("vulkan_gpu")
        labels.put("hw_peripherals", hwList.joinToString(","))

        val permMap = listOf(
            "camera" to android.Manifest.permission.CAMERA,
            "mic" to android.Manifest.permission.RECORD_AUDIO,
            "gps" to android.Manifest.permission.ACCESS_FINE_LOCATION,
            "bt" to android.Manifest.permission.BLUETOOTH_CONNECT
        ).joinToString(",") { (shortName, perm) ->
            val granted = ContextCompat.checkSelfPermission(this, perm) == PackageManager.PERMISSION_GRANTED
            "$shortName=${if (granted) "granted" else "denied"}"
        }
        labels.put("os_permissions", permMap)

        return labels
    }

    private fun failClosed(reason: String) {
        Log.e(TAG, "FAIL CLOSED: $reason")
        lastStatusSummary = "failed_closed: $reason"
        try {
            File(meshDir(), "mesh-status.json").writeText(
                JSONObject().put("ok", false).put("error", reason).toString(),
                Charsets.UTF_8
            )
        } catch (_: Exception) {}
        stopMeshLocked("failed_closed")
        stopSelf()
    }

    private fun stopMeshLocked(reason: String) {
        meshRunning = false
        telemetryRunnable?.let { vpnWorker.removeCallbacks(it) }
        telemetryRunnable = null
        unregisterNetworkCallback()
        val handle = NexusSharedHostRuntime.hostHandle
        if (handle > 0L) {
            NexusNativeAbi.hostStopMeshNode(handle)
        }
        lastStatusSummary = "stopped ($reason)"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        Log.i(TAG, "Stopped Nexus-IO embedded mesh node ($reason)")
    }

    override fun onRevoke() {
        Log.w(TAG, "Android OS revoked VPN permission — shutting down embedded mesh cleanly")
        vpnWorker.post {
            stopMeshLocked("vpn_revoked")
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        vpnWorker.post { stopMeshLocked("service_destroyed") }
        vpnWorkerThread.quitSafely()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Nexus-IO Mesh Overlay",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent status for the Nexus-IO PQ-WireGuard mesh node"
            }
            nm?.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Nexus-IO Mesh Node")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
    }

    private fun startForegroundCompat(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        nm?.notify(NOTIF_ID, buildNotification(text))
    }
}
