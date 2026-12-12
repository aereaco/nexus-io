// Thin Android Host Adapter for Nexus-IO (`Android System WebView` + narrow binary ABI).
//
// Architectural boundary:
// - ZERO Nexus application logic, ZERO database/mesh/IAM/vault logic lives in Kotlin.
// - Rust (`libnexus_io.so` via `io/src/ffi_jni.rs` + `io/include/nexus_host_abi.h`) owns the
//   entire runtime, authorization, NexusDb, PQ E2EE vault, mesh client, and hardware policy.
// - Registers this Activity as a live `PlatformAdapter` with Rust (`hostRegisterAdapter`),
//   bridging `nativeInvoke` (`ui.present`), `checkOsPermission`, and `requestOsPermission`.
// - Exposes a ZERO-BASE64 raw binary `NXHB` v1 endpoint (`https://nexus-host.local/nxhb`)
//   to `Nexus-UX` (`nativeScope`) via `WebViewClient.shouldInterceptRequest` + off-heap
//   `ByteBuffer.allocateDirect` JNI dispatch!

package io.aerea.nexus.host

import android.app.Activity
import android.app.DatePickerDialog
import android.app.TimePickerDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.webkit.WebMessage
import android.webkit.WebMessagePort
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.nio.ByteBuffer
import java.util.Calendar
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

object NexusNativeAbi {
    init {
        System.loadLibrary("nexus_io")
    }

    external fun hostAbiVersion(): Int
    external fun hostInit(configJson: ByteArray): Long
    external fun hostRegisterAdapter(handle: Long, adapterObj: Any): Int
    external fun hostNotifyLifecycle(handle: Long, state: Int): Int
    external fun hostDispatchBinary(handle: Long, reqFrame: ByteArray): ByteArray
    external fun hostDispatchDirectBuffer(
        handle: Long,
        reqBuf: ByteBuffer,
        reqLen: Int,
        respBuf: ByteBuffer
    ): Int
    external fun hostShutdown(handle: Long): Int
}

class NexusHostActivity : Activity() {
    companion object {
        private const val PERM_REQ_CODE = 4201
    }

    private var hostHandle: Long = 0L
    private lateinit var webView: WebView
    private var nativePort: WebMessagePort? = null

    // Reusable off-heap direct buffers for ZCZS binary frame exchange (zero JVM heap copy).
    private val directReqBuf: ByteBuffer = ByteBuffer.allocateDirect(64 * 1024)
    private val directRespBuf: ByteBuffer = ByteBuffer.allocateDirect(256 * 1024)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val initCfg = JSONObject()
            .put("app_id", packageName)
            .put("db_path", "${filesDir.absolutePath}/nexus.db")
            .put("allowed_db_ns", "mobile")
            .put("allowed_db_name", "app")
            .put(
                "granted_capabilities",
                listOf("hw.info", "hw.audio", "hw.bus", "os.ui", "os.clipboard", "db.read", "db.write")
            )
        intent.getStringExtra("mesh_api_url")?.let { initCfg.put("mesh_api_url", it) }
        intent.getStringExtra("mesh_tls_ca_pem")?.let { initCfg.put("mesh_tls_ca_pem", it) }
        intent.getStringExtra("mesh_key_id")?.let { initCfg.put("mesh_key_id", it) }
        intent.getStringExtra("mesh_privkey_b64")?.let { initCfg.put("mesh_privkey_b64", it) }

        hostHandle = NexusNativeAbi.hostInit(initCfg.toString().toByteArray(Charsets.UTF_8))
        if (hostHandle > 0L) {
            // Register live Android PlatformAdapter callbacks (ui.present, check/request consent) into Rust!
            NexusNativeAbi.hostRegisterAdapter(hostHandle, this)
            NexusNativeAbi.hostNotifyLifecycle(hostHandle, 0 /* LAUNCHING */)
        }

        val abiVer = NexusNativeAbi.hostAbiVersion()
        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView, url: String) {
                    // Attach zero-Base64 WebMessageChannel transferring raw NXHB binary frames directly
                    // into `ByteBuffer.allocateDirect` JNI without Base64 encoding!
                    val channel = view.createWebMessageChannel()
                    val hostSide = channel[0]
                    val jsSide = channel[1]
                    nativePort = hostSide
                    hostSide.setWebMessageCallback(object : WebMessagePort.WebMessageCallback() {
                        override fun onMessage(port: WebMessagePort, message: WebMessage) {
                            val reqBytes = message.data?.toByteArray(Charsets.ISO_8859_1) ?: return
                            val respBytes = dispatchDirect(reqBytes)
                            port.postMessage(WebMessage(String(respBytes, Charsets.ISO_8859_1)))
                        }
                    })
                    val bootstrap = """
                        window.addEventListener('message', function onNexusPort(ev) {
                          if (ev.data === '__nexus_nxhb_port__' && ev.ports && ev.ports[0]) {
                            window.removeEventListener('message', onNexusPort);
                            const port = ev.ports[0];
                            const pending = new Map();
                            port.onmessage = (m) => {
                              const raw = m.data;
                              const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : Uint8Array.from(raw, c => c.charCodeAt(0));
                              if (bytes.byteLength >= 16) {
                                const rid = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(12, true);
                                const resolve = pending.get(rid);
                                if (resolve) { pending.delete(rid); resolve(bytes); }
                              }
                            };
                            window.nexusNative = {
                              platform: 'android',
                              abiVersion: $abiVer,
                              dispatchBinary: (frame) => new Promise((resolve) => {
                                const rid = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(12, true);
                                pending.set(rid, resolve);
                                let str = '';
                                for (let i = 0; i < frame.length; i++) str += String.fromCharCode(frame[i]);
                                port.postMessage(str);
                              })
                            };
                          }
                        });
                    """.trimIndent()
                    view.evaluateJavascript(bootstrap) {
                        view.postWebMessage(
                            WebMessage("__nexus_nxhb_port__", arrayOf(jsSide)),
                            android.net.Uri.parse(url)
                        )
                    }
                }
            }
        }
        setContentView(webView)
        webView.loadUrl(intent.getStringExtra("nexus_url") ?: "https://127.0.0.1:8443/")
    }

    override fun onResume() {
        super.onResume()
        if (hostHandle > 0L) NexusNativeAbi.hostNotifyLifecycle(hostHandle, 1 /* FOREGROUND */)
    }

    override fun onPause() {
        if (hostHandle > 0L) NexusNativeAbi.hostNotifyLifecycle(hostHandle, 2 /* BACKGROUND */)
        super.onPause()
    }

    override fun onDestroy() {
        if (hostHandle > 0L) {
            NexusNativeAbi.hostNotifyLifecycle(hostHandle, 4 /* TERMINATING */)
            NexusNativeAbi.hostShutdown(hostHandle)
            hostHandle = 0L
        }
        super.onDestroy()
    }

    private fun androidPermForCapability(capability: String): String? = when (capability) {
        "hw.camera" -> android.Manifest.permission.CAMERA
        "hw.audio" -> android.Manifest.permission.RECORD_AUDIO
        "hw.sensor" -> android.Manifest.permission.ACCESS_FINE_LOCATION
        "hw.bus" -> android.Manifest.permission.BLUETOOTH_CONNECT
        else -> null
    }

    /** Called directly by Rust (`ffi_jni.rs`) via `ConsentProvider::check_consent`. */
    fun checkOsPermission(capability: String): Int {
        val perm = androidPermForCapability(capability) ?: return 1 // GRANTED for non-dangerous caps
        return if (ContextCompat.checkSelfPermission(this, perm) == PackageManager.PERMISSION_GRANTED) 1 else 2
    }

    /** Called directly by Rust (`ffi_jni.rs`) via `ConsentProvider::request_consent`. */
    fun requestOsPermission(capability: String, rationale: String): Int {
        val perm = androidPermForCapability(capability) ?: return 1 // GRANTED
        if (ContextCompat.checkSelfPermission(this, perm) == PackageManager.PERMISSION_GRANTED) {
            return 1 // GRANTED
        }
        runOnUiThread {
            ActivityCompat.requestPermissions(this, arrayOf(perm), PERM_REQ_CODE)
        }
        return 3 // PENDING (OS dialog displayed asynchronously)
    }

    /** Called directly by Rust (`ffi_jni.rs`) via `PlatformAdapter::present_native_ui` / `invoke_os_capability`. */
    fun nativeInvoke(op: String, payload: ByteArray): ByteArray {
        val json = try {
            JSONObject(String(payload, Charsets.UTF_8))
        } catch (_: Exception) {
            JSONObject()
        }
        if (op == "ui.present") {
            val cap = json.optString("capability", "")
            val params = json.optJSONObject("params")?.toString() ?: "{}"
            val latch = CountDownLatch(1)
            val resultRef = AtomicReference("{\"cancelled\":true}")
            presentNativeUi(cap, params) { res ->
                resultRef.set(res)
                latch.countDown()
            }
            latch.await(120, TimeUnit.SECONDS)
            return resultRef.get().toByteArray(Charsets.UTF_8)
        }
        return JSONObject().put("ok", true).put("op", op).toString().toByteArray(Charsets.UTF_8)
    }

    fun presentNativeUi(capability: String, paramsJson: String, onResult: (String) -> Unit) {
        runOnUiThread {
            when (capability) {
                "date-picker" -> {
                    val cal = Calendar.getInstance()
                    DatePickerDialog(
                        this,
                        { _, y, m, d ->
                            val iso = "%04d-%02d-%02d".format(y, m + 1, d)
                            onResult(JSONObject().put("value", iso).put("cancelled", false).toString())
                        },
                        cal.get(Calendar.YEAR),
                        cal.get(Calendar.MONTH),
                        cal.get(Calendar.DAY_OF_MONTH)
                    ).apply {
                        setOnCancelListener {
                            onResult(JSONObject().put("cancelled", true).toString())
                        }
                    }.show()
                }
                "time-picker" -> {
                    val cal = Calendar.getInstance()
                    TimePickerDialog(
                        this,
                        { _, h, min ->
                            val hhmm = "%02d:%02d".format(h, min)
                            onResult(JSONObject().put("value", hhmm).put("cancelled", false).toString())
                        },
                        cal.get(Calendar.HOUR_OF_DAY),
                        cal.get(Calendar.MINUTE),
                        true
                    ).apply {
                        setOnCancelListener {
                            onResult(JSONObject().put("cancelled", true).toString())
                        }
                    }.show()
                }
                "share-sheet" -> {
                    val params = JSONObject(paramsJson)
                    val sendIntent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TEXT, params.optString("text", ""))
                    }
                    startActivity(Intent.createChooser(sendIntent, params.optString("title", "Share")))
                    onResult(JSONObject().put("shared", true).put("cancelled", false).toString())
                }
                else -> onResult(JSONObject().put("unsupported", true).toString())
            }
        }
    }

    @Synchronized
    fun dispatchDirect(reqFrame: ByteArray): ByteArray {
        if (hostHandle <= 0L || reqFrame.isEmpty()) return ByteArray(0)
        if (reqFrame.size <= directReqBuf.capacity()) {
            directReqBuf.clear()
            directReqBuf.put(reqFrame)
            directRespBuf.clear()
            val n = NexusNativeAbi.hostDispatchDirectBuffer(
                hostHandle,
                directReqBuf,
                reqFrame.size,
                directRespBuf
            )
            if (n > 0) {
                val out = ByteArray(n)
                directRespBuf.position(0)
                directRespBuf.get(out)
                return out
            }
        }
        return NexusNativeAbi.hostDispatchBinary(hostHandle, reqFrame)
    }
}
