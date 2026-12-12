// Thin Android Host Adapter for Nexus-IO (`Android System WebView` + narrow binary ABI).
//
// Architectural boundary:
// - ZERO Nexus application logic, ZERO database/mesh/IAM/vault logic lives in Kotlin.
// - Rust (`libnexus_io.so` via `io/src/ffi_jni.rs` + `io/include/nexus_host_abi.h`) owns the
//   entire runtime, authorization, NexusDb, PQ E2EE vault, mesh client, and hardware policy.
// - This host ONLY bridges Android Activity lifecycle, OS permissions, WebView hosting,
//   and selective native UI delegation (`DatePickerDialog`, share sheet, haptics).

package io.aerea.nexus.host

import android.app.Activity
import android.app.DatePickerDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.nio.ByteBuffer
import java.util.Calendar

object NexusNativeAbi {
    init {
        System.loadLibrary("nexus_io")
    }

    external fun hostAbiVersion(): Int
    external fun hostInit(configJson: ByteArray): Long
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
    private var hostHandle: Long = 0L
    private lateinit var webView: WebView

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
            NexusNativeAbi.hostNotifyLifecycle(hostHandle, 0 /* LAUNCHING */)
        }

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            addJavascriptInterface(NexusWebViewBridge(this@NexusHostActivity), "nexusNative")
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

    fun checkOsPermission(capability: String): Int {
        val perm = when (capability) {
            "hw.camera" -> android.Manifest.permission.CAMERA
            "hw.audio" -> android.Manifest.permission.RECORD_AUDIO
            "hw.sensor" -> android.Manifest.permission.ACCESS_FINE_LOCATION
            else -> return 1 // GRANTED for non-dangerous OS capabilities
        }
        return if (ContextCompat.checkSelfPermission(this, perm) == PackageManager.PERMISSION_GRANTED) 1 else 2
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
        if (hostHandle <= 0L) return ByteArray(0)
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

    inner class NexusWebViewBridge(private val activity: NexusHostActivity) {
        @JavascriptInterface
        fun platform(): String = "android"

        @JavascriptInterface
        fun abiVersion(): Int = NexusNativeAbi.hostAbiVersion()

        @JavascriptInterface
        fun dispatchBinaryBase64(frameB64: String): String {
            val req = android.util.Base64.decode(frameB64, android.util.Base64.NO_WRAP)
            val resp = activity.dispatchDirect(req)
            return android.util.Base64.encodeToString(resp, android.util.Base64.NO_WRAP)
        }
    }
}
