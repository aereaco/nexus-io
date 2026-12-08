// Thin iOS Host Adapter for Nexus-IO (`WKWebView` + narrow binary ABI).
//
// Architectural boundary:
// - ZERO Nexus application logic, ZERO database/mesh/IAM logic lives in Swift.
// - Rust (`NexusIO.xcframework` exposing `io/include/nexus_host_abi.h`) owns the runtime.
// - This host ONLY bridges UIKit lifecycle, OS permissions, WKWebView hosting, and
//   selective native UI delegation (`UIDatePicker`, `UIActivityViewController`, `LAContext`).

import UIKit
import WebKit
import LocalAuthentication

public final class NexusHostViewController: UIViewController, WKScriptMessageHandler {
    private var hostHandle: UInt64 = 0
    private var webView: WKWebView!
    private let initialURL: URL

    public init(url: URL = URL(string: "https://127.0.0.1:8443/")!) {
        self.initialURL = url
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    public override func viewDidLoad() {
        super.viewDidLoad()

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let dbPath = docs.appendingPathComponent("nexus.db").path
        let initObj: [String: Any] = [
            "app_id": Bundle.main.bundleIdentifier ?? "io.aerea.nexus",
            "db_path": dbPath,
            "granted_capabilities": ["hw.info", "os.ui", "os.clipboard", "db.read", "db.write"]
        ]
        if let cfgBytes = try? JSONSerialization.data(withJSONObject: initObj) {
            cfgBytes.withUnsafeBytes { raw in
                let h = nexus_host_init(raw.bindMemory(to: UInt8.self).baseAddress, cfgBytes.count)
                if h > 0 { self.hostHandle = UInt64(h) }
            }
        }
        if hostHandle > 0 {
            _ = nexus_host_notify_lifecycle(hostHandle, UInt32(NEXUS_LIFECYCLE_FOREGROUND))
        }

        let contentController = WKUserContentController()
        contentController.add(self, name: "nexusNative")
        let bridgeScript = WKUserScript(
            source: "window.nexusNative = { platform: 'ios', postFrame: (b64) => window.webkit.messageHandlers.nexusNative.postMessage(b64) };",
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
        contentController.addUserScript(bridgeScript)

        let config = WKWebViewConfiguration()
        config.userContentController = contentController
        webView = WKWebView(frame: view.bounds, configuration: config)
        webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(webView)
        webView.load(URLRequest(url: initialURL))

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleBackground),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleForeground),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
    }

    deinit {
        if hostHandle > 0 {
            _ = nexus_host_notify_lifecycle(hostHandle, UInt32(NEXUS_LIFECYCLE_TERMINATING))
            _ = nexus_host_shutdown(hostHandle)
        }
    }

    @objc private func handleBackground() {
        if hostHandle > 0 { _ = nexus_host_notify_lifecycle(hostHandle, UInt32(NEXUS_LIFECYCLE_BACKGROUND)) }
    }

    @objc private func handleForeground() {
        if hostHandle > 0 { _ = nexus_host_notify_lifecycle(hostHandle, UInt32(NEXUS_LIFECYCLE_FOREGROUND)) }
    }

    public func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard hostHandle > 0, let b64 = message.body as? String, let reqData = Data(base64Encoded: b64) else {
            return
        }
        var outPtr: UnsafeMutablePointer<UInt8>? = nil
        var outLen: Int = 0
        reqData.withUnsafeBytes { raw in
            _ = nexus_host_dispatch_binary(
                hostHandle,
                raw.bindMemory(to: UInt8.self).baseAddress,
                reqData.count,
                &outPtr,
                &outLen
            )
        }
        if let ptr = outPtr, outLen > 0 {
            let respB64 = Data(bytes: ptr, count: outLen).base64EncodedString()
            nexus_host_free_buffer(ptr, outLen)
            webView.evaluateJavaScript("window.dispatchEvent(new CustomEvent('nexus-native-frame', { detail: '\(respB64)' }))")
        }
    }

    public func presentNativeShareSheet(text: String) {
        let vc = UIActivityViewController(activityItems: [text], applicationActivities: nil)
        present(vc, animated: true)
    }

    public func evaluateBiometrics(reason: String, completion: @escaping (Bool) -> Void) {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            completion(false)
            return
        }
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { completion(ok) }
        }
    }
}
