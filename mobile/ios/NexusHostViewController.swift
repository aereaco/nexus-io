// Thin iOS Host Adapter for Nexus-IO (`WKWebView` + narrow binary ABI).
//
// Architectural boundary:
// - ZERO Nexus application logic, ZERO database/mesh/IAM/vault logic lives in Swift.
// - Rust (`NexusIO.xcframework` exposing `io/include/nexus_host_abi.h`) owns the entire runtime.
// - This host ONLY bridges UIKit lifecycle, OS permissions, WKWebView hosting, and
//   selective native UI delegation (`UIDatePicker`, `UIActivityViewController`, `LAContext`)
//   registered via `nexus_host_register_adapter`.

import UIKit
import WebKit
import AVFoundation
import LocalAuthentication
#if canImport(CNexusHostABI)
import CNexusHostABI
#endif

private func nexusIosInvokeNative(
    userData: UnsafeMutableRawPointer?,
    opPtr: UnsafePointer<UInt8>?,
    opLen: Int,
    payloadPtr: UnsafePointer<UInt8>?,
    payloadLen: Int,
    outPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    outLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let ud = userData, let opPtr = opPtr else { return -1 }
    let vc = Unmanaged<NexusHostViewController>.fromOpaque(ud).takeUnretainedValue()
    let op = String(decoding: UnsafeBufferPointer(start: opPtr, count: opLen), as: UTF8.self)
    let payloadData = (payloadPtr != nil && payloadLen > 0)
        ? Data(bytes: payloadPtr!, count: payloadLen)
        : Data()
    let resultJson = vc.handleNativeCallback(op: op, payloadData: payloadData)
    if let bytes = resultJson.data(using: .utf8), !bytes.isEmpty {
        let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bytes.count)
        bytes.copyBytes(to: buf, count: bytes.count)
        outPtr?.pointee = buf
        outLen?.pointee = bytes.count
    }
    return 0
}

private func nexusIosCheckConsent(
    userData: UnsafeMutableRawPointer?,
    capPtr: UnsafePointer<UInt8>?,
    capLen: Int
) -> UInt32 {
    guard let capPtr = capPtr else { return 0 }
    let cap = String(decoding: UnsafeBufferPointer(start: capPtr, count: capLen), as: UTF8.self)
    switch cap {
    case "hw.camera":
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return 1 // Granted
        case .denied: return 2     // Denied
        case .restricted: return 3 // Restricted
        default: return 0          // NotDetermined
        }
    case "hw.audio":
        switch AVAudioSession.sharedInstance().recordPermission {
        case .granted: return 1
        case .denied: return 2
        default: return 0
        }
    case "hw.biometrics":
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) ? 1 : 4
    default:
        return 1
    }
}

private func nexusIosFreeResult(
    userData: UnsafeMutableRawPointer?,
    ptr: UnsafeMutablePointer<UInt8>?,
    len: Int
) {
    ptr?.deallocate()
}

public final class NexusHostViewController: UIViewController, WKScriptMessageHandler {
    private var hostHandle: UInt64 = 0
    private var webView: WKWebView!
    private let initialURL: URL
    private let meshConfig: [String: String]

    public init(
        url: URL = URL(string: "https://127.0.0.1:8443/")!,
        meshConfig: [String: String] = [:]
    ) {
        self.initialURL = url
        self.meshConfig = meshConfig
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    public override func viewDidLoad() {
        super.viewDidLoad()

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let dbPath = docs.appendingPathComponent("nexus.db").path
        var initObj: [String: Any] = [
            "app_id": Bundle.main.bundleIdentifier ?? "io.aerea.nexus",
            "db_path": dbPath,
            "allowed_db_ns": "mobile",
            "allowed_db_name": "app",
            "granted_capabilities": ["hw.info", "hw.audio", "hw.bus", "os.ui", "os.clipboard", "db.read", "db.write"]
        ]
        for (k, v) in meshConfig {
            initObj[k] = v
        }
        if let cfgBytes = try? JSONSerialization.data(withJSONObject: initObj) {
            cfgBytes.withUnsafeBytes { raw in
                let h = nexus_host_init(raw.bindMemory(to: UInt8.self).baseAddress, cfgBytes.count)
                if h > 0 { self.hostHandle = UInt64(h) }
            }
        }
        if hostHandle > 0 {
            registerDynamicAdapter()
            _ = nexus_host_notify_lifecycle(hostHandle, UInt32(NEXUS_LIFECYCLE_FOREGROUND))
        }

        let contentController = WKUserContentController()
        contentController.add(self, name: "nexusNative")
        let bridgeScript = WKUserScript(
            source: "window.nexusNative = { platform: 'ios', abiVersion: \(nexus_host_abi_version()), postFrame: (b64) => window.webkit.messageHandlers.nexusNative.postMessage(b64) };",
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

    private func registerDynamicAdapter() {
        let adapterName = "ios-uikit-host"
        adapterName.utf8CString.withUnsafeBufferPointer { nameBuf in
            let vtable = NexusPlatformAdapterVTable(
                abi_version: UInt16(NEXUS_HOST_ABI_VERSION),
                target_platform: UInt16(NEXUS_PLATFORM_IOS),
                adapter_name_ptr: UnsafeRawPointer(nameBuf.baseAddress)?.assumingMemoryBound(to: UInt8.self),
                adapter_name_len: adapterName.utf8.count,
                user_data: Unmanaged.passUnretained(self).toOpaque(),
                invoke_native: nexusIosInvokeNative,
                check_consent: nexusIosCheckConsent,
                request_consent: nil,
                free_result: nexusIosFreeResult
            )
            _ = nexus_host_register_adapter(hostHandle, vtable)
        }
    }

    internal func handleNativeCallback(op: String, payloadData: Data) -> String {
        let obj = (try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]) ?? [:]
        if op == "ui.present" {
            let cap = obj["capability"] as? String ?? ""
            let params = obj["params"] as? [String: Any] ?? [:]
            if cap == "share-sheet", let text = params["text"] as? String {
                DispatchQueue.main.async { self.presentNativeShareSheet(text: text) }
                return "{\"shared\":true,\"cancelled\":false}"
            }
            if cap == "haptics" {
                DispatchQueue.main.async {
                    UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                }
                return "{\"impact\":true}"
            }
        }
        return "{\"ok\":true,\"op\":\"\(op)\"}"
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
