// Thin iOS Host Adapter for Nexus-IO (`WKWebView` + narrow binary ABI).
//
// Architectural boundary & threading/lifecycle invariants:
// - ZERO Nexus application, database, mesh, IAM, or vault logic lives in Swift.
// - Rust (`NexusIO.xcframework` exposing `io/include/nexus_host_abi.h`) owns the entire runtime.
// - Registers `NexusPlatformAdapterVTable` (`invoke_native`, `check_consent`, `request_consent`,
//   `free_result`) back into Rust's `HardwareRegistry`.
// - `WKURLSchemeHandler` (`nexus-host://nxhb`) dispatches Rust calls on a dedicated background
//   `DispatchQueue` (`io.aerea.nexus.nxhb`), NEVER blocking the Main thread.
// - Interactive UIKit modals (`UIDatePicker`, `UIActivityViewController` with real
//   `completionWithItemsHandler`) are presented asynchronously on `DispatchQueue.main` and
//   complete the `WKURLSchemeTask` via an exactly-once locked guard (`ActiveSchemeTask`) that
//   safely handles `webView(_:stop:)` cancellation and `deinit` teardown!

import UIKit
import WebKit
import AVFoundation
import LocalAuthentication
#if canImport(CNexusHostABI)
import CNexusHostABI
#endif

private final class ActiveSchemeTask {
    private let lock = NSLock()
    private var finished = false
    private let task: WKURLSchemeTask
    private let url: URL
    private let allowedOrigin: String

    init(task: WKURLSchemeTask, url: URL, allowedOrigin: String) {
        self.task = task
        self.url = url
        self.allowedOrigin = allowedOrigin
    }

    func complete(data: Data) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        lock.unlock()

        DispatchQueue.main.async {
            let response = HTTPURLResponse(
                url: self.url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "Content-Type": "application/octet-stream",
                    "Access-Control-Allow-Origin": self.allowedOrigin,
                    "Vary": "Origin",
                    "Cache-Control": "no-store"
                ]
            )!
            self.task.didReceive(response)
            self.task.didReceive(data)
            self.task.didFinish()
        }
    }

    func fail(code: Int, message: String) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        lock.unlock()

        DispatchQueue.main.async {
            self.task.didFailWithError(
                NSError(domain: "NexusHost", code: code, userInfo: [NSLocalizedDescriptionKey: message])
            )
        }
    }

    func markStopped() {
        lock.lock()
        finished = true
        lock.unlock()
    }
}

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
    let resultJson = vc.handleNonBlockingNativeCallback(op: op, payloadData: payloadData)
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

private func nexusIosRequestConsent(
    userData: UnsafeMutableRawPointer?,
    capPtr: UnsafePointer<UInt8>?,
    capLen: Int,
    reasonPtr: UnsafePointer<UInt8>?,
    reasonLen: Int
) -> UInt32 {
    guard let capPtr = capPtr else { return 0 }
    let cap = String(decoding: UnsafeBufferPointer(start: capPtr, count: capLen), as: UTF8.self)
    switch cap {
    case "hw.camera":
        AVCaptureDevice.requestAccess(for: .video) { _ in }
        return 3 // Pending
    case "hw.audio":
        AVAudioSession.sharedInstance().requestRecordPermission { _ in }
        return 3 // Pending
    case "hw.biometrics":
        let reason = (reasonPtr != nil && reasonLen > 0)
            ? String(decoding: UnsafeBufferPointer(start: reasonPtr!, count: reasonLen), as: UTF8.self)
            : "Authenticate with Face ID / Touch ID"
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            return 0 // Unsupported
        }
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { _, _ in }
        return 3 // Pending
    default:
        return 1 // Granted
    }
}

private func nexusIosFreeResult(
    userData: UnsafeMutableRawPointer?,
    ptr: UnsafeMutablePointer<UInt8>?,
    len: Int
) {
    ptr?.deallocate()
}

public final class NexusHostViewController: UIViewController, WKURLSchemeHandler {
    private static let nxhbHeaderSize = 24
    private static let nxhbOpPresentNativeUi: UInt16 = 3
    private static let nxhbFlagJson: UInt32 = 1 << 1

    private var hostHandle: UInt64 = 0
    private var webView: WKWebView!
    private let initialURL: URL
    private let meshConfig: [String: String]
    private let nxhbQueue = DispatchQueue(label: "io.aerea.nexus.nxhb", qos: .userInitiated)
    private let tasksLock = NSLock()
    private var activeTasks: [ObjectIdentifier: ActiveSchemeTask] = [:]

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
        let bridgeScript = WKUserScript(
            source: "window.nexusNative = { platform: 'ios', abiVersion: \(nexus_host_abi_version()), binaryEndpoint: 'nexus-host://nxhb' };",
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
        contentController.addUserScript(bridgeScript)

        let config = WKWebViewConfiguration()
        config.userContentController = contentController
        config.setURLSchemeHandler(self, forURLScheme: "nexus-host")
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
                request_consent: nexusIosRequestConsent,
                free_result: nexusIosFreeResult
            )
            _ = nexus_host_register_adapter(hostHandle, vtable)
        }
    }

    private func removeActiveTask(_ id: ObjectIdentifier) -> ActiveSchemeTask? {
        tasksLock.lock()
        defer { tasksLock.unlock() }
        return activeTasks.removeValue(forKey: id)
    }

    /// Off-main-thread `WKURLSchemeHandler` with exactly-once task completion and async UIKit modals.
    public func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard hostHandle > 0, let url = urlSchemeTask.request.url else {
            urlSchemeTask.didFailWithError(NSError(domain: "NexusHost", code: 400))
            return
        }
        let taskId = ObjectIdentifier(urlSchemeTask as AnyObject)
        let origin = Self.canonicalOrigin(of: initialURL)
        // Defense-in-depth: reject requests from any untrusted Origin header!
        if let reqOrigin = urlSchemeTask.request.value(forHTTPHeaderField: "Origin"),
           reqOrigin != origin
        {
            urlSchemeTask.didFailWithError(NSError(domain: "NexusHost", code: 403, userInfo: [NSLocalizedDescriptionKey: "Untrusted origin rejected"]))
            return
        }
        let active = ActiveSchemeTask(task: urlSchemeTask, url: url, allowedOrigin: origin)
        tasksLock.lock()
        activeTasks[taskId] = active
        tasksLock.unlock()

        let reqData = urlSchemeTask.request.httpBody ?? Data()
        let handle = hostHandle

        nxhbQueue.async { [weak self] in
            guard let self = self else {
                active.fail(code: 499, message: "Host view controller deallocated")
                return
            }

            // 1. Rust ALWAYS authorizes (`CapabilitySet`, `ConsentProvider`, strategy negotiation) first!
            //    `handleNonBlockingNativeCallback` never blocks; interactive UI returns `deferred_async`.
            var outPtr: UnsafeMutablePointer<UInt8>? = nil
            var outLen: Int = 0
            reqData.withUnsafeBytes { raw in
                _ = nexus_host_dispatch_binary(
                    handle,
                    raw.bindMemory(to: UInt8.self).baseAddress,
                    reqData.count,
                    &outPtr,
                    &outLen
                )
            }
            let respData: Data
            if let ptr = outPtr, outLen > 0 {
                respData = Data(bytes: ptr, count: outLen)
                nexus_host_free_buffer(ptr, outLen)
            } else {
                respData = Data()
            }

            // 2. If Rust authorized an interactive UIKit modal (`status == 0` + `deferred_async == true`),
            //    present asynchronously on Main and complete the scheme task in its completion handler!
            if reqData.count >= Self.nxhbHeaderSize && respData.count >= Self.nxhbHeaderSize {
                let opcode: UInt16 = reqData.withUnsafeBytes { $0.load(fromByteOffset: 6, as: UInt16.self).littleEndian }
                let reqId: UInt32 = reqData.withUnsafeBytes { $0.load(fromByteOffset: 12, as: UInt32.self).littleEndian }
                let reqPayloadLen: UInt32 = reqData.withUnsafeBytes { $0.load(fromByteOffset: 16, as: UInt32.self).littleEndian }
                let respStatus: UInt32 = respData.withUnsafeBytes { $0.load(fromByteOffset: 8, as: UInt32.self).littleEndian }
                let respPayloadLen: UInt32 = respData.withUnsafeBytes { $0.load(fromByteOffset: 16, as: UInt32.self).littleEndian }

                if opcode == Self.nxhbOpPresentNativeUi
                    && respStatus == 0
                    && Self.nxhbHeaderSize + Int(reqPayloadLen) == reqData.count
                    && Self.nxhbHeaderSize + Int(respPayloadLen) == respData.count
                {
                    let rBody = respData.subdata(in: Self.nxhbHeaderSize..<respData.count)
                    let rObj = (try? JSONSerialization.jsonObject(with: rBody) as? [String: Any]) ?? [:]
                    let dataObj = rObj["data"] as? [String: Any]
                    let valObj = dataObj?["value"] as? [String: Any]
                    if valObj?["deferred_async"] as? Bool == true {
                        let reqBody = reqData.subdata(in: Self.nxhbHeaderSize..<reqData.count)
                        let reqObj = (try? JSONSerialization.jsonObject(with: reqBody) as? [String: Any]) ?? [:]
                        let cap = dataObj?["capability"] as? String ?? (reqObj["capability"] as? String ?? "")
                        let strategy = dataObj?["requested_strategy"] as? String ?? (reqObj["strategy"] as? String ?? "auto")
                        let params = reqObj["params"] as? [String: Any] ?? [:]

                        self.presentInteractiveUiAsync(capability: cap, params: params) { outcome in
                            let respObj: [String: Any] = [
                                "status": "ok",
                                "op": "ui.present",
                                "data": [
                                    "capability": cap,
                                    "requested_strategy": strategy,
                                    "resolution": "native_adapter",
                                    "cancelled": outcome["cancelled"] as? Bool ?? false,
                                    "value": outcome,
                                    "adapter_id": "ios-uikit-host",
                                    "platform": "ios"
                                ]
                            ]
                            let jsonBytes = (try? JSONSerialization.data(withJSONObject: respObj)) ?? Data()
                            let frame = self.encodeNxhbJsonResponse(
                                opcode: Self.nxhbOpPresentNativeUi,
                                status: 0,
                                reqId: reqId,
                                payload: jsonBytes
                            )
                            _ = self.removeActiveTask(taskId)
                            active.complete(data: frame)
                        }
                        return
                    }
                }
            }

            _ = self.removeActiveTask(taskId)
            active.complete(data: respData)
        }
    }

    public func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {
        let taskId = ObjectIdentifier(urlSchemeTask as AnyObject)
        if let active = removeActiveTask(taskId) {
            active.markStopped()
        }
    }

    private func encodeNxhbJsonResponse(
        opcode: UInt16,
        status: UInt32,
        reqId: UInt32,
        payload: Data
    ) -> Data {
        var hdr = Data(capacity: Self.nxhbHeaderSize + payload.count)
        hdr.append(contentsOf: [0x4E, 0x58, 0x48, 0x42]) // "NXHB"
        var ver = UInt16(NEXUS_HOST_ABI_VERSION).littleEndian
        var op = opcode.littleEndian
        var st = status.littleEndian
        var rid = reqId.littleEndian
        var plen = UInt32(payload.count).littleEndian
        var flg = Self.nxhbFlagJson.littleEndian
        hdr.append(UnsafeBufferPointer(start: &ver, count: 1))
        hdr.append(UnsafeBufferPointer(start: &op, count: 1))
        hdr.append(UnsafeBufferPointer(start: &st, count: 1))
        hdr.append(UnsafeBufferPointer(start: &rid, count: 1))
        hdr.append(UnsafeBufferPointer(start: &plen, count: 1))
        hdr.append(UnsafeBufferPointer(start: &flg, count: 1))
        hdr.append(payload)
        return hdr
    }

    private func presentInteractiveUiAsync(
        capability: String,
        params: [String: Any],
        completion: @escaping ([String: Any]) -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self, self.view.window != nil else {
                completion(["cancelled": true])
                return
            }
            if capability == "date-picker" {
                let picker = UIDatePicker()
                picker.datePickerMode = .date
                if #available(iOS 14.0, *) { picker.preferredDatePickerStyle = .inline }
                let alert = UIAlertController(title: "Select Date", message: nil, preferredStyle: .alert)
                alert.view.addSubview(picker)
                alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in
                    completion(["cancelled": true])
                })
                alert.addAction(UIAlertAction(title: "Done", style: .default) { _ in
                    let fmt = ISO8601DateFormatter()
                    fmt.formatOptions = [.withFullDate]
                    completion(["value": fmt.string(from: picker.date), "cancelled": false])
                })
                self.present(alert, animated: true)
            } else if capability == "share-sheet" {
                let text = params["text"] as? String ?? ""
                let vc = UIActivityViewController(activityItems: [text], applicationActivities: nil)
                vc.completionWithItemsHandler = { activityType, completed, _, _ in
                    var res: [String: Any] = [
                        "shared": completed,
                        "cancelled": !completed
                    ]
                    if let act = activityType?.rawValue {
                        res["activity"] = act
                    }
                    completion(res)
                }
                self.present(vc, animated: true)
            } else if capability == "alert-dialog" || capability == "confirm-dialog" {
                let title = params["title"] as? String ?? "Nexus"
                let message = params["message"] as? String ?? ""
                let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
                if capability == "confirm-dialog" {
                    alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in
                        completion(["confirmed": false, "cancelled": true])
                    })
                }
                alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in
                    completion(["confirmed": true, "cancelled": false])
                })
                self.present(alert, animated: true)
            } else if capability == "clipboard-write" {
                let text = params["text"] as? String ?? ""
                UIPasteboard.general.string = text
                completion(["written": true, "cancelled": false])
            } else if capability == "clipboard-read" {
                let text = UIPasteboard.general.string ?? ""
                completion(["text": text, "cancelled": false])
            } else {
                completion(["unsupported": true, "cancelled": true])
            }
        }
    }

    private static func canonicalOrigin(of url: URL) -> String {
        let scheme = (url.scheme ?? "https").lowercased()
        let host = (url.host ?? "127.0.0.1").lowercased()
        if let port = url.port, port != 443 {
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }

    /// Non-blocking immediate OS callbacks from Rust C-ABI after Rust enforces authorization.
    /// Interactive UIKit modals return `deferred_async` immediately so no thread ever blocks.
    internal func handleNonBlockingNativeCallback(op: String, payloadData: Data) -> String {
        let obj = (try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]) ?? [:]
        if op == "ui.present" {
            let cap = obj["capability"] as? String ?? ""
            if cap == "date-picker" || cap == "share-sheet" || cap == "alert-dialog"
                || cap == "confirm-dialog" || cap == "clipboard-write" || cap == "clipboard-read"
            {
                return "{\"deferred_async\":true,\"capability\":\"\(cap)\"}"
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
        tasksLock.lock()
        let pending = activeTasks.values
        activeTasks.removeAll()
        tasksLock.unlock()
        for t in pending {
            t.markStopped()
        }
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
}
