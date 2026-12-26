// Thin iOS NetworkExtension Packet Tunnel Adapter for Nexus-IO WireGuard Mesh Overlay.
//
// Architectural boundary & invariants:
// - ZERO cryptography, peer discovery, OpenRaft, or NexusDb logic lives in Swift.
// - Rust (`NexusIO.xcframework` exposing `io/include/nexus_host_abi.h`) owns 100% of the
//   PQ-WireGuard (X-Wing-768 + BoringTun) data plane, STUN/NAT traversal, and opaque NXRL relay.
// - Routes ONLY explicit per-peer `/32` IPv4 (`100.64.0.0/10`) and `/128` IPv6 ULA overlay
//   addresses — NEVER installs a default `0.0.0.0/0` or `::/0` route that captures internet traffic.
// - Handles `NWPathMonitor` Wi-Fi <-> 5G roaming transitions and clean tunnel teardown safely.

import Foundation
import Network
import NetworkExtension
#if canImport(CNexusHostABI)
import CNexusHostABI
#endif

public struct NexusOverlayRouteConfig: Codable, Equatable {
    public let meshIpv4: String
    public let meshIpv6: String
    public let mtu: Int
    public let peerIpv4Routes: [String]
    public let peerIpv6Routes: [String]
}

@available(iOS 15.0, *)
open class NexusPacketTunnelProvider: NEPacketTunnelProvider {
    private let tunnelQueue = DispatchQueue(label: "io.aerea.nexus.packet-tunnel", qos: .userInitiated)
    private var pathMonitor: NWPathMonitor?
    private var inboundTimer: DispatchSourceTimer?
    private var activeConfig: NexusOverlayRouteConfig?
    private var hostHandle: UInt64 = 0
    private var isRunning = false
    private let stateLock = NSLock()

    open override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let config = Self.parseConfig(from: protocolConfiguration, options: options) else {
            completionHandler(NSError(
                domain: "io.aerea.nexus.tunnel",
                code: 400,
                userInfo: [NSLocalizedDescriptionKey: "Missing valid Nexus overlay configuration"]
            ))
            return
        }

        // Initialize or reuse the authoritative Rust host session + packet-tunnel bridge BEFORE
        // bringing up network settings so packets never drop into an uninitialized handle.
        if let attachErr = attachRustTunnel(config: config) {
            completionHandler(attachErr)
            return
        }

        let settings = buildNetworkSettings(for: config)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                self.detachRustTunnel()
                completionHandler(error)
                return
            }
            self.stateLock.lock()
            self.activeConfig = config
            self.isRunning = true
            self.stateLock.unlock()

            self.startPathMonitor()
            self.startInboundDrainLoop()
            self.pumpOutboundPackets()
            completionHandler(nil)
        }
    }

    open override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        stateLock.lock()
        isRunning = false
        activeConfig = nil
        stateLock.unlock()

        inboundTimer?.cancel()
        inboundTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        detachRustTunnel()
        completionHandler()
    }

    /// Dynamically updates per-peer overlay routes without tearing down active sockets when
    /// routes are unchanged (mirroring Android's `installedPeerRoutes` `-2` no-op optimization).
    open override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let updated = try? JSONDecoder().decode(NexusOverlayRouteConfig.self, from: messageData) else {
            completionHandler?(Data("{\"ok\":false,\"error\":\"invalid_config\"}".utf8))
            return
        }
        stateLock.lock()
        let unchanged = (activeConfig == updated)
        stateLock.unlock()
        if unchanged {
            completionHandler?(Data("{\"ok\":true,\"unchanged\":true}".utf8))
            return
        }

        let settings = buildNetworkSettings(for: updated)
        setTunnelNetworkSettings(settings) { [weak self] err in
            if let err = err {
                completionHandler?(Data("{\"ok\":false,\"error\":\"\(err.localizedDescription)\"}".utf8))
                return
            }
            self?.stateLock.lock()
            self?.activeConfig = updated
            self?.stateLock.unlock()
            completionHandler?(Data("{\"ok\":true,\"unchanged\":false}".utf8))
        }
    }

    private func buildNetworkSettings(for config: NexusOverlayRouteConfig) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: max(1280, min(config.mtu, 1420)))

        let ipv4 = NEIPv4Settings(addresses: [config.meshIpv4], subnetMasks: ["255.192.0.0"])
        ipv4.includedRoutes = config.peerIpv4Routes.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        settings.ipv4Settings = ipv4

        if !config.meshIpv6.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: [config.meshIpv6], networkPrefixLengths: [48])
            ipv6.includedRoutes = config.peerIpv6Routes.map {
                NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
            }
            settings.ipv6Settings = ipv6
        }
        return settings
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            self.stateLock.lock()
            let running = self.isRunning
            self.stateLock.unlock()
            guard running else { return }
            // Notify Rust overlay controller on Wi-Fi <-> Cellular transitions to rebind STUN/UDP.
            let transport: String
            if path.usesInterfaceType(.wifi) {
                transport = "wifi"
            } else if path.usesInterfaceType(.cellular) {
                transport = "cellular"
            } else if path.usesInterfaceType(.wiredEthernet) {
                transport = "ethernet"
            } else {
                transport = "other"
            }
            self.notifyRustNetworkTransition(transport: transport)
        }
        monitor.start(queue: tunnelQueue)
        pathMonitor = monitor
    }

    private func pumpOutboundPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self else { return }
            self.stateLock.lock()
            let running = self.isRunning
            self.stateLock.unlock()
            guard running else { return }

            for (pkt, proto) in zip(packets, protocols) {
                self.forwardTunPacketToRust(packet: pkt, addressFamily: proto.int32Value)
            }
            self.pumpOutboundPackets()
        }
    }

    /// Deliver an inbound decrypted IP packet from Rust back into iOS `NEPacketTunnelFlow`.
    public func injectInboundPacketFromRust(_ packet: Data, isIpv6: Bool) {
        let proto = NSNumber(value: isIpv6 ? AF_INET6 : AF_INET)
        packetFlow.writePackets([packet], withProtocols: [proto])
    }

    private func attachRustTunnel(config: NexusOverlayRouteConfig) -> Error? {
        #if canImport(CNexusHostABI)
        let initJson = "{\"app_id\":\"io.aerea.nexus.tunnel\",\"granted_capabilities\":[\"hw.info\"]}"
        let handleVal: Int64 = initJson.withCString { cstr in
            let len = strlen(cstr)
            return cstr.withMemoryRebound(to: UInt8.self, capacity: len) { ptr in
                nexus_host_init(ptr, len)
            }
        }
        guard handleVal > 0 else {
            return NSError(
                domain: "io.aerea.nexus.tunnel",
                code: Int(handleVal),
                userInfo: [NSLocalizedDescriptionKey: "nexus_host_init failed (\(handleVal))"]
            )
        }
        let h = UInt64(handleVal)
        let cfgBytes = (try? JSONEncoder().encode(config)) ?? Data()
        let attachRc: Int32 = cfgBytes.withUnsafeBytes { rawBuf in
            let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress
            return nexus_host_tunnel_attach(h, ptr, cfgBytes.count)
        }
        if attachRc != 0 {
            _ = nexus_host_shutdown(h)
            return NSError(
                domain: "io.aerea.nexus.tunnel",
                code: Int(attachRc),
                userInfo: [NSLocalizedDescriptionKey: "nexus_host_tunnel_attach failed (\(attachRc))"]
            )
        }
        stateLock.lock()
        hostHandle = h
        stateLock.unlock()
        return nil
        #else
        return NSError(
            domain: "io.aerea.nexus.tunnel",
            code: 501,
            userInfo: [NSLocalizedDescriptionKey: "CNexusHostABI XCFramework is not linked"]
        )
        #endif
    }

    private func detachRustTunnel() {
        stateLock.lock()
        let h = hostHandle
        hostHandle = 0
        stateLock.unlock()
        guard h > 0 else { return }
        #if canImport(CNexusHostABI)
        _ = nexus_host_tunnel_detach(h)
        _ = nexus_host_shutdown(h)
        #endif
    }

    private func startInboundDrainLoop() {
        #if canImport(CNexusHostABI)
        let timer = DispatchSource.makeTimerSource(queue: tunnelQueue)
        timer.schedule(deadline: .now(), repeating: .milliseconds(5), leeway: .milliseconds(2))
        var scratch = [UInt8](repeating: 0, count: 65_536)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            self.stateLock.lock()
            let running = self.isRunning
            let h = self.hostHandle
            self.stateLock.unlock()
            guard running, h > 0 else { return }

            for _ in 0..<64 {
                var outLen: Int = 0
                var outAf: Int32 = 0
                let rc = scratch.withUnsafeMutableBufferPointer { buf -> Int32 in
                    guard let base = buf.baseAddress else { return -1 }
                    return nexus_host_tunnel_pop_inbound(h, base, buf.count, &outLen, &outAf)
                }
                if rc == 0 && outLen > 0 {
                    let pkt = Data(bytes: scratch, count: outLen)
                    self.injectInboundPacketFromRust(pkt, isIpv6: outAf == AF_INET6)
                } else {
                    break
                }
            }
        }
        inboundTimer = timer
        timer.resume()
        #endif
    }

    private func forwardTunPacketToRust(packet: Data, addressFamily: Int32) {
        stateLock.lock()
        let h = hostHandle
        stateLock.unlock()
        guard h > 0, !packet.isEmpty else { return }
        #if canImport(CNexusHostABI)
        packet.withUnsafeBytes { rawBuf in
            guard let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = nexus_host_tunnel_push_outbound(h, ptr, packet.count, addressFamily)
        }
        #else
        _ = addressFamily
        #endif
    }

    private func notifyRustNetworkTransition(transport: String) {
        stateLock.lock()
        let h = hostHandle
        stateLock.unlock()
        guard h > 0 else { return }
        #if canImport(CNexusHostABI)
        let bytes = Array(transport.utf8)
        bytes.withUnsafeBufferPointer { buf in
            _ = nexus_host_tunnel_notify_network_transition(h, buf.baseAddress, buf.count)
        }
        #endif
    }

    private static func parseConfig(
        from proto: NEVPNProtocol,
        options: [String: NSObject]?
    ) -> NexusOverlayRouteConfig? {
        if let raw = options?["nexus_overlay_json"] as? String,
           let data = raw.data(using: .utf8),
           let cfg = try? JSONDecoder().decode(NexusOverlayRouteConfig.self, from: data) {
            return cfg
        }
        if let providerProto = proto as? NETunnelProviderProtocol,
           let raw = providerProto.providerConfiguration?["nexus_overlay_json"] as? String,
           let data = raw.data(using: .utf8),
           let cfg = try? JSONDecoder().decode(NexusOverlayRouteConfig.self, from: data) {
            return cfg
        }
        return nil
    }
}
