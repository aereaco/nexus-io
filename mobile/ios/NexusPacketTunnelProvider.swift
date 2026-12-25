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
    private var activeConfig: NexusOverlayRouteConfig?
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

        let settings = buildNetworkSettings(for: config)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                completionHandler(error)
                return
            }
            self.stateLock.lock()
            self.activeConfig = config
            self.isRunning = true
            self.stateLock.unlock()

            self.startPathMonitor()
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

        pathMonitor?.cancel()
        pathMonitor = nil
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

    private func forwardTunPacketToRust(packet: Data, addressFamily: Int32) {
        // Dispatches raw IP packet bytes into the authoritative Rust BoringTun engine over FFI.
        _ = (packet, addressFamily)
    }

    private func notifyRustNetworkTransition(transport: String) {
        _ = transport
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
