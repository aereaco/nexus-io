/*
 * Nexus-IO Narrow Versioned Binary Host Integration ABI (v1)
 *
 * One authoritative Rust runtime across Windows, macOS, Linux, Android, iOS, and Embedded.
 * Thin native host shells (Android JNI / iOS Swift / Desktop) link against this header.
 */

#ifndef NEXUS_HOST_ABI_H
#define NEXUS_HOST_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NEXUS_HOST_ABI_VERSION 1

/* Binary frame magic: 'N','X','H','B' */
#define NEXUS_HOST_FLAG_BINARY (1u << 0)
#define NEXUS_HOST_FLAG_JSON   (1u << 1)

/* HostOpCode */
#define NEXUS_HOST_OP_PING                          1
#define NEXUS_HOST_OP_PLATFORM_CAPABILITIES         2
#define NEXUS_HOST_OP_PRESENT_NATIVE_UI             3
#define NEXUS_HOST_OP_INVOKE_OS_CAPABILITY          4
#define NEXUS_HOST_OP_COMMIT_UI_OPS                 5
#define NEXUS_HOST_OP_LIST_PERIPHERALS              6
#define NEXUS_HOST_OP_CHECK_CONSENT                 7
#define NEXUS_HOST_OP_AUTHORIZED_DB_QUERY           8
#define NEXUS_HOST_OP_NOTIFY_LIFECYCLE              9
#define NEXUS_HOST_OP_POLL_EVENTS                   10
#define NEXUS_HOST_OP_VAULT_GENERATE_KEYS           11
#define NEXUS_HOST_OP_VAULT_SEAL                    12
#define NEXUS_HOST_OP_VAULT_OPEN                    13
#define NEXUS_HOST_OP_MESH_LIST_DEVICES             14
#define NEXUS_HOST_OP_MESH_ACQUIRE_PERIPHERAL_LEASE 15
#define NEXUS_HOST_OP_MESH_RELEASE_PERIPHERAL_LEASE 16
#define NEXUS_HOST_OP_MESH_SEND_DEVICE_FRAME        17
#define NEXUS_HOST_OP_MESH_RECV_DEVICE_FRAME        18
/* Optional capability-negotiated overlay opcode (advertised in Ping/PlatformCapabilities
 * `abi_capabilities` as `"nxhb.v1.mesh_overlay"` when compiled with `net-vpn`; preserves
 * 100% backward compatibility with the 24-byte NXHB v1 frame header). */
#define NEXUS_HOST_OP_MESH_OVERLAY_STATUS           19

/* AppLifecycleState */
#define NEXUS_LIFECYCLE_LAUNCHING   0
#define NEXUS_LIFECYCLE_FOREGROUND  1
#define NEXUS_LIFECYCLE_BACKGROUND  2
#define NEXUS_LIFECYCLE_SUSPENDED   3
#define NEXUS_LIFECYCLE_TERMINATING 4

/* TargetPlatform */
#define NEXUS_PLATFORM_WINDOWS        0
#define NEXUS_PLATFORM_MACOS          1
#define NEXUS_PLATFORM_LINUX          2
#define NEXUS_PLATFORM_ANDROID        3
#define NEXUS_PLATFORM_IOS            4
#define NEXUS_PLATFORM_EMBEDDED_LINUX 5

typedef struct NexusHostFrameHeader {
    uint8_t  magic[4];
    uint16_t abi_version;
    uint16_t opcode;
    uint32_t status;
    uint32_t req_id;
    uint32_t payload_len;
    uint32_t flags;
} NexusHostFrameHeader;

typedef int32_t (*NexusHostAdapterInvokeFn)(
    void*          user_data,
    const uint8_t* op_ptr,
    size_t         op_len,
    const uint8_t* payload_ptr,
    size_t         payload_len,
    uint8_t**      out_ptr,
    size_t*        out_len
);

typedef uint32_t (*NexusHostAdapterCheckConsentFn)(
    void*          user_data,
    const uint8_t* cap_ptr,
    size_t         cap_len
);

typedef uint32_t (*NexusHostAdapterRequestConsentFn)(
    void*          user_data,
    const uint8_t* cap_ptr,
    size_t         cap_len,
    const uint8_t* reason_ptr,
    size_t         reason_len
);

typedef void (*NexusHostAdapterFreeFn)(
    void*    user_data,
    uint8_t* ptr,
    size_t   len
);

typedef struct NexusPlatformAdapterVTable {
    uint16_t                         abi_version;
    uint16_t                         target_platform;
    const uint8_t*                   adapter_name_ptr;
    size_t                           adapter_name_len;
    void*                            user_data;
    NexusHostAdapterInvokeFn         invoke_native;
    NexusHostAdapterCheckConsentFn   check_consent;
    NexusHostAdapterRequestConsentFn request_consent;
    NexusHostAdapterFreeFn           free_result;
} NexusPlatformAdapterVTable;

uint32_t nexus_host_abi_version(void);
int64_t  nexus_host_init(const uint8_t* config_ptr, size_t config_len);
int32_t  nexus_host_register_adapter(uint64_t host_handle, NexusPlatformAdapterVTable vtable);
int32_t  nexus_host_notify_lifecycle(uint64_t host_handle, uint32_t state);
int32_t  nexus_host_dispatch_binary(
    uint64_t       host_handle,
    const uint8_t* req_ptr,
    size_t         req_len,
    uint8_t**      out_ptr,
    size_t*        out_len
);
void     nexus_host_free_buffer(uint8_t* ptr, size_t len);
int32_t  nexus_host_shutdown(uint64_t host_handle);

/*
 * IO-D4: Capability-negotiated iOS/Mobile Packet Tunnel C-ABI extension
 * (advertised in Ping/PlatformCapabilities `abi_capabilities` as `"nxhb.v1.ios_packet_tunnel"`).
 * Preserves 100% backward compatibility with existing NXHB v1 callers.
 */
int32_t nexus_host_tunnel_attach(
    uint64_t       host_handle,
    const uint8_t* config_ptr,
    size_t         config_len
);
int32_t nexus_host_tunnel_push_outbound(
    uint64_t       host_handle,
    const uint8_t* pkt_ptr,
    size_t         pkt_len,
    int32_t        address_family
);
/* Returns 0 when a decrypted inbound packet was copied into out_buf (*out_len, *out_af set),
 * 1 when no inbound packet is currently queued, or a negative HostAbiStatus code on error. */
int32_t nexus_host_tunnel_pop_inbound(
    uint64_t host_handle,
    uint8_t* out_buf,
    size_t   out_cap,
    size_t*  out_len,
    int32_t* out_af
);
int32_t nexus_host_tunnel_notify_network_transition(
    uint64_t       host_handle,
    const uint8_t* transport_ptr,
    size_t         transport_len
);
int32_t nexus_host_tunnel_detach(uint64_t host_handle);

#ifdef __cplusplus
}
#endif

#endif /* NEXUS_HOST_ABI_H */
