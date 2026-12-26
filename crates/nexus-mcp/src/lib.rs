//! Native Rust Model Context Protocol (MCP 2025-03-26) Server for Nexus-IO, NexusDb & Nexus-UX.
//!
//! Architecture & Security Invariants:
//! - **Zero external runtime dependencies**: compiled directly into `nexus` behind `ops-mcp`
//!   (excluded from `core`, embedded, and mobile builds).
//! - **Dual standards transports**:
//!   - `stdio` (`nexus mcp serve --stdio`): newline-delimited JSON-RPC 2.0 on stdin/stdout;
//!     never writes diagnostic logs to `stdout`.
//!   - Streamable HTTP + session-scoped SSE (`nexus mcp serve --http 127.0.0.1:8787`): serves
//!     `POST /mcp`, `GET /mcp`, and `DELETE /mcp` with proper HTTP/1.1 framing (`Content-Length`,
//!     `Transfer-Encoding: chunked`, header/body limits, read timeouts).
//! - **Security-first defaults**:
//!   - Read-only by default (`allow_mutations = false`), enforced via the real `nexus-db`
//!     SurrealQL parser across every statement in a query (zero prefix-blacklist bypasses).
//!   - Strict per-session `Mcp-Session-Id` isolation: JSON-RPC responses are NEVER broadcast
//!     globally over SSE; server-initiated notifications are delivered strictly to their session.
//!   - Strict `Origin` header validation on HTTP transport (blocks DNS-rebinding & CSRF).
//!   - Non-loopback HTTP binds fail closed unless `bearer_token` authentication is configured.
//!   - Bounded JSON payloads (`MAX_TOOL_OUTPUT_BYTES`) so tools never flood LLM context windows.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, RwLock};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const MAX_TOOL_OUTPUT_BYTES: usize = 128 * 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
pub const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);

static NEXT_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Backend bridge executed by `NexusMcpServer` for live daemon/mesh/NexusDb API calls.
/// Implemented by the `nexus` CLI using real signed Ed25519/PQ `/api/v1/*` requests.
pub trait McpDaemonBackend: Send + Sync {
    fn api_request<'a>(
        &'a self,
        method: &'a str,
        path_and_query: &'a str,
        body: Option<Value>,
    ) -> Pin<Box<dyn Future<Output = Result<(u16, Value)>> + Send + 'a>>;
}

/// Offline/local-only backend (for manifest validation, Nexus-UX diagnostics, and unit tests).
pub struct LocalOnlyMcpBackend;

impl McpDaemonBackend for LocalOnlyMcpBackend {
    fn api_request<'a>(
        &'a self,
        method: &'a str,
        path_and_query: &'a str,
        _body: Option<Value>,
    ) -> Pin<Box<dyn Future<Output = Result<(u16, Value)>> + Send + 'a>> {
        let msg = format!(
            "Live Nexus-IO daemon not configured for {} {} (pass --api and --operator-key)",
            method, path_and_query
        );
        Box::pin(async move { Err(anyhow!(msg)) })
    }
}

#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub allow_mutations: bool,
    pub allowed_origins: Vec<String>,
    /// Mandatory for non-loopback HTTP binds (validated in constant time via `Authorization: Bearer`).
    pub bearer_token: Option<String>,
    pub server_version: String,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            allow_mutations: false,
            allowed_origins: vec![
                "http://127.0.0.1".to_string(),
                "http://localhost".to_string(),
                "https://127.0.0.1".to_string(),
                "https://localhost".to_string(),
            ],
            bearer_token: None,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub input_schema: Value,
}

/// Canonical list of all Nexus-UX directives for zero-drift `ux_list_directives` & HTML validation.
pub const NEXUS_UX_ATTRIBUTES: &[&str] = &[
    "data-assert", "data-bind", "data-build", "data-class", "data-component", "data-computed",
    "data-debug", "data-drag", "data-effect", "data-flow", "data-for", "data-highlight",
    "data-html", "data-if", "data-import", "data-key", "data-markdown", "data-mask", "data-on",
    "data-preserve", "data-pwa", "data-raf", "data-route", "data-router", "data-scrollbar",
    "data-show", "data-signal", "data-style", "data-stylesheet", "data-switcher", "data-teleport",
    "data-theme",
];

pub const NEXUS_UX_MODIFIERS: &[&str] = &[
    "debounce", "delay", "document", "drag", "hold", "morph", "once", "outside", "prevent",
    "self", "stop", "throttle", "window", "zoom", "enter", "escape", "space", "up", "down",
    "left", "right", "tab", "delete", "ctrl", "alt", "shift", "meta",
];

pub const NEXUS_UX_SPRITES: &[&str] = &[
    "$el", "$", "$dispatch", "$animate", "$bgFetch", "$bgSync", "$drag", "$flow", "$gql",
    "$mask", "$mcp", "$periodicSync", "$predictive", "$push", "$sql", "$svg", "$sw",
];

pub struct NexusMcpServer {
    pub config: McpServerConfig,
    backend: Arc<dyn McpDaemonBackend>,
    /// Per-session notification channels keyed strictly by `Mcp-Session-Id`.
    /// Never receives global JSON-RPC tool responses from other callers!
    sessions: Arc<RwLock<HashMap<String, broadcast::Sender<String>>>>,
}

impl NexusMcpServer {
    pub fn new(config: McpServerConfig, backend: Arc<dyn McpDaemonBackend>) -> Self {
        Self {
            config,
            backend,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create an isolated MCP session and return its unique `Mcp-Session-Id`.
    pub async fn create_session(&self) -> String {
        let seq = NEXT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let digest = blake3::hash(format!("nexus-mcp-session-{}-{}", seq, now).as_bytes());
        let sid = format!("nxmcp_{}", &digest.to_hex()[..24]);
        let (tx, _) = broadcast::channel(64);
        self.sessions.write().await.insert(sid.clone(), tx);
        sid
    }

    /// Subscribe to server-initiated notifications strictly for `session_id`.
    pub async fn subscribe_session(&self, session_id: &str) -> Option<broadcast::Receiver<String>> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .map(|tx| tx.subscribe())
    }

    /// Close and clean up an MCP session.
    pub async fn close_session(&self, session_id: &str) -> bool {
        self.sessions.write().await.remove(session_id).is_some()
    }

    /// Publish a server-initiated JSON-RPC notification strictly to one `session_id`.
    pub async fn publish_session_notification(&self, session_id: &str, notification: &Value) -> bool {
        if let Some(tx) = self.sessions.read().await.get(session_id) {
            let _ = tx.send(notification.to_string());
            true
        } else {
            false
        }
    }

    pub fn tool_catalog() -> Vec<ToolDefinition> {
        vec![
            ToolDefinition {
                name: "mesh_status",
                description: "Inspect live Nexus-IO cluster quorum, OpenRaft leader, applied index, and connected nodes.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "cluster_members",
                description: "List active OpenRaft voters and non-voting learners in the cluster.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "overlay_status",
                description: "Inspect live PQ-WireGuard (X-Wing-768) overlay peers, direct/relay paths, and NAT state.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "node_capabilities",
                description: "Query the target node's signed hardware, compute, execution, and platform capabilities.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "db_status",
                description: "Inspect unified NexusDb WAL LSN, replication term, namespace shards, and engine health.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "db_query",
                description: "Execute a SurrealQL query against NexusDb (read-only statements verified by the real NexusDb parser by default; writes require --allow-mutations).",
                read_only: false,
                destructive: false,
                idempotent: false,
                input_schema: json!({
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string", "description": "SurrealQL query string." },
                        "ns": { "type": "string", "description": "Optional namespace (default: nexus)." },
                        "db": { "type": "string", "description": "Optional database (default: main)." }
                    }
                }),
            },
            ToolDefinition {
                name: "storage_list",
                description: "List content-addressed objects in a Nexus-IO CAS storage bucket.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "bucket": { "type": "string", "default": "default" },
                        "prefix": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "compute_pool",
                description: "Inspect aggregated CPU, RAM, and GPU compute pool telemetry across the mesh.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "cell_list",
                description: "List active deployed Cells (WASM, container, VM) across the cluster.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "cell_inspect",
                description: "Inspect a specific deployed Cell replica's status, placement, and resource usage.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "required": ["cell_id", "replica_id"],
                    "properties": {
                        "cell_id": { "type": "string" },
                        "replica_id": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "cell_terminate",
                description: "Terminate a deployed Cell replica and reclaim its host capacity (mutating).",
                read_only: false,
                destructive: true,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "required": ["cell_id", "replica_id"],
                    "properties": {
                        "cell_id": { "type": "string" },
                        "replica_id": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "plugin_list",
                description: "List installed signed portable WASM plugins and their trust/capability bindings.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "devices_list",
                description: "List physical peripherals and active consent-gated hardware leases across the mesh.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "keys_list",
                description: "Audit enrolled node, operator, and artifact-signer cryptographic keys in OpenRaft.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "economy_summary",
                description: "Inspect VPR/RLP/GCI economic kernel balances, epoch settlements, and disputes.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "manifest_validate",
                description: "Validate a declarative nexus.toml manifest string against the nexus.io/v1 schema.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "required": ["toml_content"],
                    "properties": {
                        "toml_content": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "ux_list_directives",
                description: "Return the authoritative registry of Nexus-UX HTML directives, modifiers, and $ sprites.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            },
            ToolDefinition {
                name: "ux_validate_html",
                description: "Lint a Nexus-UX HTML snippet for invalid data-* directives, unknown :modifiers, missing data-key on data-for, or MutationObserver contract violations.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "required": ["html"],
                    "properties": {
                        "html": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "ux_diagnose_error",
                description: "Analyze a Nexus-UX runtime error payload (from data-debug) and return structured remediation guidance.",
                read_only: true,
                destructive: false,
                idempotent: true,
                input_schema: json!({
                    "type": "object",
                    "required": ["message"],
                    "properties": {
                        "message": { "type": "string" },
                        "element": { "type": "string" },
                        "expression": { "type": "string" }
                    }
                }),
            },
        ]
    }

    /// Process a single MCP JSON-RPC 2.0 request and return an optional JSON-RPC response
    /// (`None` for notifications with no `id`).
    /// Responses belong strictly to the originating caller and are NEVER broadcast to SSE clients!
    pub async fn handle_rpc(&self, req: JsonRpcRequest) -> Option<Value> {
        let id = req.id.clone();
        if req.method.starts_with("notifications/") {
            return None;
        }
        let result = match req.method.as_str() {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "nexus-mcp",
                    "version": self.config.server_version
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let tools: Vec<Value> = Self::tool_catalog()
                    .into_iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            "annotations": {
                                "readOnlyHint": t.read_only,
                                "destructiveHint": t.destructive,
                                "idempotentHint": t.idempotent,
                                "openWorldHint": false
                            }
                        })
                    })
                    .collect();
                Ok(json!({ "tools": tools }))
            }
            "tools/call" => self.handle_tool_call(&req.params).await,
            "resources/list" => Ok(json!({
                "resources": [
                    {
                        "uri": "nexus://mesh/status",
                        "name": "Nexus-IO Live Mesh Status",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "nexus://db/status",
                        "name": "NexusDb Engine Status",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "nexus://ux/directives",
                        "name": "Nexus-UX Canonical Directives Registry",
                        "mimeType": "application/json"
                    }
                ]
            })),
            "resources/read" => self.handle_resource_read(&req.params).await,
            "prompts/list" => Ok(json!({
                "prompts": [
                    {
                        "name": "diagnose-mesh",
                        "description": "Diagnose OpenRaft quorum, PQ-WireGuard peers, and NexusDb replication health."
                    },
                    {
                        "name": "audit-nexus-ux",
                        "description": "Review a Nexus-UX HTML template for directive, ownership, and ZCZS best practices."
                    }
                ]
            })),
            "prompts/get" => {
                let name = req.params["name"].as_str().unwrap_or("");
                match name {
                    "diagnose-mesh" => Ok(json!({
                        "description": "Step-by-step mesh health diagnosis",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": "Call mesh_status, overlay_status, db_status, and compute_pool, then summarize quorum health, PQ-WireGuard direct/relay paths, WAL LSN parity, and any anomalies."
                            }
                        }]
                    })),
                    "audit-nexus-ux" => Ok(json!({
                        "description": "Nexus-UX HTML & architecture audit",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": "Call ux_validate_html on the target HTML file and verify all data-* directives, :modifiers, data-key bindings, and single-MutationObserver compliance."
                            }
                        }]
                    })),
                    _ => Err((-32602, format!("Unknown prompt '{}'", name))),
                }
            }
            "sampling/createMessage" => {
                let text = req.params["messages"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|m| m["content"]["text"].as_str())
                    .unwrap_or("");
                let diag = diagnose_ux_error_text(text, None, None);
                Ok(json!({
                    "role": "assistant",
                    "model": "nexus-mcp-diagnostic-v1",
                    "content": {
                        "type": "text",
                        "text": diag
                    }
                }))
            }
            other => Err((-32601, format!("Method not found: {}", other))),
        };

        let resp_id = id.unwrap_or(Value::Null);
        let response = match result {
            Ok(res) => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": res
            }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "error": { "code": code, "message": message }
            }),
        };
        Some(response)
    }

    async fn handle_tool_call(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let name = params["name"]
            .as_str()
            .ok_or_else(|| (-32602, "Missing tool 'name'".to_string()))?;
        let args = &params["arguments"];

        // Local zero-network tools first
        match name {
            "manifest_validate" => {
                let raw = args["toml_content"]
                    .as_str()
                    .ok_or_else(|| (-32602, "Missing 'toml_content'".to_string()))?;
                let report = validate_nexus_manifest_toml(raw);
                return Ok(tool_json_result(report, false));
            }
            "ux_list_directives" => {
                return Ok(tool_json_result(
                    json!({
                        "attributes": NEXUS_UX_ATTRIBUTES,
                        "modifiers": NEXUS_UX_MODIFIERS,
                        "sprites": NEXUS_UX_SPRITES
                    }),
                    false,
                ));
            }
            "ux_validate_html" => {
                let html = args["html"]
                    .as_str()
                    .ok_or_else(|| (-32602, "Missing 'html'".to_string()))?;
                let issues = validate_nexus_ux_html(html);
                return Ok(tool_json_result(
                    json!({ "valid": issues.is_empty(), "issues": issues }),
                    false,
                ));
            }
            "ux_diagnose_error" => {
                let msg = args["message"].as_str().unwrap_or("");
                let el = args["element"].as_str();
                let expr = args["expression"].as_str();
                let suggestion = diagnose_ux_error_text(msg, el, expr);
                return Ok(tool_json_result(json!({ "diagnosis": suggestion }), false));
            }
            _ => {}
        }

        // Strict mutation guard: fail closed unless `--allow-mutations` is explicitly enabled.
        // Uses the real `nexus-db` SurrealQL parser across ALL statements in `db_query` (zero
        // prefix-blacklist bypasses such as `SELECT 1; DELETE users;`).
        if !self.config.allow_mutations {
            match name {
                "cell_terminate" => {
                    return Ok(tool_json_result(
                        json!({
                            "error": "Mutation blocked by MCP read-only mode",
                            "hint": "Restart `nexus mcp serve` with `--allow-mutations` and an authorized operator key."
                        }),
                        true,
                    ));
                }
                "db_query" => {
                    let q = args["query"].as_str().unwrap_or("").trim();
                    if q.is_empty() {
                        return Err((-32602, "Missing non-empty 'query' argument".to_string()));
                    }
                    match nexus_db::NexusDb::is_mutating_surql(q) {
                        Ok(false) => {}
                        Ok(true) => {
                            return Ok(tool_json_result(
                                json!({
                                    "error": "Mutating SurrealQL statement blocked by MCP read-only mode",
                                    "hint": "Restart `nexus mcp serve` with `--allow-mutations` and an authorized operator key."
                                }),
                                true,
                            ));
                        }
                        Err(parse_err) => {
                            return Ok(tool_json_result(
                                json!({
                                    "error": format!("SurrealQL parse rejected in read-only mode (fail-closed): {}", parse_err)
                                }),
                                true,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }

        // Delegate to live signed Nexus-IO daemon backend (exact canonical daemon routes!)
        let backend_res = match name {
            "mesh_status" => self.backend.api_request("GET", "/api/v1/mesh/status", None).await,
            "cluster_members" => self.backend.api_request("GET", "/api/v1/cluster/members", None).await,
            "overlay_status" => self.backend.api_request("GET", "/api/v1/mesh/overlay", None).await,
            "node_capabilities" => self.backend.api_request("GET", "/api/v1/node/capabilities", None).await,
            "db_status" => self.backend.api_request("GET", "/api/v1/db/status", None).await,
            "db_query" => {
                let surql = args["query"].as_str().unwrap_or("");
                let ns = args["ns"].as_str().unwrap_or("nexus");
                let db = args["db"].as_str().unwrap_or("main");
                self.backend
                    .api_request(
                        "POST",
                        "/api/v1/db/query",
                        Some(json!({ "surql": surql, "ns": ns, "db": db })),
                    )
                    .await
            }
            "storage_list" => {
                let bucket = args["bucket"].as_str().unwrap_or("default").trim();
                if bucket.is_empty() || bucket.contains('/') || bucket.contains("..") {
                    return Err((-32602, "Invalid storage bucket name".to_string()));
                }
                let prefix = args["prefix"].as_str().unwrap_or("").trim();
                let path = if prefix.is_empty() {
                    format!("/api/v1/storage/{}", bucket)
                } else {
                    format!("/api/v1/storage/{}?prefix={}", bucket, url_encode_query(prefix))
                };
                self.backend.api_request("GET", &path, None).await
            }
            "compute_pool" => self.backend.api_request("GET", "/api/v1/compute/pool", None).await,
            "cell_list" => self.backend.api_request("GET", "/api/v1/cells", None).await,
            "cell_inspect" => {
                let cid = args["cell_id"].as_str().unwrap_or("");
                let rid = args["replica_id"].as_str().unwrap_or("");
                self.backend
                    .api_request("GET", &format!("/api/v1/cells/{}/{}", cid, rid), None)
                    .await
            }
            "cell_terminate" => {
                let cid = args["cell_id"].as_str().unwrap_or("");
                let rid = args["replica_id"].as_str().unwrap_or("");
                self.backend
                    .api_request("DELETE", &format!("/api/v1/cells/{}/{}", cid, rid), None)
                    .await
            }
            "plugin_list" => self.backend.api_request("GET", "/api/v1/plugins", None).await,
            "devices_list" => self.backend.api_request("GET", "/api/v1/devices", None).await,
            "keys_list" => self.backend.api_request("GET", "/api/v1/keys", None).await,
            "economy_summary" => self.backend.api_request("GET", "/api/v1/economy/summary", None).await,
            other => return Err((-32602, format!("Unknown tool '{}'", other))),
        };

        match backend_res {
            Ok((status, body)) => Ok(tool_json_result(
                json!({ "http_status": status, "data": body }),
                status >= 400,
            )),
            Err(e) => Ok(tool_json_result(json!({ "error": e.to_string() }), true)),
        }
    }

    async fn handle_resource_read(
        &self,
        params: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        let uri = params["uri"]
            .as_str()
            .ok_or_else(|| (-32602, "Missing resource 'uri'".to_string()))?;
        let text = match uri {
            "nexus://ux/directives" => serde_json::to_string_pretty(&json!({
                "attributes": NEXUS_UX_ATTRIBUTES,
                "modifiers": NEXUS_UX_MODIFIERS,
                "sprites": NEXUS_UX_SPRITES
            }))
            .unwrap_or_default(),
            "nexus://mesh/status" => match self.backend.api_request("GET", "/api/v1/mesh/status", None).await {
                Ok((_, v)) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                Err(e) => json!({ "error": e.to_string() }).to_string(),
            },
            "nexus://db/status" => match self.backend.api_request("GET", "/api/v1/db/status", None).await {
                Ok((_, v)) => serde_json::to_string_pretty(&v).unwrap_or_default(),
                Err(e) => json!({ "error": e.to_string() }).to_string(),
            },
            _ => return Err((-32602, format!("Unknown resource URI '{}'", uri))),
        };
        Ok(json!({
            "contents": [{
                "uri": uri,
                "mimeType": "application/json",
                "text": truncate_output(&text)
            }]
        }))
    }

    pub fn is_origin_allowed(&self, origin: Option<&str>) -> bool {
        let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        self.config.allowed_origins.iter().any(|allowed| {
            orig == allowed || orig.starts_with(&format!("{}:", allowed))
        })
    }

    fn is_bearer_authorized(&self, auth_header: Option<&str>) -> bool {
        let Some(expected) = self.config.bearer_token.as_deref().filter(|s| !s.is_empty()) else {
            return true;
        };
        let Some(provided) = auth_header
            .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
            .map(str::trim)
        else {
            return false;
        };
        constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }

    /// Run MCP 2025-03-26 JSON-RPC 2.0 over `stdin`/`stdout` (never writes logs to stdout!).
    pub async fn serve_stdio(self: Arc<Self>) -> Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();
        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => self.handle_rpc(req).await,
                Err(e) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                })),
            };
            if let Some(resp) = response {
                let out = format!("{}\n", resp);
                stdout.write_all(out.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }

    /// Validate HTTP bind security policy and start MCP Streamable HTTP (`POST /mcp`, `GET /mcp`,
    /// `DELETE /mcp`) server. Non-loopback binds FAIL CLOSED unless `config.bearer_token` is set!
    pub async fn serve_http(self: Arc<Self>, bind: SocketAddr) -> Result<()> {
        if !bind.ip().is_loopback()
            && self
                .config
                .bearer_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            anyhow::bail!(
                "Refusing unauthenticated MCP HTTP bind on non-loopback address '{}': configure bearer_token (--auth-token / NEXUS_MCP_TOKEN)",
                bind
            );
        }
        let listener = TcpListener::bind(bind).await?;
        self.serve_http_on_listener(listener).await
    }

    /// Serve MCP HTTP/SSE on a pre-bound `TcpListener` (enables deterministic ephemeral-port tests).
    pub async fn serve_http_on_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let local = listener.local_addr()?;
        if !local.ip().is_loopback()
            && self
                .config
                .bearer_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            anyhow::bail!(
                "Refusing unauthenticated MCP HTTP listener on non-loopback address '{}'",
                local
            );
        }
        eprintln!(
            "Nexus MCP HTTP/SSE server listening on http://{}/mcp (mutations={}, auth_required={})",
            local,
            self.config.allow_mutations,
            self.config.bearer_token.is_some()
        );
        loop {
            let (stream, _) = listener.accept().await?;
            let srv = self.clone();
            tokio::spawn(async move {
                let _ = handle_http_connection(srv, stream).await;
            });
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> std::result::Result<ParsedHttpRequest, (u16, &'static str)> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    // 1. Read until complete HTTP headers (`\r\n\r\n`) within bounded timeout & size cap.
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large"));
        }
        let n = match tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err((400, "Unexpected EOF before HTTP headers")),
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err((400, "Socket read error")),
            Err(_) => return Err((408, "Request Timeout")),
        };
        raw.extend_from_slice(&chunk[..n]);
    };

    let head_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| (400, "Invalid UTF-8 headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or((400, "Empty request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or((400, "Missing method"))?.to_string();
    let raw_target = parts.next().ok_or((400, "Missing path"))?;
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body_buf = raw.split_off(header_end + 4);
    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        decode_chunked_body(stream, &mut body_buf).await?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let content_len: usize = cl_raw
            .trim()
            .parse()
            .map_err(|_| (400, "Invalid Content-Length"))?;
        if content_len > MAX_HTTP_BODY_BYTES {
            return Err((413, "Payload Too Large"));
        }
        while body_buf.len() < content_len {
            let n = match tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err((400, "Unexpected EOF while reading body")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err((400, "Socket read error")),
                Err(_) => return Err((408, "Request Timeout")),
            };
            body_buf.extend_from_slice(&chunk[..n]);
            if body_buf.len() > MAX_HTTP_BODY_BYTES + 4096 {
                return Err((413, "Payload Too Large"));
            }
        }
        body_buf.truncate(content_len);
        body_buf
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn decode_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 1024 {
                return Err((400, "Malformed chunk size line"));
            }
            let n = match tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err((400, "Unexpected EOF in chunked body")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err((400, "Socket read error")),
                Err(_) => return Err((408, "Request Timeout")),
            };
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..crlf])
            .map_err(|_| (400, "Invalid chunk size UTF-8"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size =
            usize::from_str_radix(size_line, 16).map_err(|_| (400, "Invalid hex chunk size"))?;
        buf.drain(..crlf + 2);

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err((413, "Payload Too Large"));
        }
        while buf.len() < chunk_size + 2 {
            let n = match tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err((400, "Unexpected EOF in chunk data")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err((400, "Socket read error")),
                Err(_) => return Err((408, "Request Timeout")),
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..chunk_size]);
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err((400, "Missing CRLF after chunk payload"));
        }
        buf.drain(..chunk_size + 2);
    }

    Ok(out)
}

async fn write_simple_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    cors_origin: &str,
    session_id: Option<&str>,
    body: &str,
) {
    let sid_hdr = session_id
        .map(|s| format!("Mcp-Session-Id: {}\r\n", s))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{}Access-Control-Allow-Origin: {}\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nVary: Origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_line,
        sid_hdr,
        cors_origin,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn handle_http_connection(srv: Arc<NexusMcpServer>, mut stream: TcpStream) -> Result<()> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err((code, msg)) => {
            let status = format!("{} {}", code, msg);
            let body = json!({ "error": msg }).to_string();
            write_simple_http_response(&mut stream, &status, "http://127.0.0.1", None, &body).await;
            return Ok(());
        }
    };

    let origin = req.headers.get("origin").map(String::as_str);
    if !srv.is_origin_allowed(origin) {
        write_simple_http_response(
            &mut stream,
            "403 Forbidden",
            "http://127.0.0.1",
            None,
            r#"{"error":"Forbidden Origin header"}"#,
        )
        .await;
        return Ok(());
    }
    let cors_origin = origin.unwrap_or("http://127.0.0.1");

    if req.method == "OPTIONS" {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nVary: Origin\r\n\r\n",
            cors_origin
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if !srv.is_bearer_authorized(req.headers.get("authorization").map(String::as_str)) {
        write_simple_http_response(
            &mut stream,
            "401 Unauthorized",
            cors_origin,
            None,
            r#"{"error":"Missing or invalid Bearer token"}"#,
        )
        .await;
        return Ok(());
    }

    if req.path != "/mcp" {
        write_simple_http_response(
            &mut stream,
            "404 Not Found",
            cors_origin,
            None,
            r#"{"error":"Not Found"}"#,
        )
        .await;
        return Ok(());
    }

    match req.method.as_str() {
        "DELETE" => {
            let Some(sid) = req.headers.get("mcp-session-id").map(String::as_str) else {
                write_simple_http_response(
                    &mut stream,
                    "400 Bad Request",
                    cors_origin,
                    None,
                    r#"{"error":"Missing Mcp-Session-Id header"}"#,
                )
                .await;
                return Ok(());
            };
            let closed = srv.close_session(sid).await;
            let body = json!({ "ok": true, "session_closed": closed }).to_string();
            write_simple_http_response(&mut stream, "200 OK", cors_origin, None, &body).await;
        }
        "GET" => {
            // Session-scoped SSE notification stream: requires a valid `Mcp-Session-Id` created
            // by `initialize`, and NEVER receives another session's JSON-RPC tool responses!
            let Some(sid) = req.headers.get("mcp-session-id").map(String::as_str) else {
                write_simple_http_response(
                    &mut stream,
                    "400 Bad Request",
                    cors_origin,
                    None,
                    r#"{"error":"GET /mcp SSE stream requires Mcp-Session-Id header from initialize"}"#,
                )
                .await;
                return Ok(());
            };
            let Some(mut rx) = srv.subscribe_session(sid).await else {
                write_simple_http_response(
                    &mut stream,
                    "404 Not Found",
                    cors_origin,
                    None,
                    r#"{"error":"Unknown or expired Mcp-Session-Id"}"#,
                )
                .await;
                return Ok(());
            };
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nMcp-Session-Id: {}\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\n\r\n: connected\n\n",
                sid, cors_origin
            );
            if stream.write_all(headers.as_bytes()).await.is_err() {
                return Ok(());
            }
            let _ = stream.flush().await;
            loop {
                match rx.recv().await {
                    Ok(msg) => {
                        let frame = format!("data: {}\n\n", msg);
                        if stream.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
        "POST" => {
            let parsed = serde_json::from_slice::<JsonRpcRequest>(&req.body);
            match parsed {
                Ok(rpc_req) => {
                    let is_init = rpc_req.method == "initialize";
                    let existing_sid = req.headers.get("mcp-session-id").cloned();
                    let active_sid = if is_init {
                        Some(srv.create_session().await)
                    } else if let Some(ref sid) = existing_sid {
                        if srv.subscribe_session(sid).await.is_none() {
                            write_simple_http_response(
                                &mut stream,
                                "404 Not Found",
                                cors_origin,
                                None,
                                r#"{"error":"Unknown or expired Mcp-Session-Id"}"#,
                            )
                            .await;
                            return Ok(());
                        }
                        Some(sid.clone())
                    } else {
                        None
                    };

                    if let Some(reply) = srv.handle_rpc(rpc_req).await {
                        let payload = reply.to_string();
                        write_simple_http_response(
                            &mut stream,
                            "200 OK",
                            cors_origin,
                            active_sid.as_deref(),
                            &payload,
                        )
                        .await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 202 Accepted\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            cors_origin
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
                Err(e) => {
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                    })
                    .to_string();
                    write_simple_http_response(&mut stream, "200 OK", cors_origin, None, &reply)
                        .await;
                }
            }
        }
        _ => {
            write_simple_http_response(
                &mut stream,
                "405 Method Not Allowed",
                cors_origin,
                None,
                r#"{"error":"Method Not Allowed"}"#,
            )
            .await;
        }
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn truncate_output(s: &str) -> String {
    if s.len() <= MAX_TOOL_OUTPUT_BYTES {
        s.to_string()
    } else {
        format!("{}...\n[truncated at {} bytes]", &s[..MAX_TOOL_OUTPUT_BYTES], MAX_TOOL_OUTPUT_BYTES)
    }
}

fn tool_json_result(val: Value, is_error: bool) -> Value {
    let text = truncate_output(&serde_json::to_string_pretty(&val).unwrap_or_default());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": val,
        "isError": is_error
    })
}

/// Validate a `nexus.toml` manifest string against the authoritative `nexus.io/v1` rules.
pub fn validate_nexus_manifest_toml(raw: &str) -> Value {
    let mut errors: Vec<String> = Vec::new();
    let parsed: toml::Value = match toml::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "valid": false,
                "errors": [format!("TOML syntax error: {}", e)]
            });
        }
    };
    let Some(tbl) = parsed.as_table() else {
        return json!({ "valid": false, "errors": ["Root document must be a TOML table"] });
    };
    match tbl.get("api_version").and_then(|v| v.as_str()) {
        Some("nexus.io/v1") => {}
        Some(other) => errors.push(format!("Invalid api_version '{}' (expected 'nexus.io/v1')", other)),
        None => errors.push("Missing required field 'api_version = \"nexus.io/v1\"'".to_string()),
    }
    if tbl.get("kind").and_then(|v| v.as_str()).is_none() {
        errors.push("Missing required field 'kind' (expected 'Application', 'Node', or 'Cluster')".to_string());
    }
    match tbl.get("metadata").and_then(|v| v.as_table()) {
        Some(meta) => {
            if meta.get("name").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                errors.push("Missing required field 'metadata.name'".to_string());
            }
            if meta.get("version").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                errors.push("Missing required field 'metadata.version'".to_string());
            }
        }
        None => errors.push("Missing required section '[metadata]'".to_string()),
    }
    if let Some(gw) = tbl.get("gateway").and_then(|v| v.as_table()) {
        if let Some(web) = gw.get("web").and_then(|v| v.as_table()) {
            if web.get("enabled").and_then(|v| v.as_bool()) == Some(true)
                && web.get("root").and_then(|v| v.as_str()).unwrap_or("").is_empty()
            {
                errors.push("gateway.web.enabled = true requires an explicit gateway.web.root path".to_string());
            }
        }
    }
    if let Some(cells) = tbl.get("cells").and_then(|v| v.as_table()) {
        for (cid, spec) in cells {
            if let Some(st) = spec.as_table() {
                let art = st.get("artifact").and_then(|v| v.as_str()).unwrap_or("");
                if !(art.starts_with("blake3:") || art.starts_with("oci://")) {
                    errors.push(format!(
                        "cells.{}.artifact must be a pinned 'blake3:<hex>' or 'oci://...@sha256:<hex>' digest",
                        cid
                    ));
                }
            }
        }
    }
    let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
    json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "canonical_blake3": digest
    })
}

/// Lint a Nexus-UX HTML document for directive/modifier/contract issues.
pub fn validate_nexus_ux_html(html: &str) -> Vec<Value> {
    let mut issues = Vec::new();
    for (line_idx, line) in html.lines().enumerate() {
        let line_no = line_idx + 1;
        if line.contains("new MutationObserver") {
            issues.push(json!({
                "line": line_no,
                "severity": "error",
                "code": "NX-UX-001",
                "message": "Nexus-UX contract forbids secondary MutationObserver instances; register with the engine single-observer graph."
            }));
        }
        if line.contains("data-for=") && !line.contains("data-key=") {
            issues.push(json!({
                "line": line_no,
                "severity": "warning",
                "code": "NX-UX-002",
                "message": "data-for should be paired with data-key for zero-allocation keyed DOM reconciliation."
            }));
        }
        let mut rest = line;
        while let Some(pos) = rest.find("data-") {
            rest = &rest[pos..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '=' || c == '>' || c == '/')
                .unwrap_or(rest.len());
            let attr = &rest[..end];
            rest = &rest[end..];
            let (base_with_arg, mods_part) = attr.split_once(':').unwrap_or((attr, ""));
            let base = base_with_arg
                .split('_')
                .next()
                .unwrap_or(base_with_arg);
            let known = NEXUS_UX_ATTRIBUTES.iter().any(|&a| {
                base == a || base.starts_with(&format!("{}-", a))
            });
            if !known && (base.starts_with("data-sig") || base.starts_with("data-bnd") || base.starts_with("data-eff")) {
                issues.push(json!({
                    "line": line_no,
                    "severity": "error",
                    "code": "NX-UX-003",
                    "message": format!("Unknown Nexus-UX directive '{}' (did you mean data-signal / data-bind / data-effect?)", attr)
                }));
            }
            if !mods_part.is_empty() {
                for m in mods_part.split(':') {
                    let m_name = m.split('.').next().unwrap_or(m);
                    if !m_name.is_empty() && !NEXUS_UX_MODIFIERS.contains(&m_name) {
                        issues.push(json!({
                            "line": line_no,
                            "severity": "warning",
                            "code": "NX-UX-004",
                            "message": format!("Unknown Nexus-UX modifier ':{}' on '{}'", m_name, attr)
                        }));
                    }
                }
            }
        }
    }
    issues
}

fn diagnose_ux_error_text(msg: &str, element: Option<&str>, expr: Option<&str>) -> String {
    let lower = msg.to_ascii_lowercase();
    let hint = if lower.contains("not defined") || lower.contains("referenceerror") {
        "Declare the missing reactive variable inside an ancestor `data-signal=\"{ ... }\"` or reference a global signal with `#name`."
    } else if lower.contains("mutationobserver") {
        "Remove any secondary `MutationObserver`; Nexus-UX enforces a single engine-owned observer context."
    } else if lower.contains("csp") || lower.contains("unsafe-eval") {
        "Check gateway COOP/COEP and CSP headers in `nexus.toml`."
    } else {
        "Inspect the element's ancestor `data-signal` scope and verify expression syntax with `ux_validate_html`."
    };
    format!(
        "Nexus-UX Diagnostic: {}\nElement: {}\nExpression: {}\nRecommended Fix: {}",
        msg,
        element.unwrap_or("<unknown>"),
        expr.unwrap_or("<none>"),
        hint
    )
}

/// Generate a ready-to-use MCP configuration file for Antigravity, VS Code, Cursor, Claude, or Zed.
pub fn generate_editor_mcp_config(
    editor: &str,
    nexus_bin: &str,
    api_url: &str,
    allow_mutations: bool,
) -> Result<(String, Value)> {
    let mut args = vec!["mcp".to_string(), "serve".to_string(), "--stdio".to_string()];
    if allow_mutations {
        args.push("--allow-mutations".to_string());
    }
    let env = json!({ "NEXUS_API_URL": api_url });
    match editor.to_ascii_lowercase().as_str() {
        "vscode" => Ok((
            ".vscode/mcp.json".to_string(),
            json!({
                "servers": {
                    "nexus-io": {
                        "type": "stdio",
                        "command": nexus_bin,
                        "args": args,
                        "env": env
                    }
                }
            }),
        )),
        "cursor" => Ok((
            ".cursor/mcp.json".to_string(),
            json!({
                "mcpServers": {
                    "nexus-io": {
                        "command": nexus_bin,
                        "args": args,
                        "env": env
                    }
                }
            }),
        )),
        "antigravity" | "claude" => Ok((
            "mcp_config.json".to_string(),
            json!({
                "mcpServers": {
                    "nexus-io": {
                        "command": nexus_bin,
                        "args": args,
                        "env": env
                    }
                }
            }),
        )),
        "zed" => Ok((
            ".zed/settings.json".to_string(),
            json!({
                "context_servers": {
                    "nexus-io": {
                        "command": {
                            "path": nexus_bin,
                            "args": args,
                            "env": env
                        }
                    }
                }
            }),
        )),
        other => Err(anyhow!(
            "Unsupported editor '{}' (expected: antigravity, vscode, cursor, claude, zed)",
            other
        )),
    }
}

pub fn write_editor_mcp_config(
    editor: &str,
    nexus_bin: &str,
    api_url: &str,
    allow_mutations: bool,
    base_dir: &Path,
) -> Result<std::path::PathBuf> {
    let (rel_path, content) = generate_editor_mcp_config(editor, nexus_bin, api_url, allow_mutations)?;
    let full = base_dir.join(rel_path);
    if let Some(parent) = full.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&full, serde_json::to_string_pretty(&content)?)?;
    Ok(full)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_server_protocol_security_parser_guard_and_validators() {
        let srv = Arc::new(NexusMcpServer::new(
            McpServerConfig::default(),
            Arc::new(LocalOnlyMcpBackend),
        ));

        let init = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(1)),
                method: "initialize".into(),
                params: json!({}),
            })
            .await
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let tools = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(2)),
                method: "tools/list".into(),
                params: json!({}),
            })
            .await
            .unwrap();
        assert!(tools["result"]["tools"].as_array().unwrap().len() >= 18);

        // Read-only default blocks mutating tools AND multi-statement SQL injection!
        let blocked = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(3)),
                method: "tools/call".into(),
                params: json!({
                    "name": "cell_terminate",
                    "arguments": { "cell_id": "demo", "replica_id": "r0" }
                }),
            })
            .await
            .unwrap();
        assert_eq!(blocked["result"]["isError"], true);

        let sqli_blocked = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(4)),
                method: "tools/call".into(),
                params: json!({
                    "name": "db_query",
                    "arguments": { "query": "SELECT * FROM users; DELETE users;" }
                }),
            })
            .await
            .unwrap();
        assert_eq!(
            sqli_blocked["result"]["isError"], true,
            "Multi-statement SELECT; DELETE MUST be blocked in read-only mode"
        );
        assert!(sqli_blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("read-only mode"));

        // Non-loopback HTTP bind without bearer_token MUST fail closed!
        let non_lo_err = srv
            .clone()
            .serve_http("0.0.0.0:0".parse().unwrap())
            .await
            .expect_err("Non-loopback unauthenticated MCP bind must fail closed");
        assert!(non_lo_err.to_string().contains("non-loopback"));

        // Origin header validation
        assert!(srv.is_origin_allowed(None));
        assert!(srv.is_origin_allowed(Some("http://127.0.0.1:8443")));
        assert!(!srv.is_origin_allowed(Some("https://evil.example.com")));
    }

    #[tokio::test]
    async fn mcp_http_chunked_large_payload_auth_and_per_session_sse_isolation() {
        let mut cfg = McpServerConfig::default();
        cfg.bearer_token = Some("super-secret-mcp-token".to_string());
        let srv = Arc::new(NexusMcpServer::new(cfg, Arc::new(LocalOnlyMcpBackend)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(srv.clone().serve_http_on_listener(listener));
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 1. Unauthenticated POST MUST return 401
        let mut s0 = TcpStream::connect(addr).await.unwrap();
        let req0 = "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        s0.write_all(req0.as_bytes()).await.unwrap();
        let mut r0 = String::new();
        s0.read_to_string(&mut r0).await.unwrap();
        assert!(r0.starts_with("HTTP/1.1 401"), "Expected 401, got: {}", r0);

        // 2. Two independent sessions (A & B): initialize both and verify session A's tool
        //    response NEVER leaks into session B's SSE stream!
        let init_session = || async {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-mcp-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"), "init failed: {}", resp);
            resp.lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("mcp-session-id") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("Mcp-Session-Id header")
        };
        let sid_a = init_session().await;
        let sid_b = init_session().await;
        assert_ne!(sid_a, sid_b);

        // Subscribe SSE on session B
        let mut sse_b = TcpStream::connect(addr).await.unwrap();
        let sse_req = format!(
            "GET /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-mcp-token\r\nMcp-Session-Id: {}\r\n\r\n",
            sid_b
        );
        sse_b.write_all(sse_req.as_bytes()).await.unwrap();
        let mut hdr_buf = [0u8; 512];
        let n = sse_b.read(&mut hdr_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr_buf[..n]).contains("text/event-stream"));

        // Send a >70 KiB CHUNKED POST on session A (proves chunked decoding + >64KB framing!)
        let big_html = format!("<div data-signal=\"{{}}\">{}</div>", "x".repeat(72_000));
        let body_a = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "ux_validate_html",
                "arguments": { "html": big_html }
            }
        })
        .to_string();
        let mut s_a = TcpStream::connect(addr).await.unwrap();
        let head_a = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-mcp-token\r\nMcp-Session-Id: {}\r\nTransfer-Encoding: chunked\r\n\r\n",
            sid_a
        );
        s_a.write_all(head_a.as_bytes()).await.unwrap();
        // Send in 2 fragmented chunks
        let mid = body_a.len() / 2;
        let c1 = format!("{:x}\r\n{}\r\n", mid, &body_a[..mid]);
        let c2 = format!("{:x}\r\n{}\r\n0\r\n\r\n", body_a.len() - mid, &body_a[mid..]);
        s_a.write_all(c1.as_bytes()).await.unwrap();
        s_a.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        s_a.write_all(c2.as_bytes()).await.unwrap();
        s_a.flush().await.unwrap();

        let mut resp_a = String::new();
        s_a.read_to_string(&mut resp_a).await.unwrap();
        assert!(resp_a.starts_with("HTTP/1.1 200"), "chunked >70KB failed: {}", resp_a);
        assert!(resp_a.contains("\"valid\":true"));

        // Publish a notification strictly to session B and confirm ONLY session B's notification arrives
        // (ZERO leakage of session A's id=99 tool response!)
        assert!(
            srv.publish_session_notification(
                &sid_b,
                &json!({"jsonrpc":"2.0","method":"notifications/message","params":{"msg":"only-for-b"}})
            )
            .await
        );
        let mut sse_data = [0u8; 1024];
        let nb = tokio::time::timeout(Duration::from_secs(2), sse_b.read(&mut sse_data))
            .await
            .unwrap()
            .unwrap();
        let sse_text = String::from_utf8_lossy(&sse_data[..nb]);
        assert!(sse_text.contains("only-for-b"), "Expected session B notification, got: {}", sse_text);
        assert!(!sse_text.contains("\"id\":99"), "Session A response leaked into Session B SSE!");

        srv_task.abort();
    }
}
