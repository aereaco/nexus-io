//! Native Rust Model Context Protocol (MCP 2025-03-26) Server for Nexus-IO, NexusDb & Nexus-UX.
//!
//! Architecture & Security Invariants:
//! - **Zero external runtime dependencies**: compiled directly into `nexus` behind `ops-mcp`
//!   (excluded from `core`, embedded, and mobile builds).
//! - **Dual standards transports**:
//!   - `stdio` (`nexus mcp serve --stdio`): newline-delimited JSON-RPC 2.0 on stdin/stdout;
//!     never writes diagnostic logs to `stdout`.
//!   - Streamable HTTP + legacy SSE (`nexus mcp serve --http 127.0.0.1:8787`): serves `POST /mcp`
//!     and `GET /mcp` SSE streams (compatible with MCP 2025-03-26 clients AND Nexus-UX's built-in
//!     `MCPClient` / `$mcp` sprite / `data-debug="{ mcp: '...' }"`).
//! - **Security-first defaults**:
//!   - Read-only by default (`allow_mutations = false`); every tool declares standard MCP
//!     annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
//!   - Strict `Origin` header validation on HTTP transport (blocks DNS-rebinding & CSRF).
//!   - Bounded JSON payloads (`MAX_TOOL_OUTPUT_BYTES`) so tools never flood LLM context windows.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const MAX_TOOL_OUTPUT_BYTES: usize = 128 * 1024;

/// Backend bridge executed by `NexusMcpServer` for live daemon/mesh/NexusDb API calls.
/// Implemented by the `nexus` CLI using real signed Ed25519 `/api/v1/*` requests.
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
    sse_tx: broadcast::Sender<String>,
}

impl NexusMcpServer {
    pub fn new(config: McpServerConfig, backend: Arc<dyn McpDaemonBackend>) -> Self {
        let (sse_tx, _) = broadcast::channel(64);
        Self {
            config,
            backend,
            sse_tx,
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
                description: "Execute a SurrealQL query against NexusDb (read-only queries allowed by default; write statements require --allow-mutations).",
                read_only: false,
                destructive: false,
                idempotent: false,
                input_schema: json!({
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string", "description": "SurrealQL query string." },
                        "ns": { "type": "string", "description": "Optional namespace (default: nexus)." },
                        "db": { "type": "string", "description": "Optional database (default: system)." }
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
                // Supports Nexus-UX `data-debug="{ mcp: '...' }"` and `$mcp.ask(prompt)` clients.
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
        let _ = self.sse_tx.send(response.to_string());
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

        // Mutation guard: fail closed unless `--allow-mutations` is explicitly enabled.
        let is_mutating = match name {
            "cell_terminate" => true,
            "db_query" => {
                let q = args["query"].as_str().unwrap_or("").trim().to_ascii_uppercase();
                !(q.starts_with("SELECT") || q.starts_with("INFO") || q.starts_with("SHOW") || q.starts_with("RETURN"))
            }
            _ => false,
        };
        if is_mutating && !self.config.allow_mutations {
            return Ok(tool_json_result(
                json!({
                    "error": "Mutation blocked by MCP read-only mode",
                    "hint": "Restart `nexus mcp serve` with `--allow-mutations` and an authorized Ed25519 operator key."
                }),
                true,
            ));
        }

        // Delegate to live signed Nexus-IO daemon backend
        let backend_res = match name {
            "mesh_status" => self.backend.api_request("GET", "/api/v1/mesh/status", None).await,
            "cluster_members" => self.backend.api_request("GET", "/api/v1/cluster/members", None).await,
            "overlay_status" => self.backend.api_request("GET", "/api/v1/mesh/overlay/status", None).await,
            "node_capabilities" => self.backend.api_request("GET", "/api/v1/node/capabilities", None).await,
            "db_status" => self.backend.api_request("GET", "/api/v1/db/status", None).await,
            "db_query" => {
                let query = args["query"].as_str().unwrap_or("");
                let ns = args["ns"].as_str().unwrap_or("nexus");
                let db = args["db"].as_str().unwrap_or("system");
                self.backend
                    .api_request(
                        "POST",
                        "/api/v1/db/query",
                        Some(json!({ "query": query, "ns": ns, "db": db })),
                    )
                    .await
            }
            "storage_list" => {
                let bucket = args["bucket"].as_str().unwrap_or("default");
                let prefix = args["prefix"].as_str().unwrap_or("");
                let path = if prefix.is_empty() {
                    format!("/api/v1/storage/list?bucket={}", bucket)
                } else {
                    format!("/api/v1/storage/list?bucket={}&prefix={}", bucket, prefix)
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
            // Non-browser CLI / IDE HTTP clients omit Origin
            return true;
        };
        self.config.allowed_origins.iter().any(|allowed| {
            orig == allowed
                || orig.starts_with(&format!("{}:", allowed))
        })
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

    /// Run MCP Streamable HTTP (`POST /mcp`) + SSE (`GET /mcp`) server with strict `Origin` check.
    pub async fn serve_http(self: Arc<Self>, bind: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind).await?;
        eprintln!(
            "Nexus MCP HTTP/SSE server listening on http://{}/mcp (mutations={})",
            listener.local_addr()?,
            self.config.allow_mutations
        );
        loop {
            let (mut stream, _) = listener.accept().await?;
            let srv = self.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                let Ok(n) = stream.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let Some((head, body)) = raw.split_once("\r\n\r\n") else { return };
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("/");

                let mut origin: Option<String> = None;
                for hdr in lines {
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("origin") {
                            origin = Some(v.trim().to_string());
                        }
                    }
                }
                if !srv.is_origin_allowed(origin.as_deref()) {
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"error\":\"Forbidden Origin header\"}";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let cors_origin = origin.as_deref().unwrap_or("http://127.0.0.1");

                if method == "OPTIONS" {
                    let resp = format!(
                        "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Mcp-Session-Id\r\nVary: Origin\r\n\r\n",
                        cors_origin
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                if path != "/mcp" {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                if method == "GET" {
                    // SSE notification/response stream (works with browser `EventSource` in Nexus-UX!)
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\n\r\n: connected\n\n",
                        cors_origin
                    );
                    if stream.write_all(headers.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut rx = srv.sse_tx.subscribe();
                    while let Ok(msg) = rx.recv().await {
                        let frame = format!("data: {}\n\n", msg);
                        if stream.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    return;
                }

                if method == "POST" {
                    let reply = match serde_json::from_str::<JsonRpcRequest>(body.trim()) {
                        Ok(req) => srv.handle_rpc(req).await.unwrap_or_else(|| json!({"ok": true})),
                        Err(e) => json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                        }),
                    };
                    let payload = reply.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: nexus-mcp-v1\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\nContent-Length: {}\r\n\r\n{}",
                        cors_origin,
                        payload.len(),
                        payload
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    }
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
        // Inspect every `data-...=` attribute token on the line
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
            // Ignore non-Nexus custom data-* attributes only if they aren't misspelled Nexus prefixes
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
    async fn mcp_server_protocol_security_and_validators() {
        let srv = Arc::new(NexusMcpServer::new(
            McpServerConfig::default(),
            Arc::new(LocalOnlyMcpBackend),
        ));

        // 1. Initialize handshake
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

        // 2. Tools list exposes annotations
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

        // 3. Read-only default blocks mutating tools fail-closed!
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
        assert!(blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("read-only mode"));

        // 4. Local manifest & Nexus-UX HTML validators work with zero network
        let man_ok = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(4)),
                method: "tools/call".into(),
                params: json!({
                    "name": "manifest_validate",
                    "arguments": {
                        "toml_content": "api_version = \"nexus.io/v1\"\nkind = \"Application\"\n[metadata]\nname = \"demo\"\nversion = \"0.1.0\"\n"
                    }
                }),
            })
            .await
            .unwrap();
        assert_eq!(man_ok["result"]["structuredContent"]["valid"], true);

        let ux_lint = srv
            .handle_rpc(JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(5)),
                method: "tools/call".into(),
                params: json!({
                    "name": "ux_validate_html",
                    "arguments": {
                        "html": "<template data-for=\"x in items\"><div data-on-click:bogus=\"go()\"></div></template>"
                    }
                }),
            })
            .await
            .unwrap();
        assert_eq!(ux_lint["result"]["structuredContent"]["valid"], false);
        assert_eq!(
            ux_lint["result"]["structuredContent"]["issues"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // 5. Origin header validation blocks evil cross-site origins
        assert!(srv.is_origin_allowed(None));
        assert!(srv.is_origin_allowed(Some("http://127.0.0.1:8443")));
        assert!(!srv.is_origin_allowed(Some("https://evil.example.com")));
    }
}
