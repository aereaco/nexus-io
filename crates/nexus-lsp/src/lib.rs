//! Unified Native Rust Language Server (LSP 3.17) for Aerea-Nexus.
//!
//! Single-binary, zero-runtime-overhead language intelligence (`nexus lsp`) supporting:
//! - **`nexus.toml`**: real TOML parser + `nexus.io/v1` manifest validation, hover docs & completions.
//! - **`.surql` (NexusDb SurrealQL)**: real `nexus_db::parser::parse_surql` diagnostics, keyword
//!   completions & hover docs.
//! - **`.html` (Nexus-UX)**: diagnostics, hover docs & completions for all 31 `data-*` directives,
//!   `:modifiers`, `$` sprites, `data-key` hygiene, and single-MutationObserver enforcement.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};

const DIRECTIVE_DOCS: &[(&str, &str)] = &[
    ("data-signal", "Declares local reactive state (`data-signal=\"{ count: 0 }\"`). Use `data-signal_global` for `#global` signals."),
    ("data-bind", "Two-way reactive binding for inputs, attributes, DOM properties, and Web Storage."),
    ("data-for", "Zero-allocation keyed list rendering (`item in items`). Pair with `data-key`."),
    ("data-key", "Stable identity key expression for `data-for` DOM reconciliation."),
    ("data-if", "Physical conditional rendering on `<template>` with deterministic teardown."),
    ("data-show", "Visual visibility toggle (`display: none`) preserving DOM state."),
    ("data-on", "Declarative event listener (`data-on-click:prevent=\"...\"`, shorthand `@event`)."),
    ("data-class", "Dynamic CSS class map or toggle (`data-class=\"{ active: isActive }\"`)."),
    ("data-style", "Dynamic inline style reconciliation (`data-style=\"{ color: fg }\"`)."),
    ("data-effect", "Automatic reactive effect bound to the element's ownership lifecycle."),
    ("data-computed", "Cached computed getter map (`data-computed=\"{ total: () => a + b }\"`)."),
    ("data-component", "Fetches, caches, and injects HTML component templates with scoped CSS/JS."),
    ("data-router", "SPA routing engine exposing `#router` navigation and tab management."),
    ("data-route", "Declaratively registers a route path and component mapping."),
    ("data-drag", "Zero-config drag-and-drop list reordering with FLIP animations."),
    ("data-teleport", "Moves a DOM subtree to another selector (`body`, `#modal`) or defines a drop zone."),
    ("data-theme", "Theme controller exposing `$theme`, `$switchTheme()`, and `$setTheme()`."),
    ("data-stylesheet", "Constructable stylesheet and Tailwind v4 JIT coordinator."),
    ("data-scrollbar", "GPU-accelerated overlay scrollbar directive."),
    ("data-flow", "Reactive node-graph viewport with pan/zoom and SVG edges."),
    ("data-markdown", "Zero-dependency Markdown rendering into Tailwind-styled HTML."),
    ("data-highlight", "CSS Custom Highlight API text search highlighting."),
    ("data-mask", "Real-time input formatter mask."),
    ("data-switcher", "State-cycling helper exposing `$switch()` and `$isActive()`."),
    ("data-raf", "60/120fps requestAnimationFrame loop injecting `$time` and `$delta`."),
    ("data-pwa", "Injects `$pwa` reactive signal for offline readiness and install prompts."),
    ("data-preserve", "Shields an element from DOM morph overwrites."),
    ("data-assert", "Runtime invariant assertion check."),
    ("data-build", "In-browser bundler target (`idb://...`)."),
    ("data-html", "Injects reactive HTML and binds child Nexus-UX directives."),
    ("data-import", "Declarative external script/stylesheet loader."),
    ("data-debug", "Verbose diagnostics and optional MCP auto-repair (`data-debug=\"{ mcp: '/mcp' }\"`)."),
];

const SPRITE_DOCS: &[(&str, &str)] = &[
    ("$el", "Current HTMLElement reference."),
    ("$dispatch", "Dispatches a bubbling CustomEvent (`$dispatch('saved', detail)`)."),
    ("$animate", "Web Animations API runner and FLIP layout transition coordinator."),
    ("$mcp", "Model Context Protocol sprite (`$mcp.ask`, `$mcp.read`, `$mcp.call`)."),
    ("$sql", "Declarative SurrealQL query sprite bound to NexusDb."),
    ("$gql", "Declarative GraphQL / ISO GQL query sprite bound to NexusDb."),
    ("$flow", "Reactive node-graph viewport controller."),
    ("$drag", "Pointer drag state and physics helper."),
    ("$sw", "Service Worker lifecycle and cache control sprite."),
];

const SURQL_KEYWORDS: &[(&str, &str)] = &[
    ("SELECT", "Query records, projections, graph traversals, or vector KNN matches from NexusDb."),
    ("CREATE", "Insert a new record into a NexusDb table (`CREATE user:alice SET ...`)."),
    ("UPSERT", "Insert or update a record atomically in NexusDb."),
    ("UPDATE", "Update matching records (`UPDATE table SET ... WHERE ...`)."),
    ("DELETE", "Delete matching records from NexusDb."),
    ("RELATE", "Create a native graph edge (`RELATE a->edge->b SET ...`)."),
    ("DEFINE", "Define TABLE, FIELD, INDEX, EVENT, ACCESS, API, FUNCTION, or SEQUENCE."),
    ("LIVE", "Subscribe to real-time change notifications (`LIVE SELECT * FROM ...`)."),
    ("SHOW", "Inspect changefeed history (`SHOW CHANGES FOR TABLE ...`)."),
    ("BEGIN", "Begin an ACID NexusDb transaction (`BEGIN TRANSACTION; ... COMMIT TRANSACTION;`)."),
    ("INFO", "Introspect namespaces, databases, tables, and indexes (`INFO FOR DB;`)."),
];

const MANIFEST_KEY_DOCS: &[(&str, &str)] = &[
    ("api_version", "Manifest schema version. Must be `\"nexus.io/v1\"`."),
    ("kind", "Declarative manifest kind: `\"Application\"`, `\"Node\"`, or `\"Cluster\"`."),
    ("metadata", "Application identity (`name`, `version`, optional `labels`)."),
    ("topology", "Deployment topology preset (`mode = \"monolith\" | \"modular\" | \"mesh\"`)."),
    ("runtime", "Optional Wasmtime virtual-memory & density tuning (`high_density`, `ultra_compact`, `standard`)."),
    ("defaults", "Default cell resource limits (`max_fuel`, `max_memory_bytes`, `deadline_ms`, etc.)."),
    ("gateway", "Zero-trust opt-in gateway configuration (`bind`, `services`, `web`, `proxy`)."),
    ("cells", "Portable WASM/container/VM execution cells keyed by cell ID with pinned `blake3:` or `oci://` digests."),
];

const VALID_MODIFIERS: &[&str] = &[
    "debounce", "delay", "document", "drag", "hold", "morph", "once", "outside", "prevent",
    "self", "stop", "throttle", "window", "zoom", "enter", "escape", "space", "up", "down",
    "left", "right", "tab", "delete", "ctrl", "alt", "shift", "meta",
];

#[derive(Debug, Default)]
pub struct NexusLspServer {
    docs: HashMap<String, (String, String)>, // uri -> (language_id, text)
    shutdown_requested: bool,
}

impl NexusLspServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Process a single LSP JSON-RPC message and return any outgoing responses/notifications.
    pub fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let method = msg["method"].as_str().unwrap_or("");
        let id = msg.get("id").cloned();
        let params = &msg["params"];

        match method {
            "initialize" => {
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,
                            "hoverProvider": true,
                            "completionProvider": {
                                "triggerCharacters": ["-", ":", "$", "#", "."]
                            }
                        },
                        "serverInfo": {
                            "name": "nexus-lsp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })]
            }
            "initialized" => Vec::new(),
            "shutdown" => {
                self.shutdown_requested = true;
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": null
                })]
            }
            "textDocument/didOpen" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("").to_string();
                let lang = params["textDocument"]["languageId"].as_str().unwrap_or("").to_string();
                let text = params["textDocument"]["text"].as_str().unwrap_or("").to_string();
                self.docs.insert(uri.clone(), (lang.clone(), text.clone()));
                vec![self.publish_diagnostics_msg(&uri, &lang, &text)]
            }
            "textDocument/didChange" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("").to_string();
                if let Some(new_text) = params["contentChanges"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|c| c["text"].as_str())
                {
                    let lang = self
                        .docs
                        .get(&uri)
                        .map(|(l, _)| l.clone())
                        .unwrap_or_default();
                    self.docs.insert(uri.clone(), (lang.clone(), new_text.to_string()));
                    return vec![self.publish_diagnostics_msg(&uri, &lang, new_text)];
                }
                Vec::new()
            }
            "textDocument/didClose" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                self.docs.remove(uri);
                vec![json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": { "uri": uri, "diagnostics": [] }
                })]
            }
            "textDocument/hover" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                let line = params["position"]["line"].as_u64().unwrap_or(0) as usize;
                let col = params["position"]["character"].as_u64().unwrap_or(0) as usize;
                let hover = self.compute_hover(uri, line, col);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": hover
                })]
            }
            "textDocument/completion" => {
                let uri = params["textDocument"]["uri"].as_str().unwrap_or("");
                let items = self.compute_completions(uri);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": { "isIncomplete": false, "items": items }
                })]
            }
            _ => {
                if let Some(req_id) = id {
                    vec![json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": null
                    })]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn publish_diagnostics_msg(&self, uri: &str, lang: &str, text: &str) -> Value {
        let diags = compute_diagnostics(uri, lang, text);
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diags
            }
        })
    }

    fn compute_hover(&self, uri: &str, line_idx: usize, col: usize) -> Value {
        let Some((lang, text)) = self.docs.get(uri) else {
            return Value::Null;
        };
        let Some(line) = text.lines().nth(line_idx) else {
            return Value::Null;
        };
        let token = extract_word_at(line, col);
        if token.is_empty() {
            return Value::Null;
        }

        if uri.ends_with("nexus.toml") || lang == "toml" {
            for (k, doc) in MANIFEST_KEY_DOCS {
                if token == *k {
                    return json!({ "contents": { "kind": "markdown", "value": format!("**`{}`** (nexus.toml)\n\n{}", k, doc) } });
                }
            }
        }
        if uri.ends_with(".surql") || lang == "surql" {
            let up = token.to_ascii_uppercase();
            for (kw, doc) in SURQL_KEYWORDS {
                if up == *kw {
                    return json!({ "contents": { "kind": "markdown", "value": format!("**`{}`** (NexusDb SurrealQL)\n\n{}", kw, doc) } });
                }
            }
        }
        if uri.ends_with(".html") || lang == "html" {
            for (dir, doc) in DIRECTIVE_DOCS {
                if token == *dir || token.starts_with(&format!("{}-", dir)) || token.starts_with(&format!("{}:", dir)) {
                    return json!({ "contents": { "kind": "markdown", "value": format!("**`{}`** (Nexus-UX Directive)\n\n{}", dir, doc) } });
                }
            }
            for (sp, doc) in SPRITE_DOCS {
                if token == *sp {
                    return json!({ "contents": { "kind": "markdown", "value": format!("**`{}`** (Nexus-UX Sprite)\n\n{}", sp, doc) } });
                }
            }
        }
        Value::Null
    }

    fn compute_completions(&self, uri: &str) -> Vec<Value> {
        let lang = self.docs.get(uri).map(|(l, _)| l.as_str()).unwrap_or("");
        if uri.ends_with("nexus.toml") || lang == "toml" {
            return MANIFEST_KEY_DOCS
                .iter()
                .map(|(k, d)| json!({ "label": k, "kind": 10, "detail": "nexus.toml", "documentation": d }))
                .collect();
        }
        if uri.ends_with(".surql") || lang == "surql" {
            return SURQL_KEYWORDS
                .iter()
                .map(|(k, d)| json!({ "label": k, "kind": 14, "detail": "SurrealQL", "documentation": d }))
                .collect();
        }
        if uri.ends_with(".html") || lang == "html" {
            let mut items: Vec<Value> = DIRECTIVE_DOCS
                .iter()
                .map(|(k, d)| json!({ "label": k, "kind": 10, "detail": "Nexus-UX directive", "documentation": d }))
                .collect();
            items.extend(
                SPRITE_DOCS
                    .iter()
                    .map(|(k, d)| json!({ "label": k, "kind": 6, "detail": "Nexus-UX sprite", "documentation": d })),
            );
            return items;
        }
        Vec::new()
    }

    /// Run LSP 3.17 stdio loop (`Content-Length` framed JSON-RPC).
    pub fn run_stdio(&mut self) -> Result<()> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();

        loop {
            let Some(msg) = read_lsp_message(&mut reader)? else {
                break;
            };
            if msg["method"].as_str() == Some("exit") {
                break;
            }
            let replies = self.handle_message(&msg);
            for reply in replies {
                write_lsp_message(&mut writer, &reply)?;
            }
        }
        Ok(())
    }
}

pub fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = header.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }
    let len = content_length.ok_or_else(|| anyhow!("Missing Content-Length header"))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let val: Value = serde_json::from_slice(&body)?;
    Ok(Some(val))
}

pub fn write_lsp_message<W: Write>(writer: &mut W, msg: &Value) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

fn diag(line: usize, start_col: usize, end_col: usize, severity: u8, message: impl Into<String>) -> Value {
    json!({
        "range": {
            "start": { "line": line, "character": start_col },
            "end": { "line": line, "character": end_col.max(start_col + 1) }
        },
        "severity": severity,
        "source": "nexus-lsp",
        "message": message.into()
    })
}

/// Real parser-backed diagnostics for `nexus.toml`, `.surql`, and Nexus-UX `.html`.
pub fn compute_diagnostics(uri: &str, lang: &str, text: &str) -> Vec<Value> {
    if uri.ends_with("nexus.toml") || lang == "toml" {
        return diagnose_nexus_toml(text);
    }
    if uri.ends_with(".surql") || lang == "surql" {
        return diagnose_surql(text);
    }
    if uri.ends_with(".html") || lang == "html" {
        return diagnose_nexus_ux_html(text);
    }
    Vec::new()
}

fn diagnose_nexus_toml(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let parsed: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            let line = e
                .span()
                .map(|s| text[..s.start.min(text.len())].matches('\n').count())
                .unwrap_or(0);
            out.push(diag(line, 0, 80, 1, format!("TOML syntax error: {}", e.message())));
            return out;
        }
    };
    let Some(tbl) = parsed.as_table() else {
        out.push(diag(0, 0, 1, 1, "nexus.toml root must be a table"));
        return out;
    };
    match tbl.get("api_version").and_then(|v| v.as_str()) {
        Some("nexus.io/v1") => {}
        Some(other) => out.push(diag(
            0,
            0,
            40,
            1,
            format!("Invalid api_version '{}' (expected \"nexus.io/v1\")", other),
        )),
        None => out.push(diag(0, 0, 1, 1, "Missing required field: api_version = \"nexus.io/v1\"")),
    }
    if tbl.get("kind").and_then(|v| v.as_str()).is_none() {
        out.push(diag(0, 0, 1, 1, "Missing required field: kind = \"Application\" | \"Node\" | \"Cluster\""));
    }
    if tbl.get("metadata").and_then(|v| v.as_table()).is_none() {
        out.push(diag(0, 0, 1, 1, "Missing required table: [metadata] (name, version)"));
    }
    if let Some(gw) = tbl.get("gateway").and_then(|v| v.as_table()) {
        if let Some(web) = gw.get("web").and_then(|v| v.as_table()) {
            if web.get("enabled").and_then(|v| v.as_bool()) == Some(true)
                && web.get("root").and_then(|v| v.as_str()).unwrap_or("").is_empty()
            {
                out.push(diag(0, 0, 40, 1, "gateway.web.enabled = true requires gateway.web.root"));
            }
        }
    }
    out
}

fn diagnose_surql(text: &str) -> Vec<Value> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    match nexus_db::parser::parse_surql(text) {
        Ok(_) => Vec::new(),
        Err(e) => vec![diag(0, 0, 80, 1, format!("NexusDb SurrealQL parse error: {}", e))],
    }
}

fn diagnose_nexus_ux_html(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        if let Some(col) = line.find("new MutationObserver") {
            out.push(diag(
                line_idx,
                col,
                col + 20,
                1,
                "Nexus-UX contract violation: secondary MutationObserver forbidden; use the engine observer graph.",
            ));
        }
        if let Some(col) = line.find("data-for=") {
            if !line.contains("data-key=") {
                out.push(diag(
                    line_idx,
                    col,
                    col + 9,
                    2,
                    "Pair data-for with data-key for zero-allocation keyed reconciliation.",
                ));
            }
        }
        let mut offset = 0usize;
        while let Some(rel) = line[offset..].find("data-") {
            let start = offset + rel;
            let rest = &line[start..];
            let len = rest
                .find(|c: char| c.is_whitespace() || c == '=' || c == '>' || c == '/')
                .unwrap_or(rest.len());
            let attr = &rest[..len];
            offset = start + len;
            if let Some((_, mods)) = attr.split_once(':') {
                for m in mods.split(':') {
                    let m_name = m.split('.').next().unwrap_or(m);
                    if !m_name.is_empty() && !VALID_MODIFIERS.contains(&m_name) {
                        out.push(diag(
                            line_idx,
                            start,
                            start + len,
                            2,
                            format!("Unknown Nexus-UX modifier ':{}' on '{}'", m_name, attr),
                        ));
                    }
                }
            }
        }
    }
    out
}

fn extract_word_at(line: &str, col: usize) -> String {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return String::new();
    }
    let idx = col.min(bytes.len().saturating_sub(1));
    let is_word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'$' | b'#' | b':');
    let mut start = idx;
    while start > 0 && is_word(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end < bytes.len() && is_word(bytes[end]) {
        end += 1;
    }
    line[start..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsp_validates_manifest_surql_and_nexus_ux_html_with_hover_and_completions() {
        let mut lsp = NexusLspServer::new();

        // 1. Initialize
        let init = lsp.handle_message(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));
        assert_eq!(init[0]["result"]["serverInfo"]["name"], "nexus-lsp");

        // 2. Valid & invalid nexus.toml diagnostics
        let bad_toml = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///workspace/nexus.toml",
                    "languageId": "toml",
                    "version": 1,
                    "text": "api_version = \"wrong/v0\"\n"
                }
            }
        }));
        assert!(!bad_toml[0]["params"]["diagnostics"].as_array().unwrap().is_empty());

        // 3. Real NexusDb SurrealQL parser diagnostics
        let good_surql = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///workspace/query.surql",
                    "languageId": "surql",
                    "version": 1,
                    "text": "SELECT * FROM users WHERE active = true;"
                }
            }
        }));
        assert!(good_surql[0]["params"]["diagnostics"].as_array().unwrap().is_empty());

        let bad_surql = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///workspace/bad.surql",
                    "languageId": "surql",
                    "version": 1,
                    "text": "SELECT FROM WHERE ;;;"
                }
            }
        }));
        assert!(!bad_surql[0]["params"]["diagnostics"].as_array().unwrap().is_empty());

        // 4. Nexus-UX HTML diagnostics + hover + completion
        let ux_open = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///workspace/index.html",
                    "languageId": "html",
                    "version": 1,
                    "text": "<div data-signal=\"{ count: 0 }\" data-on-click:bogus=\"count++\"></div>"
                }
            }
        }));
        assert_eq!(ux_open[0]["params"]["diagnostics"].as_array().unwrap().len(), 1);

        let hover = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": "file:///workspace/index.html" },
                "position": { "line": 0, "character": 8 }
            }
        }));
        assert!(hover[0]["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("data-signal"));

        let comp = lsp.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/completion",
            "params": { "textDocument": { "uri": "file:///workspace/index.html" } }
        }));
        assert!(comp[0]["result"]["items"].as_array().unwrap().len() >= 30);

        // 5. Stdio Content-Length framing round-trip
        let mut wire = Vec::new();
        write_lsp_message(&mut wire, &json!({"jsonrpc": "2.0", "id": 9, "method": "shutdown"})).unwrap();
        let mut cursor = BufReader::new(wire.as_slice());
        let parsed = read_lsp_message(&mut cursor).unwrap().unwrap();
        assert_eq!(parsed["id"], 9);
    }
}
