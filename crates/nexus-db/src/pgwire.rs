use anyhow::{anyhow, Result};
use std::collections::HashMap;

use crate::value::Value;
use crate::NexusDb;

/// Parsed PostgreSQL v3 startup packet (`SSLRequest` or normal `user`/`database` startup).
#[derive(Debug, Clone)]
pub enum StartupPacket {
    SslRequest,
    Startup {
        user: String,
        database: String,
        ns: String,
        params: HashMap<String, String>,
    },
}

/// Resolution result for a PostgreSQL v3 Extended Query `Execute ('E')` frame so a clustered
/// daemon can execute prepared statements with typed parameter bindings through sharded/replicated
/// `NexusDb` paths instead of falling back to local unreplicated execution or string interpolation.
#[derive(Debug, Clone)]
pub enum PgExecuteResolve {
    Ready {
        sql: String,
        bindings: Vec<(String, Value)>,
    },
    Error(String),
}

/// Pure-Rust PostgreSQL v3 Wire Protocol handler (`feature = "pgwire"`).
/// Supports:
/// - `SSLRequest` (`80877103`) rejection (`'N'`) for clean plaintext loopback negotiation
/// - Cleartext Password Authentication (`R` code `3` + `'p'` `PasswordMessage`) backed by `nexus-db` RBAC
/// - Proper length-prefixed TCP message framing (`extract_next_frame`)
/// - Simple Query (`'Q'`) and Terminate (`'X'`) frames
pub struct PgWireSession {
    db: NexusDb,
    pub ns: String,
    pub database: String,
    pub require_auth: bool,
    pub authenticated: bool,
    pub pending_user: Option<String>,
    prepared_stmts: HashMap<String, String>,
    portals: HashMap<String, (String, Vec<Option<String>>)>,
    #[cfg(feature = "auth")]
    pub auth: Option<crate::auth::AuthContext>,
}

impl PgWireSession {
    /// Embedded trusted session (no password prompt; for in-process tests).
    pub fn new(db: NexusDb, ns: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            db,
            ns: ns.into(),
            database: database.into(),
            require_auth: false,
            authenticated: true,
            pending_user: None,
            prepared_stmts: HashMap::new(),
            portals: HashMap::new(),
            #[cfg(feature = "auth")]
            auth: None,
        }
    }

    /// Networked session requiring `AuthenticationCleartextPassword` (`'p'`) before any `'Q'` query.
    pub fn new_authenticated(
        db: NexusDb,
        ns: impl Into<String>,
        database: impl Into<String>,
        user: impl Into<String>,
    ) -> Self {
        Self {
            db,
            ns: ns.into(),
            database: database.into(),
            require_auth: true,
            authenticated: false,
            pending_user: Some(user.into()),
            prepared_stmts: HashMap::new(),
            portals: HashMap::new(),
            #[cfg(feature = "auth")]
            auth: None,
        }
    }

    /// Parse a PG v3 startup packet (4-byte big-endian length + 4-byte protocol/SSL code + NUL-separated kv pairs).
    /// Returns `Ok(Some((consumed_bytes, StartupPacket)))` when a full startup packet is buffered, or `Ok(None)` if more bytes are needed.
    pub fn parse_startup_packet(buf: &[u8]) -> Result<Option<(usize, StartupPacket)>> {
        if buf.len() < 8 {
            return Ok(None);
        }
        let total_len = i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if total_len < 8 || total_len > 16_384 {
            return Err(anyhow!("Invalid PG startup packet length {}", total_len));
        }
        if buf.len() < total_len {
            return Ok(None);
        }
        let code = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if code == 80_877_103 {
            return Ok(Some((total_len, StartupPacket::SslRequest)));
        }
        let mut params = HashMap::new();
        let mut parts = buf[8..total_len].split(|&b| b == 0);
        while let Some(k) = parts.next() {
            if k.is_empty() {
                break;
            }
            if let Some(v) = parts.next() {
                params.insert(
                    String::from_utf8_lossy(k).to_string(),
                    String::from_utf8_lossy(v).to_string(),
                );
            }
        }
        let user = params
            .get("user")
            .cloned()
            .unwrap_or_else(|| "postgres".to_string());
        let database = params
            .get("database")
            .cloned()
            .unwrap_or_else(|| "system".to_string());
        let ns = params
            .get("ns")
            .cloned()
            .or_else(|| {
                params
                    .get("options")
                    .and_then(|o| o.strip_prefix("ns=").map(String::from))
            })
            .unwrap_or_else(|| "nexus".to_string());
        Ok(Some((
            total_len,
            StartupPacket::Startup {
                user,
                database,
                ns,
                params,
            },
        )))
    }

    /// Extract one complete length-prefixed PG v3 frontend message (`[tag: u8][len: i32 BE][body: len-4]`)
    /// from a streaming TCP buffer, properly handling fragmented or coalesced reads.
    pub fn extract_next_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
        if buf.len() < 5 {
            return Ok(None);
        }
        let len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if len < 4 || len > 16 * 1024 * 1024 {
            return Err(anyhow!("Invalid PG wire frame length {}", len));
        }
        let total = 1 + (len as usize);
        if buf.len() < total {
            return Ok(None);
        }
        let frame = buf.drain(..total).collect();
        Ok(Some(frame))
    }

    /// Encode initial handshake response:
    /// - If `require_auth` is true: sends `AuthenticationCleartextPassword` (`R` code `3`)
    /// - Otherwise: sends `AuthenticationOk` (`R` code `0`) + `ReadyForQuery` (`Z`)
    pub fn startup_response(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.require_auth && !self.authenticated {
            // AuthenticationCleartextPassword: 'R', len=8, code=3
            out.push(b'R');
            out.extend_from_slice(&8i32.to_be_bytes());
            out.extend_from_slice(&3i32.to_be_bytes());
            return out;
        }
        // AuthenticationOk: 'R', len=8, code=0
        out.push(b'R');
        out.extend_from_slice(&8i32.to_be_bytes());
        out.extend_from_slice(&0i32.to_be_bytes());
        write_startup_parameters(&mut out);
        write_ready_for_query(&mut out);
        out
    }

    /// Build a PG v3 Simple Query (`'Q'`) request frame (useful for clients & tests).
    pub fn encode_query_frame(sql: &str) -> Vec<u8> {
        let payload_len = (4 + sql.len() + 1) as i32;
        let mut buf = Vec::with_capacity(1 + payload_len as usize);
        buf.push(b'Q');
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(sql.as_bytes());
        buf.push(0);
        buf
    }

    /// Build a PG v3 PasswordMessage (`'p'`) frame (useful for clients & tests).
    pub fn encode_password_frame(password: &str) -> Vec<u8> {
        let payload_len = (4 + password.len() + 1) as i32;
        let mut buf = Vec::with_capacity(1 + payload_len as usize);
        buf.push(b'p');
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(password.as_bytes());
        buf.push(0);
        buf
    }

    /// Extract SQL from a Simple Query (`'Q'`) frame so a cluster daemon can route mutations
    /// through leader WAL replication before encoding the wire response.
    pub fn extract_simple_query_sql(frame: &[u8]) -> Option<String> {
        if frame.len() < 5 || frame[0] != b'Q' {
            return None;
        }
        let len = i32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        if frame.len() < 1 + len || len < 4 {
            return None;
        }
        let payload = &frame[5..1 + len];
        Some(
            String::from_utf8_lossy(payload.strip_suffix(&[0]).unwrap_or(payload))
                .trim()
                .to_string(),
        )
    }

    /// Encode query rows into PostgreSQL v3 `RowDescription + DataRow* + CommandComplete + ReadyForQuery`.
    pub fn encode_query_result_response(rows: &[Value]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_result_set(rows, &mut out);
        write_command_complete(&format!("SELECT {}", rows.len()), &mut out);
        write_ready_for_query(&mut out);
        out
    }

    /// Encode an error message into PostgreSQL v3 `ErrorResponse + ReadyForQuery`.
    pub fn encode_query_error_response(msg: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_error_response(msg, &mut out);
        write_ready_for_query(&mut out);
        out
    }

    /// Encode Extended Query `Execute ('E')` rows (`RowDescription + DataRow* + CommandComplete`)
    /// WITHOUT `ReadyForQuery` (in PG v3 extended protocol, `ReadyForQuery` is emitted on `Sync`).
    pub fn encode_extended_execute_result(rows: &[Value]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_result_set(rows, &mut out);
        write_command_complete(&format!("SELECT {}", rows.len()), &mut out);
        out
    }

    /// Encode an Extended Query error (`ErrorResponse` WITHOUT `ReadyForQuery`).
    pub fn encode_extended_error_response(msg: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_error_response(msg, &mut out);
        out
    }

    /// Resolve a PostgreSQL v3 Extended Query `Execute ('E')` frame into `(sql, typed_bindings)`
    /// without mutating session state or performing unsafe string interpolation.
    pub fn resolve_execute_frame(&self, frame: &[u8]) -> Option<PgExecuteResolve> {
        if frame.len() < 5 || frame[0] != b'E' {
            return None;
        }
        let len = i32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        if frame.len() < 1 + len || len < 4 {
            return Some(PgExecuteResolve::Error(
                "Malformed PostgreSQL Execute frame".to_string(),
            ));
        }
        if self.require_auth && !self.authenticated {
            return Some(PgExecuteResolve::Error(
                "authentication required before Execute".to_string(),
            ));
        }
        let payload = &frame[5..1 + len];
        let p_end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
        let portal_name = String::from_utf8_lossy(&payload[..p_end]).to_string();
        let Some((stmt_name, params)) = self.portals.get(&portal_name) else {
            return Some(PgExecuteResolve::Error(format!(
                "Portal '{}' does not exist",
                portal_name
            )));
        };
        let Some(raw_sql) = self.prepared_stmts.get(stmt_name) else {
            return Some(PgExecuteResolve::Error(format!(
                "Prepared statement '{}' does not exist",
                stmt_name
            )));
        };
        let bindings = build_pg_typed_bindings(params);
        Some(PgExecuteResolve::Ready {
            sql: raw_sql.clone(),
            bindings,
        })
    }

    /// Process a single PG v3 frontend message frame (`'p'` Password, `'Q'` Simple Query, or `'X'` Terminate).
    pub fn handle_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 5 {
            return Err(anyhow!("Truncated PostgreSQL wire frame"));
        }
        let msg_type = frame[0];
        let len = i32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        if frame.len() < 1 + len {
            return Err(anyhow!("Incomplete PostgreSQL wire frame payload"));
        }
        let payload = &frame[5..1 + len];

        let mut out = Vec::new();
        match msg_type {
            b'p' => {
                let password =
                    String::from_utf8_lossy(payload.strip_suffix(&[0]).unwrap_or(payload))
                        .to_string();
                let user = self.pending_user.clone().unwrap_or_default();
                #[cfg(feature = "auth")]
                {
                    match self.db.signin_user(&self.ns, &self.database, &user, &password) {
                        Ok((_jwt, ctx)) => {
                            self.auth = Some(ctx);
                            self.authenticated = true;
                            out.push(b'R');
                            out.extend_from_slice(&8i32.to_be_bytes());
                            out.extend_from_slice(&0i32.to_be_bytes());
                            write_startup_parameters(&mut out);
                            write_ready_for_query(&mut out);
                        }
                        Err(e) => {
                            write_error_response(&format!("password authentication failed: {}", e), &mut out);
                        }
                    }
                }
                #[cfg(not(feature = "auth"))]
                {
                    let _ = (user, password);
                    write_error_response("auth feature not compiled", &mut out);
                }
            }
            b'Q' => {
                if self.require_auth && !self.authenticated {
                    write_error_response("authentication required before executing queries", &mut out);
                    write_ready_for_query(&mut out);
                    return Ok(out);
                }
                let sql = String::from_utf8_lossy(payload.strip_suffix(&[0]).unwrap_or(payload))
                    .to_string();
                let exec = {
                    #[cfg(feature = "auth")]
                    if let Some(ref auth) = self.auth {
                        self.db.query_scoped_with_auth(
                            &self.ns,
                            &self.database,
                            &sql,
                            vec![],
                            auth.clone(),
                        )
                    } else {
                        self.db.query_scoped(&self.ns, &self.database, &sql, vec![])
                    }
                    #[cfg(not(feature = "auth"))]
                    {
                        self.db.query_scoped(&self.ns, &self.database, &sql, vec![])
                    }
                };
                match exec {
                    Ok(rows) => {
                        encode_result_set(&rows, &mut out);
                        write_command_complete(&format!("SELECT {}", rows.len()), &mut out);
                    }
                    Err(e) => {
                        write_error_response(&e.to_string(), &mut out);
                    }
                }
                write_ready_for_query(&mut out);
            }
            b'P' => {
                // Extended Query Protocol: Parse (`stmt\0 query\0 num_param_oids:i16 ...`)
                if self.require_auth && !self.authenticated {
                    write_error_response("authentication required before Parse", &mut out);
                    return Ok(out);
                }
                let mut parts = payload.splitn(3, |&b| b == 0);
                let stmt_name = String::from_utf8_lossy(parts.next().unwrap_or_default()).to_string();
                let query = String::from_utf8_lossy(parts.next().unwrap_or_default()).to_string();
                self.prepared_stmts.insert(stmt_name, query);
                write_msg(b'1', &[], &mut out); // ParseComplete
            }
            b'B' => {
                // Extended Query Protocol: Bind (`portal\0 stmt\0 fmt_cnt:i16 ... param_cnt:i16 ...`)
                if self.require_auth && !self.authenticated {
                    write_error_response("authentication required before Bind", &mut out);
                    return Ok(out);
                }
                let Some(p_end) = payload.iter().position(|&b| b == 0) else {
                    write_error_response("Malformed Bind frame (missing portal)", &mut out);
                    return Ok(out);
                };
                let portal = String::from_utf8_lossy(&payload[..p_end]).to_string();
                let rest = &payload[p_end + 1..];
                let Some(s_end) = rest.iter().position(|&b| b == 0) else {
                    write_error_response("Malformed Bind frame (missing statement)", &mut out);
                    return Ok(out);
                };
                let stmt = String::from_utf8_lossy(&rest[..s_end]).to_string();
                let mut pos = s_end + 1;
                let mut param_formats: Vec<i16> = Vec::new();
                if rest.len() >= pos + 2 {
                    let fmt_cnt = i16::from_be_bytes([rest[pos], rest[pos + 1]]);
                    if fmt_cnt < 0 {
                        write_error_response("Invalid negative parameter format count in Bind", &mut out);
                        return Ok(out);
                    }
                    pos += 2;
                    let fmt_cnt = fmt_cnt as usize;
                    if rest.len() < pos + fmt_cnt * 2 {
                        write_error_response("Truncated parameter format codes in Bind", &mut out);
                        return Ok(out);
                    }
                    for _ in 0..fmt_cnt {
                        let code = i16::from_be_bytes([rest[pos], rest[pos + 1]]);
                        if code != 0 {
                            write_error_response(
                                &format!(
                                    "Unsupported PostgreSQL binary parameter format code {}; text format (0) is required",
                                    code
                                ),
                                &mut out,
                            );
                            return Ok(out);
                        }
                        param_formats.push(code);
                        pos += 2;
                    }
                }
                let _ = param_formats;
                let mut params: Vec<Option<String>> = Vec::new();
                if rest.len() >= pos + 2 {
                    let param_cnt = i16::from_be_bytes([rest[pos], rest[pos + 1]]);
                    if param_cnt < 0 {
                        write_error_response("Invalid negative parameter count in Bind", &mut out);
                        return Ok(out);
                    }
                    let param_cnt = param_cnt as usize;
                    pos += 2;
                    for _ in 0..param_cnt {
                        if rest.len() < pos + 4 {
                            write_error_response("Truncated parameter length in Bind", &mut out);
                            return Ok(out);
                        }
                        let plen = i32::from_be_bytes([rest[pos], rest[pos + 1], rest[pos + 2], rest[pos + 3]]);
                        pos += 4;
                        if plen < 0 {
                            params.push(None);
                        } else {
                            let ulen = plen as usize;
                            if rest.len() < pos + ulen {
                                write_error_response("Truncated parameter payload in Bind", &mut out);
                                return Ok(out);
                            }
                            match std::str::from_utf8(&rest[pos..pos + ulen]) {
                                Ok(s) => params.push(Some(s.to_string())),
                                Err(_) => {
                                    write_error_response(
                                        "Invalid UTF-8 text parameter value in Bind",
                                        &mut out,
                                    );
                                    return Ok(out);
                                }
                            }
                            pos += ulen;
                        }
                    }
                }
                self.portals.insert(portal, (stmt, params));
                write_msg(b'2', &[], &mut out); // BindComplete
            }
            b'D' => {
                // Extended Query Protocol: Describe (`'S'|'P'` + `name\0`)
                let kind = payload.first().copied().unwrap_or(b'S');
                let name = payload
                    .get(1..)
                    .map(|s| String::from_utf8_lossy(s.strip_suffix(&[0]).unwrap_or(s)).to_string())
                    .unwrap_or_default();
                if kind == b'S' {
                    let q = self.prepared_stmts.get(&name).cloned().unwrap_or_default();
                    let pcount = count_pg_placeholders(&q);
                    let mut pd = Vec::with_capacity(2 + pcount * 4);
                    pd.extend_from_slice(&(pcount as i16).to_be_bytes());
                    for _ in 0..pcount {
                        pd.extend_from_slice(&25i32.to_be_bytes()); // TEXT OID
                    }
                    write_msg(b't', &pd, &mut out); // ParameterDescription
                }
                write_msg(b'n', &[], &mut out); // NoData (resolved dynamically on Execute)
            }
            b'E' => {
                // Extended Query Protocol: Execute (`portal\0 max_rows:i32`)
                match self.resolve_execute_frame(frame) {
                    Some(PgExecuteResolve::Ready { sql, bindings }) => {
                        match self.execute_scoped_sql_with_bindings(&sql, bindings) {
                            Ok(rows) => {
                                encode_result_set(&rows, &mut out);
                                write_command_complete(&format!("SELECT {}", rows.len()), &mut out);
                            }
                            Err(e) => {
                                write_error_response(&e.to_string(), &mut out);
                            }
                        }
                    }
                    Some(PgExecuteResolve::Error(msg)) => {
                        write_error_response(&msg, &mut out);
                    }
                    None => {
                        write_error_response("Malformed Execute frame", &mut out);
                    }
                }
            }
            b'C' => {
                // Close (`'S'|'P'` + `name\0`)
                let kind = payload.first().copied().unwrap_or(b'S');
                let name = payload
                    .get(1..)
                    .map(|s| String::from_utf8_lossy(s.strip_suffix(&[0]).unwrap_or(s)).to_string())
                    .unwrap_or_default();
                if kind == b'S' {
                    self.prepared_stmts.remove(&name);
                } else if kind == b'P' {
                    self.portals.remove(&name);
                }
                write_msg(b'3', &[], &mut out); // CloseComplete
            }
            b'H' => {
                // Flush: no-op
            }
            b'S' => {
                // Sync
                write_ready_for_query(&mut out);
            }
            b'X' => {
                // Terminate
            }
            other => {
                write_error_response(
                    &format!("Unsupported PG message type '{}'", other as char),
                    &mut out,
                );
                write_ready_for_query(&mut out);
            }
        }
        Ok(out)
    }
    fn execute_scoped_sql_with_bindings(
        &self,
        sql: &str,
        bindings: Vec<(String, Value)>,
    ) -> Result<Vec<Value>> {
        #[cfg(feature = "auth")]
        if let Some(ref auth) = self.auth {
            return self.db.query_scoped_with_auth(
                &self.ns,
                &self.database,
                sql,
                bindings,
                auth.clone(),
            );
        }
        self.db.query_scoped(&self.ns, &self.database, sql, bindings)
    }
}

/// Convert PG v3 text-format Bind parameters into native typed `NexusDb` `$1`, `$2`, ...
/// parameter bindings — ZERO string interpolation!
fn build_pg_typed_bindings(params: &[Option<String>]) -> Vec<(String, Value)> {
    params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let key = (i + 1).to_string();
            let val = match p {
                None => Value::Null,
                Some(s) => {
                    if let Ok(n) = s.parse::<i64>() {
                        Value::Int(n)
                    } else if let Ok(f) = s.parse::<f64>() {
                        if f.is_finite() {
                            Value::Float(f)
                        } else {
                            Value::String(s.clone())
                        }
                    } else if s == "true" {
                        Value::Bool(true)
                    } else if s == "false" {
                        Value::Bool(false)
                    } else {
                        Value::String(s.clone())
                    }
                }
            };
            (key, val)
        })
        .collect()
}

fn pg_oid_for_value(v: Option<&Value>) -> i32 {
    match v {
        Some(Value::Bool(_)) => 16,     // BOOL
        Some(Value::Int(_)) => 20,      // INT8
        Some(Value::Float(_)) => 701,   // FLOAT8
        Some(Value::Object(_)) | Some(Value::Array(_)) => 3802, // JSONB
        _ => 25,                        // TEXT
    }
}

fn count_pg_placeholders(sql: &str) -> usize {
    let bytes = sql.as_bytes();
    let mut max_idx = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            let mut n = 0usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                n = n * 10 + (bytes[j] - b'0') as usize;
                j += 1;
            }
            if j > i + 1 && n > max_idx {
                max_idx = n;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    max_idx
}

fn write_startup_parameters(out: &mut Vec<u8>) {
    for (k, v) in [
        ("server_version", "16.0 (NexusDb)"),
        ("client_encoding", "UTF8"),
        ("server_encoding", "UTF8"),
        ("DateStyle", "ISO, MDY"),
        ("standard_conforming_strings", "on"),
    ] {
        let mut body = Vec::with_capacity(k.len() + v.len() + 2);
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
        write_msg(b'S', &body, out);
    }
    // BackendKeyData ('K'): pid + secret_key
    let mut bkd = Vec::with_capacity(8);
    bkd.extend_from_slice(&1i32.to_be_bytes());
    bkd.extend_from_slice(&0x4e58_4442i32.to_be_bytes());
    write_msg(b'K', &bkd, out);
}

fn encode_result_set(rows: &[Value], out: &mut Vec<u8>) {
    let cols: Vec<String> = match rows.first() {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(_) => vec!["value".to_string()],
        None => Vec::new(),
    };

    if cols.is_empty() {
        return;
    }

    // RowDescription ('T') with real PG column OIDs inferred from row values
    let mut desc = Vec::new();
    desc.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for col in &cols {
        let sample = rows.first().and_then(|r| match r {
            Value::Object(map) => map.get(col),
            other => Some(other),
        });
        let oid = pg_oid_for_value(sample);
        desc.extend_from_slice(col.as_bytes());
        desc.push(0);
        desc.extend_from_slice(&0i32.to_be_bytes()); // table OID
        desc.extend_from_slice(&0i16.to_be_bytes()); // attr num
        desc.extend_from_slice(&oid.to_be_bytes());
        desc.extend_from_slice(&(-1i16).to_be_bytes()); // typelen
        desc.extend_from_slice(&(-1i32).to_be_bytes()); // typemod
        desc.extend_from_slice(&0i16.to_be_bytes()); // text format
    }
    write_msg(b'T', &desc, out);

    // DataRow ('D')
    for row in rows {
        let mut rbuf = Vec::new();
        rbuf.extend_from_slice(&(cols.len() as i16).to_be_bytes());
        match row {
            Value::Object(map) => {
                for col in &cols {
                    match map.get(col) {
                        Some(Value::Null) | Some(Value::None) | None => {
                            rbuf.extend_from_slice(&(-1i32).to_be_bytes());
                        }
                        Some(v) => {
                            let s = v.display_compact();
                            rbuf.extend_from_slice(&(s.len() as i32).to_be_bytes());
                            rbuf.extend_from_slice(s.as_bytes());
                        }
                    }
                }
            }
            scalar => {
                let s = scalar.display_compact();
                rbuf.extend_from_slice(&(s.len() as i32).to_be_bytes());
                rbuf.extend_from_slice(s.as_bytes());
            }
        }
        write_msg(b'D', &rbuf, out);
    }
}

fn write_command_complete(tag: &str, out: &mut Vec<u8>) {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    write_msg(b'C', &body, out);
}

fn write_error_response(msg: &str, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'M');
    body.extend_from_slice(msg.as_bytes());
    body.push(0);
    body.push(0);
    write_msg(b'E', &body, out);
}

fn write_ready_for_query(out: &mut Vec<u8>) {
    write_msg(b'Z', &[b'I'], out);
}

fn write_msg(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    out.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
    out.extend_from_slice(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_msg(tag, body, &mut out);
        out
    }

    #[test]
    fn pgwire_extended_query_protocol_and_typed_oids() {
        let db = NexusDb::open_mem();
        let mut sess = PgWireSession::new(db, "ns_pg", "db_pg");
        let startup = sess.startup_response();
        assert!(startup.contains(&b'S')); // ParameterStatus
        assert!(startup.contains(&b'K')); // BackendKeyData
        assert!(startup.contains(&b'Z')); // ReadyForQuery

        // Seed record via Simple Query
        let q = PgWireSession::encode_query_frame("CREATE item:1 SET name = 'alpha', qty = 42, active = true;");
        let r = sess.handle_frame(&q).unwrap();
        assert!(r.contains(&b'C'));

        // Extended Query: Parse -> Bind ($1 = 42) -> Describe -> Execute -> Sync -> Close
        let mut parse_body = Vec::new();
        parse_body.extend_from_slice(b"s1\0");
        parse_body.extend_from_slice(b"SELECT name, qty, active FROM item WHERE qty = $1;\0");
        parse_body.extend_from_slice(&0i16.to_be_bytes());
        let p_resp = sess.handle_frame(&frame(b'P', &parse_body)).unwrap();
        assert_eq!(p_resp[0], b'1'); // ParseComplete

        let mut bind_body = Vec::new();
        bind_body.extend_from_slice(b"p1\0"); // portal
        bind_body.extend_from_slice(b"s1\0"); // stmt
        bind_body.extend_from_slice(&0i16.to_be_bytes()); // 0 param formats
        bind_body.extend_from_slice(&1i16.to_be_bytes()); // 1 param
        bind_body.extend_from_slice(&2i32.to_be_bytes()); // len "42"
        bind_body.extend_from_slice(b"42");
        bind_body.extend_from_slice(&0i16.to_be_bytes()); // 0 result formats
        let b_resp = sess.handle_frame(&frame(b'B', &bind_body)).unwrap();
        assert_eq!(b_resp[0], b'2'); // BindComplete

        let d_resp = sess.handle_frame(&frame(b'D', b"Ss1\0")).unwrap();
        assert_eq!(d_resp[0], b't'); // ParameterDescription

        let mut exec_body = Vec::new();
        exec_body.extend_from_slice(b"p1\0");
        exec_body.extend_from_slice(&0i32.to_be_bytes());
        let e_resp = sess.handle_frame(&frame(b'E', &exec_body)).unwrap();
        assert!(e_resp.contains(&b'T')); // RowDescription
        assert!(e_resp.contains(&b'D')); // DataRow
        assert!(String::from_utf8_lossy(&e_resp).contains("alpha"));

        let s_resp = sess.handle_frame(&frame(b'S', &[])).unwrap();
        assert_eq!(s_resp[0], b'Z'); // ReadyForQuery

        let c_resp = sess.handle_frame(&frame(b'C', b"Ss1\0")).unwrap();
        assert_eq!(c_resp[0], b'3'); // CloseComplete
    }
}
