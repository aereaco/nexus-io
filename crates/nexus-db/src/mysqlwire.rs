//! Pure-Rust MySQL v10 Wire Protocol handler (`feature = "mysqlwire"`).
//!
//! Supports:
//! - Initial `HandshakeV10` server greeting (`mysql_clear_password` / `mysql_native_password`)
//! - `HandshakeResponse41` client authentication backed by `nexus-db` RBAC (`signin_user`)
//! - Streaming 4-byte MySQL TCP packet framing (`[len: u24 LE][seq: u8][payload]`)
//! - `COM_QUIT (0x01)`, `COM_INIT_DB (0x02)`, `COM_QUERY (0x03)`, `COM_PING (0x0e)`
//! - Standard MySQL `OK`, `ERR`, `EOF`, `ColumnDefinition41`, and `ProtocolText::ResultsetRow` packets

use anyhow::{anyhow, Result};
use std::collections::HashMap;

use crate::value::Value;
use crate::NexusDb;

const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;

/// Resolution result for a MySQL v10 `COM_STMT_EXECUTE (0x17)` packet so a clustered daemon
/// can execute prepared statements with typed parameter bindings through sharded/replicated
/// `NexusDb` paths instead of falling back to local unreplicated execution or string interpolation.
#[derive(Debug, Clone)]
pub enum MySqlStmtExecuteResolve {
    Ready {
        sql: String,
        bindings: Vec<(String, Value)>,
    },
    Error {
        code: u16,
        sql_state: &'static str,
        msg: String,
    },
}

/// Stateful MySQL v10 wire-protocol session backed by `NexusDb` with RBAC enforcement.
pub struct MySqlWireSession {
    db: NexusDb,
    pub ns: String,
    pub database: String,
    pub connection_id: u32,
    pub require_auth: bool,
    pub authenticated: bool,
    prepared_stmts: HashMap<u32, (String, usize)>,
    next_stmt_id: u32,
    #[cfg(feature = "auth")]
    pub auth: Option<crate::auth::AuthContext>,
}

impl MySqlWireSession {
    /// Trusted in-process session (for embedded tests).
    pub fn new(db: NexusDb, ns: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            db,
            ns: ns.into(),
            database: database.into(),
            connection_id: 1,
            require_auth: false,
            authenticated: true,
            prepared_stmts: HashMap::new(),
            next_stmt_id: 1,
            #[cfg(feature = "auth")]
            auth: None,
        }
    }

    /// Networked session requiring `HandshakeResponse41` authentication against `nexus-db`.
    pub fn new_authenticated(
        db: NexusDb,
        ns: impl Into<String>,
        database: impl Into<String>,
        connection_id: u32,
    ) -> Self {
        Self {
            db,
            ns: ns.into(),
            database: database.into(),
            connection_id,
            require_auth: true,
            authenticated: false,
            prepared_stmts: HashMap::new(),
            next_stmt_id: 1,
            #[cfg(feature = "auth")]
            auth: None,
        }
    }

    /// Extract one complete MySQL packet (`[len: 3B LE][seq: 1B][payload: len]`) from a TCP stream buffer.
    /// Returns `(seq_id, payload)`.
    pub fn extract_next_packet(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
        let seq = buf[3];
        if buf.len() < 4 + len {
            return Ok(None);
        }
        buf.drain(..4);
        let payload: Vec<u8> = buf.drain(..len).collect();
        Ok(Some((seq, payload)))
    }

    /// Build a framed MySQL packet (`[len: 3B LE][seq: 1B][payload]`).
    pub fn encode_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(seq);
        out.extend_from_slice(payload);
        out
    }

    /// Encode initial MySQL `HandshakeV10` greeting packet (`seq = 0`).
    pub fn handshake_greeting(&self) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(10); // protocol version 10
        p.extend_from_slice(b"8.0.36-nexus-db\0");
        p.extend_from_slice(&self.connection_id.to_le_bytes());
        p.extend_from_slice(b"12345678"); // auth-plugin-data-part-1 (8 bytes)
        p.push(0x00); // filler
        let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | CLIENT_CONNECT_WITH_DB;
        p.extend_from_slice(&((caps & 0xFFFF) as u16).to_le_bytes());
        p.push(0x21); // utf8_general_ci
        p.extend_from_slice(&0x0002u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
        p.extend_from_slice(&(((caps >> 16) & 0xFFFF) as u16).to_le_bytes());
        p.push(21); // auth plugin data len
        p.extend_from_slice(&[0u8; 10]); // reserved
        p.extend_from_slice(b"901234567890\0"); // auth-plugin-data-part-2 (13 bytes)
        p.extend_from_slice(b"mysql_clear_password\0");
        Self::encode_packet(0, &p)
    }

    /// Build a `HandshakeResponse41` client packet (useful for tests & internal clients).
    pub fn encode_handshake_response(user: &str, password: &str, database: &str) -> Vec<u8> {
        let mut p = Vec::new();
        let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB;
        p.extend_from_slice(&caps.to_le_bytes());
        p.extend_from_slice(&16_777_216u32.to_le_bytes()); // max packet size
        p.push(0x21); // charset
        p.extend_from_slice(&[0u8; 23]); // reserved
        p.extend_from_slice(user.as_bytes());
        p.push(0);
        p.push(password.len() as u8);
        p.extend_from_slice(password.as_bytes());
        p.extend_from_slice(database.as_bytes());
        p.push(0);
        Self::encode_packet(1, &p)
    }

    /// Build a `COM_QUERY (0x03)` client packet (useful for tests & clients).
    pub fn encode_query_packet(sql: &str) -> Vec<u8> {
        let mut p = Vec::with_capacity(1 + sql.len());
        p.push(0x03);
        p.extend_from_slice(sql.as_bytes());
        Self::encode_packet(0, &p)
    }

    /// Extract SQL from a `COM_QUERY (0x03)` payload so a cluster daemon can route mutations
    /// through leader WAL replication before encoding the MySQL wire response.
    pub fn extract_com_query_sql(payload: &[u8]) -> Option<String> {
        if payload.first().copied() != Some(0x03) {
            return None;
        }
        Some(String::from_utf8_lossy(&payload[1..]).trim().to_string())
    }

    /// Encode rows into MySQL v10 `ProtocolText` resultset packets.
    pub fn encode_query_result_packets(seq: u8, rows: &[Value]) -> Vec<u8> {
        encode_resultset(seq.wrapping_add(1), rows)
    }

    /// Encode an error into a MySQL v10 `ERR` packet.
    pub fn encode_query_error_packet(seq: u8, code: u16, sql_state: &str, msg: &str) -> Vec<u8> {
        encode_err_packet(seq.wrapping_add(1), code, sql_state, msg)
    }

    /// Handle standard MySQL client driver bootstrap queries (`SET NAMES`, `@@VERSION_COMMENT`,
    /// `SELECT DATABASE()`) consistently across embedded and clustered daemon sessions.
    pub fn try_handle_driver_bootstrap_query(&self, seq: u8, sql: &str) -> Option<Vec<u8>> {
        let next_seq = seq.wrapping_add(1);
        let upper = sql.trim().to_ascii_uppercase();
        if upper.starts_with("SET NAMES")
            || upper.starts_with("SET CHARACTER SET")
            || upper.starts_with("SET SESSION")
        {
            return Some(encode_ok_packet(next_seq, 0));
        }
        if upper.contains("@@VERSION_COMMENT") {
            let mut row = std::collections::BTreeMap::new();
            row.insert(
                "@@version_comment".to_string(),
                Value::String("NexusDb Multi-Model Engine".to_string()),
            );
            return Some(encode_resultset(next_seq, &[Value::Object(row)]));
        }
        if upper == "SELECT DATABASE()" || upper == "SELECT DATABASE();" {
            let mut row = std::collections::BTreeMap::new();
            row.insert("DATABASE()".to_string(), Value::String(self.database.clone()));
            return Some(encode_resultset(next_seq, &[Value::Object(row)]));
        }
        None
    }

    /// Resolve a MySQL v10 `COM_STMT_EXECUTE (0x17)` packet into `(sql, typed_bindings)` with
    /// zero string interpolation. Rejects unsupported MySQL binary parameter types explicitly.
    pub fn resolve_stmt_execute(&self, payload: &[u8]) -> Option<MySqlStmtExecuteResolve> {
        if payload.first().copied() != Some(0x17) {
            return None;
        }
        if self.require_auth && !self.authenticated {
            return Some(MySqlStmtExecuteResolve::Error {
                code: 1045,
                sql_state: "28000",
                msg: "Authentication required".to_string(),
            });
        }
        if payload.len() < 10 {
            return Some(MySqlStmtExecuteResolve::Error {
                code: 1243,
                sql_state: "HY000",
                msg: "Truncated COM_STMT_EXECUTE".to_string(),
            });
        }
        let stmt_id = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let Some((rewritten_sql, param_count)) = self.prepared_stmts.get(&stmt_id) else {
            return Some(MySqlStmtExecuteResolve::Error {
                code: 1243,
                sql_state: "HY000",
                msg: "Unknown prepared statement handler".to_string(),
            });
        };
        let param_count = *param_count;
        let mut bindings = Vec::with_capacity(param_count);
        if param_count > 0 {
            let bitmap_len = (param_count + 7) / 8;
            let mut pos = 10;
            if payload.len() < pos + bitmap_len + 1 {
                return Some(MySqlStmtExecuteResolve::Error {
                    code: 1210,
                    sql_state: "HY000",
                    msg: "Truncated COM_STMT_EXECUTE parameter header".to_string(),
                });
            }
            let null_bitmap = &payload[pos..pos + bitmap_len];
            pos += bitmap_len;
            let mut types = vec![0xFDu8; param_count];
            if payload[pos] == 1 {
                pos += 1;
                if payload.len() < pos + param_count * 2 {
                    return Some(MySqlStmtExecuteResolve::Error {
                        code: 1210,
                        sql_state: "HY000",
                        msg: "Truncated COM_STMT_EXECUTE parameter type descriptors".to_string(),
                    });
                }
                for t in types.iter_mut() {
                    *t = payload[pos];
                    pos += 2;
                }
            } else {
                pos += 1;
            }
            for i in 0..param_count {
                let pname = format!("p{}", i + 1);
                let is_null = null_bitmap
                    .get(i / 8)
                    .map(|b| (b & (1 << (i % 8))) != 0)
                    .unwrap_or(false);
                if is_null {
                    bindings.push((pname, Value::Null));
                    continue;
                }
                let val = match types[i] {
                    0x01 if pos + 1 <= payload.len() => {
                        let v = payload[pos] as i8 as i64;
                        pos += 1;
                        Value::Int(v)
                    }
                    0x02 if pos + 2 <= payload.len() => {
                        let v = i16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap()) as i64;
                        pos += 2;
                        Value::Int(v)
                    }
                    0x03 if pos + 4 <= payload.len() => {
                        let v = i32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as i64;
                        pos += 4;
                        Value::Int(v)
                    }
                    0x08 if pos + 8 <= payload.len() => {
                        let v = i64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        Value::Int(v)
                    }
                    0x04 if pos + 4 <= payload.len() => {
                        let v = f32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as f64;
                        pos += 4;
                        Value::Float(v)
                    }
                    0x05 if pos + 8 <= payload.len() => {
                        let v = f64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        Value::Float(v)
                    }
                    0x0F | 0xFC | 0xFD | 0xFE => {
                        let Some((slen, consumed)) = decode_lenenc_int(&payload[pos..]) else {
                            return Some(MySqlStmtExecuteResolve::Error {
                                code: 1210,
                                sql_state: "HY000",
                                msg: format!("Malformed length-encoded string at param {}", i + 1),
                            });
                        };
                        pos += consumed;
                        let end = pos.saturating_add(slen as usize);
                        if end > payload.len() {
                            return Some(MySqlStmtExecuteResolve::Error {
                                code: 1210,
                                sql_state: "HY000",
                                msg: format!("Truncated string value at param {}", i + 1),
                            });
                        }
                        let s = String::from_utf8_lossy(&payload[pos..end]).to_string();
                        pos = end;
                        Value::String(s)
                    }
                    other => {
                        return Some(MySqlStmtExecuteResolve::Error {
                            code: 1210,
                            sql_state: "HY000",
                            msg: format!(
                                "Unsupported MySQL binary parameter type 0x{:02x} at param {}",
                                other,
                                i + 1
                            ),
                        });
                    }
                };
                bindings.push((pname, val));
            }
        }
        Some(MySqlStmtExecuteResolve::Ready {
            sql: rewritten_sql.clone(),
            bindings,
        })
    }

    /// Handle a client `HandshakeResponse41` packet and authenticate against `nexus-db`.
    pub fn handle_handshake_response(&mut self, seq: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() < 32 {
            return Err(anyhow!("Truncated MySQL HandshakeResponse41"));
        }
        let client_flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let mut pos = 32usize;

        // NUL-terminated username
        let user_end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| pos + i)
            .unwrap_or(payload.len());
        let user = String::from_utf8_lossy(&payload[pos..user_end]).to_string();
        pos = (user_end + 1).min(payload.len());

        // Length-prefixed or NUL-terminated auth response
        let password = if pos < payload.len() {
            if (client_flags & CLIENT_SECURE_CONNECTION) != 0 {
                let auth_len = payload[pos] as usize;
                pos += 1;
                let end = (pos + auth_len).min(payload.len());
                let pw = String::from_utf8_lossy(&payload[pos..end])
                    .trim_end_matches('\0')
                    .to_string();
                pos = end;
                pw
            } else {
                let end = payload[pos..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| pos + i)
                    .unwrap_or(payload.len());
                let pw = String::from_utf8_lossy(&payload[pos..end]).to_string();
                pos = (end + 1).min(payload.len());
                pw
            }
        } else {
            String::new()
        };

        // Optional database name (supports `ns/db` for targeting sharded namespaces!)
        if (client_flags & CLIENT_CONNECT_WITH_DB) != 0 && pos < payload.len() {
            let db_end = payload[pos..]
                .iter()
                .position(|&b| b == 0)
                .map(|i| pos + i)
                .unwrap_or(payload.len());
            let db_name = String::from_utf8_lossy(&payload[pos..db_end]).to_string();
            if !db_name.is_empty() {
                if let Some((ns_part, db_part)) = db_name.split_once('/') {
                    if !ns_part.is_empty() && !db_part.is_empty() {
                        self.ns = ns_part.to_string();
                        self.database = db_part.to_string();
                    } else {
                        self.database = db_name;
                    }
                } else {
                    self.database = db_name;
                }
            }
        }

        if !self.require_auth {
            self.authenticated = true;
            return Ok(encode_ok_packet(seq.wrapping_add(1), 0));
        }

        #[cfg(feature = "auth")]
        {
            match self.db.signin_user(&self.ns, &self.database, &user, &password) {
                Ok((_jwt, ctx)) => {
                    self.auth = Some(ctx);
                    self.authenticated = true;
                    Ok(encode_ok_packet(seq.wrapping_add(1), 0))
                }
                Err(e) => Ok(encode_err_packet(
                    seq.wrapping_add(1),
                    1045,
                    "28000",
                    &format!("Access denied for user '{}': {}", user, e),
                )),
            }
        }
        #[cfg(not(feature = "auth"))]
        {
            let _ = (user, password);
            Ok(encode_err_packet(
                seq.wrapping_add(1),
                1045,
                "28000",
                "auth feature not compiled",
            ))
        }
    }

    /// Process a MySQL command packet (`COM_QUIT`, `COM_INIT_DB`, `COM_QUERY`, `COM_PING`).
    /// Returns `(should_close, response_bytes)`.
    pub fn handle_command(&mut self, seq: u8, payload: &[u8]) -> Result<(bool, Vec<u8>)> {
        let Some(&cmd) = payload.first() else {
            return Ok((false, Vec::new()));
        };
        let next_seq = seq.wrapping_add(1);
        match cmd {
            0x01 => Ok((true, Vec::new())), // COM_QUIT
            0x0e => Ok((false, encode_ok_packet(next_seq, 0))), // COM_PING
            0x02 => {
                // COM_INIT_DB
                let new_db = String::from_utf8_lossy(&payload[1..]).trim().to_string();
                if !new_db.is_empty() {
                    #[cfg(feature = "auth")]
                    if let Some(ref auth) = self.auth {
                        if !auth.can_read(&self.ns, &new_db) {
                            return Ok((
                                false,
                                encode_err_packet(
                                    next_seq,
                                    1044,
                                    "42000",
                                    &format!(
                                        "IAM Violation: access denied for database '{}/{}'",
                                        self.ns, new_db
                                    ),
                                ),
                            ));
                        }
                    }
                    self.database = new_db;
                }
                Ok((false, encode_ok_packet(next_seq, 0)))
            }
            0x03 => {
                // COM_QUERY
                if self.require_auth && !self.authenticated {
                    return Ok((
                        false,
                        encode_err_packet(next_seq, 1045, "28000", "Authentication required"),
                    ));
                }
                let sql = String::from_utf8_lossy(&payload[1..]).trim().to_string();
                if let Some(reply) = self.try_handle_driver_bootstrap_query(seq, &sql) {
                    return Ok((false, reply));
                }
                let exec = self.execute_scoped_sql_with_bindings(&sql, vec![]);
                match exec {
                    Ok(rows) => Ok((false, encode_resultset(next_seq, &rows))),
                    Err(e) => Ok((false, encode_err_packet(next_seq, 1064, "42000", &e.to_string()))),
                }
            }
            0x16 => {
                // COM_STMT_PREPARE
                if self.require_auth && !self.authenticated {
                    return Ok((false, encode_err_packet(next_seq, 1045, "28000", "Authentication required")));
                }
                let raw_sql = String::from_utf8_lossy(&payload[1..]).trim().to_string();
                let (rewritten_sql, param_count) = rewrite_mysql_qmark_placeholders(&raw_sql);
                let stmt_id = self.next_stmt_id;
                self.next_stmt_id = self.next_stmt_id.wrapping_add(1).max(1);
                self.prepared_stmts.insert(stmt_id, (rewritten_sql, param_count));

                let mut out = Vec::new();
                let mut ok = Vec::with_capacity(12);
                ok.push(0x00); // COM_STMT_PREPARE_OK
                ok.extend_from_slice(&stmt_id.to_le_bytes());
                ok.extend_from_slice(&0u16.to_le_bytes()); // num_columns (resolved on execute)
                ok.extend_from_slice(&(param_count as u16).to_le_bytes());
                ok.push(0x00); // filler
                ok.extend_from_slice(&0u16.to_le_bytes()); // warning_count
                out.extend_from_slice(&Self::encode_packet(next_seq, &ok));
                let mut s = next_seq.wrapping_add(1);
                if param_count > 0 {
                    for idx in 0..param_count {
                        out.extend_from_slice(&encode_col_def(s, &format!("p{}", idx + 1), 0xFD));
                        s = s.wrapping_add(1);
                    }
                    out.extend_from_slice(&encode_eof_packet(s));
                }
                Ok((false, out))
            }
            0x17 => {
                // COM_STMT_EXECUTE
                match self.resolve_stmt_execute(payload) {
                    Some(MySqlStmtExecuteResolve::Ready { sql, bindings }) => {
                        match self.execute_scoped_sql_with_bindings(&sql, bindings) {
                            Ok(rows) => Ok((false, encode_resultset(next_seq, &rows))),
                            Err(e) => {
                                Ok((false, encode_err_packet(next_seq, 1064, "42000", &e.to_string())))
                            }
                        }
                    }
                    Some(MySqlStmtExecuteResolve::Error {
                        code,
                        sql_state,
                        msg,
                    }) => Ok((false, encode_err_packet(next_seq, code, sql_state, &msg))),
                    None => Ok((
                        false,
                        encode_err_packet(next_seq, 1243, "HY000", "Malformed COM_STMT_EXECUTE"),
                    )),
                }
            }
            0x19 => {
                // COM_STMT_CLOSE
                if payload.len() >= 5 {
                    let stmt_id = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                    self.prepared_stmts.remove(&stmt_id);
                }
                Ok((false, Vec::new()))
            }
            other => Ok((
                false,
                encode_err_packet(
                    next_seq,
                    1047,
                    "08S01",
                    &format!("Unsupported MySQL command 0x{:02x}", other),
                ),
            )),
        }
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

/// Rewrite unquoted MySQL `?` placeholders into canonical `$p1`, `$p2`, ... SurrealQL parameter
/// references while preserving `?` characters inside string literals, quoted identifiers, and comments.
fn rewrite_mysql_qmark_placeholders(sql: &str) -> (String, usize) {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut i = 0usize;
    let mut count = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            out.push(quote as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if c == quote {
                    if i < bytes.len() && bytes[i] == quote {
                        out.push(bytes[i] as char);
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
        } else if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push_str("/*");
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push_str("*/");
                    i += 2;
                    break;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
        } else if b == b'?' {
            count += 1;
            out.push_str(&format!("$p{}", count));
            i += 1;
        } else {
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, count)
}

fn decode_lenenc_int(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first {
        0..=250 => Some((first as u64, 1)),
        0xFC if buf.len() >= 3 => Some((u16::from_le_bytes([buf[1], buf[2]]) as u64, 3)),
        0xFD if buf.len() >= 4 => Some((
            (buf[1] as u64) | ((buf[2] as u64) << 8) | ((buf[3] as u64) << 16),
            4,
        )),
        0xFE if buf.len() >= 9 => Some((u64::from_le_bytes(buf[1..9].try_into().ok()?), 9)),
        _ => None,
    }
}

fn mysql_col_type_for_value(v: Option<&Value>) -> u8 {
    match v {
        Some(Value::Bool(_)) => 0x01,    // MYSQL_TYPE_TINY
        Some(Value::Int(_)) => 0x08,     // MYSQL_TYPE_LONGLONG
        Some(Value::Float(_)) => 0x05,   // MYSQL_TYPE_DOUBLE
        Some(Value::Object(_)) | Some(Value::Array(_)) => 0xF5, // MYSQL_TYPE_JSON
        _ => 0xFD,                       // MYSQL_TYPE_VAR_STRING
    }
}

fn encode_col_def(seq: u8, col: &str, col_type: u8) -> Vec<u8> {
    let mut def = Vec::new();
    encode_lenenc_str("def", &mut def);
    encode_lenenc_str("", &mut def); // schema
    encode_lenenc_str("", &mut def); // table
    encode_lenenc_str("", &mut def); // org_table
    encode_lenenc_str(col, &mut def); // name
    encode_lenenc_str(col, &mut def); // org_name
    def.push(0x0c); // length of fixed-length fields
    def.extend_from_slice(&0x21u16.to_le_bytes()); // charset utf8
    def.extend_from_slice(&255u32.to_le_bytes()); // column_length
    def.push(col_type);
    def.extend_from_slice(&0u16.to_le_bytes()); // flags
    def.push(0); // decimals
    def.extend_from_slice(&0u16.to_le_bytes()); // filler
    MySqlWireSession::encode_packet(seq, &def)
}

fn encode_lenenc_int(n: u64, out: &mut Vec<u8>) {
    if n < 251 {
        out.push(n as u8);
    } else if n < 65_536 {
        out.push(0xFC);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < 16_777_216 {
        out.push(0xFD);
        out.push((n & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push(((n >> 16) & 0xFF) as u8);
    } else {
        out.push(0xFE);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn encode_lenenc_str(s: &str, out: &mut Vec<u8>) {
    encode_lenenc_int(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn encode_ok_packet(seq: u8, affected_rows: u64) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x00); // OK header
    encode_lenenc_int(affected_rows, &mut p);
    encode_lenenc_int(0, &mut p); // last_insert_id
    p.extend_from_slice(&0x0002u16.to_le_bytes()); // status_flags
    p.extend_from_slice(&0u16.to_le_bytes()); // warnings
    MySqlWireSession::encode_packet(seq, &p)
}

fn encode_eof_packet(seq: u8) -> Vec<u8> {
    let p = [0xFE, 0x00, 0x00, 0x02, 0x00];
    MySqlWireSession::encode_packet(seq, &p)
}

fn encode_err_packet(seq: u8, code: u16, sql_state: &str, msg: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0xFF); // ERR header
    p.extend_from_slice(&code.to_le_bytes());
    p.push(b'#');
    p.extend_from_slice(sql_state.as_bytes().get(..5).unwrap_or(b"HY000"));
    p.extend_from_slice(msg.as_bytes());
    MySqlWireSession::encode_packet(seq, &p)
}

fn encode_resultset(mut seq: u8, rows: &[Value]) -> Vec<u8> {
    let cols: Vec<String> = match rows.first() {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(_) => vec!["value".to_string()],
        None => return encode_ok_packet(seq, 0),
    };

    let mut out = Vec::new();
    // 1. Column count packet
    let mut cnt = Vec::new();
    encode_lenenc_int(cols.len() as u64, &mut cnt);
    out.extend_from_slice(&MySqlWireSession::encode_packet(seq, &cnt));
    seq = seq.wrapping_add(1);

    // 2. ColumnDefinition41 packets with inferred MySQL column types
    for col in &cols {
        let sample = rows.first().and_then(|r| match r {
            Value::Object(map) => map.get(col),
            other => Some(other),
        });
        out.extend_from_slice(&encode_col_def(seq, col, mysql_col_type_for_value(sample)));
        seq = seq.wrapping_add(1);
    }

    // 3. EOF after column defs
    out.extend_from_slice(&encode_eof_packet(seq));
    seq = seq.wrapping_add(1);

    // 4. ProtocolText::ResultsetRow packets
    for row in rows {
        let mut rbuf = Vec::new();
        match row {
            Value::Object(map) => {
                for col in &cols {
                    match map.get(col) {
                        Some(Value::Null) | Some(Value::None) | None => rbuf.push(0xFB),
                        Some(v) => encode_lenenc_str(&v.display_compact(), &mut rbuf),
                    }
                }
            }
            scalar => encode_lenenc_str(&scalar.display_compact(), &mut rbuf),
        }
        out.extend_from_slice(&MySqlWireSession::encode_packet(seq, &rbuf));
        seq = seq.wrapping_add(1);
    }

    // 5. Final EOF
    out.extend_from_slice(&encode_eof_packet(seq));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysqlwire_prepared_statements_and_driver_handshake() {
        let db = NexusDb::open_mem();
        let mut sess = MySqlWireSession::new(db, "ns_my", "db_my");

        // Driver bootstrap queries
        let (_, set_ok) = sess.handle_command(0, b"\x03SET NAMES utf8mb4").unwrap();
        assert_eq!(set_ok[4], 0x00); // OK
        let (_, ver) = sess.handle_command(0, b"\x03SELECT @@version_comment").unwrap();
        assert!(String::from_utf8_lossy(&ver).contains("NexusDb Multi-Model Engine"));

        // Seed record
        let _ = sess
            .handle_command(0, b"\x03CREATE widget:1 SET label = 'bolt', count = 9;")
            .unwrap();

        // COM_STMT_PREPARE
        let (_, prep) = sess
            .handle_command(0, b"\x16SELECT label, count FROM widget WHERE count = ?;")
            .unwrap();
        assert_eq!(prep[4], 0x00); // OK
        let stmt_id = u32::from_le_bytes([prep[5], prep[6], prep[7], prep[8]]);
        assert_eq!(stmt_id, 1);

        // COM_STMT_EXECUTE with i64 param = 9
        let mut exec = vec![0x17];
        exec.extend_from_slice(&stmt_id.to_le_bytes());
        exec.push(0x00); // flags
        exec.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        exec.push(0x00); // null_bitmap (1 param, not null)
        exec.push(0x01); // new_params_bound_flag
        exec.extend_from_slice(&[0x08, 0x00]); // MYSQL_TYPE_LONGLONG
        exec.extend_from_slice(&9i64.to_le_bytes());
        let (_, res) = sess.handle_command(0, &exec).unwrap();
        assert!(String::from_utf8_lossy(&res).contains("bolt"));

        // COM_STMT_CLOSE
        let mut close = vec![0x19];
        close.extend_from_slice(&stmt_id.to_le_bytes());
        let (should_close, _) = sess.handle_command(0, &close).unwrap();
        assert!(!should_close);
    }
}
