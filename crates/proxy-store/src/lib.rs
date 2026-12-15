#![forbid(unsafe_code)]

use parking_lot::Mutex;
use proxy_decode::decode_body_for_display;
use proxy_model::{
    FlowDetail, FlowQuery, FlowSummary, HeaderEntry, RedactionConfig, RuleSet, StreamFrame,
    parse_query, redact_headers, redact_text, redact_url,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Bodies >= 64 KiB are zstd-compressed and spilled to `<dir>/blobs/<sha256>.zst`.
pub const BLOB_SPILL_THRESHOLD: usize = 64 * 1024;
pub const DEFAULT_PREVIEW_LIMIT: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type RawBodyResult = Result<Option<(Vec<u8>, Option<String>)>, StoreError>;

struct FlowDetailRow {
    detail_json: String,
    req_sha: Option<String>,
    res_sha: Option<String>,
    req_inline: Option<Vec<u8>>,
    res_inline: Option<Vec<u8>>,
    req_enc: Option<String>,
    res_enc: Option<String>,
    req_ct: Option<String>,
    res_ct: Option<String>,
}

struct RawBodyRow {
    sha: Option<String>,
    inline: Option<Vec<u8>>,
    enc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoredBody {
    pub raw: Vec<u8>,
    pub sha256: String,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub summary: FlowSummary,
    pub snippet: String,
}

pub struct FlowStore {
    conn: Mutex<Connection>,
    blobs_dir: PathBuf,
    rules_path: PathBuf,
    seq: AtomicU64,
}

impl FlowStore {
    pub fn default_data_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Rustbat")
    }

    pub fn open(data_dir: &Path) -> Result<Arc<Self>, StoreError> {
        std::fs::create_dir_all(data_dir)?;
        let blobs_dir = data_dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir)?;
        let db_path = data_dir.join("flows.db");
        let conn = Connection::open(&db_path)?;
        Self::init_conn(&conn)?;
        let max_seq: u64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM flows", [], |r| r.get(0))
            .unwrap_or(0);
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            blobs_dir,
            rules_path: data_dir.join("rules.json"),
            seq: AtomicU64::new(max_seq),
        }))
    }

    pub fn open_in_memory() -> Result<Arc<Self>, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(&conn)?;
        let tmp = std::env::temp_dir().join(format!(
            "rustbat-mem-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            blobs_dir: tmp.join("blobs"),
            rules_path: tmp.join("rules.json"),
            seq: AtomicU64::new(0),
        }))
    }

    fn init_conn(conn: &Connection) -> Result<(), StoreError> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS flows (
                id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                url TEXT NOT NULL,
                status INTEGER,
                protocol TEXT NOT NULL,
                duration_ms REAL,
                summary_json TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                req_sha256 TEXT,
                res_sha256 TEXT,
                req_inline BLOB,
                res_inline BLOB,
                req_encoding TEXT,
                res_encoding TEXT,
                req_content_type TEXT,
                res_content_type TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_flows_seq ON flows(seq DESC);
            CREATE INDEX IF NOT EXISTS idx_flows_started ON flows(started_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);
            CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(status);

            CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
                id UNINDEXED,
                url,
                req_headers,
                res_headers,
                req_text,
                res_text
            );

            CREATE TABLE IF NOT EXISTS stream_frames (
                flow_id TEXT NOT NULL,
                frame_index INTEGER NOT NULL,
                ts_ms INTEGER NOT NULL,
                direction TEXT NOT NULL,
                frame_json TEXT NOT NULL,
                PRIMARY KEY (flow_id, frame_index)
            );
            "#,
        )?;
        Ok(())
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn data_dir(&self) -> PathBuf {
        self.rules_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn resolve_flow_id(&self, id_or_prefix: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock();
        Self::resolve_id_locked(&conn, id_or_prefix)
    }

    pub fn list_paused_flow_ids(&self) -> Vec<String> {
        let conn = self.conn.lock();
        let Ok(mut stmt) =
            conn.prepare("SELECT id, summary_json FROM flows ORDER BY seq DESC LIMIT 200")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        else {
            return Vec::new();
        };
        rows.filter_map(Result::ok)
            .filter_map(|(id, json)| {
                let s = serde_json::from_str::<FlowSummary>(&json).ok()?;
                (s.state == proxy_model::FlowState::Paused).then_some(id)
            })
            .collect()
    }

    pub fn rules_mtime(&self) -> Option<std::time::SystemTime> {
        std::fs::metadata(&self.rules_path).ok()?.modified().ok()
    }

    pub fn load_rules(&self) -> RuleSet {
        if let Ok(raw) = std::fs::read_to_string(&self.rules_path)
            && let Ok(rules) = serde_json::from_str::<RuleSet>(&raw)
        {
            return rules;
        }
        RuleSet::default()
    }

    pub fn save_rules(&self, rules: &RuleSet) -> Result<(), StoreError> {
        if let Some(parent) = self.rules_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.rules_path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(rules)?)?;
        std::fs::rename(&tmp, &self.rules_path)?;
        Ok(())
    }

    /// Upsert a flow along with optional raw request/response bytes (automatically spills >=64 KiB to zstd blobs).
    pub fn upsert_flow(
        &self,
        detail: &FlowDetail,
        req_raw: Option<&[u8]>,
        res_raw: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let (req_sha, req_inline) = match req_raw {
            Some(b) if !b.is_empty() => {
                let (sha, inline) = self.store_blob(b)?;
                (Some(sha), inline)
            }
            _ => (detail.req_sha256.clone(), None),
        };
        let (res_sha, res_inline) = match res_raw {
            Some(b) if !b.is_empty() => {
                let (sha, inline) = self.store_blob(b)?;
                (Some(sha), inline)
            }
            _ => (detail.res_sha256.clone(), None),
        };

        let req_enc = header_val(&detail.req_headers, "content-encoding").map(str::to_string);
        let res_enc = header_val(&detail.res_headers, "content-encoding").map(str::to_string);
        let req_ct = header_val(&detail.req_headers, "content-type").map(str::to_string);
        let res_ct = header_val(&detail.res_headers, "content-type").map(str::to_string);

        let summary_json = serde_json::to_string(&detail.summary)?;
        let detail_json = serde_json::to_string(detail)?;

        let req_hdr_text = format_headers(&detail.req_headers);
        let res_hdr_text = format_headers(&detail.res_headers);
        let req_preview = detail
            .req_body_text
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(8192)
            .collect::<String>();
        let res_preview = detail
            .res_body_text
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(8192)
            .collect::<String>();

        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            r#"
            INSERT INTO flows (
                id, seq, started_at_ms, method, host, path, url, status, protocol, duration_ms,
                summary_json, detail_json, req_sha256, res_sha256, req_inline, res_inline,
                req_encoding, res_encoding, req_content_type, res_content_type
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
            ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                protocol = excluded.protocol,
                duration_ms = excluded.duration_ms,
                summary_json = excluded.summary_json,
                detail_json = excluded.detail_json,
                req_sha256 = COALESCE(excluded.req_sha256, flows.req_sha256),
                res_sha256 = COALESCE(excluded.res_sha256, flows.res_sha256),
                req_inline = COALESCE(excluded.req_inline, flows.req_inline),
                res_inline = COALESCE(excluded.res_inline, flows.res_inline),
                req_encoding = COALESCE(excluded.req_encoding, flows.req_encoding),
                res_encoding = COALESCE(excluded.res_encoding, flows.res_encoding),
                req_content_type = COALESCE(excluded.req_content_type, flows.req_content_type),
                res_content_type = COALESCE(excluded.res_content_type, flows.res_content_type)
            "#,
            params![
                detail.summary.id,
                detail.summary.seq,
                detail.summary.started_at_ms,
                detail.summary.method,
                detail.summary.host,
                detail.summary.path,
                detail.summary.url,
                detail.summary.status,
                detail.summary.protocol.as_str(),
                detail.summary.duration_ms,
                summary_json,
                detail_json,
                req_sha,
                res_sha,
                req_inline,
                res_inline,
                req_enc,
                res_enc,
                req_ct,
                res_ct,
            ],
        )?;

        tx.execute(
            "DELETE FROM flows_fts WHERE id = ?1",
            params![detail.summary.id],
        )?;
        tx.execute(
            "INSERT INTO flows_fts (id, url, req_headers, res_headers, req_text, res_text) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                detail.summary.id,
                detail.summary.url,
                req_hdr_text,
                res_hdr_text,
                req_preview,
                res_preview,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn append_stream_frame(
        &self,
        flow_id: &str,
        frame: &StreamFrame,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(frame)?;
        let dir = format!("{:?}", frame.direction);
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO stream_frames (flow_id, frame_index, ts_ms, direction, frame_json) VALUES (?1,?2,?3,?4,?5)",
            params![flow_id, frame.index, frame.ts_ms, dir, json],
        )?;
        Ok(())
    }

    pub fn list_stream_frames(
        &self,
        flow_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<StreamFrame>, StoreError> {
        let conn = self.conn.lock();
        let Some(resolved_id) = Self::resolve_id_locked(&conn, flow_id)? else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT frame_json FROM stream_frames WHERE flow_id = ?1 ORDER BY frame_index ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![resolved_id, limit as i64, offset as i64], |r| {
                r.get::<_, String>(0)
            })?
            .filter_map(Result::ok)
            .filter_map(|s| serde_json::from_str::<StreamFrame>(&s).ok())
            .collect();
        Ok(rows)
    }

    pub fn list_flows(
        &self,
        query: Option<&str>,
        since_ts: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<FlowSummary>, StoreError> {
        let parsed: Option<FlowQuery> = query.filter(|q| !q.trim().is_empty()).map(parse_query);
        let conn = self.conn.lock();

        // Pull recent rows and evaluate structured query filters cleanly.
        let fetch_limit = if parsed.is_some() {
            (limit + offset).saturating_mul(8).max(500)
        } else {
            limit + offset
        };

        let mut stmt = conn.prepare(
            "SELECT summary_json FROM flows WHERE (?1 IS NULL OR started_at_ms >= ?1) ORDER BY seq DESC LIMIT ?2",
        )?;
        let all: Vec<FlowSummary> = stmt
            .query_map(params![since_ts, fetch_limit as i64], |r| {
                r.get::<_, String>(0)
            })?
            .filter_map(Result::ok)
            .filter_map(|s| serde_json::from_str::<FlowSummary>(&s).ok())
            .collect();

        let filtered = all
            .into_iter()
            .filter(|f| parsed.as_ref().is_none_or(|q| q.matches_summary(f)))
            .skip(offset)
            .take(limit)
            .collect();
        Ok(filtered)
    }

    pub fn search_flows(&self, pattern: &str, limit: usize) -> Result<Vec<SearchHit>, StoreError> {
        let pat = pattern.trim();
        if pat.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        // Escape FTS5 special chars by quoting the search phrase.
        let fts_query = format!("\"{}\"", pat.replace('"', "\"\""));
        let mut stmt = conn.prepare(
            r#"
            SELECT f.summary_json,
                   snippet(flows_fts, -1, '[', ']', '...', 14)
            FROM flows_fts
            JOIN flows f ON f.id = flows_fts.id
            WHERE flows_fts MATCH ?1
            ORDER BY f.seq DESC
            LIMIT ?2
            "#,
        )?;
        let hits = stmt
            .query_map(params![fts_query, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .filter_map(Result::ok)
            .filter_map(|(sj, snip)| {
                serde_json::from_str::<FlowSummary>(&sj)
                    .ok()
                    .map(|summary| SearchHit {
                        summary,
                        snippet: snip,
                    })
            })
            .collect();
        Ok(hits)
    }

    /// Resolve an exact flow ID or a unique prefix (e.g. 8-char ID printed by `rustbat list`).
    fn resolve_id_locked(
        conn: &Connection,
        id_or_prefix: &str,
    ) -> Result<Option<String>, StoreError> {
        let exact: Option<String> = conn
            .query_row(
                "SELECT id FROM flows WHERE id = ?1",
                params![id_or_prefix],
                |r| r.get(0),
            )
            .optional()?;
        if exact.is_some() {
            return Ok(exact);
        }
        if id_or_prefix.len() < 4 {
            return Ok(None);
        }
        let pattern = format!("{id_or_prefix}%");
        let mut stmt = conn.prepare("SELECT id FROM flows WHERE id LIKE ?1 LIMIT 2")?;
        let matches: Vec<String> = stmt
            .query_map(params![pattern], |r| r.get(0))?
            .filter_map(Result::ok)
            .collect();
        if matches.len() == 1 {
            Ok(matches.into_iter().next())
        } else {
            Ok(None)
        }
    }

    pub fn get_flow_detail(
        &self,
        id: &str,
        redaction: &RedactionConfig,
        preview_limit: usize,
    ) -> Result<Option<FlowDetail>, StoreError> {
        let conn = self.conn.lock();
        let Some(resolved_id) = Self::resolve_id_locked(&conn, id)? else {
            return Ok(None);
        };
        let row = conn
            .query_row(
                r#"SELECT detail_json, req_sha256, res_sha256, req_inline, res_inline,
                          req_encoding, res_encoding, req_content_type, res_content_type
                   FROM flows WHERE id = ?1"#,
                params![resolved_id],
                |r| {
                    Ok(FlowDetailRow {
                        detail_json: r.get(0)?,
                        req_sha: r.get(1)?,
                        res_sha: r.get(2)?,
                        req_inline: r.get(3)?,
                        res_inline: r.get(4)?,
                        req_enc: r.get(5)?,
                        res_enc: r.get(6)?,
                        req_ct: r.get(7)?,
                        res_ct: r.get(8)?,
                    })
                },
            )
            .optional()?;

        let Some(FlowDetailRow {
            detail_json,
            req_sha,
            res_sha,
            req_inline,
            res_inline,
            req_enc,
            res_enc,
            req_ct,
            res_ct,
        }) = row
        else {
            return Ok(None);
        };
        drop(conn);

        let mut detail: FlowDetail = serde_json::from_str(&detail_json)?;
        if let Some(raw) = self.load_blob(req_sha.as_deref(), req_inline.as_deref())? {
            let (text, b64, trunc) =
                decode_body_for_display(&raw, req_enc.as_deref(), req_ct.as_deref(), preview_limit);
            detail.req_body_text = text.map(|t| redact_text(&t, redaction));
            detail.req_body_b64 = b64;
            detail.req_body_truncated = trunc;
        } else if let Some(t) = detail.req_body_text.take() {
            detail.req_body_text = Some(redact_text(&t, redaction));
        }

        if let Some(raw) = self.load_blob(res_sha.as_deref(), res_inline.as_deref())? {
            let (text, b64, trunc) =
                decode_body_for_display(&raw, res_enc.as_deref(), res_ct.as_deref(), preview_limit);
            detail.res_body_text = text.map(|t| redact_text(&t, redaction));
            detail.res_body_b64 = b64;
            detail.res_body_truncated = trunc;
        } else if let Some(t) = detail.res_body_text.take() {
            detail.res_body_text = Some(redact_text(&t, redaction));
        }

        detail.summary.url = redact_url(&detail.summary.url, redaction);
        detail.req_headers = redact_headers(&detail.req_headers, redaction);
        detail.res_headers = redact_headers(&detail.res_headers, redaction);
        Ok(Some(detail))
    }

    /// Retrieve raw decoded bytes for a request or response (used for slicing, Protobuf decoding, or internal replay).
    pub fn get_raw_body(&self, id: &str, side: &str) -> RawBodyResult {
        let conn = self.conn.lock();
        let Some(resolved_id) = Self::resolve_id_locked(&conn, id)? else {
            return Ok(None);
        };
        let (col_sha, col_inline, col_enc) = if side.eq_ignore_ascii_case("request") {
            ("req_sha256", "req_inline", "req_encoding")
        } else {
            ("res_sha256", "res_inline", "res_encoding")
        };
        let sql = format!("SELECT {col_sha}, {col_inline}, {col_enc} FROM flows WHERE id = ?1");
        let row = conn
            .query_row(&sql, params![resolved_id], |r| {
                Ok(RawBodyRow {
                    sha: r.get(0)?,
                    inline: r.get(1)?,
                    enc: r.get(2)?,
                })
            })
            .optional()?;
        drop(conn);

        let Some(RawBodyRow { sha, inline, enc }) = row else {
            return Ok(None);
        };
        let Some(raw) = self.load_blob(sha.as_deref(), inline.as_deref())? else {
            return Ok(None);
        };
        Ok(Some((raw, enc)))
    }

    pub fn flow_count(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    pub fn clear_all(&self) -> Result<(), StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM stream_frames", [])?;
        tx.execute("DELETE FROM flows_fts", [])?;
        tx.execute("DELETE FROM flows", [])?;
        tx.commit()?;
        Ok(())
    }

    fn store_blob(&self, bytes: &[u8]) -> Result<(String, Option<Vec<u8>>), StoreError> {
        let sha = hex::encode(Sha256::digest(bytes));
        if bytes.len() < BLOB_SPILL_THRESHOLD {
            Ok((sha, Some(bytes.to_vec())))
        } else {
            std::fs::create_dir_all(&self.blobs_dir)?;
            let path = self.blobs_dir.join(format!("{sha}.zst"));
            if !path.exists() {
                let compressed = zstd::encode_all(bytes, 3)?;
                let tmp = self.blobs_dir.join(format!("{sha}.zst.tmp"));
                std::fs::write(&tmp, compressed)?;
                std::fs::rename(&tmp, &path)?;
            }
            Ok((sha, None))
        }
    }

    fn load_blob(
        &self,
        sha: Option<&str>,
        inline: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(b) = inline {
            return Ok(Some(b.to_vec()));
        }
        if let Some(sha) = sha {
            let path = self.blobs_dir.join(format!("{sha}.zst"));
            if path.exists() {
                let compressed = std::fs::read(&path)?;
                let raw = zstd::decode_all(compressed.as_slice())?;
                return Ok(Some(raw));
            }
        }
        Ok(None)
    }
}

fn header_val<'a>(headers: &'a [HeaderEntry], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn format_headers(headers: &[HeaderEntry]) -> String {
    headers
        .iter()
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_model::{FlowState, Protocol, TimingBreakdown};

    #[test]
    fn stores_spills_large_blob_and_searches_fts5() {
        let store = FlowStore::open_in_memory().unwrap();
        let big_body = "x".repeat(BLOB_SPILL_THRESHOLD + 2048);
        let id = FlowDetail::new_id();
        let detail = FlowDetail {
            summary: FlowSummary {
                id: id.clone(),
                seq: store.next_seq(),
                started_at_ms: 1_700_000_000_000,
                method: "POST".into(),
                scheme: "https".into(),
                host: "api.anthropic.com".into(),
                path: "/v1/messages".into(),
                url: "https://api.anthropic.com/v1/messages".into(),
                status: Some(200),
                protocol: Protocol::Llm,
                state: FlowState::Completed,
                paused_phase: None,
                req_bytes: 120,
                res_bytes: big_body.len() as u64,
                duration_ms: Some(420.5),
                dns_ms: Some(4.0),
                tcp_ms: Some(15.0),
                tls_ms: Some(30.0),
                ttfb_ms: Some(180.0),
                content_type: Some("application/json".into()),
                process: None,
                llm: None,
                graphql_op: None,
                error: None,
                tls_pinning_suspected: false,
                mocked: false,
                replayed: false,
            },
            http_version: "HTTP/2".into(),
            timing: TimingBreakdown::default(),
            req_headers: vec![HeaderEntry::new(
                "Authorization",
                "Bearer sk-ant-secret123456",
            )],
            res_headers: vec![HeaderEntry::new("content-type", "application/json")],
            req_body_text: Some(r#"{"prompt":"rustbat fts needle"}"#.into()),
            req_body_b64: None,
            req_body_size: 31,
            req_body_truncated: false,
            res_body_text: Some(big_body[..1024].to_string()),
            res_body_b64: None,
            res_body_size: big_body.len() as u64,
            res_body_truncated: true,
            req_sha256: None,
            res_sha256: None,
            stream_frames_count: 0,
            grpc_status: None,
            grpc_message: None,
            notes: None,
        };

        store
            .upsert_flow(
                &detail,
                Some(br#"{"prompt":"rustbat fts needle"}"#),
                Some(big_body.as_bytes()),
            )
            .unwrap();

        let hits = store.search_flows("needle", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].summary.id, id);

        // Verify redaction on read and zstd blob recovery.
        let loaded = store
            .get_flow_detail(&id, &RedactionConfig::default(), 4096)
            .unwrap()
            .unwrap();
        assert!(loaded.req_headers[0].value.starts_with("[REDACTED "));
        assert!(loaded.res_body_truncated);
        let (raw, _) = store.get_raw_body(&id, "response").unwrap().unwrap();
        assert_eq!(raw.len(), big_body.len());
    }
}
