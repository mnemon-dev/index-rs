use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use parking_lot::Mutex;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sqlguard::{
    canonical_cwd, db_schema_has_table, query_scope_watermark_and_count, Scope,
};
use crate::v3_unified::{derive_workspace_key, DDL_SCHEMA_V3_ADDON};
use crate::{
    deserialize_null_default, fi_clean_workspace, fi_uri, is_false, is_han, is_zero_usize,
    IndexError,
};

pub const SCHEMA_VERSION: i32 = 3;
pub(crate) const FTS_MERGE_THRESHOLD: i64 = 5000;
pub const DEFAULT_BUSY_TIMEOUT_MS: i32 = 5000;

pub(crate) const LOAD_CHECKPOINTS_SQL: &str = "WITH
    missing_time_fids(fid) AS MATERIALIZED (
        SELECT DISTINCT source_file_id FROM idx_messages WHERE created_at='' AND source_file_id IS NOT NULL
    ),
    empty_fork_fids(fid) AS MATERIALIZED (
        SELECT DISTINCT primary_file_id FROM idx_sessions
        WHERE agent='codex' AND parent_relation IN ('fork','continuation')
          AND message_count=0 AND status IN ('active','archived') AND primary_file_id IS NOT NULL
    ),
    legacy_reply_fids(fid) AS MATERIALIZED (
        SELECT DISTINCT source_file_id FROM idx_messages
        WHERE EXISTS(SELECT 1 FROM idx_files WHERE device_id='local' AND parser_version<3)
          AND role='assistant' AND source_file_id IS NOT NULL
    )
SELECT file_id,agent,path,format_kind,inode,size_bytes,mtime_ns,byte_offset,line_count,tail_anchor_digest,sqlite_watermark,parser_version,lifecycle_state,last_error,
    device_id='local' AND file_id IN (SELECT fid FROM missing_time_fids),
    device_id='local' AND agent='codex' AND parser_version<2 AND file_id IN (SELECT fid FROM empty_fork_fids),
    device_id='local' AND parser_version<3 AND file_id IN (SELECT fid FROM legacy_reply_fids)
FROM idx_files";

pub(crate) const CHECKPOINT_COLS: &str = "file_id,agent,path,format_kind,inode,size_bytes,mtime_ns,byte_offset,line_count,tail_anchor_digest,sqlite_watermark,parser_version,lifecycle_state,last_error,
		device_id='local' AND EXISTS(SELECT 1 FROM idx_messages WHERE source_file_id=idx_files.file_id AND created_at=''),
 device_id='local' AND agent='codex' AND parser_version<2 AND file_id IN
 (SELECT primary_file_id FROM idx_sessions WHERE agent='codex' AND parent_relation IN ('fork','continuation') AND message_count=0 AND status IN ('active','archived')),
 CASE WHEN device_id='local' AND parser_version<3 THEN file_id IN
 (SELECT source_file_id FROM idx_messages WHERE role='assistant' AND source_file_id IS NOT NULL) ELSE 0 END";

pub const DDL_SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS idx_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idx_files (file_id INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, path TEXT NOT NULL UNIQUE, format_kind TEXT NOT NULL CHECK (format_kind IN ('jsonl','zst','sqlite','json','text','zip','opaque')), inode INTEGER NOT NULL DEFAULT 0, size_bytes INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0, byte_offset INTEGER NOT NULL DEFAULT 0, line_count INTEGER NOT NULL DEFAULT 0, tail_anchor_digest TEXT NOT NULL DEFAULT '', sqlite_watermark TEXT NOT NULL DEFAULT '', parser_version INTEGER NOT NULL DEFAULT 1, lifecycle_state TEXT NOT NULL DEFAULT 'active' CHECK (lifecycle_state IN ('active','archived','missing')), last_error TEXT, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_files_agent_state ON idx_files(agent, lifecycle_state);
CREATE TABLE IF NOT EXISTS idx_sessions (session_uid TEXT PRIMARY KEY, agent TEXT NOT NULL, native_session_id TEXT NOT NULL, parent_session_uid TEXT, parent_relation TEXT, origin_kind TEXT NOT NULL DEFAULT 'human', title TEXT NOT NULL DEFAULT '', project_name TEXT NOT NULL DEFAULT '', cwd TEXT NOT NULL DEFAULT '', git_branch TEXT NOT NULL DEFAULT '', primary_model TEXT NOT NULL DEFAULT '', refs_text TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '', message_count INTEGER NOT NULL DEFAULT 0, transcript_revision INTEGER NOT NULL DEFAULT 1, last_index_seq INTEGER NOT NULL DEFAULT 0, retracted_seq INTEGER NOT NULL DEFAULT 0, primary_file_id INTEGER REFERENCES idx_files(file_id) ON DELETE SET NULL, status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived','opaque','error')), updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_sessions_cwd_origin_seq ON idx_sessions(cwd, origin_kind, last_index_seq DESC);
CREATE TABLE IF NOT EXISTS idx_messages (msg_rowid INTEGER PRIMARY KEY AUTOINCREMENT, message_uid TEXT NOT NULL UNIQUE, session_uid TEXT NOT NULL REFERENCES idx_sessions(session_uid) ON DELETE CASCADE, ordinal INTEGER NOT NULL, native_msg_id TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('user','assistant')), turn_kind TEXT NOT NULL DEFAULT 'human', created_at TEXT NOT NULL DEFAULT '', dialogue_text TEXT NOT NULL, byte_len INTEGER NOT NULL DEFAULT 0, content_sha256 TEXT NOT NULL, index_seq INTEGER NOT NULL DEFAULT 0, locator_kind TEXT NOT NULL CHECK (locator_kind IN ('jsonl_offset','zst_line','sqlite_row','json_path','opaque')), source_file_id INTEGER REFERENCES idx_files(file_id) ON DELETE SET NULL, source_locator TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_messages_session_ord ON idx_messages(session_uid, ordinal);
CREATE INDEX IF NOT EXISTS idx_messages_sess_turn ON idx_messages(session_uid, turn_kind, ordinal);
CREATE INDEX IF NOT EXISTS idx_messages_seq ON idx_messages(index_seq DESC);
CREATE INDEX IF NOT EXISTS idx_messages_missing_time ON idx_messages(source_file_id) WHERE created_at='';
CREATE VIRTUAL TABLE IF NOT EXISTS idx_messages_fts USING fts5(dialogue_text, content='idx_messages', content_rowid='msg_rowid', tokenize='porter unicode61');
CREATE VIRTUAL TABLE IF NOT EXISTS idx_messages_trigram USING fts5(dialogue_text, content='idx_messages', content_rowid='msg_rowid', tokenize='trigram', detail='none', columnsize=0);
CREATE TRIGGER IF NOT EXISTS idx_messages_ai AFTER INSERT ON idx_messages BEGIN INSERT INTO idx_messages_fts(rowid, dialogue_text) VALUES (new.msg_rowid, new.dialogue_text); INSERT INTO idx_messages_trigram(rowid, dialogue_text) VALUES (new.msg_rowid, new.dialogue_text); END;
CREATE TRIGGER IF NOT EXISTS idx_messages_ad AFTER DELETE ON idx_messages BEGIN INSERT INTO idx_messages_fts(idx_messages_fts, rowid, dialogue_text) VALUES ('delete', old.msg_rowid, old.dialogue_text); INSERT INTO idx_messages_trigram(idx_messages_trigram, rowid, dialogue_text) VALUES ('delete', old.msg_rowid, old.dialogue_text); END;
CREATE TRIGGER IF NOT EXISTS idx_messages_au AFTER UPDATE OF dialogue_text ON idx_messages BEGIN INSERT INTO idx_messages_fts(idx_messages_fts, rowid, dialogue_text) VALUES ('delete', old.msg_rowid, old.dialogue_text); INSERT INTO idx_messages_trigram(idx_messages_trigram, rowid, dialogue_text) VALUES ('delete', old.msg_rowid, old.dialogue_text); INSERT INTO idx_messages_fts(rowid, dialogue_text) VALUES (new.msg_rowid, new.dialogue_text); INSERT INTO idx_messages_trigram(rowid, dialogue_text) VALUES (new.msg_rowid, new.dialogue_text); END;";

pub const DDL_SCHEMA_CJK_BIGRAM: &str = "
CREATE INDEX IF NOT EXISTS idx_sessions_origin_seq ON idx_sessions(origin_kind, parent_relation, last_index_seq DESC, retracted_seq DESC);
CREATE INDEX IF NOT EXISTS idx_messages_sess_native ON idx_messages(session_uid, role, native_msg_id);
CREATE VIEW IF NOT EXISTS idx_messages_cjk_src AS SELECT msg_rowid, cjk_bigrams(dialogue_text) AS bigrams FROM idx_messages;
CREATE VIRTUAL TABLE IF NOT EXISTS idx_messages_cjk USING fts5(bigrams, content='idx_messages_cjk_src', content_rowid='msg_rowid', tokenize='unicode61 remove_diacritics 0', detail='none', columnsize=0);
CREATE TRIGGER IF NOT EXISTS idx_messages_cjk_ai AFTER INSERT ON idx_messages BEGIN INSERT INTO idx_messages_cjk(rowid, bigrams) VALUES (new.msg_rowid, cjk_bigrams(new.dialogue_text)); END;
CREATE TRIGGER IF NOT EXISTS idx_messages_cjk_ad AFTER DELETE ON idx_messages BEGIN INSERT INTO idx_messages_cjk(idx_messages_cjk, rowid, bigrams) VALUES ('delete', old.msg_rowid, cjk_bigrams(old.dialogue_text)); END;
CREATE TRIGGER IF NOT EXISTS idx_messages_cjk_au AFTER UPDATE OF dialogue_text ON idx_messages BEGIN INSERT INTO idx_messages_cjk(idx_messages_cjk, rowid, bigrams) VALUES ('delete', old.msg_rowid, cjk_bigrams(old.dialogue_text)); INSERT INTO idx_messages_cjk(rowid, bigrams) VALUES (new.msg_rowid, cjk_bigrams(new.dialogue_text)); END;
CREATE VIEW IF NOT EXISTS idx_doc_sections_cjk_src AS SELECT sec_rowid, cjk_bigrams(heading_path) AS heading_bigrams, cjk_bigrams(content_text) AS content_bigrams FROM idx_doc_sections;
CREATE VIRTUAL TABLE IF NOT EXISTS idx_doc_sections_cjk USING fts5(heading_bigrams, content_bigrams, content='idx_doc_sections_cjk_src', content_rowid='sec_rowid', tokenize='unicode61 remove_diacritics 0', detail='none', columnsize=0);
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_cjk_ai AFTER INSERT ON idx_doc_sections BEGIN INSERT INTO idx_doc_sections_cjk(rowid, heading_bigrams, content_bigrams) VALUES (new.sec_rowid, cjk_bigrams(new.heading_path), cjk_bigrams(new.content_text)); END;
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_cjk_ad AFTER DELETE ON idx_doc_sections BEGIN INSERT INTO idx_doc_sections_cjk(idx_doc_sections_cjk, rowid, heading_bigrams, content_bigrams) VALUES ('delete', old.sec_rowid, cjk_bigrams(old.heading_path), cjk_bigrams(old.content_text)); END;
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_cjk_au AFTER UPDATE OF heading_path, content_text ON idx_doc_sections BEGIN INSERT INTO idx_doc_sections_cjk(idx_doc_sections_cjk, rowid, heading_bigrams, content_bigrams) VALUES ('delete', old.sec_rowid, cjk_bigrams(old.heading_path), cjk_bigrams(old.content_text)); INSERT INTO idx_doc_sections_cjk(rowid, heading_bigrams, content_bigrams) VALUES (new.sec_rowid, cjk_bigrams(new.heading_path), cjk_bigrams(new.content_text)); END;";

pub fn extract_cjk_bigrams(s: &str) -> String {
    if s.len() < 6 {
        return String::new();
    }
    if !s.bytes().any(|b| b >= 0x80) {
        return String::new();
    }
    let mut sb = String::new();
    let mut stack_seen = [0u32; 64];
    let mut stack_len = 0usize;
    let mut heap_seen: Option<HashSet<u64>> = None;
    let mut prev: char = '\0';
    for r in s.chars() {
        if is_han(r) {
            if prev != '\0' {
                let inserted = if heap_seen.is_none()
                    && (prev as u32) <= 0xFFFF
                    && (r as u32) <= 0xFFFF
                {
                    let packed = ((prev as u32) << 16) | (r as u32);
                    if stack_seen[..stack_len].contains(&packed) {
                        false
                    } else if stack_len < stack_seen.len() {
                        stack_seen[stack_len] = packed;
                        stack_len += 1;
                        true
                    } else {
                        let mut set = HashSet::with_capacity(128);
                        for &p in &stack_seen {
                            let hi = (p >> 16) as u64;
                            let lo = (p & 0xFFFF) as u64;
                            set.insert((hi << 32) | lo);
                        }
                        let key = ((prev as u64) << 32) | (r as u64);
                        let ok = set.insert(key);
                        heap_seen = Some(set);
                        ok
                    }
                } else {
                    let set = heap_seen.get_or_insert_with(|| {
                        let mut hs = HashSet::with_capacity(64);
                        for &p in &stack_seen[..stack_len] {
                            let hi = (p >> 16) as u64;
                            let lo = (p & 0xFFFF) as u64;
                            hs.insert((hi << 32) | lo);
                        }
                        hs
                    });
                    let key = ((prev as u64) << 32) | (r as u64);
                    set.insert(key)
                };
                if inserted {
                    if sb.is_empty() {
                        sb.reserve(s.len().min(256));
                    } else {
                        sb.push(' ');
                    }
                    sb.push(prev);
                    sb.push(r);
                }
            }
            prev = r;
        } else {
            prev = '\0';
        }
    }
    sb
}

pub fn register_sqlite_functions(conn: &Connection) -> Result<(), IndexError> {
    conn.create_scalar_function(
        "cjk_bigrams",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let raw = ctx.get_raw(0);
            let out = match raw {
                ValueRef::Null => String::new(),
                ValueRef::Text(b) | ValueRef::Blob(b) => match std::str::from_utf8(b) {
                    Ok(s) => extract_cjk_bigrams(s),
                    Err(_) => extract_cjk_bigrams(&String::from_utf8_lossy(b)),
                },
                ValueRef::Integer(i) => extract_cjk_bigrams(&i.to_string()),
                ValueRef::Real(f) => extract_cjk_bigrams(&f.to_string()),
            };
            Ok(out)
        },
    )?;
    Ok(())
}

pub(crate) fn open_memory_uri_conn() -> Result<Connection, IndexError> {
    let conn = Connection::open_with_flags(
        ":memory:",
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    register_sqlite_functions(&conn)?;
    Ok(conn)
}

pub(crate) fn open_ro_uri_conn(uri_or_path: &str, use_uri: bool) -> Result<Connection, IndexError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if use_uri {
        flags |= OpenFlags::SQLITE_OPEN_URI;
    }
    let conn = Connection::open_with_flags(uri_or_path, flags)?;
    register_sqlite_functions(&conn)?;
    Ok(conn)
}

#[derive(Clone)]
pub(crate) struct CachedDocText {
    pub text: std::sync::Arc<String>,
    pub line_starts: std::sync::Arc<Vec<usize>>,
}

pub(crate) struct CachedDocLines {
    pub inode: i64,
    pub size: i64,
    pub mtime_ns: i64,
    pub byte_len: usize,
    pub doc: CachedDocText,
}

pub(crate) struct CachedReadFile {
    pub inode: i64,
    pub fh: File,
}

#[derive(Default)]
pub(crate) struct StoreCache {
    pub cp_cache: HashMap<String, FileCheckpoint>,
    pub cp_data_ver: i64,
    pub cp_ready: bool,
    pub last_canon_seq: i64,
    pub last_canon_dv: i64,
    pub canon_ready: bool,
    pub doc_cache: HashMap<String, CachedDocLines>,
    pub doc_cache_order: Vec<String>,
    pub doc_cache_bytes: usize,
    pub file_cache: HashMap<String, CachedReadFile>,
    pub file_cache_order: Vec<String>,
}

pub struct Store {
    pub(crate) db: Mutex<Connection>,
    pub(crate) path: String,
    pub(crate) mu: Mutex<StoreCache>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watermark {
    #[serde(rename = "scopeKey", default)]
    pub scope_key: String,
    #[serde(rename = "indexGeneration", default)]
    pub index_generation: String,
    #[serde(rename = "maxLastIndexSeq", default)]
    pub max_last_index_seq: i64,
    #[serde(rename = "maxRetractedSeq", default)]
    pub max_retracted_seq: i64,
    #[serde(
        rename = "documentVersion",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub document_version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileCheckpoint {
    pub file_id: i64,
    pub inode: i64,
    pub size_bytes: i64,
    pub mtime_ns: i64,
    pub byte_offset: i64,
    pub line_count: usize,
    pub parser_version: i32,
    pub agent: String,
    pub path: String,
    pub format_kind: String,
    pub tail_anchor_digest: String,
    pub sqlite_watermark: String,
    pub lifecycle_state: String,
    pub last_error: String,
    pub device_id: String,
    pub store_id: String,
    pub workspace_key: String,
    pub missing_time: bool,
    pub empty_fork: bool,
    pub legacy_replies: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInput {
    #[serde(
        rename = "SessionUID",
        alias = "sessionUid",
        alias = "session_uid",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub session_uid: String,
    #[serde(
        rename = "Agent",
        alias = "agent",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub agent: String,
    #[serde(
        rename = "NativeSessionID",
        alias = "nativeSessionId",
        alias = "native_session_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub native_session_id: String,
    #[serde(
        rename = "ParentSessionUID",
        alias = "parentSessionUid",
        alias = "parent_session_uid",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub parent_session_uid: String,
    #[serde(
        rename = "ParentRelation",
        alias = "parentRelation",
        alias = "parent_relation",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub parent_relation: String,
    #[serde(
        rename = "OriginKind",
        alias = "originKind",
        alias = "origin_kind",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub origin_kind: String,
    #[serde(
        rename = "Title",
        alias = "title",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub title: String,
    #[serde(
        rename = "ProjectName",
        alias = "projectName",
        alias = "project_name",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub project_name: String,
    #[serde(
        rename = "CWD",
        alias = "cwd",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub cwd: String,
    #[serde(
        rename = "GitBranch",
        alias = "gitBranch",
        alias = "git_branch",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub git_branch: String,
    #[serde(
        rename = "PrimaryModel",
        alias = "primaryModel",
        alias = "primary_model",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub primary_model: String,
    #[serde(
        rename = "Status",
        alias = "status",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub status: String,
    #[serde(
        rename = "DeviceID",
        alias = "deviceId",
        alias = "device_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub device_id: String,
    #[serde(
        rename = "StoreID",
        alias = "storeId",
        alias = "store_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub store_id: String,
    #[serde(
        rename = "WorkspaceKey",
        alias = "workspaceKey",
        alias = "workspace_key",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub workspace_key: String,
    #[serde(
        rename = "Refs",
        alias = "refs",
        default,
        serialize_with = "serialize_empty_vec_as_null",
        deserialize_with = "deserialize_null_default"
    )]
    pub refs: Vec<String>,
    #[serde(
        rename = "WithdrawnUIDs",
        alias = "withdrawnUids",
        alias = "withdrawn_uids",
        default,
        serialize_with = "serialize_empty_vec_as_null",
        deserialize_with = "deserialize_null_default"
    )]
    pub withdrawn_uids: Vec<String>,
    #[serde(
        rename = "Messages",
        alias = "messages",
        default,
        serialize_with = "serialize_empty_vec_as_null",
        deserialize_with = "deserialize_null_default"
    )]
    pub messages: Vec<MessageInput>,
}

fn serialize_empty_vec_as_null<T: Serialize, S: serde::Serializer>(
    v: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if v.is_empty() {
        serializer.serialize_none()
    } else {
        v.serialize(serializer)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageInput {
    #[serde(
        rename = "MessageUID",
        alias = "messageUid",
        alias = "message_uid",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub message_uid: String,
    #[serde(
        rename = "NativeMsgID",
        alias = "nativeMsgId",
        alias = "native_msg_id",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub native_msg_id: String,
    #[serde(
        rename = "Role",
        alias = "role",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub role: String,
    #[serde(
        rename = "TurnKind",
        alias = "turnKind",
        alias = "turn_kind",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub turn_kind: String,
    #[serde(
        rename = "CreatedAt",
        alias = "createdAt",
        alias = "created_at",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub created_at: String,
    #[serde(
        rename = "DialogueText",
        alias = "dialogueText",
        alias = "dialogue_text",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub dialogue_text: String,
    #[serde(
        rename = "LocatorKind",
        alias = "locatorKind",
        alias = "locator_kind",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub locator_kind: String,
    #[serde(
        rename = "SourceLocator",
        alias = "sourceLocator",
        alias = "source_locator",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub source_locator: String,
    #[serde(
        rename = "Ordinal",
        alias = "ordinal",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub ordinal: i32,
}

#[derive(Debug, Clone, Default)]
pub struct FileBatch {
    pub file: FileCheckpoint,
    pub sessions: Vec<SessionInput>,
    pub full_session_scan: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CommitStats {
    pub generation: String,
    pub global_seq: i64,
    pub sessions_updated: usize,
    pub messages_written: usize,
    pub messages_removed: usize,
    pub touched_cwds: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStats {
    pub agent: String,
    pub files: usize,
    pub sessions: usize,
    pub messages: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    #[serde(rename = "dbPath")]
    pub db_path: String,
    #[serde(rename = "dbSizeBytes")]
    pub db_size_bytes: i64,
    #[serde(rename = "indexGeneration")]
    pub index_generation: String,
    #[serde(rename = "globalIndexSeq")]
    pub global_index_seq: i64,
    pub files: usize,
    pub sessions: usize,
    pub messages: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub docs: usize,
    #[serde(
        rename = "docSections",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub doc_sections: usize,
    #[serde(
        rename = "routeStores",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub route_stores: usize,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub agents: Vec<AgentStats>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub repaired: bool,
    #[serde(
        rename = "ftsIntegrityOk",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub fts_integrity_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formats: Option<serde_json::Value>,
}

pub fn user_home_dir() -> Result<PathBuf, IndexError> {
    if let Some(h) = std::env::var_os("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    #[cfg(windows)]
    if let Some(h) = std::env::var_os("USERPROFILE") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    Err(IndexError::msg("cannot determine user home directory"))
}

pub fn default_db_path() -> Result<String, IndexError> {
    let home = user_home_dir()?;
    Ok(home
        .join(".mnemon")
        .join("index.db")
        .to_string_lossy()
        .into_owned())
}

pub(crate) fn resolve_store_path(path: &str) -> Result<String, IndexError> {
    if !path.is_empty() {
        Ok(path.to_string())
    } else {
        default_db_path()
    }
}

pub(crate) fn sqlite_uri(path: &str, raw_query: &str) -> String {
    fi_uri(path, raw_query)
}

pub(crate) fn now_rfc3339_nano() -> String {
    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    if let Some(without_z) = ts.strip_suffix('Z') {
        if let Some((head, frac)) = without_z.split_once('.') {
            let trimmed = frac.trim_end_matches('0');
            if trimmed.is_empty() {
                return format!("{head}Z");
            }
            return format!("{head}.{trimmed}Z");
        }
    }
    ts
}

pub fn random_hex(n_bytes: usize) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut buf = vec![0u8; n_bytes];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return hex::encode(&buf);
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(now_rfc3339_nano().as_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let sum = hasher.finalize();
    let take = n_bytes.min(sum.len());
    hex::encode(&sum[..take])
}

pub fn content_sha256(text: &str) -> String {
    bytes_sha256_16(text.as_bytes())
}

pub fn bytes_sha256_16(raw: &[u8]) -> String {
    let sum = Sha256::digest(raw);
    hex::encode(&sum[..16])
}

pub(crate) fn sql_placeholders(n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let mut s = String::with_capacity(n * 2 - 1);
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push('?');
    }
    s
}

pub(crate) fn db_table_has_column(
    conn: &Connection,
    schema_prefix: &str,
    table: &str,
    col: &str,
) -> bool {
    let q = if schema_prefix.is_empty() {
        format!("PRAGMA table_info({table})")
    } else {
        format!("PRAGMA {schema_prefix}.table_info({table})")
    };
    let Ok(mut stmt) = conn.prepare(&q) else {
        return false;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return false;
    };
    while let Ok(Some(row)) = rows.next() {
        if let Ok(name) = row.get::<_, String>(1) {
            if name == col {
                return true;
            }
        }
    }
    false
}

fn is_v3_fully_migrated(conn: &Connection) -> bool {
    let obj_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','view','trigger') AND name IN ('idx_meta','idx_files','idx_sessions','idx_messages','idx_messages_fts','idx_messages_trigram','idx_messages_cjk','idx_docs','idx_doc_sections','idx_doc_sections_fts','idx_doc_sections_trigram','idx_doc_sections_cjk','idx_route_stores','idx_route_catalog','idx_messages_ai','idx_messages_cjk_ai','idx_doc_sections_ai','idx_doc_sections_cjk_ai')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if obj_cnt < 18 {
        return false;
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT key, value FROM idx_meta WHERE key IN ('schema_version','index_generation','global_index_seq','inserted_since_merge','noise_cleanup_v1','cjk_bigram_v1')",
    ) else {
        return false;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return false;
    };
    let mut saw_ver = false;
    let mut saw_gen = false;
    let mut saw_seq = false;
    let mut saw_merge = false;
    let mut saw_noise = false;
    let mut saw_cjk = false;
    while let Ok(Some(r)) = rows.next() {
        let Ok(k) = r.get::<_, String>(0) else {
            return false;
        };
        let Ok(v) = r.get::<_, String>(1) else {
            return false;
        };
        match k.as_str() {
            "schema_version" => {
                if v.trim() != "3" {
                    return false;
                }
                saw_ver = true;
            }
            "index_generation" => {
                if v.trim().is_empty() {
                    return false;
                }
                saw_gen = true;
            }
            "global_index_seq" => saw_seq = true,
            "inserted_since_merge" => saw_merge = true,
            "noise_cleanup_v1" => saw_noise = v == "1",
            "cjk_bigram_v1" => saw_cjk = v == "1",
            _ => {}
        }
    }
    if !(saw_ver && saw_gen && saw_seq && saw_merge && saw_noise && saw_cjk) {
        return false;
    }
    db_table_has_column(conn, "", "idx_sessions", "workspace_key")
        && db_table_has_column(conn, "", "idx_files", "workspace_key")
        && db_table_has_column(conn, "", "idx_docs", "mime")
        && db_table_has_column(conn, "", "idx_doc_sections", "meta_json")
}

impl Store {
    pub fn open(path: &str) -> Result<Self, IndexError> {
        let path = resolve_store_path(path)?;
        if let Some(parent) = Path::new(&path).parent() {
            if !parent.as_os_str().is_empty() {
                crate::create_dir_all_0700(parent)
                    .map_err(|e| IndexError::msg(format!("create index dir: {e}")))?;
            }
        }
        let remove_stale_wal = match fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Ok(fi) if fi.len() == 0 => true,
            _ => false,
        };
        if remove_stale_wal {
            let _ = fs::remove_file(format!("{path}-wal"));
            let _ = fs::remove_file(format!("{path}-shm"));
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| IndexError::msg(format!("open index db: {e}")))?;
        conn.set_prepared_statement_cache_capacity(128);
        register_sqlite_functions(&conn)?;
        conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS as u64))?;
        let pragmas = format!(
            "PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}; PRAGMA page_size=16384; PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA journal_size_limit=8388608; PRAGMA wal_autocheckpoint=1000; PRAGMA cache_size=-2000; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;"
        );
        conn.execute_batch(&pragmas)?;
        if !remove_stale_wal && is_v3_fully_migrated(&conn) {
            return Ok(Self {
                db: Mutex::new(conn),
                path,
                mu: Mutex::new(StoreCache::default()),
            });
        }
        conn.execute_batch(DDL_SCHEMA_V2)?;
        let store = Self {
            db: Mutex::new(conn),
            path,
            mu: Mutex::new(StoreCache::default()),
        };
        store.ensure_meta()?;
        store.ensure_migrations()?;
        Ok(store)
    }

    pub fn open_read_only(path: &str) -> Result<Self, IndexError> {
        let path = resolve_store_path(path)?;
        fs::metadata(&path).map_err(|e| IndexError::msg(format!("open index db ro: {e}")))?;
        let conn = open_ro_uri_conn(&path, false)
            .map_err(|e| IndexError::msg(format!("open index db ro: {e}")))?;
        conn.set_prepared_statement_cache_capacity(64);
        let _ = conn.execute_batch(&format!(
            "PRAGMA busy_timeout={DEFAULT_BUSY_TIMEOUT_MS}; PRAGMA query_only=ON; PRAGMA cache_size=-2000;"
        ));
        Ok(Self {
            db: Mutex::new(conn),
            path,
            mu: Mutex::new(StoreCache::default()),
        })
    }

    pub fn close(&self) -> Result<(), IndexError> {
        let mut cache = self.mu.lock();
        cache.file_cache.clear();
        cache.file_cache_order.clear();
        cache.doc_cache.clear();
        cache.doc_cache_order.clear();
        cache.doc_cache_bytes = 0;
        cache.cp_cache.clear();
        cache.cp_ready = false;
        Ok(())
    }

    pub(crate) fn invalidate_checkpoint_cache(&self) {
        self.mu.lock().cp_ready = false;
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn with_conn<T, F: FnOnce(&Connection) -> Result<T, IndexError>>(
        &self,
        f: F,
    ) -> Result<T, IndexError> {
        let conn = self.db.lock();
        f(&conn)
    }

    pub(crate) fn with_tx<T, F: FnOnce(&Transaction<'_>) -> Result<T, IndexError>>(
        &self,
        f: F,
    ) -> Result<T, IndexError> {
        let mut conn = self.db.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn ensure_meta(&self) -> Result<(), IndexError> {
        let conn = self.db.lock();
        let now = now_rfc3339_nano();
        let gen = random_hex(8);
        for (k, v) in [
            ("schema_version", SCHEMA_VERSION.to_string()),
            ("index_generation", gen),
            ("global_index_seq", "0".to_string()),
            ("inserted_since_merge", "0".to_string()),
        ] {
            conn.execute(
                "INSERT OR IGNORE INTO idx_meta(key,value,updated_at) VALUES (?1,?2,?3)",
                params![k, v, now],
            )
            .map_err(|e| IndexError::msg(format!("init idx_meta {k}: {e}")))?;
        }
        if let Some(got_ver) = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            if let Ok(v) = got_ver.trim().parse::<i32>() {
                if !(2..=SCHEMA_VERSION).contains(&v) {
                    return Err(IndexError::msg(format!(
                        "index schema_version mismatch: db={v} want={SCHEMA_VERSION}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn ensure_migrations(&self) -> Result<(), IndexError> {
        let conn = self.db.lock();
        let mut stmts: Vec<&str> = Vec::new();
        let added_origin = !db_table_has_column(&conn, "", "idx_sessions", "origin_kind");
        let added_turn = !db_table_has_column(&conn, "", "idx_messages", "turn_kind");
        if added_origin {
            stmts.push(
                "ALTER TABLE idx_sessions ADD COLUMN origin_kind TEXT NOT NULL DEFAULT 'human'",
            );
        }
        if added_turn {
            stmts.push(
                "ALTER TABLE idx_messages ADD COLUMN turn_kind TEXT NOT NULL DEFAULT 'human'",
            );
        }
        stmts.extend([
            "CREATE INDEX IF NOT EXISTS idx_sessions_cwd_origin_seq ON idx_sessions(cwd, origin_kind, last_index_seq DESC)",
            "CREATE INDEX IF NOT EXISTS idx_messages_sess_turn ON idx_messages(session_uid, turn_kind, ordinal)",
            "CREATE INDEX IF NOT EXISTS idx_messages_sha_turn ON idx_messages(content_sha256, role, turn_kind, msg_rowid DESC)",
        ]);
        if added_origin {
            stmts.push("UPDATE idx_sessions SET origin_kind='subagent' WHERE parent_relation='subagent' AND COALESCE(origin_kind,'human')='human'");
        }
        if added_turn {
            stmts.extend([
                "UPDATE idx_messages SET turn_kind='automated' WHERE role='user' AND (dialogue_text LIKE '<heartbeat>%' OR dialogue_text LIKE '<heartbeat %' OR dialogue_text LIKE '<automation_id>%' OR dialogue_text LIKE '<scheduled-task>%' OR dialogue_text LIKE '<scheduled-task %' OR dialogue_text LIKE '<cron-trigger>%' OR dialogue_text LIKE '<cron-trigger %' OR dialogue_text LIKE '<system-reminder>%' OR dialogue_text LIKE '<system-reminder %' OR dialogue_text LIKE '<task-notification>%' OR dialogue_text LIKE '<task-notification %')",
                "UPDATE idx_messages SET turn_kind='automated' WHERE role='assistant' AND EXISTS (SELECT 1 FROM idx_messages u WHERE u.session_uid=idx_messages.session_uid AND u.role='user' AND u.turn_kind='automated' AND u.ordinal=(SELECT MAX(u2.ordinal) FROM idx_messages u2 WHERE u2.session_uid=idx_messages.session_uid AND u2.role='user' AND u2.ordinal<idx_messages.ordinal))",
                "UPDATE idx_sessions SET origin_kind='automated' WHERE COALESCE(origin_kind,'human')='human' AND EXISTS (SELECT 1 FROM idx_messages m WHERE m.session_uid=idx_sessions.session_uid AND m.role='user') AND NOT EXISTS (SELECT 1 FROM idx_messages m WHERE m.session_uid=idx_sessions.session_uid AND m.role='user' AND COALESCE(m.turn_kind,'human')='human')",
            ]);
        }
        for st in stmts {
            conn.execute_batch(st)?;
        }

        let v3_cols = [
            ("idx_files", "device_id", "TEXT NOT NULL DEFAULT 'local'"),
            ("idx_files", "store_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("idx_files", "workspace_key", "TEXT NOT NULL DEFAULT ''"),
            ("idx_sessions", "device_id", "TEXT NOT NULL DEFAULT 'local'"),
            ("idx_sessions", "store_id", "TEXT NOT NULL DEFAULT 'default'"),
            ("idx_sessions", "workspace_key", "TEXT NOT NULL DEFAULT ''"),
        ];
        for (tbl, col, spec) in v3_cols {
            if !db_table_has_column(&conn, "", tbl, col) {
                conn.execute_batch(&format!("ALTER TABLE {tbl} ADD COLUMN {col} {spec}"))
                    .map_err(|e| IndexError::msg(format!("migrate {tbl}.{col}: {e}")))?;
            }
        }
        for idx_stmt in [
            "CREATE INDEX IF NOT EXISTS idx_files_dev_store_path ON idx_files(device_id, store_id, path)",
            "CREATE INDEX IF NOT EXISTS idx_sessions_dev_ws_seq ON idx_sessions(device_id, workspace_key, last_index_seq DESC)",
            DDL_SCHEMA_V3_ADDON,
        ] {
            conn.execute_batch(idx_stmt)
                .map_err(|e| IndexError::msg(format!("migrate v3 ddl: {e}")))?;
        }
        let v3_doc_cols = [
            ("idx_docs", "uri", "TEXT NOT NULL DEFAULT ''"),
            ("idx_docs", "mime", "TEXT NOT NULL DEFAULT 'text/markdown'"),
            ("idx_docs", "provider", "TEXT NOT NULL DEFAULT ''"),
            ("idx_doc_sections", "anchor", "TEXT NOT NULL DEFAULT ''"),
            ("idx_doc_sections", "meta_json", "TEXT NOT NULL DEFAULT '{}'"),
        ];
        for (tbl, col, spec) in v3_doc_cols {
            if !db_table_has_column(&conn, "", tbl, col) {
                conn.execute_batch(&format!("ALTER TABLE {tbl} ADD COLUMN {col} {spec}"))
                    .map_err(|e| IndexError::msg(format!("migrate {tbl}.{col}: {e}")))?;
            }
        }

        let cleanup_done: String = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='noise_cleanup_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        if cleanup_done != "1" {
            let now = now_rfc3339_nano();
            let cleanup_stmts = [
                "DELETE FROM idx_messages WHERE dialogue_text LIKE '[external_agent_tool_result]%' OR dialogue_text LIKE '<tool_response>%' OR dialogue_text LIKE '<tool_response %' OR dialogue_text LIKE '<function_response>%' OR dialogue_text LIKE '<tool_output>%'",
                "UPDATE idx_messages SET turn_kind='automated' WHERE COALESCE(turn_kind,'human')='human' AND (trim(dialogue_text) IN ('NO_REPLY','HEARTBEAT_OK') OR dialogue_text LIKE '<heartbeat>%' OR dialogue_text LIKE '<heartbeat %' OR dialogue_text LIKE '<automation_id>%' OR dialogue_text LIKE '<scheduled-task>%' OR dialogue_text LIKE '<cron-trigger>%' OR dialogue_text LIKE '<recommended_plugins>%' OR dialogue_text LIKE '<recommended_plugins %' OR dialogue_text LIKE '<environment_context>%' OR dialogue_text LIKE '<INSTRUCTIONS>%')",
                "UPDATE idx_messages SET turn_kind='automated' WHERE role='assistant' AND COALESCE(turn_kind,'human')='human' AND EXISTS (SELECT 1 FROM idx_messages u WHERE u.session_uid=idx_messages.session_uid AND u.role='user' AND u.turn_kind='automated' AND u.ordinal=(SELECT MAX(u2.ordinal) FROM idx_messages u2 WHERE u2.session_uid=idx_messages.session_uid AND u.role='user' AND u2.ordinal<idx_messages.ordinal))",
                "UPDATE idx_sessions SET origin_kind='automated' WHERE COALESCE(origin_kind,'human')='human' AND EXISTS (SELECT 1 FROM idx_messages m WHERE m.session_uid=idx_sessions.session_uid AND m.role='user') AND NOT EXISTS (SELECT 1 FROM idx_messages m WHERE m.session_uid=idx_sessions.session_uid AND m.role='user' AND COALESCE(m.turn_kind,'human')='human')",
                "UPDATE idx_messages SET turn_kind='duplicate' WHERE COALESCE(turn_kind,'human')='human' AND byte_len>=48 AND content_sha256<>'' AND msg_rowid NOT IN (SELECT MAX(m2.msg_rowid) FROM idx_messages m2 JOIN idx_sessions s2 ON s2.session_uid=m2.session_uid WHERE COALESCE(m2.turn_kind,'human')='human' AND m2.byte_len>=48 AND m2.content_sha256<>'' GROUP BY s2.cwd, m2.role, m2.content_sha256)",
            ];
            for cs in cleanup_stmts {
                conn.execute_batch(cs)
                    .map_err(|e| IndexError::msg(format!("noise_cleanup_v1: {e}")))?;
            }
            let _ = conn.execute(
                "INSERT INTO idx_meta(key,value,updated_at) VALUES('noise_cleanup_v1','1',?1) ON CONFLICT(key) DO UPDATE SET value='1',updated_at=excluded.updated_at",
                params![now],
            );
        }

        conn.execute_batch(DDL_SCHEMA_CJK_BIGRAM)
            .map_err(|e| IndexError::msg(format!("migrate cjk bigram ddl: {e}")))?;

        let cjk_done: String = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='cjk_bigram_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        if cjk_done != "1" {
            let now = now_rfc3339_nano();
            let has_msg: i32 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM idx_messages LIMIT 1)",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if has_msg != 0 {
                conn.execute_batch("INSERT INTO idx_messages_cjk(idx_messages_cjk) VALUES ('rebuild')")
                    .map_err(|e| IndexError::msg(format!("backfill idx_messages_cjk: {e}")))?;
            }
            let has_sec: i32 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM idx_doc_sections LIMIT 1)",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if has_sec != 0 {
                conn.execute_batch(
                    "INSERT INTO idx_doc_sections_cjk(idx_doc_sections_cjk) VALUES ('rebuild')",
                )
                .map_err(|e| IndexError::msg(format!("backfill idx_doc_sections_cjk: {e}")))?;
            }
            let _ = conn.execute(
                "INSERT INTO idx_meta(key,value,updated_at) VALUES('cjk_bigram_v1','1',?1) ON CONFLICT(key) DO UPDATE SET value='1',updated_at=excluded.updated_at",
                params![now],
            );
        }
        conn.execute(
            "UPDATE idx_meta SET value=?1,updated_at=?2 WHERE key='schema_version'",
            params![SCHEMA_VERSION.to_string(), now_rfc3339_nano()],
        )?;
        Ok(())
    }

    pub fn generation(&self) -> Result<String, IndexError> {
        let conn = self.db.lock();
        let gen = conn.query_row(
            "SELECT value FROM idx_meta WHERE key='index_generation'",
            [],
            |r| r.get::<_, String>(0),
        )?;
        Ok(gen)
    }

    pub fn scope_watermark(&self, scope: &Scope) -> Result<Watermark, IndexError> {
        let conn = self.db.lock();
        let gen: String = conn.query_row(
            "SELECT value FROM idx_meta WHERE key='index_generation'",
            [],
            |r| r.get(0),
        )?;
        let has_origin = db_table_has_column(&conn, "", "idx_sessions", "origin_kind");
        let has_docs = db_schema_has_table(&conn, "", "idx_docs");
        let (wm, _) = query_scope_watermark_and_count(
            &conn,
            "",
            &scope.key(),
            &gen,
            scope,
            has_origin,
            has_docs,
        )?;
        Ok(wm)
    }

    pub fn get_file_checkpoint(&self, path: &str) -> Result<Option<FileCheckpoint>, IndexError> {
        let conn = self.db.lock();
        let sql = format!("SELECT {CHECKPOINT_COLS} FROM idx_files WHERE path=?1");
        conn.query_row(&sql, params![path], scan_file_checkpoint_row)
            .optional()
            .map_err(IndexError::from)
    }

    pub fn load_file_checkpoints(&self) -> Result<HashMap<String, FileCheckpoint>, IndexError> {
        let conn = self.db.lock();
        let dv: i64 = conn
            .prepare_cached("PRAGMA data_version")
            .and_then(|mut st| st.query_row([], |r| r.get(0)))
            .unwrap_or(0);
        {
            let cache = self.mu.lock();
            if cache.cp_ready && cache.cp_data_ver == dv {
                return Ok(cache.cp_cache.clone());
            }
        }
        let mut stmt = conn.prepare_cached(LOAD_CHECKPOINTS_SQL)?;
        let rows = stmt.query_map([], scan_file_checkpoint_row)?;
        let mut out = HashMap::with_capacity(256);
        for item in rows {
            let fc = item?;
            out.insert(fc.path.clone(), fc);
        }
        {
            let mut cache = self.mu.lock();
            cache.cp_cache = out.clone();
            cache.cp_data_ver = dv;
            cache.cp_ready = true;
        }
        Ok(out)
    }

    pub fn commit_file_batch(&self, batch: FileBatch) -> Result<CommitStats, IndexError> {
        let (stats, _) = self.commit_file_batches(vec![batch])?;
        Ok(stats)
    }

    pub(crate) fn commit_file_batches(
        &self,
        batches: Vec<FileBatch>,
    ) -> Result<(CommitStats, Vec<FileCheckpoint>), IndexError> {
        if batches.is_empty() {
            return Ok((CommitStats::default(), Vec::new()));
        }
        let mut since_merge = 0i64;
        let mut committed_cps = Vec::with_capacity(batches.len());
        let stats = self.with_tx(|tx| {
            let now = now_rfc3339_nano();
            let (gen, mut global_seq, mut sm) = read_meta_seqs_tx(tx)?;
            let orig_seq = global_seq;
            let orig_sm = sm;
            let mut st = CommitStats {
                generation: gen,
                ..Default::default()
            };
            let mut cwd_set = HashSet::new();
            let mut seen_sess = HashSet::new();

            for batch in &batches {
                let (file_id, existed_in_db) = upsert_file_with_exists_tx(tx, &batch.file, &now)?;
                let mut committed_cp = batch.file.clone();
                committed_cp.file_id = file_id;
                if committed_cp.lifecycle_state.is_empty() {
                    committed_cp.lifecycle_state = "active".to_string();
                }
                committed_cp.parser_version = committed_cp.parser_version.max(1);
                if committed_cp.device_id.trim().is_empty() {
                    committed_cp.device_id = "local".to_string();
                } else {
                    committed_cp.device_id = committed_cp.device_id.trim().to_string();
                }
                if committed_cp.store_id.trim().is_empty() {
                    committed_cp.store_id = "default".to_string();
                } else {
                    committed_cp.store_id = committed_cp.store_id.trim().to_string();
                }
                committed_cps.push(committed_cp);

                seen_sess.clear();
                for sess in &batch.sessions {
                    if sess.session_uid.is_empty() || sess.agent.is_empty() {
                        continue;
                    }
                    seen_sess.insert(sess.session_uid.clone());
                    commit_session_tx(
                        tx,
                        sess,
                        file_id,
                        batch.full_session_scan,
                        &now,
                        &mut global_seq,
                        &mut sm,
                        &mut st,
                        &mut cwd_set,
                    )?;
                }
                if batch.full_session_scan && existed_in_db {
                    retract_file_sessions_tx(
                        tx,
                        file_id,
                        Some(&seen_sess),
                        &now,
                        &mut global_seq,
                        &mut st,
                        &mut cwd_set,
                    )?;
                }
            }

            if sm >= FTS_MERGE_THRESHOLD {
                for tbl in [
                    "idx_messages_fts",
                    "idx_messages_trigram",
                    "idx_messages_cjk",
                ] {
                    let _ = tx.execute_batch(&format!(
                        "INSERT INTO {tbl}({tbl},rank) VALUES ('merge',64)"
                    ));
                }
                sm = 0;
            }
            if global_seq != orig_seq || sm != orig_sm {
                let mut meta_stmt = tx.prepare_cached(
                    "UPDATE idx_meta SET value=?1,updated_at=?2 WHERE key=?3",
                )?;
                if global_seq != orig_seq {
                    meta_stmt.execute(params![global_seq.to_string(), now, "global_index_seq"])?;
                }
                if sm != orig_sm {
                    meta_stmt.execute(params![sm.to_string(), now, "inserted_since_merge"])?;
                }
            }
            since_merge = sm;
            st.global_seq = global_seq;
            st.touched_cwds = sorted_set_keys(&cwd_set);
            Ok(st)
        })?;

        let dv: i64 = {
            let conn = self.db.lock();
            conn.prepare_cached("PRAGMA data_version")
                .and_then(|mut st| st.query_row([], |r| r.get(0)))
                .unwrap_or(0)
        };
        {
            let mut cache = self.mu.lock();
            if cache.cp_ready && cache.cp_data_ver == dv {
                for cp in &committed_cps {
                    if !cp.path.is_empty() {
                        cache.cp_cache.insert(cp.path.clone(), cp.clone());
                    }
                }
            } else {
                cache.cp_ready = false;
            }
        }
        if since_merge >= FTS_MERGE_THRESHOLD {
            let _ = self.merge_fts();
        }
        Ok((stats, committed_cps))
    }

    pub(crate) fn merge_fts(&self) -> Result<(), IndexError> {
        self.with_tx(|tx| {
            for tbl in [
                "idx_messages_fts",
                "idx_messages_trigram",
                "idx_messages_cjk",
                "idx_doc_sections_fts",
                "idx_doc_sections_trigram",
                "idx_doc_sections_cjk",
            ] {
                let _ = tx.execute_batch(&format!(
                    "INSERT INTO {tbl}({tbl},rank) VALUES ('merge',64)"
                ));
            }
            tx.prepare_cached(
                "UPDATE idx_meta SET value='0',updated_at=?1 WHERE key='inserted_since_merge'",
            )?
            .execute(params![now_rfc3339_nano()])?;
            Ok(())
        })
    }

    pub fn repair(&self) -> Result<bool, IndexError> {
        let conn = self.db.lock();
        let mut fts_ok = true;
        for tbl in [
            "idx_messages_fts",
            "idx_messages_trigram",
            "idx_messages_cjk",
            "idx_doc_sections_fts",
            "idx_doc_sections_trigram",
            "idx_doc_sections_cjk",
        ] {
            let exists: i32 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE name=?1",
                    params![tbl],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if exists == 0 {
                continue;
            }
            if conn
                .execute_batch(&format!("INSERT INTO {tbl}({tbl}) VALUES ('integrity-check')"))
                .is_err()
            {
                fts_ok = false;
                conn.execute_batch(&format!("INSERT INTO {tbl}({tbl}) VALUES ('rebuild')"))
                    .map_err(|e| IndexError::msg(format!("rebuild {tbl}: {e}")))?;
            }
        }
        let _ = conn.execute_batch(
            "PRAGMA incremental_vacuum(256); PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);",
        );
        Ok(fts_ok)
    }

    pub fn status(&self, repair: bool) -> Result<StatusReport, IndexError> {
        let mut rep = StatusReport {
            schema_version: SCHEMA_VERSION,
            db_path: self.path.clone(),
            db_size_bytes: 0,
            index_generation: String::new(),
            global_index_seq: 0,
            files: 0,
            sessions: 0,
            messages: 0,
            docs: 0,
            doc_sections: 0,
            route_stores: 0,
            agents: Vec::new(),
            repaired: false,
            fts_integrity_ok: None,
            formats: None,
        };
        if repair {
            let ok = self.repair()?;
            rep.repaired = true;
            rep.fts_integrity_ok = Some(ok);
        }
        if let Ok(fi) = fs::metadata(&self.path) {
            rep.db_size_bytes = fi.len() as i64;
        }
        let conn = self.db.lock();
        rep.index_generation = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='index_generation'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let seq_str: String = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='global_index_seq'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        rep.global_index_seq = seq_str.parse::<i64>().unwrap_or(0);
        if let Ok((f, s, m)) = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM idx_files),(SELECT COUNT(*) FROM idx_sessions),(SELECT COUNT(*) FROM idx_messages)",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
        ) {
            rep.files = f.max(0) as usize;
            rep.sessions = s.max(0) as usize;
            rep.messages = m.max(0) as usize;
        }
        if let Ok((d, ds, rs)) = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM idx_docs WHERE status='active'),(SELECT COUNT(*) FROM idx_doc_sections),(SELECT COUNT(*) FROM idx_route_stores WHERE enabled=1)",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
        ) {
            rep.docs = d.max(0) as usize;
            rep.doc_sections = ds.max(0) as usize;
            rep.route_stores = rs.max(0) as usize;
        }
        if let Ok(mut stmt) = conn.prepare(
            "SELECT s.agent,(SELECT COUNT(*) FROM idx_files f WHERE f.agent=s.agent),COUNT(DISTINCT s.session_uid),COALESCE(SUM(s.message_count),0) FROM idx_sessions s GROUP BY s.agent ORDER BY s.agent",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(AgentStats {
                    agent: r.get(0)?,
                    files: r.get::<_, i64>(1)?.max(0) as usize,
                    sessions: r.get::<_, i64>(2)?.max(0) as usize,
                    messages: r.get::<_, i64>(3)?.max(0) as usize,
                })
            }) {
                for a in rows.flatten() {
                    rep.agents.push(a);
                }
            }
        }
        Ok(rep)
    }

    pub fn restore_log_times(
        &self,
        cp: &FileCheckpoint,
        version: i32,
        sessions: &[SessionInput],
    ) -> Result<(), IndexError> {
        let res = self.with_tx(|tx| {
            let n = tx.execute(
                "UPDATE idx_files SET parser_version=?1 WHERE file_id=?2 AND inode=?3 AND parser_version=?4 AND byte_offset=?5",
                params![version, cp.file_id, cp.inode, cp.parser_version, cp.byte_offset],
            )?;
            if n != 1 {
                return Err(IndexError::msg("timestamp repair: stale file checkpoint"));
            }
            for sess in sessions {
                let mut changed = false;
                for m in &sess.messages {
                    if m.created_at.is_empty() {
                        continue;
                    }
                    let updated = restore_message_time_tx(
                        tx,
                        cp.file_id,
                        &sess.session_uid,
                        m,
                        &content_sha256(&m.dialogue_text),
                    )?;
                    changed = changed || updated;
                }
                if !changed {
                    continue;
                }
                let (start, end) = recompute_session_time_bounds_tx(tx, &sess.session_uid)?;
                tx.execute(
                    "UPDATE idx_sessions SET started_at=?1,ended_at=?2 WHERE session_uid=?3",
                    params![start, end, sess.session_uid],
                )?;
            }
            Ok(())
        });
        self.invalidate_checkpoint_cache();
        res
    }

    pub fn canonicalize_stored_cwds(&self) -> Result<usize, IndexError> {
        let (dv, cur_seq, pairs) = {
            let conn = self.db.lock();
            let dv: i64 = conn
                .query_row("PRAGMA data_version", [], |r| r.get(0))
                .unwrap_or(0);
            let seq_str: String = conn
                .query_row(
                    "SELECT value FROM idx_meta WHERE key='global_index_seq'",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or_default();
            let cur_seq = seq_str.parse::<i64>().unwrap_or(0);
            {
                let cache = self.mu.lock();
                if cache.canon_ready && cache.last_canon_seq == cur_seq && cache.last_canon_dv == dv
                {
                    return Ok(0);
                }
            }
            let mut stmt =
                conn.prepare_cached("SELECT DISTINCT cwd FROM idx_sessions WHERE cwd<>''")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut pairs = Vec::new();
            for raw in rows.flatten() {
                if !raw.is_empty() {
                    let canon = canonical_cwd(&raw);
                    if !canon.is_empty() && canon != raw {
                        pairs.push((raw, canon));
                    }
                }
            }
            (dv, cur_seq, pairs)
        };
        if pairs.is_empty() {
            let mut cache = self.mu.lock();
            cache.last_canon_seq = cur_seq;
            cache.last_canon_dv = dv;
            cache.canon_ready = true;
            return Ok(0);
        }
        let updated = self.with_tx(|tx| {
            let now = now_rfc3339_nano();
            let mut upd = 0usize;
            for (raw, canon) in &pairs {
                let n = tx.execute(
                    "UPDATE idx_sessions SET cwd=?1,updated_at=?2 WHERE cwd=?3",
                    params![canon, now, raw],
                )?;
                upd += n;
            }
            Ok(upd)
        })?;
        {
            let mut cache = self.mu.lock();
            cache.last_canon_seq = cur_seq;
            cache.last_canon_dv = dv;
            cache.canon_ready = true;
        }
        Ok(updated)
    }

    pub fn retract_files_by_ids(
        &self,
        file_ids: &[i64],
        mark_missing: bool,
    ) -> Result<CommitStats, IndexError> {
        if file_ids.is_empty() {
            return Ok(CommitStats::default());
        }
        let res = self.with_tx(|tx| {
            let (gen, mut global_seq, _) = read_meta_seqs_tx(tx)?;
            let now = now_rfc3339_nano();
            let mut stats = CommitStats {
                generation: gen,
                ..Default::default()
            };
            let mut cwd_set = HashSet::new();

            if file_ids.len() == 1 {
                let fid = file_ids[0];
                retract_file_sessions_tx(
                    tx,
                    fid,
                    None,
                    &now,
                    &mut global_seq,
                    &mut stats,
                    &mut cwd_set,
                )?;
                if mark_missing {
                    let _ = tx
                        .prepare_cached(
                            "UPDATE idx_files SET lifecycle_state='missing',byte_offset=0,size_bytes=0,updated_at=?1 WHERE file_id=?2",
                        )?
                        .execute(params![now, fid]);
                }
            } else {
                let mut by_fid: HashMap<i64, Vec<String>> = HashMap::with_capacity(file_ids.len());
                for chunk in file_ids.chunks(200) {
                    let ph = sql_placeholders(chunk.len());
                    let q = format!(
                        "SELECT DISTINCT source_file_id, session_uid FROM idx_messages WHERE source_file_id IN ({ph})"
                    );
                    let mut stmt = tx.prepare(&q)?;
                    let mut rows = stmt.query(params_from_iter(chunk.iter()))?;
                    while let Some(r) = rows.next()? {
                        let fid: i64 = r.get(0)?;
                        let suid: String = r.get(1)?;
                        if !suid.is_empty() {
                            by_fid.entry(fid).or_default().push(suid);
                        }
                    }
                }
                for &fid in file_ids {
                    if let Some(suids) = by_fid.get(&fid) {
                        retract_known_file_sessions_tx(
                            tx,
                            fid,
                            suids,
                            &now,
                            &mut global_seq,
                            &mut stats,
                            &mut cwd_set,
                        )?;
                    }
                    if mark_missing {
                        let _ = tx
                            .prepare_cached(
                                "UPDATE idx_files SET lifecycle_state='missing',byte_offset=0,size_bytes=0,updated_at=?1 WHERE file_id=?2",
                            )?
                            .execute(params![now, fid]);
                    }
                }
            }
            tx.prepare_cached(
                "UPDATE idx_meta SET value=?1,updated_at=?2 WHERE key='global_index_seq'",
            )?
            .execute(params![global_seq.to_string(), now])?;
            stats.global_seq = global_seq;
            stats.touched_cwds = sorted_set_keys(&cwd_set);
            Ok(stats)
        });
        self.invalidate_checkpoint_cache();
        res
    }
}

fn scan_file_checkpoint_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileCheckpoint> {
    let last_err: Option<String> = r.get(13)?;
    Ok(FileCheckpoint {
        file_id: r.get(0)?,
        agent: r.get(1)?,
        path: r.get(2)?,
        format_kind: r.get(3)?,
        inode: r.get(4)?,
        size_bytes: r.get(5)?,
        mtime_ns: r.get(6)?,
        byte_offset: r.get(7)?,
        line_count: r.get::<_, i64>(8)?.max(0) as usize,
        tail_anchor_digest: r.get(9)?,
        sqlite_watermark: r.get(10)?,
        parser_version: r.get(11)?,
        lifecycle_state: r.get(12)?,
        last_error: last_err.unwrap_or_default(),
        device_id: String::new(),
        store_id: String::new(),
        workspace_key: String::new(),
        missing_time: r.get::<_, i64>(14).unwrap_or(0) != 0,
        empty_fork: r.get::<_, i64>(15).unwrap_or(0) != 0,
        legacy_replies: r.get::<_, i64>(16).unwrap_or(0) != 0,
    })
}

pub(crate) fn read_meta_seqs_tx(tx: &Transaction<'_>) -> Result<(String, i64, i64), IndexError> {
    let mut stmt = tx.prepare_cached(
        "SELECT key, value FROM idx_meta WHERE key IN ('index_generation','global_index_seq','inserted_since_merge')",
    )?;
    let mut rows = stmt.query([])?;
    let mut gen_opt: Option<String> = None;
    let mut global_seq = 0i64;
    let mut since_merge = 0i64;
    while let Some(r) = rows.next()? {
        let k: String = r.get(0)?;
        let v: String = r.get(1)?;
        match k.as_str() {
            "index_generation" => gen_opt = Some(v),
            "global_index_seq" => global_seq = v.parse::<i64>().unwrap_or(0),
            "inserted_since_merge" => since_merge = v.parse::<i64>().unwrap_or(0),
            _ => {}
        }
    }
    let Some(gen) = gen_opt else {
        return Err(IndexError::Sql(rusqlite::Error::QueryReturnedNoRows));
    };
    Ok((gen, global_seq, since_merge))
}

pub(crate) fn upsert_file_tx(
    tx: &Transaction<'_>,
    fc: &FileCheckpoint,
    now: &str,
) -> Result<i64, IndexError> {
    let (file_id, _) = upsert_file_with_exists_tx(tx, fc, now)?;
    Ok(file_id)
}

pub(crate) fn upsert_file_with_exists_tx(
    tx: &Transaction<'_>,
    fc: &FileCheckpoint,
    now: &str,
) -> Result<(i64, bool), IndexError> {
    let lifecycle_state = if fc.lifecycle_state.is_empty() {
        "active"
    } else {
        fc.lifecycle_state.as_str()
    };
    let parser_version = fc.parser_version.max(1);
    let device_id = if fc.device_id.trim().is_empty() {
        "local"
    } else {
        fc.device_id.trim()
    };
    let store_id = if fc.store_id.trim().is_empty() {
        "default"
    } else {
        fc.store_id.trim()
    };
    let last_err_val: Option<&str> = if fc.last_error.is_empty() {
        None
    } else {
        Some(fc.last_error.as_str())
    };
    let existing_fid: Option<i64> = tx
        .prepare_cached("SELECT file_id FROM idx_files WHERE path=?1")?
        .query_row(params![fc.path], |r| r.get(0))
        .optional()?;
    if let Some(fid) = existing_fid {
        tx.prepare_cached(
            "UPDATE idx_files SET agent=?1,format_kind=?2,inode=?3,size_bytes=?4,mtime_ns=?5,byte_offset=?6,line_count=?7,tail_anchor_digest=?8,sqlite_watermark=?9,parser_version=?10,lifecycle_state=?11,last_error=?12,device_id=CASE WHEN ?13<>'' THEN ?13 ELSE idx_files.device_id END,store_id=CASE WHEN ?14<>'' THEN ?14 ELSE idx_files.store_id END,workspace_key=CASE WHEN ?15<>'' THEN ?15 ELSE idx_files.workspace_key END,updated_at=?16 WHERE file_id=?17",
        )?
        .execute(params![
            fc.agent,
            fc.format_kind,
            fc.inode,
            fc.size_bytes,
            fc.mtime_ns,
            fc.byte_offset,
            fc.line_count as i64,
            fc.tail_anchor_digest,
            fc.sqlite_watermark,
            parser_version,
            lifecycle_state,
            last_err_val,
            device_id,
            store_id,
            fc.workspace_key,
            now,
            fid
        ])
        .map_err(|e| IndexError::msg(format!("upsert idx_files: {e}")))?;
        return Ok((fid, true));
    }
    tx.prepare_cached(
        "INSERT INTO idx_files (agent,path,format_kind,inode,size_bytes,mtime_ns,byte_offset,line_count,tail_anchor_digest,sqlite_watermark,parser_version,lifecycle_state,last_error,device_id,store_id,workspace_key,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
    )?
    .execute(params![
        fc.agent,
        fc.path,
        fc.format_kind,
        fc.inode,
        fc.size_bytes,
        fc.mtime_ns,
        fc.byte_offset,
        fc.line_count as i64,
        fc.tail_anchor_digest,
        fc.sqlite_watermark,
        parser_version,
        lifecycle_state,
        last_err_val,
        device_id,
        store_id,
        fc.workspace_key,
        now
    ])
    .map_err(|e| IndexError::msg(format!("upsert idx_files: {e}")))?;
    Ok((tx.last_insert_rowid(), false))
}

#[derive(Default, Clone)]
struct ExistingMsgMeta {
    hash: String,
    turn: String,
    loc_kind: String,
    loc_json: String,
    created_at: String,
    ord: i32,
    src_fid: i64,
}

fn is_assistant_tool_frame(text: &str) -> bool {
    sessioninput::is_assistant_tool_frame(text)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_session_tx(
    tx: &Transaction<'_>,
    sess: &SessionInput,
    file_id: i64,
    full_scan: bool,
    now: &str,
    global_seq: &mut i64,
    since_merge: &mut i64,
    stats: &mut CommitStats,
    cwd_set: &mut HashSet<String>,
) -> Result<(), IndexError> {
    let mut cwd = sess.cwd.clone();
    if !cwd.is_empty() {
        cwd = fi_clean_workspace(&cwd);
    }
    let mut project_name = sess.project_name.clone();
    if project_name.is_empty() && !cwd.is_empty() {
        if let Some(base) = Path::new(&cwd).file_name().and_then(|s| s.to_str()) {
            if !base.is_empty() && base != "." && base != std::path::MAIN_SEPARATOR_STR && base != "/"
            {
                project_name = base.to_string();
            }
        }
    }
    let mut started_at = String::new();
    let mut ended_at = String::new();
    for m in &sess.messages {
        if !m.created_at.is_empty() {
            if started_at.is_empty() || compare_timestamp_strings(&m.created_at, &started_at) < 0 {
                started_at = m.created_at.clone();
            }
            if ended_at.is_empty() || compare_timestamp_strings(&m.created_at, &ended_at) > 0 {
                ended_at = m.created_at.clone();
            }
        }
    }

    let prev_row = tx
        .prepare_cached(
            "SELECT cwd,project_name,title,git_branch,primary_model,refs_text,started_at,ended_at,last_index_seq,retracted_seq,transcript_revision FROM idx_sessions WHERE session_uid=?1",
        )?
        .query_row(params![sess.session_uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i32>(10)?,
            ))
        })
        .optional()?;
    let existed = prev_row.is_some();
    let (
        prev_cwd,
        prev_proj,
        prev_title,
        prev_branch,
        prev_model,
        prev_refs,
        prev_start,
        prev_end,
        prev_last_seq,
        prev_retract_seq,
        prev_rev,
    ) = prev_row.unwrap_or_default();

    if cwd.is_empty() {
        cwd = prev_cwd;
    }
    if project_name.is_empty() {
        project_name = prev_proj;
    }
    let mut refs: Vec<String> = Vec::new();
    if !prev_refs.is_empty() {
        refs.extend(prev_refs.split('\n').map(|s| s.to_string()));
    }
    refs.extend(sess.refs.iter().cloned());
    if !full_scan {
        if !prev_start.is_empty()
            && (started_at.is_empty() || compare_timestamp_strings(&prev_start, &started_at) < 0)
        {
            started_at = prev_start;
        }
        if !prev_end.is_empty()
            && (ended_at.is_empty() || compare_timestamp_strings(&prev_end, &ended_at) > 0)
        {
            ended_at = prev_end;
        }
    }
    let mut origin_kind = sess.origin_kind.trim().to_string();
    if origin_kind.is_empty() {
        origin_kind = if sess.parent_relation == "subagent" {
            "subagent".to_string()
        } else {
            "human".to_string()
        };
    }
    let parent_uid: Option<&str> = if sess.parent_session_uid.is_empty() {
        None
    } else {
        Some(sess.parent_session_uid.as_str())
    };
    let parent_rel: Option<&str> = if sess.parent_relation.is_empty() {
        None
    } else {
        Some(sess.parent_relation.as_str())
    };
    let dev_id = if sess.device_id.trim().is_empty() {
        "local"
    } else {
        sess.device_id.trim()
    };
    let store_id = if sess.store_id.trim().is_empty() {
        "default"
    } else {
        sess.store_id.trim()
    };
    let ws_key = if !sess.workspace_key.trim().is_empty() {
        sess.workspace_key.trim().to_string()
    } else {
        derive_workspace_key(&cwd)
    };
    let title_val = if !sess.title.is_empty() {
        sess.title.as_str()
    } else {
        prev_title.as_str()
    };
    let branch_val = if !sess.git_branch.is_empty() {
        sess.git_branch.as_str()
    } else {
        prev_branch.as_str()
    };
    let model_val = if !sess.primary_model.is_empty() {
        sess.primary_model.as_str()
    } else {
        prev_model.as_str()
    };
    let status_val = if !sess.status.is_empty() {
        sess.status.as_str()
    } else {
        "active"
    };
    let refs_joined = dedup_strings(&refs).join("\n");

    tx.prepare_cached(
        "INSERT INTO idx_sessions (session_uid,agent,native_session_id,parent_session_uid,parent_relation,origin_kind,title,project_name,cwd,git_branch,primary_model,refs_text,started_at,ended_at,message_count,transcript_revision,last_index_seq,retracted_seq,primary_file_id,status,device_id,store_id,workspace_key,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,0,1,0,0,?15,?16,?17,?18,?19,?20) ON CONFLICT(session_uid) DO UPDATE SET parent_session_uid=COALESCE(excluded.parent_session_uid,idx_sessions.parent_session_uid),parent_relation=COALESCE(excluded.parent_relation,idx_sessions.parent_relation),origin_kind=CASE WHEN excluded.origin_kind!='human' THEN excluded.origin_kind ELSE idx_sessions.origin_kind END,title=CASE WHEN excluded.title!='' THEN excluded.title ELSE idx_sessions.title END,project_name=CASE WHEN excluded.project_name!='' THEN excluded.project_name ELSE idx_sessions.project_name END,cwd=CASE WHEN excluded.cwd!='' THEN excluded.cwd ELSE idx_sessions.cwd END,git_branch=CASE WHEN excluded.git_branch!='' THEN excluded.git_branch ELSE idx_sessions.git_branch END,primary_model=CASE WHEN excluded.primary_model!='' THEN excluded.primary_model ELSE idx_sessions.primary_model END,refs_text=excluded.refs_text,started_at=excluded.started_at,ended_at=excluded.ended_at,primary_file_id=excluded.primary_file_id,status=excluded.status,device_id=CASE WHEN excluded.device_id<>'' THEN excluded.device_id ELSE idx_sessions.device_id END,store_id=CASE WHEN excluded.store_id<>'' THEN excluded.store_id ELSE idx_sessions.store_id END,workspace_key=CASE WHEN excluded.workspace_key<>'' THEN excluded.workspace_key ELSE idx_sessions.workspace_key END,updated_at=excluded.updated_at",
    )?
    .execute(params![
        sess.session_uid,
        sess.agent,
        sess.native_session_id,
        parent_uid,
        parent_rel,
        origin_kind,
        title_val,
        project_name,
        cwd,
        branch_val,
        model_val,
        refs_joined,
        started_at,
        ended_at,
        file_id,
        status_val,
        dev_id,
        store_id,
        ws_key,
        now
    ])
    .map_err(|e| IndexError::msg(format!("upsert idx_sessions {}: {e}", sess.session_uid)))?;

    let mut existing: HashMap<String, ExistingMsgMeta> = HashMap::new();
    let mut existing_from_file: HashSet<String> = HashSet::new();
    let mut existing_by_native: HashMap<String, String> = HashMap::new();
    let mut max_ord = 0i32;

    if existed {
        if !full_scan && sess.withdrawn_uids.is_empty() && sess.messages.len() <= 32 {
            max_ord = tx
                .prepare_cached(
                    "SELECT COALESCE(MAX(ordinal),0) FROM idx_messages WHERE session_uid=?1",
                )?
                .query_row(params![sess.session_uid], |r| r.get(0))?;
            let mut q_uids = Vec::new();
            let mut q_natives = Vec::new();
            for m in &sess.messages {
                if !m.message_uid.is_empty() {
                    q_uids.push(m.message_uid.clone());
                }
                if !m.native_msg_id.is_empty() {
                    q_natives.push(m.native_msg_id.clone());
                }
            }
            if !q_uids.is_empty() || !q_natives.is_empty() {
                let mut conds = Vec::new();
                let mut args: Vec<String> = vec![sess.session_uid.clone()];
                if !q_uids.is_empty() {
                    conds.push(format!("message_uid IN ({})", sql_placeholders(q_uids.len())));
                    args.extend(q_uids);
                }
                if !q_natives.is_empty() {
                    conds.push(format!(
                        "native_msg_id IN ({})",
                        sql_placeholders(q_natives.len())
                    ));
                    args.extend(q_natives);
                }
                let q = format!(
                    "SELECT message_uid,content_sha256,ordinal,role,native_msg_id,COALESCE(turn_kind,'human'),locator_kind,source_locator,COALESCE(source_file_id,0),created_at FROM idx_messages WHERE session_uid=? AND ({}) ORDER BY msg_rowid ASC",
                    conds.join(" OR ")
                );
                let mut stmt = tx.prepare(&q)?;
                let mut rows = stmt.query(params_from_iter(args.iter()))?;
                while let Some(row) = rows.next()? {
                    let uid: String = row.get(0)?;
                    let role: String = row.get(3)?;
                    let native_id: String = row.get(4)?;
                    let em = ExistingMsgMeta {
                        hash: row.get(1)?,
                        ord: row.get(2)?,
                        turn: row.get(5)?,
                        loc_kind: row.get(6)?,
                        loc_json: row.get(7)?,
                        src_fid: row.get(8)?,
                        created_at: row.get(9)?,
                    };
                    if !native_id.is_empty() {
                        existing_by_native.insert(format!("{role}\0{native_id}"), uid.clone());
                    }
                    existing.insert(uid, em);
                }
            }
        } else {
            let mut stmt = tx.prepare_cached(
                "SELECT message_uid,content_sha256,ordinal,role,native_msg_id,COALESCE(turn_kind,'human'),locator_kind,source_locator,COALESCE(source_file_id,0),created_at FROM idx_messages WHERE session_uid=?1",
            )?;
            let mut rows = stmt.query(params![sess.session_uid])?;
            while let Some(row) = rows.next()? {
                let uid: String = row.get(0)?;
                let role: String = row.get(3)?;
                let native_id: String = row.get(4)?;
                let em = ExistingMsgMeta {
                    hash: row.get(1)?,
                    ord: row.get(2)?,
                    turn: row.get(5)?,
                    loc_kind: row.get(6)?,
                    loc_json: row.get(7)?,
                    src_fid: row.get(8)?,
                    created_at: row.get(9)?,
                };
                if em.src_fid == file_id || em.src_fid == 0 {
                    existing_from_file.insert(uid.clone());
                }
                if !native_id.is_empty() {
                    existing_by_native.insert(format!("{role}\0{native_id}"), uid.clone());
                }
                max_ord = max_ord.max(em.ord);
                existing.insert(uid, em);
            }
        }
    }

    let mut session_changed = !existed;
    let mut session_last_seq = prev_last_seq;
    let mut session_retract_seq = prev_retract_seq;
    let mut seen_uids: HashSet<String> = HashSet::with_capacity(sess.messages.len());
    let ord_off = if !full_scan && max_ord > 0 { max_ord } else { 0 };
    let mut new_sess_inserted_cnt = 0i64;
    let mut new_sess_started_at = String::new();
    let mut new_sess_ended_at = String::new();
    let mut any_old_uid_replaced = false;

    for m in &sess.messages {
        if m.message_uid.is_empty() {
            continue;
        }
        let trimmed_text = m.dialogue_text.trim();
        if (m.role == "assistant" && is_assistant_tool_frame(trimmed_text))
            || trimmed_text.starts_with("[external_agent_tool_result]")
            || trimmed_text.starts_with("<tool_response>")
            || trimmed_text.starts_with("<function_response>")
            || trimmed_text.starts_with("<tool_output>")
        {
            continue;
        }
        if !seen_uids.insert(m.message_uid.clone()) {
            any_old_uid_replaced = true;
        }
        let eff_ord = m.ordinal + ord_off;
        let hash = content_sha256(&m.dialogue_text);
        let loc_kind = if m.locator_kind.is_empty() {
            "opaque"
        } else {
            m.locator_kind.as_str()
        };
        let loc_json = if m.source_locator.is_empty() {
            "{}"
        } else {
            m.source_locator.as_str()
        };
        let mut turn_kind = if m.turn_kind.trim().is_empty() {
            "human".to_string()
        } else {
            m.turn_kind.trim().to_string()
        };
        if turn_kind == "human"
            && (trimmed_text == "NO_REPLY"
                || trimmed_text == "HEARTBEAT_OK"
                || trimmed_text.starts_with("<heartbeat>")
                || trimmed_text.starts_with("<heartbeat ")
                || trimmed_text.starts_with("<recommended_plugins>"))
        {
            turn_kind = "automated".to_string();
        }
        let prev_opt = existing.get(&m.message_uid).cloned();
        let exists = prev_opt.is_some();
        let prev = prev_opt.unwrap_or_default();
        if prev.turn == "duplicate" && turn_kind == "human" && prev.hash == hash {
            let visible_copy: i32 = tx
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM idx_messages m JOIN idx_sessions s ON s.session_uid=m.session_uid WHERE m.content_sha256=?1 AND m.role=?2 AND m.turn_kind='human' AND s.cwd=?3 AND COALESCE(s.origin_kind,'human') IN ('human','acp_worker') AND COALESCE(s.parent_relation,'')<>'subagent')",
                )?
                .query_row(params![hash, m.role, cwd], |r| r.get(0))?;
            if visible_copy != 0 {
                turn_kind = "duplicate".to_string();
            }
        }
        if exists && prev.hash == hash && prev.created_at.is_empty() && !m.created_at.is_empty() {
            restore_message_time_tx(tx, prev.src_fid, &sess.session_uid, m, &hash)?;
        }
        if !exists {
            *global_seq += 1;
            *since_merge += 1;
            let mut old_uid = String::new();
            if !m.native_msg_id.is_empty() {
                if let Some(u) = existing_by_native.get(&format!("{}\0{}", m.role, m.native_msg_id))
                {
                    if !u.is_empty() && u != &m.message_uid {
                        old_uid = u.clone();
                    }
                }
            }
            let check_dup = turn_kind == "human"
                && m.dialogue_text.len() >= 48
                && !hash.is_empty()
                && (origin_kind == "human" || origin_kind == "acp_worker")
                && sess.parent_relation != "subagent";
            if !old_uid.is_empty() {
                any_old_uid_replaced = true;
                tx.prepare_cached(
                    "UPDATE idx_messages SET message_uid=?1,ordinal=?2,turn_kind=?3,created_at=?4,dialogue_text=?5,byte_len=?6,content_sha256=?7,index_seq=?8,locator_kind=?9,source_file_id=?10,source_locator=?11 WHERE message_uid=?12",
                )?
                .execute(params![
                    m.message_uid,
                    eff_ord,
                    turn_kind,
                    m.created_at,
                    m.dialogue_text,
                    m.dialogue_text.len() as i64,
                    hash,
                    *global_seq,
                    loc_kind,
                    file_id,
                    loc_json,
                    old_uid
                ])
                .map_err(|e| IndexError::msg(format!("replace idx_messages {}: {e}", m.message_uid)))?;
                session_retract_seq = *global_seq;
                existing.remove(&old_uid);
                existing_from_file.remove(&old_uid);
                stats.messages_removed += 1;
                if check_dup {
                    tx.prepare_cached(
                        "UPDATE idx_messages SET turn_kind='duplicate' WHERE content_sha256=?1 AND role=?2 AND turn_kind='human' AND message_uid<>?3 AND EXISTS (SELECT 1 FROM idx_sessions s WHERE s.session_uid=idx_messages.session_uid AND s.cwd=?4)",
                    )?
                    .execute(params![hash, m.role, m.message_uid, cwd])?;
                }
            } else {
                if check_dup {
                    tx.prepare_cached(
                        "UPDATE idx_messages SET turn_kind='duplicate' WHERE content_sha256=?1 AND role=?2 AND turn_kind='human' AND EXISTS (SELECT 1 FROM idx_sessions s WHERE s.session_uid=idx_messages.session_uid AND s.cwd=?3)",
                    )?
                    .execute(params![hash, m.role, cwd])?;
                }
                tx.prepare_cached(
                    "INSERT INTO idx_messages (message_uid,session_uid,ordinal,native_msg_id,role,turn_kind,created_at,dialogue_text,byte_len,content_sha256,index_seq,locator_kind,source_file_id,source_locator) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                )?
                .execute(params![
                    m.message_uid,
                    sess.session_uid,
                    eff_ord,
                    m.native_msg_id,
                    m.role,
                    turn_kind,
                    m.created_at,
                    m.dialogue_text,
                    m.dialogue_text.len() as i64,
                    hash,
                    *global_seq,
                    loc_kind,
                    file_id,
                    loc_json
                ])
                .map_err(|e| IndexError::msg(format!("insert idx_messages {}: {e}", m.message_uid)))?;
                new_sess_inserted_cnt += 1;
                if !m.created_at.is_empty() {
                    if new_sess_started_at.is_empty()
                        || compare_timestamp_strings(&m.created_at, &new_sess_started_at) < 0
                    {
                        new_sess_started_at = m.created_at.clone();
                    }
                    if new_sess_ended_at.is_empty()
                        || compare_timestamp_strings(&m.created_at, &new_sess_ended_at) > 0
                    {
                        new_sess_ended_at = m.created_at.clone();
                    }
                }
            }
            if !m.native_msg_id.is_empty() {
                existing_by_native.insert(
                    format!("{}\0{}", m.role, m.native_msg_id),
                    m.message_uid.clone(),
                );
            }
            session_last_seq = *global_seq;
            session_changed = true;
            stats.messages_written += 1;
        } else if prev.hash != hash {
            *global_seq += 1;
            *since_merge += 1;
            tx.prepare_cached(
                "UPDATE idx_messages SET ordinal=?1,turn_kind=?2,created_at=?3,dialogue_text=?4,byte_len=?5,content_sha256=?6,index_seq=?7,locator_kind=?8,source_file_id=?9,source_locator=?10 WHERE message_uid=?11",
            )?
            .execute(params![
                eff_ord,
                turn_kind,
                m.created_at,
                m.dialogue_text,
                m.dialogue_text.len() as i64,
                hash,
                *global_seq,
                loc_kind,
                file_id,
                loc_json,
                m.message_uid
            ])
            .map_err(|e| IndexError::msg(format!("update idx_messages {}: {e}", m.message_uid)))?;
            session_last_seq = *global_seq;
            session_changed = true;
            stats.messages_written += 1;
        } else if prev.ord != eff_ord
            || prev.turn != turn_kind
            || prev.loc_kind != loc_kind
            || prev.src_fid != file_id
            || prev.loc_json != loc_json
        {
            tx.prepare_cached(
                "UPDATE idx_messages SET ordinal=?1,turn_kind=?2,locator_kind=?3,source_file_id=?4,source_locator=?5 WHERE message_uid=?6",
            )?
            .execute(params![
                eff_ord,
                turn_kind,
                loc_kind,
                file_id,
                loc_json,
                m.message_uid
            ])?;
        }
    }

    let mut to_delete: HashSet<String> = HashSet::new();
    if existed {
        for wuid in &sess.withdrawn_uids {
            if existing.contains_key(wuid) {
                to_delete.insert(wuid.clone());
            }
        }
        if full_scan {
            for old_uid in &existing_from_file {
                if !seen_uids.contains(old_uid) {
                    to_delete.insert(old_uid.clone());
                }
            }
        }
    }
    if !to_delete.is_empty() {
        let mut del_stmt =
            tx.prepare_cached("DELETE FROM idx_messages WHERE message_uid=?1")?;
        for del_uid in &to_delete {
            let n = del_stmt.execute(params![del_uid])?;
            if n > 0 {
                *global_seq += 1;
                session_retract_seq = *global_seq;
                session_last_seq = *global_seq;
                session_changed = true;
                stats.messages_removed += 1;
            }
        }
    }

    if session_changed || full_scan {
        let mut next_rev = prev_rev.max(1);
        if existed && session_changed {
            next_rev += 1;
        }
        if !existed && !any_old_uid_replaced && to_delete.is_empty() {
            let (s_at, e_at) = if full_scan {
                (new_sess_started_at.as_str(), new_sess_ended_at.as_str())
            } else {
                (started_at.as_str(), ended_at.as_str())
            };
            tx.prepare_cached(
                "UPDATE idx_sessions SET message_count=?1,transcript_revision=?2,started_at=?3,ended_at=?4,last_index_seq=?5,retracted_seq=?6,updated_at=?7 WHERE session_uid=?8",
            )?
            .execute(params![
                new_sess_inserted_cnt,
                next_rev,
                s_at,
                e_at,
                session_last_seq,
                session_retract_seq,
                now,
                sess.session_uid
            ])?;
        } else {
            update_session_agg_tx(
                tx,
                &sess.session_uid,
                next_rev,
                full_scan,
                &started_at,
                &ended_at,
                session_last_seq,
                session_retract_seq,
                now,
            )?;
        }
    }
    if session_changed {
        stats.sessions_updated += 1;
        if !cwd.is_empty() {
            cwd_set.insert(cwd);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_session_agg_tx(
    tx: &Transaction<'_>,
    suid: &str,
    next_rev: i32,
    recompute_bounds: bool,
    started_at: &str,
    ended_at: &str,
    last_seq: i64,
    retract_seq: i64,
    now: &str,
) -> Result<(), IndexError> {
    let msg_count: i64 = tx
        .prepare_cached("SELECT COUNT(*) FROM idx_messages WHERE session_uid=?1")?
        .query_row(params![suid], |r| r.get(0))?;
    let (s_at, e_at) = if recompute_bounds {
        recompute_session_time_bounds_tx(tx, suid)?
    } else {
        (started_at.to_string(), ended_at.to_string())
    };
    tx.prepare_cached(
        "UPDATE idx_sessions SET message_count=?1,transcript_revision=?2,started_at=?3,ended_at=?4,last_index_seq=?5,retracted_seq=?6,updated_at=?7 WHERE session_uid=?8",
    )?
    .execute(params![
        msg_count,
        next_rev,
        s_at,
        e_at,
        last_seq,
        retract_seq,
        now,
        suid
    ])?;
    Ok(())
}

fn retract_file_sessions_tx(
    tx: &Transaction<'_>,
    file_id: i64,
    keep: Option<&HashSet<String>>,
    now: &str,
    global_seq: &mut i64,
    stats: &mut CommitStats,
    cwd_set: &mut HashSet<String>,
) -> Result<(), IndexError> {
    let mut suids = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT DISTINCT session_uid FROM idx_messages WHERE source_file_id=?1",
        )?;
        let rows = stmt.query_map(params![file_id], |r| r.get::<_, String>(0))?;
        for u in rows.flatten() {
            if !u.is_empty() && !keep.map(|k| k.contains(&u)).unwrap_or(false) {
                suids.push(u);
            }
        }
    }
    retract_known_file_sessions_tx(tx, file_id, &suids, now, global_seq, stats, cwd_set)
}

fn retract_known_file_sessions_tx(
    tx: &Transaction<'_>,
    file_id: i64,
    suids: &[String],
    now: &str,
    global_seq: &mut i64,
    stats: &mut CommitStats,
    cwd_set: &mut HashSet<String>,
) -> Result<(), IndexError> {
    for suid in suids {
        let n = tx
            .prepare_cached(
                "DELETE FROM idx_messages WHERE session_uid=?1 AND source_file_id=?2",
            )?
            .execute(params![suid, file_id])?;
        if n > 0 {
            *global_seq += 1;
            stats.messages_removed += n;
            stats.sessions_updated += 1;
            let (scwd, prev_rev): (String, i32) = tx
                .prepare_cached(
                    "SELECT cwd,transcript_revision FROM idx_sessions WHERE session_uid=?1",
                )?
                .query_row(params![suid], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap_or_default();
            let _ = update_session_agg_tx(
                tx,
                suid,
                prev_rev.max(1) + 1,
                true,
                "",
                "",
                *global_seq,
                *global_seq,
                now,
            );
            if !scwd.is_empty() {
                cwd_set.insert(scwd);
            }
        }
    }
    Ok(())
}

pub(crate) fn dedup_strings(input: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(input.len());
    let mut out = Vec::with_capacity(input.len());
    for raw in input {
        let s = raw.trim();
        if !s.is_empty() && seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out
}

pub(crate) fn sorted_set_keys(m: &HashSet<String>) -> Vec<String> {
    if m.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = m.iter().cloned().collect();
    out.sort();
    out
}

pub(crate) fn encode_locator_json(m: &BTreeMap<String, serde_json::Value>) -> String {
    if !m.is_empty() {
        if let Ok(s) = serde_json::to_string(m) {
            return s;
        }
    }
    "{}".to_string()
}

pub(crate) fn compare_timestamp_strings(a: &str, b: &str) -> i32 {
    if a == b {
        return 0;
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() >= 20
        && bb.len() >= 20
        && ab[ab.len() - 1] == b'Z'
        && bb[bb.len() - 1] == b'Z'
        && ab[10] == b'T'
        && bb[10] == b'T'
    {
        return match a.cmp(b) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        };
    }
    if let (Some(ta), Some(tb)) = (parse_timestamp_utc(a), parse_timestamp_utc(b)) {
        return match ta.cmp(&tb) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        };
    }
    match a.cmp(b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

fn parse_timestamp_utc(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(ndt.and_utc());
        }
    }
    None
}

fn restore_message_time_tx(
    tx: &Transaction<'_>,
    file_id: i64,
    session_uid: &str,
    msg: &MessageInput,
    hash: &str,
) -> Result<bool, IndexError> {
    let n = tx
        .prepare_cached(
            "UPDATE idx_messages SET created_at=?1 WHERE message_uid=?2 AND session_uid=?3 AND content_sha256=?4 AND created_at='' AND COALESCE(source_file_id,0)=?5",
        )?
        .execute(params![
            msg.created_at,
            msg.message_uid,
            session_uid,
            hash,
            file_id
        ])
        .map_err(|e| IndexError::msg(format!("restore indexed message timestamp: {e}")))?;
    Ok(n == 1)
}

fn recompute_session_time_bounds_tx(
    tx: &Transaction<'_>,
    session_uid: &str,
) -> Result<(String, String), IndexError> {
    let mut stmt = tx.prepare_cached(
        "SELECT created_at FROM idx_messages WHERE session_uid=?1 AND created_at<>''",
    )?;
    let rows = stmt.query_map(params![session_uid], |r| r.get::<_, String>(0))?;
    let mut started_at = String::new();
    let mut ended_at = String::new();
    for ts in rows {
        let ts = ts?;
        if started_at.is_empty() || compare_timestamp_strings(&ts, &started_at) < 0 {
            started_at = ts.clone();
        }
        if ended_at.is_empty() || compare_timestamp_strings(&ts, &ended_at) > 0 {
            ended_at = ts;
        }
    }
    Ok((started_at, ended_at))
}
