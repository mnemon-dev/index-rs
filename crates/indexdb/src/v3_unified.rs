use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use rusqlite::{params, params_from_iter, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::local_scanners::{detect_local_mime, file_path_to_uri};
use crate::schema::{
    commit_session_tx, compare_timestamp_strings, content_sha256, dedup_strings,
    encode_locator_json, now_rfc3339_nano, random_hex, read_meta_seqs_tx, sorted_set_keys,
    sql_placeholders, upsert_file_tx, CommitStats, FileCheckpoint, SessionInput, Store,
    FTS_MERGE_THRESHOLD, SCHEMA_VERSION,
};
use crate::sqlguard::canonical_cwd;
use crate::{
    deserialize_null_default, is_false, is_zero_i64, is_zero_isize, is_zero_usize, slash_path,
    IndexError,
};

pub const DDL_SCHEMA_V3_ADDON: &str = "
CREATE TABLE IF NOT EXISTS idx_docs (
	doc_id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL DEFAULT 'local',
	store_id TEXT NOT NULL DEFAULT 'default',
	path TEXT NOT NULL,
	uri TEXT NOT NULL DEFAULT '',
	mime TEXT NOT NULL DEFAULT 'text/markdown',
	provider TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	frontmatter_json TEXT NOT NULL DEFAULT '{}',
	tags_text TEXT NOT NULL DEFAULT '',
	workspace_key TEXT NOT NULL DEFAULT '',
	content_sha256 TEXT NOT NULL DEFAULT '',
	mtime_ns INTEGER NOT NULL DEFAULT 0,
	size_bytes INTEGER NOT NULL DEFAULT 0,
	section_count INTEGER NOT NULL DEFAULT 0,
	index_seq INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived','deleted')),
	updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_docs_dev_store_path ON idx_docs(device_id, store_id, path);
CREATE INDEX IF NOT EXISTS idx_docs_ws_seq ON idx_docs(workspace_key, index_seq DESC);

CREATE TABLE IF NOT EXISTS idx_doc_sections (
	sec_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
	section_uid TEXT NOT NULL UNIQUE,
	doc_id TEXT NOT NULL REFERENCES idx_docs(doc_id) ON DELETE CASCADE,
	ordinal INTEGER NOT NULL,
	heading_path TEXT NOT NULL DEFAULT '',
	heading_level INTEGER NOT NULL DEFAULT 0,
	start_line INTEGER NOT NULL DEFAULT 1,
	end_line INTEGER NOT NULL DEFAULT 1,
	anchor TEXT NOT NULL DEFAULT '',
	meta_json TEXT NOT NULL DEFAULT '{}',
	content_text TEXT NOT NULL,
	content_sha256 TEXT NOT NULL,
	index_seq INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_doc_sections_doc_ord ON idx_doc_sections(doc_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_doc_sections_seq ON idx_doc_sections(index_seq DESC);
CREATE VIRTUAL TABLE IF NOT EXISTS idx_doc_sections_fts USING fts5(heading_path, content_text, content='idx_doc_sections', content_rowid='sec_rowid', tokenize='porter unicode61');
CREATE VIRTUAL TABLE IF NOT EXISTS idx_doc_sections_trigram USING fts5(heading_path, content_text, content='idx_doc_sections', content_rowid='sec_rowid', tokenize='trigram', detail='none', columnsize=0);
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_ai AFTER INSERT ON idx_doc_sections BEGIN
	INSERT INTO idx_doc_sections_fts(rowid, heading_path, content_text) VALUES (new.sec_rowid, new.heading_path, new.content_text);
	INSERT INTO idx_doc_sections_trigram(rowid, heading_path, content_text) VALUES (new.sec_rowid, new.heading_path, new.content_text);
END;
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_ad AFTER DELETE ON idx_doc_sections BEGIN
	INSERT INTO idx_doc_sections_fts(idx_doc_sections_fts, rowid, heading_path, content_text) VALUES ('delete', old.sec_rowid, old.heading_path, old.content_text);
	INSERT INTO idx_doc_sections_trigram(idx_doc_sections_trigram, rowid, heading_path, content_text) VALUES ('delete', old.sec_rowid, old.heading_path, old.content_text);
END;
CREATE TRIGGER IF NOT EXISTS idx_doc_sections_au AFTER UPDATE OF heading_path, content_text ON idx_doc_sections BEGIN
	INSERT INTO idx_doc_sections_fts(idx_doc_sections_fts, rowid, heading_path, content_text) VALUES ('delete', old.sec_rowid, old.heading_path, old.content_text);
	INSERT INTO idx_doc_sections_trigram(idx_doc_sections_trigram, rowid, heading_path, content_text) VALUES ('delete', old.sec_rowid, old.heading_path, old.content_text);
	INSERT INTO idx_doc_sections_fts(rowid, heading_path, content_text) VALUES (new.sec_rowid, new.heading_path, new.content_text);
	INSERT INTO idx_doc_sections_trigram(rowid, heading_path, content_text) VALUES (new.sec_rowid, new.heading_path, new.content_text);
END;

CREATE TABLE IF NOT EXISTS idx_route_stores (
	store_id TEXT PRIMARY KEY,
	kind TEXT NOT NULL CHECK (kind IN ('jsonl_agent','markdown_dir','sqlite_ro','parquet_cold','mcp_ro')),
	name TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT 'local',
	uri TEXT NOT NULL DEFAULT '',
	workspace_key TEXT NOT NULL DEFAULT '',
	access_mode TEXT NOT NULL DEFAULT '',
	trust_level TEXT NOT NULL DEFAULT 'ground_truth' CHECK (trust_level IN ('ground_truth','secondary_clue')),
	config_json TEXT NOT NULL DEFAULT '{}',
	enabled INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL DEFAULT 'active',
	item_count INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_route_stores_kind_enabled ON idx_route_stores(kind, enabled);

CREATE TABLE IF NOT EXISTS idx_route_catalog (
	catalog_id TEXT PRIMARY KEY,
	store_id TEXT NOT NULL REFERENCES idx_route_stores(store_id) ON DELETE CASCADE,
	item_id TEXT NOT NULL,
	kind TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT 'local',
	workspace_key TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	tags_text TEXT NOT NULL DEFAULT '',
	time_min TEXT NOT NULL DEFAULT '',
	time_max TEXT NOT NULL DEFAULT '',
	trust_level TEXT NOT NULL DEFAULT 'ground_truth',
	locator_json TEXT NOT NULL DEFAULT '{}',
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_route_catalog_store_kind ON idx_route_catalog(store_id, kind);
CREATE INDEX IF NOT EXISTS idx_route_catalog_ws_time ON idx_route_catalog(workspace_key, time_max DESC);
CREATE INDEX IF NOT EXISTS idx_route_catalog_dev_kind ON idx_route_catalog(device_id, kind);
";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteStore {
    #[serde(
        rename = "storeId",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub store_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub uri: String,
    #[serde(
        rename = "workspaceKey",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub workspace_key: String,
    #[serde(
        rename = "accessMode",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_mode: String,
    #[serde(
        rename = "trustLevel",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub trust_level: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub config: BTreeMap<String, serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub status: String,
    #[serde(
        rename = "itemCount",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_isize"
    )]
    pub item_count: isize,
    #[serde(
        rename = "updatedAt",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteCatalogEntry {
    #[serde(
        rename = "catalogId",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub catalog_id: String,
    #[serde(
        rename = "storeId",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub store_id: String,
    #[serde(
        rename = "itemId",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub item_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
    #[serde(
        rename = "workspaceKey",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub workspace_key: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub title: String,
    #[serde(
        rename = "tagsText",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub tags_text: String,
    #[serde(
        rename = "timeMin",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub time_min: String,
    #[serde(
        rename = "timeMax",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub time_max: String,
    #[serde(
        rename = "trustLevel",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub trust_level: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub locator: BTreeMap<String, serde_json::Value>,
    #[serde(
        rename = "updatedAt",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentSectionInput {
    #[serde(
        rename = "sectionUid",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub section_uid: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ordinal: isize,
    #[serde(
        rename = "headingPath",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub heading_path: String,
    #[serde(
        rename = "headingLevel",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub heading_level: isize,
    #[serde(
        rename = "startLine",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub start_line: i32,
    #[serde(
        rename = "endLine",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub end_line: i32,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub anchor: String,
    #[serde(
        rename = "metaJson",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub meta_json: String,
    #[serde(
        rename = "contentText",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub content_text: String,
    #[serde(
        rename = "contentSha256",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub content_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DocumentInput {
    #[serde(
        rename = "docId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub doc_id: String,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
    #[serde(
        rename = "storeId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub store_id: String,
    #[serde(
        rename = "storeKind",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub store_kind: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub path: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub uri: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub mime: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub provider: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub title: String,
    #[serde(
        rename = "frontmatterJson",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub frontmatter_json: String,
    #[serde(
        rename = "tagsText",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub tags_text: String,
    #[serde(
        rename = "workspaceKey",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub workspace_key: String,
    #[serde(
        rename = "contentSha256",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub content_sha256: String,
    #[serde(
        rename = "mtimeNs",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub mtime_ns: i64,
    #[serde(
        rename = "sizeBytes",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub size_bytes: i64,
    #[serde(
        rename = "rawMarkdown",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub raw_markdown: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sections: Vec<DocumentSectionInput>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub deleted: bool,
    #[serde(
        rename = "movedFromPath",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub moved_from_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IngestBatch {
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
    #[serde(
        rename = "storeId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub store_id: String,
    #[serde(
        rename = "workspaceKey",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub workspace_key: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub stores: Vec<RouteStore>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sessions: Vec<SessionInput>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub documents: Vec<DocumentInput>,
    #[serde(
        rename = "fullSessionScan",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub full_session_scan: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IngestResult {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    #[serde(rename = "indexGeneration")]
    pub index_generation: String,
    #[serde(rename = "maxSeq")]
    pub max_seq: i64,
    #[serde(rename = "storesUpserted")]
    pub stores_upserted: usize,
    #[serde(rename = "sessionsUpdated")]
    pub sessions_updated: usize,
    #[serde(rename = "messagesWritten")]
    pub messages_written: usize,
    #[serde(
        rename = "messagesRemoved",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub messages_removed: usize,
    #[serde(rename = "docsWritten")]
    pub docs_written: usize,
    #[serde(
        rename = "docsDeleted",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub docs_deleted: usize,
    #[serde(rename = "docsMoved", default, skip_serializing_if = "is_zero_usize")]
    pub docs_moved: usize,
    #[serde(rename = "sectionsWritten")]
    pub sections_written: usize,
    #[serde(
        rename = "touchedCwds",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub touched_cwds: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ColdArchiveOptions {
    #[serde(
        rename = "archiveDir",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub archive_dir: String,
    #[serde(
        rename = "beforeTime",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub before_time: String,
    #[serde(
        rename = "beforeDays",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub before_days: i32,
    #[serde(
        rename = "pruneHot",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub prune_hot: bool,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ColdArchiveResult {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    #[serde(rename = "partitionId")]
    pub partition_id: String,
    #[serde(rename = "archivePath")]
    pub archive_path: String,
    #[serde(rename = "archivedCount")]
    pub archived_count: usize,
    #[serde(rename = "prunedCount")]
    pub pruned_count: usize,
    #[serde(rename = "timeMin", default, skip_serializing_if = "String::is_empty")]
    pub time_min: String,
    #[serde(rename = "timeMax", default, skip_serializing_if = "String::is_empty")]
    pub time_max: String,
    #[serde(rename = "compressedBytes")]
    pub compressed_bytes: i64,
}

fn default_access_mode_for_kind(kind: &str) -> &'static str {
    match kind {
        "jsonl_agent" => "stream_index",
        "markdown_dir" | "local_dir" => "derived_fts",
        "sqlite_ro" => "attach_ro",
        "parquet_cold" => "cold_scan",
        "mcp_ro" => "mcp_q_invoke",
        _ => "stream_index",
    }
}

fn default_trust_level_for_kind(kind: &str) -> &'static str {
    if kind == "mcp_ro" {
        "secondary_clue"
    } else {
        "ground_truth"
    }
}

pub(crate) fn normalize_route_store(mut rs: RouteStore) -> Result<RouteStore, IndexError> {
    rs.store_id = rs.store_id.trim().to_string();
    rs.kind = rs.kind.trim().to_lowercase();
    if rs.store_id.is_empty() {
        return Err(IndexError::msg("route store: storeId is required"));
    }
    match rs.kind.as_str() {
        "local_dir" => rs.kind = "markdown_dir".to_string(),
        "jsonl_agent" | "markdown_dir" | "sqlite_ro" | "parquet_cold" | "mcp_ro" => {}
        _ => {
            return Err(IndexError::msg(format!(
                "route store: unsupported kind {:?}",
                rs.kind
            )))
        }
    }
    rs.name = rs.name.trim().to_string();
    if rs.name.is_empty() {
        rs.name = rs.store_id.clone();
    }
    rs.device_id = rs.device_id.trim().to_string();
    if rs.device_id.is_empty() {
        rs.device_id = "local".to_string();
    }
    rs.access_mode = rs.access_mode.trim().to_string();
    if rs.access_mode.is_empty() {
        rs.access_mode = default_access_mode_for_kind(&rs.kind).to_string();
    }
    rs.trust_level = rs.trust_level.trim().to_string();
    if rs.trust_level != "ground_truth" && rs.trust_level != "secondary_clue" {
        rs.trust_level = default_trust_level_for_kind(&rs.kind).to_string();
    }
    rs.status = rs.status.trim().to_string();
    if rs.status.is_empty() {
        rs.status = "active".to_string();
    }
    Ok(rs)
}

pub(crate) fn upsert_route_store_tx(
    tx: &Transaction<'_>,
    rs: &RouteStore,
    now: &str,
) -> Result<(), IndexError> {
    let cfg_json = if rs.config.is_empty() {
        "{}".to_string()
    } else {
        serde_json::to_string(&rs.config).unwrap_or_else(|_| "{}".to_string())
    };
    let enabled_int: i32 = if rs.enabled { 1 } else { 0 };
    tx.prepare_cached(
        "INSERT INTO idx_route_stores (store_id,kind,name,device_id,uri,workspace_key,access_mode,trust_level,config_json,enabled,status,item_count,updated_at)
		VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
		ON CONFLICT(store_id) DO UPDATE SET
			kind=excluded.kind,
			name=CASE WHEN excluded.name<>'' THEN excluded.name ELSE idx_route_stores.name END,
			device_id=CASE WHEN excluded.device_id<>'' THEN excluded.device_id ELSE idx_route_stores.device_id END,
			uri=CASE WHEN excluded.uri<>'' THEN excluded.uri ELSE idx_route_stores.uri END,
			workspace_key=CASE WHEN excluded.workspace_key<>'' THEN excluded.workspace_key ELSE idx_route_stores.workspace_key END,
			access_mode=excluded.access_mode,
			trust_level=excluded.trust_level,
			config_json=CASE WHEN excluded.config_json<>'{}' THEN excluded.config_json ELSE idx_route_stores.config_json END,
			enabled=excluded.enabled,
			status=excluded.status,
			item_count=CASE WHEN excluded.item_count>0 THEN excluded.item_count ELSE idx_route_stores.item_count END,
			updated_at=excluded.updated_at",
    )?
    .execute(params![
        rs.store_id,
        rs.kind,
        rs.name,
        rs.device_id,
        rs.uri,
        rs.workspace_key,
        rs.access_mode,
        rs.trust_level,
        cfg_json,
        enabled_int,
        rs.status,
        rs.item_count as i64,
        now
    ])?;
    Ok(())
}

pub fn parse_markdown_sections(
    path: &str,
    content: &str,
) -> (String, String, String, Vec<DocumentSectionInput>) {
    let normalized = content.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut start_idx = 0usize;
    let mut title = String::new();
    let mut fm: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut tags: Vec<String> = Vec::new();

    if lines.len() >= 3 && lines[0].trim() == "---" {
        let mut end_fm: Option<usize> = None;
        for (i, line) in lines.iter().enumerate().take(120).skip(1) {
            let t = line.trim();
            if t == "---" || t == "..." {
                end_fm = Some(i);
                break;
            }
        }
        if let Some(end_fm) = end_fm {
            let mut in_tags_list = false;
            for line in lines.iter().take(end_fm).skip(1) {
                let trim = line.trim();
                if trim.is_empty() || trim.starts_with('#') {
                    continue;
                }
                if in_tags_list && (trim.starts_with("- ") || trim.starts_with("* ")) {
                    let tag = trim[2..].trim().trim_matches(['"', '\'']);
                    if !tag.is_empty() {
                        tags.push(tag.to_string());
                    }
                    continue;
                }
                in_tags_list = false;
                if let Some((k_raw, v_raw)) = trim.split_once(':') {
                    let k = k_raw.trim().to_lowercase();
                    let v = v_raw.trim();
                    if k == "tags" || k == "tag" || k == "keywords" {
                        if v.is_empty() {
                            in_tags_list = true;
                        } else {
                            let v_clean = v.trim_matches(['[', ']']);
                            for part in v_clean.split(',') {
                                let tag = part.trim().trim_matches(['"', '\'']);
                                if !tag.is_empty() {
                                    tags.push(tag.to_string());
                                }
                            }
                        }
                    } else if !v.is_empty() {
                        let clean_v = v.trim_matches(['"', '\'']).to_string();
                        if k == "title" && title.is_empty() {
                            title = clean_v.clone();
                        }
                        fm.insert(k, serde_json::Value::String(clean_v));
                    }
                }
            }
            if !tags.is_empty() {
                fm.insert("tags".to_string(), json!(dedup_strings(&tags)));
            }
            start_idx = end_fm + 1;
        }
    }

    struct HeadingFrame {
        level: usize,
        text: String,
    }
    let mut stack: Vec<HeadingFrame> = Vec::new();
    let mut cur_lines: Vec<&str> = Vec::new();
    let mut cur_start_line = (start_idx + 1) as i32;
    let mut cur_level = 0usize;
    let mut cur_heading_path = String::new();
    let mut in_fence = false;
    let mut fence_char = 0u8;
    let mut fence_len = 0usize;
    let mut sections: Vec<DocumentSectionInput> = Vec::new();

    let file_stem = file_stem_fallback(path);

    let flush = |cur_lines: &[&str],
                 cur_heading_path: &str,
                 cur_level: usize,
                 cur_start_line: i32,
                 end_line: i32,
                 title: &str,
                 sections: &mut Vec<DocumentSectionInput>| {
        let joined = cur_lines.join("\n");
        let body = joined.trim();
        if body.is_empty() {
            return;
        }
        let hp = if !cur_heading_path.is_empty() {
            cur_heading_path.to_string()
        } else if !title.is_empty() {
            title.to_string()
        } else {
            file_stem.clone()
        };
        sections.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: (sections.len() + 1) as isize,
            heading_path: hp,
            heading_level: cur_level as isize,
            start_line: cur_start_line,
            end_line: cur_start_line.max(end_line),
            anchor: String::new(),
            meta_json: String::new(),
            content_text: body.to_string(),
            content_sha256: content_sha256(body),
        });
    };

    for (i, &line) in lines.iter().enumerate().skip(start_idx) {
        let trimmed = line.trim();
        let tb = trimmed.as_bytes();
        if tb.len() >= 3 && (tb[0] == b'`' || tb[0] == b'~') {
            let ch = tb[0];
            let cnt = tb.iter().take_while(|&&c| c == ch).count();
            if cnt >= 3 {
                if !in_fence {
                    in_fence = true;
                    fence_char = ch;
                    fence_len = cnt;
                } else if ch == fence_char && cnt >= fence_len && trimmed[cnt..].trim().is_empty() {
                    in_fence = false;
                }
                cur_lines.push(line);
                continue;
            }
        }
        if !in_fence {
            if let Some((lvl, h_text)) = parse_atx_heading(line) {
                flush(
                    &cur_lines,
                    &cur_heading_path,
                    cur_level,
                    cur_start_line,
                    i as i32,
                    &title,
                    &mut sections,
                );
                if lvl == 1 && title.is_empty() {
                    title = h_text.clone();
                }
                while let Some(last) = stack.last() {
                    if last.level >= lvl {
                        stack.pop();
                    } else {
                        break;
                    }
                }
                stack.push(HeadingFrame {
                    level: lvl,
                    text: h_text,
                });
                cur_heading_path = stack
                    .iter()
                    .map(|f| f.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" > ");
                cur_level = lvl;
                cur_start_line = (i + 1) as i32;
                cur_lines.clear();
                cur_lines.push(line);
                continue;
            }
        }
        cur_lines.push(line);
    }
    flush(
        &cur_lines,
        &cur_heading_path,
        cur_level,
        cur_start_line,
        lines.len() as i32,
        &title,
        &mut sections,
    );

    if title.is_empty() {
        title = file_stem;
    }
    if sections.is_empty() && !normalized.trim().is_empty() {
        let body = normalized.trim().to_string();
        let sha = content_sha256(&body);
        sections.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: 1,
            heading_path: title.clone(),
            heading_level: 0,
            start_line: 1,
            end_line: lines.len() as i32,
            anchor: String::new(),
            meta_json: String::new(),
            content_text: body,
            content_sha256: sha,
        });
    }
    let frontmatter_json = if fm.is_empty() {
        "{}".to_string()
    } else {
        serde_json::to_string(&fm).unwrap_or_else(|_| "{}".to_string())
    };
    let tags_text = dedup_strings(&tags).join(",");
    (title, frontmatter_json, tags_text, sections)
}

pub(crate) fn file_stem_fallback(path: &str) -> String {
    let p = Path::new(path);
    let base = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    match p.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() && base.len() > ext.len() + 1 => {
            base[..base.len() - ext.len() - 1].to_string()
        }
        _ => base.to_string(),
    }
}

pub(crate) fn parse_atx_heading(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let tb = trimmed.as_bytes();
    if tb.len() < 2 || tb[0] != b'#' {
        return None;
    }
    let mut lvl = 0usize;
    while lvl < tb.len() && lvl < 6 && tb[lvl] == b'#' {
        lvl += 1;
    }
    if lvl == 0 || lvl >= tb.len() || (tb[lvl] != b' ' && tb[lvl] != b'\t') {
        return None;
    }
    let text = trimmed[lvl..].trim_end_matches(['#', ' ', '\t']).trim();
    if text.is_empty() {
        return None;
    }
    Some((lvl, text.to_string()))
}

pub(crate) fn make_doc_id(device_id: &str, store_id: &str, path: &str) -> String {
    let slash = slash_path(path);
    format!(
        "doc:{}",
        content_sha256(&format!("{device_id}\0{store_id}\0{slash}"))
    )
}

pub(crate) fn make_section_uid(doc_id: &str, ordinal: isize, heading_path: &str) -> String {
    let core = doc_id.strip_prefix("doc:").unwrap_or(doc_id);
    let h = content_sha256(heading_path);
    format!("docsec:{core}:{ordinal}:{}", &h[..8])
}

pub fn derive_workspace_key(cwd: &str) -> String {
    let cwd = cwd.trim();
    if cwd.is_empty() {
        return String::new();
    }
    let clean = slash_path(&crate::fi_clean_workspace(cwd));
    let trimmed = clean.trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() >= 2 {
        return format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1]).to_lowercase();
    }
    if parts.len() == 1 {
        return parts[0].to_lowercase();
    }
    String::new()
}

impl Store {
    pub fn upsert_route_store(&self, rs: RouteStore) -> Result<RouteStore, IndexError> {
        let mut norm = normalize_route_store(rs)?;
        let now = now_rfc3339_nano();
        norm.updated_at = now.clone();
        self.with_tx(|tx| upsert_route_store_tx(tx, &norm, &now))?;
        Ok(norm)
    }

    pub fn list_route_stores(
        &self,
        kind: &str,
        only_enabled: bool,
    ) -> Result<Vec<RouteStore>, IndexError> {
        let conn = self.db.lock();
        let mut q = String::from(
            "SELECT store_id,kind,name,device_id,uri,workspace_key,access_mode,trust_level,config_json,enabled,status,item_count,updated_at FROM idx_route_stores WHERE 1=1",
        );
        let k = kind.trim();
        let mut args: Vec<String> = Vec::new();
        if !k.is_empty() {
            q.push_str(" AND kind=?");
            args.push(k.to_string());
        }
        if only_enabled {
            q.push_str(" AND enabled=1");
        }
        q.push_str(" ORDER BY kind, store_id");
        let mut stmt = conn.prepare(&q)?;
        let mut rows = stmt.query(params_from_iter(args.iter()))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let cfg_str: String = r.get(8)?;
            let en: i32 = r.get(9)?;
            let mut config = BTreeMap::new();
            if !cfg_str.is_empty() && cfg_str != "{}" {
                if let Ok(parsed) = serde_json::from_str(&cfg_str) {
                    config = parsed;
                }
            }
            out.push(RouteStore {
                store_id: r.get(0)?,
                kind: r.get(1)?,
                name: r.get(2)?,
                device_id: r.get(3)?,
                uri: r.get(4)?,
                workspace_key: r.get(5)?,
                access_mode: r.get(6)?,
                trust_level: r.get(7)?,
                config,
                enabled: en != 0,
                status: r.get(10)?,
                item_count: r.get::<_, i64>(11)? as isize,
                updated_at: r.get(12)?,
            });
        }
        Ok(out)
    }

    pub fn delete_route_store(&self, store_id: &str) -> Result<(), IndexError> {
        let store_id = store_id.trim();
        if store_id.is_empty() {
            return Err(IndexError::msg("storeId is required"));
        }
        self.with_tx(|tx| {
            tx.execute(
                "DELETE FROM idx_route_stores WHERE store_id=?1",
                params![store_id],
            )?;
            Ok(())
        })
    }

    pub fn query_route_catalog(
        &self,
        workspace_key: &str,
        kind: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<RouteCatalogEntry>, IndexError> {
        let limit = if limit == 0 || limit > 200 { 50 } else { limit };
        let conn = self.db.lock();
        let mut q = String::from(
            "SELECT c.catalog_id,c.store_id,c.item_id,c.kind,c.device_id,c.workspace_key,c.title,c.tags_text,c.time_min,c.time_max,c.trust_level,c.locator_json,c.updated_at
		FROM idx_route_catalog c JOIN idx_route_stores s ON s.store_id=c.store_id WHERE s.enabled=1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        let ws = workspace_key.trim();
        if !ws.is_empty() {
            q.push_str(" AND (c.workspace_key=? OR c.workspace_key='')");
            args.push(rusqlite::types::Value::Text(ws.to_string()));
        }
        let k = kind.trim();
        if !k.is_empty() {
            q.push_str(" AND c.kind=?");
            args.push(rusqlite::types::Value::Text(k.to_string()));
        }
        let kw = query.trim();
        if !kw.is_empty() {
            let like = format!("%{kw}%");
            q.push_str(" AND (c.title LIKE ? OR c.tags_text LIKE ? OR c.item_id LIKE ?)");
            args.push(rusqlite::types::Value::Text(like.clone()));
            args.push(rusqlite::types::Value::Text(like.clone()));
            args.push(rusqlite::types::Value::Text(like));
        }
        q.push_str(" ORDER BY c.time_max DESC, c.updated_at DESC LIMIT ?");
        args.push(rusqlite::types::Value::Integer(limit as i64));

        let mut stmt = conn.prepare(&q)?;
        let mut rows = stmt.query(params_from_iter(args.iter()))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let loc_str: String = r.get(11)?;
            let mut locator = BTreeMap::new();
            if !loc_str.is_empty() && loc_str != "{}" {
                if let Ok(parsed) = serde_json::from_str(&loc_str) {
                    locator = parsed;
                }
            }
            out.push(RouteCatalogEntry {
                catalog_id: r.get(0)?,
                store_id: r.get(1)?,
                item_id: r.get(2)?,
                kind: r.get(3)?,
                device_id: r.get(4)?,
                workspace_key: r.get(5)?,
                title: r.get(6)?,
                tags_text: r.get(7)?,
                time_min: r.get(8)?,
                time_max: r.get(9)?,
                trust_level: r.get(10)?,
                locator,
                updated_at: r.get(12)?,
            });
        }
        Ok(out)
    }

    pub fn sync_markdown_directory(
        &self,
        store_id: &str,
        device_id: &str,
        root_dir: &str,
        workspace_key: &str,
    ) -> Result<IngestResult, IndexError> {
        self.sync_local_directory(store_id, device_id, root_dir, workspace_key, None)
    }

    fn route_stores_unchanged(
        &self,
        stores: &[RouteStore],
        default_dev: &str,
    ) -> (bool, String, i64, bool) {
        let conn = self.db.lock();
        for raw_rs in stores {
            let mut rs = raw_rs.clone();
            if rs.device_id.is_empty() {
                rs.device_id = default_dev.to_string();
            }
            let Ok(norm) = normalize_route_store(rs) else {
                return (false, String::new(), 0, false);
            };
            let cfg_json = if norm.config.is_empty() {
                "{}".to_string()
            } else {
                serde_json::to_string(&norm.config).unwrap_or_else(|_| "{}".to_string())
            };
            let want_en = if norm.enabled { 1i32 } else { 0i32 };
            let Ok(row) = conn.query_row(
                "SELECT kind,name,device_id,uri,workspace_key,access_mode,trust_level,config_json,enabled,status,item_count FROM idx_route_stores WHERE store_id=?1",
                params![norm.store_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i32>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, i64>(10)?,
                    ))
                },
            ) else {
                return (false, String::new(), 0, true);
            };
            let (
                cur_kind,
                cur_name,
                cur_dev,
                cur_uri,
                cur_ws,
                cur_access,
                cur_trust,
                cur_cfg,
                cur_en,
                cur_status,
                cur_count,
            ) = row;
            if cur_kind != norm.kind
                || (!norm.name.is_empty() && cur_name != norm.name)
                || (!norm.device_id.is_empty() && cur_dev != norm.device_id)
                || (!norm.uri.is_empty() && cur_uri != norm.uri)
                || (!norm.workspace_key.is_empty() && cur_ws != norm.workspace_key)
                || cur_access != norm.access_mode
                || cur_trust != norm.trust_level
                || (cfg_json != "{}" && cur_cfg != cfg_json)
                || cur_en != want_en
                || cur_status != norm.status
                || (norm.item_count > 0 && cur_count != norm.item_count as i64)
            {
                return (false, String::new(), 0, true);
            }
        }
        let Ok(gen) = conn.query_row(
            "SELECT value FROM idx_meta WHERE key='index_generation'",
            [],
            |r| r.get::<_, String>(0),
        ) else {
            return (false, String::new(), 0, true);
        };
        let seq_str: String = conn
            .query_row(
                "SELECT value FROM idx_meta WHERE key='global_index_seq'",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let cur_seq = seq_str.parse::<i64>().unwrap_or(0);
        (true, gen, cur_seq, true)
    }

    pub fn commit_ingest(&self, batch: IngestBatch) -> Result<IngestResult, IndexError> {
        let mut res = IngestResult {
            schema_version: SCHEMA_VERSION,
            ..Default::default()
        };
        let default_dev = if batch.device_id.trim().is_empty() {
            "local".to_string()
        } else {
            batch.device_id.trim().to_string()
        };
        let default_store = if batch.store_id.trim().is_empty() {
            "default".to_string()
        } else {
            batch.store_id.trim().to_string()
        };
        if batch.sessions.is_empty() && batch.documents.is_empty() {
            let (unchanged, gen, cur_seq, ok) =
                self.route_stores_unchanged(&batch.stores, &default_dev);
            if ok && unchanged {
                res.index_generation = gen;
                res.max_seq = cur_seq;
                res.stores_upserted = batch.stores.len();
                return Ok(res);
            }
        }

        let mut since_merge = 0i64;
        self.with_tx(|tx| {
            let now = now_rfc3339_nano();
            let (gen, mut global_seq, mut sm) = read_meta_seqs_tx(tx)?;
            let orig_seq = global_seq;
            let orig_sm = sm;
            res.index_generation = gen.clone();
            let mut cwd_set: HashSet<String> = HashSet::new();
            let mut touched_stores: HashSet<String> = HashSet::new();

            let mut known_existing_stores: HashSet<String> = HashSet::new();

            for raw_rs in &batch.stores {
                let mut rs = raw_rs.clone();
                if rs.device_id.is_empty() {
                    rs.device_id = default_dev.clone();
                }
                let norm = normalize_route_store(rs)?;
                upsert_route_store_tx(tx, &norm, &now)?;
                known_existing_stores.insert(norm.store_id.clone());
                touched_stores.insert(norm.store_id);
                res.stores_upserted += 1;
            }

            let mut ensure_store_tx = |tx: &Transaction<'_>,
                                       touched_stores: &mut HashSet<String>,
                                       store_id: &str,
                                       kind: &str,
                                       dev_id: &str,
                                       ws_key: &str|
             -> Result<(), IndexError> {
                let store_id = if store_id.trim().is_empty() {
                    default_store.as_str()
                } else {
                    store_id.trim()
                };
                touched_stores.insert(store_id.to_string());
                if known_existing_stores.contains(store_id) {
                    return Ok(());
                }
                let exists: i64 = tx
                    .prepare_cached("SELECT COUNT(*) FROM idx_route_stores WHERE store_id=?1")
                    .and_then(|mut st| st.query_row(params![store_id], |r| r.get(0)))
                    .unwrap_or(0);
                if exists > 0 {
                    known_existing_stores.insert(store_id.to_string());
                    return Ok(());
                }
                let norm = normalize_route_store(RouteStore {
                    store_id: store_id.to_string(),
                    kind: kind.to_string(),
                    name: store_id.to_string(),
                    device_id: if dev_id.is_empty() {
                        default_dev.clone()
                    } else {
                        dev_id.to_string()
                    },
                    workspace_key: ws_key.to_string(),
                    enabled: true,
                    status: "active".to_string(),
                    ..Default::default()
                })?;
                upsert_route_store_tx(tx, &norm, &now)?;
                known_existing_stores.insert(store_id.to_string());
                Ok(())
            };

            for raw_sess in &batch.sessions {
                if raw_sess.session_uid.is_empty() || raw_sess.agent.is_empty() {
                    continue;
                }
                let mut sess = raw_sess.clone();
                let dev_id = if sess.device_id.trim().is_empty() {
                    default_dev.clone()
                } else {
                    sess.device_id.trim().to_string()
                };
                let st_id = if sess.store_id.trim().is_empty() {
                    default_store.clone()
                } else {
                    sess.store_id.trim().to_string()
                };
                let ws_key = if !sess.workspace_key.trim().is_empty() {
                    sess.workspace_key.trim().to_string()
                } else if !batch.workspace_key.is_empty() {
                    batch.workspace_key.clone()
                } else {
                    canonical_cwd(&sess.cwd)
                };
                sess.device_id = dev_id.clone();
                sess.store_id = st_id.clone();
                sess.workspace_key = ws_key.clone();
                ensure_store_tx(
                    tx,
                    &mut touched_stores,
                    &st_id,
                    "jsonl_agent",
                    &dev_id,
                    &ws_key,
                )?;

                let v_path = format!("edge://{}/{}/{}", dev_id, sess.agent, sess.session_uid);
                let file_id = upsert_file_tx(
                    tx,
                    &FileCheckpoint {
                        device_id: dev_id.clone(),
                        store_id: st_id.clone(),
                        workspace_key: ws_key.clone(),
                        agent: sess.agent.clone(),
                        path: v_path,
                        format_kind: "jsonl".to_string(),
                        lifecycle_state: "active".to_string(),
                        ..Default::default()
                    },
                    &now,
                )?;
                let mut c_stats = CommitStats {
                    generation: gen.clone(),
                    ..Default::default()
                };
                commit_session_tx(
                    tx,
                    &sess,
                    file_id,
                    batch.full_session_scan,
                    &now,
                    &mut global_seq,
                    &mut sm,
                    &mut c_stats,
                    &mut cwd_set,
                )?;
                res.sessions_updated += c_stats.sessions_updated;
                res.messages_written += c_stats.messages_written;
                res.messages_removed += c_stats.messages_removed;

                let (t_min, t_max, title): (String, String, String) = tx
                    .prepare_cached(
                        "SELECT started_at,ended_at,title FROM idx_sessions WHERE session_uid=?1",
                    )
                    .and_then(|mut st| {
                        st.query_row(params![sess.session_uid], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })
                    })
                    .unwrap_or_default();
                let cat_id = format!("cat:sess:{}", sess.session_uid);
                let mut loc_map = BTreeMap::new();
                loc_map.insert("agent".to_string(), json!(sess.agent));
                loc_map.insert("cwd".to_string(), json!(sess.cwd));
                loc_map.insert("sessionUid".to_string(), json!(sess.session_uid));
                let loc_json = encode_locator_json(&loc_map);
                let cat_title = if !title.is_empty() {
                    title.as_str()
                } else {
                    sess.session_uid.as_str()
                };
                if let Ok(mut cat_stmt) = tx.prepare_cached(
                    "INSERT INTO idx_route_catalog (catalog_id,store_id,item_id,kind,device_id,workspace_key,title,tags_text,time_min,time_max,trust_level,locator_json,updated_at)
					VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
					ON CONFLICT(catalog_id) DO UPDATE SET
						store_id=excluded.store_id,device_id=excluded.device_id,workspace_key=excluded.workspace_key,
						title=CASE WHEN excluded.title<>'' THEN excluded.title ELSE idx_route_catalog.title END,
						time_min=excluded.time_min,time_max=excluded.time_max,locator_json=excluded.locator_json,updated_at=excluded.updated_at",
                ) {
                    let _ = cat_stmt.execute(params![
                        cat_id,
                        st_id,
                        sess.session_uid,
                        "jsonl_agent",
                        dev_id,
                        ws_key,
                        cat_title,
                        sess.agent,
                        t_min,
                        t_max,
                        "ground_truth",
                        loc_json,
                        now
                    ]);
                }
            }

            for raw_doc in &batch.documents {
                let doc_path = raw_doc.path.trim();
                if doc_path.is_empty() {
                    continue;
                }
                let dev_id = if raw_doc.device_id.trim().is_empty() {
                    default_dev.clone()
                } else {
                    raw_doc.device_id.trim().to_string()
                };
                let st_id = if raw_doc.store_id.trim().is_empty() {
                    default_store.clone()
                } else {
                    raw_doc.store_id.trim().to_string()
                };
                let ws_key = if !raw_doc.workspace_key.trim().is_empty() {
                    raw_doc.workspace_key.trim().to_string()
                } else if !batch.workspace_key.is_empty() {
                    batch.workspace_key.clone()
                } else {
                    let parent = Path::new(doc_path)
                        .parent()
                        .and_then(|p| p.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(".");
                    canonical_cwd(parent)
                };
                let mut doc_id = raw_doc.doc_id.trim().to_string();
                if doc_id.is_empty() {
                    if let Some(existing_id) = tx
                        .prepare_cached(
                            "SELECT doc_id FROM idx_docs WHERE device_id=?1 AND store_id=?2 AND path=?3",
                        )?
                        .query_row(params![dev_id, st_id, doc_path], |r| r.get::<_, String>(0))
                        .optional()?
                    {
                        if !existing_id.is_empty() {
                            doc_id = existing_id;
                        }
                    }
                    if doc_id.is_empty() {
                        doc_id = make_doc_id(&dev_id, &st_id, doc_path);
                    }
                }
                let st_kind = if raw_doc.store_kind.trim().is_empty() {
                    "markdown_dir"
                } else {
                    raw_doc.store_kind.trim()
                };
                ensure_store_tx(tx, &mut touched_stores, &st_id, st_kind, &dev_id, &ws_key)?;

                if raw_doc.deleted {
                    let n = tx
                        .prepare_cached("DELETE FROM idx_docs WHERE doc_id=?1")?
                        .execute(params![doc_id])?;
                    if let Ok(mut del_cat) = tx.prepare_cached(
                        "DELETE FROM idx_route_catalog WHERE catalog_id=?1",
                    ) {
                        let _ = del_cat.execute(params![format!("cat:doc:{doc_id}")]);
                    }
                    if n > 0 {
                        global_seq += 1;
                        res.docs_deleted += 1;
                        if !ws_key.is_empty() {
                            cwd_set.insert(ws_key);
                        }
                    }
                    continue;
                }

                let moved_from = raw_doc.moved_from_path.trim();
                if !moved_from.is_empty() && moved_from != doc_path {
                    if let Some((old_doc_id, old_title, old_tags, old_secs)) = tx
                        .prepare_cached(
                            "SELECT doc_id,title,tags_text,section_count FROM idx_docs WHERE device_id=?1 AND store_id=?2 AND path=?3 AND status='active'",
                        )?
                        .query_row(params![dev_id, st_id, moved_from], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        })
                        .optional()?
                    {
                        if !old_doc_id.is_empty() {
                            let doc_uri = if !raw_doc.uri.trim().is_empty() {
                                raw_doc.uri.trim().to_string()
                            } else {
                                file_path_to_uri(doc_path)
                            };
                            let doc_mime = if !raw_doc.mime.trim().is_empty() {
                                raw_doc.mime.trim().to_string()
                            } else {
                                detect_local_mime(doc_path).to_string()
                            };
                            let new_title = if !raw_doc.title.trim().is_empty() {
                                raw_doc.title.trim().to_string()
                            } else if !old_title.is_empty() {
                                old_title
                            } else {
                                file_stem_fallback(doc_path)
                            };
                            let new_tags = if !raw_doc.tags_text.trim().is_empty() {
                                raw_doc.tags_text.trim().to_string()
                            } else {
                                old_tags
                            };
                            global_seq += 1;
                            tx.prepare_cached(
                                "UPDATE idx_docs SET path=?1,uri=?2,mime=?3,title=?4,tags_text=?5,workspace_key=?6,mtime_ns=?7,size_bytes=?8,index_seq=?9,status='active',updated_at=?10 WHERE doc_id=?11",
                            )?
                            .execute(params![
                                doc_path,
                                doc_uri,
                                doc_mime,
                                new_title,
                                new_tags,
                                ws_key,
                                raw_doc.mtime_ns,
                                raw_doc.size_bytes,
                                global_seq,
                                now,
                                old_doc_id
                            ])
                            .map_err(|e| {
                                IndexError::msg(format!(
                                    "move idx_docs {moved_from} -> {doc_path}: {e}"
                                ))
                            })?;
                            let cat_id = format!("cat:doc:{old_doc_id}");
                            let mut loc_map = BTreeMap::new();
                            loc_map.insert("docId".to_string(), json!(old_doc_id));
                            loc_map.insert("mime".to_string(), json!(doc_mime));
                            loc_map.insert("path".to_string(), json!(doc_path));
                            loc_map.insert("sections".to_string(), json!(old_secs));
                            loc_map.insert("uri".to_string(), json!(doc_uri));
                            let loc_json = encode_locator_json(&loc_map);
                            if let Ok(mut cat_stmt) = tx.prepare_cached(
                                "INSERT INTO idx_route_catalog (catalog_id,store_id,item_id,kind,device_id,workspace_key,title,tags_text,time_min,time_max,trust_level,locator_json,updated_at)
						VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
						ON CONFLICT(catalog_id) DO UPDATE SET
							title=excluded.title,tags_text=excluded.tags_text,workspace_key=excluded.workspace_key,
							time_max=excluded.time_max,locator_json=excluded.locator_json,updated_at=excluded.updated_at",
                            ) {
                                let _ = cat_stmt.execute(params![
                                    cat_id,
                                    st_id,
                                    old_doc_id,
                                    st_kind,
                                    dev_id,
                                    ws_key,
                                    new_title,
                                    new_tags,
                                    now,
                                    now,
                                    "ground_truth",
                                    loc_json,
                                    now
                                ]);
                            }
                            res.docs_moved += 1;
                            if !ws_key.is_empty() {
                                cwd_set.insert(ws_key);
                            }
                            continue;
                        }
                    }
                }

                let mut sections = raw_doc.sections.clone();
                let mut title = raw_doc.title.trim().to_string();
                let mut fm_json = raw_doc.frontmatter_json.trim().to_string();
                let mut tags = raw_doc.tags_text.trim().to_string();
                if sections.is_empty() && !raw_doc.raw_markdown.is_empty() {
                    let (p_title, p_fm, p_tags, p_secs) =
                        parse_markdown_sections(doc_path, &raw_doc.raw_markdown);
                    if title.is_empty() {
                        title = p_title;
                    }
                    if fm_json.is_empty() {
                        fm_json = p_fm;
                    }
                    if tags.is_empty() {
                        tags = p_tags;
                    }
                    sections = p_secs;
                }
                if title.is_empty() {
                    title = file_stem_fallback(doc_path);
                }
                if fm_json.is_empty() {
                    fm_json = "{}".to_string();
                }
                let doc_sha = if !raw_doc.content_sha256.is_empty() {
                    raw_doc.content_sha256.clone()
                } else if !raw_doc.raw_markdown.is_empty() {
                    content_sha256(&raw_doc.raw_markdown)
                } else {
                    let mut sb = String::new();
                    for sec in &sections {
                        sb.push_str(&sec.heading_path);
                        sb.push('\n');
                        sb.push_str(&sec.content_text);
                        sb.push('\n');
                    }
                    content_sha256(&sb)
                };

                let doc_uri = if !raw_doc.uri.trim().is_empty() {
                    raw_doc.uri.trim().to_string()
                } else {
                    file_path_to_uri(doc_path)
                };
                let doc_mime = if !raw_doc.mime.trim().is_empty() {
                    raw_doc.mime.trim().to_string()
                } else {
                    detect_local_mime(doc_path).to_string()
                };
                let doc_provider = raw_doc.provider.trim();

                global_seq += 1;
                let doc_seq = global_seq;
                tx.prepare_cached(
                    "INSERT INTO idx_docs (doc_id,device_id,store_id,path,uri,mime,provider,title,frontmatter_json,tags_text,workspace_key,content_sha256,mtime_ns,size_bytes,section_count,index_seq,status,updated_at)
				VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,'active',?17)
				ON CONFLICT(doc_id) DO UPDATE SET
					uri=excluded.uri,mime=excluded.mime,provider=excluded.provider,
					title=excluded.title,frontmatter_json=excluded.frontmatter_json,tags_text=excluded.tags_text,
					workspace_key=excluded.workspace_key,content_sha256=excluded.content_sha256,
					mtime_ns=excluded.mtime_ns,size_bytes=excluded.size_bytes,section_count=excluded.section_count,
					index_seq=excluded.index_seq,status='active',updated_at=excluded.updated_at",
                )?
                .execute(params![
                    doc_id,
                    dev_id,
                    st_id,
                    doc_path,
                    doc_uri,
                    doc_mime,
                    doc_provider,
                    title,
                    fm_json,
                    tags,
                    ws_key,
                    doc_sha,
                    raw_doc.mtime_ns,
                    raw_doc.size_bytes,
                    sections.len() as i64,
                    doc_seq,
                    now
                ])
                .map_err(|e| IndexError::msg(format!("upsert idx_docs {doc_path}: {e}")))?;

                tx.prepare_cached("DELETE FROM idx_doc_sections WHERE doc_id=?1")?
                    .execute(params![doc_id])
                    .map_err(|e| IndexError::msg(format!("clear idx_doc_sections {doc_id}: {e}")))?;

                {
                    let mut sec_stmt = tx.prepare_cached(
                        "INSERT INTO idx_doc_sections (section_uid,doc_id,ordinal,heading_path,heading_level,start_line,end_line,anchor,meta_json,content_text,content_sha256,index_seq)
					VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                    )?;
                    for (i, sec) in sections.iter().enumerate() {
                        let ord = if sec.ordinal <= 0 {
                            (i + 1) as isize
                        } else {
                            sec.ordinal
                        };
                        let sec_uid = if !sec.section_uid.trim().is_empty() {
                            sec.section_uid.trim().to_string()
                        } else {
                            make_section_uid(&doc_id, ord, &sec.heading_path)
                        };
                        let sec_sha = if !sec.content_sha256.trim().is_empty() {
                            sec.content_sha256.trim().to_string()
                        } else {
                            content_sha256(&sec.content_text)
                        };
                        let s_line = sec.start_line.max(1);
                        let e_line = sec.end_line.max(s_line);
                        let mut sec_anchor = sec.anchor.trim().to_string();
                        if sec_anchor.is_empty()
                            && (doc_mime == "text/markdown" || doc_mime == "text/plain")
                        {
                            if e_line > s_line {
                                sec_anchor = format!("line={s_line}-{e_line}");
                            } else {
                                sec_anchor = format!("line={s_line}");
                            }
                        }
                        let sec_meta = if sec.meta_json.trim().is_empty() {
                            "{}"
                        } else {
                            sec.meta_json.trim()
                        };
                        global_seq += 1;
                        sm += 1;
                        sec_stmt
                            .execute(params![
                                sec_uid,
                                doc_id,
                                ord as i64,
                                sec.heading_path,
                                sec.heading_level as i64,
                                s_line,
                                e_line,
                                sec_anchor,
                                sec_meta,
                                sec.content_text,
                                sec_sha,
                                global_seq
                            ])
                            .map_err(|e| {
                                IndexError::msg(format!("insert idx_doc_sections {sec_uid}: {e}"))
                            })?;
                        res.sections_written += 1;
                    }
                }
                res.docs_written += 1;
                if !ws_key.is_empty() {
                    cwd_set.insert(ws_key.clone());
                }

                let cat_id = format!("cat:doc:{doc_id}");
                let mut loc_map = BTreeMap::new();
                loc_map.insert("docId".to_string(), json!(doc_id));
                loc_map.insert("mime".to_string(), json!(doc_mime));
                loc_map.insert("path".to_string(), json!(doc_path));
                loc_map.insert("sections".to_string(), json!(sections.len()));
                loc_map.insert("uri".to_string(), json!(doc_uri));
                let loc_json = encode_locator_json(&loc_map);
                if let Ok(mut cat_stmt) = tx.prepare_cached(
                    "INSERT INTO idx_route_catalog (catalog_id,store_id,item_id,kind,device_id,workspace_key,title,tags_text,time_min,time_max,trust_level,locator_json,updated_at)
				VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
				ON CONFLICT(catalog_id) DO UPDATE SET
					title=excluded.title,tags_text=excluded.tags_text,workspace_key=excluded.workspace_key,
					time_max=excluded.time_max,locator_json=excluded.locator_json,updated_at=excluded.updated_at",
                ) {
                    let _ = cat_stmt.execute(params![
                        cat_id,
                        st_id,
                        doc_id,
                        st_kind,
                        dev_id,
                        ws_key,
                        title,
                        tags,
                        now,
                        now,
                        "ground_truth",
                        loc_json,
                        now
                    ]);
                }
            }

            if !touched_stores.is_empty()
                && (!batch.sessions.is_empty() || !batch.documents.is_empty())
            {
                let st_list = sorted_set_keys(&touched_stores);
                let ph = sql_placeholders(st_list.len());
                let _ = tx.execute(
                    &format!(
                        "UPDATE idx_route_stores SET item_count=(SELECT COUNT(*) FROM idx_route_catalog c WHERE c.store_id=idx_route_stores.store_id) WHERE store_id IN ({ph}) AND kind IN ('jsonl_agent','markdown_dir','parquet_cold')"
                    ),
                    params_from_iter(st_list.iter()),
                );
                let _ = tx.execute(
                    &format!(
                        "UPDATE idx_route_stores SET item_count=(SELECT COUNT(*) FROM idx_doc_sections s JOIN idx_docs d ON d.doc_id=s.doc_id WHERE d.store_id=idx_route_stores.store_id AND d.status='active') WHERE store_id IN ({ph}) AND kind='sqlite_ro'"
                    ),
                    params_from_iter(st_list.iter()),
                );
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
            res.max_seq = global_seq;
            res.touched_cwds = sorted_set_keys(&cwd_set);
            Ok(())
        })?;

        if !batch.sessions.is_empty() {
            self.invalidate_checkpoint_cache();
        }
        if since_merge >= FTS_MERGE_THRESHOLD {
            let _ = self.merge_fts();
        }
        Ok(res)
    }

    pub fn archive_cold_messages(
        &self,
        opts: ColdArchiveOptions,
    ) -> Result<ColdArchiveResult, IndexError> {
        let cutoff = if !opts.before_time.trim().is_empty() {
            opts.before_time.trim().to_string()
        } else {
            let days = if opts.before_days <= 0 {
                180
            } else {
                opts.before_days
            };
            (Utc::now() - ChronoDuration::days(days as i64))
                .to_rfc3339_opts(SecondsFormat::Secs, true)
        };
        let archive_dir = if !opts.archive_dir.trim().is_empty() {
            opts.archive_dir.trim().to_string()
        } else {
            Path::new(&self.path)
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("cold-archives")
                .to_string_lossy()
                .into_owned()
        };
        crate::create_dir_all_0700(Path::new(&archive_dir))
            .map_err(|e| IndexError::msg(format!("create archive dir: {e}")))?;

        #[derive(Serialize)]
        struct ArchivedRow {
            #[serde(rename = "messageUid")]
            message_uid: String,
            #[serde(rename = "sessionUid")]
            session_uid: String,
            agent: String,
            cwd: String,
            #[serde(rename = "deviceId")]
            device_id: String,
            ordinal: i32,
            role: String,
            #[serde(rename = "turnKind")]
            turn_kind: String,
            #[serde(rename = "createdAt")]
            created_at: String,
            #[serde(rename = "dialogueText")]
            dialogue_text: String,
            #[serde(rename = "contentSha256")]
            content_sha256: String,
            #[serde(rename = "locatorKind")]
            locator_kind: String,
            #[serde(rename = "sourceLocator")]
            source_locator: String,
        }

        let mut to_archive: Vec<ArchivedRow> = Vec::new();
        let mut msg_uids: Vec<String> = Vec::new();
        let mut time_min = String::new();
        let mut time_max = String::new();
        let mut ws_set: HashSet<String> = HashSet::new();

        {
            let conn = self.db.lock();
            let mut stmt = conn.prepare(
                "SELECT m.message_uid,m.session_uid,s.agent,s.cwd,COALESCE(s.device_id,'local'),m.ordinal,m.role,m.turn_kind,m.created_at,m.dialogue_text,m.content_sha256,m.locator_kind,m.source_locator
		FROM idx_messages m JOIN idx_sessions s ON s.session_uid=m.session_uid
		WHERE m.created_at<>'' AND m.created_at<?1 ORDER BY m.created_at ASC, m.msg_rowid ASC",
            )?;
            let mut rows = stmt.query(params![cutoff])?;
            while let Some(row) = rows.next()? {
                let r = ArchivedRow {
                    message_uid: row.get(0)?,
                    session_uid: row.get(1)?,
                    agent: row.get(2)?,
                    cwd: row.get(3)?,
                    device_id: row.get(4)?,
                    ordinal: row.get(5)?,
                    role: row.get(6)?,
                    turn_kind: row.get(7)?,
                    created_at: row.get(8)?,
                    dialogue_text: row.get(9)?,
                    content_sha256: row.get(10)?,
                    locator_kind: row.get(11)?,
                    source_locator: row.get(12)?,
                };
                if time_min.is_empty() || compare_timestamp_strings(&r.created_at, &time_min) < 0 {
                    time_min = r.created_at.clone();
                }
                if time_max.is_empty() || compare_timestamp_strings(&r.created_at, &time_max) > 0 {
                    time_max = r.created_at.clone();
                }
                if !r.cwd.is_empty() {
                    ws_set.insert(r.cwd.clone());
                }
                msg_uids.push(r.message_uid.clone());
                to_archive.push(r);
            }
        }

        if to_archive.is_empty() {
            return Ok(ColdArchiveResult {
                schema_version: SCHEMA_VERSION,
                ..Default::default()
            });
        }

        let part_id = format!(
            "cold-{}-{}",
            Utc::now().format("%Y%m%d-%H%M%S"),
            random_hex(3)
        );
        let out_path = Path::new(&archive_dir)
            .join(format!("{part_id}.jsonl.zst"))
            .to_string_lossy()
            .into_owned();

        let fh = crate::open_write_truncate_0600(Path::new(&out_path))?;
        let zw = zstd::stream::write::Encoder::new(fh, 3)?;
        let mut bw = BufWriter::new(zw);
        for r in &to_archive {
            if let Err(e) = serde_json::to_writer(&mut bw, r).and_then(|_| {
                bw.write_all(b"\n")
                    .map_err(serde_json::Error::io)
            }) {
                drop(bw);
                let _ = fs::remove_file(&out_path);
                return Err(IndexError::Json(e));
            }
        }
        bw.flush()?;
        let zw = bw
            .into_inner()
            .map_err(|e| IndexError::Io(e.into_error()))?;
        let mut fh = zw.finish()?;
        fh.flush()?;
        drop(fh);

        let comp_bytes = fs::metadata(&out_path)
            .map(|m| m.len() as i64)
            .unwrap_or(0);

        let mut pruned = 0usize;
        let now = now_rfc3339_nano();
        let dev_id = if opts.device_id.trim().is_empty() {
            "local".to_string()
        } else {
            opts.device_id.trim().to_string()
        };

        self.with_tx(|tx| {
            let store_id = "cold-archive";
            let norm = normalize_route_store(RouteStore {
                store_id: store_id.to_string(),
                kind: "parquet_cold".to_string(),
                name: "Cold Archive Store".to_string(),
                device_id: dev_id.clone(),
                uri: archive_dir.clone(),
                access_mode: "cold_scan".to_string(),
                trust_level: "ground_truth".to_string(),
                enabled: true,
                status: "active".to_string(),
                ..Default::default()
            })?;
            upsert_route_store_tx(tx, &norm, &now)?;

            let mut loc_map = BTreeMap::new();
            loc_map.insert("archivePath".to_string(), json!(out_path));
            loc_map.insert("compressedBytes".to_string(), json!(comp_bytes));
            loc_map.insert("count".to_string(), json!(to_archive.len()));
            loc_map.insert("format".to_string(), json!("jsonl.zst"));
            let loc_json = encode_locator_json(&loc_map);

            let ws_list = sorted_set_keys(&ws_set);
            let ws_key = if ws_list.len() == 1 {
                ws_list[0].as_str()
            } else {
                ""
            };
            tx.execute(
                "INSERT INTO idx_route_catalog (catalog_id,store_id,item_id,kind,device_id,workspace_key,title,tags_text,time_min,time_max,trust_level,locator_json,updated_at)
			VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    format!("cat:cold:{part_id}"),
                    store_id,
                    part_id,
                    "parquet_cold",
                    dev_id,
                    ws_key,
                    format!("Cold archive {} ({} msgs)", part_id, to_archive.len()),
                    ws_list.join(","),
                    time_min,
                    time_max,
                    "ground_truth",
                    loc_json,
                    now
                ],
            )?;
            if opts.prune_hot {
                for chunk in msg_uids.chunks(200) {
                    let ph = sql_placeholders(chunk.len());
                    let n = tx.execute(
                        &format!("DELETE FROM idx_messages WHERE message_uid IN ({ph})"),
                        params_from_iter(chunk.iter()),
                    )?;
                    pruned += n;
                }
                let _ = tx.execute(
                    "UPDATE idx_sessions SET message_count=(SELECT COUNT(*) FROM idx_messages m WHERE m.session_uid=idx_sessions.session_uid)",
                    [],
                );
            }
            let _ = tx.execute(
                "UPDATE idx_route_stores SET item_count=(SELECT COUNT(*) FROM idx_route_catalog c WHERE c.store_id=idx_route_stores.store_id) WHERE store_id=?1",
                params![store_id],
            );
            Ok(())
        })?;

        if opts.prune_hot && pruned > 0 {
            let conn = self.db.lock();
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(256); PRAGMA optimize;");
        }
        Ok(ColdArchiveResult {
            schema_version: SCHEMA_VERSION,
            partition_id: part_id,
            archive_path: out_path,
            archived_count: to_archive.len(),
            pruned_count: pruned,
            time_min,
            time_max,
            compressed_bytes: comp_bytes,
        })
    }
}
