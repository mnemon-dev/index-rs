use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params, params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Number, Value};

use crate::schema::{
    content_sha256, db_table_has_column, open_memory_uri_conn, random_hex, sqlite_uri, Watermark,
    SCHEMA_VERSION,
};
use crate::workspace_scope::WorkspaceFilter;
use crate::{
    deserialize_null_default, fi_clean_workspace, fi_imported_posix, is_false, is_han, is_zero_i64,
    is_zero_isize, metadata_mtime_ns, path_inode, IndexError,
};

const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_ROWS: usize = 200;
const MAX_RO_POOL_SIZE: usize = 4;
const MAX_EXTERNAL_ATTACHED: usize = 5;
const CWD_CACHE_TTL: Duration = Duration::from_millis(250);
const MAX_RESULT_CACHE_ENTRIES: usize = 64;
const MAX_RESULT_CACHE_BYTES: usize = 1_572_864;
const MAX_SINGLE_RESULT_CACHE_BYTES: usize = 131_072;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspaces: Option<WorkspaceFilter>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub cwd: String,
    #[serde(
        rename = "sessionUids",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub session_uids: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub all: bool,
    #[serde(
        rename = "includeAutomated",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub include_automated: bool,
}

impl Scope {
    pub fn key(&self) -> String {
        let suf = if self.include_automated { ":auto" } else { "" };
        if let Some(ref ws) = self.workspaces {
            format!("{}{suf}", ws.key())
        } else if self.all {
            format!("all{suf}")
        } else if !self.cwd.is_empty() {
            format!("cwd:{}{suf}", canonical_cwd(&self.cwd))
        } else if !self.session_uids.is_empty() {
            let mut cp = self.session_uids.clone();
            cp.sort();
            format!("sessions:{}{suf}", cp.join(","))
        } else {
            format!("all{suf}")
        }
    }
}

#[derive(Debug, Clone)]
struct CwdCacheEntry {
    canon: String,
    variants: Vec<String>,
    exp: Instant,
}

fn cwd_cache() -> &'static RwLock<HashMap<String, CwdCacheEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<String, CwdCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn eval_symlinks(path: &str) -> Option<String> {
    let canon = fs::canonicalize(path).ok()?;
    let s = canon.to_string_lossy().into_owned();
    #[cfg(windows)]
    let s = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    };
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn trim_cleaned_native(s: &str) -> String {
    let cleaned = fileidentity::clean_native(s);
    if cleaned == std::path::MAIN_SEPARATOR_STR {
        return cleaned;
    }
    cleaned.trim_end_matches('/').to_string()
}

fn compute_canonical_cwd(raw_p: &str) -> String {
    let p = raw_p.trim();
    if p.is_empty() {
        return String::new();
    }
    if fi_imported_posix(p) {
        return fi_clean_workspace(p);
    }
    let mut resolved = p.to_string();
    if !Path::new(&resolved).is_absolute() {
        if let Some(abs) = fileidentity::abs_lexical(&resolved) {
            resolved = abs;
        }
    }
    let cleaned = fileidentity::clean_native(&resolved);
    if cleaned == std::path::MAIN_SEPARATOR_STR {
        return cleaned;
    }
    if let Some(r) = eval_symlinks(&cleaned) {
        return trim_cleaned_native(&r);
    }
    let mut tail: Vec<String> = Vec::new();
    let mut cur = cleaned.clone();
    loop {
        let cur_path = Path::new(&cur);
        let Some(parent_path) = cur_path.parent() else {
            return trim_cleaned_native(&cleaned);
        };
        let parent = fileidentity::clean_native(&parent_path.to_string_lossy());
        if parent.is_empty() || parent == cur {
            return trim_cleaned_native(&cleaned);
        }
        let Some(base) = cur_path.file_name().and_then(|b| b.to_str()) else {
            return trim_cleaned_native(&cleaned);
        };
        tail.push(base.to_string());
        cur = parent;
        if let Some(r) = eval_symlinks(&cur) {
            tail.reverse();
            let mut joined = PathBuf::from(r);
            for seg in &tail {
                joined.push(seg);
            }
            return trim_cleaned_native(&joined.to_string_lossy());
        }
    }
}

fn compute_cwd_variants_with_canon(p: &str, canon: &str) -> Vec<String> {
    let cleaned = fi_clean_workspace(p.trim())
        .trim_end_matches('/')
        .to_string();
    if cleaned.is_empty() || cleaned == "." {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |v: &str| {
        if v.is_empty() {
            return;
        }
        let norm = fi_clean_workspace(v).trim_end_matches('/').to_string();
        if !norm.is_empty() && norm != "." && !out.contains(&norm) {
            out.push(norm);
        }
    };
    add(canon);
    add(&cleaned);
    for base in [canon, cleaned.as_str()] {
        for pre in ["/var/", "/tmp/", "/etc/"] {
            let priv_pre = format!("/private{pre}");
            if base.starts_with(&priv_pre) {
                if let Some(rest) = base.strip_prefix("/private/") {
                    add(&format!("/{rest}"));
                }
            } else if base.starts_with(pre) {
                add(&format!("/private{base}"));
            }
        }
    }
    out
}

pub fn canonical_cwd(p: &str) -> String {
    let raw = p.trim();
    if raw.is_empty() {
        return String::new();
    }
    let now = Instant::now();
    {
        let cache = cwd_cache().read();
        if let Some(ent) = cache.get(raw) {
            if now < ent.exp {
                return ent.canon.clone();
            }
        }
    }
    let canon = compute_canonical_cwd(raw);
    let variants = compute_cwd_variants_with_canon(raw, &canon);
    {
        let mut cache = cwd_cache().write();
        if cache.len() >= 512 {
            *cache = HashMap::with_capacity(64);
        }
        cache.insert(
            raw.to_string(),
            CwdCacheEntry {
                canon: canon.clone(),
                variants,
                exp: now + CWD_CACHE_TTL,
            },
        );
    }
    canon
}

pub(crate) fn cwd_variants(p: &str) -> Vec<String> {
    let raw = p.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    let now = Instant::now();
    {
        let cache = cwd_cache().read();
        if let Some(ent) = cache.get(raw) {
            if now < ent.exp {
                return ent.variants.clone();
            }
        }
    }
    let canon = compute_canonical_cwd(raw);
    let variants = compute_cwd_variants_with_canon(raw, &canon);
    {
        let mut cache = cwd_cache().write();
        if cache.len() >= 512 {
            *cache = HashMap::with_capacity(64);
        }
        cache.insert(
            raw.to_string(),
            CwdCacheEntry {
                canon,
                variants: variants.clone(),
                exp: now + CWD_CACHE_TTL,
            },
        );
    }
    variants
}

#[derive(Debug, Clone, Default)]
pub struct QueryRequest {
    pub sql: String,
    pub scope: Scope,
    pub max_rows: usize,
    pub timeout: Duration,
    pub horizon_db: String,
    pub lazy_projection: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchRequest {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub query: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scope: Scope,
    #[serde(
        rename = "sessionUid",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub session_uid: String,
    #[serde(
        rename = "minSeq",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub min_seq: i64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_isize"
    )]
    pub limit: isize,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub mode: String,
    #[serde(skip)]
    pub timeout: Duration,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueryResult {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    pub columns: Option<Vec<String>>,
    pub rows: Option<Vec<Map<String, Value>>>,
    #[serde(rename = "rowCount")]
    pub row_count: usize,
    pub truncated: bool,
    pub watermark: Watermark,
    #[serde(rename = "cacheHit")]
    pub cache_hit: bool,
    #[serde(rename = "durationMs")]
    pub duration_ms: f64,
}

#[derive(Debug, Clone)]
struct ExtAttachedDb {
    #[allow(dead_code)]
    alias: String,
    store_id: String,
    name: String,
    path: String,
    stat_sig: String,
}

#[derive(Debug, Clone)]
struct ExtRouteRow {
    store_id: String,
    name: String,
    uri: String,
}

#[derive(Debug, Clone)]
struct ScopedWatermarkInfo {
    wm: Watermark,
    msg_count: i64,
}

struct RoHandle {
    conn: Connection,
    idx_inode: i64,
    idx_alias: String,
    hz_alias: String,
    hz_path: String,
    hz_stat: String,
    hz_attached: bool,
    has_hz_records: bool,
    has_origin: bool,
    origin_not_null: bool,
    has_turn: bool,
    turn_not_null: bool,
    has_hz_consolidated: bool,
    has_hz_directives: bool,
    has_device_cols: bool,
    has_v3_docs: bool,
    has_doc_meta_cols: bool,
    has_v3_routes: bool,
    has_msg_cjk: bool,
    has_doc_cjk: bool,
    ext_attached: BTreeMap<String, ExtAttachedDb>,
    active_ext_sig: String,
    forbidden: HashSet<String>,
    active_scope_key: String,
    active_hz_sig: String,
    active_gen: String,
    static_views_gen: String,
    installed_ext_view_sig: String,
    installed_ext_view: bool,
    installed_empty_hz: bool,
    cached_idx_sig: String,
    cached_dv: i64,
    cached_content_stamp: String,
    cached_gen: String,
    cached_global_seq: i64,
    cached_doc_global_sig: Option<(i64, i64)>,
    wm_cache: HashMap<String, ScopedWatermarkInfo>,
    ext_route_scope: String,
    ext_route_rows: Vec<ExtRouteRow>,
    fts_ready: bool,
    fts_full_sig: String,
    fts_is_full_scope: bool,
    fts_scope_key: String,
    fts_gen: String,
    fts_last_seq: i64,
    fts_retracted_seq: i64,
}

struct DeadlineProgressGuard<'a> {
    conn: &'a Connection,
    _deadline: Box<Instant>,
}

unsafe extern "C" fn deadline_progress_cb(p_arg: *mut c_void) -> c_int {
    if p_arg.is_null() {
        return 0;
    }
    let deadline = unsafe { &*(p_arg as *const Instant) };
    c_int::from(Instant::now() >= *deadline)
}

impl<'a> DeadlineProgressGuard<'a> {
    fn new(conn: &'a Connection, deadline: Instant) -> Self {
        let boxed = Box::new(deadline);
        let ptr = (&*boxed as *const Instant) as *mut c_void;
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(
                conn.handle(),
                2000,
                Some(deadline_progress_cb),
                ptr,
            );
        }
        Self {
            conn,
            _deadline: boxed,
        }
    }
}

impl Drop for DeadlineProgressGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(
                self.conn.handle(),
                0,
                None,
                std::ptr::null_mut(),
            );
        }
    }
}

fn is_allowed_shadow_hz(up: &str) -> bool {
    matches!(
        up,
        "HZ_RECORDS"
            | "HZ_CHUNKS"
            | "HZ_THREADS"
            | "HZ_EVENTS"
            | "HZ_FACTS"
            | "HZ_DIRECTIVES"
            | "HZ_EVIDENCE"
    )
}

fn sanitize_ext_schema_alias(store_id: &str) -> String {
    let mut sb = String::new();
    for r in store_id.trim().to_lowercase().chars() {
        if r.is_ascii_lowercase() || r.is_ascii_digit() || r == '_' {
            sb.push(r);
        } else if matches!(r, '-' | '.' | ':' | '/') {
            sb.push('_');
        }
    }
    let mut core = sb.trim_matches('_').to_string();
    if core.is_empty() {
        core = "db".to_string();
    }
    if core.len() > 28 {
        core.truncate(28);
    }
    if core.starts_with("ext_") {
        core
    } else {
        format!("ext_{core}")
    }
}

impl RoHandle {
    fn collect_schema_forbidden(&mut self, alias: &str, skip_hz: bool) -> Result<(), IndexError> {
        let q = format!("SELECT name FROM {alias}.sqlite_master");
        let mut stmt = self.conn.prepare(&q)?;
        let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
        for item in rows {
            if let Some(name) = item? {
                if !name.is_empty() {
                    let up = name.to_uppercase();
                    if !(skip_hz && is_allowed_shadow_hz(&up)) {
                        self.forbidden.insert(up);
                    }
                }
            }
        }
        Ok(())
    }

    fn detach_horizon(&mut self) {
        if self.hz_attached {
            let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
            let _ = self
                .conn
                .execute_batch(&format!("DETACH DATABASE {}", self.hz_alias));
            self.hz_attached = false;
            self.has_hz_records = false;
            self.hz_path.clear();
            self.hz_stat.clear();
            self.active_hz_sig.clear();
        }
    }

    fn ensure_horizon_attached(&mut self, horizon_path: &str) -> Result<String, IndexError> {
        let stat_sig = file_stat_sig(horizon_path);
        if horizon_path.is_empty() || stat_sig.is_empty() {
            self.detach_horizon();
            return Ok(String::new());
        }
        if self.hz_attached && self.hz_path == horizon_path && self.hz_stat == stat_sig {
            return Ok(format!("{horizon_path}|{stat_sig}"));
        }
        self.detach_horizon();
        let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
        let hz_alias = self.hz_alias.clone();
        self.conn
            .execute(
                &format!("ATTACH DATABASE ?1 AS {hz_alias}"),
                params![sqlite_uri(horizon_path, "mode=ro")],
            )
            .map_err(|e| IndexError::msg(format!("attach horizon db: {e}")))?;
        if let Err(e) = self.collect_schema_forbidden(&hz_alias, true) {
            let _ = self
                .conn
                .execute_batch(&format!("DETACH DATABASE {hz_alias}"));
            return Err(IndexError::msg(format!("inspect horizon db: {e}")));
        }
        self.forbidden.insert(hz_alias.to_uppercase());
        self.has_hz_records = db_schema_has_table(&self.conn, &hz_alias, "hz_records");
        self.has_hz_consolidated =
            db_table_has_column(&self.conn, &hz_alias, "hz_records", "consolidated");
        self.has_hz_directives =
            db_table_has_column(&self.conn, &hz_alias, "hz_directives", "directive_id");
        self.hz_attached = true;
        self.hz_path = horizon_path.to_string();
        self.hz_stat = stat_sig.clone();
        Ok(format!("{horizon_path}|{stat_sig}"))
    }

    fn ensure_external_sqlite_attached(&mut self, scope: &Scope) -> Result<String, IndexError> {
        if !self.has_v3_routes {
            return Ok(String::new());
        }
        let key = scope.key();
        if self.ext_route_scope != key {
            let q = format!(
                "SELECT store_id,name,uri FROM {}.idx_route_stores WHERE kind='sqlite_ro' AND enabled=1 AND {} ORDER BY store_id LIMIT {}",
                self.idx_alias,
                scope.workspace_predicate("workspace_key"),
                MAX_EXTERNAL_ATTACHED
            );
            let mut stmt = self.conn.prepare_cached(&q)?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut route_rows = Vec::new();
            for item in rows {
                let (sid, name, uri) = item?;
                let uri = uri.trim().to_string();
                if !uri.is_empty() {
                    route_rows.push(ExtRouteRow {
                        store_id: sid,
                        name,
                        uri,
                    });
                }
            }
            self.ext_route_rows = route_rows;
            self.ext_route_scope = key;
        }
        if self.ext_route_rows.is_empty() && self.ext_attached.is_empty() {
            self.active_ext_sig.clear();
            return Ok(String::new());
        }

        struct WantExt {
            alias: String,
            store_id: String,
            name: String,
            path: String,
            stat_sig: String,
        }

        let mut desired: BTreeMap<String, WantExt> = BTreeMap::new();
        let mut sig_parts: Vec<String> = Vec::new();
        for rr in &self.ext_route_rows {
            let stat_sig = file_stat_sig(&rr.uri);
            if stat_sig.is_empty() {
                continue;
            }
            let mut alias = sanitize_ext_schema_alias(&rr.store_id);
            if desired.contains_key(&alias) {
                let hash = content_sha256(&rr.store_id);
                alias = format!("{alias}_{}", &hash[..4]);
            }
            sig_parts.push(format!("{alias}={}|{stat_sig}", rr.uri));
            desired.insert(
                alias.clone(),
                WantExt {
                    alias,
                    store_id: rr.store_id.clone(),
                    name: rr.name.clone(),
                    path: rr.uri.clone(),
                    stat_sig,
                },
            );
        }
        sig_parts.sort();
        let sig = sig_parts.join(";");
        if sig == self.active_ext_sig {
            return Ok(sig);
        }

        let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
        let existing_aliases: Vec<String> = self.ext_attached.keys().cloned().collect();
        for alias in existing_aliases {
            let keep = match (self.ext_attached.get(&alias), desired.get(&alias)) {
                (Some(cur), Some(w)) => w.path == cur.path && w.stat_sig == cur.stat_sig,
                _ => false,
            };
            if !keep {
                let _ = self
                    .conn
                    .execute_batch(&format!("DETACH DATABASE {alias}"));
                self.ext_attached.remove(&alias);
            }
        }
        for (alias, w) in desired {
            if self.ext_attached.contains_key(&alias) {
                continue;
            }
            if self
                .conn
                .execute(
                    &format!("ATTACH DATABASE ?1 AS {alias}"),
                    params![sqlite_uri(&w.path, "mode=ro")],
                )
                .is_err()
            {
                continue;
            }
            self.ext_attached.insert(
                alias,
                ExtAttachedDb {
                    alias: w.alias,
                    store_id: w.store_id,
                    name: w.name,
                    path: w.path,
                    stat_sig: w.stat_sig,
                },
            );
        }
        self.active_ext_sig = sig.clone();
        Ok(sig)
    }

    fn install_scope_views(
        &mut self,
        scope: &Scope,
        hz_sig: &str,
        ext_sig: &str,
        gen: &str,
    ) -> Result<bool, IndexError> {
        let scope_key = scope.key();
        if self.active_scope_key == scope_key
            && self.active_hz_sig == hz_sig
            && self.active_gen == gen
            && self.installed_ext_view_sig == ext_sig
        {
            return Ok(true);
        }
        let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
        let idx = self.idx_alias.clone();
        let origin_col = if self.has_origin {
            "origin_kind"
        } else {
            "'human' AS origin_kind"
        };
        let turn_col = if self.has_turn {
            "m.turn_kind"
        } else {
            "'human' AS turn_kind"
        };
        let dev_cols = if self.has_device_cols {
            "COALESCE(device_id,'local') AS device_id,COALESCE(store_id,'default') AS store_id,COALESCE(workspace_key,'') AS workspace_key"
        } else {
            "'local' AS device_id,'default' AS store_id,'' AS workspace_key"
        };

        let mut stmts: Vec<String> = Vec::new();
        for v in [
            "sessions",
            "messages",
            "messages_trigram",
            "docs",
            "doc_sections",
        ] {
            stmts.push(format!("DROP VIEW IF EXISTS temp.{v}"));
        }
        let scope_sess_pred =
            scope_where_sql_opt(scope, "", self.has_origin, self.origin_not_null);
        let scope_alias_pred =
            scope_where_sql_opt(scope, "s.", self.has_origin, self.origin_not_null);
        let turn_pred = turn_where_sql_opt(scope, "m.", self.has_turn, self.turn_not_null);

        stmts.push(format!(
            "CREATE TEMP VIEW sessions AS SELECT session_uid,agent,native_session_id,parent_session_uid,parent_relation,{origin_col},title,project_name,cwd,git_branch,primary_model,refs_text,started_at,ended_at,message_count,transcript_revision,last_index_seq,retracted_seq,status,{dev_cols},updated_at FROM {idx}.idx_sessions WHERE {scope_sess_pred}"
        ));
        stmts.push(format!(
            "CREATE TEMP VIEW messages AS SELECT m.msg_rowid,m.message_uid,m.session_uid,m.ordinal,m.native_msg_id,m.role,{turn_col},m.created_at,m.dialogue_text,m.byte_len,m.content_sha256,m.index_seq,m.locator_kind,COALESCE(f.path,'') AS source_path,m.source_locator FROM {idx}.idx_messages m LEFT JOIN {idx}.idx_files f ON f.file_id=m.source_file_id WHERE {turn_pred} AND m.session_uid IN (SELECT session_uid FROM temp.sessions)"
        ));
        stmts.push(format!(
            "CREATE TEMP VIEW messages_trigram AS SELECT t.rowid,t.dialogue_text FROM {idx}.idx_messages_trigram t WHERE EXISTS (SELECT 1 FROM {idx}.idx_messages m JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid WHERE m.msg_rowid=+t.rowid AND {scope_alias_pred} AND {turn_pred})"
        ));

        if self.has_v3_docs {
            let doc_pred = format!("status='active' AND {}", scope.doc_predicate(""));
            let doc_meta_cols = if self.has_doc_meta_cols {
                "uri,mime,provider"
            } else {
                "'' AS uri,'text/markdown' AS mime,'' AS provider"
            };
            stmts.push(format!(
                "CREATE TEMP VIEW docs AS SELECT doc_id,device_id,store_id,path,{doc_meta_cols},title,frontmatter_json,tags_text,workspace_key,content_sha256,section_count,index_seq,status,updated_at FROM {idx}.idx_docs WHERE {doc_pred}"
            ));
            stmts.push(format!(
                "CREATE TEMP VIEW doc_sections AS SELECT sec.sec_rowid,sec.section_uid,sec.doc_id,d.store_id,d.device_id,d.path,d.uri,d.mime,d.provider,d.title,sec.heading_path,sec.heading_level,sec.start_line,sec.end_line,sec.content_text,sec.content_sha256,sec.index_seq FROM {idx}.idx_doc_sections sec JOIN temp.docs d ON d.doc_id=sec.doc_id"
            ));
        } else {
            stmts.push("CREATE TEMP VIEW docs AS SELECT '' AS doc_id,'' AS device_id,'' AS store_id,'' AS path,'' AS uri,'text/markdown' AS mime,'' AS provider,'' AS title,'{}' AS frontmatter_json,'' AS tags_text,'' AS workspace_key,'' AS content_sha256,0 AS section_count,0 AS index_seq,'active' AS status,'' AS updated_at WHERE 0".to_string());
            stmts.push("CREATE TEMP VIEW doc_sections AS SELECT 0 AS sec_rowid,'' AS section_uid,'' AS doc_id,'' AS store_id,'' AS device_id,'' AS path,'' AS uri,'text/markdown' AS mime,'' AS provider,'' AS title,'' AS heading_path,0 AS heading_level,1 AS start_line,1 AS end_line,'' AS content_text,'' AS content_sha256,0 AS index_seq WHERE 0".to_string());
        }

        let need_static = self.static_views_gen != gen || self.active_scope_key != scope_key;
        if need_static {
            stmts.push("DROP VIEW IF EXISTS temp.route_stores".to_string());
            stmts.push("DROP VIEW IF EXISTS temp.route_catalog".to_string());
            if self.has_v3_routes {
                stmts.push(format!(
                    "CREATE TEMP VIEW route_stores AS SELECT store_id,kind,name,device_id,CASE WHEN kind='mcp_ro' THEN '' ELSE uri END AS uri,workspace_key,access_mode,trust_level,enabled,status,item_count,updated_at FROM {idx}.idx_route_stores WHERE enabled=1 AND {}",
                    scope.workspace_predicate("workspace_key")
                ));
                stmts.push(format!(
                    "CREATE TEMP VIEW route_catalog AS SELECT c.catalog_id,c.store_id,c.item_id,c.kind,c.device_id,c.workspace_key,c.title,c.tags_text,c.time_min,c.time_max,c.trust_level,c.locator_json,c.updated_at FROM {idx}.idx_route_catalog c JOIN {idx}.idx_route_stores s ON s.store_id=c.store_id WHERE s.enabled=1 AND {}",
                    scope.workspace_predicate("c.workspace_key")
                ));
            } else {
                stmts.push("CREATE TEMP VIEW route_stores AS SELECT '' AS store_id,'' AS kind,'' AS name,'' AS device_id,'' AS uri,'' AS workspace_key,'' AS access_mode,'' AS trust_level,0 AS enabled,'' AS status,0 AS item_count,'' AS updated_at WHERE 0".to_string());
                stmts.push("CREATE TEMP VIEW route_catalog AS SELECT '' AS catalog_id,'' AS store_id,'' AS item_id,'' AS kind,'' AS device_id,'' AS workspace_key,'' AS title,'' AS tags_text,'' AS time_min,'' AS time_max,'' AS trust_level,'{}' AS locator_json,'' AS updated_at WHERE 0".to_string());
            }
        }

        let need_ext_view = !self.installed_ext_view || self.installed_ext_view_sig != ext_sig;
        if need_ext_view {
            stmts.push("DROP VIEW IF EXISTS temp.ext_schemas".to_string());
            if self.ext_attached.is_empty() {
                stmts.push("CREATE TEMP VIEW ext_schemas AS SELECT '' AS schema_alias,'' AS store_id,'' AS store_name,'' AS table_name,'' AS columns WHERE 0".to_string());
            } else {
                let mut ext_selects: Vec<String> = Vec::new();
                for (alias, ed) in &self.ext_attached {
                    let tq = format!(
                        "SELECT name FROM {alias}.sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
                    );
                    let Ok(mut t_stmt) = self.conn.prepare(&tq) else {
                        continue;
                    };
                    let mut tbl_names: Vec<String> = Vec::new();
                    if let Ok(t_rows) = t_stmt.query_map([], |r| r.get::<_, String>(0)) {
                        for tn in t_rows.flatten() {
                            if !tn.is_empty() {
                                tbl_names.push(tn);
                            }
                        }
                    }
                    for tn in tbl_names {
                        let cq = format!(
                            "PRAGMA {alias}.table_info(\"{}\")",
                            tn.replace('"', "\"\"")
                        );
                        let Ok(mut c_stmt) = self.conn.prepare(&cq) else {
                            continue;
                        };
                        let mut col_names: Vec<String> = Vec::new();
                        if let Ok(c_rows) = c_stmt.query_map([], |r| r.get::<_, String>(1)) {
                            for cn in c_rows.flatten() {
                                if !cn.is_empty() {
                                    col_names.push(cn);
                                }
                            }
                        }
                        if col_names.is_empty() {
                            continue;
                        }
                        let esc = |s: &str| format!("'{}'", s.replace('\'', "''"));
                        ext_selects.push(format!(
                            "SELECT {} AS schema_alias,{} AS store_id,{} AS store_name,{} AS table_name,{} AS columns",
                            esc(alias),
                            esc(&ed.store_id),
                            esc(&ed.name),
                            esc(&tn),
                            esc(&col_names.join(","))
                        ));
                    }
                }
                if ext_selects.is_empty() {
                    stmts.push("CREATE TEMP VIEW ext_schemas AS SELECT '' AS schema_alias,'' AS store_id,'' AS store_name,'' AS table_name,'' AS columns WHERE 0".to_string());
                } else {
                    stmts.push(format!(
                        "CREATE TEMP VIEW ext_schemas AS {}",
                        ext_selects.join(" UNION ALL ")
                    ));
                }
            }
        }

        let has_hz = self.hz_attached && self.has_hz_records;
        if !has_hz {
            if !self.installed_empty_hz {
                for v in [
                    "hz_records",
                    "hz_chunks",
                    "hz_evidence",
                    "hz_facts",
                    "hz_threads",
                    "hz_events",
                    "hz_directives",
                ] {
                    stmts.push(format!("DROP VIEW IF EXISTS temp.{v}"));
                }
                stmts.extend([
                    "CREATE TEMP VIEW hz_records AS SELECT '' AS record_id,'' AS workspace_id,'' AS source_id,'' AS locator,'' AS content_hash,'' AS role,'' AS created_at,0 AS rev,0 AS consolidated WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_chunks AS SELECT '' AS chunk_id,'' AS record_id,0 AS start_byte,0 AS end_byte,'' AS content_preview WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_threads AS SELECT '' AS thread_id,'' AS workspace_id,'' AS title,'' AS status,'' AS updated_at WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_events AS SELECT '' AS event_id,'' AS thread_id,'' AS event_date,'' AS summary WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_facts AS SELECT '' AS fact_id,'' AS workspace_id,'' AS key,'' AS value,'' AS status,'' AS supersedes_fact_id,'' AS updated_at WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_directives AS SELECT '' AS directive_id,'' AS workspace_id,'' AS thread_id,'' AS text,'' AS date,'' AS updated_at WHERE 0".to_string(),
                    "CREATE TEMP VIEW hz_evidence AS SELECT '' AS target_kind,'' AS target_id,'' AS chunk_id WHERE 0".to_string(),
                ]);
            }
        } else {
            for v in [
                "hz_records",
                "hz_chunks",
                "hz_evidence",
                "hz_facts",
                "hz_threads",
                "hz_events",
                "hz_directives",
            ] {
                stmts.push(format!("DROP VIEW IF EXISTS temp.{v}"));
            }
            let hz = &self.hz_alias;
            let cons_col = if self.has_hz_consolidated {
                "r.consolidated".to_string()
            } else {
                format!(
                    "CASE WHEN EXISTS (SELECT 1 FROM {hz}.hz_chunks c JOIN {hz}.hz_evidence e ON e.chunk_id=c.chunk_id WHERE c.record_id=r.record_id) THEN 1 ELSE 0 END AS consolidated"
                )
            };
            if scope.all && scope.workspaces.is_none() {
                stmts.extend([
                    format!("CREATE TEMP VIEW hz_records AS SELECT r.record_id,r.workspace_id,r.source_id,r.locator,r.content_hash,r.role,r.created_at,r.rev,{cons_col} FROM {hz}.hz_records r"),
                    format!("CREATE TEMP VIEW hz_chunks AS SELECT chunk_id,record_id,start_byte,end_byte,content_preview FROM {hz}.hz_chunks"),
                    format!("CREATE TEMP VIEW hz_evidence AS SELECT target_kind,target_id,chunk_id FROM {hz}.hz_evidence"),
                    format!("CREATE TEMP VIEW hz_facts AS SELECT fact_id,workspace_id,key,value,status,supersedes_fact_id,updated_at FROM {hz}.hz_facts"),
                    format!("CREATE TEMP VIEW hz_threads AS SELECT thread_id,workspace_id,title,status,updated_at FROM {hz}.hz_threads"),
                    format!("CREATE TEMP VIEW hz_events AS SELECT event_id,thread_id,event_date,summary FROM {hz}.hz_events"),
                ]);
                if self.has_hz_directives {
                    stmts.push(format!(
                        "CREATE TEMP VIEW hz_directives AS SELECT directive_id,workspace_id,thread_id,text,date,updated_at FROM {hz}.hz_directives"
                    ));
                } else {
                    stmts.push("CREATE TEMP VIEW hz_directives AS SELECT '' AS directive_id,'' AS workspace_id,'' AS thread_id,'' AS text,'' AS date,'' AS updated_at WHERE 0".to_string());
                }
            } else {
                let evidence_uids = if self.has_turn && !scope.include_automated {
                    format!(
                        "SELECT m.message_uid FROM {idx}.idx_messages m WHERE m.session_uid IN (SELECT session_uid FROM temp.sessions) AND ({turn_pred} OR m.turn_kind='duplicate')"
                    )
                } else {
                    "SELECT message_uid FROM temp.messages".to_string()
                };
                stmts.extend([
                    format!(
                        "CREATE TEMP VIEW hz_records AS SELECT r.record_id,r.workspace_id,r.source_id,r.locator,r.content_hash,r.role,r.created_at,r.rev,{cons_col} FROM {hz}.hz_records r WHERE r.locator IN ({evidence_uids}) OR ({})",
                        scope.workspace_predicate("r.workspace_id")
                    ),
                    format!(
                        "CREATE TEMP VIEW hz_chunks AS SELECT c.chunk_id,c.record_id,c.start_byte,c.end_byte,c.content_preview FROM {hz}.hz_chunks c WHERE c.record_id IN (SELECT record_id FROM temp.hz_records)"
                    ),
                    format!(
                        "CREATE TEMP VIEW hz_evidence AS SELECT e.target_kind,e.target_id,e.chunk_id FROM {hz}.hz_evidence e WHERE e.chunk_id IN (SELECT chunk_id FROM temp.hz_chunks) OR e.chunk_id IN (SELECT record_id FROM temp.hz_records)"
                    ),
                    format!(
                        "CREATE TEMP VIEW hz_facts AS SELECT f.fact_id,f.workspace_id,f.key,f.value,f.status,f.supersedes_fact_id,f.updated_at FROM {hz}.hz_facts f WHERE f.fact_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='fact') OR (f.workspace_id<>'' AND (f.workspace_id,f.key) IN (SELECT f2.workspace_id,f2.key FROM {hz}.hz_facts f2 WHERE f2.workspace_id<>'' AND f2.fact_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='fact'))) OR ({})",
                        scope.workspace_predicate("f.workspace_id")
                    ),
                    format!(
                        "CREATE TEMP VIEW hz_threads AS SELECT t.thread_id,t.workspace_id,t.title,t.status,t.updated_at FROM {hz}.hz_threads t WHERE t.thread_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='thread') OR t.thread_id IN (SELECT DISTINCT ev.thread_id FROM {hz}.hz_events ev WHERE ev.event_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='event')) OR ({})",
                        scope.workspace_predicate("t.workspace_id")
                    ),
                    format!(
                        "CREATE TEMP VIEW hz_events AS SELECT ev.event_id,ev.thread_id,ev.event_date,ev.summary FROM {hz}.hz_events ev WHERE ev.thread_id IN (SELECT thread_id FROM temp.hz_threads) OR ev.event_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='event')"
                    ),
                ]);
                if self.has_hz_directives {
                    stmts.push(format!(
                        "CREATE TEMP VIEW hz_directives AS SELECT d.directive_id,d.workspace_id,d.thread_id,d.text,d.date,d.updated_at FROM {hz}.hz_directives d WHERE d.directive_id IN (SELECT target_id FROM temp.hz_evidence WHERE target_kind='directive') OR ({})",
                        scope.workspace_predicate("d.workspace_id")
                    ));
                } else {
                    stmts.push("CREATE TEMP VIEW hz_directives AS SELECT '' AS directive_id,'' AS workspace_id,'' AS thread_id,'' AS text,'' AS date,'' AS updated_at WHERE 0".to_string());
                }
            }
        }

        let batch = stmts.join(";\n");
        self.conn
            .execute_batch(&batch)
            .map_err(|e| IndexError::msg(format!("install scope views: {e}")))?;

        self.active_scope_key = scope_key;
        self.active_hz_sig = hz_sig.to_string();
        self.active_gen = gen.to_string();
        self.static_views_gen = gen.to_string();
        self.installed_ext_view = true;
        self.installed_ext_view_sig = ext_sig.to_string();
        self.installed_empty_hz = !has_hz;
        Ok(false)
    }

    fn ensure_scoped_full_temp_fts(
        &mut self,
        scope: &Scope,
        wm: &Watermark,
    ) -> Result<(), IndexError> {
        let wm_sig = format!(
            "{}|{}|{}|{}",
            wm.scope_key, wm.index_generation, wm.max_last_index_seq, wm.max_retracted_seq
        );
        if self.fts_ready && self.fts_is_full_scope && self.fts_full_sig == wm_sig {
            return Ok(());
        }
        let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
        let scope_pred = scope_where_sql_opt(scope, "s.", self.has_origin, self.origin_not_null);
        let turn_pred = turn_where_sql_opt(scope, "m.", self.has_turn, self.turn_not_null);

        if self.fts_ready
            && self.fts_is_full_scope
            && self.fts_scope_key == wm.scope_key
            && self.fts_gen == wm.index_generation
            && wm.max_retracted_seq == self.fts_retracted_seq
            && wm.max_last_index_seq > self.fts_last_seq
        {
            let prev_seq = self.fts_last_seq;
            let idx = self.idx_alias.clone();
            let del_updated = format!(
                "DELETE FROM temp.messages_fts WHERE rowid IN (SELECT m.msg_rowid FROM {idx}.idx_messages m WHERE m.index_seq > ?1)"
            );
            let mut ok = self
                .conn
                .prepare_cached(&del_updated)
                .and_then(|mut st| st.execute(params![prev_seq]))
                .is_ok();
            if ok && !scope.include_automated && self.has_turn {
                let del_dups = format!(
                    "DELETE FROM temp.messages_fts WHERE rowid IN (SELECT old_m.msg_rowid FROM {idx}.idx_messages new_m JOIN {idx}.idx_messages old_m ON old_m.content_sha256=new_m.content_sha256 AND old_m.role=new_m.role WHERE new_m.index_seq > ?1 AND old_m.turn_kind='duplicate')"
                );
                ok = self
                    .conn
                    .prepare_cached(&del_dups)
                    .and_then(|mut st| st.execute(params![prev_seq]))
                    .is_ok();
            }
            if ok {
                let ins_delta = format!(
                    "INSERT INTO temp.messages_fts(rowid,dialogue_text) SELECT m.msg_rowid,m.dialogue_text FROM {idx}.idx_messages m JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid WHERE m.index_seq > ?1 AND {scope_pred} AND {turn_pred}"
                );
                if self
                    .conn
                    .prepare_cached(&ins_delta)
                    .and_then(|mut st| st.execute(params![prev_seq]))
                    .is_ok()
                {
                    self.fts_last_seq = wm.max_last_index_seq;
                    self.fts_full_sig = wm_sig;
                    return Ok(());
                }
            }
        }

        if !self.fts_ready {
            self.conn.execute_batch(
                "CREATE VIRTUAL TABLE IF NOT EXISTS temp.messages_fts USING fts5(dialogue_text, tokenize='porter unicode61')",
            )?;
            self.fts_ready = true;
        } else {
            self.conn.execute_batch("DELETE FROM temp.messages_fts")?;
        }
        let idx = &self.idx_alias;
        let q = format!(
            "INSERT INTO temp.messages_fts(rowid,dialogue_text) SELECT m.msg_rowid,m.dialogue_text FROM {idx}.idx_sessions s CROSS JOIN {idx}.idx_messages m ON m.session_uid=s.session_uid WHERE {scope_pred} AND {turn_pred}"
        );
        self.conn.execute_batch(&q)?;
        self.fts_full_sig = wm_sig;
        self.fts_is_full_scope = true;
        self.fts_scope_key = wm.scope_key.clone();
        self.fts_gen = wm.index_generation.clone();
        self.fts_last_seq = wm.max_last_index_seq;
        self.fts_retracted_seq = wm.max_retracted_seq;
        Ok(())
    }

    fn ensure_temp_fts(
        &mut self,
        scope: &Scope,
        wm: &Watermark,
        scope_msg_count: i64,
        toks: &[SqlLexToken],
    ) -> Result<(), IndexError> {
        if !scope.all && scope_msg_count <= 300 {
            return self.ensure_scoped_full_temp_fts(scope, wm);
        }
        let _ = self.conn.execute_batch("PRAGMA query_only=OFF;");
        if !self.fts_ready {
            self.conn.execute_batch(
                "CREATE VIRTUAL TABLE IF NOT EXISTS temp.messages_fts USING fts5(dialogue_text, tokenize='porter unicode61')",
            )?;
            self.fts_ready = true;
        }
        let wm_sig = format!(
            "{}|{}|{}|{}",
            wm.scope_key, wm.index_generation, wm.max_last_index_seq, wm.max_retracted_seq
        );
        if self.fts_is_full_scope && self.fts_full_sig == wm_sig {
            return Ok(());
        }
        let mut match_exprs: Vec<String> = Vec::new();
        let mut has_limit = false;
        let mut has_order = false;
        for (i, t) in toks.iter().enumerate() {
            if t.kind == SqlLexKind::Ident && !t.quoted {
                if t.text == "MATCH" && i + 1 < toks.len() && toks[i + 1].kind == SqlLexKind::Str {
                    let expr = toks[i + 1].raw.trim();
                    if !expr.is_empty() {
                        match_exprs.push(expr.to_string());
                    }
                } else if t.text == "LIMIT" {
                    has_limit = true;
                } else if t.text == "ORDER" {
                    has_order = true;
                }
            }
        }
        if !match_exprs.is_empty() {
            self.conn.execute_batch("DELETE FROM temp.messages_fts")?;
            let idx = &self.idx_alias;
            let lim = if has_limit && !has_order {
                " LIMIT 400"
            } else {
                ""
            };
            let q = format!(
                "INSERT OR IGNORE INTO temp.messages_fts(rowid,dialogue_text) SELECT m.msg_rowid,m.dialogue_text FROM {idx}.idx_messages_fts f CROSS JOIN {idx}.idx_messages m ON m.msg_rowid=f.rowid CROSS JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid WHERE f.idx_messages_fts MATCH ?1 AND {} AND {}{lim}",
                scope_where_sql_opt(scope, "s.", self.has_origin, self.origin_not_null),
                turn_where_sql_opt(scope, "m.", self.has_turn, self.turn_not_null)
            );
            if self
                .conn
                .prepare_cached(&q)
                .and_then(|mut st| st.execute(params![match_exprs.join(" OR ")]))
                .is_ok()
            {
                self.fts_full_sig.clear();
                self.fts_is_full_scope = false;
                return Ok(());
            }
            self.fts_is_full_scope = false;
            self.fts_full_sig.clear();
        }
        self.ensure_scoped_full_temp_fts(scope, wm)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ResultCacheKey {
    Search {
        scope_key: String,
        wm_seq: i64,
        wm_ret: i64,
        wm_doc: String,
        query: String,
        session_uid: String,
        min_seq: i64,
        limit: usize,
        mode_lower: String,
    },
    Query {
        scope_key: String,
        wm_seq: i64,
        wm_ret: i64,
        wm_doc: String,
        hz_sig: String,
        ext_sig: String,
        sql: String,
        max_rows: usize,
    },
}

struct CachedResultEntry {
    columns: Option<Vec<String>>,
    rows: Option<Vec<Map<String, Value>>>,
    row_count: usize,
    truncated: bool,
    est_bytes: usize,
}

#[derive(Default)]
struct GuardResultCache {
    db_sig: String,
    tick: u64,
    total_bytes: usize,
    entries: HashMap<ResultCacheKey, (u64, Arc<CachedResultEntry>)>,
}

fn estimate_result_bytes(cols: &Option<Vec<String>>, rows: &Option<Vec<Map<String, Value>>>) -> usize {
    let mut bytes = 128usize;
    if let Some(cs) = cols {
        for c in cs {
            bytes += c.len() + 24;
        }
    }
    if let Some(rs) = rows {
        for r in rs {
            bytes += 64;
            for (k, v) in r {
                bytes += k.len() + 24;
                if let Value::String(s) = v {
                    bytes += s.len();
                } else {
                    bytes += 16;
                }
            }
        }
    }
    bytes
}

fn is_cacheable_deterministic_sql(toks: &[SqlLexToken]) -> bool {
    for t in toks {
        match t.kind {
            SqlLexKind::Ident if !t.quoted => {
                if matches!(
                    t.text.as_str(),
                    "RANDOM"
                        | "RANDOMBLOB"
                        | "CHANGES"
                        | "TOTAL_CHANGES"
                        | "LAST_INSERT_ROWID"
                        | "CURRENT_TIME"
                        | "CURRENT_DATE"
                        | "CURRENT_TIMESTAMP"
                        | "SQLITE_MEMORY_USED"
                ) {
                    return false;
                }
            }
            SqlLexKind::Str => {
                if t.raw.trim().eq_ignore_ascii_case("now") {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[derive(Default)]
struct GuardPool {
    idle: Vec<RoHandle>,
    closed: bool,
}

pub struct Guard {
    index_db_path: String,
    horizon_db_path: String,
    pool: Mutex<GuardPool>,
    result_cache: Mutex<GuardResultCache>,
    write_epoch: std::sync::atomic::AtomicU64,
}

struct OpenedScopeHandle {
    handle: RoHandle,
    deadline: Instant,
    wm: Watermark,
    msg_count: i64,
    gen: String,
    db_sig: String,
}

struct HandleReturnGuard<'a> {
    guard: &'a Guard,
    handle: Option<RoHandle>,
    broken: bool,
}

impl<'a> HandleReturnGuard<'a> {
    fn new(guard: &'a Guard, handle: RoHandle) -> Self {
        Self {
            guard,
            handle: Some(handle),
            broken: false,
        }
    }

    fn h(&mut self) -> &mut RoHandle {
        self.handle.as_mut().expect("RoHandle is present")
    }
}

impl Drop for HandleReturnGuard<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.guard.release_handle(h, self.broken);
        }
    }
}

impl Guard {
    pub fn new(index_db_path: impl Into<String>, horizon_db_path: impl Into<String>) -> Self {
        Self {
            index_db_path: index_db_path.into(),
            horizon_db_path: horizon_db_path.into(),
            pool: Mutex::new(GuardPool::default()),
            result_cache: Mutex::new(GuardResultCache::default()),
            write_epoch: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn close(&self) -> Result<(), IndexError> {
        let idle = {
            let mut pool = self.pool.lock();
            pool.closed = true;
            std::mem::take(&mut pool.idle)
        };
        drop(idle);
        let mut rc = self.result_cache.lock();
        rc.entries.clear();
        rc.total_bytes = 0;
        Ok(())
    }

    fn get_cached_result(&self, db_sig: &str, key: &ResultCacheKey) -> Option<Arc<CachedResultEntry>> {
        let mut rc = self.result_cache.lock();
        if rc.db_sig != db_sig {
            rc.db_sig = db_sig.to_string();
            rc.entries.clear();
            rc.total_bytes = 0;
            return None;
        }
        rc.tick = rc.tick.wrapping_add(1);
        let now_tick = rc.tick;
        let entry = rc.entries.get_mut(key)?;
        entry.0 = now_tick;
        Some(Arc::clone(&entry.1))
    }

    fn put_cached_result(
        &self,
        db_sig: &str,
        key: ResultCacheKey,
        cols: &Option<Vec<String>>,
        rows: &Option<Vec<Map<String, Value>>>,
        row_count: usize,
        truncated: bool,
    ) {
        let est_bytes = estimate_result_bytes(cols, rows);
        if est_bytes > MAX_SINGLE_RESULT_CACHE_BYTES {
            return;
        }
        let payload = Arc::new(CachedResultEntry {
            columns: cols.clone(),
            rows: rows.clone(),
            row_count,
            truncated,
            est_bytes,
        });
        let mut rc = self.result_cache.lock();
        if rc.db_sig != db_sig {
            rc.db_sig = db_sig.to_string();
            rc.entries.clear();
            rc.total_bytes = 0;
        }
        if let Some((_, prev)) = rc.entries.remove(&key) {
            rc.total_bytes = rc.total_bytes.saturating_sub(prev.est_bytes);
        }
        while (rc.entries.len() >= MAX_RESULT_CACHE_ENTRIES
            || rc.total_bytes + est_bytes > MAX_RESULT_CACHE_BYTES)
            && !rc.entries.is_empty()
        {
            let oldest_key = rc
                .entries
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(k, _)| k.clone());
            let Some(ok) = oldest_key else {
                break;
            };
            if let Some((_, removed)) = rc.entries.remove(&ok) {
                rc.total_bytes = rc.total_bytes.saturating_sub(removed.est_bytes);
            }
        }
        rc.tick = rc.tick.wrapping_add(1);
        let now_tick = rc.tick;
        rc.total_bytes += est_bytes;
        rc.entries.insert(key, (now_tick, payload));
    }

    fn acquire_handle(&self) -> Result<RoHandle, IndexError> {
        let cur_inode = path_inode(&self.index_db_path);
        {
            let mut pool = self.pool.lock();
            while let Some(h) = pool.idle.pop() {
                if cur_inode != 0 && h.idx_inode == cur_inode {
                    return Ok(h);
                }
                drop(h);
            }
        }
        if let Err(e) = fs::metadata(&self.index_db_path) {
            return Err(IndexError::msg(format!("index db missing: {e}")));
        }
        let conn = open_memory_uri_conn()?;
        conn.set_prepared_statement_cache_capacity(128);
        conn.execute_batch(
            "PRAGMA busy_timeout=1000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2000; PRAGMA mmap_size=0;",
        )?;
        let idx_alias = format!("_i_{}", random_hex(4));
        conn.execute(
            &format!("ATTACH DATABASE ?1 AS {idx_alias}"),
            params![sqlite_uri(&self.index_db_path, "mode=ro")],
        )
        .map_err(|e| IndexError::msg(format!("attach index ro: {e}")))?;

        let sess_cols = inspect_table_columns(&conn, &idx_alias, "idx_sessions");
        let msg_cols = inspect_table_columns(&conn, &idx_alias, "idx_messages");
        let has_origin = sess_cols.contains_key("origin_kind");
        let origin_not_null = sess_cols.get("origin_kind").copied().unwrap_or(false);
        let has_device_cols = sess_cols.contains_key("device_id");
        let has_turn = msg_cols.contains_key("turn_kind");
        let turn_not_null = msg_cols.get("turn_kind").copied().unwrap_or(false);

        let has_v3_docs = db_schema_has_table(&conn, &idx_alias, "idx_docs")
            && db_schema_has_table(&conn, &idx_alias, "idx_doc_sections");
        let has_doc_meta_cols = db_table_has_column(&conn, &idx_alias, "idx_docs", "mime");
        let has_v3_routes = db_schema_has_table(&conn, &idx_alias, "idx_route_stores")
            && db_schema_has_table(&conn, &idx_alias, "idx_route_catalog");
        let has_msg_cjk = db_schema_has_table(&conn, &idx_alias, "idx_messages_cjk");
        let has_doc_cjk = db_schema_has_table(&conn, &idx_alias, "idx_doc_sections_cjk");

        let mut forbidden = HashSet::new();
        forbidden.insert(idx_alias.to_uppercase());

        let mut h = RoHandle {
            conn,
            idx_inode: cur_inode,
            idx_alias: idx_alias.clone(),
            hz_alias: format!("_h_{}", random_hex(4)),
            hz_path: String::new(),
            hz_stat: String::new(),
            hz_attached: false,
            has_hz_records: false,
            has_origin,
            origin_not_null,
            has_turn,
            turn_not_null,
            has_hz_consolidated: false,
            has_hz_directives: false,
            has_device_cols,
            has_v3_docs,
            has_doc_meta_cols,
            has_v3_routes,
            has_msg_cjk,
            has_doc_cjk,
            ext_attached: BTreeMap::new(),
            active_ext_sig: String::new(),
            forbidden,
            active_scope_key: String::new(),
            active_hz_sig: String::new(),
            active_gen: String::new(),
            static_views_gen: String::new(),
            installed_ext_view_sig: String::new(),
            installed_ext_view: false,
            installed_empty_hz: false,
            cached_idx_sig: String::new(),
            cached_dv: 0,
            cached_content_stamp: String::new(),
            cached_gen: String::new(),
            cached_global_seq: 0,
            cached_doc_global_sig: None,
            wm_cache: HashMap::new(),
            ext_route_scope: String::new(),
            ext_route_rows: Vec::new(),
            fts_ready: false,
            fts_full_sig: String::new(),
            fts_is_full_scope: false,
            fts_scope_key: String::new(),
            fts_gen: String::new(),
            fts_last_seq: 0,
            fts_retracted_seq: 0,
        };
        h.collect_schema_forbidden(&idx_alias, false)
            .map_err(|e| IndexError::msg(format!("inspect index schema: {e}")))?;
        Ok(h)
    }

    fn release_handle(&self, h: RoHandle, broken: bool) {
        if broken {
            drop(h);
            return;
        }
        let mut pool = self.pool.lock();
        if pool.closed || pool.idle.len() >= MAX_RO_POOL_SIZE {
            drop(pool);
            drop(h);
            return;
        }
        pool.idle.push(h);
    }

    fn open_scoped_handle(
        &self,
        scope: &Scope,
        timeout: Duration,
    ) -> Result<OpenedScopeHandle, IndexError> {
        if !scope.all && scope.cwd.trim().is_empty() && scope.session_uids.is_empty() {
            return Err(IndexError::msg(
                "sqlguard: scope must specify cwd, sessions, or all",
            ));
        }
        let eff_timeout = if timeout.is_zero() {
            DEFAULT_QUERY_TIMEOUT
        } else {
            timeout
        };
        let deadline = Instant::now() + eff_timeout;
        let h = self.acquire_handle()?;
        let mut holder = HandleReturnGuard::new(self, h);

        {
            let hr = holder.h();
            let _prog = DeadlineProgressGuard::new(&hr.conn, deadline);
            let pragma_q = format!("PRAGMA {}.data_version", hr.idx_alias);
            let dv: i64 = hr
                .conn
                .prepare_cached(&pragma_q)
                .and_then(|mut st| st.query_row([], |r| r.get(0)))
                .unwrap_or(0);
            let stat_sig = file_stat_sig(&self.index_db_path);
            let cur_sig = format!("{dv}|{stat_sig}");
            let scope_key = scope.key();

            if cur_sig == hr.cached_idx_sig && !hr.cached_gen.is_empty() {
                let gen = hr.cached_gen.clone();
                if let Some(info) = hr.wm_cache.get(&scope_key).cloned() {
                    let epoch = self.write_epoch.load(std::sync::atomic::Ordering::Acquire);
                    let db_sig = format!("{epoch}|{}", hr.cached_content_stamp);
                    drop(_prog);
                    let handle = holder.handle.take().expect("RoHandle present");
                    return Ok(OpenedScopeHandle {
                        handle,
                        deadline,
                        wm: info.wm,
                        msg_count: info.msg_count,
                        gen,
                        db_sig,
                    });
                }
            }

            let mut known_doc_ver: Option<String> = None;
            if cur_sig != hr.cached_idx_sig || hr.cached_gen.is_empty() {
                let meta_q = format!(
                    "SELECT key, value FROM {}.idx_meta WHERE key IN ('index_generation','global_index_seq')",
                    hr.idx_alias
                );
                let mut gen_opt: Option<String> = None;
                let mut gseq = 0i64;
                let meta_res: Result<(), rusqlite::Error> = (|| {
                    let mut st = hr.conn.prepare_cached(&meta_q)?;
                    let mut rows = st.query([])?;
                    while let Some(r) = rows.next()? {
                        let k: String = r.get(0)?;
                        let v: String = r.get(1)?;
                        if k == "index_generation" {
                            gen_opt = Some(v);
                        } else if k == "global_index_seq" {
                            gseq = v.parse::<i64>().unwrap_or(0);
                        }
                    }
                    Ok(())
                })();
                let gen = match (meta_res, gen_opt) {
                    (Ok(()), Some(g)) => g,
                    (Err(e), _) => {
                        drop(_prog);
                        holder.broken = true;
                        return Err(IndexError::msg(format!("sqlguard watermark: {e}")));
                    }
                    (Ok(()), None) => {
                        drop(_prog);
                        holder.broken = true;
                        return Err(IndexError::msg(
                            "sqlguard watermark: Query returned no rows",
                        ));
                    }
                };

                let new_doc_sig = if hr.has_v3_docs {
                    let doc_q = format!(
                        "SELECT COUNT(*), COALESCE(MAX(index_seq),0) FROM {}.idx_docs WHERE status='active'",
                        hr.idx_alias
                    );
                    hr.conn
                        .prepare_cached(&doc_q)
                        .and_then(|mut st| st.query_row([], |r| Ok((r.get(0)?, r.get(1)?))))
                        .ok()
                } else {
                    Some((0, 0))
                };

                let same_gen = !hr.cached_gen.is_empty() && hr.cached_gen == gen;
                if !same_gen {
                    hr.fts_full_sig.clear();
                    hr.fts_is_full_scope = false;
                }
                if let Some((dc, _)) = new_doc_sig {
                    if dc == 0 {
                        known_doc_ver = Some(String::new());
                    } else if same_gen && hr.cached_doc_global_sig == new_doc_sig {
                        if let Some(prev_info) = hr.wm_cache.get(&scope_key) {
                            known_doc_ver = Some(prev_info.wm.document_version.clone());
                        }
                    }
                }
                let new_content_stamp = format!(
                    "{}|{}|{gseq}|{new_doc_sig:?}|{stat_sig}",
                    hr.idx_inode, gen
                );
                if !hr.cached_idx_sig.is_empty()
                    && dv != hr.cached_dv
                    && new_content_stamp == hr.cached_content_stamp
                {
                    self.write_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                }
                hr.cached_idx_sig = cur_sig;
                hr.cached_dv = dv;
                hr.cached_content_stamp = new_content_stamp;
                hr.cached_gen = gen;
                hr.cached_global_seq = gseq;
                hr.cached_doc_global_sig = new_doc_sig;
                hr.wm_cache.clear();
                hr.ext_route_scope.clear();
            } else if let Some((0, _)) = hr.cached_doc_global_sig {
                known_doc_ver = Some(String::new());
            }

            let epoch = self.write_epoch.load(std::sync::atomic::Ordering::Acquire);
            let db_sig = format!("{epoch}|{}", hr.cached_content_stamp);

            let gen = hr.cached_gen.clone();
            let (wm, msg_count) = query_scope_watermark_and_count_fast(
                &hr.conn,
                &hr.idx_alias,
                &scope_key,
                &gen,
                scope,
                hr.has_origin,
                hr.origin_not_null,
                hr.has_v3_docs,
                known_doc_ver,
            )
            .map_err(|e| IndexError::msg(format!("sqlguard watermark: {e}")))?;
            if hr.wm_cache.len() >= 64 {
                hr.wm_cache.clear();
            }
            hr.wm_cache.insert(
                scope_key,
                ScopedWatermarkInfo {
                    wm: wm.clone(),
                    msg_count,
                },
            );
            drop(_prog);
            let handle = holder.handle.take().expect("RoHandle present");
            Ok(OpenedScopeHandle {
                handle,
                deadline,
                wm,
                msg_count,
                gen,
                db_sig,
            })
        }
    }

    pub fn reader_busy_timeout_ms(&self) -> Result<i64, IndexError> {
        let h = self.acquire_handle()?;
        let res = h
            .conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get::<_, i64>(0));
        self.release_handle(h, res.is_err());
        Ok(res?)
    }

    pub fn watermark(&self, scope: &Scope, timeout: Duration) -> Result<Watermark, IndexError> {
        let opened = self.open_scoped_handle(scope, timeout)?;
        self.release_handle(opened.handle, false);
        Ok(opened.wm)
    }

    pub fn query(&self, mut req: QueryRequest) -> Result<QueryResult, IndexError> {
        let start = Instant::now();
        if req.max_rows == 0 {
            req.max_rows = DEFAULT_MAX_ROWS;
        }
        let opened = self.open_scoped_handle(&req.scope, req.timeout)?;
        let wm = opened.wm;
        let scope_msg_count = opened.msg_count;
        let gen = opened.gen;
        let db_sig = opened.db_sig;
        let deadline = opened.deadline;
        let mut holder = HandleReturnGuard::new(self, opened.handle);

        let hz_path = if !req.horizon_db.is_empty() {
            req.horizon_db.as_str()
        } else {
            self.horizon_db_path.as_str()
        };

        let hz_sig = holder.h().ensure_horizon_attached(hz_path)?;
        let ext_sig = holder.h().ensure_external_sqlite_attached(&req.scope)?;
        let toks = validate_and_lex_sql(&req.sql, Some(&holder.h().forbidden))?;
        let cacheable_sql = is_cacheable_deterministic_sql(&toks);
        let q_cache_key = if cacheable_sql {
            let ck = ResultCacheKey::Query {
                scope_key: wm.scope_key.clone(),
                wm_seq: wm.max_last_index_seq,
                wm_ret: wm.max_retracted_seq,
                wm_doc: wm.document_version.clone(),
                hz_sig: hz_sig.clone(),
                ext_sig: ext_sig.clone(),
                sql: req.sql.clone(),
                max_rows: req.max_rows,
            };
            if let Some(hit) = self.get_cached_result(&db_sig, &ck) {
                drop(holder);
                return Ok(QueryResult {
                    schema_version: SCHEMA_VERSION,
                    columns: hit.columns.clone(),
                    rows: hit.rows.clone(),
                    row_count: hit.row_count,
                    truncated: hit.truncated,
                    watermark: wm,
                    cache_hit: true,
                    duration_ms: start.elapsed().as_micros() as f64 / 1000.0,
                });
            }
            Some(ck)
        } else {
            None
        };

        let cache_hit = match holder
            .h()
            .install_scope_views(&req.scope, &hz_sig, &ext_sig, &gen)
        {
            Ok(hit) => hit,
            Err(e) => {
                holder.broken = true;
                return Err(e);
            }
        };

        let mut exec_sql = req.sql.clone();
        let needs_fts = toks
            .iter()
            .any(|t| t.kind == SqlLexKind::Ident && t.text == "MESSAGES_FTS");
        let mut used_temp_fts = false;
        if needs_fts {
            let mut prefer_temp_fts = !req.scope.all && scope_msg_count <= 300;
            if !prefer_temp_fts {
                let hr = holder.h();
                if let Some(rewritten) = rewrite_scoped_messages_fts(
                    &req.sql,
                    &hr.idx_alias,
                    &toks,
                    &req.scope,
                    hr.has_origin,
                    hr.has_turn,
                ) {
                    exec_sql = rewritten;
                } else {
                    prefer_temp_fts = true;
                }
            }
            if prefer_temp_fts {
                if let Err(e) =
                    holder
                        .h()
                        .ensure_temp_fts(&req.scope, &wm, scope_msg_count, &toks)
                {
                    holder.broken = true;
                    return Err(IndexError::msg(format!("sqlguard fts: {e}")));
                }
                used_temp_fts = true;
            }
        }

        if let Err(e) = holder.h().conn.execute_batch("PRAGMA query_only=ON;") {
            holder.broken = true;
            return Err(IndexError::from(e));
        }

        let scan_res = {
            let hr = holder.h();
            let _prog = DeadlineProgressGuard::new(&hr.conn, deadline);
            scan_query_rows(&hr.conn, &exec_sql, &[], req.max_rows)
        };

        if used_temp_fts && holder.h().fts_full_sig.is_empty() {
            let _ = holder.h().conn.execute_batch(
                "PRAGMA query_only=OFF; DELETE FROM temp.messages_fts; PRAGMA shrink_memory; PRAGMA query_only=ON;",
            );
        }

        let (cols, out_rows, truncated) =
            scan_res.map_err(|e| IndexError::msg(format!("sqlguard exec: {e}")))?;
        let row_count = out_rows.len();
        let cols_opt = Some(cols);
        let rows_opt = Some(out_rows);
        if let Some(ck) = q_cache_key {
            self.put_cached_result(&db_sig, ck, &cols_opt, &rows_opt, row_count, truncated);
        }
        Ok(QueryResult {
            schema_version: SCHEMA_VERSION,
            columns: cols_opt,
            rows: rows_opt,
            row_count,
            truncated,
            watermark: wm,
            cache_hit,
            duration_ms: start.elapsed().as_micros() as f64 / 1000.0,
        })
    }

    pub fn search(&self, req: SearchRequest) -> Result<QueryResult, IndexError> {
        let start = Instant::now();
        let query = req.query.trim();
        if query.is_empty() || query.len() > 4000 {
            return Err(IndexError::msg("sqlguard search: invalid query length"));
        }
        let limit: usize = if req.limit > 0 {
            (req.limit as usize).min(200)
        } else {
            20
        };
        let opened = self.open_scoped_handle(&req.scope, req.timeout)?;
        let wm = opened.wm;
        let scope_msg_count = opened.msg_count;
        let db_sig = opened.db_sig;
        let deadline = opened.deadline;
        let mut holder = HandleReturnGuard::new(self, opened.handle);

        if !req.scope.all && !req.scope.cwd.is_empty() && cwd_variants(&req.scope.cwd).is_empty() {
            return Ok(QueryResult {
                schema_version: SCHEMA_VERSION,
                columns: None,
                rows: None,
                row_count: 0,
                truncated: false,
                watermark: wm,
                cache_hit: false,
                duration_ms: 0.0,
            });
        }

        let s_cache_key = ResultCacheKey::Search {
            scope_key: wm.scope_key.clone(),
            wm_seq: wm.max_last_index_seq,
            wm_ret: wm.max_retracted_seq,
            wm_doc: wm.document_version.clone(),
            query: query.to_string(),
            session_uid: req.session_uid.trim().to_string(),
            min_seq: req.min_seq,
            limit,
            mode_lower: req.mode.trim().to_ascii_lowercase(),
        };
        if let Some(hit) = self.get_cached_result(&db_sig, &s_cache_key) {
            drop(holder);
            return Ok(QueryResult {
                schema_version: SCHEMA_VERSION,
                columns: hit.columns.clone(),
                rows: hit.rows.clone(),
                row_count: hit.row_count,
                truncated: hit.truncated,
                watermark: wm,
                cache_hit: true,
                duration_ms: start.elapsed().as_micros() as f64 / 1000.0,
            });
        }

        let has_origin = holder.h().has_origin;
        let origin_not_null = holder.h().origin_not_null;
        let has_turn = holder.h().has_turn;
        let turn_not_null = holder.h().turn_not_null;
        let mut scope_preds = vec![
            scope_where_sql_opt(&req.scope, "s.", has_origin, origin_not_null),
            turn_where_sql_opt(&req.scope, "m.", has_turn, turn_not_null),
        ];
        let mut scope_args: Vec<SqlValue> = Vec::new();
        let sid = req.session_uid.trim();
        if !sid.is_empty() {
            scope_preds.push("m.session_uid=?".to_string());
            scope_args.push(SqlValue::Text(sid.to_string()));
        }
        if req.min_seq > 0 {
            scope_preds.push("m.index_seq>?".to_string());
            scope_args.push(SqlValue::Integer(req.min_seq));
        }

        let use_small_scope_temp_fts = !req.scope.history()
            && scope_msg_count > 0
            && scope_msg_count <= 300
            && wm.max_last_index_seq > 5_000
            && !req.mode.eq_ignore_ascii_case("docs");

        let _ = holder.h().conn.execute_batch("PRAGMA query_only=ON;");

        let (en_tokens, cjk_tokens) = split_search_tokens(query);
        if req.mode.eq_ignore_ascii_case("docs") {
            let (cols, out_rows, truncated) = {
                let hr = holder.h();
                let _prog = DeadlineProgressGuard::new(&hr.conn, deadline);
                search_docs(hr, &req, query, &en_tokens, &cjk_tokens, limit)
            }
            .map_err(|e| IndexError::msg(format!("sqlguard doc search exec: {e}")))?;
            let row_count = out_rows.as_ref().map_or(0, Vec::len);
            self.put_cached_result(&db_sig, s_cache_key, &cols, &out_rows, row_count, truncated);
            return Ok(QueryResult {
                schema_version: SCHEMA_VERSION,
                columns: cols,
                rows: out_rows,
                row_count,
                truncated,
                watermark: wm,
                cache_hit: true,
                duration_ms: start.elapsed().as_micros() as f64 / 1000.0,
            });
        }

        let mut pass_res = exec_search_pass(
            holder.h(),
            &req,
            &wm,
            scope_msg_count,
            deadline,
            query,
            limit,
            use_small_scope_temp_fts,
            &scope_preds,
            &scope_args,
            &en_tokens,
            &cjk_tokens,
        );

        if let Ok((_, ref out_rows, _, _)) = pass_res {
            if out_rows.is_empty()
                && en_tokens.len() == 1
                && query.eq_ignore_ascii_case(&en_tokens[0])
                && is_ascii_identifier(&en_tokens[0])
            {
                scope_preds.push("(' ' || lower(m.dialogue_text) || ' ') GLOB ?".to_string());
                scope_args.push(SqlValue::Text(format!(
                    "*[^a-z0-9_]{}[^a-z0-9_]*",
                    en_tokens[0]
                )));
                pass_res = exec_search_pass(
                    holder.h(),
                    &req,
                    &wm,
                    scope_msg_count,
                    deadline,
                    query,
                    limit,
                    use_small_scope_temp_fts,
                    &scope_preds,
                    &scope_args,
                    &[],
                    &en_tokens,
                );
            }
        }

        if let Ok((ref mut cols, ref mut out_rows, ref mut truncated, _)) = pass_res {
            let local_gap = req.scope.history()
                && !req.scope.cwd.is_empty()
                && req.session_uid.is_empty()
                && out_rows.len() < limit
                && !out_rows
                    .iter()
                    .any(|r| r.get("current_workspace").and_then(Value::as_i64) == Some(1));
            if out_rows.is_empty() || local_gap {
                let bigrams = split_search_cjk_fallback_bigrams(query);
                if !bigrams.is_empty() {
                    if out_rows.is_empty() {
                        pass_res = exec_search_pass(
                            holder.h(),
                            &req,
                            &wm,
                            scope_msg_count,
                            deadline,
                            query,
                            limit,
                            use_small_scope_temp_fts,
                            &scope_preds,
                            &scope_args,
                            &en_tokens,
                            &bigrams,
                        );
                    } else {
                        scope_preds.push(scope_where_sql_opt(
                            &Scope {
                                cwd: req.scope.cwd.clone(),
                                include_automated: true,
                                ..Default::default()
                            },
                            "s.",
                            has_origin,
                            origin_not_null,
                        ));
                        if let Ok((more_cols, more, clipped, _)) = exec_search_pass(
                            holder.h(),
                            &req,
                            &wm,
                            scope_msg_count,
                            deadline,
                            query,
                            limit,
                            use_small_scope_temp_fts,
                            &scope_preds,
                            &scope_args,
                            &en_tokens,
                            &bigrams,
                        ) {
                            if cols.is_empty() {
                                *cols = more_cols;
                            }
                            *truncated =
                                *truncated || clipped || out_rows.len() + more.len() > limit;
                            let take = more.len().min(limit - out_rows.len());
                            out_rows.extend(more.into_iter().take(take));
                        }
                    }
                }
            }
        }

        let (cols, mut out_rows, truncated, _) =
            pass_res.map_err(|e| IndexError::msg(format!("sqlguard search exec: {e}")))?;

        if req.mode.eq_ignore_ascii_case("all") && holder.h().has_v3_docs && out_rows.len() < limit
        {
            let doc_limit = limit - out_rows.len();
            let doc_res = {
                let hr = holder.h();
                let _prog = DeadlineProgressGuard::new(&hr.conn, deadline);
                search_docs(hr, &req, query, &en_tokens, &cjk_tokens, doc_limit)
            };
            if let Ok((_, Some(doc_rows), _)) = doc_res {
                for dr in doc_rows {
                    let mut src_kind = dr
                        .get("source_kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if src_kind.trim().is_empty() {
                        src_kind = "wiki_md".to_string();
                    }
                    let mut agent_lbl = dr
                        .get("provider")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if agent_lbl.trim().is_empty() {
                        agent_lbl = match src_kind.as_str() {
                            "local_pdf" => "PDF",
                            "local_image" => "Image",
                            "ext_sqlite" => "SQLite",
                            _ => "local_doc",
                        }
                        .to_string();
                    }
                    let heading_path = dr.get("heading_path").and_then(Value::as_str).unwrap_or("");
                    let doc_snippet = dr.get("snippet").and_then(Value::as_str).unwrap_or("");
                    let formatted_snippet = format!("[{heading_path}] {doc_snippet}");
                    let get_or_null =
                        |k: &str| -> Value { dr.get(k).cloned().unwrap_or(Value::Null) };

                    let mut m = Map::with_capacity(22);
                    m.insert("session_uid".to_string(), get_or_null("doc_id"));
                    m.insert("message_uid".to_string(), get_or_null("section_uid"));
                    m.insert("ordinal".to_string(), get_or_null("start_line"));
                    m.insert("role".to_string(), Value::String("document".to_string()));
                    m.insert("created_at".to_string(), get_or_null("updated_at"));
                    m.insert("agent".to_string(), Value::String(agent_lbl));
                    m.insert("byte_len".to_string(), get_or_null("byte_len"));
                    m.insert("snippet".to_string(), Value::String(formatted_snippet));
                    m.insert("match_score".to_string(), get_or_null("match_score"));
                    m.insert(
                        "current_workspace".to_string(),
                        get_or_null("current_workspace"),
                    );
                    m.insert("source_kind".to_string(), Value::String(src_kind));
                    m.insert("store_id".to_string(), get_or_null("store_id"));
                    m.insert("device_id".to_string(), get_or_null("device_id"));
                    m.insert("source_path".to_string(), get_or_null("path"));
                    m.insert("path".to_string(), get_or_null("path"));
                    m.insert("uri".to_string(), get_or_null("uri"));
                    m.insert("mime".to_string(), get_or_null("mime"));
                    m.insert("title".to_string(), get_or_null("title"));
                    m.insert("heading_path".to_string(), get_or_null("heading_path"));
                    m.insert("start_line".to_string(), get_or_null("start_line"));
                    m.insert("end_line".to_string(), get_or_null("end_line"));
                    out_rows.push(m);
                }
            }
        }

        let row_count = out_rows.len();
        let cols_opt = Some(cols);
        let rows_opt = Some(out_rows);
        self.put_cached_result(
            &db_sig,
            s_cache_key,
            &cols_opt,
            &rows_opt,
            row_count,
            truncated,
        );
        Ok(QueryResult {
            schema_version: SCHEMA_VERSION,
            columns: cols_opt,
            rows: rows_opt,
            row_count,
            truncated,
            watermark: wm,
            cache_hit: true,
            duration_ms: start.elapsed().as_micros() as f64 / 1000.0,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_search_pass(
    h: &mut RoHandle,
    req: &SearchRequest,
    wm: &Watermark,
    scope_msg_count: i64,
    deadline: Instant,
    query: &str,
    limit: usize,
    use_small_scope_temp_fts: bool,
    scope_preds: &[String],
    scope_args: &[SqlValue],
    en_toks: &[String],
    substring_toks: &[String],
) -> Result<(Vec<String>, Vec<Map<String, Value>>, bool, ()), IndexError> {
    let mut cand_parts: Vec<String> = Vec::new();
    let mut match_parts: Vec<String> = Vec::new();
    let mut score_parts: Vec<String> = Vec::new();
    let mut anchor_parts: Vec<String> = Vec::new();

    let mut cand_args: Vec<SqlValue> = Vec::new();
    let mut match_args: Vec<SqlValue> = Vec::new();
    let mut score_args: Vec<SqlValue> = Vec::new();
    let mut anchor_args: Vec<SqlValue> = Vec::new();

    let mut all_indexed = true;
    let mut small_scoped_en = use_small_scope_temp_fts && !en_toks.is_empty();
    if small_scoped_en {
        if h.ensure_scoped_full_temp_fts(&req.scope, wm).is_err() {
            small_scoped_en = false;
        }
        let _ = h.conn.execute_batch("PRAGMA query_only=ON;");
    }

    let prefer_small_scope_scan = !req.scope.history()
        && scope_msg_count > 0
        && scope_msg_count <= 250
        && wm.max_last_index_seq > 2_500
        && en_toks.is_empty()
        && !substring_toks.is_empty()
        && substring_toks
            .iter()
            .all(|t| !t.contains('%') && !t.contains('_'));

    let single_ascii_en_eq_query = en_toks.len() == 1
        && substring_toks.is_empty()
        && query.eq_ignore_ascii_case(&en_toks[0])
        && en_toks[0].is_ascii();

    let idx = h.idx_alias.clone();
    if !en_toks.is_empty() {
        let mut fts_parts = Vec::with_capacity(en_toks.len());
        for tok in en_toks {
            fts_parts.push(format!("\"{}\"", tok.replace('"', "\"\"")));
            let low = tok.to_lowercase();
            if single_ascii_en_eq_query {
                score_parts
                    .push("(CASE WHEN m.dialogue_text LIKE ? THEN 6 ELSE 0 END)".to_string());
                score_args.push(SqlValue::Text(format!("%{low}%")));
            } else {
                score_parts
                    .push("(CASE WHEN m.dialogue_text LIKE ? THEN 2 ELSE 0 END)".to_string());
                score_args.push(SqlValue::Text(format!("%{low}%")));
            }
            anchor_parts.push("NULLIF(instr(lower(m.dialogue_text),?),0)".to_string());
            anchor_args.push(SqlValue::Text(low));
        }
        let fts_expr = fts_parts.join(" OR ");
        let sub = if small_scoped_en {
            "SELECT rowid FROM temp.messages_fts WHERE messages_fts MATCH ?".to_string()
        } else {
            format!("SELECT rowid FROM {idx}.idx_messages_fts WHERE idx_messages_fts MATCH ?")
        };
        cand_parts.push(sub.clone());
        cand_args.push(SqlValue::Text(fts_expr.clone()));
        match_parts.push(format!("m.msg_rowid IN ({sub})"));
        match_args.push(SqlValue::Text(fts_expr));
    }

    let mut cjk2_fts_parts: Vec<String> = Vec::new();
    for (ti, cn) in substring_toks.iter().enumerate() {
        let rlen = cn.chars().count();
        let redundant_trigram = rlen >= 3
            && substring_toks.iter().enumerate().any(|(oj, other)| {
                oj != ti
                    && other.chars().count() >= 3
                    && other.len() < cn.len()
                    && cn.contains(other.as_str())
            });
        if prefer_small_scope_scan {
            all_indexed = false;
            match_parts.push("m.dialogue_text LIKE ?".to_string());
            match_args.push(SqlValue::Text(format!("%{cn}%")));
        } else if rlen >= 3 {
            if !redundant_trigram {
                let sub = format!(
                    "SELECT rowid FROM {idx}.idx_messages_trigram WHERE dialogue_text LIKE ?"
                );
                let pat = format!("%{cn}%");
                cand_parts.push(sub.clone());
                cand_args.push(SqlValue::Text(pat.clone()));
                match_parts.push(format!("m.msg_rowid IN ({sub})"));
                match_args.push(SqlValue::Text(pat));
            }
        } else if rlen == 2 && h.has_msg_cjk && cn.chars().all(is_han) {
            cjk2_fts_parts.push(format!("\"{}\"", cn.replace('"', "\"\"")));
        } else {
            all_indexed = false;
            match_parts.push("m.dialogue_text LIKE ?".to_string());
            match_args.push(SqlValue::Text(format!("%{cn}%")));
        }
        score_parts.push("(CASE WHEN m.dialogue_text LIKE ? THEN 2 ELSE 0 END)".to_string());
        score_args.push(SqlValue::Text(format!("%{cn}%")));
        let anchor = if is_ascii_identifier(cn) {
            "NULLIF(instr(lower(m.dialogue_text),?),0)"
        } else {
            "NULLIF(instr(m.dialogue_text,?),0)"
        };
        anchor_parts.push(anchor.to_string());
        anchor_args.push(SqlValue::Text(cn.clone()));
    }

    if !cjk2_fts_parts.is_empty() {
        let cjk2_expr = cjk2_fts_parts.join(" OR ");
        let sub =
            format!("SELECT rowid FROM {idx}.idx_messages_cjk WHERE idx_messages_cjk MATCH ?");
        cand_parts.push(sub.clone());
        cand_args.push(SqlValue::Text(cjk2_expr.clone()));
        match_parts.push(format!("m.msg_rowid IN ({sub})"));
        match_args.push(SqlValue::Text(cjk2_expr));
    }

    if match_parts.is_empty() {
        all_indexed = false;
        let pat = format!("%{query}%");
        match_parts.push("m.dialogue_text LIKE ?".to_string());
        match_args.push(SqlValue::Text(pat.clone()));
        score_parts.push("(CASE WHEN m.dialogue_text LIKE ? THEN 2 ELSE 0 END)".to_string());
        score_args.push(SqlValue::Text(pat));
        anchor_parts.push("NULLIF(instr(m.dialogue_text,?),0)".to_string());
        anchor_args.push(SqlValue::Text(query.to_string()));
    }

    let is_const_6_substring = en_toks.is_empty()
        && substring_toks.len() == 1
        && substring_toks[0].eq_ignore_ascii_case(query)
        && {
            let rlen = substring_toks[0].chars().count();
            rlen >= 3
                || !all_indexed
                || (rlen == 2 && h.has_msg_cjk && substring_toks[0].chars().all(is_han))
        };

    let score_expr = if is_const_6_substring {
        score_parts.clear();
        score_args.clear();
        "6".to_string()
    } else {
        if !single_ascii_en_eq_query {
            score_parts.push("(CASE WHEN m.dialogue_text LIKE ? THEN 4 ELSE 0 END)".to_string());
            score_args.push(SqlValue::Text(format!("%{query}%")));
        }
        score_parts.join(" + ")
    };

    let anchor_expr = if anchor_parts.is_empty() {
        "1".to_string()
    } else {
        format!("COALESCE({},1)", anchor_parts.join(","))
    };

    let (mut select_cols, dedup_internal_col) = if req.mode.eq_ignore_ascii_case("messages") {
        (
            format!(
                "m.message_uid,m.session_uid,m.ordinal,s.agent,s.title AS session_title,m.role,m.created_at,m.dialogue_text,m.byte_len,m.content_sha256,m.index_seq,substr(m.dialogue_text,MAX(1,({anchor_expr})-80),360) AS snippet,({score_expr}) AS match_score"
            ),
            "",
        )
    } else {
        (
            format!(
                "m.session_uid,m.message_uid,m.ordinal,m.role,m.created_at,s.agent,m.byte_len,substr(m.dialogue_text,MAX(1,({anchor_expr})-80),360) AS snippet,({score_expr}) AS match_score,m.content_sha256 AS __dedup_sha"
            ),
            "__dedup_sha",
        )
    };

    let (local, tie) = search_workspace_rank(&req.scope, "s.cwd");
    let has_local = !local.is_empty();
    let top_cols_decl = if has_local {
        "top_hits(rid, match_score, current_workspace)"
    } else {
        "top_hits(rid, match_score)"
    };
    let mut outer_select_cols = if req.mode.eq_ignore_ascii_case("messages") {
        format!(
            "m.message_uid,m.session_uid,m.ordinal,s.agent,s.title AS session_title,m.role,m.created_at,m.dialogue_text,m.byte_len,m.content_sha256,m.index_seq,substr(m.dialogue_text,MAX(1,({anchor_expr})-80),360) AS snippet,top_hits.match_score AS match_score"
        )
    } else {
        format!(
            "m.session_uid,m.message_uid,m.ordinal,m.role,m.created_at,s.agent,m.byte_len,substr(m.dialogue_text,MAX(1,({anchor_expr})-80),360) AS snippet,top_hits.match_score AS match_score,m.content_sha256 AS __dedup_sha"
        )
    };
    if has_local {
        select_cols.push_str(&local);
        select_cols.push_str(",s.cwd");
        outer_select_cols.push_str(",top_hits.current_workspace AS current_workspace,s.cwd");
    }

    let can_split_scoped_sessions = !req.scope.all
        && !has_local
        && scope_preds.len() >= 2
        && !scope_preds[1..].iter().any(|p| p.contains("s."));

    let fetch_limit = (limit * 4).max(limit + 16).min(400);
    let sql_str: String;
    let mut final_args: Vec<SqlValue> = Vec::new();

    if all_indexed
        && cand_parts.len() == 1
        && !en_toks.is_empty()
        && substring_toks.is_empty()
        && !small_scoped_en
    {
        let cand_cap = (fetch_limit * 2).max(400);
        sql_str = format!(
            "WITH cand(rid) AS MATERIALIZED (SELECT f.rowid FROM {idx}.idx_messages_fts f CROSS JOIN {idx}.idx_messages m ON m.msg_rowid=f.rowid CROSS JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid WHERE f.idx_messages_fts MATCH ? AND {} ORDER BY f.rank LIMIT ?), {top_cols_decl} AS MATERIALIZED (SELECT m.msg_rowid, ({score_expr}) AS match_score{local} FROM cand CROSS JOIN {idx}.idx_messages AS m ON m.msg_rowid=cand.rid CROSS JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid ORDER BY match_score DESC,{tie}m.created_at DESC,m.index_seq DESC LIMIT ?) SELECT {outer_select_cols} FROM top_hits CROSS JOIN {idx}.idx_messages AS m ON m.msg_rowid=top_hits.rid CROSS JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid",
            scope_preds.join(" AND ")
        );
        final_args.extend(cand_args);
        final_args.extend_from_slice(scope_args);
        final_args.push(SqlValue::Integer(cand_cap as i64));
        final_args.extend(score_args);
        final_args.push(SqlValue::Integer(fetch_limit as i64));
        final_args.extend(anchor_args);
    } else if all_indexed && !cand_parts.is_empty() {
        sql_str = format!(
            "WITH cand(rid) AS MATERIALIZED ({}), {top_cols_decl} AS MATERIALIZED (SELECT m.msg_rowid, ({score_expr}) AS match_score{local} FROM cand CROSS JOIN {idx}.idx_messages AS m ON m.msg_rowid=cand.rid CROSS JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid WHERE {} ORDER BY match_score DESC,{tie}m.created_at DESC,m.index_seq DESC LIMIT ?) SELECT {outer_select_cols} FROM top_hits CROSS JOIN {idx}.idx_messages AS m ON m.msg_rowid=top_hits.rid CROSS JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid",
            cand_parts.join(" UNION "),
            scope_preds.join(" AND ")
        );
        final_args.extend(cand_args);
        final_args.extend(score_args);
        final_args.extend_from_slice(scope_args);
        final_args.push(SqlValue::Integer(fetch_limit as i64));
        final_args.extend(anchor_args);
    } else if prefer_small_scope_scan && can_split_scoped_sessions {
        let mut m_preds = Vec::with_capacity(scope_preds.len());
        m_preds.extend_from_slice(&scope_preds[1..]);
        m_preds.push(format!("({})", match_parts.join(" OR ")));
        sql_str = format!(
            "WITH {top_cols_decl} AS MATERIALIZED (SELECT m.msg_rowid, ({score_expr}) AS match_score FROM {idx}.idx_sessions AS s CROSS JOIN {idx}.idx_messages AS m ON m.session_uid=s.session_uid WHERE {} AND {} ORDER BY match_score DESC,m.created_at DESC,m.index_seq DESC LIMIT ?) SELECT {outer_select_cols} FROM top_hits CROSS JOIN {idx}.idx_messages AS m ON m.msg_rowid=top_hits.rid CROSS JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid",
            scope_preds[0],
            m_preds.join(" AND ")
        );
        final_args.extend(score_args);
        final_args.extend_from_slice(scope_args);
        final_args.extend(match_args);
        final_args.push(SqlValue::Integer(fetch_limit as i64));
        final_args.extend(anchor_args);
    } else {
        let mut preds = Vec::with_capacity(scope_preds.len() + 1);
        preds.push(format!("({})", match_parts.join(" OR ")));
        preds.extend_from_slice(scope_preds);
        let where_sql = preds.join(" AND ");
        sql_str = format!(
            "SELECT {select_cols} FROM {idx}.idx_messages AS m JOIN {idx}.idx_sessions AS s ON s.session_uid=m.session_uid WHERE {where_sql} ORDER BY match_score DESC,{tie}m.created_at DESC,m.index_seq DESC LIMIT ?"
        );
        final_args.extend(anchor_args);
        final_args.extend(score_args);
        final_args.extend(match_args);
        final_args.extend_from_slice(scope_args);
        final_args.push(SqlValue::Integer(fetch_limit as i64));
    }

    let _prog = DeadlineProgressGuard::new(&h.conn, deadline);
    let (cols, rows, truncated) =
        scan_dedup_query_rows(&h.conn, &sql_str, &final_args, limit, dedup_internal_col)?;
    Ok((cols, rows, truncated, ()))
}

fn search_workspace_rank(scope: &Scope, column: &str) -> (String, String) {
    if !scope.history() || scope.cwd.is_empty() {
        return (String::new(), String::new());
    }
    if column == "d.workspace_key" {
        let local_scope = Scope {
            cwd: scope.cwd.clone(),
            ..Default::default()
        };
        return (
            format!(",{} AS current_workspace", local_scope.doc_predicate("d.")),
            "current_workspace DESC,".to_string(),
        );
    }
    let paths = cwd_variants(&scope.cwd);
    if paths.is_empty() {
        return (String::new(), String::new());
    }
    (
        format!(",{column} IN ({}) AS current_workspace", sql_in_list(&paths)),
        "current_workspace DESC,".to_string(),
    )
}

fn search_docs(
    h: &RoHandle,
    req: &SearchRequest,
    query: &str,
    en_toks: &[String],
    cjk_toks: &[String],
    limit: usize,
) -> Result<(Option<Vec<String>>, Option<Vec<Map<String, Value>>>, bool), IndexError> {
    if !h.has_v3_docs {
        return Ok((None, None, false));
    }
    let idx = &h.idx_alias;
    let mut cand_parts: Vec<String> = Vec::new();
    let mut match_parts: Vec<String> = Vec::new();
    let mut score_parts: Vec<String> = Vec::new();

    let mut cand_args: Vec<SqlValue> = Vec::new();
    let mut match_args: Vec<SqlValue> = Vec::new();
    let mut score_args: Vec<SqlValue> = Vec::new();

    let mut all_indexed = true;
    if !en_toks.is_empty() {
        let mut fts_parts = Vec::with_capacity(en_toks.len());
        for tok in en_toks {
            fts_parts.push(format!("\"{}\"", tok.replace('"', "\"\"")));
            let low = tok.to_lowercase();
            let pat = format!("%{low}%");
            score_parts.push(
                "(CASE WHEN sec.content_text LIKE ? OR sec.heading_path LIKE ? THEN 2 ELSE 0 END)"
                    .to_string(),
            );
            score_args.push(SqlValue::Text(pat.clone()));
            score_args.push(SqlValue::Text(pat));
        }
        let fts_expr = fts_parts.join(" OR ");
        let sub = format!(
            "SELECT rowid FROM {idx}.idx_doc_sections_fts WHERE idx_doc_sections_fts MATCH ?"
        );
        cand_parts.push(sub.clone());
        cand_args.push(SqlValue::Text(fts_expr.clone()));
        match_parts.push(format!("sec.sec_rowid IN ({sub})"));
        match_args.push(SqlValue::Text(fts_expr));
    }

    let mut cjk2_fts_parts: Vec<String> = Vec::new();
    for (ti, cn) in cjk_toks.iter().enumerate() {
        let rlen = cn.chars().count();
        let pat = format!("%{cn}%");
        let redundant_trigram = rlen >= 3
            && cjk_toks.iter().enumerate().any(|(oj, other)| {
                oj != ti
                    && other.chars().count() >= 3
                    && other.len() < cn.len()
                    && cn.contains(other.as_str())
            });
        if rlen >= 3 {
            if !redundant_trigram {
                let sub = format!(
                    "SELECT rowid FROM {idx}.idx_doc_sections_trigram WHERE content_text LIKE ? OR heading_path LIKE ?"
                );
                cand_parts.push(sub.clone());
                cand_args.push(SqlValue::Text(pat.clone()));
                cand_args.push(SqlValue::Text(pat.clone()));
                match_parts.push(format!("sec.sec_rowid IN ({sub})"));
                match_args.push(SqlValue::Text(pat.clone()));
                match_args.push(SqlValue::Text(pat.clone()));
            }
        } else if rlen == 2 && h.has_doc_cjk {
            cjk2_fts_parts.push(format!("\"{}\"", cn.replace('"', "\"\"")));
        } else {
            all_indexed = false;
            match_parts
                .push("(sec.content_text LIKE ? OR sec.heading_path LIKE ?)".to_string());
            match_args.push(SqlValue::Text(pat.clone()));
            match_args.push(SqlValue::Text(pat.clone()));
        }
        score_parts.push(
            "(CASE WHEN sec.content_text LIKE ? OR sec.heading_path LIKE ? THEN 2 ELSE 0 END)"
                .to_string(),
        );
        score_args.push(SqlValue::Text(pat.clone()));
        score_args.push(SqlValue::Text(pat));
    }

    if !cjk2_fts_parts.is_empty() {
        let cjk2_expr = cjk2_fts_parts.join(" OR ");
        let sub = format!(
            "SELECT rowid FROM {idx}.idx_doc_sections_cjk WHERE idx_doc_sections_cjk MATCH ?"
        );
        cand_parts.push(sub.clone());
        cand_args.push(SqlValue::Text(cjk2_expr.clone()));
        match_parts.push(format!("sec.sec_rowid IN ({sub})"));
        match_args.push(SqlValue::Text(cjk2_expr));
    }

    let q_pat = format!("%{query}%");
    if match_parts.is_empty() {
        all_indexed = false;
        match_parts.push("(sec.content_text LIKE ? OR sec.heading_path LIKE ?)".to_string());
        match_args.push(SqlValue::Text(q_pat.clone()));
        match_args.push(SqlValue::Text(q_pat.clone()));
        score_parts.push(
            "(CASE WHEN sec.content_text LIKE ? OR sec.heading_path LIKE ? THEN 2 ELSE 0 END)"
                .to_string(),
        );
        score_args.push(SqlValue::Text(q_pat.clone()));
        score_args.push(SqlValue::Text(q_pat.clone()));
    }
    score_parts.push(
        "(CASE WHEN sec.content_text LIKE ? OR sec.heading_path LIKE ? THEN 4 ELSE 0 END)"
            .to_string(),
    );
    score_args.push(SqlValue::Text(q_pat.clone()));
    score_args.push(SqlValue::Text(q_pat));

    let scope_preds = vec!["d.status='active'".to_string(), req.scope.doc_predicate("d.")];
    let (local, tie) = search_workspace_rank(&req.scope, "d.workspace_key");
    let (uri_col, mime_col, prov_col, kind_expr) = if h.has_doc_meta_cols {
        (
            "d.uri",
            "d.mime",
            "d.provider",
            "(CASE WHEN d.mime='application/pdf' THEN 'local_pdf' WHEN d.mime LIKE 'image/%' THEN 'local_image' WHEN d.mime='application/vnd.sqlite3' THEN 'ext_sqlite' ELSE 'wiki_md' END)",
        )
    } else {
        ("'' AS uri", "'text/markdown' AS mime", "'' AS provider", "'wiki_md'")
    };

    let sql_str: String;
    let mut args: Vec<SqlValue> = Vec::new();
    if all_indexed && !cand_parts.is_empty() {
        sql_str = format!(
            "WITH cand(rid) AS MATERIALIZED ({}) SELECT sec.section_uid,sec.doc_id,d.store_id,d.device_id,d.path,{uri_col},{mime_col},{prov_col},d.title,sec.heading_path,sec.start_line,sec.end_line,length(sec.content_text) AS byte_len,substr(sec.content_text,1,360) AS snippet,sec.content_sha256,d.updated_at,({}) AS match_score,{kind_expr} AS source_kind{local} FROM cand CROSS JOIN {idx}.idx_doc_sections sec ON sec.sec_rowid=cand.rid CROSS JOIN {idx}.idx_docs d ON d.doc_id=sec.doc_id WHERE {} ORDER BY match_score DESC,{tie}sec.index_seq DESC LIMIT ?",
            cand_parts.join(" UNION "),
            score_parts.join(" + "),
            scope_preds.join(" AND ")
        );
        args.extend(cand_args);
        args.extend(score_args);
        args.push(SqlValue::Integer((limit + 1) as i64));
    } else {
        let mut preds = scope_preds;
        preds.push(format!("({})", match_parts.join(" OR ")));
        sql_str = format!(
            "SELECT sec.section_uid,sec.doc_id,d.store_id,d.device_id,d.path,{uri_col},{mime_col},{prov_col},d.title,sec.heading_path,sec.start_line,sec.end_line,length(sec.content_text) AS byte_len,substr(sec.content_text,1,360) AS snippet,sec.content_sha256,d.updated_at,({}) AS match_score,{kind_expr} AS source_kind{local} FROM {idx}.idx_doc_sections sec JOIN {idx}.idx_docs d ON d.doc_id=sec.doc_id WHERE {} ORDER BY match_score DESC,{tie}sec.index_seq DESC LIMIT ?",
            score_parts.join(" + "),
            preds.join(" AND ")
        );
        args.extend(score_args);
        args.extend(match_args);
        args.push(SqlValue::Integer((limit + 1) as i64));
    }
    let (cols, rows, truncated) = scan_query_rows(&h.conn, &sql_str, &args, limit)?;
    Ok((Some(cols), Some(rows), truncated))
}

fn value_ref_to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
        ValueRef::Text(b) | ValueRef::Blob(b) => {
            Value::String(String::from_utf8_lossy(b).into_owned())
        }
    }
}

fn json_val_as_str(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => Some(v.to_string()),
    }
}

fn scan_query_rows(
    conn: &Connection,
    sql_str: &str,
    args: &[SqlValue],
    limit: usize,
) -> Result<(Vec<String>, Vec<Map<String, Value>>, bool), IndexError> {
    let mut stmt = conn.prepare_cached(sql_str)?;
    let cols: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut rows = stmt.query(params_from_iter(args.iter()))?;
    let mut out_rows: Vec<Map<String, Value>> = Vec::with_capacity(limit.min(32));
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        if out_rows.len() >= limit {
            truncated = true;
            break;
        }
        let mut row_map = Map::with_capacity(cols.len());
        for (i, col) in cols.iter().enumerate() {
            row_map.insert(col.clone(), value_ref_to_json(row.get_ref(i)?));
        }
        out_rows.push(row_map);
    }
    Ok((cols, out_rows, truncated))
}

fn scan_dedup_query_rows(
    conn: &Connection,
    sql_str: &str,
    args: &[SqlValue],
    limit: usize,
    strip_col: &str,
) -> Result<(Vec<String>, Vec<Map<String, Value>>, bool), IndexError> {
    let mut stmt = conn.prepare_cached(sql_str)?;
    let raw_cols: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let mut cols: Vec<String> = Vec::with_capacity(raw_cols.len());
    for c in &raw_cols {
        if !strip_col.is_empty() && c == strip_col {
            continue;
        }
        cols.push(c.clone());
    }
    let sha_key = if !strip_col.is_empty() {
        strip_col
    } else {
        "content_sha256"
    };
    let mut seen: HashSet<String> = HashSet::with_capacity(limit);
    let mut out_rows: Vec<Map<String, Value>> = Vec::with_capacity(limit.min(32));
    let mut truncated = false;
    let mut rows = stmt.query(params_from_iter(args.iter()))?;
    while let Some(row) = rows.next()? {
        let mut row_map = Map::with_capacity(cols.len());
        let mut role_val = String::new();
        let mut sha_val = String::new();
        for (i, col) in raw_cols.iter().enumerate() {
            let v = value_ref_to_json(row.get_ref(i)?);
            if col == "role" {
                role_val = json_val_as_str(&v).unwrap_or_else(|| "<nil>".to_string());
            }
            if col == sha_key {
                if let Some(s) = json_val_as_str(&v) {
                    sha_val = s.trim().to_string();
                }
            }
            if !strip_col.is_empty() && col == strip_col {
                continue;
            }
            row_map.insert(col.clone(), v);
        }
        if !sha_val.is_empty() && sha_val != "<nil>" {
            let dk = format!("{role_val}:{sha_val}");
            if !seen.insert(dk) {
                continue;
            }
        }
        if out_rows.len() >= limit {
            truncated = true;
            break;
        }
        out_rows.push(row_map);
    }
    Ok((cols, out_rows, truncated))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlLexKind {
    Ident,
    Str,
    Punct,
}

#[derive(Debug, Clone)]
struct SqlLexToken {
    text: String,
    raw: String,
    kind: SqlLexKind,
    quoted: bool,
    start: usize,
    end: usize,
}

fn is_forbidden_sql_keyword(up: &str) -> bool {
    matches!(
        up,
        "ATTACH"
            | "DETACH"
            | "PRAGMA"
            | "INSERT"
            | "UPDATE"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "CREATE"
            | "VACUUM"
            | "REINDEX"
            | "BEGIN"
            | "COMMIT"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "RELEASE"
            | "LOAD_EXTENSION"
            | "DBSTAT"
            | "SQLITE_DBSTAT"
            | "SQLITE_DBPAGE"
            | "SQLITE_STMT"
            | "SQLITE_BYTECODE"
            | "BYTECODE"
            | "TABLES_USED"
            | "SQLITE_MEMSTAT"
            | "SQLITE_TEMP_MASTER"
            | "SQLITE_TEMP_SCHEMA"
    )
}

pub fn validate_read_only_sql(raw: &str) -> Result<(), IndexError> {
    validate_and_lex_sql(raw, None).map(|_| ())
}

fn validate_and_lex_sql(
    raw: &str,
    extra_forbidden: Option<&HashSet<String>>,
) -> Result<Vec<SqlLexToken>, IndexError> {
    if raw.contains('\0') {
        return Err(IndexError::msg("sqlguard: NUL byte is forbidden"));
    }
    let mut toks = lex_sql_tokens_detailed(raw)?;
    if toks
        .last()
        .is_some_and(|t| t.kind == SqlLexKind::Punct && t.text == ";")
    {
        toks.pop();
    }
    if toks.is_empty() {
        return Err(IndexError::msg("sqlguard: empty SQL query"));
    }
    for tok in &toks {
        if tok.kind == SqlLexKind::Punct && tok.text == ";" {
            return Err(IndexError::msg(
                "sqlguard: multiple SQL statements are forbidden",
            ));
        }
    }
    if toks[0].kind != SqlLexKind::Ident
        || toks[0].quoted
        || (toks[0].text != "SELECT" && toks[0].text != "WITH")
    {
        return Err(IndexError::msg(format!(
            "sqlguard: only SELECT or WITH queries are allowed (got {})",
            toks[0].text
        )));
    }
    let mut cte_names: HashSet<String> = HashSet::new();
    for (i, tok) in toks.iter().enumerate() {
        if tok.kind != SqlLexKind::Ident {
            continue;
        }
        let prev_kw = if i > 0 && toks[i - 1].kind == SqlLexKind::Ident && !toks[i - 1].quoted {
            toks[i - 1].text.as_str()
        } else {
            ""
        };
        if (prev_kw == "WITH" || prev_kw == "RECURSIVE")
            && i + 1 < toks.len()
            && toks[i + 1].kind == SqlLexKind::Ident
            && !toks[i + 1].quoted
            && toks[i + 1].text == "AS"
        {
            cte_names.insert(tok.text.clone());
        }
        if tok.text.starts_with("PRAGMA_") {
            return Err(IndexError::msg(format!(
                "sqlguard: forbidden pragma table function {:?}",
                tok.text
            )));
        }
        if !tok.quoted && tok.text == "REPLACE" {
            if i + 1 < toks.len() && toks[i + 1].kind == SqlLexKind::Punct && toks[i + 1].text == "("
            {
                continue;
            }
            return Err(IndexError::msg(format!(
                "sqlguard: forbidden keyword {:?}",
                tok.text
            )));
        }
        if is_forbidden_sql_keyword(&tok.text) || tok.text.starts_with("IDX_") {
            return Err(IndexError::msg(format!(
                "sqlguard: forbidden keyword/table {:?}",
                tok.text
            )));
        }
        if let Some(extra) = extra_forbidden {
            if extra.contains(&tok.text) && !cte_names.contains(&tok.text) && prev_kw != "AS" {
                return Err(IndexError::msg(format!(
                    "sqlguard: forbidden object {:?}",
                    tok.text
                )));
            }
        }
    }
    Ok(toks)
}

fn scan_quoted_sql(s: &str, start_idx: usize, quote: u8) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut buf: Vec<u8> = Vec::new();
    let mut i = start_idx + 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if i + 1 < bytes.len() && bytes[i + 1] == quote {
                buf.push(quote);
                i += 2;
                continue;
            }
            let val = String::from_utf8(buf)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            return Some((val, i + 1));
        }
        buf.push(bytes[i]);
        i += 1;
    }
    None
}

fn is_ascii_sql_ident(c: u8, allow_digit: bool) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || (allow_digit && c.is_ascii_digit())
}

fn lex_sql_tokens_detailed(s: &str) -> Result<Vec<SqlLexToken>, IndexError> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out: Vec<SqlLexToken> = Vec::new();
    let mut i = 0usize;
    while i < n {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let Some(end) = s[i + 2..].find("*/") else {
                return Err(IndexError::msg("sqlguard: unterminated block comment"));
            };
            i += end + 4;
        } else if c == b'\'' || c == b'"' || c == b'`' {
            let start = i;
            let Some((val, next)) = scan_quoted_sql(s, i, c) else {
                return Err(IndexError::msg("sqlguard: unterminated quoted token"));
            };
            if c == b'\'' {
                out.push(SqlLexToken {
                    text: "STR".to_string(),
                    raw: val,
                    kind: SqlLexKind::Str,
                    quoted: true,
                    start,
                    end: next,
                });
            } else {
                out.push(SqlLexToken {
                    text: val.to_uppercase(),
                    raw: String::new(),
                    kind: SqlLexKind::Ident,
                    quoted: true,
                    start,
                    end: next,
                });
            }
            i = next;
        } else if c == b'[' {
            let start = i;
            let Some(end) = s[i + 1..].find(']') else {
                return Err(IndexError::msg("sqlguard: unterminated bracket identifier"));
            };
            let inner = &s[i + 1..i + 1 + end];
            let next = i + end + 2;
            out.push(SqlLexToken {
                text: inner.to_uppercase(),
                raw: String::new(),
                kind: SqlLexKind::Ident,
                quoted: true,
                start,
                end: next,
            });
            i = next;
        } else if matches!(c, b';' | b'(' | b')' | b'.' | b',') {
            out.push(SqlLexToken {
                text: (c as char).to_string(),
                raw: String::new(),
                kind: SqlLexKind::Punct,
                quoted: false,
                start: i,
                end: i + 1,
            });
            i += 1;
        } else if is_ascii_sql_ident(c, false) {
            let start = i;
            i += 1;
            while i < n && is_ascii_sql_ident(bytes[i], true) {
                i += 1;
            }
            out.push(SqlLexToken {
                text: s[start..i].to_uppercase(),
                raw: String::new(),
                kind: SqlLexKind::Ident,
                quoted: false,
                start,
                end: i,
            });
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn is_fts_clause_stop_kw(up: &str) -> bool {
    matches!(
        up,
        "WHERE"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "RIGHT"
            | "FULL"
            | "CROSS"
            | "NATURAL"
            | "OUTER"
            | "ON"
            | "USING"
            | "GROUP"
            | "ORDER"
            | "LIMIT"
            | "HAVING"
            | "WINDOW"
            | "OFFSET"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "SET"
    )
}

fn is_fts_post_where_kw(up: &str) -> bool {
    matches!(
        up,
        "GROUP" | "ORDER" | "LIMIT" | "HAVING" | "WINDOW" | "OFFSET"
    )
}

#[derive(Debug, Clone)]
struct SqlTextEdit {
    start: usize,
    end: usize,
    repl: String,
}

fn rewrite_scoped_messages_fts(
    raw_sql: &str,
    idx_alias: &str,
    toks: &[SqlLexToken],
    scope: &Scope,
    has_origin: bool,
    has_turn: bool,
) -> Option<String> {
    if toks.is_empty() {
        return None;
    }
    let mut depths = Vec::with_capacity(toks.len());
    let mut d: isize = 0;
    for t in toks {
        if t.kind == SqlLexKind::Punct && t.text == ")" {
            d -= 1;
            if d < 0 {
                return None;
            }
        }
        depths.push(d);
        if t.kind == SqlLexKind::Punct && t.text == "(" {
            d += 1;
        }
    }
    if d != 0 {
        return None;
    }

    struct FtsBlock {
        sel_idx: usize,
        end_idx: usize,
        depth: isize,
        from_tok_idx: usize,
        alias: String,
        where_idx: Option<usize>,
        post_where_idx: Option<usize>,
    }

    let find_block_end = |sel_idx: usize, depth: isize| -> usize {
        for (j, &dj) in depths.iter().enumerate().skip(sel_idx + 1) {
            if dj < depth {
                return j;
            }
        }
        toks.len()
    };

    let mut blocks: Vec<FtsBlock> = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if t.kind != SqlLexKind::Ident || t.quoted || t.text != "SELECT" {
            continue;
        }
        let bd = depths[i];
        let end_idx = find_block_end(i, bd);
        let mut from_tok_idx = 0usize;
        let mut fts_decl_count = 0usize;
        let mut alias = String::new();
        let mut where_idx: Option<usize> = None;
        let mut post_where_idx: Option<usize> = None;
        let mut has_compound = false;
        let mut has_match = false;

        for j in (i + 1)..end_idx {
            if toks[j].kind == SqlLexKind::Ident && !toks[j].quoted && toks[j].text == "MATCH" {
                has_match = true;
            }
            if depths[j] != bd {
                continue;
            }
            let tj = &toks[j];
            if tj.kind == SqlLexKind::Ident && !tj.quoted {
                if matches!(tj.text.as_str(), "UNION" | "INTERSECT" | "EXCEPT") {
                    has_compound = true;
                }
                if tj.text == "WHERE" && where_idx.is_none() {
                    where_idx = Some(j);
                } else if is_fts_post_where_kw(&tj.text) && post_where_idx.is_none() {
                    post_where_idx = Some(j);
                }
                if (tj.text == "FROM" || tj.text == "JOIN")
                    && j + 1 < end_idx
                    && depths[j + 1] == bd
                    && toks[j + 1].kind == SqlLexKind::Ident
                    && toks[j + 1].text == "MESSAGES_FTS"
                {
                    fts_decl_count += 1;
                    from_tok_idx = j + 1;
                    let mut k = j + 2;
                    if k < end_idx
                        && depths[k] == bd
                        && toks[k].kind == SqlLexKind::Ident
                        && !toks[k].quoted
                        && toks[k].text == "AS"
                    {
                        k += 1;
                    }
                    if k < end_idx
                        && depths[k] == bd
                        && toks[k].kind == SqlLexKind::Ident
                        && (toks[k].quoted || !is_fts_clause_stop_kw(&toks[k].text))
                    {
                        alias = raw_sql[toks[k].start..toks[k].end].to_string();
                    }
                }
            }
        }
        if fts_decl_count == 0 {
            continue;
        }
        if fts_decl_count > 1 || has_compound || !has_match {
            return None;
        }
        blocks.push(FtsBlock {
            sel_idx: i,
            end_idx,
            depth: bd,
            from_tok_idx,
            alias,
            where_idx,
            post_where_idx,
        });
    }
    if blocks.is_empty() {
        return None;
    }

    let mut covered_tok = vec![false; toks.len()];
    let scope_pred = scope_where_sql(scope, "_sc_s.", has_origin);
    let turn_pred = turn_where_sql(scope, "_sc_m.", has_turn);
    let mut edits: Vec<SqlTextEdit> = Vec::new();

    for b in &blocks {
        let ref_name = if !b.alias.is_empty() {
            b.alias.as_str()
        } else {
            "idx_messages_fts"
        };
        let scope_check = format!(
            "EXISTS (SELECT 1 FROM {idx_alias}.idx_messages _sc_m JOIN {idx_alias}.idx_sessions _sc_s ON _sc_s.session_uid=_sc_m.session_uid WHERE _sc_m.msg_rowid={ref_name}.rowid AND {scope_pred} AND {turn_pred})"
        );

        edits.push(SqlTextEdit {
            start: toks[b.from_tok_idx].start,
            end: toks[b.from_tok_idx].end,
            repl: format!("{idx_alias}.idx_messages_fts"),
        });
        covered_tok[b.from_tok_idx] = true;

        if b.from_tok_idx > b.sel_idx
            && toks[b.from_tok_idx - 1].kind == SqlLexKind::Ident
            && !toks[b.from_tok_idx - 1].quoted
            && toks[b.from_tok_idx - 1].text == "FROM"
        {
            let join_end = b.where_idx.or(b.post_where_idx).unwrap_or(b.end_idx);
            for j in (b.from_tok_idx + 1)..join_end {
                if depths[j] != b.depth {
                    continue;
                }
                let tj = &toks[j];
                if tj.kind != SqlLexKind::Ident || tj.quoted || tj.text != "JOIN" {
                    continue;
                }
                let prev_kw = if j > b.from_tok_idx
                    && depths[j - 1] == b.depth
                    && toks[j - 1].kind == SqlLexKind::Ident
                    && !toks[j - 1].quoted
                {
                    toks[j - 1].text.as_str()
                } else {
                    ""
                };
                match prev_kw {
                    "LEFT" | "RIGHT" | "FULL" | "OUTER" | "CROSS" | "NATURAL" => {}
                    "INNER" => edits.push(SqlTextEdit {
                        start: toks[j - 1].start,
                        end: toks[j - 1].end,
                        repl: "CROSS".to_string(),
                    }),
                    _ => edits.push(SqlTextEdit {
                        start: tj.start,
                        end: tj.end,
                        repl: "CROSS JOIN".to_string(),
                    }),
                }
            }
        }

        let mut skip_sub_depth: Option<isize> = None;
        for j in (b.sel_idx + 1)..b.end_idx {
            if let Some(sd) = skip_sub_depth {
                if depths[j] < sd {
                    skip_sub_depth = None;
                } else {
                    continue;
                }
            }
            let tj = &toks[j];
            if depths[j] > b.depth
                && tj.kind == SqlLexKind::Ident
                && !tj.quoted
                && tj.text == "SELECT"
            {
                skip_sub_depth = Some(depths[j]);
                continue;
            }
            if j == b.from_tok_idx {
                continue;
            }
            if tj.kind != SqlLexKind::Ident || tj.text != "MESSAGES_FTS" {
                continue;
            }
            covered_tok[j] = true;
            if j >= b.sel_idx + 3
                && j + 1 < b.end_idx
                && toks[j - 2].kind == SqlLexKind::Ident
                && !toks[j - 2].quoted
                && toks[j - 2].text == "BM25"
                && toks[j - 1].kind == SqlLexKind::Punct
                && toks[j - 1].text == "("
                && toks[j + 1].kind == SqlLexKind::Punct
                && toks[j + 1].text == ")"
            {
                edits.push(SqlTextEdit {
                    start: toks[j - 2].start,
                    end: toks[j + 1].end,
                    repl: format!("{ref_name}.rank"),
                });
                continue;
            }
            let is_dot = j + 1 < b.end_idx
                && toks[j + 1].kind == SqlLexKind::Punct
                && toks[j + 1].text == ".";
            let is_match = j + 1 < b.end_idx
                && toks[j + 1].kind == SqlLexKind::Ident
                && !toks[j + 1].quoted
                && toks[j + 1].text == "MATCH";
            let repl = if is_dot && !b.alias.is_empty() {
                b.alias.clone()
            } else if is_match && !b.alias.is_empty() {
                format!("{}.idx_messages_fts", b.alias)
            } else {
                "idx_messages_fts".to_string()
            };
            edits.push(SqlTextEdit {
                start: tj.start,
                end: tj.end,
                repl,
            });
        }

        let clause_end_pos = if let Some(pwi) = b.post_where_idx {
            toks[pwi].start
        } else if b.end_idx < toks.len() {
            toks[b.end_idx].start
        } else if toks[toks.len() - 1].end < raw_sql.len() {
            toks[toks.len() - 1].end
        } else {
            raw_sql.len()
        };

        if let Some(wi) = b.where_idx {
            let where_expr_start = toks[wi].end;
            if where_expr_start >= clause_end_pos {
                return None;
            }
            edits.push(SqlTextEdit {
                start: where_expr_start,
                end: where_expr_start,
                repl: " (".to_string(),
            });
            edits.push(SqlTextEdit {
                start: clause_end_pos,
                end: clause_end_pos,
                repl: format!(") AND {scope_check} "),
            });
        } else {
            edits.push(SqlTextEdit {
                start: clause_end_pos,
                end: clause_end_pos,
                repl: format!(" WHERE {scope_check} "),
            });
        }
    }

    for (i, t) in toks.iter().enumerate() {
        if t.kind == SqlLexKind::Ident && t.text == "MESSAGES_FTS" && !covered_tok[i] {
            return None;
        }
    }

    edits.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| b.end.cmp(&a.end)));

    let mut prev_start = raw_sql.len();
    for e in &edits {
        if e.start > e.end || e.end > prev_start {
            return None;
        }
        prev_start = e.start;
    }

    let mut buf = raw_sql.to_string();
    for e in edits {
        buf.replace_range(e.start..e.end, &e.repl);
    }
    Some(buf)
}

pub(crate) fn sql_in_list(vals: &[String]) -> String {
    vals.iter()
        .map(|v| format!("'{}'", v.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn scope_where_sql(scope: &Scope, alias: &str, has_origin: bool) -> String {
    scope_where_sql_opt(scope, alias, has_origin, false)
}

pub(crate) fn scope_where_sql_opt(
    scope: &Scope,
    alias: &str,
    has_origin: bool,
    origin_not_null: bool,
) -> String {
    let mut preds: Vec<String> = Vec::new();
    if scope.workspaces.is_some() || (!scope.all && !scope.cwd.is_empty()) {
        preds.push(scope.workspace_predicate(&format!("{alias}cwd")));
    } else if !scope.all && !scope.session_uids.is_empty() {
        preds.push(format!(
            "{alias}session_uid IN ({})",
            sql_in_list(&scope.session_uids)
        ));
    }
    if !scope.include_automated {
        if has_origin {
            if origin_not_null {
                preds.push(format!(
                    "{alias}origin_kind IN ('human','acp_worker') AND COALESCE({alias}parent_relation,'')<>'subagent'"
                ));
            } else {
                preds.push(format!(
                    "COALESCE({alias}origin_kind,'human') IN ('human','acp_worker') AND COALESCE({alias}parent_relation,'')<>'subagent'"
                ));
            }
        } else {
            preds.push(format!("COALESCE({alias}parent_relation,'')<>'subagent'"));
        }
    }
    if preds.is_empty() {
        "1=1".to_string()
    } else {
        preds.join(" AND ")
    }
}

fn turn_where_sql(scope: &Scope, alias: &str, has_turn: bool) -> String {
    turn_where_sql_opt(scope, alias, has_turn, false)
}

fn turn_where_sql_opt(
    scope: &Scope,
    alias: &str,
    has_turn: bool,
    turn_not_null: bool,
) -> String {
    if scope.include_automated || !has_turn {
        return "1=1".to_string();
    }
    if turn_not_null {
        format!("{alias}turn_kind IN ('human','invoke','worker_reply')")
    } else {
        format!("COALESCE({alias}turn_kind,'human') IN ('human','invoke','worker_reply')")
    }
}

pub(crate) fn inspect_table_columns(
    conn: &Connection,
    schema_prefix: &str,
    table: &str,
) -> HashMap<String, bool> {
    let q = if schema_prefix.is_empty() {
        format!("PRAGMA table_info({table})")
    } else {
        format!("PRAGMA {schema_prefix}.table_info({table})")
    };
    let mut out = HashMap::new();
    let Ok(mut stmt) = conn.prepare(&q) else {
        return out;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return out;
    };
    while let Ok(Some(row)) = rows.next() {
        if let Ok(name) = row.get::<_, String>(1) {
            let notnull = row.get::<_, i32>(3).unwrap_or(0) != 0;
            out.insert(name, notnull);
        }
    }
    out
}

pub(crate) fn query_scope_watermark_and_count(
    conn: &Connection,
    schema_prefix: &str,
    scope_key: &str,
    gen: &str,
    scope: &Scope,
    has_origin: bool,
    has_docs: bool,
) -> Result<(Watermark, i64), IndexError> {
    query_scope_watermark_and_count_fast(
        conn,
        schema_prefix,
        scope_key,
        gen,
        scope,
        has_origin,
        false,
        has_docs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn query_scope_watermark_and_count_fast(
    conn: &Connection,
    schema_prefix: &str,
    scope_key: &str,
    gen: &str,
    scope: &Scope,
    has_origin: bool,
    origin_not_null: bool,
    has_docs: bool,
    known_doc_version: Option<String>,
) -> Result<(Watermark, i64), IndexError> {
    let mut wm = Watermark {
        scope_key: scope_key.to_string(),
        index_generation: gen.to_string(),
        ..Default::default()
    };
    if !scope.history() && scope.cwd.is_empty() && scope.session_uids.is_empty() {
        return Ok((wm, 0));
    }
    let prefix = if schema_prefix.is_empty() {
        String::new()
    } else {
        format!("{schema_prefix}.")
    };
    let sess_pred = scope_where_sql_opt(scope, "", has_origin, origin_not_null);
    if let Some(doc_ver) = known_doc_version {
        let q = format!(
            "SELECT COALESCE(MAX(last_index_seq),0), COALESCE(MAX(retracted_seq),0), COALESCE(SUM(message_count),0) FROM {prefix}idx_sessions WHERE {sess_pred}"
        );
        let mut st = conn.prepare_cached(&q)?;
        let msg_count = st.query_row([], |r| {
            wm.max_last_index_seq = r.get(0)?;
            wm.max_retracted_seq = r.get(1)?;
            let cnt: i64 = r.get(2)?;
            Ok(cnt)
        })?;
        wm.document_version = doc_ver;
        return Ok((wm, msg_count));
    }
    let version = if has_docs {
        format!(
            "(SELECT CASE WHEN COUNT(*)=0 THEN '' ELSE MAX(index_seq)||':'||COUNT(*) END FROM {prefix}idx_docs WHERE status='active' AND {})",
            scope.doc_predicate("")
        )
    } else {
        "''".to_string()
    };
    let q = format!(
        "SELECT COALESCE(MAX(last_index_seq),0), COALESCE(MAX(retracted_seq),0), COALESCE(SUM(message_count),0), {version} FROM {prefix}idx_sessions WHERE {sess_pred}"
    );
    let mut st = conn.prepare_cached(&q)?;
    let msg_count = st.query_row([], |r| {
        wm.max_last_index_seq = r.get(0)?;
        wm.max_retracted_seq = r.get(1)?;
        let cnt: i64 = r.get(2)?;
        wm.document_version = r.get::<_, Option<String>>(3)?.unwrap_or_default();
        Ok(cnt)
    })?;
    Ok((wm, msg_count))
}

pub(crate) fn db_schema_has_table(conn: &Connection, schema_prefix: &str, table: &str) -> bool {
    let q = if schema_prefix.is_empty() {
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1".to_string()
    } else {
        format!(
            "SELECT COUNT(*) FROM {schema_prefix}.sqlite_master WHERE type='table' AND name=?1"
        )
    };
    conn.query_row(&q, params![table], |r| r.get::<_, i64>(0))
        .map(|cnt| cnt > 0)
        .unwrap_or(false)
}

fn is_ascii_identifier(s: &str) -> bool {
    if s.len() < 3 {
        return false;
    }
    s.chars()
        .all(|r| r.is_ascii_lowercase() || r.is_ascii_digit() || r == '-')
}

fn split_search_tokens(q: &str) -> (Vec<String>, Vec<String>) {
    let mut seen_en: HashSet<String> = HashSet::new();
    let mut seen_cjk: HashSet<String> = HashSet::new();
    let mut en_tokens: Vec<String> = Vec::new();
    let mut cjk_tokens: Vec<String> = Vec::new();
    let mut cur_en: Vec<char> = Vec::new();
    let mut cur_cjk: Vec<char> = Vec::new();

    let add = |seen: &mut HashSet<String>, dst: &mut Vec<String>, tok: String| {
        if tok.chars().count() >= 2 && dst.len() < 8 && seen.insert(tok.clone()) {
            dst.push(tok);
        }
    };

    let flush = |cur_en: &mut Vec<char>,
                 cur_cjk: &mut Vec<char>,
                 seen_en: &mut HashSet<String>,
                 en_tokens: &mut Vec<String>,
                 seen_cjk: &mut HashSet<String>,
                 cjk_tokens: &mut Vec<String>| {
        if cur_en.len() >= 2 {
            let s: String = cur_en.iter().collect();
            add(seen_en, en_tokens, s.to_lowercase());
        }
        cur_en.clear();

        let n = cur_cjk.len();
        if (2..=3).contains(&n) {
            add(seen_cjk, cjk_tokens, cur_cjk.iter().collect());
        } else if n == 4 {
            add(seen_cjk, cjk_tokens, cur_cjk.iter().collect());
            add(seen_cjk, cjk_tokens, cur_cjk[..3].iter().collect());
            add(seen_cjk, cjk_tokens, cur_cjk[1..].iter().collect());
        } else if n > 4 {
            let mut i = 0usize;
            while i < n {
                let end = (i + 3).min(n);
                add(seen_cjk, cjk_tokens, cur_cjk[i..end].iter().collect());
                if end == n {
                    break;
                }
                i += 2;
            }
        }
        cur_cjk.clear();
    };

    for r in q.chars() {
        if is_han(r) {
            if !cur_en.is_empty() {
                flush(
                    &mut cur_en,
                    &mut cur_cjk,
                    &mut seen_en,
                    &mut en_tokens,
                    &mut seen_cjk,
                    &mut cjk_tokens,
                );
            }
            cur_cjk.push(r);
        } else if r.is_ascii_alphanumeric() || r == '_' || r == '-' {
            if !cur_cjk.is_empty() {
                flush(
                    &mut cur_en,
                    &mut cur_cjk,
                    &mut seen_en,
                    &mut en_tokens,
                    &mut seen_cjk,
                    &mut cjk_tokens,
                );
            }
            cur_en.push(r);
        } else {
            flush(
                &mut cur_en,
                &mut cur_cjk,
                &mut seen_en,
                &mut en_tokens,
                &mut seen_cjk,
                &mut cjk_tokens,
            );
        }
    }
    flush(
        &mut cur_en,
        &mut cur_cjk,
        &mut seen_en,
        &mut en_tokens,
        &mut seen_cjk,
        &mut cjk_tokens,
    );
    (en_tokens, cjk_tokens)
}

fn split_search_cjk_fallback_bigrams(q: &str) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<char> = Vec::new();

    let flush = |cur: &mut Vec<char>, seen: &mut HashSet<String>, out: &mut Vec<String>| {
        let mut i = 0usize;
        while cur.len() >= 4 && i + 2 <= cur.len() && out.len() < 6 {
            let tok: String = cur[i..i + 2].iter().collect();
            if seen.insert(tok.clone()) {
                out.push(tok);
            }
            i += 2;
        }
        cur.clear();
    };

    for r in q.chars() {
        if is_han(r) {
            cur.push(r);
        } else {
            flush(&mut cur, &mut seen, &mut out);
        }
    }
    flush(&mut cur, &mut seen, &mut out);
    out
}

pub fn create_empty_horizon_tables(conn: &Connection) -> Result<(), IndexError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS hz_records (record_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source_id TEXT NOT NULL, locator TEXT NOT NULL, content_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL, rev INTEGER NOT NULL DEFAULT 1, consolidated INTEGER NOT NULL DEFAULT 0); \
         CREATE TABLE IF NOT EXISTS hz_chunks (chunk_id TEXT PRIMARY KEY, record_id TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL, content_preview TEXT NOT NULL); \
         CREATE TABLE IF NOT EXISTS hz_threads (thread_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL); \
         CREATE TABLE IF NOT EXISTS hz_events (event_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, event_date TEXT NOT NULL, summary TEXT NOT NULL); \
         CREATE TABLE IF NOT EXISTS hz_facts (fact_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL, supersedes_fact_id TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL); \
         CREATE TABLE IF NOT EXISTS hz_directives (directive_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL DEFAULT '', thread_id TEXT NOT NULL DEFAULT '', text TEXT NOT NULL, date TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT ''); \
         CREATE TABLE IF NOT EXISTS hz_evidence (target_kind TEXT NOT NULL, target_id TEXT NOT NULL, chunk_id TEXT NOT NULL);",
    )?;
    Ok(())
}

fn file_stat_sig(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Ok(fi) = fs::metadata(path) else {
        return String::new();
    };
    let mut sig = format!("{}:{}", fi.len(), metadata_mtime_ns(&fi));
    for suf in ["-wal", "-shm"] {
        if let Ok(si) = fs::metadata(format!("{path}{suf}")) {
            sig.push_str(&format!(":{}:{}", si.len(), metadata_mtime_ns(&si)));
        }
    }
    sig
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{FileBatch, FileCheckpoint, MessageInput, SessionInput, Store};
    use crate::v3_unified::{derive_workspace_key, DocumentInput, IngestBatch, RouteStore};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "mnemon-sqlguard-test-{prefix}-{}-{id}-{}",
                std::process::id(),
                random_hex(4)
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.path.join(rel)
        }

        fn join_str(&self, rel: &str) -> String {
            self.path.join(rel).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_sql_lexical_gate_and_replace_function() {
        // Allowed read-only queries
        for ok_sql in [
            "SELECT 1;",
            "SELECT REPLACE(dialogue_text, 'a', 'b') AS txt FROM messages LIMIT 5",
            "SELECT [col--name], 'DELETE FROM idx_messages; PRAGMA x' FROM messages LIMIT 1",
            "WITH recent AS (SELECT message_uid FROM messages LIMIT 5) SELECT * FROM recent",
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 3) SELECT x FROM cnt",
        ] {
            assert!(
                validate_read_only_sql(ok_sql).is_ok(),
                "expected allowed SQL: {ok_sql}"
            );
        }

        // Rejected SQL queries
        for bad_sql in [
            "",
            "   -- only comment\n /* block */ ; ",
            "SELECT 1\0",
            "SELECT /* unterminated",
            "SELECT 'unterminated",
            "SELECT \"unterminated",
            "SELECT `unterminated",
            "SELECT [unterminated",
            "\"SELECT\" 1",
            "SELECT 1; SELECT 2",
            "SELECT [x--]; DROP TABLE messages",
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
            "DETACH DATABASE ext_db",
            "PRAGMA table_info(messages)",
            "SELECT * FROM pragma_table_info('messages')",
            "SELECT * FROM main.pragma_database_list",
            "REPLACE INTO messages(message_uid) VALUES ('x')",
            "INSERT INTO messages(message_uid) VALUES ('x')",
            "UPDATE sessions SET title='hacked'",
            "DELETE FROM messages",
            "DROP TABLE sessions",
            "ALTER TABLE sessions ADD COLUMN x INT",
            "CREATE TEMP TABLE evil(x INT)",
            "VACUUM",
            "REINDEX",
            "BEGIN TRANSACTION",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT sp1",
            "RELEASE sp1",
            "SELECT load_extension('evil.so')",
            "SELECT * FROM sqlite_temp_master",
            "SELECT * FROM sqlite_temp_schema",
            "SELECT * FROM dbstat",
            "SELECT * FROM idx_messages",
            "SELECT * FROM \"idx_sessions\"",
            "SELECT * FROM [idx_files]",
        ] {
            assert!(
                validate_read_only_sql(bad_sql).is_err(),
                "expected SQL rejected: {bad_sql:?}"
            );
        }

        // Extra forbidden objects respect CTE names and AS column aliases
        let mut extra = HashSet::new();
        extra.insert("_I_ABCD".to_string());
        extra.insert("SECRET_TBL".to_string());
        assert!(validate_and_lex_sql("SELECT * FROM _i_abcd.sessions", Some(&extra)).is_err());
        assert!(validate_and_lex_sql("SELECT * FROM secret_tbl", Some(&extra)).is_err());
        assert!(
            validate_and_lex_sql("SELECT 1 AS secret_tbl", Some(&extra)).is_ok(),
            "AS alias should be permitted"
        );
        assert!(
            validate_and_lex_sql(
                "WITH secret_tbl AS (SELECT 1 AS x) SELECT x FROM secret_tbl",
                Some(&extra)
            )
            .is_ok(),
            "CTE shadowing extra_forbidden name should be permitted"
        );
    }

    #[test]
    fn test_canonical_cwd_and_variants_symlinks() {
        assert_eq!(canonical_cwd("/"), "/");
        assert!(cwd_variants("/").is_empty());
        assert_eq!(canonical_cwd("   "), "");

        let v1 = cwd_variants("/private/var/folders/ab/proj");
        assert!(v1.contains(&"/private/var/folders/ab/proj".to_string()));
        assert!(v1.contains(&"/var/folders/ab/proj".to_string()));

        let v2 = cwd_variants("/var/folders/ab/proj");
        assert!(v2.contains(&"/var/folders/ab/proj".to_string()));
        assert!(v2.contains(&"/private/var/folders/ab/proj".to_string()));

        let v3 = cwd_variants("/private/tmp/demo");
        assert!(v3.contains(&"/private/tmp/demo".to_string()));
        assert!(v3.contains(&"/tmp/demo".to_string()));

        #[cfg(unix)]
        {
            let tmp = TempDirGuard::new("symlink");
            let real_ws = tmp.join("real-proj");
            fs::create_dir_all(&real_ws).unwrap();
            let alias_ws = tmp.join("alias-proj");
            std::os::unix::fs::symlink(&real_ws, &alias_ws).unwrap();

            let real_canon = canonical_cwd(&real_ws.to_string_lossy());
            let alias_canon = canonical_cwd(&alias_ws.to_string_lossy());
            assert_eq!(alias_canon, real_canon);

            // Non-existent leaf under symlinked parent resolves parent symlink
            let non_existent_leaf = alias_ws.join("future-sub/leaf");
            let expected_leaf = PathBuf::from(&real_canon).join("future-sub/leaf");
            assert_eq!(
                canonical_cwd(&non_existent_leaf.to_string_lossy()),
                expected_leaf.to_string_lossy()
            );

            let vars = cwd_variants(&alias_ws.to_string_lossy());
            assert!(vars.contains(&real_canon));
        }
    }

    #[test]
    fn test_fts_query_rewriter_unit_and_large_scope_e2e() {
        let scope = Scope {
            cwd: "/private/tmp/ws-alpha".to_string(),
            ..Default::default()
        };
        let sql = "SELECT m.message_uid, bm25(messages_fts) AS score FROM messages_fts f INNER JOIN messages m ON m.msg_rowid = f.rowid WHERE messages_fts MATCH 'canary' ORDER BY bm25(messages_fts) LIMIT 5;";
        let toks = validate_and_lex_sql(sql, None).unwrap();
        let rewritten =
            rewrite_scoped_messages_fts(sql, "_i_1234", &toks, &scope, true, true).unwrap();
        assert!(rewritten.contains("FROM _i_1234.idx_messages_fts f CROSS JOIN messages m"));
        assert!(rewritten.contains("f.rank AS score"));
        assert!(rewritten.contains("f.idx_messages_fts MATCH 'canary'"));
        assert!(rewritten.contains("EXISTS (SELECT 1 FROM _i_1234.idx_messages _sc_m"));
        assert!(rewritten.ends_with("ORDER BY f.rank LIMIT 5;"));

        // Compound UNION query on messages_fts falls back to None (temp.messages_fts path)
        let union_sql = "SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'a' UNION SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'b'";
        let union_toks = validate_and_lex_sql(union_sql, None).unwrap();
        assert!(
            rewrite_scoped_messages_fts(union_sql, "_i_1234", &union_toks, &scope, true, true)
                .is_none()
        );

        // E2E test with >300 messages so Guard::query exercises the rewriter against real SQLite FTS5
        let tmp = TempDirGuard::new("fts-large");
        let db_path = tmp.join_str("index.db");
        let ws_a = tmp.join_str("ws-a");
        let ws_b = tmp.join_str("ws-b");
        let store = Store::open(&db_path).unwrap();

        let mut msgs_a = Vec::with_capacity(310);
        for idx in 1..=305 {
            msgs_a.push(MessageInput {
                message_uid: format!("ma-{idx}"),
                native_msg_id: format!("{idx}"),
                role: "user".to_string(),
                ordinal: idx,
                created_at: "2026-12-01T10:00:00Z".to_string(),
                dialogue_text: if idx == 305 {
                    "alpha needle_token deployment confirmed".to_string()
                } else {
                    format!("routine filler conversation line number {idx}")
                },
                ..Default::default()
            });
        }
        store
            .commit_file_batch(FileBatch {
                file: FileCheckpoint {
                    agent: "codex".to_string(),
                    path: tmp.join_str("a.jsonl"),
                    format_kind: "jsonl".to_string(),
                    ..Default::default()
                },
                sessions: vec![
                    SessionInput {
                        session_uid: "sess-a".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "a".to_string(),
                        cwd: ws_a.clone(),
                        messages: msgs_a,
                        ..Default::default()
                    },
                    SessionInput {
                        session_uid: "sess-b".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "b".to_string(),
                        cwd: ws_b,
                        messages: vec![MessageInput {
                            message_uid: "mb-secret".to_string(),
                            native_msg_id: "1".to_string(),
                            role: "user".to_string(),
                            ordinal: 1,
                            dialogue_text: "SECRET needle_token from workspace B".to_string(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ],
                full_session_scan: true,
            })
            .unwrap();

        let guard = Guard::new(&db_path, "");
        let res = guard
            .query(QueryRequest {
                sql: "SELECT m.message_uid, bm25(messages_fts) AS r FROM messages_fts f JOIN messages m ON m.msg_rowid = f.rowid WHERE messages_fts MATCH 'needle_token' ORDER BY bm25(messages_fts) LIMIT 10".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.row_count, 1);
        let rows = res.rows.unwrap();
        assert_eq!(rows[0]["message_uid"], json!("ma-305"));

        // Compound UNION query on >300 messages exercises temp.messages_fts fallback cleanly
        let res_union = guard
            .query(QueryRequest {
                sql: "SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'needle_token' UNION SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'nonexistent_xyz'".to_string(),
                scope: Scope {
                    cwd: ws_a,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res_union.row_count, 1);
        guard.close().unwrap();
    }

    #[test]
    fn test_workspace_isolation_horizon_views_and_duplicate_evidence() {
        let tmp = TempDirGuard::new("ws-hz");
        let db_path = tmp.join_str("index.db");
        let hz_path = tmp.join_str("horizon.db");
        let ws_a = tmp.join_str("org-alpha/same-name");
        let ws_b = tmp.join_str("org-beta/same-name");

        let store = Store::open(&db_path).unwrap();
        let dup_text =
            "Repeated long canonical architectural specification across two sessions in workspace A.";
        store
            .commit_ingest(IngestBatch {
                device_id: "desk".to_string(),
                store_id: "local".to_string(),
                sessions: vec![
                    SessionInput {
                        session_uid: "sa-1".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "sa-1".to_string(),
                        cwd: ws_a.clone(),
                        messages: vec![
                            MessageInput {
                                message_uid: "ma-dup-orig".to_string(),
                                native_msg_id: "1".to_string(),
                                ordinal: 1,
                                role: "user".to_string(),
                                created_at: "2026-12-01T10:00:00Z".to_string(),
                                dialogue_text: dup_text.to_string(),
                                ..Default::default()
                            },
                            MessageInput {
                                message_uid: "ma-auto".to_string(),
                                native_msg_id: "2".to_string(),
                                ordinal: 2,
                                role: "user".to_string(),
                                turn_kind: "automated".to_string(),
                                created_at: "2026-12-01T10:01:00Z".to_string(),
                                dialogue_text: "<heartbeat>ping</heartbeat>".to_string(),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    },
                    SessionInput {
                        session_uid: "sa-2".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "sa-2".to_string(),
                        cwd: ws_a.clone(),
                        messages: vec![MessageInput {
                            message_uid: "ma-dup-latest".to_string(),
                            native_msg_id: "1".to_string(),
                            ordinal: 1,
                            role: "user".to_string(),
                            created_at: "2026-12-01T11:00:00Z".to_string(),
                            dialogue_text: dup_text.to_string(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    SessionInput {
                        session_uid: "sb-1".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "sb-1".to_string(),
                        cwd: ws_b.clone(),
                        messages: vec![MessageInput {
                            message_uid: "mb-1".to_string(),
                            native_msg_id: "1".to_string(),
                            ordinal: 1,
                            role: "user".to_string(),
                            created_at: "2026-12-01T12:00:00Z".to_string(),
                            dialogue_text: "Beta SECRET canary 99%绝密灰度".to_string(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ],
                documents: vec![
                    DocumentInput {
                        path: format!("{ws_a}/guide.md"),
                        workspace_key: derive_workspace_key(&ws_a),
                        raw_markdown: "# Guide\nAlpha rollout 10%".to_string(),
                        ..Default::default()
                    },
                    DocumentInput {
                        path: format!("{ws_b}/guide.md"),
                        workspace_key: derive_workspace_key(&ws_b),
                        raw_markdown: "# Guide\nBeta SECRET rollout 99%".to_string(),
                        ..Default::default()
                    },
                ],
                full_session_scan: true,
                ..Default::default()
            })
            .unwrap();

        // Seed Horizon DB referencing the older duplicate message `ma-dup-orig`, automated `ma-auto`, and wsB `mb-1`
        {
            let hz_conn = Connection::open(&hz_path).unwrap();
            create_empty_horizon_tables(&hz_conn).unwrap();
            let canon_a = canonical_cwd(&ws_a).replace('\'', "''");
            let canon_b = canonical_cwd(&ws_b).replace('\'', "''");
            hz_conn
                .execute_batch(&format!(
                    "INSERT INTO hz_records VALUES
                        ('rec-a-dup', '', 'src', 'ma-dup-orig', 'h1', 'user', '2026-12-01T10:00:00Z', 1, 1),
                        ('rec-a-auto', '', 'src', 'ma-auto', 'h2', 'user', '2026-12-01T10:01:00Z', 1, 1),
                        ('rec-b', '', 'src', 'mb-1', 'h3', 'user', '2026-12-01T12:00:00Z', 1, 1);
                     INSERT INTO hz_chunks VALUES
                        ('chk-a', 'rec-a-dup', 0, 13, 'Repeated long'),
                        ('chk-b', 'rec-b', 0, 11, 'Beta SECRET');
                     INSERT INTO hz_facts VALUES
                        ('fact-a', '', 'rollout_pct', '10%', 'confirmed', '', '2026-12-01T10:02:00Z'),
                        ('fact-b', '{canon_b}', 'rollout_pct', '99%-SECRET', 'confirmed', '', '2026-12-01T12:02:00Z');
                     INSERT INTO hz_directives VALUES
                        ('dir-a', 'global', '', 'Alpha concise rule', '2026-12-01', '2026-12-01T10:02:00Z'),
                        ('dir-ws-a', '{canon_a}', '', 'Alpha direct ws rule', '2026-12-01', '2026-12-01T10:03:00Z'),
                        ('dir-b', 'global', '', 'Beta secret rule', '2026-12-01', '2026-12-01T12:02:00Z');
                     INSERT INTO hz_evidence VALUES
                        ('fact', 'fact-a', 'chk-a'),
                        ('fact', 'fact-b', 'chk-b'),
                        ('directive', 'dir-a', 'chk-a'),
                        ('directive', 'dir-b', 'chk-b');",
                ))
                .unwrap();
        }

        let guard = Guard::new(&db_path, &hz_path);

        // Zero-value Scope{} must be rejected
        assert!(guard
            .query(QueryRequest {
                sql: "SELECT 1".to_string(),
                scope: Scope::default(),
                ..Default::default()
            })
            .is_err());

        // First query on ws_a installs views (cache_hit = false) and hides duplicate + automated messages
        let q1 = guard
            .query(QueryRequest {
                sql: "SELECT message_uid, CAST(substr(CAST(dialogue_text AS BLOB), 1, 8) AS TEXT) AS blob_slice FROM messages".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert!(!q1.cache_hit);
        assert_eq!(q1.row_count, 1);
        let q1_rows = q1.rows.unwrap();
        assert_eq!(q1_rows[0]["message_uid"], json!("ma-dup-latest"));
        assert_eq!(q1_rows[0]["blob_slice"], json!("Repeated"));

        // Second query on same scope hits warm view cache (cache_hit = true) and retains duplicate locator in hz_records!
        let q2 = guard
            .query(QueryRequest {
                sql: "SELECT locator FROM hz_records ORDER BY locator".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert!(q2.cache_hit);
        assert_eq!(
            q2.rows.unwrap(),
            vec![json!({"locator": "ma-dup-orig"}).as_object().unwrap().clone()]
        );

        // Scoped hz_facts and hz_directives expose only ws_a items (never ws_b secrets)
        let q_facts = guard
            .query(QueryRequest {
                sql: "SELECT fact_id, value FROM hz_facts".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(q_facts.row_count, 1);
        assert_eq!(q_facts.rows.unwrap()[0]["value"], json!("10%"));

        let q_dirs = guard
            .query(QueryRequest {
                sql: "SELECT directive_id FROM hz_directives ORDER BY directive_id".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let dir_rows = q_dirs.rows.unwrap();
        assert_eq!(dir_rows.len(), 2);
        assert_eq!(dir_rows[0]["directive_id"], json!("dir-a"));
        assert_eq!(dir_rows[1]["directive_id"], json!("dir-ws-a"));

        // Empty result serializes rows as [] (Some(vec![]))
        let q_empty = guard
            .query(QueryRequest {
                sql: "SELECT message_uid FROM messages WHERE 0".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(q_empty.rows, Some(Vec::new()));
        let serialized = serde_json::to_string(&q_empty).unwrap();
        assert!(serialized.contains("\"rows\":[]"));

        // Store::scope_watermark and Guard::watermark agree on WorkspaceFilter scopes
        let ws_filter_scope = Scope {
            cwd: ws_a.clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![ws_a.clone()],
                exclude: vec![ws_b.clone()],
            }),
            ..Default::default()
        };
        let store_wm = store.scope_watermark(&ws_filter_scope).unwrap();
        let guard_wm = guard
            .watermark(&ws_filter_scope, Duration::ZERO)
            .unwrap();
        assert_eq!(store_wm, guard_wm);
        assert!(guard_wm.scope_key.starts_with("workspaces:"));

        // Legacy Horizon DB without hz_directives table or consolidated column degrades gracefully
        let legacy_hz = tmp.join_str("legacy-horizon.db");
        {
            let leg_conn = Connection::open(&legacy_hz).unwrap();
            leg_conn
                .execute_batch(
                    "CREATE TABLE hz_records (record_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, source_id TEXT NOT NULL, locator TEXT NOT NULL, content_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL, rev INTEGER NOT NULL DEFAULT 1);
                     CREATE TABLE hz_chunks (chunk_id TEXT PRIMARY KEY, record_id TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL, content_preview TEXT NOT NULL);
                     CREATE TABLE hz_threads (thread_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL);
                     CREATE TABLE hz_events (event_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, event_date TEXT NOT NULL, summary TEXT NOT NULL);
                     CREATE TABLE hz_facts (fact_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL, supersedes_fact_id TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
                     CREATE TABLE hz_evidence (target_kind TEXT NOT NULL, target_id TEXT NOT NULL, chunk_id TEXT NOT NULL);
                     INSERT INTO hz_records VALUES ('r-leg', '', 'src', 'ma-dup-latest', 'h1', 'user', '2026-12-01T11:00:00Z', 1);
                     INSERT INTO hz_chunks VALUES ('c-leg', 'r-leg', 0, 5, 'Repea');
                     INSERT INTO hz_evidence VALUES ('fact', 'f-leg', 'c-leg');",
                )
                .unwrap();
        }
        let q_leg = guard
            .query(QueryRequest {
                sql: "SELECT (SELECT consolidated FROM hz_records WHERE record_id='r-leg') AS cons, (SELECT COUNT(*) FROM hz_directives) AS dirs".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                horizon_db: legacy_hz,
                ..Default::default()
            })
            .unwrap();
        let leg_rows = q_leg.rows.unwrap();
        assert_eq!(leg_rows[0]["cons"], json!(1));
        assert_eq!(leg_rows[0]["dirs"], json!(0));

        // Corrupt horizon DB returns an error mentioning horizon
        let bad_hz = tmp.join_str("corrupt-horizon.db");
        fs::write(&bad_hz, b"NOT_A_VALID_SQLITE_FILE").unwrap();
        let err = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) FROM hz_records".to_string(),
                scope: Scope {
                    cwd: ws_a,
                    ..Default::default()
                },
                horizon_db: bad_hz,
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("horizon"));
        guard.close().unwrap();
    }

    #[test]
    fn test_external_sqlite_ro_attach_and_mcp_masking() {
        let tmp = TempDirGuard::new("ext-ro");
        let db_path = tmp.join_str("hub.db");
        let ext_path = tmp.join_str("legacy_mnemon.db");
        let ws_a = tmp.join_str("ws-a");
        let ws_b = tmp.join_str("ws-b");

        {
            let ext_conn = Connection::open(&ext_path).unwrap();
            ext_conn
                .execute_batch(
                    "CREATE TABLE legacy_facts (fact_id TEXT PRIMARY KEY, topic TEXT, value TEXT);
                     INSERT INTO legacy_facts VALUES ('lf-1', 'recording-studio', 'F2 room 14:20 confirmed');",
                )
                .unwrap();
        }

        let store = Store::open(&db_path).unwrap();
        store
            .commit_ingest(IngestBatch {
                device_id: "macbook".to_string(),
                store_id: "edge".to_string(),
                stores: vec![
                    RouteStore {
                        store_id: "legacy-mnemon".to_string(),
                        kind: "sqlite_ro".to_string(),
                        name: "Legacy Mnemon".to_string(),
                        uri: ext_path,
                        workspace_key: ws_a.clone(),
                        enabled: true,
                        ..Default::default()
                    },
                    RouteStore {
                        store_id: "mem0-cloud".to_string(),
                        kind: "mcp_ro".to_string(),
                        name: "Mem0 Cloud".to_string(),
                        uri: "http://127.0.0.1:9999/secret-token".to_string(),
                        workspace_key: ws_a.clone(),
                        enabled: true,
                        ..Default::default()
                    },
                ],
                sessions: vec![SessionInput {
                    session_uid: "sess-1".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "1".to_string(),
                    cwd: ws_a.clone(),
                    messages: vec![MessageInput {
                        message_uid: "msg-1".to_string(),
                        native_msg_id: "m1".to_string(),
                        role: "user".to_string(),
                        ordinal: 1,
                        dialogue_text: "Recording studio booking moved to F2 at 14:20.".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        let guard = Guard::new(&db_path, "");

        // mcp_ro URI is masked to ''
        let q_mcp = guard
            .query(QueryRequest {
                sql: "SELECT store_id, length(uri) AS n FROM route_stores WHERE kind='mcp_ro'"
                    .to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let mcp_rows = q_mcp.rows.unwrap();
        assert_eq!(mcp_rows.len(), 1);
        assert_eq!(mcp_rows[0]["store_id"], json!("mem0-cloud"));
        assert_eq!(mcp_rows[0]["n"], json!(0));

        // ext_schemas & cross-DB JOIN work when in scope (ws_a)
        let q_ext = guard
            .query(QueryRequest {
                sql: "SELECT schema_alias, table_name, columns FROM ext_schemas".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let ext_rows = q_ext.rows.unwrap();
        assert_eq!(ext_rows.len(), 1);
        assert_eq!(ext_rows[0]["schema_alias"], json!("ext_legacy_mnemon"));
        assert_eq!(ext_rows[0]["table_name"], json!("legacy_facts"));
        assert_eq!(ext_rows[0]["columns"], json!("fact_id,topic,value"));

        let q_join = guard
            .query(QueryRequest {
                sql: "SELECT lf.fact_id, m.message_uid FROM ext_legacy_mnemon.legacy_facts lf JOIN messages m ON m.dialogue_text LIKE '%14:20%'".to_string(),
                scope: Scope {
                    cwd: ws_a,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let join_rows = q_join.rows.unwrap();
        assert_eq!(join_rows.len(), 1);
        assert_eq!(join_rows[0]["fact_id"], json!("lf-1"));
        assert_eq!(join_rows[0]["message_uid"], json!("msg-1"));

        // Switching to ws_b detaches out-of-scope external DB
        let q_ws_b = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS n FROM ext_schemas".to_string(),
                scope: Scope {
                    cwd: ws_b,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(q_ws_b.rows.unwrap()[0]["n"], json!(0));

        // Write attempt on external DB is rejected
        assert!(guard
            .query(QueryRequest {
                sql: "DELETE FROM ext_legacy_mnemon.legacy_facts".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                ..Default::default()
            })
            .is_err());
        guard.close().unwrap();
    }

    #[test]
    fn test_cjk_mixed_script_search_and_timeout() {
        let tmp = TempDirGuard::new("search");
        let db_path = tmp.join_str("index.db");
        let ws_a = tmp.join_str("ws-a");
        let ws_b = tmp.join_str("ws-b");

        let store = Store::open(&db_path).unwrap();
        let padding = "测试前的对话：".repeat(82);
        store
            .commit_ingest(IngestBatch {
                device_id: "desk".to_string(),
                store_id: "local".to_string(),
                sessions: vec![
                    SessionInput {
                        session_uid: "one".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "one".to_string(),
                        cwd: ws_a.clone(),
                        messages: vec![
                            MessageInput {
                                message_uid: "owner".to_string(),
                                native_msg_id: "1".to_string(),
                                ordinal: 1,
                                role: "user".to_string(),
                                dialogue_text: format!("{padding}选用VistaWalker做评审。"),
                                ..Default::default()
                            },
                            MessageInput {
                                message_uid: "longer".to_string(),
                                native_msg_id: "2".to_string(),
                                ordinal: 2,
                                role: "user".to_string(),
                                dialogue_text: "先前用VistaWalkerLab整理。".to_string(),
                                ..Default::default()
                            },
                            MessageInput {
                                message_uid: "embedded".to_string(),
                                native_msg_id: "3".to_string(),
                                ordinal: 3,
                                role: "user".to_string(),
                                dialogue_text: "计划予以归档，顺便标记project_vistawalker的修订。"
                                    .to_string(),
                                ..Default::default()
                            },
                            MessageInput {
                                message_uid: "fair-local".to_string(),
                                native_msg_id: "4".to_string(),
                                ordinal: 4,
                                role: "user".to_string(),
                                dialogue_text: "春季在林下做花展与信箱巡检".to_string(),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    },
                    SessionInput {
                        session_uid: "away".to_string(),
                        agent: "codex".to_string(),
                        native_session_id: "away".to_string(),
                        cwd: ws_b.clone(),
                        messages: vec![
                            MessageInput {
                                message_uid: "private".to_string(),
                                native_msg_id: "1".to_string(),
                                ordinal: 1,
                                role: "user".to_string(),
                                dialogue_text: "不考虑VistaWalker的旧计划。".to_string(),
                                ..Default::default()
                            },
                            MessageInput {
                                message_uid: "fair-global".to_string(),
                                native_msg_id: "2".to_string(),
                                ordinal: 2,
                                role: "user".to_string(),
                                dialogue_text: "春季花展在城南与信箱归档".to_string(),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    },
                ],
                documents: vec![DocumentInput {
                    path: format!("{ws_a}/notes.md"),
                    workspace_key: derive_workspace_key(&ws_a),
                    raw_markdown: "# 信箱指南\n部署 VistaWalker 文档说明".to_string(),
                    ..Default::default()
                }],
                full_session_scan: true,
                ..Default::default()
            })
            .unwrap();

        let guard = Guard::new(&db_path, "");

        // Mixed-script identifier search `VISTAwalker` matches exact identifier boundary and centers snippet
        let got = guard
            .search(SearchRequest {
                query: "VISTAwalker".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    ..Default::default()
                },
                mode: "messages".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(got.row_count, 1);
        let got_rows = got.rows.unwrap();
        assert_eq!(got_rows[0]["message_uid"], json!("owner"));
        assert!(got_rows[0]["snippet"]
            .as_str()
            .unwrap()
            .contains("VistaWalker"));

        // 2-char CJK bigram search + current_workspace tie-breaking + mode="all" doc union
        let cjk_all = guard
            .search(SearchRequest {
                query: "信箱".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    all: true,
                    ..Default::default()
                },
                mode: "all".to_string(),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let cjk_rows = cjk_all.rows.unwrap();
        assert!(cjk_rows.len() >= 3);
        assert_eq!(cjk_rows[0]["current_workspace"], json!(1));
        assert!(cjk_rows.iter().any(|r| r["role"] == json!("document")));

        // Global exact match does not hide local split CJK phrase ("春季花展")
        let split_res = guard
            .search(SearchRequest {
                query: "春季花展".to_string(),
                scope: Scope {
                    cwd: ws_a.clone(),
                    all: true,
                    ..Default::default()
                },
                mode: "messages".to_string(),
                limit: 3,
                ..Default::default()
            })
            .unwrap();
        let split_rows = split_res.rows.unwrap();
        assert_eq!(split_rows.len(), 2);
        assert_eq!(split_rows[0]["current_workspace"], json!(0));
        assert_eq!(split_rows[1]["current_workspace"], json!(1));

        // Progress handler interrupts runaway recursive CTE cleanly
        let err = guard
            .query(QueryRequest {
                sql: "WITH RECURSIVE inf(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM inf) SELECT COUNT(*) FROM inf".to_string(),
                scope: Scope {
                    cwd: ws_a,
                    ..Default::default()
                },
                timeout: Duration::from_millis(30),
                ..Default::default()
            })
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("interrupt"),
            "expected interrupt error, got: {err}"
        );
        guard.close().unwrap();
    }
}
