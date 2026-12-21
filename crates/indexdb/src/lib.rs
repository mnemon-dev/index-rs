pub mod export;
pub mod local_scanners;
pub mod locator;
pub mod schema;
pub mod sqlguard;
pub mod sync;
pub mod v3_unified;
pub mod workspace_scope;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Deserializer};

pub use export::{export_changes, ExportCheckpoint, ExportRequest, SessionChanges};
pub use locator::{ContextMessage, ResolveRequest, ResolveResult};
pub use schema::{
    content_sha256, default_db_path, AgentStats, CommitStats, FileBatch, FileCheckpoint,
    MessageInput, SessionInput, StatusReport, Store, Watermark, DEFAULT_BUSY_TIMEOUT_MS,
    SCHEMA_VERSION,
};
pub use sqlguard::{
    canonical_cwd, create_empty_horizon_tables, validate_read_only_sql, Guard, QueryRequest,
    QueryResult, Scope, SearchRequest,
};
pub use sync::{
    export_sessions, rebuild_store, sync as sync_store, SourceRoot, SyncEvent, SyncOptions,
};
pub use v3_unified::{
    derive_workspace_key, parse_markdown_sections, ColdArchiveOptions, ColdArchiveResult,
    DocumentInput, DocumentSectionInput, IngestBatch, IngestResult, RouteCatalogEntry, RouteStore,
};
pub use workspace_scope::WorkspaceFilter;

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("{0}")]
    Sql(#[from] rusqlite::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

impl IndexError {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Msg(s.into())
    }
}

#[derive(Clone)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    wait: Arc<(Mutex<bool>, Condvar)>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            wait: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*self.wait;
        let mut done = lock.lock();
        *done = true;
        cvar.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    /// Waits up to `dur`, returning `true` if cancelled before timeout.
    pub fn wait_timeout(&self, dur: Duration) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let (lock, cvar) = &*self.wait;
        let mut done = lock.lock();
        if *done {
            return true;
        }
        let _ = cvar.wait_for(&mut done, dur);
        *done || self.is_cancelled()
    }

    pub fn check(&self) -> Result<(), IndexError> {
        if self.is_cancelled() {
            Err(IndexError::msg("context canceled"))
        } else {
            Ok(())
        }
    }
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

pub(crate) fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

pub(crate) fn is_zero_isize(v: &isize) -> bool {
    *v == 0
}

pub(crate) fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

pub(crate) fn create_dir_all_0700(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

pub(crate) fn open_write_truncate_0600(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let fh = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(fh)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
    }
}

pub(crate) fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// Exact Go 1.24 `unicode.Han` RangeTable match so `cjk_bigrams` triggers and search tokenization
/// match Go `mnemon-index` bit-for-bit on shared SQLite databases.
pub(crate) fn is_han(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x2E80..=0x2E99
            | 0x2E9B..=0x2EF3
            | 0x2F00..=0x2FD5
            | 0x3005
            | 0x3007
            | 0x3021..=0x3029
            | 0x3038..=0x303B
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFA6D
            | 0xFA70..=0xFAD9
            | 0x16FE2..=0x16FE3
            | 0x16FF0..=0x16FF1
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B739
            | 0x2B740..=0x2B81D
            | 0x2B820..=0x2CEA1
            | 0x2CEB0..=0x2EBE0
            | 0x2F800..=0x2FA1D
            | 0x30000..=0x3134A
            | 0x31350..=0x323AF
    )
}

pub(crate) fn fi_inode(path: &Path, meta: &std::fs::Metadata) -> i64 {
    fileidentity::inode(path, meta)
}

pub(crate) fn fi_uri(name: &str, raw_query: &str) -> String {
    fileidentity::uri(name, raw_query)
}

pub(crate) fn fi_imported_posix(name: &str) -> bool {
    fileidentity::imported_posix(name)
}

pub(crate) fn fi_clean_workspace(name: &str) -> String {
    fileidentity::clean_workspace(name)
}

pub fn metadata_mtime_ns(meta: &std::fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(st) => match st.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i64,
            Err(e) => -(e.duration().as_nanos() as i64),
        },
        Err(_) => 0,
    }
}

pub(crate) fn path_inode(path: &str) -> i64 {
    if path.is_empty() {
        return 0;
    }
    let p = Path::new(path);
    if let Ok(meta) = std::fs::metadata(p) {
        fi_inode(p, &meta)
    } else {
        0
    }
}

pub(crate) fn compute_sqlite_watermark(path: &str, size: i64, mtime_ns: i64) -> String {
    let mut wal_size = 0i64;
    let mut wal_mtime = 0i64;
    if let Ok(wi) = std::fs::metadata(format!("{path}-wal")) {
        wal_size = wi.len() as i64;
        wal_mtime = metadata_mtime_ns(&wi);
    }
    format!("{size}:{mtime_ns}:{wal_size}:{wal_mtime}")
}

pub(crate) fn slash_path(p: &str) -> String {
    if std::path::MAIN_SEPARATOR == '/' {
        p.to_string()
    } else {
        p.replace(std::path::MAIN_SEPARATOR, "/")
    }
}
