use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rusqlite::params_from_iter;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sessioninput::{OffsetReadResult, ReadOptions, ReadResult, RolloutSet, Session};

use crate::local_scanners::expand_user_home_path;
use crate::schema::{
    encode_locator_json, resolve_store_path, sorted_set_keys, sql_placeholders,
    FileBatch, FileCheckpoint, MessageInput, SessionInput, Store, Watermark, SCHEMA_VERSION,
};
use crate::sqlguard::{canonical_cwd, cwd_variants, Scope};
use crate::{
    compute_sqlite_watermark, deserialize_null_default, fi_inode, is_zero_usize, metadata_mtime_ns,
    path_inode, slash_path, CancelToken, IndexError,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRoot {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub agent: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub roots: Vec<String>,
}

#[derive(Clone, Default)]
pub struct SyncOptions {
    pub agents: Vec<String>,
    pub sources: Vec<SourceRoot>,
    pub home_dir: String,
    pub priority_cwd: String,
    pub rebuild: bool,
    pub watch: bool,
    pub emit_progress: bool,
    pub watch_interval: Duration,
    pub cancel: CancelToken,
    pub on_event: Option<Arc<dyn Fn(SyncEvent) + Send + Sync>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncEvent {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    pub event: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase: String,
    #[serde(rename = "indexGeneration")]
    pub index_generation: String,
    #[serde(rename = "maxSeq")]
    pub max_seq: i64,
    #[serde(rename = "retractedSeq")]
    pub retracted_seq: i64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub cwds: Vec<String>,
    #[serde(
        rename = "totalFiles",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub total_files: usize,
    #[serde(
        rename = "processedFiles",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub processed_files: usize,
    #[serde(rename = "filesScanned")]
    pub files_scanned: usize,
    #[serde(rename = "filesSkipped")]
    pub files_skipped: usize,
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
    #[serde(
        rename = "docsWritten",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub docs_written: usize,
    #[serde(
        rename = "docsDeleted",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub docs_deleted: usize,
    #[serde(rename = "docsMoved", default, skip_serializing_if = "is_zero_usize")]
    pub docs_moved: usize,
    #[serde(
        rename = "sectionsWritten",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub sections_written: usize,
    #[serde(
        rename = "currentAgent",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub current_agent: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub errors: usize,
    #[serde(rename = "durationMs")]
    pub duration_ms: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct CandidateFile {
    pub agent: String,
    pub path: String,
    pub format_kind: String,
    pub inode: i64,
    pub size: i64,
    pub mtime_ns: i64,
    pub priority: i32,
    pub root_idx: usize,
}

struct WatchSyncState {
    sources: Vec<SourceRoot>,
    cooldown_until: HashMap<String, Instant>,
    cached_candidates: Vec<CandidateFile>,
    watched_dirs: HashMap<usize, HashMap<String, i64>>,
    last_full_walk: Option<Instant>,
    last_route_check: Option<Instant>,
    checkpoints: HashMap<String, FileCheckpoint>,
    has_checkpoints: bool,
}

const LARGE_NON_APPEND_FILE_BYTES: i64 = 2 << 20;
const HUGE_NON_APPEND_FILE_BYTES: i64 = 50 << 20;
const SLOW_PARSE_THRESHOLD: Duration = Duration::from_millis(150);
const MIN_LARGE_FILE_COOLDOWN: Duration = Duration::from_secs(15);
const MAX_LARGE_FILE_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_HUGE_FILE_COOLDOWN: Duration = Duration::from_secs(120);
const FULL_WALK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const HOT_FILE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

pub fn skip_antigravity_dir(name: &str) -> bool {
    matches!(
        name,
        "annotations"
            | "bin"
            | "browser_recordings"
            | "builtin"
            | "chapter_titles"
            | "code_tracker"
            | "daemon"
            | "global_workflows"
            | "knowledge"
            | "lib"
            | "log"
            | "mcp"
            | "plugin_data"
            | "presence"
            | "scratch"
            | "sidecar_data"
            | "skills"
    )
}

pub fn skip_gemini_dir(name: &str) -> bool {
    matches!(
        name,
        "antigravity" | "antigravity-ide" | "antigravity-cli" | "config"
    )
}

fn locator_kind_for_format(format_kind: &str) -> &'static str {
    match format_kind {
        "jsonl" => "jsonl_offset",
        "zst" => "zst_line",
        "sqlite" => "sqlite_row",
        "json" => "json_path",
        _ => "opaque",
    }
}

fn session_status_for(raw_status: &str, life_state: &str) -> String {
    match raw_status {
        "encrypted_identity_only" => "opaque".to_string(),
        "incomplete" => "error".to_string(),
        _ => life_state.to_string(),
    }
}

pub fn rebuild_store(path: &str) -> Result<Store, IndexError> {
    let resolved = resolve_store_path(path)?;
    for suf in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{resolved}{suf}"));
    }
    Store::open(&resolved)
}

pub fn sync(store: &Store, mut opts: SyncOptions) -> Result<SyncEvent, IndexError> {
    if opts.watch_interval.is_zero() {
        opts.watch_interval = Duration::from_millis(1500);
    }
    let opened_inode = path_inode(store.path());
    let sources = resolve_sources(&opts)?;
    let mut ws = WatchSyncState {
        sources,
        cooldown_until: HashMap::new(),
        cached_candidates: Vec::new(),
        watched_dirs: HashMap::new(),
        last_full_walk: None,
        last_route_check: None,
        checkpoints: HashMap::new(),
        has_checkpoints: false,
    };
    let mut ev = sync_once(store, &opts, true, &mut ws)?;
    if !opts.watch {
        return Ok(ev);
    }
    if let Some(ref cb) = opts.on_event {
        cb(ev.clone());
    }
    trim_watch_memory(store);

    let base_interval = opts.watch_interval;
    let max_idle_interval = base_interval.max(Duration::from_secs(10));
    let mut cur_interval = base_interval;
    let mut idle_streak = 0usize;

    loop {
        if opts.cancel.wait_timeout(cur_interval) {
            return Ok(ev);
        }
        let cur_inode = path_inode(store.path());
        if opened_inode != 0 && cur_inode != opened_inode {
            return Err(IndexError::msg(format!(
                "index db replaced on disk (inode {opened_inode} -> {cur_inode})"
            )));
        }
        match sync_once(store, &opts, false, &mut ws) {
            Ok(mut next)
                if next.sessions_updated > 0
                    || next.messages_written > 0
                    || next.messages_removed > 0
                    || next.docs_written > 0
                    || next.docs_deleted > 0
                    || next.docs_moved > 0 =>
            {
                next.event = "changed".to_string();
                ev = next.clone();
                if let Some(ref cb) = opts.on_event {
                    cb(next);
                }
                trim_watch_memory(store);
                idle_streak = 0;
                cur_interval = base_interval;
            }
            _ => {
                idle_streak += 1;
                if idle_streak >= 4 && cur_interval < max_idle_interval {
                    cur_interval = (cur_interval * 2).min(max_idle_interval);
                }
                if idle_streak == 4 {
                    trim_watch_memory(store);
                }
            }
        }
    }
}

fn trim_watch_memory(store: &Store) {
    let _ = store.with_conn(|conn| {
        let _ = conn.execute_batch("PRAGMA shrink_memory;");
        Ok(())
    });
}

fn sync_once(
    store: &Store,
    opts: &SyncOptions,
    is_initial: bool,
    ws: &mut WatchSyncState,
) -> Result<SyncEvent, IndexError> {
    let start = Instant::now();
    let progress_enabled = opts.on_event.is_some() && opts.emit_progress;
    let mut last_progress_at: Option<Instant> = None;

    let mut emit_progress = |phase: &str,
                             agent: &str,
                             total_files: usize,
                             processed: usize,
                             scanned: usize,
                             skipped: usize,
                             sess_upd: usize,
                             written: usize,
                             docs_written: usize,
                             errs: usize,
                             force: bool| {
        if !progress_enabled {
            return;
        }
        let now = Instant::now();
        if !force {
            if let Some(prev) = last_progress_at {
                if now.duration_since(prev) < Duration::from_millis(300) {
                    return;
                }
            }
        }
        last_progress_at = Some(now);
        if let Some(ref cb) = opts.on_event {
            cb(SyncEvent {
                schema_version: SCHEMA_VERSION,
                event: "progress".to_string(),
                phase: phase.to_string(),
                total_files,
                processed_files: processed,
                files_scanned: scanned,
                files_skipped: skipped,
                sessions_updated: sess_upd,
                messages_written: written,
                docs_written,
                current_agent: agent.to_string(),
                errors: errs,
                duration_ms: now.duration_since(start).as_millis() as i64,
                ..Default::default()
            });
        }
    };

    if is_initial || opts.rebuild {
        emit_progress("scanning", "", 0, 0, 0, 0, 0, 0, 0, 0, true);
    }
    if is_initial {
        let _ = store.canonicalize_stored_cwds();
    }
    if is_initial || !ws.has_checkpoints {
        let cps = store.load_file_checkpoints()?;
        ws.checkpoints = cps;
        ws.has_checkpoints = true;
    }

    let mut need_full_walk = is_initial
        || ws.cached_candidates.is_empty()
        || ws
            .last_full_walk
            .map(|t| t.elapsed() >= FULL_WALK_INTERVAL)
            .unwrap_or(true);
    let mut dirty_roots: HashSet<usize> = HashSet::new();
    let mut candidates = Vec::new();
    if !need_full_walk {
        for (&idx, dirs) in &ws.watched_dirs {
            if watched_dirs_changed(dirs) {
                dirty_roots.insert(idx);
            }
        }
        if !dirty_roots.is_empty() {
            candidates = walk_roots(
                &opts.cancel,
                ws,
                Some(&dirty_roots),
                &opts.priority_cwd,
                Some(store),
            );
        } else if refresh_hot_candidates_in_place(&mut ws.cached_candidates) {
            need_full_walk = true;
        } else {
            candidates = ws.cached_candidates.clone();
        }
    }
    if need_full_walk {
        candidates = walk_roots(&opts.cancel, ws, None, &opts.priority_cwd, Some(store));
        ws.last_full_walk = Some(Instant::now());
    }

    let mut pri_files = Vec::new();
    let mut bg_files = Vec::new();
    for c in candidates.iter().cloned() {
        if !opts.priority_cwd.is_empty() && c.priority > 0 {
            pri_files.push(c);
        } else {
            bg_files.push(c);
        }
    }

    let total_files = candidates.len();
    let mut processed = 0usize;
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut sess_upd = 0usize;
    let mut written = 0usize;
    let mut removed = 0usize;
    let mut docs_written = 0usize;
    let mut docs_deleted = 0usize;
    let mut docs_moved = 0usize;
    let mut secs_written = 0usize;
    let mut errs = 0usize;

    if (is_initial || opts.rebuild) && total_files > 0 {
        emit_progress("indexing", "", total_files, 0, 0, 0, 0, 0, 0, 0, true);
    }
    let mut cwd_set: HashSet<String> = HashSet::new();
    let mut lazy_rollouts: Option<RolloutSet> = None;

    const TX_BATCH_MAX_FILES: usize = 64;
    const TX_BATCH_MAX_BYTES: usize = 4 << 20;
    const MAX_IN_FLIGHT_FILES: usize = 24;

    for (batch_idx, files) in [pri_files, bg_files].into_iter().enumerate() {
        let had_pri = batch_idx == 0 && !files.is_empty();
        let mut work_items: Vec<SyncWorkItem> = Vec::new();

        for cf in files {
            opts.cancel.check()?;
            if !is_initial {
                if let Some(&until) = ws.cooldown_until.get(&cf.path) {
                    if Instant::now() < until {
                        skipped += 1;
                        processed += 1;
                        continue;
                    }
                }
            }
            let prev_opt = ws.checkpoints.get(&cf.path).cloned();
            let existed = prev_opt.is_some();
            let mut prev = prev_opt.unwrap_or_default();
            let parser_version = sessioninput::parser_version(&cf.agent, &cf.format_kind);
            let same_file = existed && prev.inode == cf.inode;
            let mut unchanged =
                same_file && prev.size_bytes == cf.size && prev.mtime_ns == cf.mtime_ns;
            let reproject = existed
                && (prev.empty_fork || prev.legacy_replies)
                && prev.agent == cf.agent
                && prev.parser_version < parser_version;
            if reproject {
                unchanged = false;
                prev.byte_offset = 0;
                prev.line_count = 0;
                prev.tail_anchor_digest.clear();
            }
            let need_time_repair = !reproject
                && same_file
                && cf.format_kind == "jsonl"
                && prev.agent == cf.agent
                && prev.parser_version < parser_version
                && prev.missing_time
                && cf.agent != "codex";

            let mut sqlite_wm = String::new();
            if !need_time_repair {
                if cf.format_kind == "sqlite" {
                    sqlite_wm = compute_sqlite_watermark(&cf.path, cf.size, cf.mtime_ns);
                    if same_file
                        && prev.sqlite_watermark == sqlite_wm
                        && prev.parser_version >= parser_version
                    {
                        processed += 1;
                        skipped += 1;
                        if is_initial || opts.rebuild {
                            emit_progress(
                                "indexing",
                                &cf.agent,
                                total_files,
                                processed,
                                scanned,
                                skipped,
                                sess_upd,
                                written,
                                docs_written,
                                errs,
                                false,
                            );
                        }
                        continue;
                    }
                } else if unchanged {
                    processed += 1;
                    skipped += 1;
                    if is_initial || opts.rebuild {
                        emit_progress(
                            "indexing",
                            &cf.agent,
                            total_files,
                            processed,
                            scanned,
                            skipped,
                            sess_upd,
                            written,
                            docs_written,
                            errs,
                            false,
                        );
                    }
                    continue;
                }
            }

            work_items.push(SyncWorkItem {
                cf,
                prev,
                parser_version,
                sqlite_wm,
                unchanged,
                need_time_repair,
            });
        }

        if !work_items.is_empty() {
            if lazy_rollouts.is_none() && work_items.iter().any(|w| w.cf.agent == "codex") {
                let rollouts: Vec<String> = candidates
                    .iter()
                    .filter(|c| c.agent == "codex")
                    .map(|c| c.path.clone())
                    .collect();
                lazy_rollouts = Some(sessioninput::new_rollout_set(&rollouts));
            }
            let selected_ref = lazy_rollouts.as_ref();

            let mut tx_batches: Vec<FileBatch> =
                Vec::with_capacity(work_items.len().min(TX_BATCH_MAX_FILES));
            let mut tx_metas: Vec<PendingSyncMeta> =
                Vec::with_capacity(work_items.len().min(TX_BATCH_MAX_FILES));
            let mut tx_bytes = 0usize;

            let flush_pending = |tx_batches: &mut Vec<FileBatch>,
                                 tx_metas: &mut Vec<PendingSyncMeta>,
                                 tx_bytes: &mut usize,
                                 ws: &mut WatchSyncState,
                                 processed: &mut usize,
                                 scanned: &mut usize,
                                 errs: &mut usize,
                                 sess_upd: &mut usize,
                                 written: &mut usize,
                                 removed: &mut usize,
                                 cwd_set: &mut HashSet<String>,
                                 emit_p: &mut dyn FnMut(
                &str,
                &str,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                bool,
            )| {
                if tx_batches.is_empty() {
                    return;
                }
                let batches = std::mem::take(tx_batches);
                let metas = std::mem::take(tx_metas);
                *tx_bytes = 0;

                match store.commit_file_batches(batches) {
                    Ok((stats, committed_cps)) => {
                        *sess_upd += stats.sessions_updated;
                        *written += stats.messages_written;
                        *removed += stats.messages_removed;
                        for c in stats.touched_cwds {
                            cwd_set.insert(c);
                        }
                        let mut last_agent = String::new();
                        for (meta, cp) in metas.into_iter().zip(committed_cps.into_iter()) {
                            ws.checkpoints.insert(meta.path.clone(), cp);
                            if meta.err.is_none()
                                && (meta.parse_dur >= SLOW_PARSE_THRESHOLD
                                    || (meta.format_kind != "jsonl"
                                        && meta.size >= LARGE_NON_APPEND_FILE_BYTES))
                            {
                                let max_cd = if meta.format_kind != "jsonl"
                                    && meta.size >= HUGE_NON_APPEND_FILE_BYTES
                                {
                                    MAX_HUGE_FILE_COOLDOWN
                                } else {
                                    MAX_LARGE_FILE_COOLDOWN
                                };
                                let cd = (meta.parse_dur * 4)
                                    .max(MIN_LARGE_FILE_COOLDOWN)
                                    .min(max_cd);
                                ws.cooldown_until.insert(meta.path, Instant::now() + cd);
                            }
                            *processed += 1;
                            if meta.err.is_some() {
                                *errs += 1;
                            } else {
                                *scanned += 1;
                            }
                            last_agent = meta.agent;
                        }
                        if is_initial || opts.rebuild || *scanned > 0 {
                            emit_p(
                                "indexing",
                                &last_agent,
                                total_files,
                                *processed,
                                *scanned,
                                skipped,
                                *sess_upd,
                                *written,
                                docs_written,
                                *errs,
                                false,
                            );
                        }
                    }
                    Err(_) => {
                        *processed += metas.len();
                        *errs += metas.len();
                        if let Some(last) = metas.last() {
                            if is_initial || opts.rebuild || *scanned > 0 {
                                emit_p(
                                    "indexing",
                                    &last.agent,
                                    total_files,
                                    *processed,
                                    *scanned,
                                    skipped,
                                    *sess_upd,
                                    *written,
                                    docs_written,
                                    *errs,
                                    false,
                                );
                            }
                        }
                    }
                }
            };

            let handle_parsed = |item: &SyncWorkItem,
                                     parsed: ParsedSyncOutcome,
                                     tx_batches: &mut Vec<FileBatch>,
                                     tx_metas: &mut Vec<PendingSyncMeta>,
                                     tx_bytes: &mut usize,
                                     ws: &mut WatchSyncState,
                                     processed: &mut usize,
                                     scanned: &mut usize,
                                     errs: &mut usize,
                                     sess_upd: &mut usize,
                                     written: &mut usize,
                                     removed: &mut usize,
                                     cwd_set: &mut HashSet<String>,
                                     emit_p: &mut dyn FnMut(
                &str,
                &str,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                usize,
                bool,
            )| {
                match parsed {
                    ParsedSyncOutcome::TimeRepair {
                        sessions_res,
                        follow_up,
                    } => {
                        flush_pending(
                            tx_batches,
                            tx_metas,
                            tx_bytes,
                            ws,
                            processed,
                            scanned,
                            errs,
                            sess_upd,
                            written,
                            removed,
                            cwd_set,
                            emit_p,
                        );
                        match sessions_res {
                            Err(_) => {
                                *processed += 1;
                                *errs += 1;
                            }
                            Ok(sessions) => {
                                if store
                                    .restore_log_times(&item.prev, item.parser_version, &sessions)
                                    .is_err()
                                {
                                    *processed += 1;
                                    *errs += 1;
                                } else {
                                    let mut updated_prev = item.prev.clone();
                                    updated_prev.parser_version = item.parser_version;
                                    if let Some((batch, meta, est_bytes)) = follow_up {
                                        *tx_bytes += est_bytes;
                                        tx_batches.push(batch);
                                        tx_metas.push(meta);
                                        flush_pending(
                                            tx_batches,
                                            tx_metas,
                                            tx_bytes,
                                            ws,
                                            processed,
                                            scanned,
                                            errs,
                                            sess_upd,
                                            written,
                                            removed,
                                            cwd_set,
                                            emit_p,
                                        );
                                    } else {
                                        ws.checkpoints.insert(item.cf.path.clone(), updated_prev);
                                        *processed += 1;
                                        *scanned += 1;
                                    }
                                }
                            }
                        }
                        if is_initial || opts.rebuild || *scanned > 0 {
                            emit_p(
                                "indexing",
                                &item.cf.agent,
                                total_files,
                                *processed,
                                *scanned,
                                skipped,
                                *sess_upd,
                                *written,
                                docs_written,
                                *errs,
                                false,
                            );
                        }
                    }
                    ParsedSyncOutcome::Batch {
                        batch,
                        meta,
                        est_bytes,
                    } => {
                        *tx_bytes += est_bytes;
                        tx_batches.push(batch);
                        tx_metas.push(meta);
                        if tx_batches.len() >= TX_BATCH_MAX_FILES || *tx_bytes >= TX_BATCH_MAX_BYTES
                        {
                            flush_pending(
                                tx_batches,
                                tx_metas,
                                tx_bytes,
                                ws,
                                processed,
                                scanned,
                                errs,
                                sess_upd,
                                written,
                                removed,
                                cwd_set,
                                emit_p,
                            );
                        }
                    }
                }
            };

            if work_items.len() == 1 {
                opts.cancel.check()?;
                let item = &work_items[0];
                let parsed = parse_sync_work_item(item, selected_ref);
                handle_parsed(
                    item,
                    parsed,
                    &mut tx_batches,
                    &mut tx_metas,
                    &mut tx_bytes,
                    ws,
                    &mut processed,
                    &mut scanned,
                    &mut errs,
                    &mut sess_upd,
                    &mut written,
                    &mut removed,
                    &mut cwd_set,
                    &mut emit_progress,
                );
            } else {
                let n_work = work_items.len();
                let num_workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .clamp(1, 8)
                    .min(n_work);
                let next_claim = std::sync::atomic::AtomicUsize::new(0);
                let gate =
                    parking_lot::Mutex::new((MAX_IN_FLIGHT_FILES, false));
                let gate_cv = parking_lot::Condvar::new();
                let (res_tx, res_rx) =
                    std::sync::mpsc::channel::<(usize, ParsedSyncOutcome)>();
                let items_slice: &[SyncWorkItem] = &work_items;
                let cancel_ref = &opts.cancel;

                let loop_res: Result<(), IndexError> = std::thread::scope(|s| {
                    for _ in 0..num_workers {
                        let claim_ref = &next_claim;
                        let gate_ref = &gate;
                        let cv_ref = &gate_cv;
                        let tx_w = res_tx.clone();
                        s.spawn(move || loop {
                            if cancel_ref.is_cancelled() {
                                break;
                            }
                            let idx =
                                claim_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx >= n_work {
                                break;
                            }
                            {
                                let mut g = gate_ref.lock();
                                while idx >= g.0 && !g.1 && !cancel_ref.is_cancelled() {
                                    cv_ref.wait(&mut g);
                                }
                                if g.1 || cancel_ref.is_cancelled() {
                                    break;
                                }
                            }
                            let parsed = parse_sync_work_item(&items_slice[idx], selected_ref);
                            if tx_w.send((idx, parsed)).is_err() {
                                break;
                            }
                        });
                    }
                    drop(res_tx);

                    let mut reorder: BTreeMap<usize, ParsedSyncOutcome> = BTreeMap::new();
                    let mut next_expect = 0usize;

                    while next_expect < n_work {
                        if let Err(e) = cancel_ref.check() {
                            let mut g = gate.lock();
                            g.1 = true;
                            gate_cv.notify_all();
                            return Err(e);
                        }
                        let Ok((idx, parsed)) = res_rx.recv() else {
                            break;
                        };
                        reorder.insert(idx, parsed);
                        while let Some(ready) = reorder.remove(&next_expect) {
                            let cur_idx = next_expect;
                            next_expect += 1;
                            {
                                let mut g = gate.lock();
                                g.0 = next_expect + MAX_IN_FLIGHT_FILES;
                                gate_cv.notify_all();
                            }
                            handle_parsed(
                                &items_slice[cur_idx],
                                ready,
                                &mut tx_batches,
                                &mut tx_metas,
                                &mut tx_bytes,
                                ws,
                                &mut processed,
                                &mut scanned,
                                &mut errs,
                                &mut sess_upd,
                                &mut written,
                                &mut removed,
                                &mut cwd_set,
                                &mut emit_progress,
                            );
                        }
                    }
                    {
                        let mut g = gate.lock();
                        g.1 = true;
                        gate_cv.notify_all();
                    }
                    Ok(())
                });
                loop_res?;
            }

            flush_pending(
                &mut tx_batches,
                &mut tx_metas,
                &mut tx_bytes,
                ws,
                &mut processed,
                &mut scanned,
                &mut errs,
                &mut sess_upd,
                &mut written,
                &mut removed,
                &mut cwd_set,
                &mut emit_progress,
            );
        }

        if had_pri && is_initial {
            if let Some(ref cb) = opts.on_event {
                let wm = store
                    .scope_watermark(&Scope {
                        cwd: opts.priority_cwd.clone(),
                        ..Default::default()
                    })
                    .unwrap_or_default();
                cb(SyncEvent {
                    schema_version: SCHEMA_VERSION,
                    event: "ready".to_string(),
                    phase: "done".to_string(),
                    index_generation: wm.index_generation,
                    max_seq: wm.max_last_index_seq,
                    retracted_seq: wm.max_retracted_seq,
                    cwds: vec![canonical_cwd(&opts.priority_cwd)],
                    total_files,
                    processed_files: processed,
                    files_scanned: scanned,
                    files_skipped: skipped,
                    sessions_updated: sess_upd,
                    messages_written: written,
                    messages_removed: removed,
                    docs_written,
                    docs_deleted,
                    docs_moved,
                    sections_written: secs_written,
                    current_agent: String::new(),
                    errors: errs,
                    duration_ms: start.elapsed().as_millis() as i64,
                });
            }
        }
    }

    if is_initial || opts.rebuild || scanned > 0 {
        emit_progress(
            "docs",
            "",
            total_files,
            processed,
            scanned,
            skipped,
            sess_upd,
            written,
            docs_written,
            errs,
            false,
        );
    }

    let mut md_seen: HashSet<String> = HashSet::new();
    let mut sync_dir = |store_id: &str,
                        dev_id: &str,
                        root_dir_raw: &str,
                        ws_key: &str,
                        cfg: Option<&BTreeMap<String, serde_json::Value>>| {
        let mut root_dir = expand_user_home_path(root_dir_raw);
        if root_dir.is_empty() {
            return;
        }
        if let Some(abs) = fileidentity::abs_lexical(&root_dir) {
            root_dir = abs;
        }
        if md_seen.contains(&root_dir) {
            return;
        }
        let Ok(fi) = fs::metadata(&root_dir) else {
            return;
        };
        if !fi.is_dir() {
            return;
        }
        md_seen.insert(root_dir.clone());
        match store.sync_local_directory(store_id, dev_id, &root_dir, ws_key, cfg) {
            Ok(md_res) => {
                docs_written += md_res.docs_written;
                docs_deleted += md_res.docs_deleted;
                docs_moved += md_res.docs_moved;
                secs_written += md_res.sections_written;
                for c in md_res.touched_cwds {
                    cwd_set.insert(c);
                }
            }
            Err(_) => {
                errs += 1;
            }
        }
    };

    let should_sync_routes = is_initial
        || opts.rebuild
        || scanned > 0
        || need_full_walk
        || !dirty_roots.is_empty()
        || ws
            .last_route_check
            .map(|t| t.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
    if should_sync_routes {
        ws.last_route_check = Some(Instant::now());
        if let Ok(stores) = store.list_route_stores("markdown_dir", true) {
            for rs in stores {
                sync_dir(
                    &rs.store_id,
                    &rs.device_id,
                    &rs.uri,
                    &rs.workspace_key,
                    Some(&rs.config),
                );
            }
        }
        for src in &ws.sources {
            let low = src.agent.trim().to_lowercase();
            if matches!(
                low.as_str(),
                "markdown" | "wiki" | "markdown_dir" | "local_dir"
            ) {
                for r in &src.roots {
                    sync_dir("", "local", r, "", None);
                }
            }
        }
        if let Ok(sqlite_stores) = store.list_route_stores("sqlite_ro", true) {
            for rs in sqlite_stores {
                match store.sync_sqlite_ro_store(&rs) {
                    Ok(sq_res) => {
                        docs_written += sq_res.docs_written;
                        docs_deleted += sq_res.docs_deleted;
                        secs_written += sq_res.sections_written;
                        for c in sq_res.touched_cwds {
                            cwd_set.insert(c);
                        }
                    }
                    Err(_) => {
                        errs += 1;
                    }
                }
            }
        }
    }

    if need_full_walk || !dirty_roots.is_empty() {
        let missing_ids = find_missing_tracked_files(&ws.checkpoints, &ws.sources, &candidates);
        if !missing_ids.is_empty() {
            if let Ok(rstats) = store.retract_files_by_ids(&missing_ids, true) {
                sess_upd += rstats.sessions_updated;
                removed += rstats.messages_removed;
                for c in rstats.touched_cwds {
                    cwd_set.insert(c);
                }
                ws.has_checkpoints = false;
            }
        }
    }

    let make_event = |kind: &str, wm: Watermark, cwds: Vec<String>| -> SyncEvent {
        SyncEvent {
            schema_version: SCHEMA_VERSION,
            event: kind.to_string(),
            phase: "done".to_string(),
            index_generation: wm.index_generation,
            max_seq: wm.max_last_index_seq,
            retracted_seq: wm.max_retracted_seq,
            cwds,
            total_files,
            processed_files: processed,
            files_scanned: scanned,
            files_skipped: skipped,
            sessions_updated: sess_upd,
            messages_written: written,
            messages_removed: removed,
            docs_written,
            docs_deleted,
            docs_moved,
            sections_written: secs_written,
            current_agent: String::new(),
            errors: errs,
            duration_ms: start.elapsed().as_millis() as i64,
        }
    };

    if !is_initial
        && scanned == 0
        && sess_upd == 0
        && written == 0
        && removed == 0
        && docs_written == 0
        && docs_deleted == 0
        && docs_moved == 0
    {
        return Ok(make_event("synced", Watermark::default(), Vec::new()));
    }
    let wm = store
        .scope_watermark(&Scope {
            all: true,
            ..Default::default()
        })
        .unwrap_or_default();
    Ok(make_event("synced", wm, sorted_set_keys(&cwd_set)))
}

fn resolve_sources(opts: &SyncOptions) -> Result<Vec<SourceRoot>, IndexError> {
    if !opts.sources.is_empty() {
        return Ok(opts.sources.clone());
    }
    let formats = if !opts.home_dir.is_empty() {
        sessioninput::installed(&opts.home_dir)
    } else {
        sessioninput::local_formats().map_err(|e| IndexError::msg(e.to_string()))?
    };
    let allow: HashSet<String> = opts
        .agents
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| a.to_string())
        .collect();
    let mut out = Vec::new();
    for f in formats {
        if (allow.is_empty() || allow.contains(&f.id)) && !f.roots.is_empty() {
            out.push(SourceRoot {
                agent: f.id,
                roots: f.roots,
            });
        }
    }
    Ok(out)
}

fn watched_dirs_changed(dirs: &HashMap<String, i64>) -> bool {
    if dirs.is_empty() {
        return true;
    }
    for (dir, &prev) in dirs {
        match fs::metadata(dir) {
            Ok(fi) if metadata_mtime_ns(&fi) == prev => {}
            _ => return true,
        }
    }
    false
}

fn refresh_hot_candidates_in_place(cands: &mut [CandidateFile]) -> bool {
    let cutoff = SystemTime::now()
        .checked_sub(HOT_FILE_WINDOW)
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    for cf in cands.iter_mut() {
        if cf.mtime_ns < cutoff && cf.format_kind != "sqlite" {
            continue;
        }
        let p = Path::new(&cf.path);
        let Ok(fi) = fs::metadata(p) else {
            return true;
        };
        cf.inode = fi_inode(p, &fi);
        cf.size = fi.len() as i64;
        cf.mtime_ns = metadata_mtime_ns(&fi);
    }
    false
}

fn walk_roots(
    cancel: &CancelToken,
    ws: &mut WatchSyncState,
    dirty_roots: Option<&HashSet<usize>>,
    priority_cwd: &str,
    store: Option<&Store>,
) -> Vec<CandidateFile> {
    let mut pri_clean = String::new();
    let mut known_pri: HashSet<String> = HashSet::new();
    if !priority_cwd.is_empty() {
        pri_clean = canonical_cwd(priority_cwd);
        if let Some(store) = store {
            let v = cwd_variants(priority_cwd);
            if !v.is_empty() {
                let _ = store.with_conn(|conn| {
                    let q = format!(
                        "SELECT f.path FROM idx_sessions s JOIN idx_files f ON f.file_id=s.primary_file_id WHERE s.cwd IN ({})",
                        sql_placeholders(v.len())
                    );
                    if let Ok(mut stmt) = conn.prepare(&q) {
                        if let Ok(rows) = stmt.query_map(params_from_iter(v.iter()), |r| {
                            r.get::<_, String>(0)
                        }) {
                            for p in rows.flatten() {
                                known_pri.insert(p);
                            }
                        }
                    }
                    Ok(())
                });
            }
        }
    }
    let pri_base = Path::new(&pri_clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let mut out = Vec::new();
    if let Some(dirty) = dirty_roots {
        for cf in &ws.cached_candidates {
            if !dirty.contains(&cf.root_idx) {
                out.push(cf.clone());
            }
        }
    } else {
        ws.watched_dirs = HashMap::with_capacity(ws.sources.len());
    }

    for (idx, src) in ws.sources.iter().enumerate() {
        if let Some(dirty) = dirty_roots {
            if !dirty.contains(&idx) {
                continue;
            }
        }
        let (cands, dirs) = walk_source_root(
            cancel,
            src,
            idx,
            &pri_clean,
            &pri_base,
            Some(&known_pri),
        );
        ws.watched_dirs.insert(idx, dirs);
        out.extend(cands);
    }

    out.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.mtime_ns.cmp(&a.mtime_ns))
            .then_with(|| a.path.cmp(&b.path))
    });
    ws.cached_candidates = out.clone();
    out
}

pub fn abs_clean_path(raw: &str) -> Option<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() {
        Some(PathBuf::from(fileidentity::clean_native(raw)))
    } else {
        std::env::current_dir().ok().map(|cwd| {
            let joined = cwd.join(p);
            PathBuf::from(fileidentity::clean_native(&joined.to_string_lossy()))
        })
    }
}

pub(crate) fn walk_source_root(
    cancel: &CancelToken,
    src: &SourceRoot,
    root_idx: usize,
    pri_clean: &str,
    pri_base: &str,
    known_pri: Option<&HashSet<String>>,
) -> (Vec<CandidateFile>, HashMap<String, i64>) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut dirs: HashMap<String, i64> = HashMap::new();
    let mut out: Vec<CandidateFile> = Vec::new();

    for root in &src.roots {
        let Some(mut abs_buf) = abs_clean_path(root) else {
            continue;
        };
        let canon = canonical_cwd(&abs_buf.to_string_lossy());
        if !canon.is_empty() {
            abs_buf = PathBuf::from(canon);
        }
        let Ok(info) = fs::symlink_metadata(&abs_buf) else {
            continue;
        };
        if info.file_type().is_symlink() {
            continue;
        }
        let abs_str = abs_buf.to_string_lossy().into_owned();
        let is_dir = info.is_dir();
        if is_dir {
            dirs.insert(abs_str.clone(), metadata_mtime_ns(&info));
            walk_dir_recursive(
                cancel,
                &abs_buf,
                &abs_buf,
                &src.agent,
                root_idx,
                pri_clean,
                pri_base,
                known_pri,
                &mut seen,
                &mut dirs,
                &mut out,
            );
        } else {
            if let Some(parent) = abs_buf.parent() {
                if let Ok(pfi) = fs::metadata(parent) {
                    dirs.insert(
                        parent.to_string_lossy().into_owned(),
                        metadata_mtime_ns(&pfi),
                    );
                }
            }
            if info.is_file() && seen.insert(abs_str.clone()) {
                let pri = compute_candidate_priority(&abs_str, &info, pri_clean, pri_base, known_pri);
                out.push(CandidateFile {
                    agent: src.agent.clone(),
                    path: abs_str.clone(),
                    format_kind: classify_format_kind(&abs_str).to_string(),
                    inode: fi_inode(&abs_buf, &info),
                    size: info.len() as i64,
                    mtime_ns: metadata_mtime_ns(&info),
                    priority: pri,
                    root_idx,
                });
            }
        }
    }
    (out, dirs)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_recursive(
    cancel: &CancelToken,
    abs_root: &Path,
    cur_dir: &Path,
    agent: &str,
    root_idx: usize,
    pri_clean: &str,
    pri_base: &str,
    known_pri: Option<&HashSet<String>>,
    seen: &mut HashSet<String>,
    dirs: &mut HashMap<String, i64>,
    out: &mut Vec<CandidateFile>,
) {
    if cancel.is_cancelled() {
        return;
    }
    let Ok(rd) = fs::read_dir(cur_dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if cancel.is_cancelled() {
            return;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let p = entry.path();
        if ft.is_dir() {
            if p != abs_root {
                let name = entry.file_name().to_string_lossy().into_owned();
                if should_skip_walk_subdir(abs_root, &p, &name, agent) {
                    continue;
                }
            }
            if let Ok(dfi) = entry.metadata() {
                dirs.insert(p.to_string_lossy().into_owned(), metadata_mtime_ns(&dfi));
            }
            walk_dir_recursive(
                cancel, abs_root, &p, agent, root_idx, pri_clean, pri_base, known_pri, seen, dirs,
                out,
            );
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let p_str = p.to_string_lossy().into_owned();
        if !sessioninput::matches_file(agent, &slash_path(&p_str)) || !seen.insert(p_str.clone()) {
            continue;
        }
        let Ok(fi) = entry.metadata() else {
            continue;
        };
        let pri = compute_candidate_priority(&p_str, &fi, pri_clean, pri_base, known_pri);
        out.push(CandidateFile {
            agent: agent.to_string(),
            path: p_str.clone(),
            format_kind: classify_format_kind(&p_str).to_string(),
            inode: fi_inode(&p, &fi),
            size: fi.len() as i64,
            mtime_ns: metadata_mtime_ns(&fi),
            priority: pri,
            root_idx,
        });
    }
}

pub fn should_skip_walk_subdir(abs_root: &Path, p: &Path, name: &str, agent: &str) -> bool {
    if matches!(
        name,
        ".git" | "node_modules" | "browser_sandbox" | "cache" | "crashes"
    ) {
        return true;
    }
    let parent = p.parent();
    let parent_base = parent
        .and_then(|d| d.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if parent_base == ".system_generated" && name != "logs" {
        return true;
    }
    if agent == "antigravity" || agent == "antigravity-cli" {
        if matches!(name, "scratch" | ".user_uploaded" | "browser_recordings") {
            return true;
        }
        if parent == Some(abs_root) && skip_antigravity_dir(name) {
            return true;
        }
        let grandparent_base = parent
            .and_then(|d| d.parent())
            .and_then(|gp| gp.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if grandparent_base == "brain" && name != ".system_generated" {
            return true;
        }
    }
    if agent == "gemini" && parent == Some(abs_root) && skip_gemini_dir(name) {
        return true;
    }
    false
}

fn compute_candidate_priority(
    p_str: &str,
    fi: &fs::Metadata,
    pri_clean: &str,
    pri_base: &str,
    known_pri: Option<&HashSet<String>>,
) -> i32 {
    if pri_clean.is_empty() {
        return 0;
    }
    let is_known = known_pri.map(|k| k.contains(p_str)).unwrap_or(false);
    if is_known || (!pri_base.is_empty() && slash_path(p_str).to_lowercase().contains(pri_base)) {
        return 2;
    }
    if let Ok(mtime) = fi.modified() {
        if SystemTime::now()
            .duration_since(mtime)
            .map(|d| d < HOT_FILE_WINDOW)
            .unwrap_or(true)
        {
            return 1;
        }
    }
    0
}

pub(crate) fn read_session_log(
    file: &CandidateFile,
    inode: i64,
    offset: i64,
    lines: usize,
    anchor: &str,
) -> Result<OffsetReadResult, IndexError> {
    read_session_log_with_rollouts(file, inode, offset, lines, anchor, None)
}

fn read_session_log_with_rollouts(
    file: &CandidateFile,
    inode: i64,
    mut offset: i64,
    mut lines: usize,
    anchor: &str,
    selected_rollouts: Option<&RolloutSet>,
) -> Result<OffsetReadResult, IndexError> {
    let mut valid = file.inode == inode && offset > 0 && offset < file.size && !anchor.is_empty();
    if valid {
        valid = match sessioninput::tail_anchor_digest(&file.path, offset) {
            Ok(current) => current == anchor,
            Err(_) => false,
        };
    }
    if !valid {
        offset = 0;
        lines = 0;
    }
    let opts = ReadOptions {
        final_replies_only: true,
        no_split: true,
        selected_rollouts: if file.agent == "codex" {
            selected_rollouts.cloned()
        } else {
            None
        },
        max_message_bytes: 0,
    };
    sessioninput::read_from_offset(&file.agent, &file.path, offset, lines, &opts)
        .map_err(|e| IndexError::msg(e.to_string()))
}

struct SyncWorkItem {
    cf: CandidateFile,
    prev: FileCheckpoint,
    parser_version: i32,
    sqlite_wm: String,
    unchanged: bool,
    need_time_repair: bool,
}

struct PendingSyncMeta {
    path: String,
    agent: String,
    format_kind: String,
    size: i64,
    parse_dur: Duration,
    err: Option<IndexError>,
}

enum ParsedSyncOutcome {
    Batch {
        batch: FileBatch,
        meta: PendingSyncMeta,
        est_bytes: usize,
    },
    TimeRepair {
        sessions_res: Result<Vec<SessionInput>, IndexError>,
        follow_up: Option<(FileBatch, PendingSyncMeta, usize)>,
    },
}

fn estimate_batch_bytes(batch: &FileBatch) -> usize {
    let mut total = 256usize;
    for s in &batch.sessions {
        total += 128;
        for m in &s.messages {
            total += m.dialogue_text.len() + 96;
        }
    }
    total
}

fn parse_file_to_batch(
    cf: &CandidateFile,
    prev: &FileCheckpoint,
    parser_version: i32,
    sqlite_wm: String,
    selected_rollouts: Option<&RolloutSet>,
) -> (FileBatch, PendingSyncMeta, usize) {
    let f_start = Instant::now();
    let read_outcome = if cf.format_kind == "jsonl" {
        read_session_log_with_rollouts(
            cf,
            prev.inode,
            prev.byte_offset,
            prev.line_count,
            &prev.tail_anchor_digest,
            selected_rollouts,
        )
        .map(|delta| {
            (
                delta.result,
                delta.new_offset,
                delta.line_count,
                delta.tail_anchor_digest,
                delta.fell_back_full,
            )
        })
    } else {
        let opts = ReadOptions {
            final_replies_only: true,
            no_split: true,
            selected_rollouts: if cf.agent == "codex" {
                selected_rollouts.cloned()
            } else {
                None
            },
            max_message_bytes: 0,
        };
        sessioninput::read_paths_with_options(&cf.agent, std::slice::from_ref(&cf.path), &opts)
            .map(|r| (r, cf.size, 0usize, String::new(), true))
            .map_err(|e| IndexError::msg(e.to_string()))
    };

    let parse_dur = f_start.elapsed();
    match read_outcome {
        Err(err) => {
            let err_cp = FileCheckpoint {
                file_id: prev.file_id,
                agent: cf.agent.clone(),
                path: cf.path.clone(),
                format_kind: cf.format_kind.clone(),
                inode: cf.inode,
                size_bytes: cf.size,
                mtime_ns: cf.mtime_ns,
                sqlite_watermark: sqlite_wm,
                lifecycle_state: "active".to_string(),
                last_error: err.to_string(),
                ..Default::default()
            };
            let batch = FileBatch {
                file: err_cp,
                sessions: Vec::new(),
                full_session_scan: false,
            };
            let meta = PendingSyncMeta {
                path: cf.path.clone(),
                agent: cf.agent.clone(),
                format_kind: cf.format_kind.clone(),
                size: cf.size,
                parse_dur,
                err: Some(err),
            };
            (batch, meta, 256)
        }
        Ok((res, new_offset, line_count, tail_anchor, full_scan)) => {
            let loc_kind = locator_kind_for_format(&cf.format_kind);
            let life_state = if cf.format_kind == "zst" || cf.format_kind == "zip" {
                "archived"
            } else {
                "active"
            };
            let mut batch = FileBatch {
                file: FileCheckpoint {
                    file_id: prev.file_id,
                    agent: cf.agent.clone(),
                    path: cf.path.clone(),
                    format_kind: cf.format_kind.clone(),
                    inode: cf.inode,
                    size_bytes: cf.size,
                    mtime_ns: cf.mtime_ns,
                    byte_offset: new_offset,
                    line_count,
                    tail_anchor_digest: tail_anchor,
                    sqlite_watermark: sqlite_wm,
                    parser_version,
                    lifecycle_state: life_state.to_string(),
                    ..Default::default()
                },
                sessions: Vec::with_capacity(res.sessions.len()),
                full_session_scan: full_scan,
            };
            for s in res.sessions {
                batch
                    .sessions
                    .push(project_session(s, loc_kind, life_state));
            }
            let est = estimate_batch_bytes(&batch);
            let meta = PendingSyncMeta {
                path: cf.path.clone(),
                agent: cf.agent.clone(),
                format_kind: cf.format_kind.clone(),
                size: cf.size,
                parse_dur,
                err: None,
            };
            (batch, meta, est)
        }
    }
}

fn parse_sync_work_item(
    item: &SyncWorkItem,
    selected_rollouts: Option<&RolloutSet>,
) -> ParsedSyncOutcome {
    if item.need_time_repair {
        let sessions_res = export_sessions(&item.cf.agent, std::slice::from_ref(&item.cf.path));
        let follow_up = if sessions_res.is_ok() && !item.unchanged {
            let mut updated_prev = item.prev.clone();
            updated_prev.parser_version = item.parser_version;
            Some(parse_file_to_batch(
                &item.cf,
                &updated_prev,
                item.parser_version,
                item.sqlite_wm.clone(),
                selected_rollouts,
            ))
        } else {
            None
        };
        return ParsedSyncOutcome::TimeRepair {
            sessions_res,
            follow_up,
        };
    }
    let (batch, meta, est_bytes) = parse_file_to_batch(
        &item.cf,
        &item.prev,
        item.parser_version,
        item.sqlite_wm.clone(),
        selected_rollouts,
    );
    ParsedSyncOutcome::Batch {
        batch,
        meta,
        est_bytes,
    }
}

pub(crate) fn project_session(s: Session, loc_kind: &str, life_state: &str) -> SessionInput {
    let (parent_uid, parent_rel) = if let Some(p0) = s.parents.first() {
        (
            format!("{}:{}", s.format, p0.session_id),
            p0.relation.clone(),
        )
    } else {
        (String::new(), String::new())
    };
    let mut messages = Vec::with_capacity(s.records.len());
    for (idx, rec) in s.records.into_iter().enumerate() {
        let mut loc_map = BTreeMap::new();
        if rec.byte_offset > 0 || rec.byte_len > 0 {
            loc_map.insert("byteLen".to_string(), json!(rec.byte_len));
            loc_map.insert("byteOffset".to_string(), json!(rec.byte_offset));
        }
        if rec.line_no > 0 {
            loc_map.insert("lineNo".to_string(), json!(rec.line_no));
        }
        let native_msg_id = if !rec.native_msg_id.is_empty() {
            rec.native_msg_id
        } else {
            rec.id
        };
        messages.push(MessageInput {
            message_uid: rec.locator,
            ordinal: (idx + 1) as i32,
            native_msg_id,
            role: rec.role,
            turn_kind: rec.turn_kind,
            created_at: rec.event_at,
            dialogue_text: rec.content,
            locator_kind: loc_kind.to_string(),
            source_locator: encode_locator_json(&loc_map),
        });
    }
    SessionInput {
        session_uid: format!("{}:{}", s.format, s.id),
        agent: s.format,
        native_session_id: s.id,
        parent_session_uid: parent_uid,
        parent_relation: parent_rel,
        origin_kind: s.origin_kind,
        title: s.title,
        project_name: s.project_name,
        cwd: canonical_cwd(&s.cwd),
        git_branch: s.git_branch,
        primary_model: s.primary_model,
        status: session_status_for(&s.status, life_state),
        device_id: String::new(),
        store_id: String::new(),
        workspace_key: String::new(),
        refs: s.refs,
        withdrawn_uids: s.withdrawn,
        messages,
    }
}

pub fn export_sessions(format: &str, paths: &[String]) -> Result<Vec<SessionInput>, IndexError> {
    let opts = ReadOptions {
        final_replies_only: true,
        no_split: true,
        selected_rollouts: None,
        max_message_bytes: 0,
    };
    if !paths.is_empty() {
        if let Some(par_sessions) = try_export_sessions_parallel(format, paths) {
            return Ok(par_sessions);
        }
    }
    let result = sessioninput::read_paths_with_options(format, paths, &opts)
        .map_err(|e| IndexError::msg(e.to_string()))?;
    project_export(result)
}

fn collect_export_dir_files(
    cur: &Path,
    root: &Path,
    f: &sessioninput::Format,
    seen: &mut HashSet<String>,
    out: &mut Vec<String>,
) -> Option<()> {
    let rd = fs::read_dir(cur).ok()?;
    let mut entries = Vec::new();
    for item in rd {
        entries.push(item.ok()?);
    }
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        let p = entry.path();
        let ft = entry.file_type().ok()?;
        if ft.is_dir() {
            let name = entry.file_name();
            if p != root && (name == ".git" || name == "node_modules") {
                continue;
            }
            collect_export_dir_files(&p, root, f, seen, out)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let p_str = p.to_string_lossy().into_owned();
        if !f.matches(&slash_path(&p_str)) {
            continue;
        }
        if classify_format_kind(&p_str) == "sqlite" || !f.snapshot_group(&p_str).is_empty() {
            return None;
        }
        if seen.insert(p_str.clone()) {
            out.push(p_str);
        }
    }
    Some(())
}

fn try_export_sessions_parallel(format: &str, paths: &[String]) -> Option<Vec<SessionInput>> {
    let f = sessioninput::format_by_id(format)?;
    if matches!(f.id.as_str(), "deepseek-harness" | "vibe" | "grok" | "tau")
        || f.family == "antigravity"
    {
        return None;
    }
    let mut canon_paths: Vec<String> = Vec::with_capacity(paths.len().max(16));
    let mut seen_paths: HashSet<String> = HashSet::with_capacity(paths.len().max(16));
    let mut canon_dirs: HashMap<PathBuf, PathBuf> = HashMap::with_capacity(8);
    for p in paths {
        let abs = fileidentity::abs_lexical(p).unwrap_or_else(|| p.clone());
        let sym_meta = fs::symlink_metadata(&abs).ok()?;
        if sym_meta.file_type().is_symlink() {
            return None;
        }
        if sym_meta.is_dir() {
            let canon = fs::canonicalize(&abs).ok()?;
            collect_export_dir_files(&canon, &canon, &f, &mut seen_paths, &mut canon_paths)?;
        } else if sym_meta.is_file() {
            let abs_path = Path::new(&abs);
            let canon = match (abs_path.parent(), abs_path.file_name()) {
                (Some(parent), Some(fname)) if !parent.as_os_str().is_empty() => {
                    let cp = if let Some(existing) = canon_dirs.get(parent) {
                        existing.clone()
                    } else {
                        let resolved = fs::canonicalize(parent).ok()?;
                        canon_dirs.insert(parent.to_path_buf(), resolved.clone());
                        resolved
                    };
                    cp.join(fname)
                }
                _ => fs::canonicalize(&abs).ok()?,
            };
            let canon_str = canon.to_string_lossy().into_owned();
            if !f.snapshot_group(&canon_str).is_empty() {
                return None;
            }
            if seen_paths.insert(canon_str.clone()) {
                canon_paths.push(canon_str);
            }
        } else {
            return None;
        }
    }
    if canon_paths.len() < 4 {
        return None;
    }
    canon_paths.sort();

    let selected_rollouts = if f.family == "rollout" {
        Some(sessioninput::new_rollout_set(&canon_paths))
    } else {
        None
    };
    let par_opts = ReadOptions {
        final_replies_only: true,
        no_split: true,
        selected_rollouts,
        max_message_bytes: 0,
    };
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    if max_workers <= 1 {
        return None;
    }

    let mut seen_session_ids: HashSet<String> = HashSet::with_capacity(canon_paths.len());
    let mut projected: Vec<(String, SessionInput)> = Vec::with_capacity(canon_paths.len());
    const CHUNK_SIZE: usize = 64;

    for chunk in canon_paths.chunks(CHUNK_SIZE) {
        let n_chunk = chunk.len();
        let workers = max_workers.min(n_chunk);
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let aborted = std::sync::atomic::AtomicBool::new(false);
        let mut slots: Vec<Option<Vec<(String, String, SessionInput)>>> =
            (0..n_chunk).map(|_| None).collect();
        let slots_mu = parking_lot::Mutex::new(&mut slots);
        let opts_ref = &par_opts;

        std::thread::scope(|s| {
            for _ in 0..workers {
                let idx_ref = &next_idx;
                let abort_ref = &aborted;
                let out_ref = &slots_mu;
                s.spawn(move || {
                    let mut cwd_cache: HashMap<String, String> = HashMap::with_capacity(8);
                    loop {
                        if abort_ref.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n_chunk {
                            break;
                        }
                        let res = match sessioninput::read_paths_with_options(
                            format,
                            std::slice::from_ref(&chunk[i]),
                            opts_ref,
                        ) {
                            Ok(r) if r.diagnostics.is_empty() => r,
                            _ => {
                                abort_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                break;
                            }
                        };
                        let mut items = Vec::with_capacity(res.sessions.len());
                        for mut sess in res.sessions {
                            let source_id = sess.source_id.clone();
                            let raw_id = sess.id.clone();
                            let kind = sess
                                .artifacts
                                .first()
                                .map(|a| locator_kind_for_format(classify_format_kind(a)))
                                .unwrap_or("opaque");
                            let raw_cwd = std::mem::take(&mut sess.cwd);
                            let canon_c = if raw_cwd.is_empty() {
                                String::new()
                            } else if let Some(c) = cwd_cache.get(&raw_cwd) {
                                c.clone()
                            } else {
                                let c = canonical_cwd(&raw_cwd);
                                cwd_cache.insert(raw_cwd, c.clone());
                                c
                            };
                            let mut proj = project_session(sess, kind, "active");
                            proj.cwd = canon_c;
                            items.push((source_id, raw_id, proj));
                        }
                        out_ref.lock()[i] = Some(items);
                    }
                });
            }
        });

        if aborted.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        for slot in slots {
            let items = slot?;
            for (source_id, raw_id, sess_in) in items {
                if !seen_session_ids.insert(raw_id) {
                    return None;
                }
                projected.push((source_id, sess_in));
            }
        }
    }

    projected.sort_by(|a, b| a.0.cmp(&b.0));
    Some(projected.into_iter().map(|(_, s)| s).collect())
}

pub(crate) fn project_export(result: ReadResult) -> Result<Vec<SessionInput>, IndexError> {
    if !result.diagnostics.is_empty() {
        return Err(IndexError::msg("incomplete session snapshot"));
    }
    let mut sessions = Vec::with_capacity(result.sessions.len());
    for s in result.sessions {
        let kind = s
            .artifacts
            .first()
            .map(|a| locator_kind_for_format(classify_format_kind(a)))
            .unwrap_or("opaque");
        sessions.push(project_session(s, kind, "active"));
    }
    Ok(sessions)
}

pub fn classify_format_kind(path: &str) -> &'static str {
    let lower = path.to_lowercase();
    let base_lower = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    if lower.ends_with(".zst") || lower.ends_with(".zstd") {
        "zst"
    } else if lower.ends_with(".zip") {
        "zip"
    } else if lower.ends_with(".db")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".vscdb")
    {
        "sqlite"
    } else if lower.ends_with(".jsonl")
        || lower.ends_with(".ndjson")
        || base_lower.contains(".jsonl.")
    {
        "jsonl"
    } else if lower.ends_with(".json") || lower.ends_with(".chat") {
        "json"
    } else if lower.ends_with(".md") || lower.ends_with(".txt") || lower.ends_with(".html") {
        "text"
    } else {
        "opaque"
    }
}

fn find_missing_tracked_files(
    checkpoints: &HashMap<String, FileCheckpoint>,
    sources: &[SourceRoot],
    candidates: &[CandidateFile],
) -> Vec<i64> {
    let live_paths: HashSet<&str> = candidates.iter().map(|c| c.path.as_str()).collect();
    let mut root_prefixes: Vec<String> = Vec::new();
    for src in sources {
        for r in &src.roots {
            if let Some(mut abs_buf) = abs_clean_path(r) {
                let canon = canonical_cwd(&abs_buf.to_string_lossy());
                if !canon.is_empty() {
                    abs_buf = PathBuf::from(canon);
                }
                if fs::metadata(&abs_buf).is_ok() {
                    root_prefixes
                        .push(fileidentity::clean_native(&abs_buf.to_string_lossy()));
                }
            }
        }
    }
    if root_prefixes.is_empty() {
        return Vec::new();
    }
    let sep = std::path::MAIN_SEPARATOR_STR;
    let mut missing = Vec::new();
    for (p, cp) in checkpoints {
        if cp.lifecycle_state == "missing" || live_paths.contains(p.as_str()) {
            continue;
        }
        let clean_p = fileidentity::clean_native(p);
        let under_any = root_prefixes
            .iter()
            .any(|rp| &clean_p == rp || clean_p.starts_with(&format!("{rp}{sep}")));
        if under_any {
            if let Err(e) = fs::metadata(p) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    missing.push(cp.file_id);
                }
            }
        }
    }
    missing
}
