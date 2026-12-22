use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use indexdb::sync::{abs_clean_path, should_skip_walk_subdir};
use indexdb::{
    default_db_path, deserialize_null_default, export_changes, export_sessions, rebuild_store,
    sync_store, AgentStats, CancelToken, ColdArchiveOptions, ExportRequest, Guard, IndexError,
    IngestBatch, QueryRequest, QueryResult, ResolveRequest, RouteStore, Scope, SearchRequest,
    SourceRoot, Store, SyncEvent, SyncOptions, WorkspaceFilter, SCHEMA_VERSION,
};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use serde_json::json;

const VERSION: &str = env!("MNEMON_BUILD_VERSION");

#[cfg(unix)]
static SIGNAL_CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(unix)]
extern "C" fn on_term_signal(_sig: i32) {
    SIGNAL_CANCELLED.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(unix)]
fn command_uses_cancel_watcher(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("sync" | "discover") => true,
        Some("export") => args[1..]
            .iter()
            .any(|a| a == "-changes" || a == "--changes" || a.starts_with("-changes=") || a.starts_with("--changes=")),
        Some("query") => args[1..].iter().any(|a| {
            a == "-serve-stdio"
                || a == "--serve-stdio"
                || a.starts_with("-serve-stdio=")
                || a.starts_with("--serve-stdio=")
        }),
        _ => false,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cancel = CancelToken::new();
    #[cfg(unix)]
    if command_uses_cancel_watcher(&args) {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        // SAFETY: registering an async-signal-safe handler that only sets an AtomicBool.
        unsafe {
            signal(SIGINT, on_term_signal);
            signal(SIGTERM, on_term_signal);
        }
        let watcher_cancel = cancel.clone();
        thread::spawn(move || loop {
            if SIGNAL_CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
                watcher_cancel.cancel();
                break;
            }
            if watcher_cancel.wait_timeout(Duration::from_millis(25)) {
                break;
            }
        });
    }
    #[cfg(unix)]
    let code = {
        use std::os::unix::io::FromRawFd;
        // SAFETY: fd 1 is standard output; ManuallyDrop guarantees we never close fd 1 on drop.
        // Writing directly to raw fd 1 bypasses std::io::Stdout's 1,024-byte LineWriter splitting.
        let mut raw_stdout = std::mem::ManuallyDrop::new(unsafe { fs::File::from_raw_fd(1) });
        run_with_cancel(
            &cancel,
            &args,
            Box::new(io::stdin()),
            &mut *raw_stdout,
            &mut io::stderr(),
        )
    };
    #[cfg(not(unix))]
    let code = run_with_cancel(
        &cancel,
        &args,
        Box::new(io::stdin()),
        &mut io::stdout(),
        &mut io::stderr(),
    );
    cancel.cancel();
    std::process::exit(code);
}

pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    run_with_io(args, Box::new(io::stdin()), stdout, stderr)
}

pub fn run_with_io(
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let cancel = CancelToken::new();
    run_with_cancel(&cancel, args, stdin, stdout, stderr)
}

fn run_with_cancel(
    cancel: &CancelToken,
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match dispatch(cancel, args, stdin, stdout) {
        Ok(()) => 0,
        Err(err) => {
            write_json(stderr, &json!({ "error": err }));
            1
        }
    }
}

fn dispatch(
    cancel: &CancelToken,
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-v") {
        writeln!(stdout, "mnemon-index version {VERSION}").map_err(|e| e.to_string())?;
        let _ = stdout.flush();
        return Ok(());
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        writeln!(
            stdout,
            "mnemon-index — unified multi-format local/hub SQLite index (Layer 3, Schema v3)\nCommands: sync | query | search | resolve | status | discover | export | ingest | stores | archive"
        )
        .map_err(|e| e.to_string())?;
        writeln!(stdout, "  -v, --version  Print the build version").map_err(|e| e.to_string())?;
        let _ = stdout.flush();
        return Ok(());
    }
    match args[0].as_str() {
        "sync" => run_sync(cancel, &args[1..], stdin, stdout),
        "query" => run_query(cancel, &args[1..], stdin, stdout),
        "search" => run_search(&args[1..], stdout),
        "resolve" => run_resolve(&args[1..], stdout),
        "status" => run_status(&args[1..], stdout),
        "discover" => run_discover(cancel, &args[1..], stdout),
        "export" => run_export(cancel, &args[1..], stdin, stdout),
        "ingest" => run_ingest(&args[1..], stdin, stdout),
        "stores" => run_stores(&args[1..], stdin, stdout),
        "archive" => run_archive(&args[1..], stdout),
        other => Err(format!(
            "unknown subcommand {:?} (expected sync, query, search, resolve, status, discover, export, ingest, stores, archive)",
            other
        )),
    }
}

#[derive(Clone)]
enum FlagValue {
    Str(String),
    Bool(bool),
    Int(i32),
    Int64(i64),
}

struct GoFlagSet {
    flags: HashMap<String, FlagValue>,
    positional: Vec<String>,
}

impl GoFlagSet {
    fn new() -> Self {
        Self {
            flags: HashMap::new(),
            positional: Vec::new(),
        }
    }

    fn add_str(&mut self, name: &str, default: &str) {
        self.flags
            .insert(name.to_string(), FlagValue::Str(default.to_string()));
    }

    fn add_bool(&mut self, name: &str, default: bool) {
        self.flags
            .insert(name.to_string(), FlagValue::Bool(default));
    }

    fn add_int(&mut self, name: &str, default: i32) {
        self.flags.insert(name.to_string(), FlagValue::Int(default));
    }

    fn add_int64(&mut self, name: &str, default: i64) {
        self.flags
            .insert(name.to_string(), FlagValue::Int64(default));
    }

    fn parse(&mut self, args: &[String]) -> Result<(), String> {
        let mut i = 0usize;
        while i < args.len() {
            let s = &args[i];
            if s.len() < 2 || !s.starts_with('-') {
                self.positional.extend_from_slice(&args[i..]);
                break;
            }
            if s == "--" {
                self.positional.extend_from_slice(&args[i + 1..]);
                break;
            }
            let num_minuses = if s.starts_with("--") { 2 } else { 1 };
            let rest = &s[num_minuses..];
            if rest.is_empty() || rest.starts_with('-') || rest.starts_with('=') {
                return Err(format!("bad flag syntax: {s}"));
            }
            let (name, inline_val) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (rest, None),
            };
            if name == "help" || name == "h" {
                return Err("flag: help requested".to_string());
            }
            let Some(cur) = self.flags.get(name).cloned() else {
                return Err(format!("flag provided but not defined: -{name}"));
            };
            match cur {
                FlagValue::Bool(_) => {
                    let b = if let Some(v) = inline_val {
                        parse_go_bool(v)
                            .ok_or_else(|| format!("invalid boolean value {:?} for -{name}", v))?
                    } else {
                        true
                    };
                    self.flags.insert(name.to_string(), FlagValue::Bool(b));
                    i += 1;
                }
                FlagValue::Str(_) => {
                    let val = if let Some(v) = inline_val {
                        i += 1;
                        v.to_string()
                    } else if i + 1 < args.len() {
                        let v = args[i + 1].clone();
                        i += 2;
                        v
                    } else {
                        return Err(format!("flag needs an argument: -{name}"));
                    };
                    self.flags.insert(name.to_string(), FlagValue::Str(val));
                }
                FlagValue::Int(_) => {
                    let raw = if let Some(v) = inline_val {
                        i += 1;
                        v.to_string()
                    } else if i + 1 < args.len() {
                        let v = args[i + 1].clone();
                        i += 2;
                        v
                    } else {
                        return Err(format!("flag needs an argument: -{name}"));
                    };
                    let parsed = raw
                        .parse::<i32>()
                        .map_err(|_| format!("invalid value {:?} for flag -{name}", raw))?;
                    self.flags.insert(name.to_string(), FlagValue::Int(parsed));
                }
                FlagValue::Int64(_) => {
                    let raw = if let Some(v) = inline_val {
                        i += 1;
                        v.to_string()
                    } else if i + 1 < args.len() {
                        let v = args[i + 1].clone();
                        i += 2;
                        v
                    } else {
                        return Err(format!("flag needs an argument: -{name}"));
                    };
                    let parsed = raw
                        .parse::<i64>()
                        .map_err(|_| format!("invalid value {:?} for flag -{name}", raw))?;
                    self.flags
                        .insert(name.to_string(), FlagValue::Int64(parsed));
                }
            }
        }
        Ok(())
    }

    fn get_str(&self, name: &str) -> String {
        match self.flags.get(name) {
            Some(FlagValue::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    fn get_bool(&self, name: &str) -> bool {
        match self.flags.get(name) {
            Some(FlagValue::Bool(b)) => *b,
            _ => false,
        }
    }

    fn get_int(&self, name: &str) -> i32 {
        match self.flags.get(name) {
            Some(FlagValue::Int(v)) => *v,
            _ => 0,
        }
    }

    fn get_int64(&self, name: &str) -> i64 {
        match self.flags.get(name) {
            Some(FlagValue::Int64(v)) => *v,
            _ => 0,
        }
    }

    fn args(&self) -> &[String] {
        &self.positional
    }
}

fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn resolve_db_path(db_path: &str) -> Result<String, String> {
    if !db_path.is_empty() {
        Ok(db_path.to_string())
    } else {
        default_db_path().map_err(err_str)
    }
}

fn bind_scope_flags(fs: &mut GoFlagSet) {
    fs.add_str("cwd", "");
    fs.add_str("sessions", "");
    fs.add_str("scope", "");
    fs.add_bool("include-automated", false);
}

fn extract_scope(fs: &GoFlagSet) -> Scope {
    let cwd = fs.get_str("cwd");
    let sessions_raw = fs.get_str("sessions");
    let scope_mode = fs.get_str("scope");
    let include_automated = fs.get_bool("include-automated");
    let mut session_uids = Vec::new();
    for s in sessions_raw.split(',') {
        let s = s.trim();
        if !s.is_empty() {
            session_uids.push(s.to_string());
        }
    }
    Scope {
        workspaces: None,
        cwd,
        session_uids,
        all: scope_mode.eq_ignore_ascii_case("all"),
        include_automated,
    }
}

fn err_str(e: IndexError) -> String {
    e.to_string()
}

fn run_sync(
    cancel: &CancelToken,
    args: &[String],
    mut stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("priority-cwd", "");
    fs.add_str("agent", "");
    fs.add_str("sources-json", "");
    fs.add_str("home", "");
    fs.add_bool("watch", false);
    fs.add_bool("rebuild", false);
    fs.add_bool("exit-on-stdin-eof", false);
    fs.add_bool("progress", false);
    fs.add_int("watch-interval-ms", 1500);
    fs.parse(args)?;

    let db_path = fs.get_str("db");
    let priority_cwd = fs.get_str("priority-cwd");
    let agents_flag = fs.get_str("agent");
    let sources_json = fs.get_str("sources-json");
    let home_dir = fs.get_str("home");
    let watch = fs.get_bool("watch");
    let rebuild = fs.get_bool("rebuild");
    let exit_on_stdin_eof = fs.get_bool("exit-on-stdin-eof");
    let emit_progress = fs.get_bool("progress");
    let interval_ms = fs.get_int("watch-interval-ms");

    let sync_cancel = cancel.clone();
    if exit_on_stdin_eof {
        let eof_cancel = sync_cancel.clone();
        thread::spawn(move || {
            let mut sink = [0u8; 4096];
            while let Ok(n) = stdin.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
            eof_cancel.cancel();
        });
    }

    let store = if rebuild {
        rebuild_store(&db_path).map_err(err_str)?
    } else {
        Store::open(&db_path).map_err(err_str)?
    };

    let mut agents = Vec::new();
    for a in agents_flag.split(',') {
        let a = a.trim();
        if !a.is_empty() {
            agents.push(a.to_string());
        }
    }
    let mut sources: Vec<SourceRoot> = Vec::new();
    if !sources_json.trim().is_empty() {
        sources = serde_json::from_str(&sources_json)
            .map_err(|e| format!("parse --sources-json: {e}"))?;
    }

    let watch_interval = if interval_ms <= 0 {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(interval_ms as u64)
    };

    if watch || emit_progress {
        let (tx, rx) = std::sync::mpsc::channel::<SyncEvent>();
        let on_event: Arc<dyn Fn(SyncEvent) + Send + Sync> = Arc::new(move |ev: SyncEvent| {
            let _ = tx.send(ev);
        });
        let opts = SyncOptions {
            agents,
            sources,
            home_dir,
            priority_cwd,
            rebuild,
            watch,
            emit_progress: !watch && emit_progress,
            watch_interval,
            cancel: sync_cancel,
            on_event: Some(on_event),
        };
        let ev_res = thread::scope(|s| {
            let sync_handle = s.spawn(|| sync_store(&store, opts));
            while let Ok(ev) = rx.recv() {
                write_json(stdout, &ev);
            }
            sync_handle
                .join()
                .unwrap_or_else(|_| Err(IndexError::msg("sync worker thread panicked")))
        });
        let _ = store.close();
        let ev = ev_res.map_err(err_str)?;
        if !watch {
            write_json(stdout, &ev);
        }
        return Ok(());
    }

    let opts = SyncOptions {
        agents,
        sources,
        home_dir,
        priority_cwd,
        rebuild,
        watch: false,
        emit_progress: false,
        watch_interval,
        cancel: sync_cancel,
        on_event: None,
    };
    let ev_res = sync_store(&store, opts);
    let _ = store.close();
    let ev = ev_res.map_err(err_str)?;
    write_json(stdout, &ev);
    Ok(())
}

fn run_query(
    cancel: &CancelToken,
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("sql", "");
    fs.add_str("horizon-db", "");
    fs.add_int("max-rows", 200);
    fs.add_int("timeout-ms", 3000);
    fs.add_bool("serve-stdio", false);
    fs.add_bool("concurrent", false);
    bind_scope_flags(&mut fs);
    fs.parse(args)?;

    let db_path = resolve_db_path(&fs.get_str("db"))?;
    let horizon_db = fs.get_str("horizon-db");
    let max_rows_raw = fs.get_int("max-rows");
    let max_rows = if max_rows_raw > 0 {
        max_rows_raw as usize
    } else {
        0
    };
    let timeout_ms = fs.get_int("timeout-ms");
    let serve_stdio = fs.get_bool("serve-stdio");
    let concurrent = fs.get_bool("concurrent");

    if serve_stdio {
        return run_query_serve_stdio(
            cancel,
            &db_path,
            &horizon_db,
            max_rows,
            timeout_ms,
            concurrent,
            stdin,
            stdout,
        );
    }

    let mut sql_str = fs.get_str("sql");
    if sql_str.trim().is_empty() && !fs.args().is_empty() {
        sql_str = fs.args().join(" ");
    }
    if sql_str.trim().is_empty() {
        return Err("query: --sql is required".to_string());
    }

    let guard = Guard::new(&db_path, &horizon_db);
    let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
    let res = guard.query(QueryRequest {
        sql: sql_str,
        scope: extract_scope(&fs),
        max_rows,
        timeout,
        horizon_db,
        lazy_projection: true,
    });
    let _ = guard.close();
    let res = res.map_err(err_str)?;
    write_json(stdout, &res);
    Ok(())
}

fn run_search(args: &[String], stdout: &mut dyn Write) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("query", "");
    fs.add_str("session", "");
    fs.add_int64("min-seq", 0);
    fs.add_int("limit", 20);
    fs.add_str("mode", "log");
    fs.add_int("timeout-ms", 3000);
    bind_scope_flags(&mut fs);
    fs.parse(args)?;

    let db_path = resolve_db_path(&fs.get_str("db"))?;
    let guard = Guard::new(&db_path, "");
    let timeout_ms = fs.get_int("timeout-ms");
    let res = guard.search(SearchRequest {
        query: fs.get_str("query"),
        scope: extract_scope(&fs),
        session_uid: fs.get_str("session"),
        min_seq: fs.get_int64("min-seq"),
        limit: fs.get_int("limit") as isize,
        mode: fs.get_str("mode"),
        timeout: Duration::from_millis(timeout_ms.max(0) as u64),
    });
    let _ = guard.close();
    let res = res.map_err(err_str)?;
    write_json(stdout, &res);
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize)]
struct StdioSearchSpec {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    query: String,
    #[serde(
        rename = "sessionUid",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    session_uid: String,
    #[serde(
        rename = "minSeq",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    min_seq: i64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    limit: isize,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    mode: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct StdioQueryRequest {
    #[serde(default)]
    workspaces: Option<WorkspaceFilter>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    op: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    sql: String,
    #[serde(default)]
    search: Option<StdioSearchSpec>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cwd: String,
    #[serde(default)]
    sessions: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    scope: String,
    #[serde(
        rename = "includeAutomated",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    include_automated: bool,
    #[serde(
        rename = "horizonDb",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    horizon_db: String,
    #[serde(
        rename = "maxRows",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    max_rows: isize,
    #[serde(
        rename = "timeoutMs",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    timeout_ms: i32,
    #[serde(rename = "lazyProjection", default)]
    lazy_projection: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StdioQueryResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<QueryResult>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    error: String,
}

#[allow(clippy::too_many_arguments)]
fn run_query_serve_stdio(
    cancel: &CancelToken,
    db_path: &str,
    default_horizon_db: &str,
    default_max_rows: usize,
    default_timeout_ms: i32,
    concurrent: bool,
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let guard = Arc::new(Guard::new(db_path, default_horizon_db));
    let default_hz = default_horizon_db.to_string();

    let handle_one = |g: &Guard, r: StdioQueryRequest| -> StdioQueryResponse {
        let all = r.workspaces.is_none() && r.scope.eq_ignore_ascii_case("all");
        let scope = Scope {
            workspaces: r.workspaces,
            cwd: r.cwd,
            session_uids: r.sessions.unwrap_or_default(),
            all,
            include_automated: r.include_automated,
        };
        let eff_timeout_ms = if r.timeout_ms != 0 {
            r.timeout_ms
        } else {
            default_timeout_ms
        };
        let timeout = Duration::from_millis(eff_timeout_ms.max(0) as u64);

        if r.op.trim().eq_ignore_ascii_case("watermark") {
            return match g.watermark(&scope, timeout) {
                Ok(wm) => StdioQueryResponse {
                    id: r.id,
                    result: Some(QueryResult {
                        schema_version: SCHEMA_VERSION,
                        columns: None,
                        rows: None,
                        row_count: 0,
                        truncated: false,
                        watermark: wm,
                        cache_hit: false,
                        duration_ms: 0.0,
                    }),
                    error: String::new(),
                },
                Err(e) => StdioQueryResponse {
                    id: r.id,
                    result: None,
                    error: e.to_string(),
                },
            };
        }

        if r.op.trim().eq_ignore_ascii_case("search") || r.search.is_some() {
            let Some(spec) = r.search else {
                return StdioQueryResponse {
                    id: r.id,
                    result: None,
                    error: "search.query is required".to_string(),
                };
            };
            if spec.query.trim().is_empty() {
                return StdioQueryResponse {
                    id: r.id,
                    result: None,
                    error: "search.query is required".to_string(),
                };
            }
            return match g.search(SearchRequest {
                query: spec.query,
                scope,
                session_uid: spec.session_uid,
                min_seq: spec.min_seq,
                limit: spec.limit,
                mode: spec.mode,
                timeout,
            }) {
                Ok(res) => StdioQueryResponse {
                    id: r.id,
                    result: Some(res),
                    error: String::new(),
                },
                Err(e) => StdioQueryResponse {
                    id: r.id,
                    result: None,
                    error: e.to_string(),
                },
            };
        }

        if r.sql.trim().is_empty() {
            return StdioQueryResponse {
                id: r.id,
                result: None,
                error: "sql is required".to_string(),
            };
        }
        let max_rows = if r.max_rows != 0 {
            if r.max_rows > 0 {
                r.max_rows as usize
            } else {
                0
            }
        } else {
            default_max_rows
        };
        let hz = if !r.horizon_db.trim().is_empty() {
            r.horizon_db.trim().to_string()
        } else {
            default_hz.clone()
        };
        let lazy = r.lazy_projection.unwrap_or(true);
        match g.query(QueryRequest {
            sql: r.sql,
            scope,
            max_rows,
            timeout,
            horizon_db: hz,
            lazy_projection: lazy,
        }) {
            Ok(res) => StdioQueryResponse {
                id: r.id,
                result: Some(res),
                error: String::new(),
            },
            Err(e) => StdioQueryResponse {
                id: r.id,
                result: None,
                error: e.to_string(),
            },
        }
    };

    let reader = BufReader::new(stdin);
    let mut out_buf = Vec::with_capacity(4096);
    if !concurrent {
        for line_res in reader.lines() {
            if cancel.is_cancelled() {
                break;
            }
            let line = line_res.map_err(|e| e.to_string())?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = match serde_json::from_str::<StdioQueryRequest>(trimmed) {
                Ok(req) => handle_one(&guard, req),
                Err(e) => StdioQueryResponse {
                    id: String::new(),
                    result: None,
                    error: format!("invalid request json: {e}"),
                },
            };
            out_buf.clear();
            if serde_json::to_writer(&mut out_buf, &resp).is_ok() {
                out_buf.push(b'\n');
                let _ = stdout.write_all(&out_buf);
                let _ = stdout.flush();
            }
        }
    } else {
        const CONCURRENT_WORKERS: usize = 4;
        const MAX_QUEUE_DEPTH: usize = 16;
        let (tx, rx) = std::sync::mpsc::channel::<StdioQueryResponse>();
        let work_q = Arc::new((
            Mutex::new((std::collections::VecDeque::<StdioQueryRequest>::with_capacity(MAX_QUEUE_DEPTH), false)),
            Condvar::new(),
            Condvar::new(),
        ));
        let guard_ref = &guard;
        let handle_ref = &handle_one;
        let reader_res = thread::scope(|s| -> Result<(), String> {
            for _ in 0..CONCURRENT_WORKERS {
                let q_worker = Arc::clone(&work_q);
                let tx_worker = tx.clone();
                s.spawn(move || loop {
                    let req = {
                        let (lock, cvar_nonempty, cvar_notfull) = &*q_worker;
                        let mut state = lock.lock();
                        loop {
                            if let Some(r) = state.0.pop_front() {
                                cvar_notfull.notify_one();
                                break r;
                            }
                            if state.1 {
                                return;
                            }
                            cvar_nonempty.wait(&mut state);
                        }
                    };
                    let resp = handle_ref(guard_ref, req);
                    let _ = tx_worker.send(resp);
                });
            }
            let q_reader = Arc::clone(&work_q);
            let tx_reader = tx;
            let reader_handle = s.spawn(move || -> Result<(), String> {
                struct CloseQueueGuard(
                    Arc<(
                        Mutex<(std::collections::VecDeque<StdioQueryRequest>, bool)>,
                        Condvar,
                        Condvar,
                    )>,
                );
                impl Drop for CloseQueueGuard {
                    fn drop(&mut self) {
                        let (lock, cvar_nonempty, _) = &*self.0;
                        let mut state = lock.lock();
                        state.1 = true;
                        cvar_nonempty.notify_all();
                    }
                }
                let _close_guard = CloseQueueGuard(Arc::clone(&q_reader));
                for line_res in reader.lines() {
                    if cancel.is_cancelled() {
                        break;
                    }
                    let line = line_res.map_err(|e| e.to_string())?;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req = match serde_json::from_str::<StdioQueryRequest>(trimmed) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = tx_reader.send(StdioQueryResponse {
                                id: String::new(),
                                result: None,
                                error: format!("invalid request json: {e}"),
                            });
                            continue;
                        }
                    };
                    let (lock, cvar_nonempty, cvar_notfull) = &*q_reader;
                    let mut state = lock.lock();
                    while state.0.len() >= MAX_QUEUE_DEPTH {
                        cvar_notfull.wait(&mut state);
                    }
                    state.0.push_back(req);
                    cvar_nonempty.notify_one();
                }
                drop(tx_reader);
                Ok(())
            });
            while let Ok(first) = rx.recv() {
                out_buf.clear();
                if serde_json::to_writer(&mut out_buf, &first).is_ok() {
                    out_buf.push(b'\n');
                }
                while let Ok(more) = rx.try_recv() {
                    if serde_json::to_writer(&mut out_buf, &more).is_ok() {
                        out_buf.push(b'\n');
                    }
                }
                if !out_buf.is_empty() {
                    let _ = stdout.write_all(&out_buf);
                    let _ = stdout.flush();
                }
            }
            reader_handle
                .join()
                .unwrap_or_else(|_| Err("serve-stdio reader thread panicked".to_string()))
        });
        let _ = guard.close();
        return reader_res;
    }

    let _ = guard.close();
    Ok(())
}

fn run_resolve(args: &[String], stdout: &mut dyn Write) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("uid", "");
    fs.add_int("start", 0);
    fs.add_int("end", 0);
    fs.add_str("sha256", "");
    fs.add_int("context", 2);
    fs.parse(args)?;

    let store = Store::open_read_only(&fs.get_str("db")).map_err(err_str)?;
    let res = store.resolve(&ResolveRequest {
        message_uid: fs.get_str("uid"),
        start_byte: fs.get_int("start") as isize,
        end_byte: fs.get_int("end") as isize,
        expected_sha256: fs.get_str("sha256"),
        context_lines: fs.get_int("context"),
    });
    let _ = store.close();
    let res = res.map_err(err_str)?;
    write_json(stdout, &res);
    Ok(())
}

fn run_status(args: &[String], stdout: &mut dyn Write) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("home", "");
    fs.add_bool("repair", false);
    fs.add_bool("formats", false);
    fs.parse(args)?;

    let db_path = fs.get_str("db");
    let home_dir = fs.get_str("home");
    let repair = fs.get_bool("repair");
    let list_formats = fs.get_bool("formats");

    let store = if repair {
        Store::open(&db_path).map_err(err_str)?
    } else {
        Store::open_read_only(&db_path).map_err(err_str)?
    };
    let rep_res = store.status(repair);
    let _ = store.close();
    let mut rep = rep_res.map_err(err_str)?;
    if list_formats {
        if !home_dir.is_empty() {
            let fmts = sessioninput::installed(&home_dir);
            rep.formats = serde_json::to_value(fmts).ok();
        } else if let Ok(fmts) = sessioninput::local_formats() {
            rep.formats = serde_json::to_value(fmts).ok();
        }
    }
    write_json(stdout, &rep);
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoverCatalogEntry {
    id: String,
    name: String,
    family: String,
    #[serde(
        rename = "defaultRoots",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    default_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<String>,
    #[serde(
        rename = "exportOnly",
        default,
        skip_serializing_if = "is_false_bool"
    )]
    export_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiscoverDetectedEntry {
    id: String,
    name: String,
    family: String,
    roots: Vec<String>,
    #[serde(rename = "matchedFiles")]
    matched_files: usize,
    #[serde(
        rename = "permissionDenied",
        default,
        skip_serializing_if = "is_false_bool"
    )]
    permission_denied: bool,
    #[serde(
        rename = "permissionPath",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    permission_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoverReport {
    catalog: Vec<DiscoverCatalogEntry>,
    detected: Vec<DiscoverDetectedEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    indexed: Vec<AgentStats>,
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

fn slash_str(p: &str) -> String {
    if std::path::MAIN_SEPARATOR == '/' {
        p.to_string()
    } else {
        p.replace(std::path::MAIN_SEPARATOR, "/")
    }
}

fn scan_discover_roots(
    cancel: &CancelToken,
    agent_id: &str,
    roots: &[String],
) -> (usize, bool, String) {
    let mut matched = 0usize;
    let mut perm_denied = false;
    let mut perm_path = String::new();
    let mut seen: HashSet<String> = HashSet::new();

    for root in roots {
        let Some(abs_buf) = abs_clean_path(root) else {
            continue;
        };
        let abs_str = abs_buf.to_string_lossy().into_owned();
        let info = match fs::symlink_metadata(&abs_buf) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied && !perm_denied {
                    perm_denied = true;
                    perm_path = abs_str;
                }
                continue;
            }
        };
        if info.file_type().is_symlink() {
            continue;
        }
        if !info.is_dir() {
            if !seen.contains(&abs_str) && sessioninput::matches_file(agent_id, &slash_str(&abs_str))
            {
                seen.insert(abs_str);
                matched += 1;
            }
            continue;
        }
        scan_discover_dir_recursive(
            cancel,
            &abs_buf,
            &abs_buf,
            agent_id,
            &mut seen,
            &mut matched,
            &mut perm_denied,
            &mut perm_path,
        );
    }
    (matched, perm_denied, perm_path)
}

#[allow(clippy::too_many_arguments)]
fn scan_discover_dir_recursive(
    cancel: &CancelToken,
    abs_root: &Path,
    cur_dir: &Path,
    agent_id: &str,
    seen: &mut HashSet<String>,
    matched: &mut usize,
    perm_denied: &mut bool,
    perm_path: &mut String,
) {
    if cancel.is_cancelled() {
        return;
    }
    let rd = match fs::read_dir(cur_dir) {
        Ok(r) => r,
        Err(e) => {
            if e.kind() == io::ErrorKind::PermissionDenied && !*perm_denied {
                *perm_denied = true;
                *perm_path = cur_dir.to_string_lossy().into_owned();
            }
            return;
        }
    };
    for entry_res in rd {
        if cancel.is_cancelled() {
            return;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied && !*perm_denied {
                    *perm_denied = true;
                    *perm_path = cur_dir.to_string_lossy().into_owned();
                }
                continue;
            }
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let p = entry.path();
        if ft.is_dir() {
            if p != abs_root {
                let name = entry.file_name().to_string_lossy().into_owned();
                if should_skip_walk_subdir(abs_root, &p, &name, agent_id) {
                    continue;
                }
            }
            scan_discover_dir_recursive(
                cancel,
                abs_root,
                &p,
                agent_id,
                seen,
                matched,
                perm_denied,
                perm_path,
            );
            continue;
        }
        if ft.is_file() {
            let p_str = p.to_string_lossy().into_owned();
            if !seen.contains(&p_str) && sessioninput::matches_file(agent_id, &slash_str(&p_str)) {
                seen.insert(p_str);
                *matched += 1;
            }
        }
    }
}

fn run_discover(cancel: &CancelToken, args: &[String], stdout: &mut dyn Write) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("home", "");
    fs.add_bool("scan", true);
    fs.parse(args)?;

    let db_path = fs.get_str("db");
    let home_dir = fs.get_str("home");
    let scan = fs.get_bool("scan");

    let all_formats = sessioninput::formats();
    let mut catalog = Vec::with_capacity(all_formats.len());
    for f in all_formats {
        let export_only = f.roots.is_empty();
        catalog.push(DiscoverCatalogEntry {
            id: f.id,
            name: f.name,
            family: f.family,
            default_roots: f.roots,
            files: f.files,
            export_only,
        });
    }

    let installed = if !home_dir.trim().is_empty() {
        sessioninput::installed(&home_dir)
    } else {
        sessioninput::local_formats().map_err(|e| e.to_string())?
    };

    let mut detected: Vec<DiscoverDetectedEntry> = vec![DiscoverDetectedEntry::default(); installed.len()];
    if !scan || installed.len() <= 1 {
        for (i, f) in installed.into_iter().enumerate() {
            let (m, pd, pp) = if scan {
                scan_discover_roots(cancel, &f.id, &f.roots)
            } else {
                (0, false, String::new())
            };
            detected[i] = DiscoverDetectedEntry {
                id: f.id,
                name: f.name,
                family: f.family,
                roots: f.roots,
                matched_files: m,
                permission_denied: pd,
                permission_path: pp,
            };
        }
    } else {
        let slots: Arc<Mutex<Vec<DiscoverDetectedEntry>>> = Arc::new(Mutex::new(detected));
        let queue: Arc<Mutex<Vec<(usize, sessioninput::Format)>>> =
            Arc::new(Mutex::new(installed.into_iter().enumerate().collect()));
        let worker_count = 8usize;
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let q = Arc::clone(&queue);
            let s = Arc::clone(&slots);
            let c = cancel.clone();
            handles.push(thread::spawn(move || loop {
                let next = { q.lock().pop() };
                let Some((idx, fm)) = next else {
                    break;
                };
                let (m, pd, pp) = scan_discover_roots(&c, &fm.id, &fm.roots);
                let entry = DiscoverDetectedEntry {
                    id: fm.id,
                    name: fm.name,
                    family: fm.family,
                    roots: fm.roots,
                    matched_files: m,
                    permission_denied: pd,
                    permission_path: pp,
                };
                s.lock()[idx] = entry;
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        detected = Arc::try_unwrap(slots)
            .map(|m| m.into_inner())
            .unwrap_or_else(|arc| arc.lock().clone());
    }

    let mut indexed = Vec::new();
    if !db_path.trim().is_empty() {
        if let Ok(store) = Store::open_read_only(&db_path) {
            if let Ok(status_rep) = store.status(false) {
                indexed = status_rep.agents;
            }
            let _ = store.close();
        }
    }

    let rep = DiscoverReport {
        catalog,
        detected,
        indexed,
    };
    write_json(stdout, &rep);
    Ok(())
}

fn run_export(
    cancel: &CancelToken,
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("format", "");
    fs.add_bool("changes", false);
    fs.parse(args)?;

    let format = fs.get_str("format");
    let changes = fs.get_bool("changes");

    if changes {
        if !format.is_empty() || !fs.args().is_empty() {
            return Err(
                "export --changes requires sources and optional checkpoints on stdin".to_string(),
            );
        }
        let mut raw = Vec::new();
        stdin
            .take(64 << 20)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        let req: ExportRequest = serde_json::from_slice(&raw).map_err(|_| {
            "export --changes requires sources and optional checkpoints on stdin".to_string()
        })?;
        if req.sources.is_empty() {
            return Err(
                "export --changes requires sources and optional checkpoints on stdin".to_string(),
            );
        }
        let result = export_changes(cancel, &req).map_err(err_str)?;
        write_json(stdout, &result);
        return Ok(());
    }

    let mut raw = Vec::new();
    stdin
        .take((1 << 20) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() > (1 << 20) || format.is_empty() {
        return Err("export requires --format and a non-empty array of paths on stdin".to_string());
    }
    let paths: Vec<String> = serde_json::from_slice(&raw)
        .map_err(|_| "export requires --format and a non-empty array of paths on stdin".to_string())?;
    if paths.is_empty() {
        return Err("export requires --format and a non-empty array of paths on stdin".to_string());
    }
    let sessions = export_sessions(&format, &paths).map_err(|e| format!("export sessions: {e}"))?;
    write_json(stdout, &sessions);
    Ok(())
}

fn run_ingest(
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.parse(args)?;

    let mut raw = Vec::new();
    stdin
        .take(64 << 20)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let batch: IngestBatch =
        serde_json::from_slice(&raw).map_err(|e| format!("ingest: invalid JSON batch: {e}"))?;
    let store = Store::open(&fs.get_str("db")).map_err(err_str)?;
    let res = store.commit_ingest(batch);
    let _ = store.close();
    let res = res.map_err(err_str)?;
    write_json(stdout, &res);
    Ok(())
}

fn run_stores(
    args: &[String],
    stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("action", "list");
    fs.add_str("kind", "");
    fs.add_str("store-id", "");
    fs.add_str("workspace", "");
    fs.add_str("query", "");
    fs.add_bool("enabled", false);
    fs.add_int("limit", 50);
    fs.parse(args)?;

    let db_path = fs.get_str("db");
    let action = fs.get_str("action");
    let kind = fs.get_str("kind");
    let store_id = fs.get_str("store-id");
    let workspace = fs.get_str("workspace");
    let query = fs.get_str("query");
    let only_enabled = fs.get_bool("enabled");
    let limit = fs.get_int("limit").max(0) as usize;

    match action.trim().to_lowercase().as_str() {
        "list" => {
            let store = Store::open(&db_path).map_err(err_str)?;
            let list = store.list_route_stores(&kind, only_enabled);
            let _ = store.close();
            let list = list.map_err(err_str)?;
            write_json(stdout, &json!({ "stores": list }));
            Ok(())
        }
        "catalog" => {
            let store = Store::open(&db_path).map_err(err_str)?;
            let entries = store.query_route_catalog(&workspace, &kind, &query, limit);
            let _ = store.close();
            let entries = entries.map_err(err_str)?;
            write_json(stdout, &json!({ "entries": entries }));
            Ok(())
        }
        "upsert" => {
            let mut raw = Vec::new();
            stdin
                .take(4 << 20)
                .read_to_end(&mut raw)
                .map_err(|e| e.to_string())?;
            let rs: RouteStore = serde_json::from_slice(&raw)
                .map_err(|e| format!("stores upsert: invalid JSON: {e}"))?;
            let store = Store::open(&db_path).map_err(err_str)?;
            let saved = store.upsert_route_store(rs);
            let _ = store.close();
            let saved = saved.map_err(err_str)?;
            write_json(stdout, &saved);
            Ok(())
        }
        "delete" => {
            let store = Store::open(&db_path).map_err(err_str)?;
            let res = store.delete_route_store(&store_id);
            let _ = store.close();
            res.map_err(err_str)?;
            write_json(stdout, &json!({ "ok": true, "storeId": store_id }));
            Ok(())
        }
        _ => Err(format!(
            "stores: unknown action {:?} (expected list, catalog, upsert, delete)",
            action
        )),
    }
}

fn run_archive(args: &[String], stdout: &mut dyn Write) -> Result<(), String> {
    let mut fs = GoFlagSet::new();
    fs.add_str("db", "");
    fs.add_str("archive-dir", "");
    fs.add_str("before", "");
    fs.add_int("before-days", 180);
    fs.add_bool("prune-hot", false);
    fs.add_str("device-id", "");
    fs.parse(args)?;

    let store = Store::open(&fs.get_str("db")).map_err(err_str)?;
    let res = store.archive_cold_messages(ColdArchiveOptions {
        archive_dir: fs.get_str("archive-dir"),
        before_time: fs.get_str("before"),
        before_days: fs.get_int("before-days"),
        prune_hot: fs.get_bool("prune-hot"),
        device_id: fs.get_str("device-id"),
    });
    let _ = store.close();
    let res = res.map_err(err_str)?;
    write_json(stdout, &res);
    Ok(())
}

fn write_json<T: Serialize>(w: &mut dyn Write, v: &T) {
    if let Ok(mut buf) = serde_json::to_vec(v) {
        buf.push(b'\n');
        let _ = w.write_all(&buf);
        let _ = w.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_version_flag_formats() {
        for arg in ["--version", "-v"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&svec(&[arg]), &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("mnemon-index version {VERSION}\n")
            );
        }
    }

    #[test]
    fn test_go_flag_set_single_and_double_dash_and_equals() {
        let mut fs = GoFlagSet::new();
        fs.add_str("db", "");
        fs.add_bool("scan", true);
        fs.add_int("limit", 20);
        fs.parse(&svec(&["-db", "/tmp/a.db", "--scan=false", "-limit=50", "extra"]))
            .unwrap();
        assert_eq!(fs.get_str("db"), "/tmp/a.db");
        assert!(!fs.get_bool("scan"));
        assert_eq!(fs.get_int("limit"), 50);
        assert_eq!(fs.args(), &svec(&["extra"]));
    }

    #[test]
    fn test_discover_catalog_and_skip_gemini_antigravity_collision() {
        let dir = std::env::temp_dir().join(format!(
            "mnemon-cli-disc-{}",
            indexdb::schema::random_hex(6)
        ));
        let codex_dir = dir.join(".codex").join("sessions");
        let dsh_dir = dir.join(".dsh").join("sessions").join("ws-1");
        let agy_fixture = dir
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join("abc")
            .join("scratch")
            .join("tmp")
            .join("proj")
            .join("chats");
        for d in [&codex_dir, &dsh_dir, &agy_fixture] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(codex_dir.join("rollout-1.jsonl"), "{}\n").unwrap();
        fs::write(dsh_dir.join("session.v4.jsonl.zstd"), "x").unwrap();
        fs::write(agy_fixture.join("session-fake.json"), "{}").unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let home_str = dir.to_string_lossy().into_owned();
        let code = run(
            &svec(&["discover", "--home", &home_str, "--scan"]),
            &mut out,
            &mut err,
        );
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let rep: DiscoverReport = serde_json::from_slice(&out).unwrap();
        assert!(
            rep.catalog.len() >= 80,
            "expected >=80 catalog formats, got {}",
            rep.catalog.len()
        );
        let by_id: HashMap<String, DiscoverDetectedEntry> = rep
            .detected
            .into_iter()
            .map(|d| (d.id.clone(), d))
            .collect();
        assert_eq!(by_id["codex"].matched_files, 1);
        assert_eq!(by_id["deepseek-harness"].matched_files, 1);
        assert_eq!(
            by_id.get("gemini").map(|d| d.matched_files).unwrap_or(0),
            0
        );
    }
}
