use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use indexdb::local_scanners::{extract_markdown_or_text, extract_pdf_pages_pure_rust};
use indexdb::schema::{register_sqlite_functions, DDL_SCHEMA_V2};
use indexdb::v3_unified::DDL_SCHEMA_V3_ADDON;
use indexdb::{
    canonical_cwd, content_sha256, create_empty_horizon_tables, derive_workspace_key,
    parse_markdown_sections, sync_store, validate_read_only_sql, DocumentInput,
    DocumentSectionInput, FileBatch, FileCheckpoint, Guard, IngestBatch, MessageInput,
    QueryRequest, ResolveRequest, RouteStore, Scope, SearchRequest, SessionInput, SourceRoot,
    Store, SyncOptions, Watermark, WorkspaceFilter,
};
use regex::bytes::RegexBuilder;
use rusqlite::{params, Connection, OpenFlags};
use serde_json::Value;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let raw = std::env::temp_dir().join(format!(
            "mnemon-audit-p2-{}-{}",
            prefix,
            indexdb::schema::random_hex(6)
        ));
        fs::create_dir_all(&raw).unwrap();
        let path = fs::canonicalize(&raw).unwrap_or(raw);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn join_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// 1. structural_convergence_test.go
// ============================================================================

#[test]
fn test_structural_sql_guard_bracket_lex_pragma_and_replace_function() {
    validate_read_only_sql("SELECT REPLACE(dialogue_text, 'a', 'b') AS txt FROM messages LIMIT 5")
        .expect("expected REPLACE() scalar function allowed");
    validate_read_only_sql("SELECT [col--name] FROM messages LIMIT 1")
        .expect("expected bracketed identifier with -- allowed");

    for blocked in [
        "SELECT * FROM pragma_table_info('messages')",
        "SELECT * FROM main.pragma_database_list",
        "REPLACE INTO messages(message_uid) VALUES ('x')",
        "SELECT [x--]; DROP TABLE messages",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
    ] {
        assert!(
            validate_read_only_sql(blocked).is_err(),
            "expected SQL rejected: {blocked}"
        );
    }
    assert_eq!(canonical_cwd("/"), "/");
}

#[test]
fn test_structural_incremental_jsonl_partial_line_ordinal_and_retraction() {
    let tmp = TempDir::new("struct-inc");
    let ws = tmp.join_str("proj-inc");
    fs::create_dir_all(&ws).unwrap();
    let sess_dir = tmp.join_str("codex-sessions");
    fs::create_dir_all(&sess_dir).unwrap();

    let jsonl_path = PathBuf::from(&sess_dir).join("rollout-inc.jsonl");
    let line1 = format!(
        "{{\"timestamp\":\"2026-12-06T09:00:00Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"s-inc-1\",\"cwd\":{ws:?}}}}}\n"
    );
    let line2 = "{\"timestamp\":\"2026-12-06T09:01:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"id\":\"m1\",\"content\":[{\"type\":\"input_text\",\"text\":\"FIRST_LINE_MSG\"}]}}\n";
    let line3 = "{\"timestamp\":\"2026-12-06T09:02:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"m2\",\"content\":[{\"type\":\"output_text\",\"text\":\"SECOND_LINE_MSG\"}]}}\n";
    let half_line4 = "{\"timestamp\":\"2026-12-06T09:03:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"user\",\"id\":\"m3\",\"content\":[{\"type\":\"input_text\",\"text\":\"THIRD_HALF_";
    fs::write(
        &jsonl_path,
        format!("{line1}{line2}{line3}{half_line4}").as_bytes(),
    )
    .unwrap();

    let db_path = tmp.join_str("index.db");
    let store = Store::open(&db_path).unwrap();

    let ev1 = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![sess_dir.clone()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        ev1.messages_written, 2,
        "expected 2 complete messages written on first sync, got {ev1:?}"
    );

    let rest_of_line4 = "COMPLETED_MSG\"}]}}\n";
    let line5 = "{\"timestamp\":\"2026-12-06T09:04:00Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"m4\",\"content\":[{\"type\":\"output_text\",\"text\":\"FOURTH_LINE_MSG\"}]}}\n";
    {
        let mut f = OpenOptions::new()
            .append(true)
            .write(true)
            .open(&jsonl_path)
            .unwrap();
        f.write_all(format!("{rest_of_line4}{line5}").as_bytes())
            .unwrap();
    }

    let ev2 = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![sess_dir.clone()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        ev2.messages_written, 2,
        "expected 2 appended messages written on second sync, got {ev2:?}"
    );

    let guard = Guard::new(&db_path, "");
    let q_res = guard
        .query(QueryRequest {
            sql: "SELECT message_uid, ordinal, dialogue_text FROM messages ORDER BY ordinal ASC"
                .to_string(),
            scope: Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let rows = q_res.rows.unwrap_or_default();
    assert_eq!(rows.len(), 4, "expected 4 ordered messages, got {rows:?}");
    let expected_texts = [
        "FIRST_LINE_MSG",
        "SECOND_LINE_MSG",
        "THIRD_HALF_COMPLETED_MSG",
        "FOURTH_LINE_MSG",
    ];
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(
            row["ordinal"].as_i64(),
            Some((i + 1) as i64),
            "expected strictly monotonic ordinal {}, got {row:?}",
            i + 1
        );
        assert_eq!(row["dialogue_text"].as_str(), Some(expected_texts[i]));
    }
    let first_uid = rows[0]["message_uid"].as_str().unwrap().to_string();

    fs::remove_file(&jsonl_path).unwrap();
    let res_missing = store
        .resolve(&ResolveRequest {
            message_uid: first_uid,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res_missing.status, "missing");
    assert!(!res_missing.hash_verified);

    let ev3 = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![sess_dir],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        ev3.messages_removed >= 4 && ev3.retracted_seq != 0,
        "expected deleted file messages retracted and retracted_seq advanced, got {ev3:?}"
    );

    let q_after = guard
        .query(QueryRequest {
            sql: "SELECT COUNT(*) AS n FROM messages".to_string(),
            scope: Scope {
                cwd: ws,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let after_rows = q_after.rows.unwrap();
    assert_eq!(
        after_rows[0]["n"].as_i64(),
        Some(0),
        "expected 0 messages after file deletion retraction"
    );

    let _ = guard.close();
    let _ = store.close();
}

#[test]
fn test_structural_guard_zero_scope_rejected_and_corrupt_horizon_returns_error() {
    let tmp = TempDir::new("struct-guard");
    let db_path = tmp.join_str("index.db");
    let store = Store::open(&db_path).unwrap();
    store.close().unwrap();

    let bad_hz = tmp.join_str("corrupt-horizon.db");
    fs::write(&bad_hz, b"NOT_A_VALID_SQLITE_FILE").unwrap();

    let guard = Guard::new(&db_path, &bad_hz);
    let zero_res = guard.query(QueryRequest {
        sql: "SELECT 1".to_string(),
        scope: Scope::default(),
        ..Default::default()
    });
    assert!(zero_res.is_err(), "expected zero-value Scope rejected");

    let hz_err = guard
        .query(QueryRequest {
            sql: "SELECT COUNT(*) FROM hz_records".to_string(),
            scope: Scope {
                cwd: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            },
            ..Default::default()
        })
        .expect_err("expected corrupt horizon.db attach failure");
    assert!(
        hz_err.to_string().to_lowercase().contains("horizon"),
        "expected error mentioning horizon, got: {hz_err}"
    );

    let _ = guard.close();
}

// ============================================================================
// 2. v003_wave_a_test.go
// ============================================================================

#[test]
fn test_v003_origin_and_turn_kind_filtering_and_opt_in() {
    let tmp = TempDir::new("v003-origin");
    let db_path = tmp.join_str("index.db");
    let ws_a = tmp.join_str("wsA");
    let ws_b = tmp.join_str("wsB");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    let store = Store::open(&db_path).unwrap();
    store
        .commit_file_batch(FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: tmp.join_str("mixed.jsonl"),
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            sessions: vec![
                SessionInput {
                    session_uid: "codex:human-mixed".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "human-mixed".to_string(),
                    origin_kind: "human".to_string(),
                    cwd: ws_a.clone(),
                    title: "Deploy architecture".to_string(),
                    messages: vec![
                        MessageInput {
                            message_uid: "m1".to_string(),
                            ordinal: 1,
                            native_msg_id: "1".to_string(),
                            role: "user".to_string(),
                            turn_kind: "human".to_string(),
                            dialogue_text: "我们需要确定 v0.0.3 大屏自适应方案".to_string(),
                            created_at: "2026-12-06T01:00:00Z".to_string(),
                            ..Default::default()
                        },
                        MessageInput {
                            message_uid: "m2".to_string(),
                            ordinal: 2,
                            native_msg_id: "2".to_string(),
                            role: "assistant".to_string(),
                            turn_kind: "human".to_string(),
                            dialogue_text: "已确定大屏方案采用自适应屏幕 85% 宽高".to_string(),
                            created_at: "2026-12-06T01:01:00Z".to_string(),
                            ..Default::default()
                        },
                        MessageInput {
                            message_uid: "m3".to_string(),
                            ordinal: 3,
                            native_msg_id: "3".to_string(),
                            role: "user".to_string(),
                            turn_kind: "automated".to_string(),
                            dialogue_text:
                                "<heartbeat>\n<automation_id>watch-1</automation_id>\n检查大屏方案</heartbeat>"
                                    .to_string(),
                            created_at: "2026-12-06T01:02:00Z".to_string(),
                            ..Default::default()
                        },
                        MessageInput {
                            message_uid: "m4".to_string(),
                            ordinal: 4,
                            native_msg_id: "4".to_string(),
                            role: "assistant".to_string(),
                            turn_kind: "automated".to_string(),
                            dialogue_text: "HEARTBEAT_OK 大屏巡检无异常".to_string(),
                            created_at: "2026-12-06T01:03:00Z".to_string(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                SessionInput {
                    session_uid: "codex:guardian-1".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "guardian-1".to_string(),
                    parent_session_uid: "codex:human-mixed".to_string(),
                    parent_relation: "subagent".to_string(),
                    origin_kind: "reviewer".to_string(),
                    cwd: ws_a.clone(),
                    title: "Guardian review".to_string(),
                    messages: vec![MessageInput {
                        message_uid: "g1".to_string(),
                        ordinal: 1,
                        native_msg_id: "1".to_string(),
                        role: "user".to_string(),
                        dialogue_text: "APPROVAL REQUEST START 大屏方案审核".to_string(),
                        created_at: "2026-12-06T01:04:00Z".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                SessionInput {
                    session_uid: "codex:other-ws".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "other-ws".to_string(),
                    origin_kind: "human".to_string(),
                    cwd: ws_b,
                    title: "Other workspace secret".to_string(),
                    messages: vec![MessageInput {
                        message_uid: "b1".to_string(),
                        ordinal: 1,
                        native_msg_id: "1".to_string(),
                        role: "user".to_string(),
                        dialogue_text: "绝密其他工作区大屏方案 SECRET_WS_B".to_string(),
                        created_at: "2026-12-06T01:05:00Z".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            full_session_scan: true,
        })
        .unwrap();

    let guard = Guard::new(&db_path, "");

    let q_res = guard
        .query(QueryRequest {
            sql: "SELECT message_uid FROM messages ORDER BY message_uid".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        q_res.row_count, 2,
        "expected 2 human messages in wsA, got {:?}",
        q_res.rows
    );

    let s_res = guard
        .search(SearchRequest {
            query: "大屏方案".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(
        s_res.row_count > 0,
        "expected persisted trigram search to match human wsA messages"
    );
    for r in s_res.rows.unwrap_or_default() {
        let uid = r["message_uid"].as_str().unwrap();
        assert!(
            !matches!(uid, "m3" | "m4" | "g1" | "b1"),
            "default search leaked filtered/out-of-scope row: {uid}"
        );
    }

    let auto_res = guard
        .search(SearchRequest {
            query: "大屏方案".to_string(),
            scope: Scope {
                cwd: ws_a,
                include_automated: true,
                ..Default::default()
            },
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let mut seen = HashSet::new();
    for r in auto_res.rows.unwrap_or_default() {
        let uid = r["message_uid"].as_str().unwrap().to_string();
        assert_ne!(uid, "b1", "opt-in search leaked cross-workspace row b1");
        seen.insert(uid);
    }
    assert!(
        seen.contains("g1") && seen.contains("m3"),
        "expected opt-in search to include g1 and m3, got {seen:?}"
    );

    let _ = guard.close();
    let _ = store.close();
}

#[test]
fn test_v003_incremental_scoped_memory_db_patch_updates_trigram_without_full_rebuild() {
    let tmp = TempDir::new("v003-trigram-patch");
    let db_path = tmp.join_str("index.db");
    let ws = tmp.join_str("ws");
    fs::create_dir_all(&ws).unwrap();

    let store = Store::open(&db_path).unwrap();
    store
        .commit_file_batch(FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: tmp.join_str("s1.jsonl"),
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            sessions: vec![SessionInput {
                session_uid: "codex:s1".to_string(),
                agent: "codex".to_string(),
                native_session_id: "s1".to_string(),
                cwd: ws.clone(),
                messages: vec![MessageInput {
                    message_uid: "m1".to_string(),
                    ordinal: 1,
                    native_msg_id: "1".to_string(),
                    role: "user".to_string(),
                    dialogue_text: "初始会话测试消息".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            full_session_scan: true,
        })
        .unwrap();

    let guard = Guard::new(&db_path, "");
    let res1 = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid FROM messages m WHERE m.msg_rowid IN (SELECT rowid FROM messages_trigram WHERE dialogue_text LIKE '%初始会话%')".to_string(),
            scope: Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
            lazy_projection: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res1.row_count, 1);

    store
        .commit_file_batch(FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: tmp.join_str("s1.jsonl"),
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            sessions: vec![SessionInput {
                session_uid: "codex:s1".to_string(),
                agent: "codex".to_string(),
                native_session_id: "s1".to_string(),
                cwd: ws.clone(),
                messages: vec![MessageInput {
                    message_uid: "m2".to_string(),
                    ordinal: 1,
                    native_msg_id: "2".to_string(),
                    role: "assistant".to_string(),
                    dialogue_text: "增量补丁命中关键词凤凰计划".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            full_session_scan: false,
        })
        .unwrap();

    let res2 = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid FROM messages m WHERE m.msg_rowid IN (SELECT rowid FROM messages_trigram WHERE dialogue_text LIKE '%凤凰计划%')".to_string(),
            scope: Scope {
                cwd: ws,
                ..Default::default()
            },
            lazy_projection: true,
            ..Default::default()
        })
        .unwrap();
    assert!(
        res2.cache_hit,
        "expected incremental patch to reuse cached :memory: DB (cache_hit=true)"
    );
    assert_eq!(res2.row_count, 1);
    assert_eq!(res2.rows.unwrap()[0]["message_uid"].as_str(), Some("m2"));

    let _ = guard.close();
    let _ = store.close();
}

#[test]
fn test_v003_sync_skips_unchanged_errored_file() {
    let tmp = TempDir::new("v003-skip-err");
    let db_path = tmp.join_str("index.db");
    let src_dir = tmp.join_str("codex");
    fs::create_dir_all(&src_dir).unwrap();
    let bad_file = PathBuf::from(&src_dir)
        .join("rollout-2026-12-06T00-00-00-corrupt.jsonl.zst")
        .to_string_lossy()
        .into_owned();
    fs::write(&bad_file, b"not valid zstd data").unwrap();

    let store = Store::open(&db_path).unwrap();
    let opts = SyncOptions {
        sources: vec![SourceRoot {
            agent: "codex".to_string(),
            roots: vec![src_dir],
        }],
        ..Default::default()
    };

    let ev1 = sync_store(&store, opts.clone()).unwrap();
    assert_eq!(
        ev1.errors, 1,
        "expected 1 error on initial corrupt file parse, got {ev1:?}"
    );

    let ev2 = sync_store(&store, opts).unwrap();
    assert_eq!(
        ev2.errors, 0,
        "expected 0 errors on unchanged errored file resync, got {ev2:?}"
    );
    assert_eq!(
        ev2.files_skipped, 1,
        "expected FilesSkipped=1 on unchanged errored file resync, got {ev2:?}"
    );

    let cp = store
        .get_file_checkpoint(&canonical_cwd(&bad_file))
        .unwrap()
        .expect("expected persisted checkpoint for errored file");
    assert!(
        !cp.last_error.is_empty(),
        "expected non-empty persisted last_error on checkpoint, got {cp:?}"
    );

    let _ = store.close();
}

#[test]
fn test_acp_worker_turns_visible_while_automated_excluded() {
    let tmp = TempDir::new("v003-acp-worker");
    let db_path = tmp.join_str("index.db");
    let ws = canonical_cwd(&tmp.join_str("ws-acp"));

    let store = Store::open(&db_path).unwrap();
    store
        .commit_file_batch(FileBatch {
            file: FileCheckpoint {
                agent: "acp".to_string(),
                path: tmp.join_str("acp.jsonl"),
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            sessions: vec![
                SessionInput {
                    session_uid: "acp:w-1".to_string(),
                    agent: "codex-acp".to_string(),
                    native_session_id: "w-1".to_string(),
                    origin_kind: "acp_worker".to_string(),
                    cwd: ws.clone(),
                    title: "Worker Turn".to_string(),
                    messages: vec![
                        MessageInput {
                            message_uid: "w-u1".to_string(),
                            ordinal: 1,
                            native_msg_id: "1".to_string(),
                            role: "user".to_string(),
                            turn_kind: "invoke".to_string(),
                            dialogue_text: "Check NebulaDB WAL zstd level 3".to_string(),
                            ..Default::default()
                        },
                        MessageInput {
                            message_uid: "w-a1".to_string(),
                            ordinal: 2,
                            native_msg_id: "2".to_string(),
                            role: "assistant".to_string(),
                            turn_kind: "worker_reply".to_string(),
                            dialogue_text: "Confirmed WAL zstd level 3 and port 7444".to_string(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                SessionInput {
                    session_uid: "cron:auto-1".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "auto-1".to_string(),
                    origin_kind: "automated".to_string(),
                    cwd: ws.clone(),
                    title: "Heartbeat".to_string(),
                    messages: vec![MessageInput {
                        message_uid: "auto-u1".to_string(),
                        ordinal: 1,
                        native_msg_id: "1".to_string(),
                        role: "user".to_string(),
                        turn_kind: "automated".to_string(),
                        dialogue_text: "HEARTBEAT_OK".to_string(),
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
            sql: "SELECT message_uid FROM messages ORDER BY ordinal ASC".to_string(),
            scope: Scope {
                cwd: ws,
                ..Default::default()
            },
            lazy_projection: true,
            ..Default::default()
        })
        .unwrap();
    let rows = res.rows.unwrap_or_default();
    assert_eq!(res.row_count, 2);
    assert_eq!(rows[0]["message_uid"].as_str(), Some("w-u1"));
    assert_eq!(rows[1]["message_uid"].as_str(), Some("w-a1"));

    let _ = guard.close();
    let _ = store.close();
}

// ============================================================================
// 3. workspace_scope_test.go
// ============================================================================

struct WorkspaceScopeFixture {
    _tmp: TempDir,
    store: Store,
    guard: Guard,
    dirs: Vec<String>,
}

impl WorkspaceScopeFixture {
    fn new(prefix: &str) -> Self {
        let tmp = TempDir::new(prefix);
        let root = tmp.join("team's_area");
        let root_str = root.to_string_lossy().into_owned();
        let dirs = vec![
            root_str.clone(),
            root.join("sub").to_string_lossy().into_owned(),
            format!("{root_str}-other"),
            root.join("private")
                .join("sub")
                .to_string_lossy()
                .into_owned(),
        ];
        let db_path = tmp.join_str("index.db");
        let store = Store::open(&db_path).unwrap();
        for (i, ws) in dirs.iter().enumerate() {
            let key = i.to_string();
            store
                .commit_ingest(IngestBatch {
                    device_id: "desk".to_string(),
                    store_id: "local".to_string(),
                    sessions: vec![SessionInput {
                        session_uid: format!("s{key}"),
                        native_session_id: format!("s{key}"),
                        agent: "codex".to_string(),
                        cwd: ws.clone(),
                        messages: vec![MessageInput {
                            message_uid: format!("m{key}"),
                            native_msg_id: key.clone(),
                            ordinal: 1,
                            role: "user".to_string(),
                            created_at: format!("2026-01-0{}T11:00:00Z", i + 1),
                            dialogue_text: format!("cobalt 信箱 {key}"),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    documents: vec![DocumentInput {
                        path: PathBuf::from(ws)
                            .join("brief.md")
                            .to_string_lossy()
                            .into_owned(),
                        workspace_key: derive_workspace_key(ws),
                        raw_markdown: format!("# cobalt\n信箱 {key}"),
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .unwrap();
        }
        let guard = Guard::new(store.path(), "");
        Self {
            _tmp: tmp,
            store,
            guard,
            dirs,
        }
    }
}

impl Drop for WorkspaceScopeFixture {
    fn drop(&mut self) {
        let _ = self.guard.close();
        let _ = self.store.close();
    }
}

#[test]
fn test_workspace_filter_matches_search_sql_and_watermark() {
    let fx = WorkspaceScopeFixture::new("ws-matrix");
    let w = &fx.dirs;

    let check = |sc: &Scope, count: usize| -> Watermark {
        let r = fx
            .guard
            .query(QueryRequest {
                scope: sc.clone(),
                sql: "SELECT (SELECT COUNT(*) FROM messages) AS m,(SELECT COUNT(*) FROM docs) AS d"
                    .to_string(),
                ..Default::default()
            })
            .unwrap();
        let rows = r.rows.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["m"].as_i64(), Some(count as i64));
        assert_eq!(rows[0]["d"].as_i64(), Some(count as i64));

        let wm = fx.store.scope_watermark(sc).unwrap();
        assert_eq!(wm, r.watermark);
        assert!(
            wm.scope_key.starts_with("workspaces:"),
            "expected workspaces: prefix, got {}",
            wm.scope_key
        );

        for mode in ["docs", "messages"] {
            let out = fx
                .guard
                .search(SearchRequest {
                    scope: sc.clone(),
                    mode: mode.to_string(),
                    query: "cobalt".to_string(),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                out.row_count, count,
                "{mode} got {} want {count}",
                out.row_count
            );
            assert_eq!(out.watermark, wm);
        }
        wm
    };

    let exclude = vec![PathBuf::from(&w[0])
        .join("private")
        .to_string_lossy()
        .into_owned()];
    let root = Scope {
        cwd: w[0].clone(),
        workspaces: Some(WorkspaceFilter {
            include: vec![w[0].clone()],
            exclude: exclude.clone(),
        }),
        ..Default::default()
    };
    let a = check(&root, 2);
    let b = check(
        &Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![w[0].clone(), w[2].clone()],
                exclude: exclude.clone(),
            }),
            ..Default::default()
        },
        3,
    );
    assert_ne!(a.scope_key, b.scope_key);
    assert!(
        a.max_last_index_seq < b.max_last_index_seq,
        "subset reuse: a={a:?} b={b:?}"
    );
    check(
        &Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: Vec::new(),
                exclude,
            }),
            ..Default::default()
        },
        3,
    );
    let wm_repeat = check(&root, 2);
    assert_eq!(wm_repeat, a, "scope drift");
}

#[test]
fn test_same_named_directories_keep_document_scopes_distinct() {
    let fx = WorkspaceScopeFixture::new("ws-same-named");
    let base = TempDir::new("ws-same-named-base");
    let here = base
        .join("first")
        .join("team")
        .join("site")
        .to_string_lossy()
        .into_owned();
    let there = base
        .join("second")
        .join("team")
        .join("site")
        .to_string_lossy()
        .into_owned();

    for root in [&here, &there] {
        fx.store
            .commit_ingest(IngestBatch {
                device_id: "desk".to_string(),
                store_id: "local".to_string(),
                documents: vec![DocumentInput {
                    path: PathBuf::from(root)
                        .join("overview.md")
                        .to_string_lossy()
                        .into_owned(),
                    workspace_key: derive_workspace_key(root),
                    raw_markdown: "# juniper".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();
    }

    let here_overview = PathBuf::from(&here)
        .join("overview.md")
        .to_string_lossy()
        .into_owned();

    for sc in [
        Scope {
            cwd: here.clone(),
            ..Default::default()
        },
        Scope {
            cwd: here.clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![here.clone()],
                exclude: Vec::new(),
            }),
            ..Default::default()
        },
        Scope {
            cwd: here.clone(),
            workspaces: Some(WorkspaceFilter {
                include: Vec::new(),
                exclude: vec![there.clone()],
            }),
            ..Default::default()
        },
    ] {
        let res = fx
            .guard
            .query(QueryRequest {
                scope: sc.clone(),
                sql: "SELECT path FROM docs WHERE path LIKE '%overview.md'".to_string(),
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap();
        assert_eq!(rows.len(), 1, "SQL {sc:?}: {rows:?}");
        assert_eq!(rows[0]["path"].as_str(), Some(here_overview.as_str()));

        let out = fx
            .guard
            .search(SearchRequest {
                scope: sc.clone(),
                mode: "docs".to_string(),
                query: "juniper".to_string(),
                ..Default::default()
            })
            .unwrap();
        let srows = out.rows.unwrap();
        assert_eq!(srows.len(), 1, "search {sc:?}: {srows:?}");
        assert_eq!(srows[0]["path"].as_str(), Some(here_overview.as_str()));
        assert_eq!(out.watermark, res.watermark);
    }

    let all = fx
        .guard
        .search(SearchRequest {
            scope: Scope {
                all: true,
                cwd: here,
                ..Default::default()
            },
            mode: "docs".to_string(),
            query: "juniper".to_string(),
            ..Default::default()
        })
        .unwrap();
    let all_rows = all.rows.unwrap();
    assert_eq!(all_rows.len(), 2);
    assert_eq!(all_rows[0]["path"].as_str(), Some(here_overview.as_str()));
    assert_eq!(all_rows[0]["current_workspace"].as_i64(), Some(1));
    assert_eq!(all_rows[1]["current_workspace"].as_i64(), Some(0));
}

#[test]
fn test_global_match_does_not_hide_local_split_phrase() {
    let fx = WorkspaceScopeFixture::new("ws-split-phrase");
    for (i, text) in ["春季在林下做花展", "春季花展在城南"].into_iter().enumerate() {
        let key = format!("fair{i}");
        fx.store
            .commit_ingest(IngestBatch {
                device_id: "desk".to_string(),
                store_id: "local".to_string(),
                sessions: vec![SessionInput {
                    session_uid: key.clone(),
                    agent: "codex".to_string(),
                    native_session_id: key.clone(),
                    cwd: fx.dirs[i].clone(),
                    messages: vec![MessageInput {
                        message_uid: key.clone(),
                        native_msg_id: key,
                        ordinal: 1,
                        role: "user".to_string(),
                        dialogue_text: text.to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();
    }

    let r = fx
        .guard
        .search(SearchRequest {
            scope: Scope {
                cwd: fx.dirs[0].clone(),
                all: true,
                ..Default::default()
            },
            mode: "messages".to_string(),
            query: "春季花展".to_string(),
            limit: 3,
            ..Default::default()
        })
        .unwrap();
    let rows = r.rows.unwrap();
    assert_eq!(rows.len(), 2, "split phrase: {rows:?}");
    assert_eq!(rows[0]["current_workspace"].as_i64(), Some(0));
    assert_eq!(rows[1]["current_workspace"].as_i64(), Some(1));
}

#[test]
fn test_workspace_watermark_follows_visible_records() {
    let fx = WorkspaceScopeFixture::new("ws-wm-vis");
    let w = &fx.dirs;
    let all = Scope {
        cwd: w[0].clone(),
        all: true,
        ..Default::default()
    };
    let local = Scope {
        cwd: w[0].clone(),
        ..Default::default()
    };
    let team = Scope {
        cwd: w[0].clone(),
        workspaces: Some(WorkspaceFilter {
            include: vec![w[0].clone(), w[2].clone()],
            exclude: vec![PathBuf::from(&w[0])
                .join("private")
                .to_string_lossy()
                .into_owned()],
        }),
        ..Default::default()
    };

    let read = |sc: &Scope| -> Watermark {
        let wm = fx.guard.watermark(sc, Duration::ZERO).unwrap();
        let other = fx.store.scope_watermark(sc).unwrap();
        assert_eq!(wm, other, "inconsistent scope versions: {wm:?} vs {other:?}");
        wm
    };

    let scopes = [all.clone(), local.clone(), team.clone()];
    let check = |name: &str, mut b: IngestBatch, want: [bool; 3]| {
        let before = [read(&scopes[0]), read(&scopes[1]), read(&scopes[2])];
        b.device_id = "desk".to_string();
        b.store_id = "local".to_string();
        fx.store.commit_ingest(b).unwrap();
        for (i, sc) in scopes.iter().enumerate() {
            let got = read(sc);
            assert_eq!(
                got != before[i],
                want[i],
                "{name} scope {i}: old={:?} new={got:?}",
                before[i]
            );
        }
    };

    let doc = |dir: &str, content: &str| -> IngestBatch {
        IngestBatch {
            documents: vec![DocumentInput {
                path: PathBuf::from(dir)
                    .join("brief.md")
                    .to_string_lossy()
                    .into_owned(),
                workspace_key: derive_workspace_key(dir),
                raw_markdown: content.to_string(),
                deleted: content.is_empty(),
                ..Default::default()
            }],
            ..Default::default()
        }
    };

    check("edit", doc(&w[2], "# moved"), [true, false, true]);
    check("isolated", doc(&w[3], "# separate"), [true, false, false]);
    check("delete older", doc(&w[0], ""), [true, true, true]);
    check(
        "worker",
        IngestBatch {
            sessions: vec![SessionInput {
                session_uid: "work".to_string(),
                native_session_id: "work".to_string(),
                agent: "acp".to_string(),
                origin_kind: "acp_worker".to_string(),
                cwd: w[2].clone(),
                messages: vec![MessageInput {
                    message_uid: "job".to_string(),
                    native_msg_id: "job".to_string(),
                    ordinal: 1,
                    role: "assistant".to_string(),
                    turn_kind: "worker_reply".to_string(),
                    dialogue_text: "done".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        },
        [true, false, true],
    );
}

#[test]
fn test_registered_source_follows_workspace_selection() {
    let fx = WorkspaceScopeFixture::new("ws-reg-src");
    let w = &fx.dirs;
    let ext_tmp = TempDir::new("ws-ledger");
    let file = ext_tmp.join_str("ledger.db");
    {
        let db = Connection::open(&file).unwrap();
        db.execute_batch("CREATE TABLE receipts (total INTEGER)")
            .unwrap();
    }

    fx.store
        .upsert_route_store(RouteStore {
            store_id: "ledger".to_string(),
            kind: "sqlite_ro".to_string(),
            name: "Ledger".to_string(),
            uri: file,
            workspace_key: w[2].clone(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

    let check = |sc: Scope, want: i64| {
        let key = sc.key();
        let res = fx
            .guard
            .query(QueryRequest {
                scope: sc,
                sql: "SELECT (SELECT COUNT(*) FROM route_stores WHERE store_id='ledger') AS stores, (SELECT COUNT(*) FROM ext_schemas WHERE store_id='ledger') AS schemas".to_string(),
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap();
        assert_eq!(rows.len(), 1, "scope {key}: {rows:?}");
        assert_eq!(
            rows[0]["stores"].as_i64(),
            Some(want),
            "scope {key} stores: {rows:?}"
        );
        assert_eq!(
            rows[0]["schemas"].as_i64(),
            Some(want),
            "scope {key} schemas: {rows:?}"
        );
    };

    check(
        Scope {
            all: true,
            ..Default::default()
        },
        1,
    );
    check(
        Scope {
            cwd: w[0].clone(),
            ..Default::default()
        },
        0,
    );
    check(
        Scope {
            cwd: w[2].clone(),
            ..Default::default()
        },
        1,
    );
    check(
        Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![w[0].clone()],
                exclude: Vec::new(),
            }),
            ..Default::default()
        },
        0,
    );
    check(
        Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![w[0].clone(), w[2].clone()],
                exclude: Vec::new(),
            }),
            ..Default::default()
        },
        1,
    );
    check(
        Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: Vec::new(),
                exclude: vec![w[2].clone()],
            }),
            ..Default::default()
        },
        0,
    );
    check(
        Scope {
            all: true,
            ..Default::default()
        },
        1,
    );
}

#[test]
fn test_search_all_prefers_current_workspace_only_on_ties() {
    let fx = WorkspaceScopeFixture::new("ws-ties");
    let w = &fx.dirs;

    for i in [0usize, 2, 0] {
        let scope = Scope {
            all: true,
            cwd: w[i].clone(),
            ..Default::default()
        };
        for mode in ["messages", "docs", "all"] {
            for q in ["cobalt", "信箱"] {
                let got = fx
                    .guard
                    .search(SearchRequest {
                        scope: scope.clone(),
                        mode: mode.to_string(),
                        query: q.to_string(),
                        limit: 2,
                        ..Default::default()
                    })
                    .unwrap();
                let rows = got.rows.unwrap();
                assert_eq!(rows.len(), 2, "dir {i} {mode} {q}: {rows:?}");
                assert_eq!(rows[0]["current_workspace"].as_i64(), Some(1));
                assert_eq!(rows[1]["current_workspace"].as_i64(), Some(0));
                assert_eq!(got.watermark.scope_key, "all");
            }
        }
        let got = fx
            .guard
            .search(SearchRequest {
                scope,
                mode: "messages".to_string(),
                query: "信箱 3".to_string(),
                limit: 1,
                ..Default::default()
            })
            .unwrap();
        let rows = got.rows.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["dialogue_text"].as_str(), Some("cobalt 信箱 3"));
    }
}

#[test]
fn test_scoped_evidence_retains_duplicate_source() {
    let fx = WorkspaceScopeFixture::new("ws-dup-ev");
    let w = &fx.dirs;

    fx.store
        .with_conn(|conn| {
            conn.execute_batch(
                "UPDATE idx_messages SET turn_kind=CASE message_uid WHEN 'm1' THEN 'automated' ELSE 'duplicate' END",
            )?;
            Ok(())
        })
        .unwrap();

    let hz_tmp = TempDir::new("ws-dup-hz");
    let hz = hz_tmp.join_str("horizon.db");
    {
        let hz_conn = Connection::open(&hz).unwrap();
        create_empty_horizon_tables(&hz_conn).unwrap();
        for i in 0..w.len() {
            let rec = format!("rec{i}");
            let msg = format!("m{i}");
            hz_conn
                .execute(
                    "INSERT INTO hz_records VALUES (?1,'','source',?2,'h','user','',1,1)",
                    params![rec, msg],
                )
                .unwrap();
        }
    }

    let g = Guard::new(fx.store.path(), &hz);
    let check = |scope: Scope, want: &str| {
        let res = g
            .query(QueryRequest {
                scope,
                sql: "SELECT locator,(SELECT count(*) FROM messages) AS listed FROM hz_records ORDER BY locator".to_string(),
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap_or_default();
        if want.is_empty() {
            assert!(rows.is_empty(), "expected 0 rows, got {rows:?}");
            return;
        }
        assert_eq!(rows.len(), 1, "scoped evidence {want:?}: {rows:?}");
        assert_eq!(rows[0]["locator"].as_str(), Some(want));
        assert_eq!(rows[0]["listed"].as_i64(), Some(0));
    };

    check(
        Scope {
            cwd: w[0].clone(),
            workspaces: Some(WorkspaceFilter {
                include: vec![w[0].clone()],
                exclude: vec![PathBuf::from(&w[0])
                    .join("private")
                    .to_string_lossy()
                    .into_owned()],
            }),
            ..Default::default()
        },
        "m0",
    );
    check(
        Scope {
            session_uids: vec!["s2".to_string()],
            ..Default::default()
        },
        "m2",
    );
    check(
        Scope {
            session_uids: vec!["s1".to_string()],
            ..Default::default()
        },
        "",
    );

    let _ = g.close();
}

#[test]
fn test_imported_posix_workspace_scope() {
    assert_eq!(
        canonical_cwd("/work/team/../project"),
        "/work/project",
        "imported workspace acquired a local prefix"
    );

    let tmp = TempDir::new("ws-imported-posix");
    let db_path = tmp.join_str("index.db");
    let store = Store::open(&db_path).unwrap();

    let cases: [(&str, bool); 5] = [
        ("/work/project", true),
        ("/work/project/child", true),
        ("/work/project/private/child", false),
        ("/work/project-other", false),
        (r"D:\work\project", false),
    ];

    let mut sessions = Vec::new();
    for (idx, (cwd, _)) in cases.iter().enumerate() {
        sessions.push(SessionInput {
            session_uid: format!("imp-s{idx}"),
            native_session_id: format!("imp-s{idx}"),
            agent: "codex".to_string(),
            cwd: (*cwd).to_string(),
            messages: vec![MessageInput {
                message_uid: format!("imp-m{idx}"),
                native_msg_id: format!("{idx}"),
                ordinal: 1,
                role: "user".to_string(),
                dialogue_text: format!("imported posix check {idx}"),
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    store
        .commit_ingest(IngestBatch {
            device_id: "desk".to_string(),
            store_id: "local".to_string(),
            sessions,
            ..Default::default()
        })
        .unwrap();

    let guard = Guard::new(&db_path, "");
    let scope = Scope {
        cwd: "/work/project".to_string(),
        workspaces: Some(WorkspaceFilter {
            include: vec!["/work/project".to_string()],
            exclude: vec!["/work/project/private".to_string()],
        }),
        ..Default::default()
    };
    let res = guard
        .query(QueryRequest {
            scope,
            sql: "SELECT cwd FROM sessions".to_string(),
            ..Default::default()
        })
        .unwrap();
    let matched_cwds: HashSet<String> = res
        .rows
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["cwd"].as_str().map(ToOwned::to_owned))
        .collect();

    for (cwd, want) in cases {
        let got = matched_cwds.contains(cwd);
        assert_eq!(
            got, want,
            "scope for {cwd:?} = {got}, want {want} (matched={matched_cwds:?})"
        );
    }

    let _ = guard.close();
    let _ = store.close();
}

// ============================================================================
// 4. scale_bench_test.go & scale_scanners_bench_test.go
// ============================================================================

struct ScaleFixture {
    _tmp: TempDir,
    db_path: String,
    target_ws: String,
    jsonl_uids: Vec<String>,
    doc_uids: Vec<String>,
    sqlite_uids: Vec<String>,
    store: Store,
    guard: Guard,
}

impl Drop for ScaleFixture {
    fn drop(&mut self) {
        let _ = self.guard.close();
        let _ = self.store.close();
    }
}

fn build_scale_fixture(n: usize) -> ScaleFixture {
    let tmp = TempDir::new("scale-fx");
    let db_path = tmp.join_str("index.db");
    let codex_dir = tmp.join_str("codex");
    let wiki_dir = tmp.join_str("wiki");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&wiki_dir).unwrap();

    let mut ws_list = Vec::with_capacity(10);
    for i in 0..10 {
        let ws = tmp.join_str(&format!("ws-{i:02}"));
        fs::create_dir_all(&ws).unwrap();
        ws_list.push(ws);
    }

    for s_idx in 0..n {
        let ws = if s_idx == 0 {
            &ws_list[0]
        } else {
            &ws_list[1 + (s_idx % 9)]
        };
        let sess_id = format!("sess-{s_idx:03}");
        let f_path = PathBuf::from(&codex_dir).join(format!("rollout-{s_idx:03}.jsonl"));
        let mut sb = String::new();
        sb.push_str(&format!(
            "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-01T00:00:00Z\",\"payload\":{{\"id\":{sess_id:?},\"cwd\":{ws:?},\"git\":{{\"branch\":\"main\"}}}}}}\n"
        ));
        sb.push_str(
            "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T00:00:01Z\",\"payload\":{\"type\":\"task_started\"}}\n",
        );
        for m_idx in 0..100usize {
            let role_type = if m_idx % 2 == 1 {
                "agent_message"
            } else {
                "user_message"
            };
            let msg_id = format!("m-{s_idx:03}-{m_idx:03}");
            let ts = format!(
                "2026-12-01T{:02}:{:02}:{:02}Z",
                (m_idx / 60) % 24,
                m_idx % 60,
                s_idx % 60
            );
            let mut body = format!(
                "Session {s_idx} turn {m_idx} baseline record: 系统模块状态巡检正常，吞吐量稳定运行在批次 {s_idx}-{m_idx}，延迟指标符合预期设定。"
            );
            if m_idx % 3 == 0 {
                body.push_str(" sharedcluster alpha metric check.");
            }
            if s_idx == 0 {
                match m_idx {
                    5 | 25 => {
                        body = format!(
                            "Session 0 turn {m_idx} target: 核心数据层启用二级缓存与 redis 缓存淘汰策略，降低热点读取放大 ({m_idx})."
                        );
                    }
                    15 | 35 => {
                        body = format!(
                            "Session 0 turn {m_idx} target: 生产集群自动化部署流水线已完成灰度发布与 canarytoken 校验 ({m_idx})."
                        );
                    }
                    45 => {
                        body = format!(
                            "Session 0 turn {m_idx} target: 出差签证材料清单与行程安排确认完毕 ({m_idx})."
                        );
                    }
                    55 => {
                        body = format!(
                            "Session 0 turn {m_idx} target: 架构平滑演进核心路线已经评审通过 ({m_idx})."
                        );
                    }
                    _ => {}
                }
            }
            sb.push_str(&format!(
                "{{\"type\":\"event_msg\",\"timestamp\":{ts:?},\"payload\":{{\"type\":{role_type:?},\"id\":{msg_id:?},\"message\":{body:?}}}}}\n"
            ));
        }
        sb.push_str(
            "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T23:59:59Z\",\"payload\":{\"type\":\"task_complete\"}}\n",
        );
        fs::write(&f_path, sb.as_bytes()).unwrap();
    }

    for d_idx in 0..n {
        let md_path = PathBuf::from(&wiki_dir).join(format!("doc-{d_idx:03}.md"));
        let mut sb = String::new();
        sb.push_str(&format!(
            "---\ntitle: 知识库文档 {d_idx:03}\ntags: [arch, scale]\n---\n"
        ));
        let sec_count = if d_idx == 0 && n >= 10 { n.max(10) } else { 10 };
        for sec in 0..sec_count {
            sb.push_str(&format!("## 章节 {d_idx:03}-{sec:03}\n"));
            let line_text = if d_idx == 0 && sec == 1 {
                "跨国团队商务签证办理周期与轻量游标同步规约说明，支持 redis 缓存加速。\n"
                    .to_string()
            } else {
                format!(
                    "文档 {d_idx} 小节 {sec} 记录了常规服务监控规范与容量基线说明，编号 {d_idx}-{sec}。\n"
                )
            };
            for pad in 0..6 {
                sb.push_str(&format!(
                    "补充段落 {d_idx}-{sec}-{pad}：保持分布式节点时钟同步与状态收敛观测。\n"
                ));
            }
            sb.push_str(&line_text);
        }
        fs::write(&md_path, sb.as_bytes()).unwrap();
    }

    let ext_path = tmp.join_str("ext_notes.db");
    {
        let mut ext_db = Connection::open(&ext_path).unwrap();
        ext_db
            .execute_batch(
                "CREATE TABLE notes (id TEXT PRIMARY KEY, title TEXT, content TEXT, updated_at TEXT)",
            )
            .unwrap();
        let tx = ext_db.transaction().unwrap();
        for i in 0..n.max(10) {
            tx.execute(
                "INSERT INTO notes(id,title,content,updated_at) VALUES (?1,?2,?3,?4)",
                params![
                    format!("note-{i:03}"),
                    format!("External Note {i:03}"),
                    format!("External SQLite record {i:03} tracking inventory batch and checkpoint state."),
                    "2026-12-01T12:00:00Z",
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let store = Store::open(&db_path).unwrap();
    store
        .upsert_route_store(RouteStore {
            store_id: "wiki-store".to_string(),
            kind: "markdown_dir".to_string(),
            name: "Wiki Store".to_string(),
            uri: wiki_dir,
            workspace_key: ws_list[0].clone(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    store
        .upsert_route_store(RouteStore {
            store_id: "ext-sqlite".to_string(),
            kind: "sqlite_ro".to_string(),
            name: "Ext SQLite".to_string(),
            uri: ext_path,
            workspace_key: ws_list[0].clone(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

    let ev = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![codex_dir],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev.messages_written, n * 100);

    let lim = n.max(1) as i64;
    let (jsonl_uids, doc_uids, sqlite_uids) = store
        .with_conn(|conn| {
            let mut j = Vec::new();
            {
                let mut st = conn.prepare(
                    "SELECT message_uid FROM idx_messages ORDER BY msg_rowid ASC LIMIT ?1",
                )?;
                let mut rows = st.query(params![lim])?;
                while let Some(r) = rows.next()? {
                    j.push(r.get::<_, String>(0)?);
                }
            }
            let mut d = Vec::new();
            {
                let mut st = conn.prepare(
                    "SELECT sec.section_uid FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.mime='text/markdown' ORDER BY sec.sec_rowid ASC LIMIT ?1",
                )?;
                let mut rows = st.query(params![lim])?;
                while let Some(r) = rows.next()? {
                    d.push(r.get::<_, String>(0)?);
                }
            }
            let mut s = Vec::new();
            {
                let mut st = conn.prepare(
                    "SELECT sec.section_uid FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.mime='application/vnd.sqlite3' ORDER BY sec.sec_rowid ASC LIMIT ?1",
                )?;
                let mut rows = st.query(params![lim])?;
                while let Some(r) = rows.next()? {
                    s.push(r.get::<_, String>(0)?);
                }
            }
            Ok((j, d, s))
        })
        .unwrap();

    let guard = Guard::new(&db_path, "");
    ScaleFixture {
        _tmp: tmp,
        db_path,
        target_ws: ws_list[0].clone(),
        jsonl_uids,
        doc_uids,
        sqlite_uids,
        store,
        guard,
    }
}

fn explain_plan_summary<P: rusqlite::Params>(conn: &Connection, sql_str: &str, params: P) -> String {
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql_str}"))
        .unwrap();
    let mut rows = stmt.query(params).unwrap();
    let mut lines = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        let detail: String = row.get(3).unwrap();
        lines.push(detail);
    }
    lines.join(" | ")
}

#[test]
fn test_scale_zero_comments_and_baseline_correctness() {
    let fx = build_scale_fixture(10);

    // Verify fixture locators resolve cleanly across jsonl, markdown, and sqlite_ro
    assert!(!fx.jsonl_uids.is_empty());
    assert!(!fx.doc_uids.is_empty());
    assert!(!fx.sqlite_uids.is_empty());
    for uid in [
        &fx.jsonl_uids[0],
        &fx.doc_uids[0],
        &fx.sqlite_uids[0],
    ] {
        let resolved = fx
            .store
            .resolve(&ResolveRequest {
                message_uid: uid.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(resolved.status, "verified");
    }

    let cases: [(&str, SearchRequest, usize); 9] = [
        (
            "CJK2_All",
            SearchRequest {
                query: "缓存".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            2,
        ),
        (
            "CJK2_Deploy_Scoped",
            SearchRequest {
                query: "部署".to_string(),
                scope: Scope {
                    cwd: fx.target_ws.clone(),
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            2,
        ),
        (
            "Mixed_EN_CJK2",
            SearchRequest {
                query: "redis 缓存".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            2,
        ),
        (
            "CJK_FallbackBigram",
            SearchRequest {
                query: "架构演进路线".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            1,
        ),
        (
            "CJK3Plus",
            SearchRequest {
                query: "灰度发布".to_string(),
                scope: Scope {
                    cwd: fx.target_ws.clone(),
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            2,
        ),
        (
            "EN_FTS_All",
            SearchRequest {
                query: "canarytoken".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            2,
        ),
        (
            "EN_FTS_ScopedCommon",
            SearchRequest {
                query: "sharedcluster".to_string(),
                scope: Scope {
                    cwd: fx.target_ws.clone(),
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            },
            10,
        ),
        (
            "Docs_CJK2",
            SearchRequest {
                query: "签证".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                mode: "docs".to_string(),
                limit: 10,
                ..Default::default()
            },
            1,
        ),
        (
            "Docs_CJK4",
            SearchRequest {
                query: "轻量游标".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                mode: "docs".to_string(),
                limit: 10,
                ..Default::default()
            },
            1,
        ),
    ];

    for (name, req, min_n) in cases {
        let res = fx.guard.search(req).unwrap();
        assert!(
            res.row_count >= min_n,
            "{name} expected >={min_n} rows, got {}",
            res.row_count
        );
    }

    // Open attached read-only memory handle identically to Guard::acquire_handle to inspect EXPLAIN QUERY PLAN
    let eqp_conn = Connection::open_with_flags(
        ":memory:",
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    register_sqlite_functions(&eqp_conn).unwrap();
    let idx = "_i_eqp";
    eqp_conn
        .execute(
            &format!("ATTACH DATABASE ?1 AS {idx}"),
            params![fileidentity::uri(&fx.db_path, "mode=ro")],
        )
        .unwrap();

    let has_cjk_msg: i64 = eqp_conn
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM {idx}.sqlite_master WHERE type='table' AND name='idx_messages_cjk'"
            ),
            [],
            |r| r.get(0),
        )
        .unwrap();
    let has_cjk_doc: i64 = eqp_conn
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM {idx}.sqlite_master WHERE type='table' AND name='idx_doc_sections_cjk'"
            ),
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_cjk_msg, 1);
    assert_eq!(has_cjk_doc, 1);

    let plan_cjk2 = explain_plan_summary(
        &eqp_conn,
        &format!(
            "WITH cand(rid) AS MATERIALIZED (SELECT rowid FROM {idx}.idx_messages_cjk WHERE idx_messages_cjk MATCH ?1) SELECT m.message_uid FROM cand CROSS JOIN {idx}.idx_messages m ON m.msg_rowid=cand.rid CROSS JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid LIMIT 20"
        ),
        params!["\"缓存\""],
    );
    assert!(
        plan_cjk2.contains("idx_messages_cjk VIRTUAL TABLE INDEX")
            && plan_cjk2.contains("SEARCH m USING INTEGER PRIMARY KEY"),
        "expected FTS CJK virtual index + PK search in CJK2 plan, got: {plan_cjk2}"
    );

    let plan_mixed = explain_plan_summary(
        &eqp_conn,
        &format!(
            "WITH cand(rid) AS MATERIALIZED (SELECT rowid FROM {idx}.idx_messages_fts WHERE idx_messages_fts MATCH ?1 UNION SELECT rowid FROM {idx}.idx_messages_cjk WHERE idx_messages_cjk MATCH ?2) SELECT m.message_uid FROM cand CROSS JOIN {idx}.idx_messages m ON m.msg_rowid=cand.rid CROSS JOIN {idx}.idx_sessions s ON s.session_uid=m.session_uid LIMIT 20"
        ),
        params!["\"redis\"", "\"缓存\""],
    );
    assert!(
        plan_mixed.contains("idx_messages_fts VIRTUAL TABLE INDEX")
            && plan_mixed.contains("idx_messages_cjk VIRTUAL TABLE INDEX"),
        "expected UNION of FTS + CJK virtual indexes in mixed plan, got: {plan_mixed}"
    );

    let plan_doc = explain_plan_summary(
        &eqp_conn,
        &format!(
            "WITH cand(rid) AS MATERIALIZED (SELECT rowid FROM {idx}.idx_doc_sections_cjk WHERE idx_doc_sections_cjk MATCH ?1) SELECT sec.section_uid FROM cand CROSS JOIN {idx}.idx_doc_sections sec ON sec.sec_rowid=cand.rid CROSS JOIN {idx}.idx_docs d ON d.doc_id=sec.doc_id LIMIT 20"
        ),
        params!["\"签证\""],
    );
    assert!(
        plan_doc.contains("idx_doc_sections_cjk VIRTUAL TABLE INDEX")
            && plan_doc.contains("SEARCH sec USING INTEGER PRIMARY KEY"),
        "expected doc CJK virtual index + PK search, got: {plan_doc}"
    );
}

#[test]
fn test_scale_legacy_cjk_backfill_and_trigger_mutation_parity() {
    let dir = TempDir::new("scale-legacy-cjk");
    let db_path = dir.join_str("legacy_pre_cjk.db");

    {
        let raw_db = Connection::open(&db_path).unwrap();
        raw_db.execute_batch(DDL_SCHEMA_V2).unwrap();
        raw_db.execute_batch(DDL_SCHEMA_V3_ADDON).unwrap();
        let now = "2026-12-01T00:00:00Z";
        for (k, v) in [
            ("schema_version", "3"),
            ("index_generation", "pre_cjk_gen"),
            ("global_index_seq", "10"),
            ("inserted_since_merge", "0"),
            ("noise_cleanup_v1", "1"),
        ] {
            raw_db
                .execute(
                    "INSERT INTO idx_meta(key,value,updated_at) VALUES (?1,?2,?3)",
                    params![k, v, now],
                )
                .unwrap();
        }
        raw_db
            .execute(
                "INSERT INTO idx_sessions(session_uid,agent,native_session_id,cwd,message_count,last_index_seq,status,updated_at) VALUES ('codex:leg1','codex','leg1','/tmp/ws-leg',2,2,'active',?1)",
                params![now],
            )
            .unwrap();
        raw_db
            .execute_batch(
                "INSERT INTO idx_messages(message_uid,session_uid,ordinal,native_msg_id,role,created_at,dialogue_text,byte_len,content_sha256,index_seq,locator_kind) VALUES ('m-leg-1','codex:leg1',1,'1','user','2026-12-01T00:00:00Z','遗留数据库启用二级缓存与 redis 加速',42,'sha1',1,'opaque'), ('m-leg-2','codex:leg1',2,'2','assistant','2026-12-01T00:01:00Z','跨国出差签证材料已归档',30,'sha2',2,'opaque');",
            )
            .unwrap();
        raw_db
            .execute(
                "INSERT INTO idx_docs(doc_id,path,title,workspace_key,content_sha256,section_count,index_seq,status,updated_at) VALUES ('doc:leg1','/tmp/ws-leg/guide.md','部署指南','/tmp/ws-leg','dsha',1,3,'active',?1)",
                params![now],
            )
            .unwrap();
        raw_db
            .execute_batch(
                "INSERT INTO idx_doc_sections(section_uid,doc_id,ordinal,heading_path,start_line,end_line,content_text,content_sha256,index_seq) VALUES ('docsec:leg1:1:abcd1234','doc:leg1',1,'部署章节',1,5,'生产环境自动化部署检查清单','ssha',4);",
            )
            .unwrap();
    }

    // 1. Unmigrated RO fallback before idx_messages_cjk exists
    {
        let ro_guard = Guard::new(&db_path, "");
        let pre_res = ro_guard
            .search(SearchRequest {
                query: "缓存".to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                limit: 5,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            pre_res.row_count, 1,
            "expected unmigrated RO fallback search to return 1 row"
        );
        ro_guard.close().unwrap();
    }

    // 2. Store::open runs cjk_bigram_v1 migration and backfill
    let store = Store::open(&db_path).unwrap();
    let cjk_flag: String = store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM idx_meta WHERE key='cjk_bigram_v1'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(cjk_flag, "1");

    let guard = Guard::new(&db_path, "");
    for (query, mode, want) in [
        ("缓存", "", "m-leg-1"),
        ("签证", "", "m-leg-2"),
        ("redis 缓存", "", "m-leg-1"),
        ("部署", "docs", "docsec:leg1:1:abcd1234"),
    ] {
        let res = guard
            .search(SearchRequest {
                query: query.to_string(),
                scope: Scope {
                    all: true,
                    ..Default::default()
                },
                mode: mode.to_string(),
                limit: 5,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            res.row_count, 1,
            "backfilled search {query:?} (mode={mode}) failed: {:?}",
            res.rows
        );
        let rows = res.rows.unwrap();
        let got_id = if mode == "docs" {
            rows[0]["section_uid"].as_str().unwrap()
        } else {
            rows[0]["message_uid"].as_str().unwrap()
        };
        assert_eq!(got_id, want);
    }

    // 3. UPDATE trigger parity
    store
        .with_conn(|conn| {
            conn.execute_batch(
                "UPDATE idx_messages SET dialogue_text='更新后启用灰度扩容方案' WHERE message_uid='m-leg-1'; UPDATE idx_meta SET value='11' WHERE key='global_index_seq';",
            )?;
            Ok(())
        })
        .unwrap();

    let old_hit = guard
        .search(SearchRequest {
            query: "缓存".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            limit: 5,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        old_hit.row_count, 0,
        "expected 0 rows for old bigram after UPDATE trigger"
    );

    let new_hit = guard
        .search(SearchRequest {
            query: "扩容".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            limit: 5,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        new_hit.row_count, 1,
        "expected 1 row for new bigram after UPDATE trigger"
    );

    // 4. DELETE trigger parity
    store
        .with_conn(|conn| {
            conn.execute_batch(
                "DELETE FROM idx_messages WHERE message_uid='m-leg-1'; UPDATE idx_meta SET value='12' WHERE key='global_index_seq';",
            )?;
            Ok(())
        })
        .unwrap();

    let del_hit = guard
        .search(SearchRequest {
            query: "扩容".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            limit: 5,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        del_hit.row_count, 0,
        "expected 0 rows after DELETE trigger"
    );

    // 5. FTS integrity check across all 6 FTS5 tables
    let rep = store.status(true).unwrap();
    assert_eq!(
        rep.fts_integrity_ok,
        Some(true),
        "expected FTS integrity check OK across all 6 FTS5 tables, got {rep:?}"
    );

    let _ = guard.close();
    let _ = store.close();
}

// --- Reference scanners & fixtures for TestScaleScannersByteExactParity ---

fn reference_extract_pdf_pages_pure_go(raw: &[u8]) -> Vec<String> {
    let stream_re = RegexBuilder::new(r"(?s)stream\r?\n(.*?)\r?\nendstream")
        .unicode(false)
        .build()
        .unwrap();
    let bt_block_re = RegexBuilder::new(r"(?s)BT\b(.*?)\bET")
        .unicode(false)
        .build()
        .unwrap();
    let text_op_re = RegexBuilder::new(
        r#"(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\t\n\f\r ]+>)[\t\n\f\r ]*(?:Tj|'|\")|\[((?:[^\[\]]|\((?:\\.|[^\\()])*\))*)\][\t\n\f\r ]*TJ"#,
    )
    .unicode(false)
    .build()
    .unwrap();
    let array_str_re = RegexBuilder::new(r"\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\t\n\f\r ]+>")
        .unicode(false)
        .build()
        .unwrap();

    let mut pages = Vec::new();
    for caps in stream_re.captures_iter(raw) {
        let Some(m) = caps.get(1) else {
            continue;
        };
        let mut data = m.as_bytes().to_vec();
        let mut uncomp = Vec::new();
        if ZlibDecoder::new(m.as_bytes())
            .take(2 << 20)
            .read_to_end(&mut uncomp)
            .is_ok()
            && !uncomp.is_empty()
        {
            data = uncomp;
        }
        let blocks: Vec<_> = bt_block_re.captures_iter(&data).collect();
        if blocks.is_empty() {
            continue;
        }
        let mut sb = String::new();
        for b in blocks {
            let b_inner = b.get(1).unwrap().as_bytes();
            for op in text_op_re.captures_iter(b_inner) {
                if let Some(m1) = op.get(1) {
                    if !m1.as_bytes().is_empty() {
                        sb.push_str(&reference_decode_pdf_token(m1.as_bytes()));
                    }
                } else if let Some(m2) = op.get(2) {
                    if !m2.as_bytes().is_empty() {
                        for tok in array_str_re.find_iter(m2.as_bytes()) {
                            sb.push_str(&reference_decode_pdf_token(tok.as_bytes()));
                        }
                    }
                }
                sb.push(' ');
            }
            sb.push('\n');
        }
        let txt = reference_clean_pdf_text(&sb);
        if !txt.is_empty() {
            pages.push(txt);
        }
    }
    pages
}

fn reference_decode_pdf_token(tok: &[u8]) -> String {
    if tok.len() < 2 {
        return String::new();
    }
    if tok[0] == b'(' && tok[tok.len() - 1] == b')' {
        let inner = &tok[1..tok.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'(' | b')' | b'\\' => out.push(inner[i]),
                    other => out.push(other),
                }
                i += 1;
                continue;
            }
            out.push(inner[i]);
            i += 1;
        }
        return reference_decode_pdf_bytes(&out);
    }
    if tok[0] == b'<' && tok[tok.len() - 1] == b'>' {
        let mut hex_str: String = tok[1..tok.len() - 1]
            .iter()
            .filter(|b| b.is_ascii_hexdigit())
            .map(|&b| b as char)
            .collect();
        if hex_str.len() % 2 == 1 {
            hex_str.push('0');
        }
        if let Ok(b) = hex::decode(&hex_str) {
            return reference_decode_pdf_bytes(&b);
        }
    }
    String::new()
}

fn reference_decode_pdf_bytes(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFE && b[1] == 0xFF {
        let mut u16_buf = Vec::with_capacity((b.len() - 2) / 2);
        let mut i = 2usize;
        while i + 1 < b.len() {
            u16_buf.push(((b[i] as u16) << 8) | (b[i + 1] as u16));
            i += 2;
        }
        return String::from_utf16_lossy(&u16_buf);
    }
    std::str::from_utf8(b)
        .map(ToOwned::to_owned)
        .unwrap_or_default()
}

fn reference_clean_pdf_text(s: &str) -> String {
    let mut out = Vec::new();
    for ln in s.split('\n') {
        let joined = ln.split_whitespace().collect::<Vec<_>>().join(" ");
        if !joined.is_empty() {
            out.push(joined);
        }
    }
    out.join("\n").trim().to_string()
}

fn build_minimal_test_pdf(page_texts: &[&str]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"%PDF-1.4\n");
    for (i, txt) in page_texts.iter().enumerate() {
        let stream = format!(
            "BT /F1 12 Tf 72 720 Td ({}) Tj ET",
            txt.replace(')', "\\)")
        );
        buf.extend_from_slice(b"% page\n");
        buf.extend(std::iter::repeat_n(b' ', i));
        buf.extend_from_slice(b"stream\n");
        buf.extend_from_slice(stream.as_bytes());
        buf.extend_from_slice(b"\nendstream\n");
    }
    buf.extend_from_slice(b"%%EOF\n");
    buf
}

fn build_realistic_pdf(doc_idx: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"%PDF-1.4\n");
    for obj in 0..6usize {
        buf.extend_from_slice(
            format!("{} 0 obj\n<< /Length 64 /Subtype /Image >>\nstream\n", obj + 1).as_bytes(),
        );
        for k in 0..64usize {
            buf.push((0x80 + ((doc_idx + obj + k) & 0x3F)) as u8);
        }
        buf.extend_from_slice(b"\nendstream\nendobj\n");
    }
    for page in 0..4usize {
        let content = format!(
            "BT\n/F1 12 Tf\n72 720 Td\n(Document {:03} Page {} \\(Architecture\\)) Tj\n0 -18 Td\n[(Section ) -120 (Alpha-Beta ) <496E646578> ( ) <FEFF4E2D658768C07D22>] TJ\n0 -18 Td\n(Throughput steady at {} ops/sec\\tverified) '\nET",
            doc_idx,
            page + 1,
            (doc_idx + 1) * (page + 1) * 100
        );
        buf.extend_from_slice(
            format!(
                "{} 0 obj\n<< /Length {} >>\nstream\n",
                10 + page,
                content.len()
            )
            .as_bytes(),
        );
        if page % 2 == 1 {
            let mut zw = ZlibEncoder::new(Vec::new(), Compression::default());
            zw.write_all(content.as_bytes()).unwrap();
            buf.extend_from_slice(&zw.finish().unwrap());
        } else {
            buf.extend_from_slice(content.as_bytes());
        }
        buf.extend_from_slice(b"\nendstream\nendobj\n");
    }
    buf.extend_from_slice(b"%%EOF\n");
    buf
}

fn build_realistic_pdf_corpus(count: usize) -> Vec<Vec<u8>> {
    (0..count).map(build_realistic_pdf).collect()
}

fn build_realistic_markdown_corpus(count: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(count);
    for d in 0..count {
        let mut sb = String::new();
        sb.push_str(&format!(
            "---\ntitle: 架构设计规范 {d:03}\ntags: [architecture, storage, index]\n---\n\n"
        ));
        sb.push_str(&format!(
            "# 架构设计规范 {d:03}\n\n本文件描述多源本地记忆索引在阶段 {d} 的增量收敛规则。\n\n"
        ));
        for sec in 0..12usize {
            sb.push_str(&format!("## 模块 {sec:02}：增量扫描与定位器\n\n"));
            sb.push_str(&format!("### 子项 {sec:02}.1：字节偏移与哈希校验\n\n"));
            for p in 0..5usize {
                sb.push_str(&format!(
                    "- 条目 {d}-{sec}-{p}：保持跨宿主消息与本地文档章节的一致性定位 (offset={}).\n",
                    (sec + 1) * (p + 1) * 128
                ));
            }
            sb.push_str(
                "\n```go\nfunc verifyChunk() bool {\n\t# inside code fence is not a heading\n\treturn true\n}\n```\n\n",
            );
        }
        out.push(sb.into_bytes());
    }
    out
}

fn build_realistic_plain_text_corpus(count: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(count);
    for d in 0..count {
        let mut sb = String::new();
        for ln in 0..125usize {
            sb.push_str(&format!(
                "2026-12-11T10:{:02}:{:02}Z [doc-{d:03}] 本地运行日志行 {ln:03}：同步检查点延迟稳定，无丢包。\n",
                (ln / 60) % 24,
                ln % 60
            ));
        }
        out.push(sb.into_bytes());
    }
    out
}

fn reference_markdown_extract(
    path: &str,
    raw: &[u8],
) -> (String, String, String, Vec<DocumentSectionInput>) {
    let text = String::from_utf8_lossy(raw);
    let (title, _, tags, mut secs) = parse_markdown_sections(path, &text);
    for sec in &mut secs {
        if sec.end_line > sec.start_line {
            sec.anchor = format!("line={}-{}", sec.start_line, sec.end_line);
        } else {
            sec.anchor = format!("line={}", sec.start_line.max(1));
        }
    }
    (title, tags, "Markdown".to_string(), secs)
}

fn reference_plain_text_extract(
    path: &str,
    raw: &[u8],
) -> (String, String, String, Vec<DocumentSectionInput>) {
    let text = String::from_utf8_lossy(raw);
    let title = Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut secs = Vec::new();
    const CHUNK_LINES: usize = 40;
    let mut start = 0usize;
    while start < lines.len() {
        let end = (start + CHUNK_LINES).min(lines.len());
        let joined = lines[start..end].join("\n");
        let body = joined.trim();
        if !body.is_empty() {
            secs.push(DocumentSectionInput {
                section_uid: String::new(),
                ordinal: (secs.len() + 1) as isize,
                heading_path: title.clone(),
                heading_level: 0,
                start_line: (start + 1) as i32,
                end_line: end as i32,
                anchor: format!("line={}-{}", start + 1, end),
                meta_json: String::new(),
                content_text: body.to_string(),
                content_sha256: content_sha256(body),
            });
        }
        start += CHUNK_LINES;
    }
    (title, String::new(), "文本".to_string(), secs)
}

fn write_sqlite_ro_fixture_db(dir: &TempDir, rows: usize) -> String {
    let db_path = dir.join_str(&format!("ext_facts_{rows}.db"));
    let mut db = Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TABLE facts (fact_id TEXT PRIMARY KEY, key TEXT, value TEXT, updated_at TEXT)",
    )
    .unwrap();
    let tx = db.transaction().unwrap();
    for i in 0..rows {
        let ts = format!("2026-12-11T12:{:02}:{:02}Z", (i / 60) % 24, i % 60);
        tx.execute(
            "INSERT INTO facts(fact_id,key,value,updated_at) VALUES (?1,?2,?3,?4)",
            params![
                format!("fact-{i:04}"),
                format!("规则条目-{i:04}"),
                format!("外部只读 SQLite 记忆事实 #{i:04}：索引吞吐与局部性验证。"),
                ts,
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    db_path
}

struct SeededRng(u64);

impl SeededRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        // SplitMix64 deterministic PRNG
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z as usize) % bound
    }
}

#[test]
fn test_scale_scanners_byte_exact_parity() {
    std::env::set_var("MNEMON_DISABLE_OCR", "1");

    // 1. PDF corpus + edge cases differential check
    let mut pdfs = build_realistic_pdf_corpus(5);
    pdfs.push(build_minimal_test_pdf(&[
        "Simple Page One",
        "Second Page (escaped) and \\n newline",
    ]));
    pdfs.push(
        b"%PDF-1.4\n1 0 obj\nstream\r\nBT (<48 65 6C 6C 6F>) Tj [<414> ( world)] TJ ET\r\nendstream\n%%EOF"
            .to_vec(),
    );
    pdfs.push(b"%PDF-1.4\n1 0 obj\nstream\nnot a text stream at all\nendstream\n%%EOF".to_vec());

    for (i, raw) in pdfs.iter().enumerate() {
        let got = extract_pdf_pages_pure_rust(raw);
        let want = reference_extract_pdf_pages_pure_go(raw);
        assert_eq!(got, want, "pdf[{i}] mismatch:\ngot:  {got:?}\nwant: {want:?}");
    }

    // 2. 500-trial seeded PRNG PDF stream differential check
    let mut rng = SeededRng::new(2026_1212);
    let pdf_frags = [
        "stream\n",
        "\nendstream\n",
        "stream\r\n",
        "\r\nendstream\n",
        "BT ",
        " ET ",
        "BTX",
        "XET",
        "BT\n",
        "\nET",
        "(hello world) Tj ",
        "(escaped \\( \\[ \\] \\) \\n \\t) ' ",
        "(quote) \" ",
        "<48656C6C6F> Tj ",
        "<FEFF4E2D6587> Tj ",
        "<41 42 4> ' ",
        "[(arr1) -50 <4F4B> ( [bracket] ) (unclosed ] TJ ",
        "[(a) (b)] TJ ",
        "(not_an_op) ",
        "[not_tj] ",
    ];
    for trial in 0..500 {
        let mut sb = String::from("%PDF-1.4\n");
        for _ in 0..14 {
            sb.push_str(pdf_frags[rng.next_usize(pdf_frags.len())]);
        }
        let raw = sb.as_bytes();
        let got = extract_pdf_pages_pure_rust(raw);
        let want = reference_extract_pdf_pages_pure_go(raw);
        assert_eq!(
            got, want,
            "random pdf trial {trial} mismatch:\nraw:  {sb:?}\ngot:  {got:?}\nwant: {want:?}"
        );
    }

    // 3. Plain-text 40-line chunking differential check
    let mut plain_samples = build_realistic_plain_text_corpus(3);
    plain_samples.push(b"single line without newline".to_vec());
    plain_samples.push(b"line1\r\nline2\r\n\r\nline4\r\n".to_vec());
    plain_samples.push(format!("{}after empty chunk\n", "\n".repeat(85)).into_bytes());

    for (i, raw) in plain_samples.iter().enumerate() {
        let p = format!("/tmp/sample-{i}.txt");
        let (got_title, got_tags, got_prov, got_secs) =
            extract_markdown_or_text(&p, "text/plain", raw).unwrap();
        let (want_title, want_tags, want_prov, want_secs) = reference_plain_text_extract(&p, raw);
        assert_eq!(got_title, want_title, "plain[{i}] title mismatch");
        assert_eq!(got_tags, want_tags, "plain[{i}] tags mismatch");
        assert_eq!(got_prov, want_prov, "plain[{i}] prov mismatch");
        assert_eq!(got_secs, want_secs, "plain[{i}] secs mismatch");
    }

    // 4. Markdown fast scanner vs parse_markdown_sections differential check (incl. ---\n---)
    let mut md_samples = build_realistic_markdown_corpus(2);
    md_samples.push(b"---\ntitle: Only Frontmatter\ntags:\n  - alpha\n  - beta\n---\n".to_vec());
    md_samples.push(b"---\n---".to_vec());
    md_samples.push(b"Plain paragraph without headings\r\nSecond line\r\n".to_vec());
    md_samples.push(b"# Single Heading".to_vec());
    md_samples.push(Vec::new());

    for (i, raw) in md_samples.iter().enumerate() {
        let p = format!("/tmp/spec-{i}.md");
        let (title, tags, prov, secs) = extract_markdown_or_text(&p, "text/markdown", raw).unwrap();
        let (w_title, w_tags, w_prov, w_secs) = reference_markdown_extract(&p, raw);
        assert_eq!(title, w_title, "markdown[{i}] title mismatch");
        assert_eq!(tags, w_tags, "markdown[{i}] tags mismatch");
        assert_eq!(prov, w_prov, "markdown[{i}] prov mismatch");
        assert_eq!(secs, w_secs, "markdown[{i}] secs mismatch");
    }

    // 5. sync_sqlite_ro_store canonical MetaJSON + custom query
    let tmp = TempDir::new("scale-sqlite-ro");
    let ext_db_path = write_sqlite_ro_fixture_db(&tmp, 25);
    let store = Store::open(&tmp.join_str("index.db")).unwrap();

    let rs = RouteStore {
        store_id: "parity-ro".to_string(),
        kind: "sqlite_ro".to_string(),
        uri: ext_db_path.clone(),
        enabled: true,
        ..Default::default()
    };
    let res = store.sync_sqlite_ro_store(&rs).unwrap();
    assert_eq!(res.docs_written, 1);
    assert_eq!(res.sections_written, 25);

    let sample_meta: String = store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT sec.meta_json FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.store_id='parity-ro' ORDER BY sec.ordinal ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    let parsed_meta: BTreeMap<String, Value> = serde_json::from_str(&sample_meta).unwrap();
    let remarshaled = serde_json::to_string(&parsed_meta).unwrap();
    assert_eq!(
        sample_meta, remarshaled,
        "preset MetaJSON canonical mismatch:\ngot:  {sample_meta}\nwant: {remarshaled}"
    );
    // Also verify HashMap round-trip parses cleanly
    let parsed_hash: HashMap<String, Value> = serde_json::from_str(&sample_meta).unwrap();
    assert!(!parsed_hash.is_empty());

    let mut cfg = BTreeMap::new();
    cfg.insert(
        "query".to_string(),
        Value::String("SELECT fact_id, key, value FROM facts ORDER BY fact_id ASC LIMIT 10".to_string()),
    );
    let custom_rs = RouteStore {
        store_id: "parity-custom".to_string(),
        kind: "sqlite_ro".to_string(),
        uri: ext_db_path,
        enabled: true,
        config: cfg,
        ..Default::default()
    };
    let res_custom = store.sync_sqlite_ro_store(&custom_rs).unwrap();
    assert_eq!(res_custom.docs_written, 1);
    assert_eq!(res_custom.sections_written, 10);

    let _ = store.close();
}
