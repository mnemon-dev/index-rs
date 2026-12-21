use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use indexdb::{
    canonical_cwd, content_sha256, create_empty_horizon_tables, derive_workspace_key,
    export_changes, rebuild_store, sync_store, validate_read_only_sql, CancelToken, DocumentInput,
    ExportCheckpoint, ExportRequest, FileBatch, FileCheckpoint, Guard, IngestBatch, MessageInput,
    QueryRequest, ResolveRequest, RouteStore, Scope, SearchRequest, SessionInput, SourceRoot,
    Store, SyncEvent, SyncOptions, WorkspaceFilter,
};
use rusqlite::{params, Connection};

fn temp_test_dir(prefix: &str) -> PathBuf {
    let raw = std::env::temp_dir().join(format!(
        "mnemon-e2e-{}-{}",
        prefix,
        indexdb::schema::random_hex(6)
    ));
    fs::create_dir_all(&raw).unwrap();
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn write_fixture(dir: &PathBuf, rel: &str, content: &str) -> String {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn test_dual_same_name_workspace_isolation_and_lexical_gate() {
    let tmp = temp_test_dir("dual-ws");
    let db_path = tmp.join("index.db").to_string_lossy().into_owned();
    let hz_path = tmp.join("horizon.db").to_string_lossy().into_owned();

    let ws_a = tmp
        .join("org-alpha")
        .join("same-name")
        .to_string_lossy()
        .into_owned();
    let ws_b = tmp
        .join("org-beta")
        .join("same-name")
        .to_string_lossy()
        .into_owned();

    write_fixture(
        &tmp,
        "codex/rollout-a.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-12-01T10:00:00Z","payload":{{"id":"sess-a","cwd":{:?},"git":{{"branch":"main"}}}}}}"#,
                    ws_a
                ),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"response_item","timestamp":"2026-12-01T10:01:05Z","payload":{"type":"function_call","name":"edit","arguments":"{\"file_path\":\"deploy/canary.yaml\"}"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:10Z","payload":{"type":"user_message","id":"u1","message":"Alpha canary rollout: 先灰度 10% 并检查 deploy/canary.yaml"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:20Z","payload":{"type":"agent_message","id":"a1","message":"确认 Alpha 方案为 10% canary rollout。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:25Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );

    write_fixture(
        &tmp,
        "codex/rollout-b.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-12-01T11:00:00Z","payload":{{"id":"sess-b","cwd":{:?},"git":{{"branch":"main"}}}}}}"#,
                    ws_b
                ),
                r#"{"type":"event_msg","timestamp":"2026-12-01T11:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T11:01:10Z","payload":{"type":"user_message","id":"u1","message":"Beta SECRET canary rollout: 绝密灰度 99% 不要泄露给 Alpha"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T11:01:20Z","payload":{"type":"agent_message","id":"a1","message":"Beta 绝密记录已确认。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T11:01:25Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );

    let store = Store::open(&db_path).unwrap();
    let ev = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev.sessions_updated, 2);
    assert_eq!(ev.messages_written, 4);

    {
        let hz_db = Connection::open(&hz_path).unwrap();
        create_empty_horizon_tables(&hz_db).unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_records VALUES ('rec-a', ?1, 'src-a', 'session://codex/sess-a#user/u1', 'h1', 'user', '2026-12-01T10:01:10Z', 1, 1)",
                params![ws_a],
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_records VALUES ('rec-b', ?1, 'src-b', 'session://codex/sess-b#user/u1', 'h2', 'user', '2026-12-01T11:01:10Z', 1, 1)",
                params![ws_b],
            )
            .unwrap();
        hz_db
            .execute_batch(
                "INSERT INTO hz_chunks VALUES ('chk-a', 'rec-a', 0, 10, 'Alpha');
                 INSERT INTO hz_chunks VALUES ('chk-b', 'rec-b', 0, 10, 'Beta');
                 INSERT INTO hz_evidence VALUES ('fact', 'fact-a', 'chk-a');
                 INSERT INTO hz_evidence VALUES ('fact', 'fact-b', 'chk-b');",
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_facts VALUES ('fact-a', ?1, 'canary_rollout_pct', '10%', 'confirmed', '', '2026-12-01T10:02:00Z')",
                params![ws_a],
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_facts VALUES ('fact-b', ?1, 'canary_rollout_pct', '99%-SECRET', 'confirmed', '', '2026-12-01T11:02:00Z')",
                params![ws_b],
            )
            .unwrap();
    }

    let guard = Guard::new(&db_path, &hz_path);
    let r_count = guard
        .query(QueryRequest {
            sql: "SELECT COUNT(*) AS msg_cnt FROM messages".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let rows = r_count.rows.unwrap();
    assert_eq!(rows[0]["msg_cnt"].as_i64(), Some(2));

    let r_fts = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid, m.dialogue_text FROM messages_fts f JOIN messages m ON m.msg_rowid = f.rowid WHERE messages_fts MATCH 'canary'".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert!(r_fts.cache_hit);
    assert_eq!(r_fts.row_count, 2);
    for row in r_fts.rows.unwrap() {
        assert!(!row["dialogue_text"].as_str().unwrap().contains("SECRET"));
    }

    let r_cn = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid FROM messages_trigram t JOIN messages m ON m.msg_rowid = t.rowid WHERE t.dialogue_text LIKE '%绝密灰度%'".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_cn.row_count, 0);

    let r_hz = guard
        .query(QueryRequest {
            sql: "SELECT fact_id, value FROM hz_facts WHERE key = 'canary_rollout_pct'".to_string(),
            scope: Scope {
                cwd: ws_a.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_hz.row_count, 1);
    assert_eq!(r_hz.rows.unwrap()[0]["value"].as_str(), Some("10%"));

    for bad in [
        "ATTACH DATABASE '/tmp/x.db' AS evil",
        "PRAGMA table_info(messages)",
        "SELECT 1; DELETE FROM messages",
        "INSERT INTO messages(message_uid) VALUES ('x')",
        "UPDATE sessions SET title = 'hacked'",
        "DROP TABLE sessions",
        "SELECT load_extension('evil.so')",
        "SELECT * FROM idx_messages",
    ] {
        assert!(
            guard
                .query(QueryRequest {
                    sql: bad.to_string(),
                    scope: Scope {
                        cwd: ws_a.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .is_err(),
            "expected sqlguard to reject {bad}"
        );
    }
    assert!(validate_read_only_sql(
        "SELECT REPLACE(dialogue_text, 'a', 'b') AS txt FROM messages LIMIT 5"
    )
    .is_ok());

    let _ = guard.close();
    let _ = store.close();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_priority_cwd_rebuild_zst_rename_and_retraction() {
    let tmp = temp_test_dir("priority-zst");
    let db_path = tmp.join("index.db").to_string_lossy().into_owned();
    let ws_main = tmp.join("ws-main").to_string_lossy().into_owned();
    let ws_other = tmp.join("ws-other").to_string_lossy().into_owned();

    let p_main = write_fixture(
        &tmp,
        "codex/ws-main/rollout-mon.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-12-01T10:00:00Z","payload":{{"id":"sess-mon","cwd":{:?}}}}}"#,
                    ws_main
                ),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:05Z","payload":{"type":"user_message","id":"u1","message":"周一提议先灰度 5%"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:10Z","payload":{"type":"agent_message","id":"a1","message":"已记录 5% 提议。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-01T10:01:15Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );
    write_fixture(
        &tmp,
        "codex/ws-other/rollout-old.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-11-01T10:00:00Z","payload":{{"id":"sess-old","cwd":{:?}}}}}"#,
                    ws_other
                ),
                r#"{"type":"event_msg","timestamp":"2026-11-01T10:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-11-01T10:01:05Z","payload":{"type":"user_message","id":"u1","message":"历史无关项目对话"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-11-01T10:01:10Z","payload":{"type":"agent_message","id":"a1","message":"收到。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-11-01T10:01:15Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );

    let store = Store::open(&db_path).unwrap();
    let events: Arc<Mutex<Vec<SyncEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            priority_cwd: ws_main.clone(),
            on_event: Some(Arc::new(move |e| {
                events_cb.lock().unwrap().push(e);
            })),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(events.lock().unwrap()[0].event, "ready");

    let wm1 = store
        .scope_watermark(&Scope {
            cwd: ws_main.clone(),
            ..Default::default()
        })
        .unwrap();
    let orig_hash = content_sha256("周一提议先灰度 5%");
    let mon_uid = "session://codex/sess-mon#user/u1";

    let raw_mon = fs::read(&p_main).unwrap();
    let zst_bytes = zstd::stream::encode_all(raw_mon.as_slice(), 3).unwrap();
    fs::write(format!("{p_main}.zst"), zst_bytes).unwrap();
    fs::remove_file(&p_main).unwrap();

    sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();

    let r_survive = store
        .resolve(&ResolveRequest {
            message_uid: mon_uid.to_string(),
            expected_sha256: orig_hash.clone(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_survive.status, "verified");
    store.close().unwrap();

    let store2 = rebuild_store(&db_path).unwrap();
    sync_store(
        &store2,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let wm2 = store2
        .scope_watermark(&Scope {
            cwd: ws_main.clone(),
            ..Default::default()
        })
        .unwrap();
    assert_ne!(wm2.index_generation, wm1.index_generation);

    let retract_path = write_fixture(
        &tmp,
        "codex/ws-main/rollout-retract.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-12-02T10:00:00Z","payload":{{"id":"sess-ret","cwd":{:?}}}}}"#,
                    ws_main
                ),
                r#"{"type":"event_msg","timestamp":"2026-12-02T10:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-02T10:01:05Z","payload":{"type":"user_message","id":"u1","message":"第一条消息"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-02T10:01:10Z","payload":{"type":"agent_message","id":"a1","message":"回复一"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-02T10:01:15Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );
    sync_store(
        &store2,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let wm_before = store2
        .scope_watermark(&Scope {
            cwd: ws_main.clone(),
            ..Default::default()
        })
        .unwrap();
    thread::sleep(Duration::from_millis(5));
    let mut fh = OpenOptions::new().append(true).open(&retract_path).unwrap();
    writeln!(
        fh,
        r#"{{"type":"event_msg","timestamp":"2026-12-02T10:02:00Z","payload":{{"type":"session_rolled_back","num_turns":1}}}}"#
    )
    .unwrap();
    drop(fh);

    sync_store(
        &store2,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![tmp.join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let wm_after = store2
        .scope_watermark(&Scope {
            cwd: ws_main,
            ..Default::default()
        })
        .unwrap();
    assert!(wm_after.max_retracted_seq > wm_before.max_retracted_seq);

    store2.close().unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_workspace_filter_matches_search_sql_and_watermark_and_dedup() {
    let tmp = temp_test_dir("ws-filter");
    let root = tmp.join("team's_area");
    let dirs = [
        root.to_string_lossy().into_owned(),
        root.join("sub").to_string_lossy().into_owned(),
        format!("{}-other", root.to_string_lossy()),
        root.join("private")
            .join("sub")
            .to_string_lossy()
            .into_owned(),
    ];
    let db_path = tmp.join("index.db").to_string_lossy().into_owned();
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

    let guard = Guard::new(&db_path, "");
    let sc = Scope {
        cwd: dirs[0].clone(),
        workspaces: Some(WorkspaceFilter {
            include: vec![dirs[0].clone()],
            exclude: vec![root.join("private").to_string_lossy().into_owned()],
        }),
        ..Default::default()
    };
    let r = guard
        .query(QueryRequest {
            scope: sc.clone(),
            sql: "SELECT (SELECT COUNT(*) FROM messages) AS m,(SELECT COUNT(*) FROM docs) AS d"
                .to_string(),
            ..Default::default()
        })
        .unwrap();
    let rows = r.rows.unwrap();
    assert_eq!(rows[0]["m"].as_i64(), Some(2));
    assert_eq!(rows[0]["d"].as_i64(), Some(2));
    let wm = store.scope_watermark(&sc).unwrap();
    assert_eq!(wm, r.watermark);
    assert!(wm.scope_key.starts_with("workspaces:"));

    for mode in ["docs", "messages"] {
        let out = guard
            .search(SearchRequest {
                scope: sc.clone(),
                mode: mode.to_string(),
                query: "cobalt".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(out.row_count, 2);
        assert_eq!(out.watermark, wm);
    }

    let _ = guard.close();
    let _ = store.close();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_noise_filtering_and_workspace_scoped_dedup_and_mixed_script() {
    let tmp = temp_test_dir("noise-dedup");
    let db_path = tmp.join("index.db").to_string_lossy().into_owned();
    let st = Store::open(&db_path).unwrap();
    let ws_a = "/work/project-a";
    let ws_b = "/work/project-b";
    let dup_body = "We finalized the SQLite WAL + HLC field-level LWW edge sync design with p99 <= 80ms across three devices.";

    st.commit_file_batch(FileBatch {
        file: FileCheckpoint {
            agent: "codex".to_string(),
            path: "/tmp/a1.jsonl".to_string(),
            format_kind: "jsonl".to_string(),
            ..Default::default()
        },
        full_session_scan: true,
        sessions: vec![SessionInput {
            session_uid: "codex:a1".to_string(),
            agent: "codex".to_string(),
            native_session_id: "a1".to_string(),
            cwd: ws_a.to_string(),
            messages: vec![
                MessageInput {
                    message_uid: "session://codex/a1#user/1".to_string(),
                    ordinal: 0,
                    role: "user".to_string(),
                    created_at: "2026-12-09T10:00:00Z".to_string(),
                    dialogue_text: dup_body.to_string(),
                    ..Default::default()
                },
                MessageInput {
                    message_uid: "session://codex/a1#assistant/2".to_string(),
                    ordinal: 1,
                    role: "assistant".to_string(),
                    created_at: "2026-12-09T10:00:01Z".to_string(),
                    dialogue_text:
                        "[external_agent_tool_result]\nok\n[/external_agent_tool_result]"
                            .to_string(),
                    ..Default::default()
                },
                MessageInput {
                    message_uid: "session://codex/a1#assistant/3".to_string(),
                    ordinal: 2,
                    role: "assistant".to_string(),
                    created_at: "2026-12-09T10:00:02Z".to_string(),
                    dialogue_text: "NO_REPLY".to_string(),
                    ..Default::default()
                },
                MessageInput {
                    message_uid: "session://codex/a1#assistant/6".to_string(),
                    ordinal: 5,
                    role: "assistant".to_string(),
                    created_at: "2026-12-09T10:00:05Z".to_string(),
                    dialogue_text: format!(
                        "{}选用VistaWalker做评审。",
                        "测试前的对话：".repeat(82)
                    ),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    })
    .unwrap();

    st.commit_file_batch(FileBatch {
        file: FileCheckpoint {
            agent: "codex".to_string(),
            path: "/tmp/a2.jsonl".to_string(),
            format_kind: "jsonl".to_string(),
            ..Default::default()
        },
        full_session_scan: true,
        sessions: vec![SessionInput {
            session_uid: "codex:a2".to_string(),
            agent: "codex".to_string(),
            native_session_id: "a2".to_string(),
            cwd: ws_a.to_string(),
            messages: vec![MessageInput {
                message_uid: "session://codex/a2#user/1".to_string(),
                ordinal: 0,
                role: "user".to_string(),
                created_at: "2026-12-09T11:00:00Z".to_string(),
                dialogue_text: dup_body.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
    .unwrap();

    st.commit_file_batch(FileBatch {
        file: FileCheckpoint {
            agent: "codex".to_string(),
            path: "/tmp/b1.jsonl".to_string(),
            format_kind: "jsonl".to_string(),
            ..Default::default()
        },
        full_session_scan: true,
        sessions: vec![SessionInput {
            session_uid: "codex:b1".to_string(),
            agent: "codex".to_string(),
            native_session_id: "b1".to_string(),
            cwd: ws_b.to_string(),
            messages: vec![MessageInput {
                message_uid: "session://codex/b1#user/1".to_string(),
                ordinal: 0,
                role: "user".to_string(),
                created_at: "2026-12-09T12:00:00Z".to_string(),
                dialogue_text: dup_body.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
    .unwrap();
    st.close().unwrap();

    let guard = Guard::new(&db_path, "");
    let q_res_a = guard
        .query(QueryRequest {
            sql: "SELECT message_uid, role FROM messages ORDER BY message_uid".to_string(),
            scope: Scope {
                cwd: ws_a.to_string(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(q_res_a.row_count, 2);

    let s_res = guard
        .search(SearchRequest {
            query: "HLC field-level LWW".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(s_res.row_count, 1);

    let mixed_res = guard
        .search(SearchRequest {
            query: "VISTAwalker".to_string(),
            scope: Scope {
                cwd: ws_a.to_string(),
                ..Default::default()
            },
            mode: "all".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(mixed_res.row_count, 1);
    assert!(mixed_res.rows.unwrap()[0]["snippet"]
        .as_str()
        .unwrap()
        .contains("VistaWalker"));

    let _ = guard.close();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_session_export_changes_and_incremental_jsonl_and_sqlite_wal() {
    let root = temp_test_dir("export-changes");
    let header = r#"{"type":"session_meta","payload":{"id":"session1","cwd":"/work"}}"#;
    let msg = |id: &str, text: &str| {
        format!(
            r#"{{"type":"response_item","payload":{{"type":"message","role":"user","id":"{id}","content":[{{"type":"input_text","text":"{text}"}}]}}}}"#
        )
    };
    let reply = |id: &str| {
        format!(
            r#"{{"type":"response_item","payload":{{"type":"message","role":"assistant","id":"{id}","content":[{{"type":"output_text","text":"ack"}}]}}}}"#
        )
    };
    let path = write_fixture(
        &root,
        "rollout-demo.jsonl",
        &format!("{header}\n{}\n{}\n", msg("m1", "first"), reply("a1")),
    );
    write_fixture(
        &root,
        "private.jsonl",
        &format!("{header}\n{}\n", msg("m2", "private")),
    );
    write_fixture(&root, "rollout-corrupt.jsonl.zstd", "corrupt");

    let mut req = ExportRequest {
        sources: vec![SourceRoot {
            agent: "codex".to_string(),
            roots: vec![
                root.to_string_lossy().into_owned(),
                root.to_string_lossy().into_owned(),
            ],
        }],
        checkpoints: BTreeMap::<String, ExportCheckpoint>::new(),
    };
    let cancel = CancelToken::new();

    let first = export_changes(&cancel, &req).unwrap();
    assert_eq!(first.failed, 1);
    assert_eq!(first.checkpoints.len(), 1);
    assert_eq!(first.snapshots.len(), 1);
    assert_eq!(first.snapshots[0].native_session_id, "session1");
    assert_eq!(first.snapshots[0].messages.len(), 2);
    req.checkpoints.extend(first.checkpoints);

    let quiet = export_changes(&cancel, &req).unwrap();
    assert_eq!(quiet.checkpoints.len(), 0);
    assert_eq!(quiet.snapshots.len() + quiet.appends.len(), 0);

    let line2 = format!("{}\n", msg("m2", "second"));
    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&line2.as_bytes()[..18]).unwrap();
    }
    let partial = export_changes(&cancel, &req).unwrap();
    assert_eq!(partial.appends.len() + partial.snapshots.len(), 0);
    req.checkpoints.extend(partial.checkpoints);

    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&line2.as_bytes()[18..]).unwrap();
        writeln!(f, "{}", reply("a2")).unwrap();
    }
    let delta = export_changes(&cancel, &req).unwrap();
    assert_eq!(delta.snapshots.len(), 0);
    assert_eq!(delta.appends.len(), 1);
    assert_eq!(delta.appends[0].messages.len(), 2);
    assert_eq!(delta.appends[0].messages[0].dialogue_text, "second");

    assert_eq!(canonical_cwd("/"), "/");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_multi_device_ingest_and_external_sqlite_attach_and_mcp_masking() {
    let dir = temp_test_dir("ext-sqlite");
    let store = Store::open(&dir.join("hub_index.db").to_string_lossy()).unwrap();

    let ext_path = dir.join("legacy_mnemon.db").to_string_lossy().into_owned();
    {
        let ext_db = Connection::open(&ext_path).unwrap();
        ext_db
            .execute_batch(
                "CREATE TABLE legacy_facts (fact_id TEXT PRIMARY KEY, topic TEXT, value TEXT);
                 INSERT INTO legacy_facts VALUES ('lf-1', 'recording-studio', 'F2 room 14:20 confirmed');",
            )
            .unwrap();
    }

    let ing = store
        .commit_ingest(IngestBatch {
            device_id: "macbook-air".to_string(),
            store_id: "edge-macbook".to_string(),
            stores: vec![
                RouteStore {
                    store_id: "legacy-mnemon".to_string(),
                    kind: "sqlite_ro".to_string(),
                    name: "Legacy Mnemon".to_string(),
                    uri: ext_path,
                    enabled: true,
                    ..Default::default()
                },
                RouteStore {
                    store_id: "mem0-cloud".to_string(),
                    kind: "mcp_ro".to_string(),
                    name: "Mem0 Cloud".to_string(),
                    uri: "http://127.0.0.1:9999/mcp".to_string(),
                    enabled: true,
                    ..Default::default()
                },
            ],
            sessions: vec![SessionInput {
                session_uid: "sess-edge-1".to_string(),
                agent: "codex".to_string(),
                native_session_id: "nat-1".to_string(),
                cwd: "/work/alpha".to_string(),
                title: "Studio Schedule".to_string(),
                device_id: "macbook-air".to_string(),
                store_id: "edge-macbook".to_string(),
                messages: vec![MessageInput {
                    message_uid: "msg-edge-1".to_string(),
                    native_msg_id: "m1".to_string(),
                    role: "user".to_string(),
                    ordinal: 1,
                    created_at: "2026-12-01T10:00:00Z".to_string(),
                    dialogue_text: "Recording studio booking is moving to F2 at 14:20.".to_string(),
                    locator_kind: "jsonl_offset".to_string(),
                    source_locator: r#"{"byteOffset":0,"byteLen":48}"#.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            documents: vec![DocumentInput {
                path: "/notes/studio.md".to_string(),
                device_id: "macbook-air".to_string(),
                store_id: "edge-notes".to_string(),
                raw_markdown: "# Studio\nBackup room is B3 if F2 is occupied.".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ing.messages_written, 1);
    assert_eq!(ing.docs_written, 1);
    assert_eq!(ing.stores_upserted, 2);

    let guard = Guard::new(store.path(), "");
    let hidden = guard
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
    let h_rows = hidden.rows.unwrap();
    assert_eq!(h_rows.len(), 1);
    assert_eq!(h_rows[0]["store_id"].as_str(), Some("mem0-cloud"));
    assert_eq!(h_rows[0]["n"].as_i64(), Some(0));

    let q_ext = guard
        .query(QueryRequest {
            sql: "SELECT schema_alias, table_name, columns FROM ext_schemas".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let ext_rows = q_ext.rows.unwrap();
    assert_eq!(ext_rows.len(), 1);
    assert_eq!(
        ext_rows[0]["schema_alias"].as_str(),
        Some("ext_legacy_mnemon")
    );
    assert_eq!(ext_rows[0]["table_name"].as_str(), Some("legacy_facts"));

    let q_join = guard
        .query(QueryRequest {
            sql: "SELECT lf.fact_id, lf.value, m.message_uid FROM ext_legacy_mnemon.legacy_facts lf JOIN messages m ON m.dialogue_text LIKE '%14:20%'".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(q_join.row_count, 1);

    let s_all = guard
        .search(SearchRequest {
            query: "F2".to_string(),
            scope: Scope {
                all: true,
                ..Default::default()
            },
            mode: "all".to_string(),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(s_all.row_count >= 2);

    let _ = guard.close();
    let _ = store.close();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_resolve_masked_source_and_envelope_echo_zero_pollution_across_agents() {
    let tmp = temp_test_dir("envelope-echo");

    // 1. Masked email verification without exposing raw source line
    let ag_source = write_fixture(
        &tmp,
        "brain/task/.system_generated/logs/transcript.jsonl",
        "{\"step_index\":1,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"Contact desk\\u0040example.org on Friday.\",\"created_at\":\"2026-12-04T15:12:27Z\"}\n{\"step_index\":2,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"content\":\"OK.\"}\n",
    );
    let ag_db = tmp.join("ag_index.db").to_string_lossy().into_owned();
    let ag_store = Store::open(&ag_db).unwrap();
    sync_store(
        &ag_store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "antigravity".to_string(),
                roots: vec![ag_source.clone()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let (ag_uid, ag_sha): (String, String) = ag_store
        .with_conn(|conn| {
            Ok(conn.query_row(
                "SELECT message_uid, content_sha256 FROM idx_messages WHERE role='user'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    let got_masked = ag_store
        .resolve(&ResolveRequest {
            message_uid: ag_uid.clone(),
            expected_sha256: ag_sha.clone(),
            ..Default::default()
        })
        .unwrap();
    assert!(got_masked.hash_verified);
    assert_eq!(got_masked.quote, "Contact [email] on Friday.");
    assert!(got_masked.raw_source_line.is_empty());

    let raw_ag = fs::read_to_string(&ag_source).unwrap();
    fs::write(&ag_source, raw_ag.replacen("Friday", "Sunday", 1)).unwrap();
    let got_edited = ag_store
        .resolve(&ResolveRequest {
            message_uid: ag_uid,
            expected_sha256: ag_sha,
            ..Default::default()
        })
        .unwrap();
    assert!(!got_edited.hash_verified);
    assert_eq!(got_edited.status, "modified");
    assert!(got_edited.raw_source_line.is_empty());
    ag_store.close().unwrap();

    // 2. Multi-agent <system-reminder> envelope stripping & zero FTS pollution
    assert!(sessioninput::formats().len() >= 88);
    let db_path = tmp.join("echo_index.db").to_string_lossy().into_owned();
    let ws_dir = tmp.join("ws-echo");
    fs::create_dir_all(&ws_dir).unwrap();
    let ws = canonical_cwd(&ws_dir.to_string_lossy());

    let codex_dir = tmp.join("codex");
    let claude_dir = tmp.join("claude");
    let opencode_dir = tmp.join("opencode");
    let cursor_dir = tmp.join("cursor-ide");
    for d in [&codex_dir, &claude_dir, &opencode_dir, &cursor_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let codex_file = write_fixture(
        &tmp,
        "codex/rollout-echo.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"session_meta","timestamp":"2026-12-11T10:00:00Z","payload":{{"id":"codex-echo-1","cwd":{:?},"git":{{"branch":"main"}}}}}}"#,
                    ws
                ),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:01Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:02Z","payload":{"type":"user_message","id":"u-pure","message":"<system-reminder>\n<system-reminder>\nBound View: #6 (酸种面包) — sourdoughlevainecho 发酵水合率 78%\n</system-reminder>\n</system-reminder>"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:03Z","payload":{"type":"agent_message","id":"a-pure","message":"Ack."}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:04Z","payload":{"type":"task_complete"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:01Z","payload":{"type":"user_message","id":"u-nested","message":"<system-reminder>\n<system-reminder>\n! #6 酸种面包: sourdoughlevainecho 鲁邦种石板预热\n</system-reminder>\n</system-reminder>\n\n请优化石英谐振器采样抖动 quartzjittertarget"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:02Z","payload":{"type":"agent_message","id":"a-nested","message":"采样参数已收敛并写入寄存器。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:03Z","payload":{"type":"task_complete"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:02:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:02:01Z","payload":{"type":"user_message","id":"u-coldstart","message":"<system-reminder>\nhook reminder\n</system-reminder>\n<system-reminder>\nYou are a background worker.\nContext: #6 (酸种面包) — sourdoughlevainecho\n</system-reminder>\n\n真实任务：校准脉冲星计时残差 pulsartimingtarget"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:02:02Z","payload":{"type":"agent_message","id":"a-coldstart","message":"脉冲星计时残差校准完毕。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:02:03Z","payload":{"type":"task_complete"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:03:00Z","payload":{"type":"task_started"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:03:01Z","payload":{"type":"user_message","id":"u-unclosed","message":"<system-reminder> literal unclosed user log paste unclosedliteraltarget"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:03:02Z","payload":{"type":"agent_message","id":"a-unclosed","message":"已分析该未闭合日志行。"}}"#.to_string(),
                r#"{"type":"event_msg","timestamp":"2026-12-11T10:03:03Z","payload":{"type":"task_complete"}}"#.to_string(),
            ]
            .join("\n")
        ),
    );

    let claude_file = write_fixture(
        &tmp,
        "claude/proj/claude-echo.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    r#"{{"type":"user","uuid":"cu-pure","parentUuid":null,"sessionId":"claude-echo-1","cwd":{:?},"timestamp":"2026-12-11T11:00:00Z","message":{{"role":"user","content":"<system-reminder>\n<system-reminder>\n#6 酸种面包 sourdoughlevainecho\n</system-reminder>\n</system-reminder>"}}}}"#,
                    ws
                ),
                format!(
                    r#"{{"type":"user","uuid":"cu-1","parentUuid":"cu-pure","sessionId":"claude-echo-1","cwd":{:?},"timestamp":"2026-12-11T11:00:05Z","message":{{"role":"user","content":"<ide_opened_file>osc.go</ide_opened_file>\n<system-reminder>\n<system-reminder>\n#6 酸种面包 sourdoughlevainecho\n</system-reminder>\n</system-reminder>\n检查泛型比较 Vec<T> && a < b:\n```go\nif a < b {{ return }}\n``` claudegenerictarget"}}}}"#,
                    ws
                ),
                format!(
                    r#"{{"type":"assistant","uuid":"ca-1","parentUuid":"cu-1","sessionId":"claude-echo-1","cwd":{:?},"timestamp":"2026-12-11T11:00:09Z","message":{{"role":"assistant","content":"泛型边界校验正常。"}}}}"#,
                    ws
                ),
            ]
            .join("\n")
        ),
    );

    let oc_db_path = opencode_dir.join("opencode.db").to_string_lossy().into_owned();
    {
        let oc_db = Connection::open(&oc_db_path).unwrap();
        oc_db
            .execute_batch(
                r#"CREATE TABLE session (id TEXT PRIMARY KEY);
                CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
                CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT);
                INSERT INTO session VALUES ('oc-echo-1');
                INSERT INTO message VALUES
                    ('om-pure', 'oc-echo-1', 1765450000, '{"role":"user"}'),
                    ('om-real', 'oc-echo-1', 1765450010, '{"role":"user"}'),
                    ('om-asst', 'oc-echo-1', 1765450020, '{"role":"assistant"}');
                INSERT INTO part VALUES
                    ('op-1', 'om-pure', 'oc-echo-1', 1765450000, '{"type":"text","text":"<system-reminder>\n#6 酸种面包 sourdoughlevainecho\n</system-reminder>"}'),
                    ('op-2', 'om-real', 'oc-echo-1', 1765450010, '{"type":"text","text":"<system-reminder>\n<system-reminder>\n! #6 酸种面包 sourdoughlevainecho\n</system-reminder>\n</system-reminder>\n<system-reminder mode=\"worker\">\nBound View: #6 (酸种面包) — sourdoughlevainecho\n</system-reminder>\n重构棱镜光谱仪驱动 prismspectrometertarget"}'),
                    ('op-3', 'om-asst', 'oc-echo-1', 1765450020, '{"type":"text","text":"驱动重构已完成。"}');"#,
            )
            .unwrap();
    }

    let cur_db_path = cursor_dir.join("state.vscdb").to_string_lossy().into_owned();
    {
        let cur_db = Connection::open(&cur_db_path).unwrap();
        cur_db
            .execute_batch(
                r#"CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT);
                INSERT INTO cursorDiskKV VALUES ('composerData:cur-echo-1', '{"conversation":[{"bubbleId":"cb-pure","type":1,"text":"<system-reminder>\n#6 酸种面包 sourdoughlevainecho\n</system-reminder>"},{"bubbleId":"cb-real","type":1,"text":"<system-reminder>\n<system-reminder>\nhook turn\n</system-reminder>\n</system-reminder>\n<system-reminder>\nYou are a background worker.\nContext: #6 (酸种面包) — sourdoughlevainecho\n</system-reminder>\n\n排查磁悬浮轴承控制环 maglevbearingtarget"},{"bubbleId":"cb-asst","type":2,"text":"控制环相位裕度已修复。"}]}');"#,
            )
            .unwrap();
    }

    let store = Store::open(&db_path).unwrap();
    let ev = sync_store(
        &store,
        SyncOptions {
            sources: vec![
                SourceRoot {
                    agent: "codex".to_string(),
                    roots: vec![codex_dir.to_string_lossy().into_owned()],
                },
                SourceRoot {
                    agent: "claude".to_string(),
                    roots: vec![claude_dir.to_string_lossy().into_owned()],
                },
                SourceRoot {
                    agent: "opencode".to_string(),
                    roots: vec![opencode_dir.to_string_lossy().into_owned()],
                },
                SourceRoot {
                    agent: "cursor-ide".to_string(),
                    roots: vec![cursor_dir.to_string_lossy().into_owned()],
                },
            ],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev.errors, 0);
    assert_eq!(ev.sessions_updated, 4);
    assert_eq!(ev.messages_written, 13);

    let guard = Guard::new(&db_path, "");
    for polluted in [
        "酸种面包",
        "鲁邦种",
        "sourdoughlevainecho",
        "Bound View",
        "view-routed ACP worker",
    ] {
        for sc in [
            Scope {
                all: true,
                ..Default::default()
            },
            Scope {
                all: true,
                include_automated: true,
                ..Default::default()
            },
            Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
        ] {
            let s_res = guard
                .search(SearchRequest {
                    query: polluted.to_string(),
                    scope: sc,
                    limit: 20,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                s_res.row_count, 0,
                "expected 0 hits for envelope content {polluted}"
            );
        }
    }

    let raw_check = guard
        .query(QueryRequest {
            sql: "SELECT message_uid, dialogue_text FROM messages WHERE dialogue_text LIKE '%</system-reminder>%' OR dialogue_text LIKE '%酸种面包%' OR dialogue_text LIKE '%sourdoughlevainecho%'".to_string(),
            scope: Scope {
                all: true,
                include_automated: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(raw_check.row_count, 0);

    for (query, want_substr, want_file, include_automated) in [
        ("quartzjittertarget", "请优化石英谐振器采样抖动", &codex_file, false),
        ("石英谐振器", "请优化石英谐振器采样抖动", &codex_file, false),
        ("pulsartimingtarget", "真实任务：校准脉冲星计时残差", &codex_file, false),
        (
            "unclosedliteraltarget",
            "<system-reminder> literal unclosed user log paste",
            &codex_file,
            true,
        ),
        ("claudegenerictarget", "Vec<T> && a < b", &claude_file, false),
        ("prismspectrometertarget", "重构棱镜光谱仪驱动", &oc_db_path, false),
        ("maglevbearingtarget", "排查磁悬浮轴承控制环", &cur_db_path, false),
    ] {
        let s_res = guard
            .search(SearchRequest {
                query: query.to_string(),
                scope: Scope {
                    all: true,
                    include_automated,
                    ..Default::default()
                },
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(s_res.row_count, 1, "query {query}");
        let uid = s_res.rows.unwrap()[0]["message_uid"]
            .as_str()
            .unwrap()
            .to_string();
        let resolved = store
            .resolve(&ResolveRequest {
                message_uid: uid,
                ..Default::default()
            })
            .unwrap();
        assert!(
            resolved.full_text.contains(want_substr),
            "query {query} full_text={}",
            resolved.full_text
        );
        assert!(!resolved.full_text.contains("酸种面包"));
        assert!(!resolved.full_text.contains("</system-reminder>"));
        assert_eq!(canonical_cwd(&resolved.source_path), canonical_cwd(want_file));
        assert_eq!(resolved.status, "verified");
        assert!(resolved.hash_verified);
    }

    let _ = guard.close();
    let _ = store.close();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_paginated_fork_repair_final_replies_upgrade_and_session_time_repair() {
    let tmp = temp_test_dir("repairs");

    // 1. Paginated fork repair (fork_repair_test.go)
    let fork_file = tmp.join("rollout-2026-12-17T21-06-02-22222222-2222-4222-8222-222222222222.jsonl");
    let fork_transcript = "{\"type\":\"session_meta\",\"ordinal\":51,\"payload\":{\"id\":\"22222222-2222-4222-8222-222222222222\",\"forked_from_id\":\"parent\",\"history_mode\":\"paginated\",\"forked_from_ordinal_exclusive\":51,\"history_base\":{\"thread_id\":\"parent\",\"end_ordinal_exclusive\":51}}}\n{\"type\":\"response_item\",\"ordinal\":52,\"payload\":{\"type\":\"message\",\"role\":\"user\",\"content\":\"local choice\"}}\n{\"type\":\"event_msg\",\"ordinal\":53,\"payload\":{\"type\":\"task_complete\",\"last_agent_message\":\"accepted\"}}\n";
    fs::write(&fork_file, fork_transcript.replacen("paginated", "ambiguous", 1)).unwrap();
    let fork_db = tmp.join("fork.db").to_string_lossy().into_owned();
    let fork_path_str = fork_file.to_string_lossy().into_owned();
    let fork_opts = SyncOptions {
        sources: vec![SourceRoot {
            agent: "codex".to_string(),
            roots: vec![fork_path_str.clone()],
        }],
        ..Default::default()
    };
    {
        let s = Store::open(&fork_db).unwrap();
        let ev0 = sync_store(&s, fork_opts.clone()).unwrap();
        assert_eq!(ev0.messages_written, 0);
        assert_eq!(ev0.files_scanned, 1);
        fs::write(&fork_file, fork_transcript).unwrap();
        let meta = fs::metadata(&fork_file).unwrap();
        let sz = meta.len() as i64;
        let mt = indexdb::metadata_mtime_ns(&meta);
        s.with_conn(|conn| {
            conn.execute(
                "UPDATE idx_files SET parser_version=1,size_bytes=?1,mtime_ns=?2,byte_offset=?1",
                params![sz, mt],
            )?;
            Ok(())
        })
        .unwrap();
        s.close().unwrap();
    }
    {
        let s = Store::open(&fork_db).unwrap();
        let cp = s.get_file_checkpoint(&fork_path_str).unwrap().unwrap();
        assert!(cp.empty_fork);
        let ev1 = sync_store(&s, fork_opts.clone()).unwrap();
        assert_eq!(ev1.messages_written, 2);
        assert_eq!(ev1.messages_removed, 0);
        let ev2 = sync_store(&s, fork_opts).unwrap();
        assert_eq!(ev2.files_skipped, 1);
        assert_eq!(ev2.messages_written, 0);
        s.close().unwrap();
    }

    // 2. Final replies upgrade & append (final_replies_test.go)
    let fr_path = tmp.join("rollout-final.jsonl");
    let fr_path_str = fr_path.to_string_lossy().into_owned();
    let mut fr_log = "{\"type\":\"session_meta\",\"payload\":{\"id\":\"sample\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_started\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"u1\",\"role\":\"user\",\"content\":\"first\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"p1\",\"role\":\"assistant\",\"phase\":\"commentary\",\"content\":\"working\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"a1\",\"role\":\"assistant\",\"phase\":\"final_answer\",\"content\":\"answer\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_complete\"}}\n".to_string();
    fs::write(&fr_path, &fr_log).unwrap();
    let fr_db = tmp.join("final_replies.db").to_string_lossy().into_owned();
    let fr_opts = SyncOptions {
        sources: vec![SourceRoot {
            agent: "codex".to_string(),
            roots: vec![fr_path_str.clone()],
        }],
        ..Default::default()
    };
    let (ans_uid, ans_hash) = {
        let s = Store::open(&fr_db).unwrap();
        let first = sync_store(&s, fr_opts.clone()).unwrap();
        assert_eq!(first.messages_written, 2);
        let pair: (String, String) = s
            .with_conn(|conn| {
                let p = conn.query_row(
                    "SELECT message_uid,content_sha256 FROM idx_messages WHERE dialogue_text='answer'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                conn.execute("UPDATE idx_files SET parser_version=2", [])?;
                conn.execute(
                    "INSERT INTO idx_messages(message_uid,session_uid,ordinal,native_msg_id,role,dialogue_text,content_sha256,locator_kind,source_file_id) SELECT 'old-progress',session_uid,2,'p1','assistant','working',?1,locator_kind,source_file_id FROM idx_messages WHERE message_uid=?2",
                    params![content_sha256("working"), p.0],
                )?;
                Ok(p)
            })
            .unwrap();
        s.close().unwrap();
        pair
    };
    {
        let s = Store::open(&fr_db).unwrap();
        let repaired = sync_store(&s, fr_opts.clone()).unwrap();
        assert_eq!(repaired.messages_written, 0);
        assert_eq!(repaired.messages_removed, 1);
        let again = sync_store(&s, fr_opts.clone()).unwrap();
        assert_eq!(again.files_skipped, 1);
        assert_eq!(again.max_seq, repaired.max_seq);

        fr_log.push_str("{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_started\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"u2\",\"role\":\"user\",\"content\":\"second\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"p2\",\"role\":\"assistant\",\"phase\":\"commentary\",\"content\":\"checking\"}}\n{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"id\":\"a2\",\"role\":\"assistant\",\"phase\":\"final_answer\",\"content\":\"done\"}}\n{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_complete\"}}\n");
        fs::write(&fr_path, &fr_log).unwrap();
        let ev_app = sync_store(&s, fr_opts).unwrap();
        assert_eq!(ev_app.messages_written, 2);
        assert_eq!(ev_app.messages_removed, 0);
        let bodies: Vec<String> = s
            .with_conn(|conn| {
                let mut stmt =
                    conn.prepare("SELECT dialogue_text FROM idx_messages ORDER BY ordinal")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap();
        assert_eq!(bodies, vec!["first", "answer", "second", "done"]);
        let resolved = s
            .resolve(&ResolveRequest {
                message_uid: ans_uid,
                expected_sha256: ans_hash,
                ..Default::default()
            })
            .unwrap();
        assert!(resolved.hash_verified);
        assert_eq!(resolved.full_text, "answer");
        s.close().unwrap();
    }

    // 3. Legacy transcript time repair without content churn (session_time_test.go)
    let st_file = write_fixture(
        &tmp,
        "brain/topic/.system_generated/logs/transcript.jsonl",
        "{\"step_index\":1,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-11T16:03:00Z\",\"content\":\"Set a date.\"}\n{\"step_index\":2,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-11T16:04:00Z\",\"content\":\"On Friday.\"}\n",
    );
    let st_db = tmp.join("time_repair.db").to_string_lossy().into_owned();
    let st_opts = SyncOptions {
        sources: vec![SourceRoot {
            agent: "antigravity-cli".to_string(),
            roots: vec![st_file.clone()],
        }],
        ..Default::default()
    };
    let first_max_seq = {
        let s = Store::open(&st_db).unwrap();
        let first = sync_store(&s, st_opts.clone()).unwrap();
        assert_eq!(first.messages_written, 2);
        s.with_conn(|conn| {
            conn.execute_batch(
                "UPDATE idx_files SET parser_version=1;
                 UPDATE idx_messages SET created_at=CASE role WHEN 'user' THEN '' ELSE '2026-12-11T16:03:59Z' END;
                 UPDATE idx_sessions SET started_at='2026-12-11T16:03:59Z';",
            )?;
            Ok(())
        })
        .unwrap();
        s.close().unwrap();
        first.max_seq
    };
    {
        let mut cur_log = fs::read_to_string(&st_file).unwrap();
        cur_log.push_str("{\"step_index\":3,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-12T01:00:00Z\",\"content\":\"Confirmed.\"}\n{\"step_index\":4,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-12T01:01:00Z\",\"content\":\"OK.\"}\n");
        fs::write(&st_file, cur_log).unwrap();

        let restored = Store::open(&st_db).unwrap();
        let next = sync_store(&restored, st_opts.clone()).unwrap();
        assert_eq!(next.errors, 0);
        assert_eq!(next.messages_written, 2);
        assert_eq!(next.messages_removed, 0);
        assert_eq!(next.max_seq, first_max_seq + 2);
        let (started, u1_created, a1_created): (String, String, String) = restored
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT started_at, (SELECT created_at FROM idx_messages WHERE ordinal=1), (SELECT created_at FROM idx_messages WHERE ordinal=2) FROM idx_sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .unwrap();
        assert_eq!(started, "2026-12-11T16:03:00Z");
        assert_eq!(u1_created, "2026-12-11T16:03:00Z");
        assert_eq!(a1_created, "2026-12-11T16:03:59Z");

        let again = sync_store(&restored, st_opts).unwrap();
        assert_eq!(again.files_skipped, 1);
        assert_eq!(again.max_seq, next.max_seq);
        restored.close().unwrap();
    }

    let _ = fs::remove_dir_all(&tmp);
}
