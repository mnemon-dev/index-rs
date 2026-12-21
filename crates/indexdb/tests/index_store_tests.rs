use std::fs;
use std::path::PathBuf;

use indexdb::schema::DDL_SCHEMA_V2;
use indexdb::{
    content_sha256, parse_markdown_sections, ColdArchiveOptions, DocumentInput, FileBatch,
    FileCheckpoint, IngestBatch, MessageInput, ResolveRequest, RouteStore, SessionInput, Store,
    SCHEMA_VERSION,
};
use rusqlite::{params, Connection};

fn temp_test_dir(prefix: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "mnemon-idx-test-{}-{}",
        prefix,
        indexdb::schema::random_hex(6)
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn test_index_path_round_trip_with_special_chars() {
    let dir = temp_test_dir("special-path");
    let db_path = dir.join("用户 #1 100%.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    store.close().unwrap();
    let meta = fs::metadata(&db_path).unwrap();
    assert!(meta.len() > 0);

    let reader = Store::open_read_only(&db_path).unwrap();
    let cnt: i64 = reader
        .with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM idx_sessions", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(cnt, 0);
    reader.close().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v3_migrate_legacy_v2_database() {
    let dir = temp_test_dir("migrate-v2");
    let db_path = dir.join("legacy_v2.db").to_string_lossy().into_owned();
    {
        let raw_db = Connection::open(&db_path).unwrap();
        raw_db.execute_batch(DDL_SCHEMA_V2).unwrap();
        let now = "2026-12-01T00:00:00Z";
        for (k, v) in [
            ("schema_version", "2"),
            ("index_generation", "legacygen"),
            ("global_index_seq", "5"),
            ("inserted_since_merge", "0"),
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
                "INSERT INTO idx_sessions (session_uid,agent,native_session_id,cwd,status,updated_at) VALUES ('s-legacy','codex','n1','/tmp/ws','active',?1)",
                params![now],
            )
            .unwrap();
    }

    let store = Store::open(&db_path).unwrap();
    let rep = store.status(false).unwrap();
    assert_eq!(rep.schema_version, SCHEMA_VERSION);
    assert_eq!(rep.sessions, 1);

    let (has_dev_id, has_docs, has_routes) = store
        .with_conn(|conn| {
            let mut has_dev = false;
            let mut stmt = conn.prepare("PRAGMA table_info(idx_sessions)")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let name: String = r.get(1)?;
                if name == "device_id" {
                    has_dev = true;
                }
            }
            let docs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='idx_docs'",
                [],
                |r| r.get(0),
            )?;
            let routes: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='idx_route_stores'",
                [],
                |r| r.get(0),
            )?;
            Ok((has_dev, docs > 0, routes > 0))
        })
        .unwrap();
    assert!(has_dev_id);
    assert!(has_docs);
    assert!(has_routes);
    store.close().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_markdown_ast_ingest_and_resolve() {
    let dir = temp_test_dir("md-ast");
    let md_path = dir
        .join("sync-architecture.md")
        .to_string_lossy()
        .into_owned();
    let md_content = [
        "---",
        "title: Mnemon 同步架构指南",
        "tags: [tailscale, cloud, sqlite]",
        "---",
        "# 总览",
        "采用单核同构架构。",
        "```bash",
        "# 这不是标题，而是代码注释",
        "echo hello",
        "```",
        "## Edge 与 Hub 协议",
        "从机只保留轻量游标并推送 POST /api/v1/ingest 到中心 Hub。",
        "### 冲突与冷归档",
        "超过 180 天的历史对话导出压缩冷归档。",
    ]
    .join("\n");
    fs::write(&md_path, &md_content).unwrap();

    let (title, fm_json, tags, secs) = parse_markdown_sections(&md_path, &md_content);
    assert_eq!(title, "Mnemon 同步架构指南");
    assert!(fm_json.contains("tailscale"));
    assert!(tags.contains("sqlite"));
    assert_eq!(secs.len(), 3);
    assert_eq!(secs[1].heading_path, "总览 > Edge 与 Hub 协议");
    assert_eq!(
        secs[2].heading_path,
        "总览 > Edge 与 Hub 协议 > 冲突与冷归档"
    );

    let db_path = dir.join("index.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    let ing = store
        .commit_ingest(IngestBatch {
            device_id: "mac-studio".to_string(),
            store_id: "wiki-main".to_string(),
            documents: vec![DocumentInput {
                path: md_path.clone(),
                raw_markdown: md_content,
                workspace_key: "mnemon/docs".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ing.docs_written, 1);
    assert_eq!(ing.sections_written, 3);

    let sec_uid: String = store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT section_uid FROM idx_doc_sections WHERE ordinal=2",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    let resolved = store
        .resolve(&ResolveRequest {
            message_uid: sec_uid,
            context_lines: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(resolved.source_kind, "wiki_md");
    assert_eq!(resolved.status, "verified");
    assert!(resolved.hash_verified);
    assert_eq!(resolved.heading_path, "总览 > Edge 与 Hub 协议");
    assert_eq!(resolved.context_before.len(), 1);
    assert_eq!(resolved.context_after.len(), 1);

    store.close().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cold_archive_and_prune_hot_and_virtual_edge_resolve() {
    let dir = temp_test_dir("cold-archive");
    let db_path = dir.join("index.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();

    store
        .commit_ingest(IngestBatch {
            device_id: "dev-shanghai".to_string(),
            store_id: "edge-dev-shanghai".to_string(),
            stores: vec![RouteStore {
                store_id: "mem0-cloud".to_string(),
                kind: "mcp_ro".to_string(),
                name: "Mem0 Cloud".to_string(),
                uri: "http://127.0.0.1:9999/mcp".to_string(),
                enabled: true,
                ..Default::default()
            }],
            sessions: vec![SessionInput {
                session_uid: "claude:dev-shanghai:s1".to_string(),
                agent: "claude".to_string(),
                native_session_id: "s1.jsonl".to_string(),
                cwd: "/workspace/nebula-db".to_string(),
                messages: vec![
                    MessageInput {
                        message_uid: "msg-old".to_string(),
                        native_msg_id: "m1".to_string(),
                        role: "user".to_string(),
                        ordinal: 1,
                        created_at: "2025-01-10T08:00:00Z".to_string(),
                        dialogue_text: "Old archived discussion from last year.".to_string(),
                        locator_kind: "jsonl_offset".to_string(),
                        source_locator: r#"{"byteOffset":0,"byteLen":40}"#.to_string(),
                        ..Default::default()
                    },
                    MessageInput {
                        message_uid: "edge:abc:1:def".to_string(),
                        native_msg_id: "m2".to_string(),
                        role: "user".to_string(),
                        ordinal: 2,
                        created_at: "2026-12-10T01:00:00Z".to_string(),
                        dialogue_text:
                            "NebulaDB uses Multi-Raft and zstd level 3 WAL compression."
                                .to_string(),
                        locator_kind: "jsonl_offset".to_string(),
                        source_locator: r#"{"byteOffset":40,"byteLen":128}"#.to_string(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();

    let edge_res = store
        .resolve(&ResolveRequest {
            message_uid: "edge:abc:1:def".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(edge_res.device_id, "dev-shanghai");
    assert_eq!(edge_res.store_id, "edge-dev-shanghai");
    assert_eq!(edge_res.status, "verified");
    assert!(edge_res.uri.starts_with("edge://"));

    let arch_res = store
        .archive_cold_messages(ColdArchiveOptions {
            archive_dir: dir.join("cold").to_string_lossy().into_owned(),
            before_time: "2026-01-01T00:00:00Z".to_string(),
            before_days: 0,
            prune_hot: true,
            device_id: String::new(),
        })
        .unwrap();
    assert_eq!(arch_res.archived_count, 1);
    assert_eq!(arch_res.pruned_count, 1);
    assert!(arch_res.compressed_bytes > 0);
    assert!(fs::metadata(&arch_res.archive_path).is_ok());

    let rep = store.status(true).unwrap();
    assert_eq!(rep.messages, 1);
    assert!(rep.repaired);
    assert_eq!(rep.fts_integrity_ok, Some(true));

    let cats = store
        .query_route_catalog("", "parquet_cold", "", 10)
        .unwrap();
    assert_eq!(cats.len(), 1);

    store.close().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_reindex_fills_only_missing_time_without_content_churn() {
    let dir = temp_test_dir("missing-time");
    let db_path = dir.join("test.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();

    let msg_uid = "session://antigravity/a#user/3";
    let want = "2026-12-12T01:55:39Z";
    for (i, stamp) in ["", want, "", "2026-12-15T13:37:00Z"].into_iter().enumerate() {
        let batch = FileBatch {
            file: FileCheckpoint {
                agent: "antigravity".to_string(),
                path: dir.join("a.db").to_string_lossy().into_owned(),
                format_kind: "sqlite".to_string(),
                ..Default::default()
            },
            full_session_scan: true,
            sessions: vec![SessionInput {
                session_uid: "antigravity:a".to_string(),
                agent: "antigravity".to_string(),
                native_session_id: "a".to_string(),
                messages: vec![MessageInput {
                    message_uid: msg_uid.to_string(),
                    ordinal: 1,
                    native_msg_id: "3".to_string(),
                    role: "user".to_string(),
                    created_at: stamp.to_string(),
                    dialogue_text: "same".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let stats = store.commit_file_batch(batch).unwrap();
        if i == 0 {
            assert_eq!(stats.messages_written, 1);
            continue;
        }
        assert_eq!(stats.messages_written, 0);
        let got: String = store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT created_at FROM idx_messages WHERE message_uid=?1",
                    params![msg_uid],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(got, want);
    }
    assert_eq!(content_sha256("same").len(), 32);
    store.close().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
