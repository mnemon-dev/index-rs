use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use indexdb::{
    canonical_cwd, content_sha256, create_empty_horizon_tables, export_changes, metadata_mtime_ns,
    sync_store, CancelToken, ExportCheckpoint, ExportRequest, FileBatch, FileCheckpoint, Guard,
    IngestBatch, MessageInput, QueryRequest, ResolveRequest, RouteStore, Scope, SearchRequest,
    SessionChanges, SessionInput, SourceRoot, Store, SyncEvent, SyncOptions,
};
use rusqlite::{params, Connection};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new_canonical(prefix: &str) -> Self {
        let raw = std::env::temp_dir().join(format!(
            "mnemon-audit-p1-{}-{}",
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

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_fixture(dir: &Path, rel: &str, content: &str) -> String {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content.as_bytes()).unwrap();
    p.to_string_lossy().into_owned()
}

fn append_file(path: &str, text: &str) {
    let mut fh = OpenOptions::new()
        .append(true)
        .write(true)
        .open(path)
        .unwrap();
    fh.write_all(text.as_bytes()).unwrap();
}

// ---------------------------------------------------------------------------
// 1. export_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_session_export_changes_and_replay() {
    let tmp = TempDir::new_canonical("export-changes");
    let root = tmp.path_str();

    let header = "{\"type\":\"session_meta\",\"payload\":{\"id\":\"session1\",\"cwd\":\"/work\"}}\n";
    let msg = |id: &str, text: &str| -> String {
        format!(
            "{{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"id\":\"{id}\",\"content\":[{{\"type\":\"input_text\",\"text\":\"{text}\"}}]}}}}\n"
        )
    };
    let reply = |id: &str| -> String {
        format!(
            "{{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"{id}\",\"content\":[{{\"type\":\"output_text\",\"text\":\"ack\"}}]}}}}\n"
        )
    };

    let path = write_fixture(
        tmp.path(),
        "rollout-demo.jsonl",
        &format!("{header}{}{}", msg("m1", "first"), reply("a1")),
    );
    write_fixture(
        tmp.path(),
        "private.jsonl",
        &format!("{header}{}", msg("m2", "private")),
    );
    write_fixture(tmp.path(), "rollout-corrupt.jsonl.zstd", "corrupt");

    let mut req = ExportRequest {
        sources: vec![SourceRoot {
            agent: "codex".to_string(),
            roots: vec![root.clone(), root],
        }],
        checkpoints: BTreeMap::new(),
    };
    let cancel = CancelToken::new();
    let export = |req: &mut ExportRequest| -> SessionChanges {
        let out = export_changes(&cancel, req).unwrap();
        assert_eq!(
            out.failed, 1,
            "expected corrupt group to be retried separately: {out:?}"
        );
        for (k, v) in &out.checkpoints {
            req.checkpoints.insert(k.clone(), v.clone());
        }
        out
    };

    let first = export(&mut req);
    assert_eq!(first.checkpoints.len(), 1);
    assert_eq!(first.snapshots.len(), 1);
    assert_eq!(first.snapshots[0].native_session_id, "session1");
    assert_eq!(first.snapshots[0].messages.len(), 2);

    let next = export(&mut req);
    assert_eq!(next.checkpoints.len(), 0);
    assert_eq!(next.snapshots.len() + next.appends.len(), 0);

    let line = msg("m2", "second");
    append_file(&path, &line[..18]);
    let partial = export(&mut req);
    assert_eq!(partial.appends.len() + partial.snapshots.len(), 0);

    append_file(&path, &format!("{}{}", &line[18..], reply("a2")));
    let delta = export(&mut req);
    assert_eq!(delta.snapshots.len(), 0);
    assert_eq!(delta.appends.len(), 1);
    assert_eq!(delta.appends[0].messages.len(), 2);
    assert_eq!(delta.appends[0].messages[0].dialogue_text, "second");
    assert_eq!(delta.appends[0].session_uid, first.snapshots[0].session_uid);

    // In-place edit -> full-snapshot fallback (export_test.go:61-64)
    write_fixture(
        tmp.path(),
        "rollout-demo.jsonl",
        &format!(
            "{header}{}{}",
            msg("m1", "replacement with longer record"),
            reply("a1")
        ),
    );
    let edit = export(&mut req);
    assert_eq!(edit.snapshots.len(), 1);
    assert_eq!(edit.snapshots[0].messages.len(), 2);
    assert_eq!(
        edit.snapshots[0].messages[0].dialogue_text,
        "replacement with longer record"
    );

    // Uncommitted user turn held back until assistant reply arrives (export_test.go:65-74)
    append_file(&path, &msg("m3", "wait until the round is committed"));
    let pending = export(&mut req);
    assert_eq!(
        pending.snapshots.len() + pending.appends.len(),
        0,
        "uncommitted request exported: {pending:?}"
    );

    append_file(&path, &reply("a3"));
    let committed = export(&mut req);
    assert_eq!(committed.appends.len(), 1);
    assert_eq!(committed.appends[0].messages.len(), 2);
    assert_eq!(committed.appends[0].messages[0].native_msg_id, "m3");

    // Initial open turn with 0 messages followed by completion (export_test.go:75-85)
    req.checkpoints = BTreeMap::<String, ExportCheckpoint>::new();
    write_fixture(
        tmp.path(),
        "rollout-demo.jsonl",
        &format!("{header}{}", msg("m1", "waiting")),
    );
    let first_open = export(&mut req);
    assert_eq!(first_open.snapshots.len(), 1);
    assert_eq!(first_open.snapshots[0].messages.len(), 0);

    append_file(&path, &reply("a1"));
    let first_done = export(&mut req);
    assert_eq!(first_done.snapshots.len(), 1);
    assert_eq!(first_done.snapshots[0].messages.len(), 2);
    assert_eq!(first_done.snapshots[0].messages[0].native_msg_id, "m1");
}

#[test]
fn test_export_sqlite_tracks_wal_and_skips_unchanged_sessions() {
    let tmp = TempDir::new_canonical("export-sqlite-wal");
    let path = tmp.path().join("opencode.db");
    let db = Connection::open(&path).unwrap();

    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE session(id TEXT PRIMARY KEY);
        CREATE TABLE message(id TEXT PRIMARY KEY,session_id TEXT,time_created INTEGER,data TEXT);
        CREATE TABLE part(id TEXT PRIMARY KEY,message_id TEXT,session_id TEXT,time_created INTEGER,data TEXT);
        INSERT INTO session VALUES ('paper'),('deliver');
        INSERT INTO message VALUES ('m1','paper',1700000000,'{\"role\":\"user\"}'),('m2','deliver',1700000002,'{\"role\":\"user\"}'),('r1','paper',1700000001,'{\"role\":\"assistant\"}'),('r2','deliver',1700000003,'{\"role\":\"assistant\"}');
        INSERT INTO part VALUES ('ra','r1','paper',1700000001,'{\"type\":\"text\",\"text\":\"fine\"}'),('rb','r2','deliver',1700000003,'{\"type\":\"text\",\"text\":\"fine\"}');
        INSERT INTO part VALUES ('a','m1','paper',1700000000,'{\"type\":\"text\",\"text\":\"grey\"}'),('b','m2','deliver',1700000002,'{\"type\":\"text\",\"text\":\"Friday\"}');",
    )
    .unwrap();

    let mut req = ExportRequest {
        sources: vec![SourceRoot {
            agent: "opencode".to_string(),
            roots: vec![tmp.path_str()],
        }],
        checkpoints: BTreeMap::new(),
    };
    let cancel = CancelToken::new();
    let export = |req: &mut ExportRequest| -> Vec<SessionInput> {
        let out = export_changes(&cancel, req).unwrap();
        assert_eq!(out.failed, 0, "unexpected export failure: {out:?}");
        assert!(out.appends.is_empty(), "unexpected appends: {out:?}");
        for (k, v) in &out.checkpoints {
            req.checkpoints.insert(k.clone(), v.clone());
        }
        out.snapshots
    };

    let first = export(&mut req);
    assert_eq!(first.len(), 2, "expected both sessions: {first:?}");

    let info = fs::metadata(&path).unwrap();
    db.execute_batch("UPDATE part SET data='{\"type\":\"text\",\"text\":\"blue\"}' WHERE id='a';")
        .unwrap();
    let after = fs::metadata(&path).unwrap();
    assert_eq!(info.len(), after.len(), "expected WAL-only size unchanged");
    assert_eq!(
        metadata_mtime_ns(&info),
        metadata_mtime_ns(&after),
        "expected WAL-only mtime unchanged"
    );

    let changed = export(&mut req);
    assert_eq!(changed.len(), 1, "wrong changed sessions: {changed:?}");
    assert_eq!(changed[0].native_session_id, "paper");
    assert_eq!(changed[0].messages[0].dialogue_text, "blue");
    assert_eq!(changed[0].messages[0].locator_kind, "sqlite_row");

    let replay = export(&mut req);
    assert!(replay.is_empty(), "expected no-op replay, got {replay:?}");

    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let after_ckpt = export(&mut req);
    assert!(
        after_ckpt.is_empty(),
        "expected no-op replay after wal_checkpoint(TRUNCATE), got {after_ckpt:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. file_identity_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_index_identity_across_append_and_rotation() {
    let tmp = TempDir::new_canonical("file-identity");
    let path = tmp.path().join("会话 a.jsonl");
    let path_str = path.to_string_lossy().into_owned();

    // Direct fileidentity::inode parity with Go file_identity_test.go:9-33
    fs::write(&path, b"a").unwrap();
    let first = fileidentity::inode(&path, &fs::metadata(&path).unwrap());
    assert_ne!(first, 0, "file identity unavailable");

    fs::write(&path, b"ab").unwrap();
    assert_eq!(
        fileidentity::inode(&path, &fs::metadata(&path).unwrap()),
        first,
        "contents changed the identity"
    );

    let old_path = tmp.path().join("会话 a.jsonl.old");
    fs::rename(&path, &old_path).unwrap();
    fs::write(&path, b"ab").unwrap();
    let rotated = fileidentity::inode(&path, &fs::metadata(&path).unwrap());
    assert_ne!(rotated, 0);
    assert_ne!(
        rotated, first,
        "replacement identity {rotated}, original {first}"
    );

    // Also verify Store::get_file_checkpoint tracks inode across append vs rename+recreate
    let db_path = tmp.path().join("identity.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    let turn1 = "{\"type\":\"user\",\"sessionId\":\"s1\",\"uuid\":\"u1\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n\
                 {\"type\":\"assistant\",\"sessionId\":\"s1\",\"uuid\":\"a1\",\"message\":{\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":\"hi\"}}\n";
    fs::write(&path, turn1.as_bytes()).unwrap();
    let base_ino = fileidentity::inode(&path, &fs::metadata(&path).unwrap());
    let opts = SyncOptions {
        sources: vec![SourceRoot {
            agent: "qoder".to_string(),
            roots: vec![path_str.clone()],
        }],
        ..Default::default()
    };
    let ev1 = sync_store(&store, opts.clone()).unwrap();
    assert_eq!(ev1.errors, 0);
    let cp1 = store.get_file_checkpoint(&path_str).unwrap().unwrap();
    assert_eq!(cp1.inode, base_ino);

    let turn2 = "{\"type\":\"user\",\"sessionId\":\"s1\",\"uuid\":\"u2\",\"message\":{\"role\":\"user\",\"content\":\"more\"}}\n\
                 {\"type\":\"assistant\",\"sessionId\":\"s1\",\"uuid\":\"a2\",\"message\":{\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":\"done\"}}\n";
    append_file(&path_str, turn2);
    let ev2 = sync_store(&store, opts.clone()).unwrap();
    assert_eq!(ev2.errors, 0);
    let cp2 = store.get_file_checkpoint(&path_str).unwrap().unwrap();
    assert_eq!(cp2.inode, base_ino, "append must preserve checkpoint inode");
    assert!(cp2.byte_offset > cp1.byte_offset);

    let old_path2 = tmp.path().join("会话 a.jsonl.old2");
    fs::rename(&path, &old_path2).unwrap();
    fs::write(&path, turn1.as_bytes()).unwrap();
    let recreated_ino = fileidentity::inode(&path, &fs::metadata(&path).unwrap());
    assert_ne!(recreated_ino, base_ino);
    let ev3 = sync_store(&store, opts).unwrap();
    assert_eq!(ev3.errors, 0);
    let cp3 = store.get_file_checkpoint(&path_str).unwrap().unwrap();
    assert_eq!(cp3.inode, recreated_ino);
    assert_ne!(cp3.inode, base_ino);

    store.close().unwrap();
}

// ---------------------------------------------------------------------------
// 3. final_replies_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_final_replies_append_only_assistant() {
    let dir = TempDir::new_canonical("final-replies-qoder");
    let p = dir.path().join("qoder.jsonl");
    let p_str = p.to_string_lossy().into_owned();
    let mut log = String::from(
        "{\"type\":\"user\",\"sessionId\":\"q\",\"uuid\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"question\"}}\n\
         {\"type\":\"assistant\",\"sessionId\":\"q\",\"uuid\":\"first\",\"message\":{\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":\"draft\"}}\n",
    );

    let db_path = dir.path().join("cache.db").to_string_lossy().into_owned();
    let st = Store::open(&db_path).unwrap();

    for suffix in [
        "",
        "{\"type\":\"assistant\",\"sessionId\":\"q\",\"uuid\":\"last\",\"message\":{\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":\"final\"}}\n",
    ] {
        log.push_str(suffix);
        fs::write(&p, log.as_bytes()).unwrap();
        let ev = sync_store(
            &st,
            SyncOptions {
                sources: vec![SourceRoot {
                    agent: "qoder".to_string(),
                    roots: vec![p_str.clone()],
                }],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ev.errors, 0, "sync failed: {ev:?}");
    }

    let (count, answer): (i64, String) = st
        .with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*), COALESCE(MAX(dialogue_text), '') FROM idx_messages WHERE role='assistant'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(answer, "final");

    st.close().unwrap();
}

// ---------------------------------------------------------------------------
// 4. index_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_straddling_100kb_message_single_row_byte_quote_and_drift() {
    let tmp = TempDir::new_canonical("straddle-100kb");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let hz_path = tmp.path().join("horizon.db").to_string_lossy().into_owned();
    let ws = tmp.path().join("ws-long").to_string_lossy().into_owned();

    let prefix = "a".repeat(99_990);
    let target = "正式确认改为 10% canary-tail-token";
    let full_msg = format!("{prefix}{target} trailing-end");
    let start_byte = prefix.len();
    let end_byte = start_byte + target.len();
    assert!(
        start_byte < 100_000 && end_byte > 100_000,
        "quote must straddle 100KB boundary: [{start_byte}, {end_byte})"
    );

    let ws_json = serde_json::to_string(&ws).unwrap();
    let full_msg_json = serde_json::to_string(&full_msg).unwrap();
    let log_path = write_fixture(
        tmp.path(),
        "codex/rollout-long.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-05T09:00:00Z\",\"payload\":{{\"id\":\"sess-long\",\"cwd\":{ws_json}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:00Z\",\"payload\":{\"type\":\"task_started\"}}".to_string(),
                format!(
                    "{{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:05Z\",\"payload\":{{\"type\":\"user_message\",\"id\":\"m-long\",\"message\":{full_msg_json}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:10Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"a-long\",\"message\":\"收到，按 10% 执行。\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:15Z\",\"payload\":{\"type\":\"task_complete\"}}".to_string(),
            ]
            .join("\n")
        ),
    );
    let codex_dir = Path::new(&log_path)
        .parent()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let store = Store::open(&db_path).unwrap();
    sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![codex_dir.clone()],
            }],
            ..Default::default()
        },
    )
    .unwrap();

    let uid = "session://codex/sess-long#user/m-long";
    let orig_hash = content_sha256(&full_msg);
    {
        let hz_db = Connection::open(&hz_path).unwrap();
        create_empty_horizon_tables(&hz_db).unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_records VALUES ('rec-long', ?1, 'src-long', ?2, ?3, 'user', '2026-12-05T09:01:05Z', 1, 1)",
                params![ws, uid, orig_hash],
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_chunks VALUES ('chk-long', 'rec-long', ?1, ?2, 'preview')",
                params![start_byte as i64, end_byte as i64],
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_facts VALUES ('fact-long', ?1, 'canary_rollout_pct', '10%', 'confirmed', '', '2026-12-05T09:02:00Z')",
                params![ws],
            )
            .unwrap();
        hz_db
            .execute(
                "INSERT INTO hz_evidence VALUES ('fact', 'fact-long', 'chk-long')",
                [],
            )
            .unwrap();
    }

    let guard = Guard::new(&db_path, &hz_path);
    let res = guard
        .query(QueryRequest {
            sql: "SELECT f.value AS fact_value,
                         CAST(substr(CAST(m.dialogue_text AS BLOB), c.start_byte + 1, c.end_byte - c.start_byte) AS TEXT) AS exact_quote,
                         (r.content_hash = m.content_sha256) AS hash_verified
                  FROM hz_facts f
                  JOIN hz_evidence e ON e.target_id = f.fact_id AND e.target_kind = 'fact'
                  JOIN hz_chunks c ON c.chunk_id = e.chunk_id
                  JOIN hz_records r ON r.record_id = c.record_id
                  JOIN messages m ON m.message_uid = r.locator
                  WHERE f.key = 'canary_rollout_pct'"
                .to_string(),
            scope: Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res.row_count, 1);
    let rows = res.rows.unwrap();
    assert_eq!(rows[0]["exact_quote"].as_str(), Some(target));
    assert_eq!(rows[0]["hash_verified"].as_i64(), Some(1));

    let r_tail_en = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid FROM messages_fts f JOIN messages m ON m.msg_rowid = f.rowid WHERE messages_fts MATCH 'canary'".to_string(),
            scope: Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_tail_en.row_count, 1);

    let r_tail_cn = guard
        .query(QueryRequest {
            sql: "SELECT m.message_uid FROM messages_trigram t JOIN messages m ON m.msg_rowid = t.rowid WHERE t.dialogue_text LIKE '%正式确认改为%'".to_string(),
            scope: Scope {
                cwd: ws.clone(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_tail_cn.row_count, 1);

    let resolved = store
        .resolve(&ResolveRequest {
            message_uid: uid.to_string(),
            start_byte: start_byte as isize,
            end_byte: end_byte as isize,
            expected_sha256: orig_hash.clone(),
            context_lines: 1,
        })
        .unwrap();
    assert_eq!(resolved.status, "verified");
    assert_eq!(resolved.quote, target);
    assert_eq!(resolved.context_after.len(), 1);

    let edited_msg = format!("{prefix}正式确认改为 25% edited-token trailing-end");
    let edited_msg_json = serde_json::to_string(&edited_msg).unwrap();
    thread::sleep(Duration::from_millis(10));
    write_fixture(
        tmp.path(),
        "codex/rollout-long.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-05T09:00:00Z\",\"payload\":{{\"id\":\"sess-long\",\"cwd\":{ws_json}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:00Z\",\"payload\":{\"type\":\"task_started\"}}".to_string(),
                format!(
                    "{{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:05Z\",\"payload\":{{\"type\":\"user_message\",\"id\":\"m-long\",\"message\":{edited_msg_json}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:10Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"a-long\",\"message\":\"收到，按 25% 执行。\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-05T09:01:15Z\",\"payload\":{\"type\":\"task_complete\"}}".to_string(),
            ]
            .join("\n")
        ),
    );

    sync_store(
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

    let res_after = guard
        .query(QueryRequest {
            sql: "SELECT (r.content_hash = m.content_sha256) AS hash_verified
                  FROM hz_records r JOIN messages m ON m.message_uid = r.locator
                  WHERE r.record_id = 'rec-long'"
                .to_string(),
            scope: Scope {
                cwd: ws,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res_after.rows.unwrap()[0]["hash_verified"].as_i64(), Some(0));

    let res_drift = store
        .resolve(&ResolveRequest {
            message_uid: uid.to_string(),
            start_byte: start_byte as isize,
            end_byte: end_byte as isize,
            expected_sha256: orig_hash,
            context_lines: 0,
        })
        .unwrap();
    assert_eq!(res_drift.status, "modified");
    assert!(!res_drift.hash_verified);

    guard.close().unwrap();
    store.close().unwrap();
}

#[cfg(unix)]
#[test]
fn test_symlink_alias_cwd_scope_matches_canonical_and_raw() {
    let tmp = TempDir::new_canonical("symlink-alias-cwd");
    let real_ws = tmp.path().join("real-proj");
    fs::create_dir_all(&real_ws).unwrap();
    let alias_ws = tmp.path().join("alias-proj");
    std::os::unix::fs::symlink(&real_ws, &alias_ws).unwrap();

    let real_ws_str = real_ws.to_string_lossy().into_owned();
    let alias_ws_str = alias_ws.to_string_lossy().into_owned();
    assert_eq!(canonical_cwd(&alias_ws_str), real_ws_str);

    let src_dir = tmp.path().join("codex-sessions");
    fs::create_dir_all(&src_dir).unwrap();
    let alias_json = serde_json::to_string(&alias_ws_str).unwrap();
    let lines = [
        format!(
            "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-06T01:00:00Z\",\"payload\":{{\"id\":\"sess-alias\",\"cwd\":{alias_json},\"git\":{{\"branch\":\"main\"}}}}}}"
        ),
        "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-06T01:00:00Z\",\"payload\":{\"type\":\"task_started\"}}".to_string(),
        "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-06T01:00:01Z\",\"payload\":{\"type\":\"user_message\",\"id\":\"u1\",\"message\":\"SYMLINK_ALIAS_CANARY_42\"}}".to_string(),
        "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-06T01:00:02Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"a1\",\"message\":\"Confirmed SYMLINK_ALIAS_CANARY_42\"}}".to_string(),
        "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-06T01:00:03Z\",\"payload\":{\"type\":\"task_complete\"}}".to_string(),
    ];
    fs::write(
        src_dir.join("rollout-alias.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    let ev = sync_store(
        &store,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![src_dir.to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ev.messages_written > 0, "expected messages written: {ev:?}");

    let guard = Guard::new(&db_path, "");
    for q_cwd in [&alias_ws_str, &real_ws_str] {
        let res = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS n FROM messages WHERE dialogue_text LIKE '%SYMLINK_ALIAS_CANARY_42%'".to_string(),
                scope: Scope {
                    cwd: q_cwd.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["n"].as_i64(),
            Some(2),
            "expected 2 rows querying via {q_cwd}, got {rows:?}"
        );
    }

    guard.close().unwrap();
    store.close().unwrap();
}

#[test]
fn test_symlink_alias_legacy_db_bidirectional() {
    let tmp = TempDir::new_canonical("legacy-bidir");
    let db_path = tmp
        .path()
        .join("legacy-index.db")
        .to_string_lossy()
        .into_owned();

    let legacy_alias_cwd = "/var/folders/legacy-case/work-proj";
    let canonical_var_cwd = "/private/var/folders/legacy-case/work-proj";
    let canonical_tmp_cwd = "/private/tmp/legacy-demo";
    let alias_tmp_cwd = "/tmp/legacy-demo";

    let store = Store::open(&db_path).unwrap();
    store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO idx_sessions(session_uid, agent, native_session_id, cwd, started_at, updated_at, message_count, last_index_seq)
                 VALUES ('codex:legacy-1', 'codex', 'legacy-1', ?1, '2026-12-06T01:00:00Z', '2026-12-06T01:05:00Z', 1, 1)",
                params![legacy_alias_cwd],
            )?;
            conn.execute(
                "INSERT INTO idx_messages(message_uid, session_uid, ordinal, native_msg_id, role, created_at, dialogue_text, byte_len, content_sha256, index_seq, locator_kind)
                 VALUES ('session://codex/legacy-1#user/m1', 'codex:legacy-1', 0, 'm1', 'user', '2026-12-06T01:01:00Z', 'LEGACY_BIDIR_CANARY_99', 22, 'deadbeef', 1, 'jsonl_offset')",
                [],
            )?;
            conn.execute(
                "INSERT INTO idx_sessions(session_uid, agent, native_session_id, cwd, started_at, updated_at, message_count, last_index_seq)
                 VALUES ('codex:legacy-2', 'codex', 'legacy-2', ?1, '2026-12-06T01:00:00Z', '2026-12-06T01:05:00Z', 1, 2)",
                params![canonical_tmp_cwd],
            )?;
            conn.execute(
                "INSERT INTO idx_messages(message_uid, session_uid, ordinal, native_msg_id, role, created_at, dialogue_text, byte_len, content_sha256, index_seq, locator_kind)
                 VALUES ('session://codex/legacy-2#user/m1', 'codex:legacy-2', 0, 'm1', 'user', '2026-12-06T01:01:00Z', 'LEGACY_TMP_BIDIR_77', 19, 'beefdead', 2, 'jsonl_offset')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    store.close().unwrap();

    let guard = Guard::new(&db_path, "");
    for q_cwd in [canonical_var_cwd, legacy_alias_cwd] {
        let res = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS n FROM messages WHERE dialogue_text LIKE '%LEGACY_BIDIR_CANARY_99%'".to_string(),
                scope: Scope {
                    cwd: q_cwd.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["n"].as_i64(),
            Some(1),
            "expected 1 legacy row querying via {q_cwd}, got {rows:?}"
        );
    }

    for q_cwd in [alias_tmp_cwd, canonical_tmp_cwd] {
        let res = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS n FROM messages WHERE dialogue_text LIKE '%LEGACY_TMP_BIDIR_77%'".to_string(),
                scope: Scope {
                    cwd: q_cwd.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let rows = res.rows.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["n"].as_i64(),
            Some(1),
            "expected 1 /private/tmp<->/tmp row querying via {q_cwd}, got {rows:?}"
        );
    }

    guard.close().unwrap();
}

#[test]
fn test_dual_same_name_workspace_refs_text_query() {
    let tmp = TempDir::new_canonical("dual-ws-refs");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let ws_a = tmp
        .path()
        .join("org-alpha")
        .join("same-name")
        .to_string_lossy()
        .into_owned();
    let ws_b = tmp
        .path()
        .join("org-beta")
        .join("same-name")
        .to_string_lossy()
        .into_owned();

    let ws_a_json = serde_json::to_string(&ws_a).unwrap();
    let ws_b_json = serde_json::to_string(&ws_b).unwrap();

    write_fixture(
        tmp.path(),
        "codex/rollout-a.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-01T10:00:00Z\",\"payload\":{{\"id\":\"sess-a\",\"cwd\":{ws_a_json},\"git\":{{\"branch\":\"main\"}}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T10:01:00Z\",\"payload\":{\"type\":\"task_started\"}}".to_string(),
                "{\"type\":\"response_item\",\"timestamp\":\"2026-12-01T10:01:05Z\",\"payload\":{\"type\":\"function_call\",\"name\":\"edit\",\"arguments\":\"{\\\"file_path\\\":\\\"deploy/canary.yaml\\\"}\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T10:01:10Z\",\"payload\":{\"type\":\"user_message\",\"id\":\"u1\",\"message\":\"Alpha canary rollout: 先灰度 10% 并检查 deploy/canary.yaml\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T10:01:20Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"a1\",\"message\":\"确认 Alpha 方案为 10% canary rollout。\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T10:01:25Z\",\"payload\":{\"type\":\"task_complete\"}}".to_string(),
            ]
            .join("\n")
        ),
    );
    write_fixture(
        tmp.path(),
        "codex/rollout-b.jsonl",
        &format!(
            "{}\n",
            [
                format!(
                    "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-01T11:00:00Z\",\"payload\":{{\"id\":\"sess-b\",\"cwd\":{ws_b_json},\"git\":{{\"branch\":\"main\"}}}}}}"
                ),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T11:01:00Z\",\"payload\":{\"type\":\"task_started\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T11:01:10Z\",\"payload\":{\"type\":\"user_message\",\"id\":\"u1\",\"message\":\"Beta SECRET canary rollout: 绝密灰度 99% 不要泄露给 Alpha\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T11:01:20Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"a1\",\"message\":\"Beta 绝密记录已确认。\"}}".to_string(),
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T11:01:25Z\",\"payload\":{\"type\":\"task_complete\"}}".to_string(),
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
                roots: vec![tmp.path().join("codex").to_string_lossy().into_owned()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev.sessions_updated, 2);
    assert_eq!(ev.messages_written, 4);

    let guard = Guard::new(&db_path, "");
    let r_refs = guard
        .query(QueryRequest {
            sql: "SELECT session_uid, refs_text FROM sessions WHERE refs_text LIKE '%deploy/canary.yaml%'".to_string(),
            scope: Scope {
                cwd: ws_a,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        r_refs.row_count, 1,
        "expected 1 session touching deploy/canary.yaml, got {}",
        r_refs.row_count
    );
    let rows = r_refs.rows.unwrap();
    assert!(rows[0]["refs_text"]
        .as_str()
        .unwrap_or_default()
        .contains("deploy/canary.yaml"));

    let r_refs_b = guard
        .query(QueryRequest {
            sql: "SELECT session_uid, refs_text FROM sessions WHERE refs_text LIKE '%deploy/canary.yaml%'".to_string(),
            scope: Scope {
                cwd: ws_b,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_refs_b.row_count, 0);

    guard.close().unwrap();
    store.close().unwrap();
}

#[cfg(unix)]
#[test]
fn test_symlink_markdown_dir_route_store_lexical_sync() {
    let tmp = TempDir::new_canonical("md-symlink-route");
    let empty_src = tmp.path().join("empty-codex");
    fs::create_dir_all(&empty_src).unwrap();
    let empty_src_str = empty_src.to_string_lossy().into_owned();

    let real_parent = tmp.path().join("real-parent");
    let real_docs = real_parent.join("docs");
    fs::create_dir_all(&real_docs).unwrap();
    write_fixture(
        &real_docs,
        "guide.md",
        "# Guide\n\nLexical markdown_dir route store symlink regression.\n",
    );

    // Case 1: `uri` is a leaf symlink pointing to a real docs dir -> indexes 0 docs
    let leaf_link = tmp.path().join("leaf-docs-link");
    std::os::unix::fs::symlink(&real_docs, &leaf_link).unwrap();
    let leaf_link_str = leaf_link.to_string_lossy().into_owned();

    let leaf_db = tmp.path().join("leaf.db").to_string_lossy().into_owned();
    let store_leaf = Store::open(&leaf_db).unwrap();
    store_leaf
        .upsert_route_store(RouteStore {
            store_id: "md-leaf".to_string(),
            kind: "markdown_dir".to_string(),
            uri: leaf_link_str,
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    let ev_leaf = sync_store(
        &store_leaf,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![empty_src_str.clone()],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev_leaf.errors, 0);
    assert_eq!(
        ev_leaf.docs_written, 0,
        "leaf symlink markdown_dir must index 0 docs like Go filepath.WalkDir(os.Lstat)"
    );
    let leaf_cnt: i64 = store_leaf
        .with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM idx_docs", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(leaf_cnt, 0);
    store_leaf.close().unwrap();

    // Case 2: `uri` is under a symlinked parent (`alias/docs`) -> retains lexical `alias/docs/...` prefix
    let alias_parent = tmp.path().join("alias");
    std::os::unix::fs::symlink(&real_parent, &alias_parent).unwrap();
    let alias_docs = alias_parent.join("docs");
    let alias_docs_str = alias_docs.to_string_lossy().into_owned();
    let expected_doc_path = alias_docs.join("guide.md").to_string_lossy().into_owned();

    let parent_db = tmp.path().join("parent.db").to_string_lossy().into_owned();
    let store_parent = Store::open(&parent_db).unwrap();
    store_parent
        .upsert_route_store(RouteStore {
            store_id: "md-alias-parent".to_string(),
            kind: "markdown_dir".to_string(),
            uri: alias_docs_str.clone(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    let ev_parent = sync_store(
        &store_parent,
        SyncOptions {
            sources: vec![SourceRoot {
                agent: "codex".to_string(),
                roots: vec![empty_src_str],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev_parent.errors, 0);
    assert_eq!(ev_parent.docs_written, 1);

    let indexed_path: String = store_parent
        .with_conn(|conn| {
            conn.query_row(
                "SELECT path FROM idx_docs WHERE store_id='md-alias-parent'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(indexed_path, expected_doc_path);
    assert!(
        indexed_path.starts_with(&format!("{alias_docs_str}/")),
        "expected lexical alias/docs prefix, got {indexed_path}"
    );
    store_parent.close().unwrap();
}

// ---------------------------------------------------------------------------
// 5. mixed_script_search_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_search_identifier_inside_mixed_script() {
    let tmp = TempDir::new_canonical("mixed-script");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let st = Store::open(&db_path).unwrap();

    let workspace = tmp.path().join("ws-one");
    let away_ws = tmp.path().join("ws-away");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&away_ws).unwrap();
    let workspace_str = workspace.to_string_lossy().into_owned();
    let away_ws_str = away_ws.to_string_lossy().into_owned();

    let sessions = [
        SessionInput {
            session_uid: "one".to_string(),
            agent: "codex".to_string(),
            native_session_id: "one".to_string(),
            cwd: workspace_str.clone(),
            messages: vec![
                MessageInput {
                    message_uid: "owner".to_string(),
                    ordinal: 1,
                    role: "user".to_string(),
                    dialogue_text: format!("{}选用VistaWalker做评审。", "测试前的对话：".repeat(82)),
                    ..Default::default()
                },
                MessageInput {
                    message_uid: "longer".to_string(),
                    ordinal: 2,
                    role: "user".to_string(),
                    dialogue_text: "先前用VistaWalkerLab整理。".to_string(),
                    ..Default::default()
                },
                MessageInput {
                    message_uid: "embedded".to_string(),
                    ordinal: 3,
                    role: "user".to_string(),
                    dialogue_text: "计划予以归档，顺便标记project_vistawalker的修订。".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        SessionInput {
            session_uid: "away".to_string(),
            agent: "codex".to_string(),
            native_session_id: "away".to_string(),
            cwd: away_ws_str,
            messages: vec![MessageInput {
                message_uid: "private".to_string(),
                ordinal: 1,
                role: "user".to_string(),
                dialogue_text: "不考虑VistaWalker的旧计划。".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];

    for s in sessions {
        let file_path = workspace
            .join(format!("{}.jsonl", s.session_uid))
            .to_string_lossy()
            .into_owned();
        st.commit_file_batch(FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: file_path,
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            full_session_scan: true,
            sessions: vec![s],
        })
        .unwrap();
    }

    let g = Guard::new(&db_path, "");
    for scope in [
        Scope {
            cwd: workspace_str,
            ..Default::default()
        },
        Scope {
            all: true,
            ..Default::default()
        },
    ] {
        let session = if scope.all { "one" } else { "" };
        let got = g
            .search(SearchRequest {
                scope: scope.clone(),
                session_uid: session.to_string(),
                query: "VISTAwalker".to_string(),
                mode: "all".to_string(),
                ..Default::default()
            })
            .unwrap();
        let rows = got.rows.unwrap();
        assert_eq!(rows.len(), 1, "scope={scope:?} rows={rows:?}");
        assert_eq!(rows[0]["message_uid"].as_str(), Some("owner"));
        let snippet = rows[0]["snippet"].as_str().unwrap_or_default();
        assert!(
            snippet.contains("VistaWalker"),
            "expected VistaWalker in snippet: {snippet}"
        );
    }

    g.close().unwrap();
    st.close().unwrap();
}

// ---------------------------------------------------------------------------
// 6. noise_dedup_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_search_representative_survives_rescan() {
    let tmp = TempDir::new_canonical("rep-rescan");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let st = Store::open(&db_path).unwrap();

    let ws = "/work/site";
    let body = "画册的封面用了新版白底插图，原先的彩色封面这次不再印刷。";

    let write = |session: &str, text: &str| {
        let mut b = FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: format!("/tmp/{session}.jsonl"),
                format_kind: "jsonl".to_string(),
                ..Default::default()
            },
            full_session_scan: true,
            sessions: Vec::new(),
        };
        if !text.is_empty() {
            let mut sess = SessionInput {
                session_uid: session.to_string(),
                agent: "codex".to_string(),
                cwd: ws.to_string(),
                messages: vec![MessageInput {
                    message_uid: format!("{session}-1"),
                    role: "user".to_string(),
                    dialogue_text: text.to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            if session == "hidden" {
                sess.parent_relation = "subagent".to_string();
            }
            b.sessions.push(sess);
        }
        st.commit_file_batch(b).unwrap();
    };

    let guard = Guard::new(st.path(), "");
    let check = |label: &str, id: &str| {
        let r = guard
            .query(QueryRequest {
                sql: "SELECT session_uid FROM messages WHERE role='user' AND dialogue_text LIKE '画册%'".to_string(),
                scope: Scope {
                    cwd: ws.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let rows = r.rows.unwrap();
        assert_eq!(rows.len(), 1, "{label}: want {id}, got {rows:?}");
        assert_eq!(
            rows[0]["session_uid"].as_str(),
            Some(id),
            "{label}: want {id}, got {rows:?}"
        );
    };

    write("first", body);
    write("second", body);
    check("duplicate", "second");

    write("first", body);
    check("rescan original", "second");

    write("second", body);
    check("rescan both", "second");

    write("hidden", body);
    check("hidden source must not displace the representative", "second");

    write("second", "");
    write("first", body);
    check("withdrawal and rescan", "first");

    guard.close().unwrap();
    st.close().unwrap();
}

// ---------------------------------------------------------------------------
// 7. session_time_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_legacy_transcript_time_repair() {
    for (agent, do_append) in [("antigravity", false), ("antigravity-cli", true)] {
        let dir = TempDir::new_canonical(&format!("time-repair-{agent}"));
        let file = dir
            .path()
            .join("brain")
            .join("topic")
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let file_str = file.to_string_lossy().into_owned();

        let mut log = String::from(
            "{\"step_index\":1,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-11T16:03:00Z\",\"content\":\"Set a date.\"}\n\
             {\"step_index\":2,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-11T16:04:00Z\",\"content\":\"On Friday.\"}\n",
        );
        fs::write(&file, log.as_bytes()).unwrap();

        let db_path = dir.path().join("index.db").to_string_lossy().into_owned();
        let opts = SyncOptions {
            sources: vec![SourceRoot {
                agent: agent.to_string(),
                roots: vec![file_str],
            }],
            ..Default::default()
        };

        let first: SyncEvent = {
            let s = Store::open(&db_path).unwrap();
            let ev = sync_store(&s, opts.clone()).unwrap();
            assert_eq!(ev.messages_written, 2, "{agent}: initial import {ev:?}");
            s.with_conn(|conn| {
                conn.execute_batch(
                    "UPDATE idx_files SET parser_version=1;
                     UPDATE idx_messages SET created_at=CASE role WHEN 'user' THEN '' ELSE '2026-12-11T16:03:59Z' END;
                     UPDATE idx_sessions SET started_at='2026-12-11T16:03:59Z';",
                )
                .map_err(Into::into)
            })
            .unwrap();
            s.close().unwrap();
            ev
        };

        let mut want_new = 0usize;
        if do_append {
            log.push_str(
                "{\"step_index\":3,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"created_at\":\"2026-12-12T01:00:00Z\",\"content\":\"Confirmed.\"}\n\
                 {\"step_index\":4,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-12-12T01:01:00Z\",\"content\":\"OK.\"}\n",
            );
            fs::write(&file, log.as_bytes()).unwrap();
            want_new = 2;
        }

        let restored = Store::open(&db_path).unwrap();
        let next = sync_store(&restored, opts.clone()).unwrap();
        assert_eq!(next.errors, 0, "{agent}: {next:?}");
        assert_eq!(next.messages_written, want_new, "{agent}: {next:?}");
        assert_eq!(next.messages_removed, 0, "{agent}: {next:?}");
        assert_eq!(
            next.max_seq,
            first.max_seq + want_new as i64,
            "{agent}: {next:?}"
        );

        let (start, user, reply): (String, String, String) = restored
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT started_at,
                            (SELECT created_at FROM idx_messages WHERE ordinal=1),
                            (SELECT created_at FROM idx_messages WHERE ordinal=2)
                     FROM idx_sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(start, "2026-12-11T16:03:00Z", "{agent}");
        assert_eq!(user, start, "{agent}");
        assert_eq!(reply, "2026-12-11T16:03:59Z", "{agent}");

        let again = sync_store(&restored, opts).unwrap();
        assert_eq!(again.files_skipped, 1, "{agent}: repeat {again:?}");
        assert_eq!(again.max_seq, next.max_seq, "{agent}: repeat {again:?}");
        restored.close().unwrap();
    }
}

#[test]
fn test_transcript_time_repair_preserves_source_and_checkpoint() {
    let dir = TempDir::new_canonical("time-repair-tx");
    let db_path = dir.path().join("index.db").to_string_lossy().into_owned();
    let s = Store::open(&db_path).unwrap();

    let log = FileCheckpoint {
        agent: "antigravity".to_string(),
        path: dir
            .path()
            .join("transcript.jsonl")
            .to_string_lossy()
            .into_owned(),
        format_kind: "jsonl".to_string(),
        byte_offset: 123,
        parser_version: 1,
        ..Default::default()
    };
    let mirror = FileCheckpoint {
        agent: log.agent.clone(),
        path: dir.path().join("topic.db").to_string_lossy().into_owned(),
        format_kind: "sqlite".to_string(),
        ..Default::default()
    };
    let mut messages = vec![
        MessageInput {
            message_uid: "a".to_string(),
            role: "user".to_string(),
            ordinal: 1,
            dialogue_text: "correct".to_string(),
            ..Default::default()
        },
        MessageInput {
            message_uid: "b".to_string(),
            role: "assistant".to_string(),
            ordinal: 2,
            dialogue_text: "edited".to_string(),
            ..Default::default()
        },
        MessageInput {
            message_uid: "c".to_string(),
            role: "user".to_string(),
            ordinal: 3,
            dialogue_text: "from database".to_string(),
            ..Default::default()
        },
    ];
    let make_session = |ms: &[MessageInput]| -> Vec<SessionInput> {
        vec![SessionInput {
            session_uid: "antigravity:topic".to_string(),
            agent: "antigravity".to_string(),
            messages: ms.to_vec(),
            ..Default::default()
        }]
    };

    for b in [
        FileBatch {
            file: log.clone(),
            sessions: make_session(&messages[..2]),
            full_session_scan: false,
        },
        FileBatch {
            file: mirror,
            sessions: make_session(&messages[2..]),
            full_session_scan: false,
        },
    ] {
        s.commit_file_batch(b).unwrap();
    }

    let cp = s
        .get_file_checkpoint(&log.path)
        .unwrap()
        .expect("missing legacy checkpoint");
    assert!(cp.missing_time, "expected missing_time=true on cp: {cp:?}");

    let target_stamp = "2026-12-04T15:12:27Z";
    for m in &mut messages {
        m.created_at = target_stamp.to_string();
    }
    messages[1].dialogue_text = "different content".to_string();

    s.with_conn(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER fail_bounds BEFORE UPDATE OF started_at ON idx_sessions BEGIN SELECT RAISE(ABORT,'test'); END;",
        )
        .map_err(Into::into)
    })
    .unwrap();

    assert!(
        s.restore_log_times(&cp, 2, &make_session(&messages))
            .is_err(),
        "expected failed bounds write"
    );

    let check = |version: i32, filled: i64| {
        let current = s.get_file_checkpoint(&log.path).unwrap().unwrap();
        assert_eq!(current.parser_version, version);
        assert_eq!(current.byte_offset, log.byte_offset);
        let (total, dated, correct): (i64, i64, i64) = s
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(created_at<>''), 0), COALESCE(SUM(message_uid='a' AND created_at=?1), 0) FROM idx_messages",
                    params![target_stamp],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(dated, filled);
        assert_eq!(correct, filled);
    };

    check(1, 0);

    s.with_conn(|conn| {
        conn.execute_batch("DROP TRIGGER fail_bounds;")
            .map_err(Into::into)
    })
    .unwrap();

    s.restore_log_times(&cp, 2, &make_session(&messages))
        .unwrap();
    check(2, 1);

    s.close().unwrap();
}

// ---------------------------------------------------------------------------
// 8. sqlguard_ingest_test.go
// ---------------------------------------------------------------------------

#[test]
fn test_scoped_reader_follows_committing_edge() {
    let tmp = TempDir::new_canonical("scoped-reader-edge");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    let guard = Guard::new(store.path(), "");

    let wait_ms = guard.reader_busy_timeout_ms().unwrap();
    assert!(
        wait_ms > 0 && wait_ms <= 3_000,
        "unexpected reader lock budget: {wait_ms}ms"
    );

    let ws = tmp.path().join("ws-edge");
    fs::create_dir_all(&ws).unwrap();
    let ws_str = ws.to_string_lossy().into_owned();

    let q = QueryRequest {
        sql: "SELECT dialogue_text FROM messages ORDER BY ordinal".to_string(),
        scope: Scope {
            cwd: ws_str.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let check = |want: &[&str]| {
        let res = guard.query(q.clone()).unwrap();
        let rows = res.rows.unwrap_or_default();
        assert_eq!(
            rows.len(),
            want.len(),
            "read {} messages, want {}: {rows:?}",
            rows.len(),
            want.len()
        );
        for (i, line) in want.iter().enumerate() {
            assert_eq!(rows[i]["dialogue_text"].as_str(), Some(*line), "row {i}");
        }
    };

    check(&[]);

    let write = |messages: Vec<MessageInput>| {
        let sess = SessionInput {
            session_uid: "s1".to_string(),
            native_session_id: "n1".to_string(),
            agent: "codex".to_string(),
            cwd: ws_str.clone(),
            messages,
            ..Default::default()
        };
        store
            .commit_ingest(IngestBatch {
                device_id: "desk".to_string(),
                store_id: "edge".to_string(),
                sessions: vec![sess],
                full_session_scan: true,
                ..Default::default()
            })
            .unwrap();
    };

    let mut first = MessageInput {
        message_uid: "m1".to_string(),
        native_msg_id: "a".to_string(),
        role: "user".to_string(),
        ordinal: 1,
        dialogue_text: "begin".to_string(),
        ..Default::default()
    };
    let second = MessageInput {
        message_uid: "m2".to_string(),
        native_msg_id: "b".to_string(),
        role: "assistant".to_string(),
        ordinal: 2,
        dialogue_text: "draft".to_string(),
        ..Default::default()
    };

    write(vec![first.clone()]);
    check(&["begin"]);

    write(vec![first.clone(), second]);
    check(&["begin", "draft"]);

    first.dialogue_text = "corrected".to_string();
    write(vec![first]);
    check(&["corrected"]);

    guard.close().unwrap();
    store.close().unwrap();
}
