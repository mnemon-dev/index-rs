use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_mnemon-index")
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let raw = std::env::temp_dir().join(format!(
        "mnemon-cli-e2e-{}-{}",
        prefix,
        indexdb::schema::random_hex(6)
    ));
    fs::create_dir_all(&raw).unwrap();
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> (i32, String, String) {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_bytes {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(input).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn test_cli_version_help_and_json_error_contract() {
    for flag in ["--version", "-v"] {
        let (code, stdout, stderr) = run_cli(&[flag], None);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        assert_eq!(stdout, "mnemon-index version 1.0.0\n");
    }

    for flag in ["-h", "--help", "help"] {
        let (code, stdout, stderr) = run_cli(&[flag], None);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        assert!(stdout.contains("Commands: sync | query | search | resolve | status | discover | export | ingest | stores | archive"));
    }

    let (code, stdout, stderr) = run_cli(&["nonexistent-cmd"], None);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    let err_json: Value = serde_json::from_str(&stderr).unwrap();
    assert!(err_json["error"]
        .as_str()
        .unwrap()
        .contains("unknown subcommand"));
}

#[test]
fn test_cli_quickstart_and_export_pascal_case_and_serve_stdio() {
    let sample = temp_test_dir("quickstart");
    let codex_dir = sample.join(".codex").join("sessions");
    fs::create_dir_all(&codex_dir).unwrap();
    let rollout_path = codex_dir.join("rollout-demo.jsonl");
    let rollout_content = [
        r#"{"type":"session_meta","timestamp":"2026-12-04T10:00:00Z","payload":{"id":"demo","cwd":"/sample/project"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-04T10:01:00Z","payload":{"type":"task_started"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-04T10:01:05Z","payload":{"type":"user_message","id":"m1","message":"SQLite WAL busy timeout"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-04T10:01:10Z","payload":{"type":"agent_message","id":"m2","message":"Use 5 seconds."}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-04T10:01:15Z","payload":{"type":"task_complete"}}"#,
    ]
    .join("\n")
        + "\n";
    fs::write(&rollout_path, &rollout_content).unwrap();

    let db_str = sample.join("index.db").to_string_lossy().into_owned();
    let home_str = sample.to_string_lossy().into_owned();

    // Test both double-dash and single-dash Go flags
    let (code, sync_out, stderr) = run_cli(
        &["sync", "--agent", "codex", "-home", &home_str, "--db", &db_str],
        None,
    );
    assert_eq!(code, 0, "sync stderr: {stderr}");
    let sync_json: Value = serde_json::from_str(&sync_out).unwrap();
    assert_eq!(sync_json["messagesWritten"].as_i64(), Some(2));

    let (code, search_out, stderr) = run_cli(
        &[
            "search",
            "-db",
            &db_str,
            "--scope",
            "all",
            "--query",
            "SQLite WAL busy timeout",
            "-limit=10",
        ],
        None,
    );
    assert_eq!(code, 0, "search stderr: {stderr}");
    let search_json: Value = serde_json::from_str(&search_out).unwrap();
    assert_eq!(
        search_json["rows"][0]["message_uid"].as_str(),
        Some("session://codex/demo#user/m1")
    );

    let (code, query_out, stderr) = run_cli(
        &[
            "query",
            "--db",
            &db_str,
            "--scope=all",
            "--sql",
            "SELECT session_uid, agent, message_count FROM sessions ORDER BY updated_at DESC LIMIT 5",
        ],
        None,
    );
    assert_eq!(code, 0, "query stderr: {stderr}");
    let query_json: Value = serde_json::from_str(&query_out).unwrap();
    assert_eq!(
        query_json["rows"],
        json!([{"agent": "codex", "message_count": 2, "session_uid": "codex:demo"}])
    );

    let (code, resolve_out, stderr) = run_cli(
        &[
            "resolve",
            "--db",
            &db_str,
            "--uid",
            "session://codex/demo#user/m1",
        ],
        None,
    );
    assert_eq!(code, 0, "resolve stderr: {stderr}");
    let resolved: Value = serde_json::from_str(&resolve_out).unwrap();
    assert_eq!(resolved["status"].as_str(), Some("verified"));
    assert_eq!(resolved["hashVerified"].as_bool(), Some(true));
    assert_eq!(
        resolved["quote"].as_str(),
        Some("SQLite WAL busy timeout")
    );
    let saved_sha = resolved["contentSha256"].as_str().unwrap();

    let (code, reread_out, stderr) = run_cli(
        &[
            "resolve",
            "--db",
            &db_str,
            "--uid",
            "session://codex/demo#user/m1",
            "--sha256",
            saved_sha,
        ],
        None,
    );
    assert_eq!(code, 0, "reread stderr: {stderr}");
    let reread: Value = serde_json::from_str(&reread_out).unwrap();
    assert_eq!(reread["status"].as_str(), Some("verified"));
    assert_eq!(reread["hashVerified"].as_bool(), Some(true));

    // Verify horizon-session-import.md PascalCase JSON contract on `export`!
    let rollout_str = rollout_path.to_string_lossy().into_owned();
    let export_stdin = serde_json::to_vec(&vec![rollout_str]).unwrap();
    let (code, export_out, stderr) = run_cli(
        &["export", "--format", "codex"],
        Some(&export_stdin),
    );
    assert_eq!(code, 0, "export stderr: {stderr}");
    let exported: Value = serde_json::from_str(&export_out).unwrap();
    let sess0 = &exported[0];
    assert_eq!(sess0["SessionUID"].as_str(), Some("codex:demo"));
    assert!(sess0["Refs"].is_null(), "expected null Refs, got {}", sess0["Refs"]);
    assert!(
        sess0["WithdrawnUIDs"].is_null(),
        "expected null WithdrawnUIDs, got {}",
        sess0["WithdrawnUIDs"]
    );
    let msg0 = &sess0["Messages"][0];
    assert_eq!(
        msg0["MessageUID"].as_str(),
        Some("session://codex/demo#user/m1")
    );
    assert_eq!(msg0["Role"].as_str(), Some("user"));
    assert_eq!(
        msg0["DialogueText"].as_str(),
        Some("SQLite WAL busy timeout")
    );
    assert_eq!(msg0["Ordinal"].as_i64(), Some(1));
    assert_eq!(
        msg0["CreatedAt"].as_str(),
        Some("2026-12-04T10:01:05Z")
    );

    // Verify `query --serve-stdio` warm cacheHit and DELETE rejection
    let stdio_input = format!(
        "{}\n{}\n{}\n",
        json!({"id": "q1", "cwd": "/sample/project", "sql": "SELECT COUNT(*) AS n FROM messages"}),
        json!({"id": "q2", "cwd": "/sample/project", "sql": "SELECT message_uid FROM messages"}),
        json!({"id": "q3", "cwd": "/sample/project", "sql": "DELETE FROM messages"}),
    );
    let (code, stdio_out, stderr) = run_cli(
        &["query", "--serve-stdio", "--db", &db_str],
        Some(stdio_input.as_bytes()),
    );
    assert_eq!(code, 0, "serve-stdio stderr: {stderr}");
    let lines: Vec<&str> = stdio_out.trim().lines().collect();
    assert_eq!(lines.len(), 3);
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    let r3: Value = serde_json::from_str(lines[2]).unwrap();
    assert!(r1["error"].is_null());
    assert_eq!(r2["result"]["cacheHit"].as_bool(), Some(true));
    assert!(!r3["error"].as_str().unwrap_or("").is_empty());

    // Verify `stores`, `status`, `archive`
    let docs_dir = sample.join("wiki");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::write(docs_dir.join("note.md"), "# Note\nHello from markdown.\n").unwrap();
    let upsert_body = serde_json::to_vec(&json!({
        "storeId": "wiki-1",
        "kind": "markdown_dir",
        "uri": docs_dir.to_string_lossy(),
        "enabled": true
    }))
    .unwrap();
    let (code, upsert_out, stderr) = run_cli(
        &["stores", "--db", &db_str, "--action", "upsert"],
        Some(&upsert_body),
    );
    assert_eq!(code, 0, "stores upsert stderr: {stderr}");
    let upserted: Value = serde_json::from_str(&upsert_out).unwrap();
    assert_eq!(upserted["storeId"].as_str(), Some("wiki-1"));

    let (code, list_out, _) = run_cli(&["stores", "--db", &db_str, "--action", "list"], None);
    assert_eq!(code, 0);
    let listed: Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(listed["stores"].as_array().unwrap().len(), 1);

    let (code, status_out, _) = run_cli(
        &["status", "--db", &db_str, "--repair", "--formats", "--home", &home_str],
        None,
    );
    assert_eq!(code, 0);
    let st_json: Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(st_json["messages"].as_i64(), Some(2));
    assert_eq!(st_json["repaired"].as_bool(), Some(true));

    let _ = fs::remove_dir_all(&sample);
}

#[test]
fn test_cli_export_dsh_snapshot_round_trip_and_ingest() {
    let dir = temp_test_dir("dsh-export");
    let path = dir.join("session.v4.jsonl.zstd");
    let db = dir.join("hub.db").to_string_lossy().into_owned();

    let write_dsh = |fact: &str| {
        let lines = [
            r#"{"type":"session","version":4,"id":"paper","cwd":"/work"}"#.to_string(),
            r#"{"type":"turn/start","seq":0,"data":{"turn":1}}"#.to_string(),
            format!(
                r#"{{"type":"user/message","seq":1,"data":{{"id":"{fact}","role":"user","source":{{"kind":"user"}},"content":"{fact}"}}}}"#
            ),
            r#"{"type":"user/message","seq":2,"data":{"role":"user","source":{"kind":"memory-hook"},"content":"hidden memory"}}"#.to_string(),
            r#"{"type":"assistant/message","seq":3,"data":{"message":{"id":"a1","role":"assistant","source":{"kind":"model"},"content":"done"}}}"#.to_string(),
            r#"{"type":"turn/end","seq":4,"data":{"turn":1}}"#.to_string(),
            r#"{"type":"turn/start","seq":5,"data":{"turn":2}}"#.to_string(),
            r#"{"type":"user/message","seq":6,"data":{"role":"user","source":{"kind":"user"},"content":"uncommitted"}}"#.to_string(),
        ];
        let mut buf =
            zstd::stream::encode_all(format!("{}\n", lines[..2].join("\n")).as_bytes(), 3).unwrap();
        let part2 =
            zstd::stream::encode_all(format!("{}\n", lines[2..].join("\n")).as_bytes(), 3).unwrap();
        buf.extend_from_slice(&part2);
        fs::write(&path, buf).unwrap();
    };

    write_dsh("morning");
    fs::write(dir.join("session.v3.jsonl"), "not selected").unwrap();
    fs::write(dir.join("unrelated.jsonl"), "private").unwrap();

    let path_str = path.to_string_lossy().into_owned();
    let dir_str = dir.to_string_lossy().into_owned();

    let req1 = json!({
        "sources": [{"agent": "deepseek-harness", "roots": [dir_str]}]
    });
    let (code, ch_out, stderr) = run_cli(
        &["export", "--changes"],
        Some(serde_json::to_vec(&req1).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "export --changes stderr: {stderr}");
    let changed: Value = serde_json::from_str(&ch_out).unwrap();
    assert_eq!(changed["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(
        changed["snapshots"][0]["Messages"].as_array().unwrap().len(),
        2
    );

    let req2 = json!({
        "sources": [{"agent": "deepseek-harness", "roots": [dir_str]}],
        "checkpoints": changed["checkpoints"]
    });
    let (code, quiet_out, _) = run_cli(
        &["export", "--changes"],
        Some(serde_json::to_vec(&req2).unwrap().as_slice()),
    );
    assert_eq!(code, 0);
    let quiet: Value = serde_json::from_str(&quiet_out).unwrap();
    assert!(quiet["snapshots"].is_null());
    assert!(quiet["appends"].is_null());

    let (code, exp_out, stderr) = run_cli(
        &["export", "--format", "deepseek-harness"],
        Some(serde_json::to_vec(&vec![&path_str]).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "export dsh stderr: {stderr}");
    let sessions: Value = serde_json::from_str(&exp_out).unwrap();
    assert_eq!(sessions[0]["Messages"][0]["LocatorKind"].as_str(), Some("zst_line"));
    assert_eq!(sessions[0]["Messages"][0]["DialogueText"].as_str(), Some("morning"));

    let ingest_batch = json!({
        "deviceId": "east",
        "storeId": "device",
        "sessions": sessions,
        "fullSessionScan": true
    });
    let (code, ing_out, stderr) = run_cli(
        &["ingest", "--db", &db],
        Some(serde_json::to_vec(&ingest_batch).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "ingest stderr: {stderr}");
    let ing_res: Value = serde_json::from_str(&ing_out).unwrap();
    assert_eq!(ing_res["messagesWritten"].as_i64(), Some(2));

    // Idempotent repeat ingest of "morning"
    let (code, ing_same_out, stderr) = run_cli(
        &["ingest", "--db", &db],
        Some(serde_json::to_vec(&ingest_batch).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "ingest repeat stderr: {stderr}");
    let ing_same: Value = serde_json::from_str(&ing_same_out).unwrap();
    assert_eq!(ing_same["messagesWritten"].as_i64(), Some(0));
    assert_eq!(
        ing_same
            .get("messagesRemoved")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        0
    );

    // Second rewrite "evening" -> export --changes + export + ingest (MessagesRemoved == 1, MessagesWritten == 1)
    write_dsh("evening");
    let (code, upd_out, stderr) = run_cli(
        &["export", "--changes"],
        Some(serde_json::to_vec(&req2).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "export --changes evening stderr: {stderr}");
    let updated: Value = serde_json::from_str(&upd_out).unwrap();
    assert_eq!(
        updated.get("failed").and_then(Value::as_i64).unwrap_or(0),
        0
    );
    assert_eq!(updated["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(
        updated["snapshots"][0]["Messages"][0]["DialogueText"].as_str(),
        Some("evening")
    );

    let (code, exp_eve_out, stderr) = run_cli(
        &["export", "--format", "deepseek-harness"],
        Some(serde_json::to_vec(&vec![&path_str]).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "export evening stderr: {stderr}");
    let eve_sessions: Value = serde_json::from_str(&exp_eve_out).unwrap();
    let eve_batch = json!({
        "deviceId": "east",
        "storeId": "device",
        "sessions": eve_sessions,
        "fullSessionScan": true
    });
    let (code, ing_eve_out, stderr) = run_cli(
        &["ingest", "--db", &db],
        Some(serde_json::to_vec(&eve_batch).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "ingest evening stderr: {stderr}");
    let ing_eve: Value = serde_json::from_str(&ing_eve_out).unwrap();
    assert_eq!(ing_eve["messagesRemoved"].as_i64(), Some(1));
    assert_eq!(ing_eve["messagesWritten"].as_i64(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_serve_stdio_concurrent_open_pipe_and_audit_part_a_regressions() {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let dir = temp_test_dir("stdio-concurrent-audit");
    // Ensure a brand-new nested DB parent dir is created with 0o700 on Unix
    let db_parent = dir.join("private_db_dir");
    let db = db_parent.join("index.db").to_string_lossy().into_owned();

    // Bare relative doc.Path ("README.md") + negative itemCount (-3) + negative headingLevel (-2) & ordinal (-1)
    let ingest_payload = json!({
        "deviceId": null,
        "storeId": null,
        "stores": [{
            "storeId": "neg-store",
            "kind": "mcp_ro",
            "name": null,
            "uri": "http://127.0.0.1:9999/mcp",
            "enabled": true,
            "itemCount": -3
        }],
        "sessions": [{
            "SessionUID": "codex:audit-1",
            "Agent": "codex",
            "NativeSessionID": "audit-1",
            "CWD": "/work/audit",
            "Messages": [{
                "MessageUID": "session://codex/audit-1#user/m1",
                "NativeMsgID": "m1",
                "Role": "user",
                "CreatedAt": "2026-12-01T10:00:00Z",
                "DialogueText": "SQLite concurrent stdio open pipe check",
                "Ordinal": 1
            }]
        }],
        "documents": [{
            "path": "README.md",
            "sections": [{
                "ordinal": -1,
                "headingPath": "Intro",
                "headingLevel": -2,
                "startLine": 1,
                "endLine": 2,
                "contentText": "Relative README content"
            }]
        }]
    });
    let (code, ing_out, stderr) = run_cli(
        &["ingest", "--db", &db],
        Some(serde_json::to_vec(&ingest_payload).unwrap().as_slice()),
    );
    assert_eq!(code, 0, "ingest stderr: {stderr}");
    let ing_ack: Value = serde_json::from_str(&ing_out).unwrap();
    let want_dot_cwd = indexdb::canonical_cwd(".");
    assert!(
        ing_ack["touchedCwds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(want_dot_cwd.as_str())),
        "expected canonical_cwd('.') in touchedCwds: {ing_ack}"
    );

    // Negative itemCount (-3) preserved in `stores --action list` and negative headingLevel (-2) in SQLite
    let (code, stores_out, stderr) = run_cli(&["stores", "--db", &db, "--action", "list"], None);
    assert_eq!(code, 0, "stores list stderr: {stderr}");
    let stores_val: Value = serde_json::from_str(&stores_out).unwrap();
    let neg_store = stores_val["stores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["storeId"].as_str() == Some("neg-store"))
        .expect("neg-store present");
    assert_eq!(neg_store["itemCount"].as_i64(), Some(-3));

    let (code, q_sec_out, stderr) = run_cli(
        &[
            "query",
            "--db",
            &db,
            "--scope",
            "all",
            "--max-rows",
            "-5",
            "--sql",
            "SELECT heading_level FROM doc_sections",
        ],
        None,
    );
    assert_eq!(code, 0, "query doc_sections stderr: {stderr}");
    let q_sec: Value = serde_json::from_str(&q_sec_out).unwrap();
    assert_eq!(q_sec["rows"][0]["heading_level"].as_i64(), Some(-2));

    // Search with `--cwd /` returns `"columns": null, "rows": null`
    let (code, s_root_out, stderr) = run_cli(
        &["search", "--db", &db, "--cwd", "/", "--query", "SQLite"],
        None,
    );
    assert_eq!(code, 0, "search --cwd / stderr: {stderr}");
    let s_root: Value = serde_json::from_str(&s_root_out).unwrap();
    assert!(s_root["columns"].is_null(), "got {s_root}");
    assert!(s_root["rows"].is_null(), "got {s_root}");

    // Cold archive creates 0o700 dir and 0o600 .jsonl.zst file on Unix
    let arch_dir = dir.join("private_cold_arch");
    let (code, arch_out, stderr) = run_cli(
        &[
            "archive",
            "--db",
            &db,
            "--before",
            "2026-12-10T00:00:00Z",
            "--archive-dir",
            &arch_dir.to_string_lossy(),
        ],
        None,
    );
    assert_eq!(code, 0, "archive stderr: {stderr}");
    let arch_val: Value = serde_json::from_str(&arch_out).unwrap();
    assert_eq!(arch_val["archivedCount"].as_i64(), Some(1));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_dir_mode = fs::metadata(&db_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_dir_mode, 0o700, "db parent mode {db_dir_mode:o}");
        let arch_dir_mode = fs::metadata(&arch_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(arch_dir_mode, 0o700, "archive dir mode {arch_dir_mode:o}");
        let arch_file = arch_val["archivePath"].as_str().unwrap();
        let arch_file_mode = fs::metadata(arch_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(arch_file_mode, 0o600, "archive file mode {arch_file_mode:o}");
    }

    // Unmigrated V2 read-only DB: `resolve` returns status="missing" (exit 0) and `search --mode docs` returns null columns/rows
    let v2_db_path = dir.join("legacy_v2.db");
    {
        let conn = rusqlite::Connection::open(&v2_db_path).unwrap();
        conn.execute_batch(indexdb::schema::DDL_SCHEMA_V2).unwrap();
        conn.execute_batch(
            "ALTER TABLE idx_sessions ADD COLUMN device_id TEXT NOT NULL DEFAULT 'local';
             ALTER TABLE idx_sessions ADD COLUMN store_id TEXT NOT NULL DEFAULT 'local';",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO idx_meta (key, value, updated_at) VALUES ('index_generation', 'gen-v2', '2026-12-01T00:00:00Z'), ('global_index_seq', '0', '2026-12-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }
    let v2_str = v2_db_path.to_string_lossy().into_owned();
    for uid in ["docsec:missing:1:abcd1234", "session://codex/none#user/1"] {
        let (code, res_v2_out, stderr) =
            run_cli(&["resolve", "--db", &v2_str, "--uid", uid], None);
        assert_eq!(code, 0, "v2 resolve {uid} stderr: {stderr}");
        let res_v2: Value = serde_json::from_str(&res_v2_out).unwrap();
        assert_eq!(res_v2["status"].as_str(), Some("missing"));
        assert_eq!(res_v2["hashVerified"].as_bool(), Some(false));
    }
    let (code, v2_docs_out, stderr) = run_cli(
        &[
            "search",
            "--db",
            &v2_str,
            "--scope",
            "all",
            "--mode",
            "docs",
            "--query",
            "anything",
        ],
        None,
    );
    assert_eq!(code, 0, "v2 docs search stderr: {stderr}");
    let v2_docs: Value = serde_json::from_str(&v2_docs_out).unwrap();
    assert!(v2_docs["columns"].is_null(), "got {v2_docs}");
    assert!(v2_docs["rows"].is_null(), "got {v2_docs}");

    // Live bidirectional open-pipe test for `mnemon-index query --serve-stdio --concurrent`
    let mut child = Command::new(bin_path())
        .args(["query", "--serve-stdio", "--concurrent", "--db", &db])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve-stdio --concurrent");
    let mut child_in = child.stdin.take().unwrap();
    let child_out = child.stdout.take().unwrap();
    let (line_tx, line_rx) = mpsc::channel::<String>();
    let reader_thread = thread::spawn(move || {
        let reader = BufReader::new(child_out);
        for l in reader.lines().map_while(Result::ok) {
            if line_tx.send(l).is_err() {
                break;
            }
        }
    });

    // Send 1 single request with explicit `null` fields while keeping stdin OPEN — must respond immediately!
    writeln!(
        child_in,
        r#"{{"id":"open-1","cwd":null,"sessions":null,"scope":"all","sql":"SELECT 1 AS ok","maxRows":null,"timeoutMs":null}}"#
    )
    .unwrap();
    child_in.flush().unwrap();
    let resp1_line = line_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("serve-stdio --concurrent deadlocked on 1st request with open stdin!");
    let resp1: Value = serde_json::from_str(&resp1_line).unwrap();
    assert_eq!(resp1["id"].as_str(), Some("open-1"));
    assert_eq!(resp1["result"]["rows"][0]["ok"].as_i64(), Some(1));

    // Send negative limit/maxRows request while stdin is still open
    writeln!(
        child_in,
        r#"{{"id":"open-2","scope":"all","op":"search","maxRows":-10,"search":{{"query":"SQLite","limit":-5}}}}"#
    )
    .unwrap();
    child_in.flush().unwrap();
    let resp2_line = line_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("serve-stdio --concurrent deadlocked on 2nd request!");
    let resp2: Value = serde_json::from_str(&resp2_line).unwrap();
    assert_eq!(resp2["id"].as_str(), Some("open-2"));
    assert_eq!(resp2["result"]["rowCount"].as_i64(), Some(1));

    // Send invalid JSON line while stdin is still open — must emit error immediately!
    writeln!(child_in, "{{not-valid-json").unwrap();
    child_in.flush().unwrap();
    let resp3_line = line_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("serve-stdio --concurrent deadlocked on invalid json!");
    let resp3: Value = serde_json::from_str(&resp3_line).unwrap();
    assert!(resp3["error"]
        .as_str()
        .unwrap_or("")
        .contains("invalid request json"));

    drop(child_in);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = reader_thread.join();

    let _ = fs::remove_dir_all(&dir);
}
