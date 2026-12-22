use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use indexdb::schema::{extract_cjk_bigrams, random_hex};
use indexdb::{
    export_changes, sync_store, CancelToken, ExportRequest, FileBatch, FileCheckpoint, Guard,
    IngestBatch, MessageInput, QueryRequest, ResolveRequest, Scope, SearchRequest, SessionInput,
    SourceRoot, Store, SyncOptions,
};
use serde_json::json;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("mnemon-perf-scale-{prefix}-{}", random_hex(6)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_han_ref(c: char) -> bool {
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

fn naive_cjk_bigrams_reference(s: &str) -> String {
    if s.len() < 6 || !s.bytes().any(|b| b >= 0x80) {
        return String::new();
    }
    let mut out = String::new();
    let mut seen = HashSet::new();
    let mut prev = '\0';
    for r in s.chars() {
        if is_han_ref(r) {
            if prev != '\0' {
                let key = ((prev as u64) << 32) | (r as u64);
                if seen.insert(key) {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push(prev);
                    out.push(r);
                }
            }
            prev = r;
        } else {
            prev = '\0';
        }
    }
    out
}

fn write_codex_jsonl(path: &Path, sess_id: &str, cwd: &str, num_msgs: usize, seed_offset: usize) {
    let mut buf = String::with_capacity(num_msgs * 260);
    buf.push_str(
        &json!({
            "type": "session_meta",
            "timestamp": "2026-12-01T10:00:00Z",
            "payload": { "id": sess_id, "cwd": cwd, "git": { "branch": "main" } }
        })
        .to_string(),
    );
    buf.push('\n');
    let turns = (num_msgs / 2).max(1);
    for t in 0..turns {
        let idx = seed_offset + t;
        let ts_u = format!("2026-12-01T10:{:02}:{:02}Z", (t / 60) % 60, t % 60);
        let ts_a = format!("2026-12-01T11:{:02}:{:02}Z", (t / 60) % 60, t % 60);
        let rare = if idx % 19 == 0 {
            format!("NEEDLE_KW_{idx}")
        } else {
            "common_engine_tok".to_string()
        };
        let cjk = if idx % 29 == 0 {
            "鲲鹏增量索引"
        } else {
            "分布式向量与倒排检索数据库内核"
        };
        let pii = if idx % 37 == 0 {
            " ops@example.com "
        } else {
            " "
        };
        let u_text = if idx % 53 == 0 {
            "DUPLICATE_PROMPT_SHARED_ACROSS_SESSIONS_FOR_DEDUP_CHECK_1234567890".to_string()
        } else {
            format!(
                "Turn {idx} {rare} {cjk}{pii}VistaIdent_{} SQLite WAL check.",
                idx % 40
            )
        };
        let a_text = format!(
            "Reply {idx} for {sess_id}: {rare} 双核验证通过，延迟稳定。"
        );
        buf.push_str(
            &json!({
                "type": "response_item",
                "timestamp": ts_u,
                "payload": {
                    "type": "message",
                    "role": "user",
                    "id": format!("u{t}"),
                    "content": [{ "type": "input_text", "text": u_text }]
                }
            })
            .to_string(),
        );
        buf.push('\n');
        buf.push_str(
            &json!({
                "type": "response_item",
                "timestamp": ts_a,
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "id": format!("a{t}"),
                    "content": [{ "type": "output_text", "text": a_text }]
                }
            })
            .to_string(),
        );
        buf.push('\n');
    }
    fs::write(path, buf).unwrap();
}

#[test]
fn test_extract_cjk_bigrams_stack_and_heap_spill_parity() {
    let mut long_bmp = String::new();
    for code in 0x4E00u32..0x4EC0u32 {
        long_bmp.push(char::from_u32(code).unwrap());
    }
    // Repeat to verify deduplication after spilling past 64 stack entries.
    let repeated_bmp = format!("{long_bmp} gap {long_bmp}");
    // Include CJK Unified Ideographs Extension B (non-BMP > 0xFFFF).
    let ext_b = "测试\u{20000}\u{20001}\u{20002}架构\u{20000}\u{20001}复验";

    for sample in [
        "",
        "short",
        "pure ascii text without any han characters at all",
        "单字 a 单 b 字",
        "凤凰",
        "凤凰灰度方案与凤凰灰度复验",
        &long_bmp,
        &repeated_bmp,
        ext_b,
    ] {
        assert_eq!(
            extract_cjk_bigrams(sample),
            naive_cjk_bigrams_reference(sample),
            "bigram mismatch for sample len={}",
            sample.len()
        );
    }
}

#[test]
fn test_n_1_10_100_scoped_search_query_raw_and_lru_cache_parity() {
    for &n in &[1usize, 10, 100] {
        let tmp = TempDirGuard::new(&format!("guard-n{n}"));
        let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
        let ws_main = tmp.path().join("ws_main");
        let ws_other = tmp.path().join("ws_other");
        let ws_tiny = tmp.path().join("ws_tiny");
        let docs_dir = tmp.path().join("docs");
        for d in [&ws_main, &ws_other, &ws_tiny, &docs_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let ws_main_s = ws_main.to_string_lossy().into_owned();
        let ws_other_s = ws_other.to_string_lossy().into_owned();
        let ws_tiny_s = ws_tiny.to_string_lossy().into_owned();

        let store = Store::open(&db_path).unwrap();
        let total_msgs = n * 100;
        let msgs_per_sess = 20usize;
        let num_sess = total_msgs / msgs_per_sess;

        let mut batches = Vec::with_capacity(num_sess + 1);
        for s_idx in 0..num_sess {
            let cwd = if s_idx % 2 == 0 {
                &ws_main_s
            } else {
                &ws_other_s
            };
            let suid = format!("codex:s-{s_idx:04}");
            let mut msgs = Vec::with_capacity(msgs_per_sess);
            for m_idx in 0..msgs_per_sess {
                let g = s_idx * msgs_per_sess + m_idx;
                let role = if m_idx % 2 == 0 { "user" } else { "assistant" };
                let kw = if g % 25 == 0 {
                    format!("EXACT_TOK_{g}")
                } else {
                    "shared_tok".to_string()
                };
                let cjk = if g % 31 == 0 {
                    "鲲鹏灰度发布"
                } else {
                    "分布式数据库索引内核优化"
                };
                msgs.push(MessageInput {
                    message_uid: format!("session://codex/s-{s_idx:04}#{role}/m{m_idx}"),
                    ordinal: (m_idx + 1) as i32,
                    native_msg_id: format!("m{m_idx}"),
                    role: role.to_string(),
                    created_at: format!("2026-12-01T10:{:02}:{:02}Z", (g / 60) % 60, g % 60),
                    dialogue_text: format!(
                        "Msg {g} {kw} {cjk}双核 MixedId_{} SQLite FTS5",
                        g % 17
                    ),
                    locator_kind: "opaque".to_string(),
                    ..Default::default()
                });
            }
            batches.push(FileBatch {
                file: FileCheckpoint {
                    agent: "codex".to_string(),
                    path: format!("/virtual/n{n}/file-{s_idx:04}.jsonl"),
                    format_kind: "jsonl".to_string(),
                    inode: (1000 + s_idx) as i64,
                    size_bytes: 4096,
                    mtime_ns: (1_700_000_000 + s_idx) as i64,
                    parser_version: 3,
                    ..Default::default()
                },
                sessions: vec![SessionInput {
                    session_uid: suid,
                    agent: "codex".to_string(),
                    native_session_id: format!("s-{s_idx:04}"),
                    cwd: cwd.clone(),
                    messages: msgs,
                    ..Default::default()
                }],
                full_session_scan: true,
            });
        }

        // Add a small workspace (10 messages) to exercise small-scope CJK & temp FTS fast paths at n=100.
        let mut tiny_msgs = Vec::new();
        for m_idx in 0..10 {
            tiny_msgs.push(MessageInput {
                message_uid: format!("session://codex/s-tiny#user/t{m_idx}"),
                ordinal: (m_idx + 1) as i32,
                native_msg_id: format!("t{m_idx}"),
                role: "user".to_string(),
                created_at: format!("2026-12-02T00:00:{m_idx:02}Z"),
                dialogue_text: format!(
                    "Tiny workspace turn {m_idx} TINY_UNIQUE_{m_idx} 鲲鹏灰度发布 分布式数据库索引内核优化双核"
                ),
                locator_kind: "opaque".to_string(),
                ..Default::default()
            });
        }
        batches.push(FileBatch {
            file: FileCheckpoint {
                agent: "codex".to_string(),
                path: format!("/virtual/n{n}/tiny.jsonl"),
                format_kind: "jsonl".to_string(),
                inode: 999_999,
                size_bytes: 1024,
                mtime_ns: 1_700_999_999,
                parser_version: 3,
                ..Default::default()
            },
            sessions: vec![SessionInput {
                session_uid: "codex:s-tiny".to_string(),
                agent: "codex".to_string(),
                native_session_id: "s-tiny".to_string(),
                cwd: ws_tiny_s.clone(),
                messages: tiny_msgs,
                ..Default::default()
            }],
            full_session_scan: true,
        });

        for chunk in batches.chunks(64) {
            for b in chunk {
                store.commit_file_batch(b.clone()).unwrap();
            }
        }
        fs::write(
            docs_dir.join("spec.md"),
            "# Engine Design\n支持 DOC_SPEC_TOKEN 与鲲鹏灰度发布架构。\n",
        )
        .unwrap();
        store
            .sync_local_directory("docs-store", "local", &docs_dir.to_string_lossy(), &ws_main_s, None)
            .unwrap();

        let guard_cached = Guard::new(&db_path, "");
        let scope_main = Scope {
            cwd: ws_main_s.clone(),
            ..Default::default()
        };
        let scope_tiny = Scope {
            cwd: ws_tiny_s.clone(),
            ..Default::default()
        };

        // First SQL query on cold handle must report cache_hit == false; second must hit LRU cache.
        let sql_agg = "SELECT COUNT(*) AS cnt, MAX(index_seq) AS max_seq FROM messages";
        let q_cold = guard_cached
            .query(QueryRequest {
                sql: sql_agg.to_string(),
                scope: scope_main.clone(),
                ..Default::default()
            })
            .unwrap();
        assert!(!q_cold.cache_hit);
        let expected_main_msgs = ((num_sess + 1) / 2) * msgs_per_sess;
        assert_eq!(
            q_cold.rows.as_ref().unwrap()[0]["cnt"],
            json!(expected_main_msgs)
        );

        let q_warm = guard_cached
            .query(QueryRequest {
                sql: sql_agg.to_string(),
                scope: scope_main.clone(),
                ..Default::default()
            })
            .unwrap();
        assert!(q_warm.cache_hit);
        assert_eq!(q_cold.rows, q_warm.rows);

        // Non-deterministic SQL must never serve stale cached values.
        let r1 = guard_cached
            .query(QueryRequest {
                sql: "SELECT random() AS r".to_string(),
                scope: scope_main.clone(),
                ..Default::default()
            })
            .unwrap();
        let r2 = guard_cached
            .query(QueryRequest {
                sql: "SELECT random() AS r".to_string(),
                scope: scope_main.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_ne!(r1.rows, r2.rows);

        // Verify exact parity between fresh uncached Guard and warm cached Guard across all search shapes.
        for (q_str, mode, sc) in [
            ("EXACT_TOK_0", "log", &scope_main),
            ("SQLite FTS5", "log", &scope_main),
            ("双核", "log", &scope_main),
            ("鲲鹏灰度发布", "messages", &scope_main),
            ("分布式数据库索引内核优化", "log", &scope_main),
            ("MixedId_5 索引", "all", &scope_main),
            ("DOC_SPEC_TOKEN", "docs", &scope_main),
            ("双核", "log", &scope_tiny),
            ("鲲鹏灰度发布", "log", &scope_tiny),
            ("TINY_UNIQUE_3", "log", &scope_tiny),
        ] {
            let fresh_guard = Guard::new(&db_path, "");
            let cold_res = fresh_guard
                .search(SearchRequest {
                    query: q_str.to_string(),
                    scope: sc.clone(),
                    limit: 20,
                    mode: mode.to_string(),
                    ..Default::default()
                })
                .unwrap();
            fresh_guard.close().unwrap();

            let _ = guard_cached
                .search(SearchRequest {
                    query: q_str.to_string(),
                    scope: sc.clone(),
                    limit: 20,
                    mode: mode.to_string(),
                    ..Default::default()
                })
                .unwrap();
            let warm_res = guard_cached
                .search(SearchRequest {
                    query: q_str.to_string(),
                    scope: sc.clone(),
                    limit: 20,
                    mode: mode.to_string(),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                cold_res.rows, warm_res.rows,
                "search parity mismatch at n={n}, query={q_str}, mode={mode}"
            );
            assert_eq!(cold_res.truncated, warm_res.truncated);
            assert_eq!(cold_res.watermark, warm_res.watermark);
        }

        // Read-After-Write: ingesting 1 new turn must immediately invalidate cached search & SQL results
        // AND incrementally patch temp.messages_fts on small scope without missing the new turn.
        let _ = guard_cached
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS c FROM messages_fts".to_string(),
                scope: scope_tiny.clone(),
                ..Default::default()
            })
            .unwrap();

        store
            .commit_ingest(IngestBatch {
                device_id: "local".to_string(),
                store_id: "raw-test".to_string(),
                sessions: vec![SessionInput {
                    session_uid: "codex:s-tiny".to_string(),
                    agent: "codex".to_string(),
                    native_session_id: "s-tiny".to_string(),
                    cwd: ws_tiny_s.clone(),
                    messages: vec![MessageInput {
                        message_uid: "session://codex/s-tiny#user/raw_new".to_string(),
                        ordinal: 99,
                        native_msg_id: "raw_new".to_string(),
                        role: "user".to_string(),
                        created_at: "2026-12-03T00:00:00Z".to_string(),
                        dialogue_text: "Freshly ingested RAW_LIVE_TOKEN_777 实时可见性验证".to_string(),
                        locator_kind: "opaque".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        let raw_fts_cnt = guard_cached
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS c FROM messages_fts WHERE messages_fts MATCH 'RAW_LIVE_TOKEN_777'"
                    .to_string(),
                scope: scope_tiny.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(raw_fts_cnt.rows.unwrap()[0]["c"], json!(1));

        let raw_search = guard_cached
            .search(SearchRequest {
                query: "RAW_LIVE_TOKEN_777".to_string(),
                scope: scope_tiny.clone(),
                limit: 5,
                mode: "log".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(raw_search.row_count, 1);

        // Warm 1 iteration after commit_batch, then verify 50-request warm burst is 100% O(1) cache hits.
        let warm_s0 = guard_cached
            .search(SearchRequest {
                query: "分布式数据库索引内核优化".to_string(),
                scope: scope_main.clone(),
                limit: 20,
                mode: "log".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(warm_s0.row_count, 20);
        let warm_q0 = guard_cached
            .query(QueryRequest {
                sql: sql_agg.to_string(),
                scope: scope_main.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(warm_q0.row_count, 1);

        let t0 = Instant::now();
        for _ in 0..25 {
            let s = guard_cached
                .search(SearchRequest {
                    query: "分布式数据库索引内核优化".to_string(),
                    scope: scope_main.clone(),
                    limit: 20,
                    mode: "log".to_string(),
                ..Default::default()
                })
                .unwrap();
            assert_eq!(s.row_count, 20);
            assert!(s.cache_hit);
            let q = guard_cached
                .query(QueryRequest {
                    sql: sql_agg.to_string(),
                    scope: scope_main.clone(),
                    ..Default::default()
                })
                .unwrap();
            assert!(q.cache_hit);
        }
        let warm_budget = if cfg!(debug_assertions) {
            Duration::from_millis(2000)
        } else {
            Duration::from_millis(100)
        };
        assert!(
            t0.elapsed() < warm_budget,
            "warm O(1) 50-query burst took too long at n={n}: {:?}",
            t0.elapsed()
        );

        guard_cached.close().unwrap();
        store.close().unwrap();
    }
}

#[test]
fn test_parallel_batched_sync_and_export_changes_exact_parity() {
    let tmp = TempDirGuard::new("parallel-sync");
    let codex_dir = tmp.path().join("codex");
    let docs_dir = tmp.path().join("docs");
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    for d in [&codex_dir, &docs_dir, &ws_a, &ws_b] {
        fs::create_dir_all(d).unwrap();
    }
    let ws_a_s = ws_a.to_string_lossy().into_owned();
    let ws_b_s = ws_b.to_string_lossy().into_owned();

    let mut codex_paths = Vec::new();
    for i in 0..72usize {
        let p = codex_dir.join(format!("rollout-2026-12-01T10-00-{i:04}.jsonl"));
        let cwd = if i % 2 == 0 { &ws_a_s } else { &ws_b_s };
        write_codex_jsonl(&p, &format!("ps-{i:04}"), cwd, 16, i * 16);
        codex_paths.push(p.to_string_lossy().into_owned());
    }
    for d_i in 0..20usize {
        fs::write(
            docs_dir.join(format!("note-{d_i:03}.md")),
            format!(
                "---\ntitle: Parallel Doc {d_i}\n---\n# Section A\nDoc {d_i} content PAR_DOC_{d_i}.\n\n## Section B\n并行文档扫描一致性测试 {d_i}。\n"
            ),
        )
        .unwrap();
    }

    let db_path = tmp.path().join("parallel.db").to_string_lossy().into_owned();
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
                    agent: "markdown".to_string(),
                    roots: vec![docs_dir.to_string_lossy().into_owned()],
                },
            ],
            cancel: CancelToken::new(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ev.files_scanned, 72);
    assert_eq!(ev.sessions_updated, 72);
    assert_eq!(ev.messages_written, 72 * 16);
    assert_eq!(ev.docs_written, 20);
    assert_eq!(ev.errors, 0);

    // Warm sync must skip all 72 unchanged files via O(1) stat checkpoint match.
    let warm_ev = sync_store(
        &store,
        SyncOptions {
            sources: vec![
                SourceRoot {
                    agent: "codex".to_string(),
                    roots: vec![codex_dir.to_string_lossy().into_owned()],
                },
                SourceRoot {
                    agent: "markdown".to_string(),
                    roots: vec![docs_dir.to_string_lossy().into_owned()],
                },
            ],
            cancel: CancelToken::new(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(warm_ev.files_scanned, 0);
    assert_eq!(warm_ev.files_skipped, 72);
    assert_eq!(warm_ev.docs_written, 0);

    // Verify duplicate turn marking worked identically across 64-file batched commits:
    // within each workspace, at most 1 copy of DUPLICATE_PROMPT_SHARED... remains turn_kind='human'.
    let dup_human_per_ws: Vec<(String, i64)> = store
        .with_conn(|conn| {
            let mut st = conn.prepare(
                "SELECT s.cwd, COUNT(*) FROM idx_messages m JOIN idx_sessions s ON s.session_uid=m.session_uid WHERE m.dialogue_text LIKE 'DUPLICATE_PROMPT_SHARED%' AND m.turn_kind='human' GROUP BY s.cwd",
            )?;
            let rows = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    for (_, human_cnt) in &dup_human_per_ws {
        assert_eq!(*human_cnt, 1, "expected exactly 1 visible representative per workspace");
    }

    // Verify export_changes early-stop (>= 50 sessions) + checkpoint continuation covers all 72 sessions deterministically.
    let _ = codex_paths;
    let export_sources = vec![SourceRoot {
        agent: "codex".to_string(),
        roots: vec![codex_dir.to_string_lossy().into_owned()],
    }];
    let ch1 = export_changes(
        &CancelToken::new(),
        &ExportRequest {
            sources: export_sources.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ch1.snapshots.len() + ch1.appends.len(), 50);
    let mut acc_cps = ch1.checkpoints;
    let ch2 = export_changes(
        &CancelToken::new(),
        &ExportRequest {
            sources: export_sources.clone(),
            checkpoints: acc_cps.clone(),
        },
    )
    .unwrap();
    assert_eq!(ch2.snapshots.len() + ch2.appends.len(), 22);
    acc_cps.extend(ch2.checkpoints);
    let ch3 = export_changes(
        &CancelToken::new(),
        &ExportRequest {
            sources: export_sources,
            checkpoints: acc_cps,
        },
    )
    .unwrap();
    assert!(ch3.snapshots.is_empty() && ch3.appends.is_empty());

    store.close().unwrap();
}

#[test]
fn test_resolve_o1_byte_seek_and_large_markdown_line_offset_parity() {
    let tmp = TempDirGuard::new("resolve-o1");
    let codex_dir = tmp.path().join("codex");
    let docs_dir = tmp.path().join("docs");
    let ws = tmp.path().join("ws");
    for d in [&codex_dir, &docs_dir, &ws] {
        fs::create_dir_all(d).unwrap();
    }
    let ws_s = ws.to_string_lossy().into_owned();

    let big_jsonl = codex_dir.join("rollout-2026-12-05T10-00-0001.jsonl");
    write_codex_jsonl(&big_jsonl, "big-resolve", &ws_s, 4000, 0);

    let big_md = docs_dir.join("handbook.md");
    let mut md_text = String::with_capacity(200 * 180);
    for sec_i in 0..200usize {
        md_text.push_str(&format!(
            "## Chapter {sec_i}\nLine A of chapter {sec_i} with UTF-8 鲲鹏 citation.\nLine B of chapter {sec_i}.\nLine C of chapter {sec_i}.\n\n"
        ));
    }
    fs::write(&big_md, &md_text).unwrap();

    let db_path = tmp.path().join("resolve.db").to_string_lossy().into_owned();
    let store = Store::open(&db_path).unwrap();
    sync_store(
        &store,
        SyncOptions {
            sources: vec![
                SourceRoot {
                    agent: "codex".to_string(),
                    roots: vec![codex_dir.to_string_lossy().into_owned()],
                },
                SourceRoot {
                    agent: "markdown".to_string(),
                    roots: vec![docs_dir.to_string_lossy().into_owned()],
                },
            ],
            cancel: CancelToken::new(),
            ..Default::default()
        },
    )
    .unwrap();

    // Tail JSONL message with non-masked content: raw_source_line populated & status == verified.
    // Choose turn t=1990 (1990 % 37 != 0 -> not PII masked).
    let tail_uid = "session://codex/big-resolve#user/u1990";
    let r_ok = store
        .resolve(&ResolveRequest {
            message_uid: tail_uid.to_string(),
            context_lines: 2,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_ok.status, "verified");
    assert!(r_ok.hash_verified);
    assert!(!r_ok.raw_source_line.is_empty());
    assert_eq!(r_ok.context_before.len(), 2);
    assert_eq!(r_ok.context_after.len(), 2);

    // Wrong expected_sha256 -> status == modified.
    let r_bad_sha = store
        .resolve(&ResolveRequest {
            message_uid: tail_uid.to_string(),
            expected_sha256: "00000000000000000000000000000000".to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_bad_sha.status, "modified");
    assert!(!r_bad_sha.hash_verified);

    // PII-masked turn (t=37 -> contains ops@example.com) must verify quote AND suppress raw_source_line.
    let masked_uid = "session://codex/big-resolve#user/u37";
    let r_masked = store
        .resolve(&ResolveRequest {
            message_uid: masked_uid.to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_masked.status, "verified");
    assert!(
        r_masked.raw_source_line.is_empty(),
        "PII-masked line must never leak raw_source_line"
    );

    // Resolve tail Markdown section (Chapter 198) with neighbor context and UTF-8 safe byte sub-slice.
    let tail_sec_uid: String = store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT section_uid FROM idx_doc_sections WHERE heading_path LIKE '%Chapter 198%'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    let r_doc = store
        .resolve(&ResolveRequest {
            message_uid: tail_sec_uid.clone(),
            start_byte: 0,
            end_byte: 45,
            context_lines: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_doc.status, "verified");
    assert_eq!(r_doc.context_before.len(), 1);
    assert_eq!(r_doc.context_after.len(), 1);

    // O(1) latency check: 40 tail JSONL + tail Markdown resolves must complete in well under 50ms.
    let t0 = Instant::now();
    for _ in 0..20 {
        let a = store
            .resolve(&ResolveRequest {
                message_uid: tail_uid.to_string(),
                expected_sha256: r_ok.content_sha256.clone(),
                context_lines: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(a.status, "verified");
        let b = store
            .resolve(&ResolveRequest {
                message_uid: tail_sec_uid.clone(),
                expected_sha256: r_doc.content_sha256.clone(),
                context_lines: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(b.status, "verified");
    }
    let resolve_budget = if cfg!(debug_assertions) {
        Duration::from_millis(2000)
    } else {
        Duration::from_millis(80)
    };
    assert!(
        t0.elapsed() < resolve_budget,
        "40 O(1) tail resolves took too long: {:?}",
        t0.elapsed()
    );

    // Missing source file -> status == missing.
    fs::remove_file(&big_jsonl).unwrap();
    let r_missing = store
        .resolve(&ResolveRequest {
            message_uid: tail_uid.to_string(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_missing.status, "missing");

    store.close().unwrap();
}

#[test]
fn test_concurrent_pool_handles_never_thrash_result_cache_after_write() {
    let tmp = TempDirGuard::new("conc-cache");
    let db_path = tmp.path().join("index.db").to_string_lossy().into_owned();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let ws_s = ws.to_string_lossy().into_owned();

    let store = Store::open(&db_path).unwrap();
    store
        .commit_ingest(IngestBatch {
            device_id: "local".to_string(),
            store_id: "init".to_string(),
            sessions: vec![SessionInput {
                session_uid: "codex:s-1".to_string(),
                agent: "codex".to_string(),
                native_session_id: "s-1".to_string(),
                cwd: ws_s.clone(),
                messages: vec![MessageInput {
                    message_uid: "session://codex/s-1#user/m1".to_string(),
                    ordinal: 1,
                    native_msg_id: "m1".to_string(),
                    role: "user".to_string(),
                    created_at: "2026-12-01T10:00:00Z".to_string(),
                    dialogue_text: "Initial concurrent cache token CONC_TOK_ALPHA".to_string(),
                    locator_kind: "opaque".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();

    let guard = std::sync::Arc::new(Guard::new(&db_path, ""));
    let scope = Scope {
        cwd: ws_s.clone(),
        ..Default::default()
    };

    // Prime only 1 pooled RoHandle BEFORE the external WAL write (its SQLite data_version will advance to >=2).
    let q0 = guard
        .query(QueryRequest {
            sql: "SELECT COUNT(*) AS c FROM messages".to_string(),
            scope: scope.clone(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(q0.rows.unwrap()[0]["c"], json!(1));

    // Perform an external WAL write via Store.
    store
        .commit_ingest(IngestBatch {
            device_id: "local".to_string(),
            store_id: "init".to_string(),
            sessions: vec![SessionInput {
                session_uid: "codex:s-1".to_string(),
                agent: "codex".to_string(),
                native_session_id: "s-1".to_string(),
                cwd: ws_s.clone(),
                messages: vec![MessageInput {
                    message_uid: "session://codex/s-1#user/m2".to_string(),
                    ordinal: 2,
                    native_msg_id: "m2".to_string(),
                    role: "user".to_string(),
                    created_at: "2026-12-01T10:00:01Z".to_string(),
                    dialogue_text: "Second concurrent cache token CONC_TOK_BETA".to_string(),
                    locator_kind: "opaque".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();

    // Now force 4 concurrent threads to acquire 4 distinct RoHandles (1 pre-write dv>=2, 3 post-write dv=1).
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    std::thread::scope(|s| {
        for _ in 0..4 {
            let g = std::sync::Arc::clone(&guard);
            let b = std::sync::Arc::clone(&barrier);
            let sc = scope.clone();
            s.spawn(move || {
                b.wait();
                let r = g
                    .query(QueryRequest {
                        sql: "SELECT COUNT(*) AS c FROM messages".to_string(),
                        scope: sc.clone(),
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(r.rows.unwrap()[0]["c"], json!(2));
            });
        }
    });

    // Subsequent queries rotating across all 4 pooled RoHandles must agree on db_sig and hit cache 100% of the time.
    for _ in 0..24 {
        let qr = guard
            .query(QueryRequest {
                sql: "SELECT COUNT(*) AS c FROM messages".to_string(),
                scope: scope.clone(),
                ..Default::default()
            })
            .unwrap();
        assert!(qr.cache_hit, "expected 100% cache hit without db_sig thrashing");
        assert_eq!(qr.rows.unwrap()[0]["c"], json!(2));
    }

    guard.close().unwrap();
    store.close().unwrap();
}

#[test]
fn test_parallel_export_sessions_exact_order_and_content_parity() {
    let tmp = TempDirGuard::new("par-export");
    let codex_dir = tmp.path().join("codex");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let ws_s = ws.to_string_lossy().into_owned();

    let mut paths = Vec::new();
    for i in (0..40usize).rev() {
        let p = codex_dir.join(format!("rollout-2026-12-01T10-00-{i:04}.jsonl"));
        write_codex_jsonl(&p, &format!("exp-{i:04}"), &ws_s, 20, i * 20);
        paths.push(p.to_string_lossy().into_owned());
    }

    let par_res = indexdb::export_sessions("codex", &paths).unwrap();
    assert_eq!(par_res.len(), 40);

    // Directory-target parallel export must also produce the exact same sorted SessionInput list.
    let dir_res =
        indexdb::export_sessions("codex", &[codex_dir.to_string_lossy().into_owned()]).unwrap();
    assert_eq!(par_res, dir_res);

    // Compare against single-call sequential sessioninput::read_paths_with_options reference.
    let ref_opts = sessioninput::ReadOptions {
        final_replies_only: true,
        no_split: true,
        selected_rollouts: None,
        max_message_bytes: 0,
    };
    let ref_read = sessioninput::read_paths_with_options("codex", &paths, &ref_opts).unwrap();
    let par_uids: Vec<&str> = par_res.iter().map(|s| s.session_uid.as_str()).collect();
    let ref_uids: Vec<String> = ref_read
        .sessions
        .iter()
        .map(|s| format!("{}:{}", s.format, s.id))
        .collect();
    let ref_uid_refs: Vec<&str> = ref_uids.iter().map(String::as_str).collect();
    assert_eq!(par_uids, ref_uid_refs);

    // Also verify every session's content matches 1-file export bit-for-bit.
    let mut by_uid = std::collections::HashMap::new();
    for p in &paths {
        for s in indexdb::export_sessions("codex", std::slice::from_ref(p)).unwrap() {
            by_uid.insert(s.session_uid.clone(), s);
        }
    }
    let expected_res: Vec<SessionInput> = par_uids
        .iter()
        .map(|u| by_uid.remove(*u).unwrap())
        .collect();
    assert_eq!(par_res, expected_res);
}
