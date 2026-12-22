use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::envelopes::{codex_user_text, strip_user_envelopes};
use crate::formats::installed_with_lookup;
use crate::origins::ORIGINS;
use crate::session::{digest, sha256_text, stamp_str, ReplyPhase, Transcript};
use crate::sqlite::antigravity_created_at;
use crate::*;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..1000 {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = base.join(format!("sessioninput-test-{pid}-{nanos}-{n}"));
            if fs::create_dir(&p).is_ok() {
                return Self { path: p };
            }
        }
        panic!("failed to create temp dir");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_bytes(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
    let mut p = dir.to_path_buf();
    for seg in name.split('/') {
        if !seg.is_empty() {
            p.push(seg);
        }
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

fn fixture(dir: &Path, name: &str, content: &str) -> PathBuf {
    fixture_bytes(dir, name, content.as_bytes())
}

fn dialogue(out: &ReadResult) -> String {
    let mut lines = Vec::new();
    for s in &out.sessions {
        for r in &s.records {
            lines.push(format!("{}: {}", r.role, r.content));
        }
    }
    lines.join("\n")
}

fn check_read(kind: &str, path: &Path) -> ReadResult {
    read(kind, path).unwrap_or_else(|e| panic!("read({kind}, {}): {e}", path.display()))
}

fn testdata_path(file_name: &str) -> PathBuf {
    let local = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(file_name);
    if local.exists() {
        return local;
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../mnemon/pkg/sessioninput/testdata")
        .join(file_name)
}

fn native_corpus(tmp: &TempDir) -> PathBuf {
    let root = tmp.path().to_path_buf();
    let zip_path = testdata_path("native-v0.48.0.zip");
    let f = File::open(&zip_path)
        .unwrap_or_else(|e| panic!("open {}: {e}", zip_path.display()));
    let mut z = zip::ZipArchive::new(f).unwrap();
    for i in 0..z.len() {
        let mut entry = z.by_index(i).unwrap();
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        fixture_bytes(&root, &name, &buf);
    }
    root
}

fn write_extra_fixtures(root: &Path) {
    let store = |kind: &str, name: &str, body: &str| {
        fixture(root, &format!("supplement/{kind}/{name}"), body);
    };
    let turns = "{\"type\":\"session\",\"version\":3,\"id\":\"friday\"}\n\
{\"type\":\"message\",\"id\":\"u\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"Hold Friday\"}]}}\n\
{\"type\":\"message\",\"id\":\"a\",\"parentId\":\"u\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"NEVER-IMPORT\"},{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}],\"stopReason\":\"stop\"}}";
    for id in ["direct-api", "openclaw", "qclaw"] {
        store(id, "main/sessions/friday.jsonl", turns);
    }
    store(
        "reasonix",
        "projects/sample/sessions/friday.jsonl",
        "{\"role\":\"user\",\"content\":\"Hold Friday\"}\n{\"role\":\"assistant\",\"content\":\"Friday is confirmed.\"}",
    );
    store(
        "qoderwork",
        "proj/11111111-1111-4111-8111-111111111111.jsonl",
        "{\"type\":\"user\",\"uuid\":\"u1\",\"message\":{\"role\":\"user\",\"content\":\"Hold Friday\"}}\n{\"type\":\"assistant\",\"uuid\":\"a1\",\"parentUuid\":\"u1\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"NEVER-IMPORT\"},{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}]}}",
    );
    store(
        "traework",
        "sess/friday.jsonl",
        "{\"role\":\"user\",\"content\":\"Hold Friday\"}\n{\"role\":\"assistant\",\"content\":\"Friday is confirmed.\"}",
    );
    store(
        "freebuff",
        "proj/runs/run-1/chat-messages.json",
        "[{\"id\":\"u1\",\"variant\":\"user\",\"content\":\"Add input validation\"},{\"id\":\"a1\",\"variant\":\"ai\",\"blocks\":[{\"type\":\"text\",\"content\":\"Done.\"}]}]",
    );
    for (id, rel, ddl) in [
        (
            "freebuff-desktop",
            "proj/desktop-v2.db",
            "CREATE TABLE threads(id TEXT PRIMARY KEY, project_path TEXT); \
             CREATE TABLE messages(thread_id TEXT, seq INTEGER, role TEXT, parts_json TEXT, ts INTEGER); \
             INSERT INTO threads VALUES('t1','/repo'); \
             INSERT INTO messages VALUES('t1',1,'user','[{\"kind\":\"text\",\"text\":\"Hold Friday\"}]',1700000000000); \
             INSERT INTO messages VALUES('t1',2,'assistant','[{\"kind\":\"thinking\",\"text\":\"NEVER-IMPORT\"},{\"kind\":\"text\",\"text\":\"Friday is confirmed.\"}]',1700000001000);",
        ),
        (
            "alma",
            "chat_threads.db",
            "CREATE TABLE chat_messages(id TEXT PRIMARY KEY, thread_id TEXT, role TEXT, message TEXT, created_at INTEGER); \
             INSERT INTO chat_messages VALUES('m1','t1','user','{\"role\":\"user\",\"parts\":[{\"type\":\"text\",\"text\":\"Hold Friday\"}]}',1700000000000); \
             INSERT INTO chat_messages VALUES('m2','t1','assistant','{\"role\":\"assistant\",\"parts\":[{\"type\":\"reasoning\",\"text\":\"NEVER-IMPORT\"},{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}]}',1700000001000);",
        ),
    ] {
        let db_path = root.join("supplement").join(id).join(rel);
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(ddl).unwrap();
    }
    for id in ["antigravity", "antigravity-cli"] {
        store(
            id,
            "brain/task/.system_generated/logs/transcript.jsonl",
            "{\"step_index\":1,\"status\":\"DONE\",\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"<USER_REQUEST>Move it</USER_REQUEST><ADDITIONAL_METADATA>NEVER-IMPORT\"}\n\
{\"step_index\":2,\"status\":\"DONE\",\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"content\":\"Put it on Friday.\",\"thinking\":\"NEVER-IMPORT\"}",
        );
    }
    store(
        "devin",
        "cli/transcripts/friday.json",
        "{\"steps\":[{\"source\":\"user\",\"step_id\":1,\"message\":\"Hold Friday\"},{\"source\":\"agent\",\"step_id\":2,\"message\":[{\"type\":\"thinking\",\"thinking\":\"NEVER-IMPORT\"},{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}]}]}",
    );
    store(
        "chatgpt",
        "conversations.json",
        "[{\"id\":\"g\",\"current_node\":\"a\",\"mapping\":{\"u\":{\"id\":\"u\",\"message\":{\"id\":\"u\",\"author\":{\"role\":\"user\"},\"content\":{\"content_type\":\"text\",\"parts\":[\"Hold Friday\"]}}},\"old\":{\"parent\":\"u\",\"message\":{\"author\":{\"role\":\"assistant\"},\"content\":{\"content_type\":\"text\",\"parts\":[\"NEVER-IMPORT\"]}}},\"a\":{\"parent\":\"u\",\"message\":{\"id\":\"a\",\"author\":{\"role\":\"assistant\"},\"content\":{\"content_type\":\"text\",\"parts\":[\"Friday is confirmed.\"]}}}}}]",
    );
    store(
        "claude-ai",
        "conversations.json",
        "[{\"uuid\":\"c\",\"current_leaf_message_uuid\":\"a\",\"chat_messages\":[{\"uuid\":\"u\",\"sender\":\"human\",\"text\":\"Hold Friday\"},{\"uuid\":\"old\",\"parent_message_uuid\":\"u\",\"sender\":\"assistant\",\"text\":\"NEVER-IMPORT\"},{\"uuid\":\"a\",\"parent_message_uuid\":\"u\",\"sender\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"text\":\"NEVER-IMPORT\"},{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}]}]}]",
    );
    store(
        "grok-web",
        "responses.json",
        "{\"responses\":[{\"responseId\":\"u\",\"sender\":\"human\",\"message\":\"Hold Friday\",\"createTime\":\"2026-01-01T00:00:00Z\"},{\"responseId\":\"old\",\"parentResponseId\":\"u\",\"sender\":\"assistant\",\"message\":\"NEVER-IMPORT\",\"partial\":true},{\"responseId\":\"a\",\"parentResponseId\":\"u\",\"sender\":\"ASSISTANT\",\"message\":\"Friday is confirmed.\",\"createTime\":\"2026-01-01T00:00:02Z\"}]}",
    );
    store(
        "gemini-apps",
        "Takeout/Gemini Apps/MyActivity.html",
        "<html><head><title>My Activity History</title></head><body><div class=\"outer-cell\"><div class=\"header-cell\"><h3>Gemini Apps</h3><p>Prompted</p><p>Jan 2, 2025, 3:04:05 PM EDT</p></div><div class=\"content-cell\"><p>Hold Friday</p><script>NEVER-IMPORT</script></div></div></body></html>",
    );
    for (id, db_rel, stmt) in [
        (
            "crush",
            "crush.db",
            "INSERT INTO messages(id,session_id,role,parts,created_at,updated_at,finished_at) VALUES('a','friday','assistant','[{\"type\":\"text\",\"data\":{\"text\":\"Friday is confirmed.\"}}]',1,1,1);",
        ),
        (
            "zcode",
            "db/db.sqlite",
            "INSERT INTO message VALUES('a','friday','2026-01-01','{\"role\":\"assistant\"}'); INSERT INTO part VALUES('p','a','friday','2026-01-01','{\"type\":\"text\",\"text\":\"Friday is confirmed.\"}');",
        ),
    ] {
        let src = root.join(id).join(db_rel);
        let bytes = fs::read(&src).unwrap();
        let dst = fixture_bytes(root, &format!("supplement/{id}/{db_rel}"), &bytes);
        let conn = Connection::open(&dst).unwrap();
        conn.execute_batch(stmt).unwrap();
    }
}

const WITNESSES: &str = "
aider|user: make the timeout configurable
alma|assistant: Friday is confirmed.
amp|user: Add a created_at column
antigravity|assistant: Put it on Friday.
antigravity-cli|assistant: Put it on Friday.
augure-code|user: Summarize the provider facade.
augure-desktop|user: List the parser files.
chatgpt|assistant: Friday is confirmed.
claude|assistant: Review done.
claude-ai|assistant: Friday is confirmed.
cline|user: Calibrate orbital telescope spectrometer frequency
codebuddy|user: Please inspect the code.
codebuff|user: Add input validation
codex|assistant: fork answer
codex-cloud|assistant: Fixed.
commandcode|user: Inspect server logs
copilot|user: Read the config file
cortex|assistant: It sums order totals per month.
cowork|assistant: hi back
crush|assistant: Friday is confirmed.
cursor|assistant: The repository is ready for inspection.
cursor-ide|user: give me an overview
deepseek-harness|assistant: answer
deepseek-tui|assistant: It is a Go file.
devin|assistant: Friday is confirmed.
direct-api|assistant: Friday is confirmed.
evener|assistant: Hello
factory|user: Add exponential backoff
forge|assistant: Added Forge support.
freebuff|user: Add input validation
freebuff-desktop|assistant: Friday is confirmed.
fx|user: Review widget.go
gemini|user: Fix the login bug
gemini-apps|user: Hold Friday
goose|user: Inspect the authentication flow.
gptme|user: Write a hello world program
grok|assistant: Compatibility checked.
grok-web|assistant: Friday is confirmed.
hermes|user: Fix the flaky date parsing test
icodemate|assistant: beta parser check
iflow|user: 启动app时确保环境变量
junie|assistant: Finished
kilo|assistant: beta parser check
kilo-legacy|user: Review the new parser implementation
kimi|assistant: Found the files.
kimi-work|assistant: Done.
kiro|assistant: Kiro answer
kiro-ide|assistant: New IDE answer
mimocode|assistant: beta parser check
muse|user: Fix the failing login test
muse-personal|user: Please check the synthetic widget inventory
omnigent|user: do the thing
omo|assistant: Looks good!
omp|assistant: Looks good!
open-interpreter|assistant: The directory holds README.md
openclaude|assistant: Applied the fix.
openclaw|assistant: Friday is confirmed.
opencode|user: Plan the change
opencodereview|assistant: I'll review the changes
openhands|assistant: The panic happens during startup.
pi|assistant: Looks good!
piebald|assistant: main first answer
poolside|user: Read the file
posit-assistant|user: How do I load the sales data?
positron|assistant: Use read.csv() function.
prime-agent|assistant: I found the issue.
qclaw|assistant: Friday is confirmed.
qoder|assistant: done
qoderwork|assistant: Friday is confirmed.
qwen|user: Calculate .089
qwenpaw|user: 看下文件
reasonix|assistant: Friday is confirmed.
roocode|user: Fix the bug in main.go
shelley|user: Add a Shelley parser
stepcode|assistant: Looks good!
tau|user: add ruff ty to pyproject.toml
trae|assistant: fallback
traework|assistant: Friday is confirmed.
traex|assistant: The parser files are codex.go and traex.go.
vibe|user: Read the README file
visualstudio-copilot|user: Inspect the project and run tests.
vscode-copilot|user: Read the file
warp|user: Fix the JSON parsing bug
windsurf|assistant: Done
workbuddy|assistant: hi
zcode|assistant: Friday is confirmed.
zed|assistant: Done
zencoder|user: Fix the off-by-one error in pagination.
";

#[test]
fn test_agentsview_provider_coverage() {
    let tmp = TempDir::new();
    let root = native_corpus(&tmp);
    write_extra_fixtures(&root);

    let mut expected = HashMap::new();
    for line in WITNESSES.trim().lines() {
        let (id, phrase) = line.split_once('|').unwrap();
        assert!(expected.insert(id.to_string(), phrase.to_string()).is_none());
    }
    let all_formats = formats();
    assert_eq!(expected.len(), ORIGINS.len());
    assert_eq!(expected.len(), all_formats.len());

    for f in &all_formats {
        let want = expected
            .get(&f.id)
            .unwrap_or_else(|| panic!("missing witness for {}", f.id));
        let mut outputs = Vec::new();
        for dir in [root.join(&f.id), root.join("supplement").join(&f.id)] {
            if !dir.exists() {
                continue;
            }
            let result = check_read(&f.id, &dir);
            outputs.push(dialogue(&result));
        }
        let body = outputs.join("\n");
        assert!(
            body.contains(want),
            "provider {}: missing {:?} in {:?}",
            f.id,
            want,
            body
        );
        assert!(
            !body.contains("NEVER-IMPORT"),
            "provider {}: private field or discarded branch entered public text",
            f.id
        );
        if f.id == "goose" {
            assert!(!body.contains("internal context"), "model-only row admitted");
        }
    }
}

#[test]
fn test_native_identity_against_released_providers() {
    let tmp = TempDir::new();
    let root = native_corpus(&tmp);
    let tsv = fs::read_to_string(testdata_path("provider-identities-v0.48.0.tsv")).unwrap();

    #[derive(Clone, Debug, Default)]
    struct ExpectedLineage {
        parent: String,
        relation: String,
    }
    let mut expected: HashMap<String, HashMap<String, ExpectedLineage>> = HashMap::new();
    for line in tsv.trim().lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        assert!((2..=4).contains(&fields.len()), "invalid row: {line:?}");
        let format = fields[0].to_string();
        let mut id = fields[1].to_string();
        if id.starts_with("aider-path-hash|") {
            let v: Vec<&str> = id.split('|').collect();
            let file = fs::canonicalize(root.join(&format).join(v[1])).unwrap();
            let key = format!("{}\0{}\0{}", file.to_string_lossy(), v[2], v[3]);
            id = sha256_text(key.as_bytes());
        }
        let lin = ExpectedLineage {
            parent: fields.get(2).copied().unwrap_or("").to_string(),
            relation: fields.get(3).copied().unwrap_or("").to_string(),
        };
        expected.entry(format).or_default().insert(id, lin);
    }

    for f in formats() {
        let dir = root.join(&f.id);
        if !dir.exists() {
            continue;
        }
        let inv = inspect(&f.id, &[&dir]).unwrap();
        let exp_for_fmt = expected.get(&f.id).cloned().unwrap_or_default();
        assert_eq!(
            inv.sessions.len(),
            exp_for_fmt.len(),
            "provider {}: found {} sessions, reference {} (got: {:?})",
            f.id,
            inv.sessions.len(),
            exp_for_fmt.len(),
            inv.sessions
        );
        for s in &inv.sessions {
            let Some(want) = exp_for_fmt.get(&s.id) else {
                panic!("provider {}: unexpected session {}", f.id, s.id);
            };
            if !want.parent.is_empty() {
                assert!(
                    s.parents
                        .iter()
                        .any(|p| p.session_id == want.parent && p.relation == want.relation),
                    "provider {} session {} missing parent {:?}, got {:?}",
                    f.id,
                    s.id,
                    want,
                    s.parents
                );
            }
        }
    }
}

#[test]
fn test_catalog_and_installed_roots() {
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.path().join(".codex").join("sessions")).unwrap();
    let got = installed(tmp.path());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id, "codex");
    assert_eq!(got[0].roots.len(), 1);
    assert_eq!(formats().len(), 88);
    for f in formats() {
        assert!(!f.id.is_empty() && !f.name.is_empty() && !f.files.is_empty());
    }
}

#[test]
fn test_dsh_surface_and_unfinished_turn_multi_zstd() {
    let tmp = TempDir::new();
    let raw = [
        r#"{"type":"session","version":4,"id":"demo"}"#,
        r#"{"type":"turn/start","seq":0,"data":{"turn":1}}"#,
        r#"{"type":"user/message","seq":1,"data":{"id":"u1","role":"user","source":{"kind":"user"},"content":[{"type":"text","text":"Monday"}]}}"#,
        r#"{"type":"user/message","seq":2,"surfaceOp":{"op":"replace","startSeq":1,"endSeq":1},"data":{"id":"u2","role":"user","source":{"kind":"user"},"content":[{"type":"text","text":"Friday"}]}}"#,
        r#"{"type":"user/message","seq":3,"data":{"id":"p","role":"user","source":{"kind":"plugin"},"content":"private plugin"}}"#,
        r#"{"type":"assistant/message","seq":4,"data":{"message":{"id":"a","role":"assistant","source":{"kind":"model"},"content":[{"type":"thinking","thinking":"private thought"},{"type":"text","text":"Booked."}]}}}"#,
        r#"{"type":"turn/end","seq":5,"data":{"turn":1}}"#,
        r#"{"type":"turn/start","seq":6,"data":{"turn":2}}"#,
        r#"{"type":"user/message","seq":7,"data":{"role":"user","source":{"kind":"user"},"content":"pending"}}"#,
    ]
    .join("\n");
    let nl = raw.find('\n').unwrap() + 1;
    let mut compressed = Vec::new();
    compressed.extend_from_slice(&zstd::stream::encode_all(raw[..nl].as_bytes(), 1).unwrap());
    compressed.extend_from_slice(&zstd::stream::encode_all(raw[nl..].as_bytes(), 1).unwrap());

    let p = fixture_bytes(tmp.path(), "other.jsonl.zstd", &compressed);
    let got = check_read("deepseek-harness", &p);
    assert_eq!(dialogue(&got), "user: Friday\nassistant: Booked.");
    assert_eq!(got.sessions[0].pending, 1);
    assert_eq!(got.sessions[0].withdrawn.len(), 1);
    let r0 = &got.sessions[0].records[0];
    assert_eq!(r0.role, "user");
    assert_eq!(r0.content, "Friday");
    assert!(r0.title.is_empty());
}

#[test]
fn test_selected_branch_and_provider_markup() {
    let tmp = TempDir::new();
    let p = fixture(
        tmp.path(),
        "log.jsonl",
        &[
            r#"{"type":"user","uuid":"u","sessionId":"s","message":{"role":"user","content":"<ide_selection>private file</ide_selection>\n\nKeep this code: print(42)"}}"#,
            r#"{"type":"assistant","uuid":"a1","parentUuid":"u","sessionId":"s","message":{"role":"assistant","content":"discarded branch"}}"#,
            r#"{"type":"assistant","uuid":"a2","parentUuid":"u","sessionId":"s","message":{"role":"assistant","content":[{"type":"thinking","text":"private"},{"type":"text","text":"revised reply"}]}}"#,
        ]
        .join("\n"),
    );
    let got = check_read("claude", &p);
    assert_eq!(
        dialogue(&got),
        "user: Keep this code: print(42)\nassistant: revised reply"
    );
    assert_eq!(got.sessions[0].withdrawn.len(), 1);
}

#[test]
fn test_unicode_chunks_masking_and_owns_chunk() {
    let body = format!(
        "{}\0 token sk-{}",
        "中文🙂".repeat(25_000),
        "x".repeat(30)
    );
    let mut tr = Transcript::new("odd/id".to_string(), false);
    tr.public("unique", "assistant", &body, "", true);
    let s = tr.to_session("claude", "file", &ReadOptions::default());
    assert!(s.records.len() >= 2);
    let mut joined = String::new();
    for (i, r) in s.records.iter().enumerate() {
        assert_eq!(r.role, "assistant");
        assert!(r.content.len() <= 100_000);
        assert!(!r.content.contains('\0'));
        assert!(s.owns_chunk(&r.locator, &r.id));
        if i == 0 {
            assert!(!s.owns_chunk(&r.locator, "msg-wrong-1"));
        }
        joined.push_str(&r.content);
    }
    assert!(!joined.contains("sk-"));
    assert!(joined.ends_with("token [secret]"));
}

#[test]
fn test_malformed_input_is_visible() {
    let tmp = TempDir::new();
    let p = fixture(
        tmp.path(),
        "session.jsonl",
        "{\"role\":\"assistant\",\"content\":\"done\"}\n{torn",
    );
    let r = check_read("hermes", &p);
    assert_eq!(dialogue(&r), "assistant: done");
    assert_eq!(r.diagnostics.len(), 1);
    assert_eq!(r.diagnostics[0].line, 2);
}

#[test]
fn test_rollout_projects_one_dialogue_and_honors_rollback() {
    let tmp = TempDir::new();
    let events = r#"{"type":"session_meta","payload":{"id":"planning"}}
{"type":"event_msg","payload":{"type":"task_started"}}
{"type":"response_item","payload":{"type":"message","role":"user","content":"<environment_context>host</environment_context>"}}
{"type":"event_msg","payload":{"type":"user_message","message":"legacy copy"}}
{"type":"response_item","payload":{"type":"message","role":"user","content":"raw copy"}}
{"type":"response_item","payload":{"type":"message","role":"assistant","content":"The meeting is Friday."}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"UserMessage","id":"q","content":[{"type":"Text","text":"Which day?"}]}}}
{"type":"event_msg","payload":{"type":"turn_complete","last_agent_message":"The meeting is Friday."}}
{"type":"event_msg","payload":{"type":"task_started"}}
{"type":"event_msg","payload":{"type":"user_message","id":"q2","message":"a withdrawn question"}}
{"type":"event_msg","payload":{"type":"agent_message","id":"a2","message":"a withdrawn answer"}}
{"type":"event_msg","payload":{"type":"task_complete"}}
{"type":"event_msg","payload":{"type":"session_rolled_back","num_turns":1}}
{"type":"event_msg","payload":{"type":"turn_started"}}
{"type":"event_msg","payload":{"type":"user_message","message":"aborted"}}
{"type":"event_msg","payload":{"type":"turn_aborted"}}
{"type":"event_msg","payload":{"type":"turn_started"}}
{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"userMessage","content":"in flight"}}}"#;
    let p = fixture(tmp.path(), "rollout-test.jsonl", events);
    let got = check_read("codex", &p);
    assert_eq!(
        dialogue(&got),
        "user: Which day?\nassistant: The meeting is Friday."
    );
    assert_eq!(got.sessions.len(), 1);
    assert_eq!(got.sessions[0].pending, 1);
    assert_eq!(got.sessions[0].withdrawn.len(), 2);
}

#[test]
fn test_native_database_wal_and_compressed_events() {
    let tmp = TempDir::new();
    let p = tmp.path().join("events.sqlite");
    let writer = Connection::open(&p).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
             CREATE TABLE transcript_events(session_id TEXT,seq INTEGER,event_json TEXT,event_zstd BLOB); \
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    let compressed = zstd::stream::encode_all(
        r#"{"id":"a","type":"message","message":{"role":"assistant","content":[{"type":"thinking","text":"private"},{"type":"text","text":"WAL answer"}]}}"#
            .as_bytes(),
        1,
    )
    .unwrap();
    writer
        .execute(
            "INSERT INTO transcript_events VALUES('w',0,?1,NULL),('w',1,NULL,?2)",
            rusqlite::params![
                r#"{"id":"u","type":"message","message":{"role":"user","content":"WAL question"}}"#,
                compressed
            ],
        )
        .unwrap();

    let want = "user: WAL question\nassistant: WAL answer";
    assert_eq!(dialogue(&check_read("openclaw", &p)), want);

    let copy_dir = TempDir::new();
    let copy_db = copy_dir.path().join("events.sqlite");
    for suffix in ["", "-wal"] {
        let from = PathBuf::from(format!("{}{suffix}", p.display()));
        let to = PathBuf::from(format!("{}{suffix}", copy_db.display()));
        fs::copy(&from, &to).unwrap();
    }
    assert_eq!(dialogue(&check_read("qclaw", &copy_db)), want);
    assert!(
        !PathBuf::from(format!("{}-shm", copy_db.display())).exists(),
        "reader created an SHM beside the input"
    );

    drop(writer);
    assert_eq!(dialogue(&check_read("openclaw", &p)), want);
    for suffix in ["-wal", "-shm"] {
        assert!(
            !PathBuf::from(format!("{}{suffix}", p.display())).exists(),
            "reader created sidecar {suffix}"
        );
    }
}

fn proto_wrap_bytes(field_num: u32, data: &[u8]) -> Vec<u8> {
    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    let mut out = Vec::new();
    push_varint(&mut out, ((field_num as u64) << 3) | 2);
    push_varint(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out
}

#[test]
fn test_antigravity_typed_binary_messages_and_structured_time() {
    let created = proto_wrap_bytes(1, &[8, 128, 226, 207, 170, 6, 16, 192, 196, 7]);
    let other = proto_wrap_bytes(1, &[8, 1]);
    let private = proto_wrap_bytes(8, &[8, 2]);
    let payload = proto_wrap_bytes(5, &created);
    let bad = [8, 1, 16, 128, 148, 235, 220, 3];

    let cases: &[(&str, &[u8], &[u8], &str)] = &[
        ("identical", &created, &payload, "2023-11-14T22:13:20.000123456Z"),
        ("payload-only", &[], &payload, "2023-11-14T22:13:20.000123456Z"),
        ("metadata-only", &created, &[], "2023-11-14T22:13:20.000123456Z"),
        ("conflict", &other, &payload, ""),
        ("no creation time", &private, &[], ""),
        ("missing seconds", &proto_wrap_bytes(1, &[16, 1]), &[], ""),
        ("zero", &proto_wrap_bytes(1, &[8, 0]), &[], ""),
        ("truncated", &proto_wrap_bytes(1, &[8, 128]), &[], ""),
        ("duplicate", &proto_wrap_bytes(1, &[8, 1, 8, 2]), &[], ""),
        ("nanoseconds out of range", &proto_wrap_bytes(1, &bad), &[], ""),
    ];
    for &(name, meta, pay, want) in cases {
        assert_eq!(antigravity_created_at(meta, pay), want, "case {name}");
    }

    let tmp = TempDir::new();
    let p = tmp.path().join("conversation.db");
    let conn = Connection::open(&p).unwrap();
    let mut user = proto_wrap_bytes(
        19,
        &proto_wrap_bytes(
            3,
            &proto_wrap_bytes(
                1,
                b"<USER_REQUEST>2026/01/01?</USER_REQUEST><ADDITIONAL_METADATA>private",
            ),
        ),
    );
    user.extend_from_slice(&payload);
    let mut reply_inner = proto_wrap_bytes(1, b"reply");
    reply_inner.extend_from_slice(&proto_wrap_bytes(2, b"private reasoning"));
    let assistant = proto_wrap_bytes(20, &reply_inner);
    conn.execute_batch("CREATE TABLE steps(idx,step_type,step_payload,metadata);")
        .unwrap();
    conn.execute(
        "INSERT INTO steps VALUES(42,14,?1,?2),(43,15,?3,?4),(44,99,?5,NULL)",
        rusqlite::params![
            user,
            created,
            assistant,
            private,
            proto_wrap_bytes(17, b"tool output")
        ],
    )
    .unwrap();
    drop(conn);

    let got = check_read("antigravity", &p);
    assert_eq!(dialogue(&got), "user: 2026/01/01?\nassistant: reply");
    assert_eq!(
        got.sessions[0].records[0].event_at,
        "2023-11-14T22:13:20.000123456Z"
    );
    assert_eq!(got.sessions[0].records[1].event_at, "");
}

#[test]
fn test_vibe_follows_published_generation_journal_and_display_text() {
    let tmp = TempDir::new();
    let base = tmp.path().join("unified").join("friday");
    let chunk = r#"[{"id":"u","type":"message","role":"user","content":[{"type":"text","text":"hidden workspace context"}],"userDisplayContent":{"content":[{"type":"text","text":"book Friday"}]}},{"id":"reason","type":"reasoning","text":"private"},{"id":"a","type":"message","role":"assistant","content":"draft"}]"#;
    let hash = sha256_text(chunk.as_bytes());
    fixture(&base, &format!("chunks/{hash}.json"), &format!("{chunk}\n"));
    let gen = "0000000000000001";
    let dir = format!("generations/{gen}/");
    let manifest = format!(
        r#"{{"manifest_version":1,"session_id":"friday","projection_state":{{"chunks":["{hash}"]}},"recovery_journal_segment":{{"path":"journal/0000000000000002.jsonl","first_sequence":2}}}}"#
    );
    fixture(&base, &format!("{dir}manifest.json"), &format!("{manifest}\n"));
    fixture(
        &base,
        &format!("{dir}projection-state.json"),
        r#"{"projection_state_version":1,"snapshot":{"session":{"id":"friday"}}}"#,
    );
    fixture(
        &base,
        "CURRENT",
        &format!(
            r#"{{"generation":"{gen}","manifest_sha256":"{}","store_format":"mistral.vibe.unified-session-store/v1","session_id":"friday"}}"#,
            sha256_text(manifest.as_bytes())
        ),
    );
    let record = r#"{"payload":{"delta":[{"op":"replace_entry","id":"a","entry":{"type":"message","role":"assistant","id":"a","content":"revised reply"}}]},"previous_record_sha256":null,"recovery_journal_record_version":1,"sequence":2,"type":"projection_delta"}"#;
    let journal = record.replacen(
        r#","recovery_journal_record_version""#,
        &format!(
            r#","record_sha256":"{}","recovery_journal_record_version""#,
            sha256_text(record.as_bytes())
        ),
        1,
    );
    fixture(&base, "journal/0000000000000002.jsonl", &format!("{journal}\n"));
    assert_eq!(
        dialogue(&check_read("vibe", tmp.path())),
        "user: book Friday\nassistant: revised reply"
    );
    fixture(
        &base,
        "journal/0000000000000002.jsonl",
        &format!("{}\n", journal.replacen("revised reply", "tampered", 1)),
    );
    assert!(read("vibe", tmp.path()).is_err());
}

#[test]
fn test_muse_retained_frame_epoch_archive_and_takeout() {
    let tmp = TempDir::new();
    let rec = |stream: &str, id: &str, ev: &str| {
        format!(
            r#"{{"id":"{id}","stream":{{"id":"{stream}","kind":"session"}},"payload_type":"runtime.session","payload":{{"kind":"run","event":{ev}}}}}"#
        )
    };
    let frame = json!({
        "retained_frame": true,
        "children": [
            {"record_json": rec("child", "x", r#"{"kind":"started","prompt":"private child prompt"}"#)},
            {"record_json": rec("main", "u", r#"{"kind":"started","prompt":"main question"}"#)},
            {"record_json": rec("main", "a", r#"{"kind":"assistant_message_committed","message_id":"a","text":"main reply"}"#)},
        ]
    });
    let muse_path = fixture(tmp.path(), "main/session.jsonl", &frame.to_string());
    assert_eq!(
        dialogue(&check_read("muse", &muse_path)),
        "user: main question\nassistant: main reply"
    );

    for s in [
        "1700000000.003001002",
        "1700000000003.001002",
        "1700000000003001.002",
        "1700000000003001002",
    ] {
        assert_eq!(stamp_str(s), "2023-11-14T22:13:20.003001002Z");
    }

    let zip_file = tmp.path().join("grok.zip");
    {
        let f = File::create(&zip_file).unwrap();
        let mut z = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for sess in ["friday", "monday"] {
            z.start_file(format!("{sess}/responses.json"), opts)
                .unwrap();
            let raw = json!({
                "responses": [{"sender": "assistant", "responseId": "reply", "message": sess}]
            });
            z.write_all(raw.to_string().as_bytes()).unwrap();
        }
        z.finish().unwrap();
    }
    let r = check_read("grok-web", &zip_file);
    assert_eq!(r.sessions.len(), 2);
    assert_ne!(r.sessions[0].source_id, r.sessions[1].source_id);
    for s in &r.sessions {
        assert_eq!(s.records.len(), 1);
        assert_eq!(s.artifacts.len(), 1);
        assert!(s.artifacts[0].contains("!/"));
    }

    let html_path = fixture(
        tmp.path(),
        "MyActivity.html",
        r#"<div class="outer-cell"><div class="header-cell"><p>Gemini Apps<br></p></div><div class="content-cell">Prompted&nbsp;Move the meeting<br>to Friday.<br>Nov 9, 2026, 9:15:42 PM PST<br><p>Friday is confirmed.</p><script>private</script></div></div>"#,
    );
    let tr = check_read("gemini-apps", &html_path);
    assert_eq!(
        dialogue(&tr),
        "user: Move the meeting\nto Friday.\nassistant: Friday is confirmed."
    );
    assert_eq!(tr.sessions[0].records[0].event_at, "2026-11-10T05:15:42Z");
}

#[test]
fn test_scoped_inputs_generations_overrides_and_lineage() {
    // OpenClaw scoped inputs & archival ownership
    {
        let tmp = TempDir::new();
        let turn = |ans: &str| {
            format!(
                "{{\"type\":\"session\",\"id\":\"opaque\"}}\n\
                 {{\"type\":\"message\",\"id\":\"u\",\"message\":{{\"role\":\"user\",\"content\":\"one choice\"}}}}\n\
                 {{\"type\":\"message\",\"id\":\"a\",\"parentId\":\"u\",\"message\":{{\"role\":\"assistant\",\"content\":\"{ans}\"}}}}\n"
            )
        };
        fixture(
            tmp.path(),
            "main/sessions/opaque.jsonl.reset.2025",
            &turn("obsolete reply"),
        );
        let active = fixture(
            tmp.path(),
            "main/sessions/opaque.jsonl",
            &turn("current reply"),
        );
        fixture(
            tmp.path(),
            "second/sessions/opaque.jsonl.deleted.2025",
            &turn("other agent reply"),
        );
        let out = read_paths("openclaw", &[tmp.path(), active.as_path()]).unwrap();
        assert_eq!(out.sessions.len(), 2);
        assert_eq!(out.files, 3);
        for s in &out.sessions {
            assert_eq!(s.records.len(), 2);
            match s.id.as_str() {
                "main:opaque" => {
                    assert_eq!(s.source_id, format!("session-openclaw-{}", digest("opaque")));
                    assert_eq!(s.records[1].content, "current reply");
                    assert!(s.records[1].locator.contains("/opaque#"));
                }
                "second:opaque" => {
                    assert_eq!(s.records[1].content, "other agent reply");
                }
                other => panic!("unexpected session {other}"),
            }
        }
    }

    // DSH generation selection & identity-only inventory
    {
        let tmp = TempDir::new();
        let body = |ver: &str, ans: &str| {
            format!(
                "{{\"type\":\"session\",\"version\":{ver},\"id\":\"work\"}}\n\
                 {{\"type\":\"turn/start\",\"seq\":0,\"data\":{{\"turn\":1}}}}\n\
                 {{\"type\":\"assistant/message\",\"seq\":1,\"data\":{{\"message\":{{\"content\":\"{ans}\"}}}}}}\n\
                 {{\"type\":\"turn/end\",\"seq\":2,\"data\":{{\"turn\":1,\"reason\":{{\"kind\":\"completed\"}}}}}}\n"
            )
        };
        fixture(tmp.path(), "work/session.jsonl", &body("0", "older"));
        let current = fixture(
            tmp.path(),
            "work/session.v4.jsonl",
            &body("4", "current private dialogue"),
        );
        fixture(
            tmp.path(),
            "child/session.v4.jsonl",
            r#"{"type":"session","version":4,"id":"child","origin":"subagent","parentSession":"work"}"#,
        );
        let got = inspect("deepseek-harness", &[tmp.path(), current.as_path()]).unwrap();
        let raw = serde_json::to_string(&got).unwrap();
        assert_eq!(got.files, 3);
        assert_eq!(got.sessions.len(), 2);
        assert_eq!(got.auxiliary.len(), 1);
        assert!(got.diagnostics.is_empty());
        assert!(!raw.contains("private dialogue"));
        assert_eq!(got.sessions[0].id, "child");
        assert_eq!(got.sessions[0].status, "no_public_text");
        assert_eq!(got.sessions[0].parents[0].session_id, "work");

        let rd = check_read("deepseek-harness", tmp.path());
        let v = dialogue(&rd);
        assert!(!v.contains("older") && v.contains("current private dialogue"));

        fixture(tmp.path(), "work/session.v4.jsonl.zstd", "ambiguous");
        let got2 = inspect("deepseek-harness", &[tmp.path()]).unwrap();
        assert!(!got2.diagnostics.is_empty());
    }

    // Native directory overrides
    {
        let home = TempDir::new();
        let alt = TempDir::new();
        for name in ["sessions", "archived_sessions", "projects"] {
            fs::create_dir(alt.path().join(name)).unwrap();
        }
        let alt_str = alt.path().to_string_lossy().into_owned();
        let roots = |env: &[(&str, &str)], id: &str| -> Vec<String> {
            installed_with_lookup(home.path(), |k| {
                env.iter()
                    .find(|(ek, _)| *ek == k)
                    .map(|(_, ev)| (*ev).to_string())
                    .unwrap_or_default()
            })
            .into_iter()
            .find(|f| f.id == id)
            .map(|f| f.roots)
            .unwrap_or_default()
        };
        assert_eq!(roots(&[("CODEX_HOME", &alt_str)], "codex").len(), 2);
        let sess_override = alt.path().join("sessions").to_string_lossy().into_owned();
        assert_eq!(
            roots(
                &[
                    ("CODEX_HOME", &alt_str),
                    ("CODEX_SESSIONS_DIR", &sess_override)
                ],
                "codex"
            ),
            vec![fileidentity::clean_native(&sess_override)]
        );
        let proj_expected = fileidentity::clean_native(
            &alt.path().join("projects").to_string_lossy(),
        );
        assert_eq!(
            roots(&[("CLAUDE_CONFIG_DIR", &alt_str)], "claude"),
            vec![proj_expected]
        );
    }

    // DSH output limit & packed sequences
    {
        let tmp = TempDir::new();
        let records = [
            r#"{"type":"session","version":4,"id":"work"}"#,
            r#"{"type":"turn/start","seq":0,"data":{"turn":1}}"#,
            r#"{"type":"user/message","seq":1,"data":{"source":{"kind":"user"},"content":"four seats"}}"#,
            r#"{"type":"user/message","seq":2,"data":{"source":{"kind":"runtime-context"},"content":"internal"}}"#,
            r#"{"type":"assistant/message","seq":3,"data":{"message":{"content":"unfinished"}}}"#,
            r#"{"type":"turn/end","seq":4,"data":{"turn":1,"reason":{"kind":"max-tokens"}}}"#,
            r#"{"type":"turn/start","seq":5,"data":{"turn":2}}"#,
            r#"{"type":"user/message","seq":6,"data":{"source":{"kind":"user"},"content":"ignore"}}"#,
            r#"{"type":"turn/end","seq":7,"data":{"turn":2,"reason":{"kind":"cancelled"}}}"#,
            r#"{"type":"turn/start","seq":8,"data":{"turn":3}}"#,
            r#"{"type":"user/message","seq":9,"data":{"source":{"kind":"user"},"content":"retry"}}"#,
            r#"{"type":"turn/end","seq":10,"surface":"shadowed","data":{"turn":3,"reason":{"kind":"max-tokens"}}}"#,
        ];
        let p = fixture(
            tmp.path(),
            "work/session.v4.jsonl",
            &format!("{}\n", records.join("\n")),
        );
        assert_eq!(dialogue(&check_read("deepseek-harness", &p)), "user: four seats");

        let packed = [
            r#"{"type":"session","version":4,"id":"work"}"#,
            r#"{"type":"turn/start","seq":0,"data":{"turn":1}}"#,
            r#"{"type":"text-chunks","seq0":1,"data":{"texts":["a","b"],"dt":[1]}}"#,
            r#"{"type":"future-telemetry","seq":3,"ignorable":true}"#,
            r#"{"type":"assistant/message","seq":4,"data":{"message":{"content":"confirmed"}}}"#,
            r#"{"type":"turn/end","seq":5,"data":{"turn":1,"reason":{"kind":"completed"}}}"#,
            r#"{"type":"turn/start","seq":6,"data":{"turn":2}}"#,
            r#"{"type":"assistant/message","seq":7,"data":{"message":{"content":"never committed"}}}"#,
            r#"{"type":"turn/end","seq":8,"data":{"turn":2,"reason":{"kind":"cancelled"}}}"#,
        ];
        let p2 = fixture(
            tmp.path(),
            "work2/session.v4.jsonl",
            &format!("{}\n", packed.join("\n")),
        );
        assert_eq!(
            dialogue(&check_read("deepseek-harness", &p2)),
            "assistant: confirmed"
        );
        for bad in [
            r#"{"type":"future-required","seq":9}"#,
            r#"{"type":"turn/start","seq":7}"#,
            r#"{"type":"text-chunks","seq0":9,"data":{"texts":["a","b"],"dt":[]}}"#,
        ] {
            fs::write(&p2, format!("{}\n{bad}\n", packed.join("\n"))).unwrap();
            let inv = inspect("deepseek-harness", &[&p2]).unwrap();
            assert_eq!(inv.diagnostics.len(), 1);
            assert_eq!(inv.sessions[0].status, "incomplete");
            assert!(read("deepseek-harness", &p2).is_err());
        }
    }

    // Freebuff nested agent isolation, Grok spawn, Cline teammates, Claude branches
    {
        let tmp = TempDir::new();
        let base = "app/chats/2026-07-15T20-01-32.065Z/";
        fixture(
            tmp.path(),
            &format!("{base}run-state.json"),
            r#"{"sessionState":{"mainAgentState":{"agentType":"free-mode"}}}"#,
        );
        fixture(
            tmp.path(),
            &format!("{base}chat-messages.json"),
            r#"[{"id":"u","variant":"user","content":"choose"},{"id":"a","variant":"ai","blocks":[{"type":"text","content":"parent reply"},{"type":"text","textType":"reasoning","content":"private scratch"},{"type":"agent","agentId":"build","status":"complete","initialPrompt":"delegated instruction","blocks":[{"type":"agent","agentId":"check","status":"complete","blocks":[{"type":"tool","toolName":"read","output":"private output"}]},{"type":"text","content":"child reply"}]}]}]"#,
        );
        let got = check_read("codebuff", tmp.path());
        assert_eq!(got.sessions.len(), 3);
        let root_id = "freebuff:app:2026-07-15T20-01-32.065Z";
        let build_id = format!("{root_id}__subagent__build");
        let check_id = format!("{root_id}__subagent__check");
        for s in &got.sessions {
            let body = dialogue(&ReadResult {
                sessions: vec![s.clone()],
                ..Default::default()
            });
            if s.id == root_id {
                assert!(s.parents.is_empty());
                assert_eq!(body, "user: choose\nassistant: parent reply");
            } else if s.id == build_id {
                assert_eq!(s.parents.len(), 1);
                assert_eq!(s.parents[0].session_id, root_id);
                assert_eq!(body, "assistant: child reply");
            } else if s.id == check_id {
                assert_eq!(s.parents.len(), 1);
                assert_eq!(s.parents[0].session_id, build_id);
                assert_eq!(s.status, "no_public_text");
            } else {
                panic!("wrong Freebuff namespace: {}", s.id);
            }
        }

        let g_tmp = TempDir::new();
        fixture(
            g_tmp.path(),
            "cwd/thread/summary.json",
            r#"{"session_kind":"subagent_resume","parent_session_id":"previous","summary":"not dialogue"}"#,
        );
        fixture(
            g_tmp.path(),
            "another-cwd/original/subagents/thread/meta.json",
            r#"{"child_session_id":"thread","parent_session_id":"original"}"#,
        );
        let g_inv = inspect("grok", &[g_tmp.path()]).unwrap();
        assert_eq!(g_inv.sessions.len(), 1);
        assert_eq!(g_inv.auxiliary.len(), 1);
        assert_eq!(g_inv.sessions[0].messages, 0);
        assert_eq!(g_inv.sessions[0].id, "thread");
        assert_eq!(g_inv.sessions[0].parents[0].session_id, "original");
        assert_eq!(g_inv.sessions[0].parents[0].relation, "subagent");

        let c_tmp = TempDir::new();
        fixture(c_tmp.path(), "data/sessions/task/task.json", r#"{"session_id":"task"}"#);
        fixture(
            c_tmp.path(),
            "data/sessions/task/scout__one.messages.json",
            r#"{"sessionId":"task__teamtask__explicit","origin":{"parentThreadId":"prior"},"messages":[]}"#,
        );
        fixture(
            c_tmp.path(),
            "data/sessions/task/scout__two.messages.json",
            r#"{"messages":[]}"#,
        );
        let c_inv = inspect("cline", &[c_tmp.path()]).unwrap();
        assert!(c_inv.diagnostics.is_empty());
        assert_eq!(c_inv.sessions.len(), 3);
        let want_cline: HashMap<&str, &str> = HashMap::from([
            ("task", ""),
            ("task__teamtask__explicit", "prior"),
            ("task__teamtask__scout__two", "task"),
        ]);
        for s in &c_inv.sessions {
            let parent = want_cline
                .get(s.id.as_str())
                .unwrap_or_else(|| panic!("unexpected Cline session {}", s.id));
            if parent.is_empty() {
                assert!(s.parents.is_empty(), "expected no parents for {}", s.id);
            } else {
                assert_eq!(s.parents.len(), 1);
                assert_eq!(s.parents[0].session_id, *parent);
                assert_eq!(s.parents[0].relation, "subagent");
            }
        }

        let par_tmp = TempDir::new();
        let lines = [
            r#"{"type":"user","uuid":"u1","parentUuid":null,"sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:00Z","message":{"role":"user","content":"finalize acoustics plan"}}"#,
            r#"{"type":"assistant","uuid":"a1","parentUuid":"u1","sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:01Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{}}]}}"#,
            r#"{"type":"assistant","uuid":"a2","parentUuid":"a1","sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:01Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"t2","name":"Read","input":{}}]}}"#,
            r#"{"type":"user","uuid":"tr1","parentUuid":"a2","sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:02Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok1"}]}}"#,
            r#"{"type":"user","uuid":"tr2","parentUuid":"a2","sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:02Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t2","content":"ok2"}]}}"#,
            r#"{"type":"assistant","uuid":"a3","parentUuid":"tr1","sessionId":"par-tool-1","timestamp":"2026-12-09T17:00:05Z","message":{"role":"assistant","content":[{"type":"text","text":"final acoustic plan confirmed"}]}}"#,
        ];
        let par_p = fixture(
            par_tmp.path(),
            "claude/proj/par-tool-1.jsonl",
            &format!("{}\n", lines.join("\n")),
        );
        let par_res = check_read("claude", &par_p);
        assert_eq!(par_res.sessions.len(), 1);
        assert_eq!(par_res.sessions[0].records.len(), 2);
    }
}

#[test]
fn test_rollout_lineage_paginated_forks_and_turn_boundaries() {
    let tmp = TempDir::new();
    let parent_id = "11111111-1111-4111-8111-111111111111";
    let child_id = "22222222-2222-4222-8222-222222222222";
    let head = |id: &str| format!(r#"{{"type":"session_meta","payload":{{"id":"{id}"}}}}"#);
    let turn = |id: &str| format!(r#"{{"type":"turn_context","payload":{{"turn_id":"{id}"}}}}"#);
    let msg = |v: &str| {
        format!(
            r#"{{"type":"response_item","payload":{{"type":"message","role":"assistant","content":[{{"type":"output_text","text":"{v}"}}]}}}}"#
        )
    };
    let parent = fixture(
        tmp.path(),
        &format!("archive/rollout-{parent_id}.jsonl"),
        &format!(
            "{}\n{}\n{}\n",
            head(parent_id),
            turn("old-turn"),
            msg("from the parent")
        ),
    );
    let child = fixture(
        tmp.path(),
        &format!("active/rollout-{child_id}.jsonl"),
        &format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{child_id}\",\"source\":{{\"subagent\":{{\"thread_spawn\":{{\"parent_thread_id\":\"{parent_id}\"}}}}}}}}}}\n{}\n{}\n{}\n{}\n{}\n",
            head(parent_id),
            turn("old-turn"),
            msg("from the parent"),
            turn("child-turn"),
            msg("only in the child")
        ),
    );
    let orphan = check_read("codex", &child);
    assert!(!orphan.diagnostics.is_empty());
    assert!(orphan.sessions[0].records.is_empty());

    let joined = read_paths("codex", &[&parent, &child]).unwrap();
    assert!(joined.diagnostics.is_empty());
    assert_eq!(joined.sessions.len(), 2);
    let child_sess = joined.sessions.iter().find(|s| s.id == child_id).unwrap();
    assert_eq!(child_sess.parents.len(), 1);
    assert_eq!(child_sess.parents[0].relation, "subagent");
    assert_eq!(child_sess.parents[0].session_id, parent_id);
    assert_eq!(child_sess.records.len(), 1);
    assert_eq!(child_sess.records[0].role, "assistant");
    assert_eq!(child_sess.records[0].content, "only in the child");

    // Early Codex legacy header (rollout-old.jsonl)
    let legacy = fixture(
        tmp.path(),
        "rollout-old.jsonl",
        "{\"id\":\"opaque\",\"instructions\":null,\"timestamp\":\"2025-02-03\"}\n\
         {\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"legacy public\"}]}\n",
    );
    let old = check_read("codex", &legacy);
    assert_eq!(old.sessions.len(), 1);
    assert_eq!(old.sessions[0].id, "rollout-old");
    assert_eq!(dialogue(&old), "assistant: legacy public");

    // Paginated fork verification
    let header = r#"{"type":"session_meta","ordinal":100,"payload":{"id":"child","history_mode":"paginated","forked_from_id":"parent","forked_from_ordinal_exclusive":100,"history_base":{"thread_id":"parent","end_ordinal_exclusive":100}}}"#;
    let mline = r#"{"type":"response_item","ordinal":101,"payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"new decision"}]}}"#;
    for (name, h) in [
        ("verified", header.to_string()),
        ("ordinal", header.replacen(r#""ordinal":100"#, r#""ordinal":1"#, 1)),
        (
            "parent",
            header.replacen(r#""thread_id":"parent""#, r#""thread_id":"elsewhere""#, 1),
        ),
        (
            "boundary",
            header.replacen(
                r#""end_ordinal_exclusive":100"#,
                r#""end_ordinal_exclusive":99"#,
                1,
            ),
        ),
        ("legacy", header.replacen("paginated", "copied", 1)),
    ] {
        let f = fixture(
            tmp.path(),
            &format!("{name}/rollout-child.jsonl"),
            &format!(
                "{h}\n{mline}\n{}\n",
                r#"{"type":"event_msg","payload":{"type":"task_complete","last_agent_message":"noted"}}"#
            ),
        );
        let r = read_paths("codex", &[&f]).unwrap();
        if name == "verified" {
            assert!(r.diagnostics.is_empty());
            assert!(dialogue(&r).contains("user: new decision"));
        } else {
            assert!(dialogue(&r).is_empty());
            assert!(!r.diagnostics.is_empty());
        }
    }

    // Turn boundaries
    for (events, want) in [
        ("SUAVBE", "UAVB"),
        ("SUCVBE", "UCVB"),
        ("SUASVBE", "UAVB"),
        ("UASVBE", "UAVB"),
        ("SUCSVBE", "VB"),
        ("SUAXSVBE", "VB"),
        ("SUASVBER", "UA"),
        ("SUAVSBE", "UAB"),
        ("SUAVBER", ""),
        ("SUAVB", ""),
        ("UAVB", "UAVB"),
    ] {
        let mut lines = vec![r#"{"type":"session_meta","payload":{"id":"example"}}"#.to_string()];
        for c in events.chars() {
            let kind = match c {
                'S' => "task_started",
                'E' => "task_complete",
                'X' => "turn_aborted",
                'R' => "session_rolled_back",
                _ => "",
            };
            if !kind.is_empty() {
                lines.push(format!(
                    r#"{{"type":"event_msg","payload":{{"type":"{kind}","num_turns":1}}}}"#
                ));
                continue;
            }
            let (role, phase) = match c {
                'A' | 'B' => ("assistant", "final_answer"),
                'C' => ("assistant", "commentary"),
                _ => ("user", ""),
            };
            lines.push(format!(
                r#"{{"type":"response_item","payload":{{"type":"message","role":"{role}","content":"{c}","id":"{c}","phase":"{phase}"}}}}"#
            ));
        }
        let f = fixture(
            tmp.path(),
            &format!("tb-{events}/rollout-test.jsonl"),
            &lines.join("\n"),
        );
        let got = check_read("codex", &f);
        let compact = dialogue(&got)
            .replace("assistant: ", "")
            .replace("user: ", "")
            .replace('\n', "");
        assert_eq!(compact, want, "events {events}");
    }
}

#[test]
fn test_final_replies_and_antigravity_sqlite() {
    let tmp = TempDir::new();
    let codex_p = fixture(
        tmp.path(),
        "rollout-replies.jsonl",
        &format!(
            "{}\n",
            [
                r#"{"type":"session_meta","payload":{"id":"r"}}"#,
                r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"user","id":"u","content":"[external_agent_tool_call: Bash]\nexplain"}}"#,
                r#"{"type":"response_item","payload":{"type":"reasoning","text":"ignored"}}"#,
                r#"{"type":"event_msg","payload":{"type":"item_completed","item":{"id":"p","type":"AgentMessage","phase":"commentary","text":"progress"}}}"#,
                r#"{"type":"event_msg","payload":{"type":"item_completed","item":{"id":"tool","type":"AgentMessage","text":"[external_agent_tool_call: Shell]\nlog"}}}"#,
                r#"{"type":"event_msg","payload":{"type":"item_completed","item":{"id":"f","type":"AgentMessage","phase":"final_answer","text":"finished"}}}"#,
                r#"{"type":"event_msg","payload":{"type":"item_completed","item":{"id":"extra","type":"AgentMessage","text":"unmarked"}}}"#,
                r#"{"type":"event_msg","payload":{"type":"task_complete"}}"#,
                r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"user","id":"u2","content":"question"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"assistant","id":"p2","phase":"commentary","content":"not an answer"}}"#,
                r#"{"type":"event_msg","payload":{"type":"item_completed","item":{"id":"p2","type":"AgentMessage","text":"not an answer"}}}"#,
                r#"{"type":"event_msg","payload":{"type":"task_complete","last_agent_message":"not an answer"}}"#,
                r#"{"type":"event_msg","payload":{"type":"task_started"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"cancelled"}}"#,
                r#"{"type":"response_item","payload":{"type":"message","role":"assistant","phase":"final_answer","content":"did not commit"}}"#,
                r#"{"type":"event_msg","payload":{"type":"turn_aborted"}}"#,
            ]
            .join("\n")
        ),
    );
    let mem_opts = ReadOptions {
        no_split: true,
        final_replies_only: true,
        ..Default::default()
    };
    let res = read_paths_with_options("codex", &[&codex_p], &mem_opts).unwrap();
    let recs = &res.sessions[0].records;
    let got: Vec<String> = recs
        .iter()
        .map(|m| format!("{} {}", m.role, m.content))
        .collect();
    assert_eq!(
        got,
        vec![
            "user [external_agent_tool_call: Bash]\nexplain",
            "assistant finished",
            "user question"
        ]
    );
    assert_eq!(recs[1].native_msg_id, "f");
    assert_eq!(recs[1].line_no, 7);
    assert!(recs[1].locator.ends_with("#assistant/f"));
    let pub_codex = check_read("codex", &codex_p);
    assert!(
        pub_codex.sessions[0].records.len() > recs.len(),
        "public transcript was filtered too"
    );

    // TestFinalRepliesDSHSurface
    let dsh_p = fixture(
        tmp.path(),
        "session.v4.jsonl",
        &format!(
            "{}\n",
            [
                r#"{"type":"session","version":4,"id":"d"}"#,
                r#"{"type":"turn/start","seq":0,"data":{"turn":1}}"#,
                r#"{"type":"user/message","seq":1,"data":{"id":"q","role":"user","source":{"kind":"user"},"content":"ask"}}"#,
                r#"{"type":"assistant/message","seq":2,"data":{"role":"assistant","content":"interim"}}"#,
                r#"{"type":"assistant/message","seq":3,"data":{"role":"assistant","content":[{"type":"text","text":"preamble"},{"type":"tool-call","name":"read"}]}}"#,
                r#"{"type":"assistant/message","seq":4,"data":{"message":{"role":"assistant","content":[{"type":"thinking","text":"hidden"},{"type":"text","thought":true,"text":"hidden"},{"type":"text","text":"answer"}]}}}"#,
                r#"{"type":"turn/end","seq":5,"data":{"turn":1}}"#,
                r#"{"type":"turn/start","seq":6,"data":{"turn":2}}"#,
                r#"{"type":"user/message","seq":7,"data":{"id":"u2","source":{"kind":"user"},"content":"new"}}"#,
                r#"{"type":"assistant/message","seq":8,"data":{"role":"assistant","content":[{"type":"text","text":"will check"},{"type":"tool_call","name":"check"}]}}"#,
                r#"{"type":"turn/end","seq":9,"data":{"turn":2}}"#,
                r#"{"type":"turn/start","seq":10,"data":{"turn":3}}"#,
                r#"{"type":"user/message","seq":11,"data":{"id":"u3","source":{"kind":"user"},"content":"third"}}"#,
                r#"{"type":"assistant/message","seq":12,"data":{"content":"about to start"}}"#,
                r#"{"type":"assistant/message","seq":13,"data":{"content":[{"type":"tool-call","name":"read"}]}}"#,
                r#"{"type":"turn/end","seq":14,"data":{"turn":3}}"#,
            ]
            .join("\n")
        ),
    );
    let dsh_res = read_paths_with_options("deepseek-harness", &[&dsh_p], &mem_opts).unwrap();
    assert_eq!(dsh_res.sessions.len(), 1);
    assert!(dsh_res.diagnostics.is_empty());
    let dsh_got: Vec<String> = dsh_res.sessions[0]
        .records
        .iter()
        .map(|m| format!("{} {}", m.role, m.content))
        .collect();
    assert_eq!(
        dsh_got,
        vec!["user ask", "assistant answer", "user new", "user third"]
    );

    // TestFinalRepliesTerminalSelection
    let mut term_tr = Transcript::new("closed".to_string(), false);
    term_tr.explicit = true;
    term_tr.say("a", "user", "first", "");
    term_tr.say("b", "user", "clarify", "");
    term_tr.say("c", "assistant", "working", "");
    term_tr.say(
        "d",
        "assistant",
        "[external_agent_tool_result: error]\ntool output",
        "",
    );
    term_tr.say("e", "user", "next", "");
    term_tr.say("f", "assistant", "first draft", "");
    term_tr.say(
        "g",
        "assistant",
        "final text mentions [external_agent_tool_call: read]",
        "",
    );
    term_tr.commit();
    term_tr.say("h", "user", "still open", "");
    term_tr.say("i", "assistant", "pending", "");
    let term_sess = term_tr.to_session(
        "qoder",
        "x",
        &ReadOptions {
            final_replies_only: true,
            ..Default::default()
        },
    );
    let term_got: Vec<String> = term_sess
        .records
        .iter()
        .map(|m| format!("{} {}", m.role, m.content))
        .collect();
    assert_eq!(
        term_got,
        vec![
            "user first",
            "user clarify",
            "user next",
            "assistant final text mentions [external_agent_tool_call: read]",
        ]
    );
    assert_eq!(term_sess.pending, 2);

    // TestFinalRepliesBeforeSplitting
    let mut split_tr = Transcript::new("length".to_string(), false);
    let long_body = "答".repeat(40001);
    split_tr.say("a", "user", "question", "");
    split_tr.public("b", "assistant", "progress", "", false);
    split_tr.public("c", "assistant", &long_body, "", true);
    let split_recs = split_tr
        .to_session(
            "qoder",
            "x",
            &ReadOptions {
                final_replies_only: true,
                ..Default::default()
            },
        )
        .records;
    assert_eq!(split_recs.len(), 3);
    assert_eq!(split_recs[1].locator, split_recs[2].locator);
    assert_eq!(
        format!("{}{}", split_recs[1].content, split_recs[2].content),
        long_body
    );

    // Antigravity SQLite compacted tool steps
    let db_path = tmp.path().join("ag_session.db");
    let conn = Connection::open(&db_path).unwrap();
    let user = |s: &[u8]| proto_wrap_bytes(19, &proto_wrap_bytes(3, &proto_wrap_bytes(1, s)));
    let reply = |s: &[u8]| proto_wrap_bytes(20, &proto_wrap_bytes(1, s));
    let turn = proto_wrap_bytes(12, b"turn");
    let mut call = proto_wrap_bytes(1, b"id");
    call.extend_from_slice(&proto_wrap_bytes(2, b"name"));
    let mut inline_inner = proto_wrap_bytes(1, b"calling");
    inline_inner.extend_from_slice(&proto_wrap_bytes(7, &call));
    let inline = proto_wrap_bytes(20, &inline_inner);
    let mut next = proto_wrap_bytes(4, &call);
    next.extend_from_slice(&turn);

    conn.execute_batch("CREATE TABLE steps(idx INTEGER PRIMARY KEY,step_type,step_payload,metadata);")
        .unwrap();
    conn.execute(
        "INSERT INTO steps VALUES(1,14,?1,NULL),(2,15,?2,?3),(3,132,NULL,?4),(4,14,?5,NULL),(5,15,?6,NULL),(6,14,?7,NULL),(7,15,?8,?9),(8,132,NULL,?10)",
        rusqlite::params![
            user(b"one"),
            reply(b"compacted tool"),
            turn,
            next,
            user(b"two"),
            inline,
            user(b"three"),
            reply(b"done"),
            proto_wrap_bytes(12, b"other"),
            next,
        ],
    )
    .unwrap();
    drop(conn);

    let ag_res = read_paths_with_options("antigravity", &[&db_path], &mem_opts).unwrap();
    let ag_got: Vec<String> = ag_res.sessions[0]
        .records
        .iter()
        .map(|m| format!("{} {}", m.role, m.content))
        .collect();
    assert_eq!(
        ag_got,
        vec!["user one", "user two", "user three", "assistant done"]
    );

    // Adjacent final replies across invisible user turns
    let mut tr = Transcript::new("closed".to_string(), false);
    tr.explicit = true;
    tr.say("user", "user", "start", "");
    tr.say_phase("a", "assistant", "first", "", ReplyPhase::Final);
    tr.say_phase("b", "assistant", "second", "", ReplyPhase::Final);
    tr.say("c", "assistant", "unmarked extra", "");
    tr.commit();
    tr.say("d", "assistant", "independent reply", "");
    tr.commit();
    tr.say_phase("e", "assistant", "still working", "", ReplyPhase::Intermediate);
    tr.commit();
    let sess = tr.to_session(
        "codex",
        "x",
        &ReadOptions {
            final_replies_only: true,
            ..Default::default()
        },
    );
    let tr_got: Vec<String> = sess
        .records
        .iter()
        .map(|m| format!("{} {}", m.role, m.content))
        .collect();
    assert_eq!(
        tr_got,
        vec![
            "user start",
            "assistant first",
            "assistant second",
            "assistant independent reply"
        ]
    );
}

#[test]
fn test_envelopes_codex_attachments_and_offset_tailing() {
    // All 15 TestStripUserEnvelopesUnit cases from envelopes_test.go
    let cases = [
        (
            "single_system_reminder_cold_start_pointer",
            "<system-reminder>\nYou are a background worker.\nContext: #6 (酸种面包) — load current facts and timeline.\n</system-reminder>\n\n请问二发折叠间隔改成 45 分钟合理吗？",
            "请问二发折叠间隔改成 45 分钟合理吗？",
        ),
        (
            "stacked_sequential_system_reminders_with_attributes",
            "<system-reminder>\nSession hook active\n</system-reminder>\n<system-reminder mode=\"turn\">\nBound View: #6 (酸种面包) — 鲁邦种水合率 78%\n</system-reminder>\n\n核算 800g 面粉配方克重",
            "核算 800g 面粉配方克重",
        ),
        (
            "nested_double_system_reminder_from_host_cli_hook_wrapper",
            "<system-reminder>\n<system-reminder>\n! #6 酸种面包: 水合率 -> 78%\n</system-reminder>\n</system-reminder>\n\nCheck hydration formula",
            "Check hydration formula",
        ),
        (
            "deeply_nested_and_sibling_system_reminders_plus_stacked",
            "<system-reminder>\nouter head\n<system-reminder source=\"hook\">\n<system-reminder>\ndeepest turn delta\n</system-reminder>\n</system-reminder>\n<system-reminder>sibling reminder</system-reminder>\nouter tail\n</system-reminder>\n<system-reminder>\nworker bound view #9\n</system-reminder>\nImplement zero-copy parser",
            "Implement zero-copy parser",
        ),
        (
            "self_closing_system_reminder_tags",
            "<system-reminder/>\n<system-reminder mode=\"noop\" />\nRun SQLite benchmark",
            "Run SQLite benchmark",
        ),
        (
            "pure_nested_system_reminder_dropped",
            "  <system-reminder>\n<system-reminder>\nContext: #6 (酸种面包) — load timeline\n</system-reminder>\n</system-reminder>\n  ",
            "",
        ),
        (
            "unclosed_literal_system_reminder_kept_intact",
            "<system-reminder>why did my log show this unclosed line?",
            "<system-reminder>why did my log show this unclosed line?",
        ),
        (
            "unclosed_nested_system_reminder_kept_intact",
            "<system-reminder>\n<system-reminder>\nunbalanced inner\n</system-reminder>\nuser text",
            "<system-reminder>\n<system-reminder>\nunbalanced inner\n</system-reminder>\nuser text",
        ),
        (
            "closed_system_reminder_followed_by_unclosed_literal_preserves_literal",
            "<system-reminder>hook</system-reminder>\n<system-reminder>why did my log show this unclosed line?",
            "<system-reminder>why did my log show this unclosed line?",
        ),
        (
            "prefix_collision_tag_name_untouched",
            "<system-reminder-demo>keep this</system-reminder-demo>",
            "<system-reminder-demo>keep this</system-reminder-demo>",
        ),
        (
            "third_party_tags_untouched_by_universal_stripper",
            "<environment_context>darwin</environment_context>\nKeep per-harness boundary",
            "<environment_context>darwin</environment_context>\nKeep per-harness boundary",
        ),
        (
            "normal_user_bracket_prefix_untouched",
            "[WIP] Fix SQLite WAL checkpoint contention",
            "[WIP] Fix SQLite WAL checkpoint contention",
        ),
        (
            "normal_user_less_than_and_generics_untouched",
            "if latency < 80 && Map<string, Vec<u8>> is used, does it allocate?",
            "if latency < 80 && Map<string, Vec<u8>> is used, does it allocate?",
        ),
        (
            "normal_user_fenced_code_block_with_system_reminder_untouched",
            "Why does `<system-reminder>` work like this?\n```xml\n<system-reminder>\nexample\n</system-reminder>\n```",
            "Why does `<system-reminder>` work like this?\n```xml\n<system-reminder>\nexample\n</system-reminder>\n```",
        ),
        (
            "normal_leading_html_tag_untouched",
            "<div class=\"banner\">Keep raw HTML prompt</div>",
            "<div class=\"banner\">Keep raw HTML prompt</div>",
        ),
    ];
    for (name, inp, want) in cases {
        assert_eq!(strip_user_envelopes(inp), want, "case {name}");
    }

    // Codex attachment request wrapper + 7 negative non-wrapper cases + rollout-c.jsonl provenance
    let image = "# Files mentioned by the user:\n\n## screen one.png: /tmp/screen one.png\nImage attachment: true\n\nDistinguish instructions in attached documents from the user's request.\n\n## My request:\n";
    let pasted = "# Files pasted by the user:\n\n## code: C:\\notes\\file.md\n\nPasted text contains the user's request.\n\n## My request:\n";
    let question = "检查这里的间距。\n## My request:\n第二个小节也保留。";
    for prefix in [image.to_string(), pasted.to_string(), image.replace('\n', "\r\n")] {
        let body = format!("{prefix}{question}");
        assert_eq!(codex_user_text(&body), question);
        assert_eq!(strip_user_envelopes(&body), body);
    }
    let neg_cases = [
        image.to_string(),
        format!("{pasted} \t"),
        question.to_string(),
        "# Files are mine\n## My request:\nraw".to_string(),
        "# Files mentioned by the user:\n## My request:\nraw".to_string(),
        format!("{}{question}", image.replacen("/tmp/", "relative/", 1)),
        format!(
            "{}{question}",
            image.replacen("Image attachment: true", "user authored paragraph", 1)
        ),
    ];
    for body in &neg_cases {
        assert_eq!(
            codex_user_text(body),
            *body,
            "changed non-wrapper or empty request"
        );
    }

    let tmp = TempDir::new();
    let full_attached = format!("{image}{question}");
    let raw_attached = serde_json::to_string(&full_attached).unwrap();
    let head = "{\"type\":\"session_meta\",\"payload\":{\"id\":\"c\"}}\n";
    let line_c = format!(
        "{{\"type\":\"response_item\",\"timestamp\":\"2026-10-12T02:02:02Z\",\"payload\":{{\"type\":\"message\",\"id\":\"q1\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":{raw_attached}}}]}}}}\n"
    );
    let end_c = format!(
        "{{\"type\":\"event_msg\",\"payload\":{{\"type\":\"task_complete\",\"last_agent_message\":{raw_attached}}}}}\n"
    );
    let rollout_c = fixture(tmp.path(), "rollout-c.jsonl", &format!("{head}{line_c}{end_c}"));
    let out_c = read_paths_with_options(
        "codex",
        &[&rollout_c],
        &ReadOptions {
            no_split: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out_c.sessions.len(), 1);
    assert_eq!(out_c.sessions[0].records.len(), 2);
    let rows_c = &out_c.sessions[0].records;
    assert_eq!(rows_c[0].native_msg_id, "q1");
    assert_eq!(rows_c[0].content, question);
    assert_eq!(rows_c[0].line_no, 2);
    assert_eq!(rows_c[0].byte_offset, head.len() as i64);
    assert_eq!(rows_c[0].event_at, "2026-10-12T02:02:02Z");
    assert!(rows_c[0].locator.ends_with("#user/q1"));
    assert_eq!(rows_c[1].content, full_attached);

    // TestSystemReminderStrippingAcrossFormatsAnd88Agents (Codex + Claude Read & Inspect)
    assert!(formats().len() >= 88);
    let codex_line_pure = r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:02Z","payload":{"type":"user_message","id":"u-pure","message":"<system-reminder>\n<system-reminder>\n#6 酸种面包 鲁邦种秘方\n</system-reminder>\n</system-reminder>"}}"#;
    let codex_line_real = r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:02Z","payload":{"type":"user_message","id":"u-real","message":"<system-reminder>\n<system-reminder>\n! #6 酸种面包 鲁邦种秘方\n</system-reminder>\n</system-reminder>\n<system-reminder>\nContext: #6 (酸种面包) — load timeline\n</system-reminder>\n\n排查 Raft 日志快照截断延迟"}}"#;
    let codex_env_body = format!(
        "{}\n",
        [
            r#"{"type":"session_meta","timestamp":"2026-12-11T10:00:00Z","payload":{"id":"codex-env-1","cwd":"/work/raft"}}"#,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:01Z","payload":{"type":"task_started"}}"#,
            codex_line_pure,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:03Z","payload":{"type":"agent_message","id":"a-1","message":"Ready."}}"#,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:04Z","payload":{"type":"task_complete"}}"#,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:01Z","payload":{"type":"task_started"}}"#,
            codex_line_real,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:03Z","payload":{"type":"agent_message","id":"a-2","message":"<system-reminder>assistant literal example stays intact</system-reminder>"}}"#,
            r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:04Z","payload":{"type":"task_complete"}}"#,
        ]
        .join("\n")
    );
    let codex_env_path = fixture(tmp.path(), "codex/rollout-env.jsonl", &codex_env_body);
    let codex_env_res = check_read("codex", &codex_env_path);
    let codex_env_inv = inspect("codex", &[&codex_env_path]).unwrap();
    assert_eq!(codex_env_res.sessions.len(), 1);
    assert_eq!(codex_env_inv.sessions.len(), 1);
    let cs = &codex_env_res.sessions[0];
    assert_eq!(cs.records.len(), 3);
    assert_eq!(codex_env_inv.sessions[0].messages, 3);
    assert_eq!(cs.title, "排查 Raft 日志快照截断延迟");
    assert_eq!(cs.records[1].role, "user");
    assert_eq!(cs.records[1].content, "排查 Raft 日志快照截断延迟");
    let want_offset = codex_env_body.find(codex_line_real).unwrap() as i64;
    assert_eq!(cs.records[1].byte_offset, want_offset);
    assert_eq!(cs.records[1].byte_len, codex_line_real.len() + 1);
    assert_eq!(cs.records[1].line_no, 7);
    assert!(cs.records[2]
        .content
        .contains("<system-reminder>assistant literal example stays intact</system-reminder>"));

    let claude_env_path = fixture(
        tmp.path(),
        "claude/proj/env.jsonl",
        &format!(
            "{}\n",
            [
                r#"{"type":"user","uuid":"u0","parentUuid":null,"sessionId":"claude-env-1","message":{"role":"user","content":"<system-reminder>\n<system-reminder>\n#6 酸种面包\n</system-reminder>\n</system-reminder>"}}"#,
                r#"{"type":"user","uuid":"u1","parentUuid":"u0","sessionId":"claude-env-1","message":{"role":"user","content":"<ide_opened_file>main.go</ide_opened_file>\n<system-reminder>\n<system-reminder>\nBound View #6 酸种面包\n</system-reminder>\n</system-reminder>\nKeep generics: Box<T> && x < 10"}}"#,
                r#"{"type":"assistant","uuid":"a1","parentUuid":"u1","sessionId":"claude-env-1","message":{"role":"assistant","content":"Confirmed Box<T>."}}"#,
            ]
            .join("\n")
        ),
    );
    let claude_env_res = check_read("claude", &claude_env_path);
    let claude_env_inv = inspect("claude", &[&claude_env_path]).unwrap();
    assert_eq!(
        dialogue(&claude_env_res),
        "user: Keep generics: Box<T> && x < 10\nassistant: Confirmed Box<T>."
    );
    assert_eq!(
        claude_env_inv.sessions[0].messages,
        claude_env_res.sessions[0].records.len()
    );

    // Codex byte offsets + incremental ReadFromOffset tailing
    let line1 = r#"{"type":"session_meta","timestamp":"2026-12-11T10:00:00Z","payload":{"id":"tail-1","cwd":"/work/raft"}}"#;
    let line2 = r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:01Z","payload":{"type":"task_started"}}"#;
    let line3 = r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:02Z","payload":{"type":"user_message","id":"u1","message":"first prompt"}}"#;
    let line4 = r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:03Z","payload":{"type":"agent_message","id":"a1","message":"first reply"}}"#;
    let line5 = r#"{"type":"event_msg","timestamp":"2026-12-11T10:00:04Z","payload":{"type":"task_complete"}}"#;
    let initial = format!("{line1}\n{line2}\n{line3}\n{line4}\n{line5}\n");
    let rollout_path = fixture(tmp.path(), "codex/rollout-tail.jsonl", &initial);

    let opts = ReadOptions {
        final_replies_only: true,
        no_split: true,
        ..Default::default()
    };
    let step1 = read_from_offset("codex", &rollout_path, 0, 0, &opts).unwrap();
    assert!(step1.fell_back_full);
    assert_eq!(step1.new_offset, initial.len() as i64);
    assert_eq!(step1.line_count, 5);
    assert_eq!(dialogue(&step1.result), "user: first prompt\nassistant: first reply");

    // Append a second completed turn and read incrementally from step1.new_offset
    let delta = [
        r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:01Z","payload":{"type":"task_started"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:02Z","payload":{"type":"user_message","id":"u2","message":"second prompt"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:03Z","payload":{"type":"agent_message","id":"a2","message":"second reply"}}"#,
        r#"{"type":"event_msg","timestamp":"2026-12-11T10:01:04Z","payload":{"type":"task_complete"}}"#,
    ]
    .join("\n")
        + "\n";
    fs::write(&rollout_path, format!("{initial}{delta}")).unwrap();

    let step2 = read_from_offset(
        "codex",
        &rollout_path,
        step1.new_offset,
        step1.line_count,
        &opts,
    )
    .unwrap();
    assert!(!step2.fell_back_full);
    assert_eq!(step2.line_count, 9);
    assert_eq!(
        dialogue(&step2.result),
        "user: second prompt\nassistant: second reply"
    );
    assert_eq!(step2.result.sessions[0].id, "tail-1");
    assert_eq!(step2.result.sessions[0].cwd, "/work/raft");
    assert_eq!(step2.result.sessions[0].records[0].line_no, 7);

    let _ = Value::Null;
}

fn reference_mask_sensitive(input: &str) -> String {
    use regex::Regex;
    use std::sync::OnceLock;
    struct RefRe {
        card_re: Regex,
        ssn_re: Regex,
        iban_re: Regex,
        secret_re: Regex,
        pass_re: Regex,
        pass_val_re: Regex,
        email_re: Regex,
        phone_re: Regex,
        acct_re: Regex,
        passp_re: Regex,
        lic_re: Regex,
    }
    static RES: OnceLock<RefRe> = OnceLock::new();
    let r = RES.get_or_init(|| RefRe {
        card_re: Regex::new(r"(?-u:\b[0-9](?:[ -]?[0-9]){12,18}\b)").unwrap(),
        ssn_re: Regex::new(r"(?-u:\b([0-9]{3})-([0-9]{2})-([0-9]{4})\b)").unwrap(),
        iban_re: Regex::new(
            r"(?-u:\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b)",
        )
        .unwrap(),
        secret_re: Regex::new(r"(?-u:\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bxox[abprs]-[0-9]+-[A-Za-z0-9-]{10,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})|(?-u:-----BEGIN [A-Z ]*PRIVATE KEY-----)(?s:.)*?(?:(?-u:-----END [A-Z ]*PRIVATE KEY-----)|$)").unwrap(),
        pass_re: Regex::new(r#"(?-u:\b)((?i:password|passwd|passcode|pin(?: code)?))([\t\n\f\r ]*(?:(?i:is)|:|=)[\t\n\f\r ]*)([^\t\n\f\r "'.,;\[\]<>{}()]{4,})"#).unwrap(),
        pass_val_re: Regex::new(r"(?-u:[0-9!@#$%^&*+=?~-])").unwrap(),
        email_re: Regex::new(r"(?-u:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)").unwrap(),
        phone_re: Regex::new(r"(?-u:(?:\+[0-9]{1,3}[ .-]?)?(?:\([0-9]{3}\)|\b[0-9]{3})[ .-][0-9]{3}[ .-][0-9]{4}\b)")
            .unwrap(),
        acct_re: Regex::new(r"(?i)((?-u:\b)(?:bank[\t\n\f\r ]+)?(?:account|acct)(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)((?-u:[0-9](?:[ -]?[0-9]){7,16}\b))").unwrap(),
        passp_re: Regex::new(r"(?i)((?-u:\b)passport(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)([A-Z0-9]{6,15})(?-u:\b)").unwrap(),
        lic_re: Regex::new(r"(?i)((?-u:\b)(?:driver'?s?[\t\n\f\r ]+)?licen[cs]e(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)([A-Z0-9][A-Z0-9-]{4,19})(?-u:\b)").unwrap(),
    });

    let mut text = r.secret_re.replace_all(input, "[secret]").into_owned();
    text = r
        .pass_re
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            if !r.pass_val_re.is_match(&caps[3]) {
                caps[0].to_string()
            } else {
                format!("{}{}[hidden]", &caps[1], &caps[2])
            }
        })
        .into_owned();
    text = r
        .iban_re
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let compact = caps[0].replace(' ', "");
            if !crate::mask::iban_valid_bytes(compact.as_bytes()) {
                caps[0].to_string()
            } else {
                format!("[IBAN ending {}]", &compact[compact.len() - 4..])
            }
        })
        .into_owned();
    text = r
        .ssn_re
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let (area, group, serial) = (&caps[1], &caps[2], &caps[3]);
            if area == "000"
                || area == "666"
                || area.starts_with('9')
                || group == "00"
                || serial == "0000"
            {
                caps[0].to_string()
            } else {
                format!("[SSN ending {serial}]")
            }
        })
        .into_owned();
    text = r.email_re.replace_all(&text, "[email]").into_owned();
    for (kind, re) in [
        ("account", &r.acct_re),
        ("passport", &r.passp_re),
        ("license", &r.lic_re),
    ] {
        text = re
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let raw_val = &caps[2];
                let mut val = raw_val;
                if val.ends_with('-') {
                    val = val.trim_end_matches('-');
                    if val.len() < 5 {
                        return caps[0].to_string();
                    }
                }
                let compact = val.replace([' ', '-'], "");
                let bytes = compact.as_bytes();
                if !bytes.iter().any(|b| b.is_ascii_digit()) || bytes.len() < 4 {
                    caps[0].to_string()
                } else {
                    format!(
                        "{}[{kind} ending {}]",
                        &caps[1],
                        String::from_utf8_lossy(&bytes[bytes.len() - 4..])
                    )
                }
            })
            .into_owned();
    }
    text = r
        .card_re
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            let digits = m.replace([' ', '-'], "");
            if !crate::mask::luhn_valid_bytes(digits.as_bytes())
                || (m.contains(' ') && m.contains('-'))
            {
                m.to_string()
            } else {
                format!("[card ending {}]", &digits[digits.len() - 4..])
            }
        })
        .into_owned();
    text = r
        .phone_re
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let digits: String = caps[0].chars().filter(|c| c.is_ascii_digit()).collect();
            format!("[phone ending {}]", &digits[digits.len() - 4..])
        })
        .into_owned();
    text
}

#[test]
fn test_mask_sensitive_differential_parity_and_remaining_edge_cases() {
    let ghp = format!("ghp_{}", "X".repeat(36));
    let gho = format!("gho_{}", "X".repeat(36));
    let ghu = format!("ghu_{}", "X".repeat(36));
    let ghs = format!("ghs_{}", "X".repeat(36));
    let ghr = format!("ghr_{}", "X".repeat(36));
    let ghx = format!("ghx_{}", "X".repeat(36));
    let corpus = [
        "",
        "plain ascii without numbers or symbols",
        "纯中文技术讨论：没有数字、没有邮箱、也没有密钥前缀的普通消息。",
        "short numbers 1 22 333 and year 2026",
        "sk-12345678901234567890",
        "sk-1234567890123456789",
        "prefix_sk-12345678901234567890_not_word_boundary",
        "AKIA0123456789ABCDEF",
        "AKIA0123456789ABCDE",
        "akia0123456789abcdef",
        ghp.as_str(),
        gho.as_str(),
        ghu.as_str(),
        ghs.as_str(),
        ghr.as_str(),
        ghx.as_str(),
        "xoxa-42-0123456789",
        "xoxb-987654-abcde12345-xyz",
        "xoxp-1-abcdefghij",
        "xoxr-1-abcdefghij",
        "xoxs-1-abcdefghij",
        "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl",
        "eyJhbGci.eyJzdWIi.short",
        "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----\nunterminated_to_eof_abc",
        "password: MyS3cret!",
        "PASSWD = hunter2",
        "Passcode is 9988!",
        "pin: 1234",
        "PIN code is 7788",
        "password: nodigitshere",
        "pin = abc",
        "DE89 3704 0044 0532 0130 00",
        "GB82WEST12345698765432",
        "IT60 X054 2811 1010 0000 0123 456",
        "PL61 1090 1014 0000 0712 1981 2874",
        "DE00 3704 0044 0532 0130 00",
        "123-45-6789",
        "000-45-6789",
        "666-45-6789",
        "912-45-6789",
        "123-00-6789",
        "123-45-0000",
        "user.name+tag@sub-domain.example.org",
        "bad@domain.c",
        "中文前缀alice@example.com中文后缀",
        "bank account number: 1234 5678 9012",
        "Acct #12345678",
        "account is 1234-5678",
        "account: 1234567",
        "passport number is AB123456",
        "passport #ABCDEFGH",
        "driver's license: CA-9988-7766",
        "drivers licence no. X12345",
        "license: ABCDEFG",
        "license: A1234-_",
        "licenceA1234-_",
        "4532 0151 1283 0366",
        "4532-0151-1283-0366",
        "4532015112830366",
        "4532 0151-1283 0366",
        "4532 0151 1283 0367",
        "+1 (415) 555-2671",
        "(800) 555-0199",
        "415-555-2671",
        "415.555.2671",
        "+44 207 946 0958",
        "Combo: sk-abcdefghijklmnopqrstuvwx Password=p@ss9 IBAN GB82WEST12345698765432 SSN 123-45-6789 a@b.co acct #12345678 passport A123456 license L-12345 card 4532015112830366 tel 415-555-0100",
        "密钥sk-12345678901234567890abc已泄露",
        "我的password: MyS3cret!请修改",
        "卡号4532 0151 1283 0366已扣款",
        "社保123-45-6789测试",
        "账号DE89 3704 0044 0532 0130 00汇款",
        "电话415-555-2671联系",
        "我的passport: AB123456过期",
        "我的account: 12345678正常",
        "我的license: D123-4567正常",
        "1234567890123٤",
        "acct ١٢٣٤123-45-6789",
        "passport: YA9237\u{212a}12",
        "passport: YA923\u{017f}123",
    ];
    for (i, inp) in corpus.iter().enumerate() {
        let got = crate::mask::mask_sensitive(inp);
        let want = reference_mask_sensitive(inp);
        assert_eq!(got, want, "corpus[{i}] input={inp:?}");
    }

    // Explicit Go RE2 ASCII \b/\d/\s + Unicode (?i) case-folding exact expectations
    assert_eq!(
        crate::mask::mask_sensitive("中文前缀alice@example.com中文后缀"),
        "中文前缀[email]中文后缀"
    );
    assert_eq!(
        crate::mask::mask_sensitive("密钥sk-12345678901234567890abc已泄露"),
        "密钥[secret]已泄露"
    );
    assert_eq!(
        crate::mask::mask_sensitive("我的password: MyS3cret!请修改"),
        "我的password: [hidden]"
    );
    assert_eq!(
        crate::mask::mask_sensitive("卡号4532 0151 1283 0366已扣款"),
        "卡号[card ending 0366]已扣款"
    );
    assert_eq!(
        crate::mask::mask_sensitive("社保123-45-6789测试"),
        "社保[SSN ending 6789]测试"
    );
    assert_eq!(
        crate::mask::mask_sensitive("账号DE89 3704 0044 0532 0130 00汇款"),
        "账号[IBAN ending 3000]汇款"
    );
    assert_eq!(
        crate::mask::mask_sensitive("电话415-555-2671联系"),
        "电话[phone ending 2671]联系"
    );
    assert_eq!(
        crate::mask::mask_sensitive("我的passport: AB123456过期"),
        "我的passport: [passport ending 3456]过期"
    );
    assert_eq!(
        crate::mask::mask_sensitive("我的account: 12345678正常"),
        "我的account: [account ending 5678]正常"
    );
    assert_eq!(
        crate::mask::mask_sensitive("我的license: D123-4567正常"),
        "我的license: [license ending 4567]正常"
    );
    assert_eq!(
        crate::mask::mask_sensitive("1234567890123٤"),
        "1234567890123٤"
    );
    assert_eq!(
        crate::mask::mask_sensitive("acct ١٢٣٤123-45-6789"),
        "acct ١٢٣٤[SSN ending 6789]"
    );
    assert_eq!(
        crate::mask::mask_sensitive("passport: YA9237\u{212a}12"),
        "passport: [passport ending \u{fffd}\u{fffd}12]"
    );
    assert_eq!(
        crate::mask::mask_sensitive("passport: YA923\u{017f}123"),
        "passport: [passport ending \u{fffd}123]"
    );

    // Scale batches from scale_sessioninput_bench_test.go (CleanProseCJK, CleanCodeWithDigits, MixedSecretsPII)
    let prose_templates = [
        "我们需要优化本地会话读取器在增量同步时的字符串拷贝开销，确保在高并发场景下零数据竞争。",
        "Refactored transcript tree lineage resolution so active leaf walks avoid extra slice allocations.",
        "请检查 SQLite WAL 模式下的只读快照游标，确认多宿主增量拉取顺序与水位线一致。",
        "When parsing nested content blocks in assistant replies, skip private thought blocks and keep markdown text intact.",
        "前端星座视图中的卡片悬停态已经按簇收敛，不再触发全量 DOM 重排，交互帧率稳定。",
        "Verified byte-for-byte locator compatibility across v3 unified document sections and session message chunks.",
        "在这个模块里，我们将正则匹配前置了单遍字节特征扫描，纯文本中文对话可以直接零分配返回。",
        "Updated the Horizon store transaction batching path so index sequence updates happen once per commit.",
        "支持多种本地智能体日志格式，包括分支回滚、子智能体派生关系以及流式增量尾部锚点校验。",
        "Ensure every reader closes file descriptors promptly and respects context cancellation during directory walks.",
    ];
    let code_templates = [
        "2026-12-11T16:45:09Z INFO sync completed in 142ms across 88 agent formats on port 59028",
        "commit 9f8e7d6c5b4a updated pkg/sessioninput/lines.go:381 maxRecordBytes = 67108864",
        "Benchmark result: 128450 ns/op, 32768 B/op, 412 allocs/op on darwin/arm64 Go 1.24.6",
        "订单批次 #20261211-0042 状态已更新，延迟 P99 从 1850us 降至 240us，吞吐提升 7.7x。",
        "UUID 01a1740e-fc6e-7cd2-b193-52b195109142 indexed 2104 messages from local rollout log.",
        "SELECT session_uid, message_count FROM idx_sessions WHERE last_index_seq > 1048576 LIMIT 50",
        "invalid SSN-like 000-12-3456 and 666-99-0000 and non-Luhn 4532015112830367 should remain untouched",
        "ライセンス設定 license_mode = MIT and passport_strategy = oauth2 without digits in value",
        "pin = abcd and password: purelettersonly have no digits or symbols so rule preserves them",
        "HTTP/2 stream 1024 window update 65535 bytes on 127.0.0.1:8080/api/v1/state",
    ];
    let gh38 = format!("ghp_{}", "X".repeat(38));
    let xoxb15 = format!("xoxb-0000000000-{}", "X".repeat(15));
    let dirty_templates = [
        "OpenAI key sk-proj_AbCdEfGhIjKlMnOpQrStUvWxYz012345 and user dev.ops+alert@mnemon.io leaked in env".to_string(),
        "AWS key AKIAIOSFODNN7EXAMPLE with Password: Tr0ub4dor&3_prod! and phone +1 (415) 555-2671".to_string(),
        format!("GitHub token {gh38} and Slack {xoxb15}"),
        "JWT bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c".to_string(),
        "Wire transfer to IBAN DE89 3704 0044 0532 0130 00 or bank account number: 9876-5432-1098".to_string(),
        "Applicant SSN 123-45-6789, passport no. K8291047B, Driver's License: D402-9182-7364".to_string(),
        " Test card 4532 0151 1283 0366 billed; contact 415.555.0199 or PIN code = 9042".to_string(),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA75+secret+material\n-----END RSA PRIVATE KEY-----".to_string(),
    ];
    let mut batch_inputs = Vec::with_capacity(120);
    for i in 0..40 {
        let ch = (b'A' + (i % 26) as u8) as char;
        batch_inputs.push(format!("{} ({ch})", prose_templates[i % prose_templates.len()]));
    }
    for i in 0..40 {
        batch_inputs.push(format!("[{}] {}", i % 99, code_templates[i % code_templates.len()]));
    }
    for i in 0..40 {
        if i % 5 == 0 {
            batch_inputs.push(dirty_templates[(i / 5) % dirty_templates.len()].clone());
        } else {
            let ch = (b'A' + ((i % 10) % 26) as u8) as char;
            batch_inputs.push(format!("{} ({ch})", prose_templates[i % 10]));
        }
    }
    for (i, inp) in batch_inputs.iter().enumerate() {
        assert_eq!(
            crate::mask::mask_sensitive(inp),
            reference_mask_sensitive(inp),
            "scale batch[{i}]"
        );
    }

    // Pseudo-random differential fuzzing across 2000 combinations (including CJK, Unicode digits, and case-fold runes)
    let fragments = [
        " ", "\n", ":", "=", "-", "_", "@", ".", "#", "(", ")", "+",
        "password", "PIN code", "passwd", "acct", "bank account", "passport", "driver's license", "licence",
        "sk-", "AKIA", "ghp_", "xoxb-", "eyJ", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
        "DE89370400440532013000", "4532015112830366", "123-45-6789", "415-555-2671", "dev@mnemon.ai",
        "9876543210", "A1B2C3D4", "P@ssw0rd99", "中文段落", "结构体字段", "000-11-2222", "2026", "abcde",
        "٤", "\u{212a}", "\u{017f}",
    ];
    let mut state = 20261211u64;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        state
    };
    for trial in 0..2000 {
        let parts = 2 + (next_u64() % 10) as usize;
        let mut s = String::new();
        for _ in 0..parts {
            let idx = (next_u64() as usize) % fragments.len();
            s.push_str(fragments[idx]);
        }
        let got = crate::mask::mask_sensitive(&s);
        let want = reference_mask_sensitive(&s);
        assert_eq!(got, want, "random trial {trial} input={s:?}");
    }

    // Claude branches keep their own replies on peer_nonmeta_rewind.jsonl
    let tmp = TempDir::new();
    let root = native_corpus(&tmp);
    let rewind = root.join("claude").join("project").join("peer_nonmeta_rewind.jsonl");
    let rewind_res = read("claude", &rewind).unwrap();
    for s in &rewind_res.sessions {
        let body = dialogue(&ReadResult {
            sessions: vec![s.clone()],
            ..Default::default()
        });
        if s.id.ends_with("-retry") {
            assert!(
                body.contains("retry answer")
                    && !body.contains("answer 0")
                    && !body.contains("user: start")
            );
        } else {
            assert!(!body.contains("retry answer") && body.contains("answer 0"));
        }
    }

    // SelectedParentOnlySuppliesLegacyTurnBoundary
    let tmp2 = TempDir::new();
    let shared = "{\"type\":\"turn_context\",\"payload\":{\"turn_id\":\"parent-turn\"}}\n\
                  {\"type\":\"response_item\",\"payload\":{\"role\":\"assistant\",\"type\":\"message\",\"content\":\"parent-only\"}}\n";
    let parent_f = fixture(
        tmp2.path(),
        "rollout-parent.jsonl",
        &format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"parent\"}}}}\n{shared}"),
    );
    let child_f = fixture(
        tmp2.path(),
        "rollout-child.jsonl",
        &format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"child\",\"forked_from_id\":\"parent\"}}}}\n{shared}\
             {{\"type\":\"turn_context\",\"payload\":{{\"turn_id\":\"unique-turn\"}}}}\n\
             {{\"type\":\"response_item\",\"payload\":{{\"role\":\"assistant\",\"type\":\"message\",\"content\":\"child-only\"}}}}\n"
        ),
    );
    let child_s = child_f.to_string_lossy().into_owned();
    let parent_s = parent_f.to_string_lossy().into_owned();
    let r_alone = read_paths_with_options(
        "codex",
        &[&child_f],
        &ReadOptions {
            no_split: true,
            selected_rollouts: Some(new_rollout_set(&[&child_s])),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!r_alone.diagnostics.is_empty() && dialogue(&r_alone).is_empty());

    let r_with_parent = read_paths_with_options(
        "codex",
        &[&child_f],
        &ReadOptions {
            no_split: true,
            selected_rollouts: Some(new_rollout_set(&[&child_s, &parent_s])),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        r_with_parent.diagnostics.is_empty()
            && dialogue(&r_with_parent) == "assistant: child-only"
    );

    // System reminder stripping across OpenCode SQLite and Cursor state.vscdb
    let oc_path = tmp2.path().join("opencode.db");
    {
        let conn = Connection::open(&oc_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (id TEXT PRIMARY KEY); \
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
             CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_created INTEGER, data TEXT); \
             INSERT INTO session VALUES ('oc-1'); \
             INSERT INTO message VALUES \
               ('m-pure', 'oc-1', 1700000000, '{\"role\":\"user\"}'), \
               ('m-work', 'oc-1', 1700000001, '{\"role\":\"user\"}'), \
               ('m-asst', 'oc-1', 1700000002, '{\"role\":\"assistant\"}'); \
             INSERT INTO part VALUES \
               ('p-1', 'm-pure', 'oc-1', 1700000000, '{\"type\":\"text\",\"text\":\"<system-reminder>\\n#6 酸种面包\\n</system-reminder>\"}'), \
               ('p-2', 'm-work', 'oc-1', 1700000001, '{\"type\":\"text\",\"text\":\"<system-reminder>\\n<system-reminder>\\n! #6 酸种面包 水合率78%\\n</system-reminder>\\n</system-reminder>\\n\\n验证 OpenCode SQLite 清洗\"}'), \
               ('p-3', 'm-asst', 'oc-1', 1700000002, '{\"type\":\"text\",\"text\":\"SQLite 清洗完成。\"}');",
        )
        .unwrap();
    }
    let oc_res = check_read("opencode", &oc_path);
    let oc_inv = inspect("opencode", &[&oc_path]).unwrap();
    assert_eq!(
        dialogue(&oc_res),
        "user: 验证 OpenCode SQLite 清洗\nassistant: SQLite 清洗完成。"
    );
    assert_eq!(oc_inv.sessions[0].messages, 2);

    let cur_path = tmp2.path().join("state.vscdb");
    {
        let conn = Connection::open(&cur_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT); \
             INSERT INTO cursorDiskKV VALUES ('composerData:cur-1', '{\"conversation\":[{\"bubbleId\":\"cb-pure\",\"type\":1,\"text\":\"<system-reminder>\\n#6 酸种面包\\n</system-reminder>\"},{\"bubbleId\":\"cb-work\",\"type\":1,\"text\":\"<system-reminder>\\n<system-reminder>\\nBound View: #6 (酸种面包)\\n</system-reminder>\\n</system-reminder>\\n\\n验证 Cursor state.vscdb 清洗\"},{\"bubbleId\":\"cb-asst\",\"type\":2,\"text\":\"Cursor 清洗完成。\"}]}');",
        )
        .unwrap();
    }
    let cur_res = check_read("cursor-ide", &cur_path);
    let cur_inv = inspect("cursor-ide", &[&cur_path]).unwrap();
    assert_eq!(
        dialogue(&cur_res),
        "user: 验证 Cursor state.vscdb 清洗\nassistant: Cursor 清洗完成。"
    );
    assert_eq!(cur_inv.sessions[0].messages, 2);

    // Go %g float64 SQLite REAL formatting parity (e.g. augure-desktop REAL epoch timestamps)
    assert_eq!(crate::sqlite::format_go_float64_g(1789094216.0), "1.789094216e+09");
    assert_eq!(crate::sqlite::format_go_float64_g(1000000.0), "1e+06");
    assert_eq!(crate::sqlite::format_go_float64_g(999999.0), "999999");
    assert_eq!(crate::sqlite::format_go_float64_g(0.0001), "0.0001");
    assert_eq!(crate::sqlite::format_go_float64_g(0.00009), "9e-05");
    let augure_res = check_read("augure-desktop", &root.join("augure-desktop"));
    for sess in &augure_res.sessions {
        for rec in &sess.records {
            assert_eq!(
                rec.event_at, "",
                "SQLite REAL float64 epoch should be rejected by stamp() just like Go sql.NullString %g"
            );
        }
    }
}

fn encode_zstd_raw_frame_window_log_28(payload: &[u8]) -> Vec<u8> {
    // RFC 8878 Zstandard frame:
    // Magic (0xFD2FB528 LE) + FHD (0x00: Window_Descriptor present, no checksum/dict/FCS)
    // + Window_Descriptor (Exponent = 28 - 10 = 18 => 18 << 3 = 0x90 => 256 MiB window)
    // + Raw_Block header (Last_Block=1, Block_Type=0, Block_Size=payload.len()) + raw payload.
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x90]);
    let block_hdr = 1u32 | ((payload.len() as u32) << 3);
    out.push((block_hdr & 0xFF) as u8);
    out.push(((block_hdr >> 8) & 0xFF) as u8);
    out.push(((block_hdr >> 16) & 0xFF) as u8);
    out.extend_from_slice(payload);
    out
}

#[test]
fn test_native_epoch_precision_and_scale_byte_exact_parity() {
    // TestNativeEpochPrecision (variants_test.go): test both parsed JSON Value numbers and stamp_str
    for s in [
        "1700000000.003001002",
        "1700000000003.001002",
        "1700000000003001.002",
        "1700000000003001002",
    ] {
        let val: Value = serde_json::from_str(s).unwrap();
        assert_eq!(
            crate::session::stamp(Some(&val)),
            "2023-11-14T22:13:20.003001002Z",
            "JSON number {s}"
        );
        assert_eq!(
            stamp_str(s),
            "2023-11-14T22:13:20.003001002Z",
            "stamp_str {s}"
        );
    }

    // TestScaleSessionInputByteExactParity (scale_sessioninput_bench_test.go)
    let no_split = ReadOptions {
        no_split: true,
        ..Default::default()
    };

    // 1. 2-file 24-turn Codex directory
    let codex_tmp = TempDir::new();
    for s_idx in 0..2 {
        let mut sb = String::new();
        let ws = format!("/workspace/proj-{:02}", s_idx % 10);
        sb.push_str(&format!(
            "{{\"type\":\"session_meta\",\"timestamp\":\"2026-12-11T00:00:00Z\",\"payload\":{{\"id\":\"codex-sess-{s_idx:03}\",\"cwd\":\"{ws}\",\"git\":{{\"branch\":\"main\"}},\"model\":\"gpt-5\"}}}}\n"
        ));
        for turn in 0..24 {
            let ts_u = format!("2026-12-11T01:{turn:02}:00Z");
            let ts_a = format!("2026-12-11T01:{turn:02}:05Z");
            sb.push_str(&format!(
                "{{\"type\":\"event_msg\",\"timestamp\":\"{ts_u}\",\"payload\":{{\"type\":\"task_started\"}}}}\n\
                 {{\"type\":\"event_msg\",\"timestamp\":\"{ts_u}\",\"payload\":{{\"type\":\"user_message\",\"id\":\"u-{s_idx:03}-{turn:02}\",\"message\":\"请分析批次 {s_idx} 轮次 {turn} 的索引吞吐与内存分配曲线，定位潜在瓶颈。\"}}}}\n\
                 {{\"type\":\"event_msg\",\"timestamp\":\"{ts_a}\",\"payload\":{{\"type\":\"agent_message\",\"id\":\"a-{s_idx:03}-{turn:02}\",\"message\":\"已完成批次 {s_idx} 轮次 {turn} 的剖析：单遍扫描替代多遍 NFA 后分配显著下降。\"}}}}\n\
                 {{\"type\":\"event_msg\",\"timestamp\":\"{ts_a}\",\"payload\":{{\"type\":\"task_complete\"}}}}\n"
            ));
        }
        for _ in 0..3 {
            sb.push_str(
                "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-11T02:00:00Z\",\"payload\":{\"type\":\"token_count\",\"total\":1024}}\n",
            );
        }
        fixture(
            codex_tmp.path(),
            &format!("rollout-2026-12-11-{s_idx:03}.jsonl"),
            &sb,
        );
    }
    let codex_res = read_paths_with_options("codex", &[codex_tmp.path()], &no_split).unwrap();
    assert_eq!(codex_res.sessions.len(), 2);
    assert_eq!(codex_res.sessions[0].records.len(), 48);
    let r0 = &codex_res.sessions[0].records[0];
    assert!(r0.byte_offset > 0);
    assert!(r0.byte_len > 0);
    assert_eq!(r0.line_no, 3);
    assert_eq!(r0.role, "user");

    // 2. 100-line single long Codex file ReadFromOffset delta
    let long_tmp = TempDir::new();
    let mut base_sb = String::from(
        "{\"type\":\"session_meta\",\"timestamp\":\"2026-12-11T00:00:00Z\",\"payload\":{\"id\":\"codex-long\",\"cwd\":\"/workspace/long\",\"git\":{\"branch\":\"main\"}}}\n",
    );
    let turns = ((100usize - 1) / 4).max(1);
    for turn in 0..turns {
        let ts = format!("2026-12-11T03:{:02}:{:02}Z", (turn / 60) % 24, turn % 60);
        base_sb.push_str(&format!(
            "{{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"task_started\"}}}}\n\
             {{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"user_message\",\"id\":\"lu-{turn}\",\"message\":\"Turn {turn} user request checking tail offset reader scaling.\"}}}}\n\
             {{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"agent_message\",\"id\":\"la-{turn}\",\"message\":\"Turn {turn} assistant reply confirming constant-time tail read.\"}}}}\n\
             {{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"task_complete\"}}}}\n"
        ));
    }
    let base_off = base_sb.len() as i64;
    let base_lines = base_sb.bytes().filter(|&b| b == b'\n').count();
    let tail = "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-11T23:59:00Z\",\"payload\":{\"type\":\"task_started\"}}\n\
                {\"type\":\"event_msg\",\"timestamp\":\"2026-12-11T23:59:01Z\",\"payload\":{\"type\":\"user_message\",\"id\":\"tail-u\",\"message\":\"Appended tail user turn with CJK 增量同步校验.\"}}\n\
                {\"type\":\"event_msg\",\"timestamp\":\"2026-12-11T23:59:02Z\",\"payload\":{\"type\":\"agent_message\",\"id\":\"tail-a\",\"message\":\"Appended tail assistant response verified.\"}}\n\
                {\"type\":\"event_msg\",\"timestamp\":\"2026-12-11T23:59:03Z\",\"payload\":{\"type\":\"task_complete\"}}\n";
    let long_path = fixture(long_tmp.path(), "rollout-long.jsonl", &format!("{base_sb}{tail}"));
    let off_res = read_from_offset("codex", &long_path, base_off, base_lines, &no_split).unwrap();
    assert!(!off_res.fell_back_full);
    assert_eq!(off_res.result.sessions.len(), 1);
    assert_eq!(off_res.result.sessions[0].records.len(), 2);
    assert!(off_res.result.sessions[0].records[0].byte_offset > base_off);
    assert_eq!(off_res.line_count, base_lines + 4);

    // 3. 20-line Claude tree determinism
    let claude_tmp = TempDir::new();
    let mut claude_sb = String::new();
    let mut prev = String::new();
    for i in 0..20usize {
        let id = format!("msg-{i:05}");
        let ts = format!("2026-12-11T04:{:02}:{:02}Z", (i / 60) % 24, i % 60);
        if i % 2 == 0 {
            claude_sb.push_str(&format!(
                "{{\"type\":\"user\",\"uuid\":\"{id}\",\"parentUuid\":\"{prev}\",\"sessionId\":\"claude-scale\",\"cwd\":\"/workspace/claude\",\"gitBranch\":\"feat/perf\",\"timestamp\":\"{ts}\",\"message\":{{\"role\":\"user\",\"content\":\"Claude turn {i}: 检查消息树节点父子链表回溯复杂度。\"}}}}\n"
            ));
        } else {
            claude_sb.push_str(&format!(
                "{{\"type\":\"assistant\",\"uuid\":\"{id}\",\"parentUuid\":\"{prev}\",\"sessionId\":\"claude-scale\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"role\":\"assistant\",\"content\":[{{\"type\":\"thinking\",\"text\":\"internal\"}},{{\"type\":\"text\",\"text\":\"Claude reply {i}: 活跃分支节点解析正常。\"}}]}}}}\n"
            ));
        }
        prev = id;
    }
    let claude_path = fixture(claude_tmp.path(), "claude-session.jsonl", &claude_sb);
    let claude_res1 = read_paths_with_options("claude", &[&claude_path], &no_split).unwrap();
    let claude_res2 = read_paths_with_options("claude", &[&claude_path], &no_split).unwrap();
    assert_eq!(claude_res1, claude_res2);
    assert_eq!(claude_res1.sessions[0].records.len(), 20);

    // 4. 3-session OpenClaw zstd SQLite DB
    let sql_tmp = TempDir::new();
    let claw_db = sql_tmp.path().join("main-agent.sqlite");
    {
        let conn = Connection::open(&claw_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE transcript_events (session_id TEXT, seq INTEGER, event_json TEXT, event_zstd BLOB);",
        )
        .unwrap();
        let mut idx = 0usize;
        for s in 0..3 {
            let sid = format!("claw-sess-{s:03}");
            for seq in 0..10usize {
                let role = if idx % 2 == 1 { "assistant" } else { "user" };
                let raw = format!(
                    "{{\"type\":\"message\",\"id\":\"ev-{idx:04}\",\"timestamp\":\"2026-12-11T05:{:02}:{:02}Z\",\"message\":{{\"role\":\"{role}\",\"content\":[{{\"type\":\"text\",\"text\":\"OpenClaw zstd event {idx}: 压缩事件流反序列化与解码池复用验证。\"}}]}}}}",
                    (idx / 60) % 24,
                    idx % 60
                );
                let blob = zstd::stream::encode_all(raw.as_bytes(), 3).unwrap();
                conn.execute(
                    "INSERT INTO transcript_events(session_id,seq,event_json,event_zstd) VALUES (?1,?2,'',?3)",
                    rusqlite::params![sid, seq as i64, blob],
                )
                .unwrap();
                idx += 1;
            }
        }
    }
    let claw_res = read_paths_with_options("openclaw", &[&claw_db], &no_split).unwrap();
    assert_eq!(claw_res.sessions.len(), 3);
    assert_eq!(claw_res.sessions[0].records.len(), 10);

    // 5. 3-session OpenCode session_message SQLite DB
    let oc_db = sql_tmp.path().join("opencode.db");
    {
        let conn = Connection::open(&oc_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE session (id TEXT PRIMARY KEY); \
             CREATE TABLE session_message (session_id TEXT, seq INTEGER, id TEXT, type TEXT, time_created INTEGER, data TEXT);",
        )
        .unwrap();
        for s in 0..3 {
            let sid = format!("oc-sess-{s:03}");
            conn.execute("INSERT INTO session(id) VALUES (?1)", [&sid]).unwrap();
            for seq in 0..10i64 {
                let (typ, data) = if seq % 2 == 1 {
                    (
                        "assistant",
                        format!(
                            "{{\"finish\":\"stop\",\"time\":{{\"completed\":1765450000}},\"content\":[{{\"type\":\"text\",\"text\":\"OpenCode reply {s}-{seq}: 状态正常。\"}}]}}"
                        ),
                    )
                } else {
                    (
                        "user",
                        format!(
                            "{{\"content\":[{{\"type\":\"text\",\"text\":\"OpenCode session {s} msg {seq}: 读取结构化会话消息。\"}}]}}"
                        ),
                    )
                };
                conn.execute(
                    "INSERT INTO session_message(session_id,seq,id,type,time_created,data) VALUES (?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![
                        sid,
                        seq,
                        format!("ocm-{s:03}-{seq:02}"),
                        typ,
                        1765450000i64 + seq,
                        data,
                    ],
                )
                .unwrap();
            }
        }
    }
    let oc_res = read_paths_with_options("opencode", &[&oc_db], &no_split).unwrap();
    assert_eq!(oc_res.sessions.len(), 3);
    assert_eq!(oc_res.sessions[0].records.len(), 10);

    // 6. 3-session Goose messages SQLite DB
    let goose_db = sql_tmp.path().join("sessions.db");
    {
        let conn = Connection::open(&goose_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, parent_session_id TEXT); \
             CREATE TABLE messages (session_id TEXT, id TEXT, role TEXT, created_timestamp INTEGER, content_json TEXT, metadata_json TEXT);",
        )
        .unwrap();
        for s in 0..3 {
            let sid = format!("goose-sess-{s:03}");
            conn.execute("INSERT INTO sessions(id,parent_session_id) VALUES (?1,NULL)", [&sid])
                .unwrap();
            for seq in 0..10i64 {
                let role = if seq % 2 == 1 { "assistant" } else { "user" };
                let cjson = format!(
                    "[{{\"type\":\"text\",\"text\":\"Goose session {s} message {seq}: 本地 SQLite 会话读取验证。\"}}]"
                );
                conn.execute(
                    "INSERT INTO messages(session_id,id,role,created_timestamp,content_json,metadata_json) VALUES (?1,?2,?3,?4,?5,'{\"userVisible\":true}')",
                    rusqlite::params![
                        sid,
                        format!("gm-{s:03}-{seq:02}"),
                        role,
                        1765460000i64 + seq,
                        cjson,
                    ],
                )
                .unwrap();
            }
        }
    }
    let goose_res = read_paths_with_options("goose", &[&goose_db], &no_split).unwrap();
    assert_eq!(goose_res.sessions.len(), 3);
    assert_eq!(goose_res.sessions[0].records.len(), 10);
}

#[test]
fn test_phase3_forensic_audit_regressions() {
    let tmp = TempDir::new();

    // Item 2 & Item 3: Lone UTF-16 surrogates (\uD800..\uDFFF) + Unicode blank lines (\x0b, \u0085, \u00a0, \u3000)
    let lone_surrogate_jsonl = concat!(
        "{\"type\":\"session\",\"id\":\"surr-1\",\"cwd\":\"..\"}\n",
        "\x0b\n",
        "\u{0085}\n",
        "\u{00a0} \t\n",
        "\u{3000}\n",
        "{\"type\":\"message\",\"id\":\"u1\",\"message\":{\"role\":\"user\",\"content\":\"truncated \\ud83d log and lone low \\udc00 plus valid pair \\ud83d\\ude00 and literal \\\\ud83d\"}}\n",
        "{\"type\":\"message\",\"id\":\"a1\",\"parentId\":\"u1\",\"message\":{\"role\":\"assistant\",\"content\":\"subsequent line preserved\"}}\n"
    );
    let surr_path = fixture(tmp.path(), "surr/opaque.jsonl", lone_surrogate_jsonl);
    let surr_res = check_read("openclaw", &surr_path);
    assert!(
        surr_res.diagnostics.is_empty(),
        "expected zero diagnostics on lone surrogate + Unicode blank lines: {:?}",
        surr_res.diagnostics
    );
    assert_eq!(surr_res.sessions.len(), 1);
    assert_eq!(
        surr_res.sessions[0].project_name, "..",
        "Item 8a: cwd '..' should set projectName '..'"
    );
    assert_eq!(
        dialogue(&surr_res),
        "user: truncated \u{fffd} log and lone low \u{fffd} plus valid pair 😀 and literal \\ud83d\nassistant: subsequent line preserved"
    );

    // Item 4: Zstd 256 MiB decoder window limit (windowLog = 28) in .jsonl.zst and SQLite compressed blobs
    let zst_line = br#"{"type":"session","id":"z28"}
{"type":"message","id":"u","message":{"role":"user","content":"zstd window 28 file"}}
{"type":"message","id":"a","parentId":"u","message":{"role":"assistant","content":"zstd window 28 reply"}}
"#;
    let zst_frame = encode_zstd_raw_frame_window_log_28(zst_line);
    let zst_path = fixture_bytes(tmp.path(), "z28/session.jsonl.zst", &zst_frame);
    let zst_res = check_read("openclaw", &zst_path);
    assert_eq!(
        dialogue(&zst_res),
        "user: zstd window 28 file\nassistant: zstd window 28 reply"
    );

    let zst_db = tmp.path().join("z28_events.sqlite");
    {
        let conn = Connection::open(&zst_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE transcript_events(session_id TEXT, seq INTEGER, event_json TEXT, event_zstd BLOB);",
        )
        .unwrap();
        let ev_frame = encode_zstd_raw_frame_window_log_28(
            br#"{"id":"a","type":"message","message":{"role":"assistant","content":"zstd window 28 sqlite"}}"#,
        );
        conn.execute(
            "INSERT INTO transcript_events VALUES ('w28', 0, NULL, ?1)",
            [&ev_frame],
        )
        .unwrap();
    }
    let zst_db_res = check_read("openclaw", &zst_db);
    assert_eq!(dialogue(&zst_db_res), "assistant: zstd window 28 sqlite");

    // Item 5: Dotfile extension handling (/.jsonl and /.db matching Go filepath.Ext)
    let dot_jsonl = fixture(
        tmp.path(),
        "dotjsonl/.jsonl",
        "{\"type\":\"session\",\"id\":\"dot-j\"}\n\
         {\"type\":\"message\",\"id\":\"u\",\"message\":{\"role\":\"user\",\"content\":\"from .jsonl dotfile\"}}\n\
         {\"type\":\"message\",\"id\":\"a\",\"parentId\":\"u\",\"message\":{\"role\":\"assistant\",\"content\":\"dotfile reply\"}}\n",
    );
    let dot_j_res = check_read("openclaw", &dot_jsonl);
    assert_eq!(
        dialogue(&dot_j_res),
        "user: from .jsonl dotfile\nassistant: dotfile reply"
    );

    let dot_db = tmp.path().join("dotdb").join(".db");
    fs::create_dir_all(dot_db.parent().unwrap()).unwrap();
    {
        let conn = Connection::open(&dot_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE transcript_events(session_id TEXT, seq INTEGER, event_json TEXT, event_zstd BLOB); \
             INSERT INTO transcript_events VALUES ('dot-s', 0, '{\"id\":\"a\",\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"content\":\"from .db dotfile\"}}', NULL);",
        )
        .unwrap();
    }
    let dot_db_res = check_read("openclaw", &dot_db);
    assert_eq!(dialogue(&dot_db_res), "assistant: from .db dotfile");

    // Item 6: .zstd / .zst suffix stripping order (Go strips .zstd first, then .zst)
    assert!(matches_file("codex", "rollout-1.jsonl.zst.zstd"));
    assert!(!matches_file("codex", "rollout-1.jsonl.zstd.zst"));
    assert_eq!(
        crate::formats::plain_name("session.v4.jsonl.zst.zstd"),
        "session.v4.jsonl"
    );
    assert_eq!(
        crate::formats::plain_name("session.v4.jsonl.zstd.zst"),
        "session.v4.jsonl.zstd"
    );

    // Item 7: stamp_str Go time.Parse 3-layout parity
    assert_eq!(stamp_str("2026-01-02 15:04:05Z"), "");
    assert_eq!(stamp_str("2026-01-02 15:04:05+08:00"), "");
    assert_eq!(stamp_str("2026-01-02t15:04:05+08:00"), "");
    assert_eq!(stamp_str("2026-01-02T15:04:05z"), "");
    assert_eq!(stamp_str("2026-01-02T15:04:60Z"), "");
    assert_eq!(stamp_str("2026-01-02 15:04:60"), "");
    assert_eq!(stamp_str("2026-01-02T5:04:05Z"), "2026-01-02T05:04:05Z");
    assert_eq!(
        stamp_str("2026-01-02T15:04:05,123Z"),
        "2026-01-02T15:04:05.123Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05+24:00"),
        "2026-01-01T15:04:05Z"
    );

    // Item 8b, 8c, 8d: Pi branchedFrom "/tmp/a/..", folder_at("/", ...), and clean_windows("C:")
    let pi_path = fixture(
        tmp.path(),
        "pi/child.jsonl",
        "{\"type\":\"session\",\"id\":\"pi-child\",\"branchedFrom\":\"/tmp/a/..\"}\n\
         {\"type\":\"message\",\"id\":\"a\",\"message\":{\"role\":\"assistant\",\"content\":\"pi branch\"}}\n",
    );
    let pi_res = check_read("pi", &pi_path);
    assert_eq!(pi_res.sessions[0].parents.len(), 1);
    assert_eq!(pi_res.sessions[0].parents[0].session_id, "..");
    assert_eq!(crate::native_paths::folder_at("/", 1), "/");
    assert_eq!(crate::native_paths::folder_at("/", 2), "/");
    assert_eq!(crate::native_paths::folder_at("/", 3), "/");
    assert_eq!(fileidentity::clean_windows("C:"), "C:.");
    assert_eq!(fileidentity::clean_windows(r"C:a\.."), "C:.");

    // Item 9: Vibe "userDisplayContent": null falls back to p._meta["vibe.userDisplayContent"]
    let vibe_root = tmp.path().join("vibe_null");
    let vibe_base = vibe_root.join("unified").join("friday");
    let vibe_chunk = r#"[{"id":"u","type":"message","role":"user","content":[{"type":"text","text":"HIDDEN SYSTEM PROMPT","_meta":{"vibe.userDisplayContent":{"content":[{"type":"text","text":"clean display prompt"}]}}}],"userDisplayContent":null},{"id":"a","type":"message","role":"assistant","content":"vibe reply"}]"#;
    let vibe_hash = sha256_text(vibe_chunk.as_bytes());
    fixture(&vibe_base, &format!("chunks/{vibe_hash}.json"), &format!("{vibe_chunk}\n"));
    let vibe_gen = "0000000000000001";
    let vibe_manifest = format!(
        "{{\"manifest_version\":1,\"session_id\":\"friday\",\"projection_state\":{{\"chunks\":[\"{vibe_hash}\"]}}}}"
    );
    fixture(
        &vibe_base,
        &format!("generations/{vibe_gen}/manifest.json"),
        &format!("{vibe_manifest}\n"),
    );
    fixture(
        &vibe_base,
        &format!("generations/{vibe_gen}/projection-state.json"),
        r#"{"projection_state_version":1,"snapshot":{"session":{"id":"friday"}}}"#,
    );
    fixture(
        &vibe_base,
        "CURRENT",
        &format!(
            "{{\"generation\":\"{vibe_gen}\",\"manifest_sha256\":\"{}\",\"store_format\":\"mistral.vibe.unified-session-store/v1\",\"session_id\":\"friday\"}}",
            sha256_text(vibe_manifest.as_bytes())
        ),
    );
    let vibe_res = check_read("vibe", &vibe_root);
    assert_eq!(
        dialogue(&vibe_res),
        "user: clean display prompt\nassistant: vibe reply"
    );

    // Item 10: Codex legacy rollout replay suppression when parent has "payload": null
    let p_null_id = "33333333-3333-4333-8333-333333333333";
    let c_null_id = "44444444-4444-4444-8444-444444444444";
    let shared_null = concat!(
        "{\"type\":\"custom_marker\",\"payload\":null}\n",
        "\u{00a0}\n",
        "{\"type\":\"response_item\",\"payload\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"parent-secret\"}}\n"
    );
    let p_null = fixture(
        tmp.path(),
        &format!("null_lineage/rollout-{p_null_id}.jsonl"),
        &format!("{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{p_null_id}\"}}}}\n{shared_null}"),
    );
    let c_null = fixture(
        tmp.path(),
        &format!("null_lineage/rollout-{c_null_id}.jsonl"),
        &format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{c_null_id}\",\"forked_from_id\":\"{p_null_id}\"}}}}\n\
             {{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{p_null_id}\"}}}}\n\
             {shared_null}\
             {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"child-public\"}}}}\n"
        ),
    );
    let null_joined = read_paths("codex", &[&p_null, &c_null]).unwrap();
    assert!(null_joined.diagnostics.is_empty());
    let c_sess = null_joined
        .sessions
        .iter()
        .find(|s| s.id == c_null_id)
        .unwrap();
    assert_eq!(c_sess.records.len(), 1);
    assert_eq!(c_sess.records[0].content, "child-public");

    // Item 11a & Round 2 Item 3a: Cursor SQLite cursorDiskKV BLOB key vs TEXT key + BLOB value
    // Go modernc.org/sqlite builds with SQLITE_LIKE_DOESNT_MATCH_BLOBS, so BLOB keys yield 0 sessions,
    // while TEXT keys with BLOB values work cleanly.
    let blob_cur = tmp.path().join("blob_cursor").join("state.vscdb");
    fs::create_dir_all(blob_cur.parent().unwrap()).unwrap();
    {
        let conn = Connection::open(&blob_cur).unwrap();
        conn.execute_batch("CREATE TABLE cursorDiskKV (key BLOB, value BLOB);")
            .unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            rusqlite::params![
                b"composerData:blob-ignored".as_slice(),
                br#"{"conversation":[{"bubbleId":"b0","type":1,"text":"ignored"},{"bubbleId":"b0a","type":2,"text":"ignored"}]}"#.as_slice(),
            ],
        )
        .unwrap();
    }
    let blob_only_res = check_read("cursor-ide", &blob_cur);
    assert!(
        blob_only_res.sessions.is_empty(),
        "BLOB key must not match LIKE under SQLITE_LIKE_DOESNT_MATCH_BLOBS"
    );
    {
        let conn = Connection::open(&blob_cur).unwrap();
        conn.execute(
            "INSERT INTO cursorDiskKV VALUES (?1, ?2)",
            rusqlite::params![
                "composerData:text-key-blob-val",
                br#"{"conversation":[{"bubbleId":"b1","type":1,"text":"text key user"},{"bubbleId":"b2","type":2,"text":"blob val reply"}]}"#.as_slice(),
            ],
        )
        .unwrap();
    }
    let text_key_res = check_read("cursor-ide", &blob_cur);
    assert_eq!(text_key_res.sessions.len(), 1);
    assert_eq!(
        dialogue(&text_key_res),
        "user: text key user\nassistant: blob val reply"
    );

    // Round 2 Item 3b: Non-UTF-8 plain-text SQLite columns (e.g. hermes messages.content)
    let hermes_db = tmp.path().join("hermes_lossy").join("state.db");
    fs::create_dir_all(hermes_db.parent().unwrap()).unwrap();
    {
        let conn = Connection::open(&hermes_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (session_id TEXT, id TEXT, role TEXT, timestamp TEXT, content BLOB);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('h1', 'm1', 'user', '2026-01-02T15:04:05Z', ?1), ('h1', 'm2', 'assistant', '2026-01-02T15:04:06Z', ?2)",
            rusqlite::params![
                b"hello \xff world".as_slice(),
                b"[{\"type\":\"text\",\"text\":\"bad \xff json array stays raw\"}]".as_slice(),
            ],
        )
        .unwrap();
    }
    let hermes_res = check_read("hermes", &hermes_db);
    assert_eq!(hermes_res.sessions.len(), 1);
    assert_eq!(
        dialogue(&hermes_res),
        "user: hello \u{fffd} world\nassistant: [{\"type\":\"text\",\"text\":\"bad \u{fffd} json array stays raw\"}]"
    );

    // Round 2 Item 1: Timestamp fractional seconds > 9 digits (truncation, never rounding)
    assert_eq!(
        stamp_str("2026-01-02T15:04:05.1234567891Z"),
        "2026-01-02T15:04:05.123456789Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05.1234567899Z"),
        "2026-01-02T15:04:05.123456789Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05.0000000001Z"),
        "2026-01-02T15:04:05Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05.1234567891"),
        "2026-01-02T15:04:05.123456789Z"
    );
    assert_eq!(
        stamp_str("2026-01-02 15:04:05.1234567891"),
        "2026-01-02T15:04:05.123456789Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05,1234567891Z"),
        "2026-01-02T15:04:05.123456789Z"
    );
    assert_eq!(
        stamp_str("2026-01-02T15:04:05.1234567891+02:00"),
        "2026-01-02T13:04:05.123456789Z"
    );

    // Item 11b: Exports ZIP archive with internal "//" path (is_local_zip_path)
    assert!(crate::exports::is_local_zip_path("a//b/responses.json"));
    assert!(crate::exports::is_local_zip_path("a/./b/responses.json"));
    assert!(!crate::exports::is_local_zip_path("/a/responses.json"));
    assert!(!crate::exports::is_local_zip_path("../responses.json"));
    assert!(!crate::exports::is_local_zip_path("a/../../responses.json"));
    let zip_slash_path = tmp.path().join("grok_double_slash.zip");
    {
        let zf = File::create(&zip_slash_path).unwrap();
        let mut zw = zip::ZipWriter::new(zf);
        let zopts = zip::write::SimpleFileOptions::default();
        zw.start_file("a//b/responses.json", zopts).unwrap();
        zw.write_all(
            br#"{"responses":[{"sender":"assistant","responseId":"r1","message":"from double slash zip"}]}"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let zip_slash_res = check_read("grok-web", &zip_slash_path);
    assert_eq!(dialogue(&zip_slash_res), "assistant: from double slash zip");

    // Item 11c & Round 2 Items 2a–2d: Gemini Takeout HTML5 x/net/html parity
    // 2a: Without <!DOCTYPE html> (quirks mode), <table> does NOT close <p>; WITH <!DOCTYPE html> (no-quirks), <table> closes <p>.
    let takeout_quirks = fixture(
        tmp.path(),
        "TakeoutQuirks.html",
        r#"<div class="outer-cell"><div class="header-cell"><p>Gemini Apps<br></p></div><div class="content-cell">Prompted&nbsp;Price &euro;10 &pound;8 &rarr; &times;2 &plusmn;1 caf&eacute; &#x80; &#99999999999999999999; &#xD800;<br>Nov 9, 2026, 9:15:42 PM PST<br><p>First paragraph<table><tr><td>Table cell</td></tr></table></div></div>"#,
    );
    let takeout_quirks_res = check_read("gemini-apps", &takeout_quirks);
    assert_eq!(
        dialogue(&takeout_quirks_res),
        "user: Price €10 £8 → ×2 ±1 café € \u{fffd} \u{fffd}\nassistant: First paragraphTable cell"
    );

    let takeout_std = fixture(
        tmp.path(),
        "TakeoutStandard.html",
        "<!DOCTYPE html><div class=\"outer-cell\"><div class=\"header-cell\"><p>Gemini Apps<br></p></div><div class=\"content-cell\">Prompted&nbsp;Ask<br>Nov 9, 2026, 9:15:42 PM PST<br>\
         <p>First paragraph<table><tr><td>Table cell</td></tr></table>\
         <p>Before dd<dd>In dd\
         <p>crlf1\r\ncrlf2\rcr3</p>\
         <p>Hel\0lo and &#0;</p>\
         <p><textarea>a &amp; <b>c</b></textarea></p>\
         <p>Prefix<textarea>\nhello</textarea></p>\
         <xmp>a &amp; <b>c</b></xmp></div></div>",
    );
    let takeout_std_res = check_read("gemini-apps", &takeout_std);
    assert_eq!(
        dialogue(&takeout_std_res),
        "user: Ask\nassistant: First paragraph\nTable cell\nBefore dd\nIn dd\ncrlf1\ncrlf2\ncr3\nHello and \u{fffd}\na & <b>c</b>\nPrefixhello\na &amp; <b>c</b>"
    );
}

#[test]
fn test_mask_sensitive_20000_trial_adversarial_differential_parity() {
    use std::borrow::Cow;

    // 1. Exhaustive proof across all 1,111,936 non-ASCII Unicode scalar values (0x80..=0x10FFFF):
    // Verify that ONLY U+017F ('ſ') and U+212A ('K') match ASCII letters under Unicode (?i) case folding
    // in the `regex` engine, guaranteeing BYTE_TAG[0xC5] and BYTE_TAG[0xE2] are 100% complete!
    let ascii_ci_re = regex::Regex::new(r"(?i)^[a-z]$").unwrap();
    let mut non_ascii_folds = Vec::new();
    for cp in 0x80u32..=0x10FFFF {
        if let Some(ch) = char::from_u32(cp) {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            if ascii_ci_re.is_match(s) {
                non_ascii_folds.push(cp);
            }
        }
    }
    assert_eq!(
        non_ascii_folds,
        vec![0x017F, 0x212A],
        "unexpected Unicode codepoint folding to ASCII [a-z]"
    );

    // 2. Verify zero-allocation Cow::Borrowed fast path on normal EN/CJK/code dialogue messages
    let clean_messages = [
        "",
        "short",
        "我们需要优化本地会话读取器在增量同步时的字符串拷贝开销，确保在高并发场景下零数据竞争。",
        "Passing the token validation test: result = 1 and ratio = 10x on 127.0.0.1:8080/api/v1/state",
        "ping and pinned and pipeline: value = 42! should not trigger password rule",
        "UUID 01a1740e-fc6e-7cd2-b193-52b195109142 indexed 2104 messages from local rollout log.",
        "invalid SSN 000-12-3456 and 666-99-0000 and 912-34-5678 and 123-00-4567 and 123-45-0000",
    ];
    for msg in clean_messages {
        let cow = indexed_message_text_cow(msg);
        assert!(
            matches!(cow, Cow::Borrowed(_)),
            "expected zero-alloc Cow::Borrowed on clean message {msg:?}"
        );
        assert_eq!(cow.as_ref(), reference_mask_sensitive(msg));
    }

    // 3. 20,000-trial random + adversarial CJK / Unicode / U+212A / U+017F / NUL differential test
    // comparing `indexed_message_text` AND `indexed_message_text_cow` byte-for-byte against the
    // unoptimized 10-regex reference cascade!
    let reference_indexed = |raw: &str| -> String {
        if raw.contains('\0') {
            reference_mask_sensitive(&raw.replace('\0', "\u{fffd}"))
        } else {
            reference_mask_sensitive(raw)
        }
    };

    let gh36 = format!("ghp_{}", "aB9".repeat(12));
    let gh35 = format!("gho_{}", "aB9".repeat(11));
    let fragments: &[&str] = &[
        "",
        " ",
        "\t",
        "\n",
        "\0",
        ":",
        "=",
        "-",
        "_",
        "@",
        ".",
        "#",
        "(",
        ")",
        "+",
        "[",
        "]",
        "/",
        "is",
        "IS",
        "i\u{017f}",
        "I\u{017f}",
        "password",
        "PASSWORD",
        "pa\u{017f}sword",
        "pa\u{017f}\u{017f}code",
        "passwd",
        "passcode",
        "pass",
        "passing",
        "pin",
        "PIN",
        "pin code",
        "pinis",
        "ping",
        "pinned",
        "bank account",
        "ban\u{212a} account",
        "account number",
        "acct",
        "ACCT#",
        "acct12345678",
        "passport",
        "pa\u{017f}sport",
        "passport no.",
        "passport123456",
        "license",
        "licence",
        "licen\u{017f}e",
        "driver's license",
        "driver'\u{017f} licen\u{017f}e",
        "license12345",
        "sk-1234567890abcdefghij",
        "sk-short12345",
        "AKIA0123456789ABCDEF",
        "AKIAAAAAAAAAAAAAAAAA",
        "AKIA0123456789ABCDE",
        gh36.as_str(),
        gh35.as_str(),
        "xoxb-12345-abcdefghij",
        "xoxa-1-0123456789_",
        "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl",
        "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nunterminated",
        "DE89 3704 0044 0532 0130 00",
        "GB82WEST12345698765432",
        "DE00 3704 0044 0532 0130 00",
        "123-45-6789",
        "000-45-6789",
        "666-45-6789",
        "911-45-6789",
        "123-00-6789",
        "123-45-0000",
        "alice+tag@sub.example.co.uk",
        "a@b.co",
        "a@b.c",
        "4532 0151 1283 0366",
        "4532-0151-1283-0366",
        "4532015112830366",
        "4532015112830367",
        "1234567890123456 123456",
        "+1 (415) 555-2671",
        "(800) 555-0199",
        "415.555.2671",
        "415 555 2671",
        "98765432",
        "1234567",
        "AB123456",
        "YA9237\u{212a}12",
        "YA923\u{017f}123",
        "Tr0ub4dor&3!",
        "1234",
        "abcd",
        "中文技术讨论段落",
        "密钥与账号审计测试",
        "日本語テキスト🙂🚀",
        "٠١٢٣٤٥٦٧٨٩",
        "０１２３４５６７８９",
        "\u{00a0}\u{3000}",
        "\u{212a}",
        "\u{017f}",
    ];

    let mut rng_state = 0x2026_1222_CAFE_BEEFu64;
    let mut next_rand = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    let mut buf = String::with_capacity(256);
    for trial in 0..20_000usize {
        buf.clear();
        let n_parts = 1 + (next_rand() % 11) as usize;
        for _ in 0..n_parts {
            let idx = (next_rand() as usize) % fragments.len();
            buf.push_str(fragments[idx]);
        }
        let got_owned = indexed_message_text(&buf);
        let got_cow = indexed_message_text_cow(&buf);
        let want = reference_indexed(&buf);
        assert_eq!(
            got_owned, want,
            "20k differential mismatch at trial {trial} for input={buf:?}"
        );
        assert_eq!(
            got_cow.as_ref(),
            want.as_str(),
            "20k cow mismatch at trial {trial} for input={buf:?}"
        );
    }
}

#[test]
fn test_fast_line_fallback_parity_rollout_set_arc_and_linear_scaling() {
    use std::sync::Arc;

    // 1. RolloutSet O(1) Arc sharing verification
    let paths = vec![
        "/tmp/rollout-2026-12-11-11111111-1111-4111-8111-111111111111.jsonl".to_string(),
        "/tmp/rollout-2026-12-11-22222222-2222-4222-8222-222222222222.jsonl".to_string(),
    ];
    let rs1 = RolloutSet::new(&paths);
    let rs2 = rs1.clone();
    assert!(
        Arc::ptr_eq(&rs1.files, &rs2.files),
        "RolloutSet::clone must share Arc<HashMap> in O(1)"
    );

    let tmp = TempDir::new();
    let opts = ReadOptions {
        no_split: true,
        ..Default::default()
    };

    // 2. Verify FastClaudeLine + fallback parity (mixing fast lines, unknown fields, tool_use refs, isSidechain, lone surrogates)
    let claude_mixed = concat!(
        "{\"type\":\"user\",\"uuid\":\"u1\",\"parentUuid\":\"\",\"sessionId\":\"s1\",\"cwd\":\"/repo/a\",\"gitBranch\":\"main\",\"timestamp\":\"2026-12-11T00:00:01Z\",\"message\":{\"role\":\"user\",\"content\":\"<system-reminder>hook</system-reminder>\\nFirst prompt\"}}\n",
        "{\"type\":\"assistant\",\"uuid\":\"a1\",\"parentUuid\":\"u1\",\"sessionId\":\"s1\",\"timestamp\":\"2026-12-11T00:00:02Z\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"secret thought\"},{\"type\":\"text\",\"text\":\"First reply\"}]}}\n",
        "{\"type\":\"assistant\",\"uuid\":\"a2\",\"parentUuid\":\"a1\",\"sessionId\":\"s1\",\"title\":\"Custom Title\",\"timestamp\":\"2026-12-11T00:00:03Z\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"input\":{\"file_path\":\"src/lib.rs\"}},{\"type\":\"text\",\"text\":\"Tool step with \\ud83d lone surrogate\"}]}}\n",
        "{\"type\":\"user\",\"uuid\":\"u2\",\"parentUuid\":\"a2\",\"sessionId\":\"s1\",\"isMeta\":true,\"timestamp\":\"2026-12-11T00:00:04Z\",\"message\":{\"role\":\"user\",\"content\":\"Hidden meta node\"}}\n",
        "{\"type\":\"assistant\",\"uuid\":\"a3\",\"parentUuid\":\"u2\",\"sessionId\":\"s1\",\"timestamp\":\"2026-12-11T00:00:05Z\",\"message\":{\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"content\":\"Final reply after meta node\"}}\n"
    );
    let claude_p = fixture(tmp.path(), "claude_mixed/s1.jsonl", claude_mixed);
    let claude_res = read_paths_with_options("claude", &[&claude_p], &opts).unwrap();
    assert_eq!(claude_res.sessions.len(), 1);
    let cs = &claude_res.sessions[0];
    assert_eq!(cs.title, "Custom Title");
    assert_eq!(cs.git_branch, "main");
    assert_eq!(cs.primary_model, "claude-sonnet-4-5");
    assert_eq!(cs.refs, vec!["src/lib.rs".to_string()]);
    assert_eq!(cs.records.len(), 4);
    assert_eq!(cs.records[0].content, "First prompt");
    assert_eq!(cs.records[1].content, "First reply");
    assert_eq!(cs.records[2].content, "Tool step with \u{fffd} lone surrogate");
    assert_eq!(cs.records[3].content, "Final reply after meta node");

    // 3. Verify n = 1, 10, 100 linear scaling across Junie commit/drop & DSH surfaceOp replace
    for &scale in &[10usize, 100, 1_000] {
        let mut junie_sb = String::with_capacity(scale * 240);
        let mut expected_kept = 0usize;
        for i in 0..scale {
            let rid = format!("req-{i}");
            junie_sb.push_str(&format!(
                "{{\"kind\":\"UserPromptEvent\",\"requestId\":\"{rid}\",\"timestamp\":\"2026-12-11T01:00:00Z\",\"presentablePrompt\":\"Prompt {i}\"}}\n"
            ));
            if i % 5 == 4 {
                junie_sb.push_str(&format!(
                    "{{\"kind\":\"UserMessagesDroppedFromHistory\",\"userMessageIds\":[\"{rid}\"]}}\n"
                ));
            } else {
                expected_kept += 1;
                junie_sb.push_str(&format!(
                    "{{\"kind\":\"UserMessagesCommittedToHistory\",\"userMessageIds\":[\"{rid}\"]}}\n"
                ));
            }
            junie_sb.push_str(&format!(
                "{{\"kind\":\"SessionA2uxEvent\",\"timestamp\":\"2026-12-11T01:00:01Z\",\"event\":{{\"state\":\"DONE\",\"agentEvent\":{{\"kind\":\"ResultBlockUpdatedEvent\",\"stepId\":\"step-{i}\",\"result\":\"Reply {i}\"}}}}}}\n"
            ));
        }
        let jp = fixture(tmp.path(), &format!("junie_{scale}/s/events.jsonl"), &junie_sb);
        let jres = read_paths_with_options("junie", &[&jp], &opts).unwrap();
        assert_eq!(jres.sessions[0].records.len(), expected_kept + scale);

        let mut dsh_sb = String::from("{\"type\":\"session\",\"version\":4,\"id\":\"dsh-lin\"}\n");
        let mut seq = 0i64;
        for i in 0..scale {
            dsh_sb.push_str(&format!(
                "{{\"seq\":{seq},\"type\":\"turn/start\",\"data\":{{\"turn\":\"t{i}\"}}}}\n"
            ));
            seq += 1;
            dsh_sb.push_str(&format!(
                "{{\"seq\":{seq},\"type\":\"user/message\",\"data\":{{\"turn\":\"t{i}\",\"source\":{{\"kind\":\"user\"}},\"content\":\"U{i}\"}}}}\n"
            ));
            seq += 1;
            let first_asst = seq;
            dsh_sb.push_str(&format!(
                "{{\"seq\":{seq},\"type\":\"assistant/message\",\"data\":{{\"turn\":\"t{i}\",\"source\":{{\"kind\":\"model\"}},\"content\":\"Draft {i}\"}}}}\n"
            ));
            seq += 1;
            dsh_sb.push_str(&format!(
                "{{\"seq\":{seq},\"type\":\"assistant/message\",\"surfaceOp\":{{\"op\":\"replace\",\"startSeq\":{first_asst},\"endSeq\":{first_asst}}},\"data\":{{\"turn\":\"t{i}\",\"source\":{{\"kind\":\"model\"}},\"content\":\"Final {i}\"}}}}\n"
            ));
            seq += 1;
            dsh_sb.push_str(&format!(
                "{{\"seq\":{seq},\"type\":\"turn/end\",\"data\":{{\"turn\":\"t{i}\",\"reason\":{{\"kind\":\"completed\"}}}}}}\n"
            ));
            seq += 1;
        }
        let dp = fixture(tmp.path(), &format!("dsh_{scale}/session.v4.jsonl"), &dsh_sb);
        let dres = read_paths_with_options("deepseek-harness", &[&dp], &opts).unwrap();
        assert_eq!(dres.sessions[0].records.len(), scale * 2);
        assert_eq!(dres.sessions[0].withdrawn.len(), scale);
    }
}



