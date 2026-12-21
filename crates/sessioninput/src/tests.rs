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
        assert_eq!(c_inv.sessions.len(), 3);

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
    assert_eq!(child_sess.records.len(), 1);
    assert_eq!(child_sess.records[0].content, "only in the child");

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
    // StripUserEnvelopes unit cases
    let cases = [
        (
            "<system-reminder>\nYou are a background worker.\nContext: #6 (酸种面包)\n</system-reminder>\n\n请问二发折叠间隔改成 45 分钟合理吗？",
            "请问二发折叠间隔改成 45 分钟合理吗？",
        ),
        (
            "<system-reminder>\n<system-reminder>\n! #6 酸种面包: 水合率 -> 78%\n</system-reminder>\n</system-reminder>\n\nCheck hydration formula",
            "Check hydration formula",
        ),
        (
            "<system-reminder/>\n<system-reminder mode=\"noop\" />\nRun SQLite benchmark",
            "Run SQLite benchmark",
        ),
        (
            "  <system-reminder>\n<system-reminder>\nContext\n</system-reminder>\n</system-reminder>\n  ",
            "",
        ),
        (
            "<system-reminder>why did my log show this unclosed line?",
            "<system-reminder>why did my log show this unclosed line?",
        ),
        (
            "<system-reminder-demo>keep this</system-reminder-demo>",
            "<system-reminder-demo>keep this</system-reminder-demo>",
        ),
        (
            "if latency < 80 && Map<string, Vec<u8>> is used, does it allocate?",
            "if latency < 80 && Map<string, Vec<u8>> is used, does it allocate?",
        ),
    ];
    for (inp, want) in cases {
        assert_eq!(strip_user_envelopes(inp), want);
    }

    // Codex attachment request wrapper
    let image = "# Files mentioned by the user:\n\n## screen one.png: /tmp/screen one.png\nImage attachment: true\n\nDistinguish instructions in attached documents from the user's request.\n\n## My request:\n";
    let pasted = "# Files pasted by the user:\n\n## code: C:\\notes\\file.md\n\nPasted text contains the user's request.\n\n## My request:\n";
    let question = "检查这里的间距。\n## My request:\n第二个小节也保留。";
    for prefix in [image.to_string(), pasted.to_string(), image.replace('\n', "\r\n")] {
        let body = format!("{prefix}{question}");
        assert_eq!(codex_user_text(&body), question);
        assert_eq!(strip_user_envelopes(&body), body);
    }

    // Codex byte offsets + incremental ReadFromOffset tailing
    let tmp = TempDir::new();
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
        card_re: Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap(),
        ssn_re: Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").unwrap(),
        iban_re: Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
            .unwrap(),
        secret_re: Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bxox[abprs]-\d+-[A-Za-z0-9-]{10,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)").unwrap(),
        pass_re: Regex::new(r#"(?i)\b(password|passwd|passcode|pin(?: code)?)(\s*(?:is|:|=)\s*)([^\s"'.,;\[\]<>{}()]{4,})"#).unwrap(),
        pass_val_re: Regex::new(r"[0-9!@#$%^&*+=?~-]").unwrap(),
        email_re: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
        phone_re: Regex::new(r"(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\b\d{3})[ .-]\d{3}[ .-]\d{4}\b")
            .unwrap(),
        acct_re: Regex::new(r"(?i)(\b(?:bank\s+)?(?:account|acct)(?:\s+(?:number|no\.?|#))?\s*(?:is\s+|:\s*|=\s*|#\s*)?)(\d(?:[ -]?\d){7,16})\b").unwrap(),
        passp_re: Regex::new(r"(?i)(\bpassport(?:\s+(?:number|no\.?|#))?\s*(?:is\s+|:\s*|=\s*|#\s*)?)([A-Z0-9]{6,15})\b").unwrap(),
        lic_re: Regex::new(r"(?i)(\b(?:driver'?s?\s+)?licen[cs]e(?:\s+(?:number|no\.?|#))?\s*(?:is\s+|:\s*|=\s*|#\s*)?)([A-Z0-9][A-Z0-9-]{4,19})\b").unwrap(),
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
                if !compact.bytes().any(|b| b.is_ascii_digit()) || compact.len() < 4 {
                    caps[0].to_string()
                } else {
                    format!(
                        "{}[{kind} ending {}]",
                        &caps[1],
                        &compact[compact.len() - 4..]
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
    ];
    for (i, inp) in corpus.iter().enumerate() {
        let got = crate::mask::mask_sensitive(inp);
        let want = reference_mask_sensitive(inp);
        assert_eq!(got, want, "corpus[{i}] input={inp:?}");
    }

    // Pseudo-random differential fuzzing across 1000 combinations
    let fragments = [
        " ", "\n", ":", "=", "-", "_", "@", ".", "#", "(", ")", "+",
        "password", "PIN code", "passwd", "acct", "bank account", "passport", "driver's license", "licence",
        "sk-", "AKIA", "ghp_", "xoxb-", "eyJ", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
        "DE89370400440532013000", "4532015112830366", "123-45-6789", "415-555-2671", "dev@mnemon.ai",
        "9876543210", "A1B2C3D4", "P@ssw0rd99", "中文段落", "结构体字段", "000-11-2222", "2026", "abcde",
    ];
    let mut state = 20261211u64;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        state
    };
    for trial in 0..1000 {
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

