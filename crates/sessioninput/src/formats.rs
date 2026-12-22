use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::origins::find_origin;
use crate::root_rules::root_rule;

/// Format describes a local artifact reader. One provider can have several
/// storage generations; file names select the reader inside its family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Format {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    pub id: String,
    pub family: String,
    pub files: Vec<String>,
}

impl Format {
    /// SnapshotGroup identifies artifacts that must be interpreted together.
    /// An empty group means the file can be read independently, including by offset.
    pub fn snapshot_group(&self, file: &str) -> String {
        let p = Path::new(file);
        let parent_str = || {
            p.parent()
                .map(|d| {
                    let s = d.to_string_lossy();
                    if s.is_empty() {
                        ".".to_string()
                    } else {
                        s.into_owned()
                    }
                })
                .unwrap_or_else(|| ".".to_string())
        };
        match self.family.as_str() {
            "dsh" | "kimi" | "openhands" | "antigravity" => return parent_str(),
            "opencode" => {
                if plain_name(file).ends_with(".json") {
                    return parent_str();
                }
            }
            _ => {}
        }
        if claw_format(&self.id) {
            if let Some(stem) = claw_file(&plain_name(file)) {
                let dir = p.parent().unwrap_or_else(|| Path::new("."));
                return dir.join(stem).to_string_lossy().into_owned();
            }
        }
        String::new()
    }

    pub fn matches(&self, file: &str) -> bool {
        let slash = to_slash_cow(file);
        let trimmed = slash.strip_suffix(".zstd").unwrap_or(slash.as_ref());
        let trimmed = trimmed.strip_suffix(".zst").unwrap_or(trimmed);
        let base = posix_base(trimmed);

        if self.id == "cline"
            && !base.ends_with(".messages.json")
            && base != "api_conversation_history.json"
        {
            let dir = posix_dir(trimmed);
            let sid = posix_base(dir);
            return posix_base(posix_dir(dir)) == "sessions"
                && valid_cline_id(sid)
                && base.len() == sid.len() + 5
                && base.starts_with(sid)
                && base.ends_with(".json");
        }
        if self.id == "grok" && base == "summary.json" {
            return grok_session_name_re().is_match(posix_base(posix_dir(trimmed)));
        }
        if claw_format(&self.id) && base.contains(".jsonl") {
            return claw_file(base).is_some() && posix_base(posix_dir(trimmed)) == "sessions";
        }
        if trimmed.contains("/subagents/")
            && matches!(
                self.id.as_str(),
                "claude" | "openclaude" | "icodemate" | "codebuddy"
            )
        {
            let (id, _) = claude_companion(trimmed);
            return !id.is_empty();
        }
        for g in &self.files {
            let slashes_needed = g.as_bytes().iter().filter(|&&b| b == b'/').count();
            if let Some(candidate) = last_n_slash_segments(trimmed, slashes_needed + 1) {
                if path_glob_match(g, candidate) {
                    return true;
                }
            }
        }
        false
    }
}

pub(crate) fn grok_session_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap())
}

pub(crate) fn uuid_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .unwrap()
    })
}

pub(crate) fn hex32_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{32}$").unwrap())
}

pub(crate) fn rollout_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|-)([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:_([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}))?$")
            .unwrap()
    })
}

#[inline]
fn last_n_slash_segments(s: &str, n: usize) -> Option<&str> {
    if n == 0 {
        return Some("");
    }
    let bytes = s.as_bytes();
    let mut slashes = 0usize;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'/' {
            slashes += 1;
            if slashes == n {
                return Some(&s[i + 1..]);
            }
        }
    }
    if slashes + 1 == n {
        Some(s)
    } else {
        None
    }
}

#[inline]
pub(crate) fn to_slash_cow(p: &str) -> Cow<'_, str> {
    if std::path::MAIN_SEPARATOR == '/' || !p.contains(std::path::MAIN_SEPARATOR) {
        Cow::Borrowed(p)
    } else {
        Cow::Owned(p.replace(std::path::MAIN_SEPARATOR, "/"))
    }
}

pub(crate) fn to_slash(p: &str) -> String {
    to_slash_cow(p).into_owned()
}

pub(crate) fn posix_base(p: &str) -> &str {
    if p.is_empty() {
        return ".";
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

pub(crate) fn posix_dir(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(idx) => {
            let d = p[..idx].trim_end_matches('/');
            if d.is_empty() {
                "/"
            } else {
                d
            }
        }
        None => ".",
    }
}

pub(crate) fn plain_name(path: &str) -> String {
    let base = fileidentity::base_native(path);
    let s = base.strip_suffix(".zstd").unwrap_or(&base);
    let s = s.strip_suffix(".zst").unwrap_or(s);
    s.to_string()
}

/// Extracts a filename extension identically to Go's `filepath.Ext` (e.g. `".jsonl"` -> `".jsonl"`).
pub(crate) fn go_ext(path: &str) -> &str {
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let c = bytes[i];
        if c == b'/' || c == std::path::MAIN_SEPARATOR as u8 {
            return "";
        }
        if c == b'.' {
            return &path[i..];
        }
    }
    ""
}

pub(crate) fn safe_base(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('\0')
        && Path::new(id)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s == id)
            .unwrap_or(false)
}

pub(crate) fn valid_cline_id(id: &str) -> bool {
    safe_base(id) && !id.starts_with('.') && !id.starts_with('_') && !id.contains(':')
}

pub(crate) fn claw_format(id: &str) -> bool {
    id == "openclaw" || id == "qclaw"
}

pub(crate) fn claw_file(name: &str) -> Option<&str> {
    let idx = name.find(".jsonl")?;
    let base = &name[..idx];
    if base.is_empty() {
        return None;
    }
    let tail = &name[idx + ".jsonl".len()..];
    if tail.is_empty()
        || tail == ".full.bak"
        || tail.starts_with(".deleted.")
        || tail.starts_with(".reset.")
    {
        Some(base)
    } else {
        None
    }
}

pub(crate) fn claude_companion(path: &str) -> (String, String) {
    let pn = plain_name(path);
    let Some(stem) = pn.strip_suffix(".jsonl") else {
        return (String::new(), String::new());
    };
    if !stem.starts_with("agent-") || stem.len() == "agent-".len() {
        return (String::new(), String::new());
    }
    let slash = to_slash(path);
    let mut d = posix_dir(&slash);
    loop {
        let next = posix_dir(d);
        if next == d {
            break;
        }
        if posix_base(d) == "subagents" {
            return (stem.to_string(), posix_base(next).to_string());
        }
        d = next;
    }
    (stem.to_string(), String::new())
}

/// Exact implementation of Go's `path.Match(pattern, name)` where `/` is separator.
pub(crate) fn path_glob_match(pattern: &str, name: &str) -> bool {
    if pattern.is_ascii() && name.is_ascii() {
        return glob_match_bytes(pattern.as_bytes(), name.as_bytes()).unwrap_or(false);
    }
    glob_match_chars(
        &pattern.chars().collect::<Vec<_>>(),
        &name.chars().collect::<Vec<_>>(),
    )
    .unwrap_or(false)
}

fn glob_match_bytes(mut pat: &[u8], mut s: &[u8]) -> Option<bool> {
    while !pat.is_empty() {
        let (star, chunk, rest_pat) = scan_glob_chunk_bytes(pat)?;
        if star && chunk.is_empty() {
            return Some(!s.contains(&b'/'));
        }
        if !star {
            if let Some(rem) = try_match_chunk_at_start_bytes(chunk, s)? {
                if rest_pat.is_empty() && !rem.is_empty() {
                    return Some(false);
                }
                s = rem;
                pat = rest_pat;
                continue;
            } else {
                return Some(false);
            }
        }
        for i in 0..=s.len() {
            if i > 0 && s[i - 1] == b'/' {
                break;
            }
            if let Some(rem) = try_match_chunk_at_start_bytes(chunk, &s[i..])? {
                if rest_pat.is_empty() && !rem.is_empty() {
                    continue;
                }
                if glob_match_bytes(rest_pat, rem)? {
                    return Some(true);
                }
            }
        }
        return Some(false);
    }
    Some(s.is_empty())
}

fn scan_glob_chunk_bytes(mut pat: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let mut star = false;
    while !pat.is_empty() && pat[0] == b'*' {
        pat = &pat[1..];
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < pat.len() {
        match pat[i] {
            b'\\' => {
                if !in_range && i + 1 < pat.len() {
                    i += 1;
                }
            }
            b'[' => in_range = true,
            b']' => in_range = false,
            b'*' if !in_range => break,
            _ => {}
        }
        i += 1;
    }
    Some((star, &pat[..i], &pat[i..]))
}

fn try_match_chunk_at_start_bytes<'a>(
    mut chunk: &[u8],
    mut s: &'a [u8],
) -> Option<Option<&'a [u8]>> {
    while !chunk.is_empty() {
        if s.is_empty() {
            validate_chunk_syntax_bytes(chunk)?;
            return Some(None);
        }
        match chunk[0] {
            b'[' => {
                let c = s[0];
                s = &s[1..];
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                let negated = chunk[0] == b'^';
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.is_empty() {
                        return None;
                    }
                    if chunk[0] == b']' && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let lo = take_escaped_byte(&mut chunk)?;
                    let mut hi = lo;
                    if !chunk.is_empty() && chunk[0] == b'-' {
                        chunk = &chunk[1..];
                        if chunk.is_empty() {
                            return None;
                        }
                        hi = take_escaped_byte(&mut chunk)?;
                        if hi < lo {
                            return None;
                        }
                    }
                    if lo <= c && c <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated || c == b'/' {
                    return Some(None);
                }
            }
            b'?' => {
                if s[0] == b'/' {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
            b'\\' => {
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                if chunk[0] != s[0] {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
            ch => {
                if ch != s[0] {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
        }
    }
    Some(Some(s))
}

fn validate_chunk_syntax_bytes(mut chunk: &[u8]) -> Option<()> {
    while !chunk.is_empty() {
        match chunk[0] {
            b'[' => {
                chunk = &chunk[1..];
                if !chunk.is_empty() && chunk[0] == b'^' {
                    chunk = &chunk[1..];
                }
                let mut nrange = 0;
                loop {
                    if chunk.is_empty() {
                        return None;
                    }
                    if chunk[0] == b']' && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let lo = take_escaped_byte(&mut chunk)?;
                    if !chunk.is_empty() && chunk[0] == b'-' {
                        chunk = &chunk[1..];
                        let hi = take_escaped_byte(&mut chunk)?;
                        if hi < lo {
                            return None;
                        }
                    }
                    nrange += 1;
                }
            }
            b'\\' => {
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                chunk = &chunk[1..];
            }
            _ => chunk = &chunk[1..],
        }
    }
    Some(())
}

fn take_escaped_byte(chunk: &mut &[u8]) -> Option<u8> {
    if chunk.is_empty() {
        return None;
    }
    let mut c = chunk[0];
    *chunk = &chunk[1..];
    if c == b'\\' {
        if chunk.is_empty() {
            return None;
        }
        c = chunk[0];
        *chunk = &chunk[1..];
    }
    Some(c)
}

fn glob_match_chars(mut pat: &[char], mut s: &[char]) -> Option<bool> {
    while !pat.is_empty() {
        // Consume chunks separated by '*'
        let (star, chunk, rest_pat) = scan_glob_chunk(pat)?;
        if star && chunk.is_empty() {
            return Some(!s.contains(&'/'));
        }
        let t = match_glob_chunk(chunk, s)?;
        if t.is_empty() && (!rest_pat.is_empty() || !s.is_empty()) {
            // Note: match_glob_chunk returns Some(remaining) on match at start
        }
        let _ = t;
        if !star {
            if let Some(rem) = try_match_chunk_at_start(chunk, s)? {
                if rest_pat.is_empty() && !rem.is_empty() {
                    return Some(false);
                }
                s = rem;
                pat = rest_pat;
                continue;
            } else {
                return Some(false);
            }
        }
        // Star before chunk: try matching at every position before '/'
        for i in 0..=s.len() {
            if i > 0 && s[i - 1] == '/' {
                break;
            }
            if let Some(rem) = try_match_chunk_at_start(chunk, &s[i..])? {
                if rest_pat.is_empty() && !rem.is_empty() {
                    continue;
                }
                if glob_match_chars(rest_pat, rem)? {
                    return Some(true);
                }
            }
        }
        return Some(false);
    }
    Some(s.is_empty())
}

fn scan_glob_chunk(mut pat: &[char]) -> Option<(bool, &[char], &[char])> {
    let mut star = false;
    while !pat.is_empty() && pat[0] == '*' {
        pat = &pat[1..];
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < pat.len() {
        match pat[i] {
            '\\' => {
                if !in_range && i + 1 < pat.len() {
                    i += 1;
                }
            }
            '[' => in_range = true,
            ']' => in_range = false,
            '*' if !in_range => break,
            _ => {}
        }
        i += 1;
    }
    Some((star, &pat[..i], &pat[i..]))
}

fn match_glob_chunk<'a>(chunk: &[char], s: &'a [char]) -> Option<&'a [char]> {
    let _ = chunk;
    Some(s)
}

fn try_match_chunk_at_start<'a>(mut chunk: &[char], mut s: &'a [char]) -> Option<Option<&'a [char]>> {
    while !chunk.is_empty() {
        if s.is_empty() {
            // Check syntax error in remaining chunk
            validate_chunk_syntax(chunk)?;
            return Some(None);
        }
        match chunk[0] {
            '[' => {
                let c = s[0];
                s = &s[1..];
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                let negated = chunk[0] == '^';
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.is_empty() {
                        return None;
                    }
                    if chunk[0] == ']' && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let lo = take_escaped(&mut chunk)?;
                    let mut hi = lo;
                    if !chunk.is_empty() && chunk[0] == '-' {
                        chunk = &chunk[1..];
                        if chunk.is_empty() {
                            return None;
                        }
                        hi = take_escaped(&mut chunk)?;
                        if hi < lo {
                            return None;
                        }
                    }
                    if lo <= c && c <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated || c == '/' {
                    return Some(None);
                }
            }
            '?' => {
                if s[0] == '/' {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
            '\\' => {
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                if chunk[0] != s[0] {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
            ch => {
                if ch != s[0] {
                    return Some(None);
                }
                s = &s[1..];
                chunk = &chunk[1..];
            }
        }
    }
    Some(Some(s))
}

fn validate_chunk_syntax(mut chunk: &[char]) -> Option<()> {
    while !chunk.is_empty() {
        match chunk[0] {
            '[' => {
                chunk = &chunk[1..];
                if !chunk.is_empty() && chunk[0] == '^' {
                    chunk = &chunk[1..];
                }
                let mut nrange = 0;
                loop {
                    if chunk.is_empty() {
                        return None;
                    }
                    if chunk[0] == ']' && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let lo = take_escaped(&mut chunk)?;
                    if !chunk.is_empty() && chunk[0] == '-' {
                        chunk = &chunk[1..];
                        let hi = take_escaped(&mut chunk)?;
                        if hi < lo {
                            return None;
                        }
                    }
                    nrange += 1;
                }
            }
            '\\' => {
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return None;
                }
                chunk = &chunk[1..];
            }
            _ => chunk = &chunk[1..],
        }
    }
    Some(())
}

fn take_escaped(chunk: &mut &[char]) -> Option<char> {
    if chunk.is_empty() {
        return None;
    }
    let mut c = chunk[0];
    *chunk = &chunk[1..];
    if c == '\\' {
        if chunk.is_empty() {
            return None;
        }
        c = chunk[0];
        *chunk = &chunk[1..];
    }
    Some(c)
}

fn build_catalog() -> HashMap<String, Format> {
    let mut m = HashMap::new();
    let mut add = |family: &str, ids: &str, patterns: &str| {
        let files: Vec<String> = patterns.split_whitespace().map(|s| s.to_string()).collect();
        for id in ids.split_whitespace() {
            let (name, roots) = match find_origin(id) {
                Some(o) => (
                    o.name.to_string(),
                    o.roots.iter().map(|s| (*s).to_string()).collect(),
                ),
                None => (String::new(), Vec::new()),
            };
            m.insert(
                id.to_string(),
                Format {
                    id: id.to_string(),
                    name,
                    roots,
                    family: family.to_string(),
                    files: files.clone(),
                },
            );
        }
    };

    add("claude", "claude openclaude cowork iflow qoder qoderwork", "*.jsonl");
    add("rollout", "codex traex augure-code open-interpreter", "rollout-*.jsonl");
    add("pi", "pi omp omo prime-agent stepcode direct-api", "*.jsonl");
    add(
        "pi",
        "openclaw qclaw",
        "*.jsonl *.jsonl.deleted.* *.jsonl.reset.* *.jsonl.full.bak *-agent.sqlite",
    );
    add("pi", "muse-personal", "*.jsonl *.sqlite *.db");
    add("pi", "tau", "*.jsonl");
    add("pi", "factory", "*.jsonl");
    add("copilot", "copilot", "events.jsonl *.jsonl");
    add(
        "gemini",
        "gemini",
        "tmp/*/chats/session-*.json tmp/*/chats/session-*.jsonl",
    );
    for id in ["opencode", "mimocode", "kilo", "icodemate"] {
        let mut patterns = format!("{id}.db {id}-*.db */message/*/*.json");
        if id == "icodemate" {
            patterns.push_str(" *.jsonl");
        }
        add("opencode", id, &patterns);
    }
    add("review", "opencodereview", "*.jsonl");
    add("roo", "kilo-legacy roocode", "ui_messages.json");
    add("openhands", "openhands", "events/event-*.json");
    add(
        "cursor",
        "cursor",
        "agent-transcripts/*.jsonl agent-transcripts/*/*.jsonl agent-transcripts/*.txt agent-transcripts/*/*.txt",
    );
    add("cursor-db", "cursor-ide", "state.vscdb");
    add("messages", "amp", "*.json");
    add("junie", "junie", "events.jsonl");
    add("lines", "zencoder commandcode hermes", "*.jsonl state.db");
    add("ide", "vscode-copilot positron", "chatSessions/*.json chatSessions/*.jsonl");
    add("state-db", "windsurf trae", "state.vscdb");
    add("state-db", "traework", "state.vscdb *.jsonl");
    add("otel", "visualstudio-copilot", "*.jsonl");
    add("fx", "fx", "events.jsonl");
    add("claude", "qwen", "*.jsonl");
    add("messages", "deepseek-tui", "*.json");
    add("dsh", "deepseek-harness", "session*.jsonl");
    add("codex-cloud", "codex-cloud", "*.jsonl");
    add("kimi", "kimi kimi-work", "wire.jsonl context.jsonl");
    add(
        "export",
        "chatgpt claude-ai",
        "conversations.json conversations-*.json *.zip",
    );
    add("export", "grok-web", "responses.json *responses*.json *.zip");
    add("export", "gemini-apps", "MyActivity.json MyActivity.html *.zip");
    add("kiro", "kiro", "*.jsonl *.sqlite3");
    add("kiro-ide", "kiro-ide", "*.chat workspace-sessions/*/*.json");
    add("messages", "cortex", "*.json");
    add("database", "augure-desktop", "state.db");
    add("grok", "grok", "chat_history.jsonl summary.json subagents/*/meta.json");
    add("workbuddy", "workbuddy", "*.jsonl");
    add("codebuddy", "codebuddy", "index.json *.jsonl");
    add("database", "goose", "sessions.db");
    add("database", "forge", ".forge.db forge.db");
    add("database", "devin", "sessions.db transcripts/*.json");
    add("database", "piebald", "app.db");
    add("database", "warp", "warp.sqlite");
    add("posit", "posit-assistant", "conversation.json");
    add("database", "zcode", "db.sqlite");
    add("database", "zed", "threads.db");
    add(
        "antigravity",
        "antigravity antigravity-cli",
        "conversations/*.db conversations/*.pb implicit/*.pb conversation_summaries.db transcript.jsonl transcript_full.jsonl trajectory.json conversations/*.trajectory.json",
    );
    add("qwenpaw", "qwenpaw", "sessions/*.json sessions/*/*.json");
    add("lines", "gptme", "conversation.jsonl");
    add("database", "shelley", "shelley.db");
    add("lines", "vibe", "messages.jsonl unified/*/CURRENT");
    add("aider", "aider", ".aider.chat.history.md");
    add("evener", "evener", "*.transcript.jsonl");
    add("lines", "reasonix", "*.jsonl");
    add(
        "messages",
        "cline",
        "*.messages.json api_conversation_history.json sessions/*/*.json",
    );
    add("poolside", "poolside", "trajectory-*.ndjson");
    add("database", "omnigent", "chat.db");
    add("codebuff", "codebuff freebuff", "chat-messages.json");
    add("database", "freebuff-desktop", "desktop-v2.db");
    add("database", "alma", "chat_threads.db");
    add("database", "crush", "crush.db");
    add("muse", "muse", "session.jsonl");
    m
}

pub(crate) fn registry() -> &'static HashMap<String, Format> {
    static REGISTRY: OnceLock<HashMap<String, Format>> = OnceLock::new();
    REGISTRY.get_or_init(build_catalog)
}

pub fn formats() -> Vec<Format> {
    let mut out: Vec<Format> = registry().values().cloned().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn format_by_id(id: &str) -> Option<Format> {
    registry().get(id).cloned()
}

#[inline]
pub(crate) fn format_ref_by_id(id: &str) -> Option<&'static Format> {
    registry().get(id)
}

pub fn parser_version(id: &str, _kind: &str) -> i32 {
    if registry().contains_key(id) {
        3
    } else {
        1
    }
}

pub fn matches_file(format_id: &str, slash_path: &str) -> bool {
    match registry().get(format_id) {
        Some(f) => f.matches(slash_path),
        None => false,
    }
}

fn from_slash(rel: &str) -> PathBuf {
    let mut pb = PathBuf::new();
    for part in rel.split('/') {
        if !part.is_empty() {
            pb.push(part);
        }
    }
    pb
}

pub fn installed<P: AsRef<Path>>(home: P) -> Vec<Format> {
    installed_with_lookup(home.as_ref(), |_| String::new())
}

pub fn local_formats() -> anyhow::Result<Vec<Format>> {
    let home = user_home_dir()?;
    Ok(installed_with_lookup(&home, |k| {
        if k.is_empty() {
            String::new()
        } else {
            std::env::var(k).unwrap_or_default()
        }
    }))
}

fn user_home_dir() -> anyhow::Result<PathBuf> {
    #[cfg(not(windows))]
    {
        if let Ok(h) = std::env::var("HOME") {
            if !h.is_empty() {
                return Ok(PathBuf::from(h));
            }
        }
        anyhow::bail!("$HOME is not defined")
    }
    #[cfg(windows)]
    {
        if let Ok(h) = std::env::var("USERPROFILE") {
            if !h.is_empty() {
                return Ok(PathBuf::from(h));
            }
        }
        anyhow::bail!("%userprofile% is not defined")
    }
}

pub(crate) fn installed_with_lookup<F>(home: &Path, lookup: F) -> Vec<Format>
where
    F: Fn(&str) -> String,
{
    let mut out = Vec::new();
    for mut f in formats() {
        let rule = root_rule(&f.id);
        let mut paths: Vec<PathBuf> = Vec::with_capacity(f.roots.len());
        let root = if rule.home.is_empty() {
            String::new()
        } else {
            lookup(rule.home)
        };
        for rel in &f.roots {
            if root.is_empty() {
                paths.push(home.join(from_slash(rel)));
                continue;
            }
            let tail = if !rule.strip.is_empty() {
                let prefix = format!("{}/", rule.strip.trim_end_matches('/'));
                rel.strip_prefix(&prefix).unwrap_or(rel.as_str())
            } else {
                match rel.split_once('/') {
                    Some((_, t)) => t,
                    None => "",
                }
            };
            paths.push(Path::new(&root).join(from_slash(tail)));
        }
        if f.id == "hermes" && root.is_empty() {
            paths.push(home.join(".hermes").join("profiles"));
        }
        let xdg_state = lookup("XDG_STATE_HOME");
        if f.id == "evener" && Path::new(&xdg_state).is_absolute() {
            paths = vec![Path::new(&xdg_state).join("evener")];
        }
        if f.id == "crush" && root.is_empty() {
            let cgd = lookup("CRUSH_GLOBAL_DATA");
            let xdh = lookup("XDG_DATA_HOME");
            if Path::new(&cgd).is_absolute() {
                paths = vec![PathBuf::from(cgd)];
            } else if Path::new(&xdh).is_absolute() {
                paths = vec![Path::new(&xdh).join("crush")];
            }
        }
        let mut direct = if rule.direct.is_empty() {
            String::new()
        } else {
            lookup(rule.direct).trim().to_string()
        };
        if direct.is_empty() && !rule.native.is_empty() {
            direct = lookup(rule.native).trim().to_string();
        }
        if !direct.is_empty() {
            let dp = if f.id == "goose" {
                Path::new(&direct).join("data").join("sessions")
            } else {
                PathBuf::from(direct)
            };
            paths = vec![dp];
        }
        let mut roots: Vec<String> = Vec::new();
        for p in paths {
            let cleaned = fileidentity::clean_native(&p.to_string_lossy());
            if !Path::new(&cleaned).is_absolute() || roots.contains(&cleaned) {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&cleaned) {
                if meta.is_dir() || meta.is_file() {
                    roots.push(cleaned);
                }
            }
        }
        if !roots.is_empty() {
            f.roots = roots;
            out.push(f);
        }
    }
    out
}
