use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::envelopes::{tag_body, user_request_cow};
use crate::formats::{
    go_ext, grok_session_name_re, hex32_name_re, plain_name, safe_base, valid_cline_id,
};
use crate::native_paths::{cline_identity, grok_summary_parent};
use crate::read_engine::{
    bounded_read, decode_bytes, each_line, json_file, Scan, MAX_SNAPSHOT_BYTES,
};
use crate::session::{
    bool_at, digest, emit, event_time, field, hidden, list, list_opt, role_of, sha256_text, stamp,
    str_at, str_cow, string_value, val_at, visible, visible_cow,
};
use crate::Diagnostic;

fn codebuff_agent_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]+$").unwrap())
}

fn vibe_journal_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^journal/[0-9]{16}\.jsonl$").unwrap())
}

pub(crate) fn read_sibling(base: &Path, rel: &str) -> anyhow::Result<Value> {
    let root = base.parent().unwrap_or_else(|| Path::new("."));
    let joined = root.join(rel);
    let cleaned = PathBuf::from(fileidentity::clean_native(&joined.to_string_lossy()));
    let resolved = fs::canonicalize(&cleaned)?;
    if resolved != cleaned {
        anyhow::bail!("symlink in session reference");
    }
    json_file(&cleaned)
}

impl Scan {
    fn has_sibling(&self, name: &str) -> bool {
        let dir = Path::new(&self.path)
            .parent()
            .unwrap_or_else(|| Path::new("."));
        fs::symlink_metadata(dir.join(name))
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    }

    pub(crate) fn snapshot(&mut self, v: &Value) -> anyhow::Result<()> {
        let is_obj = v.is_object();
        let f_id = self.format.id.clone();
        let f_family = self.format.family.clone();
        let mut id = str_at(v, &["sessionId", "session_id", "metadata.id", "id"]);
        let name = plain_name(&self.path);
        let mut parent = String::new();

        match f_id.as_str() {
            "grok" => match name.as_str() {
                "summary.json" => {
                    let f1 = self.folder(1);
                    if !grok_session_name_re().is_match(&f1) || !is_obj {
                        anyhow::bail!("invalid Grok session summary");
                    }
                    let idx = self.stream_idx(&f1);
                    let t = self.tr_mut(idx);
                    t.identified = true;
                    grok_summary_parent(t, v);
                    return Ok(());
                }
                "meta.json" => {
                    let child = self.folder(1);
                    let par = str_at(v, &["parent_session_id"]);
                    let declared = str_at(v, &["child_session_id"]);
                    if self.folder(2) != "subagents"
                        || !grok_session_name_re().is_match(&par)
                        || !grok_session_name_re().is_match(&child)
                        || par == child
                        || (!declared.is_empty() && declared != child)
                    {
                        anyhow::bail!("invalid Grok spawn record");
                    }
                    if let Some(prev) = self.spawn_parents.get(&child) {
                        if prev != &par {
                            anyhow::bail!("conflicting Grok spawn records");
                        }
                    }
                    self.spawn_parents.insert(child, par);
                    self.auxiliary.insert(self.path.clone());
                    return Ok(());
                }
                _ => {}
            },
            "cline" => {
                if let Some(stem) = name.strip_suffix(".messages.json") {
                    let f1 = self.folder(1);
                    let (cid, cpar) = cline_identity(&f1, stem, v)?;
                    id = cid;
                    parent = cpar;
                } else if name == "api_conversation_history.json" {
                    id = self.folder(1);
                } else {
                    let sid = self.folder(1);
                    if name == format!("{sid}.json") && valid_cline_id(&sid) {
                        let declared = str_at(v, &["session_id", "sessionId"]);
                        if !is_obj || (!declared.is_empty() && declared != sid) {
                            anyhow::bail!("invalid Cline session metadata");
                        }
                        let idx = self.stream_idx(&sid);
                        self.tr_mut(idx).identified = true;
                        return Ok(());
                    }
                }
            }
            "qwenpaw" => {
                let stem = name.strip_suffix(".json").unwrap_or(&name);
                if self.folder(1) == "sessions" {
                    id = format!("{}:{stem}", self.folder(2));
                } else if self.folder(2) == "sessions" {
                    id = format!("{}:{}:{stem}", self.folder(3), self.folder(1));
                }
            }
            "codebuff" | "freebuff" => {
                id = format!("{}:{}", self.folder(3), self.folder(1));
                let state = match read_sibling(Path::new(&self.path), "run-state.json") {
                    Ok(st) => Some(st),
                    Err(e) => {
                        let not_found = e
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                        if !not_found {
                            return Err(e);
                        }
                        None
                    }
                };
                let agent_type = state
                    .as_ref()
                    .map(|st| str_at(st, &["sessionState.mainAgentState.agentType"]))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if f_id == "freebuff" || agent_type.contains("free") {
                    id = format!("freebuff:{id}");
                }
            }
            "kiro-ide" => {
                if go_ext(&name) == ".chat" {
                    let stem = name.strip_suffix(".chat").unwrap_or(&name);
                    id = format!("{}:{stem}", self.folder(1));
                }
            }
            _ => {}
        }

        let mut t_idx = self.stream_idx(&id);
        if !parent.is_empty() {
            let t = self.tr_mut(t_idx);
            t.identified = true;
            t.link(&parent, "subagent");
        }

        match f_family.as_str() {
            "messages" | "gemini" => {
                let rows = list(v).or_else(|| val_at(v, &["messages", "history"]).and_then(list));
                let Some(rows) = rows else {
                    anyhow::bail!("missing conversation messages");
                };
                let t = self.tr_mut(t_idx);
                for row in rows {
                    let role = str_cow(row, &["role", "type"]);
                    let content = val_at(row, &["content", "parts"]);
                    if f_id == "cline" && role.as_ref() == "user" {
                        let vis = visible_cow(content);
                        let extracted = Value::String(tag_body(&vis, "user_input").into_owned());
                        emit(
                            t,
                            row,
                            row,
                            &role,
                            &str_cow(row, &["id", "uuid"]),
                            Some(&extracted),
                        );
                    } else {
                        emit(t, row, row, &role, &str_cow(row, &["id", "uuid"]), content);
                    }
                }
            }
            "qwenpaw" => {
                let t = self.tr_mut(t_idx);
                for pair in list_opt(field(v, "agent.memory.content")) {
                    if let Some(first) = list_opt(Some(pair)).first() {
                        emit(
                            t,
                            first,
                            first,
                            &str_at(first, &["role"]),
                            &str_at(first, &["id"]),
                            field(first, "content"),
                        );
                    }
                }
            }
            "roo" => {
                let f1 = self.folder(1);
                t_idx = self.stream_idx(&f1);
                let t = self.tr_mut(t_idx);
                for (i, m) in list_opt(Some(v)).iter().enumerate() {
                    if hidden(m) {
                        continue;
                    }
                    let typ = str_at(m, &["type"]);
                    let say = str_at(m, &["say"]);
                    let role = if (typ == "say" && say == "text" && i == 0)
                        || (typ == "say" && say == "user_feedback")
                    {
                        "user"
                    } else if typ == "say" && (say == "text" || say == "completion_result") {
                        "assistant"
                    } else {
                        continue;
                    };
                    t.public(
                        &str_at(m, &["ts"]),
                        role,
                        &str_at(m, &["text"]),
                        &event_time(m),
                        true,
                    );
                }
            }
            "openhands" => {
                if str_at(v, &["kind"]) == "MessageEvent" {
                    let m = field(v, "llm_message").unwrap_or(&Value::Null);
                    let mut sid = self.folder(2);
                    if hex32_name_re().is_match(&sid) {
                        sid = format!(
                            "{}-{}-{}-{}-{}",
                            &sid[..8],
                            &sid[8..12],
                            &sid[12..16],
                            &sid[16..20],
                            &sid[20..]
                        );
                    }
                    t_idx = self.stream_idx(&sid);
                    emit(
                        self.tr_mut(t_idx),
                        v,
                        m,
                        &str_at(m, &["role"]),
                        &str_at(v, &["id"]),
                        field(m, "content"),
                    );
                }
            }
            "codebuddy" => {
                let Some(msgs) = field(v, "messages").and_then(list) else {
                    return Ok(());
                };
                let f1 = self.folder(1);
                t_idx = self.stream_idx(&f1);
                for item in msgs {
                    let mid = str_at(item, &["id"]);
                    if !safe_base(&mid) {
                        anyhow::bail!("invalid message file id");
                    }
                    let rel = Path::new("messages")
                        .join(format!("{mid}.json"))
                        .to_string_lossy()
                        .into_owned();
                    let outer = read_sibling(Path::new(&self.path), &rel)?;
                    let inner_owned: Value;
                    let inner = match field(&outer, "message") {
                        Some(Value::String(raw)) => {
                            inner_owned = decode_bytes(raw.as_bytes())?;
                            &inner_owned
                        }
                        Some(other) => other,
                        None => &Value::Null,
                    };
                    let role = str_cow(inner, &["role"]);
                    let content = field(inner, "content");
                    if role.as_ref() == "user" {
                        let vis = visible_cow(content);
                        let extracted = Value::String(tag_body(&vis, "user_query").into_owned());
                        emit(self.tr_mut(t_idx), &outer, inner, &role, &mid, Some(&extracted));
                    } else {
                        emit(self.tr_mut(t_idx), &outer, inner, &role, &mid, content);
                    }
                }
            }
            "ide" => return self.ide(v),
            "kiro-ide" => {
                if id.is_empty() {
                    let exec_id = str_at(v, &["executionId"]);
                    t_idx = self.stream_idx(&exec_id);
                }
                let t = self.tr_mut(t_idx);
                for entry in list_opt(val_at(v, &["history", "chat"])) {
                    let m = match field(entry, "message") {
                        Some(inner) if inner.is_object() => inner,
                        _ => entry,
                    };
                    emit(
                        t,
                        m,
                        m,
                        &str_at(m, &["role"]),
                        &str_at(m, &["id"]),
                        field(m, "content"),
                    );
                }
            }
            "posit" => return self.posit(v),
            "codebuff" => return self.codebuff_messages(t_idx, list(v)),
            "antigravity" => {
                if id.is_empty() {
                    let mut derived = self.folder(1);
                    let base = Path::new(&self.path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    if let Some(stem) = base.strip_suffix(".trajectory.json") {
                        derived = stem.to_string();
                    }
                    t_idx = self.stream_idx(&derived);
                }
                let t = self.tr_mut(t_idx);
                for (i, m) in list_opt(val_at(v, &["steps", "trajectory.steps"]))
                    .iter()
                    .enumerate()
                {
                    let mut sid = str_at(m, &["stepIndex", "id"]);
                    if sid.is_empty() {
                        sid = i.to_string();
                    }
                    let mut at = stamp(field(m, "metadata.createdAt"));
                    if at.is_empty() {
                        at = event_time(m);
                    }
                    match str_at(m, &["type"]).as_str() {
                        "CORTEX_STEP_TYPE_USER_INPUT" => {
                            let mut body = str_cow(
                                m,
                                &["userInput.userResponse", "userInput.query"],
                            );
                            if body.is_empty() {
                                body = visible_cow(field(m, "userInput.items"));
                            }
                            t.say(&sid, "user", &user_request_cow(&body), &at);
                        }
                        "CORTEX_STEP_TYPE_PLANNER_RESPONSE" => {
                            let is_final = list_opt(field(m, "plannerResponse.toolCalls")).is_empty();
                            t.public(
                                &sid,
                                "assistant",
                                &str_at(
                                    m,
                                    &[
                                        "plannerResponse.response",
                                        "plannerResponse.modifiedResponse",
                                    ],
                                ),
                                &at,
                                is_final,
                            );
                        }
                        _ => {}
                    }
                }
            }
            "database" => {
                if f_id == "devin" {
                    let base = Path::new(&self.path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let sid = base.strip_suffix(".json").unwrap_or(base).to_string();
                    t_idx = self.stream_idx(&sid);
                    let t = self.tr_mut(t_idx);
                    for m in list_opt(field(v, "steps")) {
                        emit(
                            t,
                            m,
                            m,
                            &str_at(m, &["source"]),
                            &str_at(m, &["step_id"]),
                            field(m, "message"),
                        );
                    }
                    return Ok(());
                }
                anyhow::bail!("expected SQLite input for {}", f_id);
            }
            "opencode" => return self.open_code_json(v),
            "export" => return self.export(v),
            _ => anyhow::bail!("unsupported JSON container for {}", f_id),
        }
        Ok(())
    }

    pub(crate) fn ide(&mut self, o: &Value) -> anyhow::Result<()> {
        let id = str_at(o, &["sessionId", "id"]);
        let t_idx = self.stream_idx(&id);
        let t = self.tr_mut(t_idx);
        t.identified = !id.is_empty() && field(o, "requests").and_then(list).is_some();
        for m in list_opt(field(o, "requests")) {
            if hidden(m) {
                continue;
            }
            let req_id = str_at(m, &["requestId", "id"]);
            t.say(&req_id, "user", &str_at(m, &["message.text"]), &event_time(m));
            let mut parts = Vec::new();
            for item in list_opt(field(m, "response")) {
                let kind = str_at(item, &["kind"]);
                if kind.is_empty() || kind == "markdownContent" {
                    let x = str_at(item, &["value", "content.value"]);
                    if !x.is_empty() {
                        parts.push(x);
                    }
                }
            }
            if !bool_at(m, "isCanceled")
                && field(m, "responseErrorDetails").is_none_or(|e| e.is_null())
            {
                t.public(&req_id, "assistant", &parts.join("\n"), &event_time(m), true);
            }
        }
        Ok(())
    }

    fn posit(&mut self, o: &Value) -> anyhow::Result<()> {
        if !self.has_sibling("lm-messages.jsonl") {
            return Ok(());
        }
        let dir = Path::new(&self.path)
            .parent()
            .unwrap_or_else(|| Path::new("."));
        let f = File::open(dir.join("lm-messages.jsonl"))?;
        let mut wanted = HashSet::new();
        for m in list_opt(field(o, "messages")) {
            if !bool_at(m, "isActive") {
                continue;
            }
            for v in list_opt(field(m, "lmMessageIds")) {
                wanted.insert(string_value(Some(v)));
            }
        }
        let t_idx = self.stream_idx(&str_at(o, &["root.id"]));
        self.tr_mut(t_idx)
            .link(&str_at(o, &["root.metadata.parentTreeId"]), "subagent");
        each_line(f, |v| {
            let id = str_at(v, &["id"]);
            if wanted.contains(&id) {
                let m = field(v, "message").unwrap_or(&Value::Null);
                emit(
                    self.tr_mut(t_idx),
                    v,
                    m,
                    &str_at(m, &["role"]),
                    &id,
                    field(m, "content"),
                );
            }
            Ok(())
        })
    }

    fn open_code_json(&mut self, o: &Value) -> anyhow::Result<()> {
        let id = str_at(o, &["id"]);
        let sid = str_at(o, &["sessionID", "sessionId"]);
        if sid.is_empty() || !safe_base(&id) {
            return Ok(());
        }
        let p = Path::new(&self.path);
        let Some(base) = p.parent().and_then(|x| x.parent()).and_then(|x| x.parent()) else {
            return Ok(());
        };
        let dir = base.join("part").join(&id);
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_file() && go_ext(&fname) == ".json" {
                files.push(entry.path());
            }
        }
        files.sort();
        let mut parts: Vec<Value> = Vec::with_capacity(files.len());
        let parent_dir = p.parent().unwrap_or_else(|| Path::new("."));
        for fp in files {
            // Verify no symlink via canonicalize check matching Go readSibling
            let cleaned = PathBuf::from(fileidentity::clean_native(&fp.to_string_lossy()));
            let resolved = fs::canonicalize(&cleaned)?;
            let cleaned_parent = fs::canonicalize(parent_dir).unwrap_or_else(|_| parent_dir.to_path_buf());
            let _ = cleaned_parent;
            if resolved != cleaned {
                anyhow::bail!("symlink in session reference");
            }
            parts.push(json_file(&cleaned)?);
        }
        let t_idx = self.stream_idx(&sid);
        let parts_val = Value::Array(parts);
        emit(
            self.tr_mut(t_idx),
            o,
            o,
            &str_at(o, &["role"]),
            &id,
            Some(&parts_val),
        );
        Ok(())
    }

    pub(crate) fn otel(&mut self, o: &Value) {
        for resource in list_opt(field(o, "resourceSpans")) {
            for scope in list_opt(field(resource, "scopeSpans")) {
                for span in list_opt(field(scope, "spans")) {
                    let mut attrs = std::collections::HashMap::new();
                    for v in list_opt(field(span, "attributes")) {
                        attrs.insert(str_at(v, &["key"]), str_at(v, &["value.stringValue"]));
                    }
                    let Some(sid) = attrs.get("gen_ai.conversation.id") else {
                        continue;
                    };
                    if sid.is_empty() {
                        continue;
                    }
                    let t_idx = self.stream_idx(sid);
                    self.tr_mut(t_idx).identified = true;
                    if !str_at(span, &["name"]).starts_with("chat") {
                        continue;
                    }
                    for dir in ["input", "output"] {
                        let key = format!("gen_ai.{dir}.messages");
                        let Some(raw) = attrs.get(&key) else {
                            continue;
                        };
                        let Ok(v) = decode_bytes(raw.as_bytes()) else {
                            continue;
                        };
                        let Some(msgs) = list(&v) else {
                            continue;
                        };
                        let selected: Vec<&Value> = if dir == "input" {
                            match msgs.iter().rev().find(|m| str_at(m, &["role"]) == "user") {
                                Some(last_user) => vec![last_user],
                                None => continue,
                            }
                        } else {
                            msgs.iter().collect()
                        };
                        let span_id = str_at(span, &["spanId"]);
                        let ts = stamp(field(span, "startTimeUnixNano"));
                        let t = self.tr_mut(t_idx);
                        for m in selected {
                            let role = str_at(m, &["role"]);
                            if dir == "output" && role != "assistant" {
                                continue;
                            }
                            t.public(&span_id, &role, &visible(field(m, "parts")), &ts, true);
                        }
                    }
                }
            }
        }
    }

    fn codebuff_messages(
        &mut self,
        root_idx: usize,
        rows: Option<&[Value]>,
    ) -> anyhow::Result<()> {
        let Some(rows) = rows else {
            anyhow::bail!("missing Codebuff message array");
        };
        let root_id = {
            let root = self.tr_mut(root_idx);
            root.identified = true;
            root.id.clone()
        };
        for row in rows {
            if hidden(row) {
                continue;
            }
            let mid = str_at(row, &["id"]);
            let role = role_of(&str_at(row, &["variant"]));
            let blocks = list_opt(field(row, "blocks"));
            if role != "assistant" || blocks.is_empty() {
                emit(
                    self.tr_mut(root_idx),
                    row,
                    row,
                    role,
                    &mid,
                    field(row, "content"),
                );
                continue;
            }
            let at = event_time(row);
            let body = self.codebuff_blocks(&root_id, root_idx, blocks, &at)?;
            let body_val = Value::String(body);
            emit(self.tr_mut(root_idx), row, row, role, &mid, Some(&body_val));
        }
        Ok(())
    }

    fn codebuff_blocks(
        &mut self,
        root: &str,
        owner_idx: usize,
        blocks: &[Value],
        at: &str,
    ) -> anyhow::Result<String> {
        let mut text = Vec::new();
        for b in blocks {
            if hidden(b) {
                continue;
            }
            match str_at(b, &["type"]).as_str() {
                "text" => {
                    let body = str_at(b, &["content"]);
                    if !body.is_empty()
                        && str_at(b, &["textType"]) != "reasoning"
                        && !bool_at(b, "thought")
                    {
                        text.push(body);
                    }
                }
                "agent" => {
                    let children = list_opt(field(b, "blocks"));
                    if children.is_empty() && str_at(b, &["initialPrompt"]).trim().is_empty() {
                        continue;
                    }
                    let mut key = str_at(b, &["agentId"]);
                    if key.is_empty() {
                        anyhow::bail!("missing nested Codebuff agentId");
                    }
                    if !codebuff_agent_key_re().is_match(&key) {
                        key = format!("h{}", &digest(&key)[..16]);
                    }
                    let owner_id = self.tr(owner_idx).id.clone();
                    let child_idx = self.stream_idx(&format!("{root}__subagent__{key}"));
                    {
                        let child = self.tr_mut(child_idx);
                        child.identified = true;
                        child.link(&owner_id, "subagent");
                    }
                    let reply = self.codebuff_blocks(root, child_idx, children, at)?;
                    let status = str_at(b, &["status"]);
                    self.tr_mut(child_idx).public(
                        "reply",
                        "assistant",
                        &reply,
                        at,
                        status == "complete" || status == "completed",
                    );
                }
                _ => {}
            }
        }
        Ok(text.join("\n"))
    }

    pub(crate) fn vibe_unified(&mut self) -> anyhow::Result<()> {
        let path_buf = PathBuf::from(&self.path);
        let base = path_buf
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let read_rel = |rel: &str| -> anyhow::Result<Vec<u8>> {
            let mut p = base.clone();
            for seg in rel.split('/') {
                if !seg.is_empty() {
                    p.push(seg);
                }
            }
            let cleaned = PathBuf::from(fileidentity::clean_native(&p.to_string_lossy()));
            let canonical = fs::canonicalize(&cleaned)?;
            if canonical != cleaned {
                anyhow::bail!("symlink in Vibe generation");
            }
            let f = File::open(&canonical)?;
            bounded_read(f, MAX_SNAPSHOT_BYTES)
        };

        let current = json_file(&path_buf)?;
        let gen = str_at(&current, &["generation"]);
        let sid = base
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cur_sid = str_at(&current, &["session_id"]);
        if !safe_base(&gen)
            || str_at(&current, &["store_format"]) != "mistral.vibe.unified-session-store/v1"
            || (!cur_sid.is_empty() && cur_sid != sid)
        {
            anyhow::bail!("invalid Vibe CURRENT");
        }
        let prefix = format!("generations/{gen}/");
        let raw_manifest = read_rel(&format!("{prefix}manifest.json"))?;
        let trimmed_manifest = raw_manifest
            .strip_suffix(b"\n")
            .unwrap_or(raw_manifest.as_slice());
        if sha256_text(trimmed_manifest) != str_at(&current, &["manifest_sha256"]) {
            anyhow::bail!("Vibe manifest digest mismatch");
        }
        let manifest = decode_bytes(&raw_manifest)?;
        let ver = str_at(&manifest, &["manifest_version"]);
        if !ver.is_empty() && ver != "1" {
            anyhow::bail!("unsupported Vibe manifest version {}", ver);
        }
        let m_sid = str_at(&manifest, &["session_id"]);
        if !m_sid.is_empty() && m_sid != sid {
            anyhow::bail!("Vibe generation session mismatch");
        }
        let raw_proj = read_rel(&format!("{prefix}projection-state.json"))?;
        let projected = decode_bytes(&raw_proj)?;
        let p_ver = str_at(&projected, &["projection_state_version"]);
        if !p_ver.is_empty() && p_ver != "1" {
            anyhow::bail!("unsupported Vibe projection version {}", p_ver);
        }
        let p_parent = str_at(&projected, &["snapshot.session.parentSessionId"]);
        if !p_parent.is_empty() {
            let idx = self.stream_idx(&sid);
            self.tr_mut(idx).link(&p_parent, "subagent");
        }
        let runtime_rel = Path::new(&prefix)
            .join("runtime-state.json")
            .to_string_lossy()
            .into_owned();
        let runtime = match read_sibling(&path_buf, &runtime_rel) {
            Ok(rt) => Some(rt),
            Err(e) => {
                let not_found = e
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                if !not_found {
                    return Err(e);
                }
                None
            }
        };
        if let Some(rt) = &runtime {
            if !str_at(rt, &["identity.parent_session_id"]).is_empty()
                || str_at(rt, &["identity.kind"]) == "subagent"
            {
                return Ok(());
            }
        }
        let t_idx = self.stream_idx(&sid);
        let mut entries: Vec<Value> = list_opt(field(&projected, "snapshot.history.entries")).to_vec();
        if let Some(chunks) = field(&manifest, "projection_state.chunks").and_then(list) {
            entries.clear();
            for chunk in chunks {
                let hash = string_value(Some(chunk));
                if hash.len() != 64 || hex::decode(&hash).is_err() {
                    anyhow::bail!("invalid Vibe chunk name");
                }
                let raw_chunk = read_rel(&format!("chunks/{hash}.json"))?;
                let trimmed_chunk = raw_chunk
                    .strip_suffix(b"\n")
                    .unwrap_or(raw_chunk.as_slice());
                if sha256_text(trimmed_chunk) != hash {
                    anyhow::bail!("Vibe chunk digest mismatch");
                }
                let x = decode_bytes(&raw_chunk)?;
                let Some(arr) = list(&x) else {
                    anyhow::bail!("invalid Vibe chunk");
                };
                entries.extend_from_slice(arr);
            }
        }
        let mut vibe_state = VibeHistory::from_entries(entries);
        let journal = str_at(&manifest, &["recovery_journal_segment.path"]);
        if !journal.is_empty() {
            if !vibe_journal_name_re().is_match(&journal) {
                anyhow::bail!("invalid Vibe journal path");
            }
            let raw_journal = match read_rel(&journal) {
                Ok(b) => b,
                Err(e) => {
                    let not_found = e
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                    if !not_found {
                        return Err(e);
                    }
                    Vec::new()
                }
            };
            let mut seq = str_at(&manifest, &["recovery_journal_segment.first_sequence"])
                .parse::<usize>()
                .map_err(|_| anyhow::anyhow!("invalid Vibe journal start"))?;
            let mut previous = String::new();
            let mut rem = raw_journal.as_slice();
            while !rem.is_empty() {
                let Some(nl) = rem.iter().position(|&b| b == b'\n') else {
                    self.diagnostics.push(Diagnostic {
                        path: base.join(&journal).to_string_lossy().into_owned(),
                        line: seq,
                        reason: "incomplete Vibe journal record".to_string(),
                    });
                    break;
                };
                let line = &rem[..nl];
                let tail = &rem[nl + 1..];
                let entry = decode_bytes(line)?;
                let hash = str_at(&entry, &["record_sha256"]);
                let own = format!(",\"record_sha256\":\"{hash}\"");
                let own_bytes = own.as_bytes();
                let (count, stripped) = count_and_remove_first(line, own_bytes);
                if hash.len() != 64
                    || count != 1
                    || sha256_text(&stripped) != hash
                    || str_cow(&entry, &["previous_record_sha256"]).as_ref() != previous
                    || str_cow(&entry, &["sequence"]).as_ref() != seq.to_string()
                    || str_cow(&entry, &["recovery_journal_record_version"]).as_ref() != "1"
                {
                    anyhow::bail!("invalid Vibe journal chain at {}", seq);
                }
                vibe_state.apply_entry(self.tr_mut(t_idx), &entry)?;
                previous = hash;
                seq += 1;
                rem = tail;
            }
        }
        let entries = vibe_state.entries;
        {
            let t = self.tr_mut(t_idx);
            for e in &entries {
                if str_cow(e, &["type"]).as_ref() != "message" {
                    continue;
                }
                let mut content = field(e, "content");
                let role = str_cow(e, &["role"]);
                if role.as_ref() == "user" {
                    let mut display = field(e, "userDisplayContent");
                    if display.is_none_or(|d| d.is_null()) {
                        for p in list_opt(content) {
                            if let Some(m) = field(p, "_meta")
                                .and_then(|meta| meta.get("vibe.userDisplayContent"))
                            {
                                if !m.is_null() {
                                    display = Some(m);
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(disp) = display {
                        if let Some(dc) = field(disp, "content") {
                            if dc.is_array() {
                                content = Some(dc);
                            }
                        }
                    }
                }
                emit(t, e, e, &role, &str_cow(e, &["id"]), content);
            }
        }
        let at_end = json_file(&path_buf)?;
        if str_at(&at_end, &["manifest_sha256"]) != str_at(&current, &["manifest_sha256"]) {
            anyhow::bail!("Vibe CURRENT changed during import");
        }
        Ok(())
    }
}

fn count_and_remove_first(haystack: &[u8], needle: &[u8]) -> (usize, Vec<u8>) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (0, haystack.to_vec());
    }
    let mut count = 0usize;
    let mut first_pos: Option<usize> = None;
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            if first_pos.is_none() {
                first_pos = Some(i);
            }
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    if let Some(pos) = first_pos {
        let mut out = Vec::with_capacity(haystack.len() - needle.len());
        out.extend_from_slice(&haystack[..pos]);
        out.extend_from_slice(&haystack[pos + needle.len()..]);
        (count, out)
    } else {
        (0, haystack.to_vec())
    }
}

struct VibeHistory {
    entries: Vec<Value>,
    first_idx: HashMap<String, usize>,
    index_valid: bool,
}

impl VibeHistory {
    fn from_entries(entries: Vec<Value>) -> Self {
        Self {
            entries,
            first_idx: HashMap::new(),
            index_valid: false,
        }
    }

    fn ensure_index(&mut self) {
        if self.index_valid {
            return;
        }
        self.first_idx.clear();
        self.first_idx.reserve(self.entries.len());
        for (i, e) in self.entries.iter().enumerate() {
            let id = str_cow(e, &["id"]);
            if !self.first_idx.contains_key(id.as_ref()) {
                self.first_idx.insert(id.into_owned(), i);
            }
        }
        self.index_valid = true;
    }

    fn find_first(&mut self, id: &str) -> Option<usize> {
        self.ensure_index();
        self.first_idx.get(id).copied()
    }

    fn apply_entry(
        &mut self,
        t: &mut crate::session::Transcript,
        record: &Value,
    ) -> anyhow::Result<()> {
        let retire = |t: &mut crate::session::Transcript, e: &Value| {
            if str_cow(e, &["type"]).as_ref() == "message" {
                t.retract(&str_cow(e, &["id"]), role_of(&str_cow(e, &["role"])));
            }
        };
        match str_cow(record, &["type"]).as_ref() {
            "projection_advanced" => {
                for old in &self.entries {
                    retire(t, old);
                }
                self.entries = list_opt(field(record, "payload.snapshot.history.entries")).to_vec();
                self.index_valid = false;
            }
            "projection_delta" | "session_relocated" => {
                for op in list_opt(field(record, "payload.delta")) {
                    let op_kind = str_cow(op, &["op"]);
                    match op_kind.as_ref() {
                        "append_entry" => {
                            let val = field(op, "entry").cloned().unwrap_or(Value::Null);
                            if self.index_valid {
                                let new_id = str_cow(&val, &["id"]);
                                let idx = self.entries.len();
                                if !self.first_idx.contains_key(new_id.as_ref()) {
                                    self.first_idx.insert(new_id.into_owned(), idx);
                                }
                            }
                            self.entries.push(val);
                        }
                        "remove_entry" | "replace_entry" => {
                            let id = str_cow(op, &["id"]);
                            let Some(i) = self.find_first(&id) else {
                                anyhow::bail!("missing Vibe projection entry {}", id);
                            };
                            retire(t, &self.entries[i]);
                            if op_kind.as_ref() == "remove_entry" {
                                self.entries.remove(i);
                                self.index_valid = false;
                            } else {
                                let new_val = field(op, "entry").cloned().unwrap_or(Value::Null);
                                if self.index_valid && str_cow(&new_val, &["id"]).as_ref() != id.as_ref() {
                                    self.index_valid = false;
                                }
                                self.entries[i] = new_val;
                            }
                        }
                        "set_history_entries" => {
                            for old in &self.entries {
                                retire(t, old);
                            }
                            self.entries = list_opt(field(op, "entries")).to_vec();
                            self.index_valid = false;
                        }
                        "set_envelope" => {}
                        other => anyhow::bail!("unsupported Vibe delta operation {:?}", other),
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}
