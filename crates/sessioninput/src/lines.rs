use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{json, Value};

use crate::branches::{branches, BranchNode};
use crate::envelopes::{claude_user_text, harness_frame, tag_body, user_request};
use crate::formats::{claude_companion, claw_file, claw_format, plain_name, uuid_name_re};
use crate::is_assistant_tool_frame;
use crate::native_paths::{claw_id, grok_summary_parent, native_line_id};
use crate::read_engine::{decode_str, Scan};
use crate::rollout_lineage::{referenced_fork, rollout_meta_owner_parts, RolloutLineage};
use crate::session::{
    bool_at, emit, event_time, field, hidden, list_opt, phase_of, stamp, str_at, string_value,
    val_at, visible, Message, ReplyPhase, Transcript,
};
use crate::snapshots::read_sibling;
use crate::surface::SurfaceEvent;

#[derive(Clone, Debug, Default)]
pub(crate) struct Node {
    pub key: String,
    pub parent: String,
    pub msg: Message,
    pub dropped: bool,
    pub weight: bool,
    pub channel: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RolloutItem {
    pub msg: Message,
    pub priority: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LineReader {
    pub next_dsh_seq: i64,
    pub strict_dsh: bool,
    pub fixed_id: String,
    pub child_parent: String,
    pub fallback_id: String,
    pub legacy_codex: bool,
    pub parent_checked: bool,
    pub lineage: RolloutLineage,
    pub seed_length: i64,
    pub seeded: bool,
    pub t_idx: Option<usize>,
    pub tree: Vec<Node>,
    pub surface: Vec<SurfaceEvent>,
    pub turn: String,
    pub rollout_items: Vec<RolloutItem>,
    pub history: Vec<usize>,
    pub snapshot: Option<Value>,
    pub tmp: Transcript,
}

impl LineReader {
    pub fn select_id(&mut self, s: &mut Scan, id: &str) {
        let eff = if !self.fixed_id.is_empty() {
            self.fixed_id.as_str()
        } else {
            id
        };
        if !eff.is_empty() {
            let idx = s.stream_idx(eff);
            let (off, len, line) = (s.cur_offset, s.cur_len, s.cur_line);
            let t = s.tr_mut(idx);
            t.cur_byte_offset = off;
            t.cur_byte_len = len;
            t.cur_line_no = line;
            self.t_idx = Some(idx);
        }
    }

    pub fn declare(&mut self, s: &mut Scan, id: &str) {
        if !id.is_empty() {
            self.select_id(s, id);
            if let Some(idx) = self.t_idx {
                s.tr_mut(idx).identified = true;
            }
        }
    }

    pub fn prepare(&mut self, s: &mut Scan) -> anyhow::Result<()> {
        self.fixed_id = native_line_id(&s.format.id, &s.path, &s.root);
        match s.format.id.as_str() {
            "claude" | "openclaude" | "cowork" | "icodemate" | "codebuddy" => {
                let (id, parent) = claude_companion(&s.path);
                if !id.is_empty() {
                    self.fixed_id = id;
                    self.child_parent = parent;
                }
            }
            "openclaw" | "qclaw" => {
                let pn = plain_name(&s.path);
                self.fallback_id = claw_file(&pn).unwrap_or("").to_string();
            }
            "qoder" | "qoderwork" => {
                let pn = plain_name(&s.path);
                let stem = pn.strip_suffix(".jsonl").unwrap_or(&pn);
                if uuid_name_re().is_match(stem) {
                    self.fixed_id = stem.to_string();
                }
            }
            "kiro" => {
                let pn = plain_name(&s.path);
                self.fallback_id = pn.strip_suffix(".jsonl").unwrap_or(&pn).to_string();
            }
            "evener" => {
                let pn = plain_name(&s.path);
                self.fallback_id = pn
                    .strip_suffix(".transcript.jsonl")
                    .unwrap_or(&pn)
                    .to_string();
            }
            _ => {}
        }

        let sidecar = match s.format.id.as_str() {
            "vibe" => Some("meta.json".to_string()),
            "fx" => Some(
                Path::new("subagent")
                    .join("owner.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            "grok" => Some("summary.json".to_string()),
            _ => None,
        };
        if let Some(rel) = sidecar {
            match read_sibling(Path::new(&s.path), &rel) {
                Ok(meta) => match s.format.id.as_str() {
                    "vibe" => {
                        self.fixed_id = str_at(&meta, &["session_id"]);
                        self.child_parent = str_at(&meta, &["parent_session_id"]);
                    }
                    "fx" => {
                        self.child_parent = str_at(&meta, &["parent_id"]);
                    }
                    "grok" => {
                        let fid = self.fixed_id.clone();
                        self.declare(s, &fid);
                        if let Some(idx) = self.t_idx {
                            grok_summary_parent(s.tr_mut(idx), &meta);
                        }
                    }
                    _ => {}
                },
                Err(e) => {
                    let not_found = e
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound);
                    if !not_found {
                        return Err(e);
                    }
                }
            }
        }
        if !self.child_parent.is_empty() {
            let fid = self.fixed_id.clone();
            let cp = self.child_parent.clone();
            self.declare(s, &fid);
            if let Some(idx) = self.t_idx {
                s.tr_mut(idx).link(&cp, "subagent");
            }
        }
        Ok(())
    }

    pub fn accept(&mut self, s: &mut Scan, o: &Value) -> anyhow::Result<()> {
        if self.t_idx.is_none() {
            let fid = self.fixed_id.clone();
            self.select_id(s, &fid);
            if self.t_idx.is_none() && !self.fallback_id.is_empty() && !claw_format(&s.format.id) {
                let fb = self.fallback_id.clone();
                self.select_id(s, &fb);
            }
            if self.t_idx.is_none() {
                self.t_idx = Some(s.stream_idx(""));
            }
        }
        if let Some(idx) = self.t_idx {
            let (off, len, line) = (s.cur_offset, s.cur_len, s.cur_line);
            let mark_identified = (!self.fixed_id.is_empty()
                && s.format.family != "claude"
                && s.format.id != "codebuddy")
                || (!self.fallback_id.is_empty()
                    && (s.format.id == "evener" || s.format.id == "kiro")
                    && str_at(o, &["kind"]) != "header"
                    && str_at(o, &["session_id"]).is_empty());
            let t = s.tr_mut(idx);
            t.cur_byte_offset = off;
            t.cur_byte_len = len;
            t.cur_line_no = line;
            if mark_identified {
                t.identified = true;
            }
        }

        let family = s.format.family.clone();
        let format_id = s.format.id.clone();
        let typ = str_at(o, &["type"]);
        let id = str_at(o, &["uuid", "id", "message_id", "seq"]);
        let m = field(o, "message").unwrap_or(&Value::Null);

        match family.as_str() {
            "claude" | "pi" | "codebuddy" => return self.tree_event(s, o),
            "rollout" => return self.rollout(s, o),
            "dsh" => return self.dsh(s, o),
            "codex-cloud" => {
                if str_at(o, &["kind"]) == "thread" {
                    self.select_id(s, &str_at(o, &["data.id"]));
                    return Ok(());
                }
                if str_at(o, &["kind"]) != "item" {
                    return Ok(());
                }
                let x = field(o, "data.item").unwrap_or(&Value::Null);
                let role = match str_at(x, &["type"]).as_str() {
                    "userMessage" => "user",
                    "agentMessage" => "assistant",
                    _ => "",
                };
                if field(o, "data.completedAtMs").is_none_or(|v| v.is_null()) {
                    return Ok(());
                }
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).publish(
                        &str_at(x, &["id"]),
                        role,
                        &visible(val_at(x, &["content", "text"])),
                        &stamp(field(o, "data.completedAtMs")),
                        phase_of(&str_at(x, &["phase"])),
                    );
                }
            }
            "copilot" => {
                let d = field(o, "data").unwrap_or(&Value::Null);
                match typ.as_str() {
                    "session.start" => self.select_id(s, &str_at(d, &["sessionId"])),
                    "user.message" | "assistant.message" => {
                        if str_at(d, &["source"]) == "system" {
                            return Ok(());
                        }
                        let role = typ.strip_suffix(".message").unwrap_or("");
                        let is_final = list_opt(field(d, "toolRequests")).is_empty();
                        if let Some(idx) = self.t_idx {
                            s.tr_mut(idx).public(
                                &id,
                                role,
                                &visible(field(d, "content")),
                                &event_time(o),
                                is_final,
                            );
                        }
                    }
                    _ => {}
                }
            }
            "cursor" => {
                if let Some(idx) = self.t_idx {
                    emit(
                        s.tr_mut(idx),
                        o,
                        m,
                        &str_at(o, &["role"]),
                        &id,
                        field(m, "content"),
                    );
                }
            }
            "gemini" | "workbuddy" | "grok" | "lines" | "state-db" => {
                if format_id == "zencoder" && str_at(o, &["role"]).is_empty() {
                    self.select_id(s, &id);
                    return Ok(());
                }
                let mut cur = o;
                if format_id == "vibe" && typ == "message" && m.is_object() {
                    cur = m;
                }
                self.select_id(s, &str_at(cur, &["sessionId", "session_id"]));
                let mut role = str_at(cur, &["role", "type"]);
                if m.is_object() && role == "message" {
                    role = str_at(m, &["role"]);
                    cur = m;
                }
                if let Some(idx) = self.t_idx {
                    emit(
                        s.tr_mut(idx),
                        cur,
                        cur,
                        &role,
                        &id,
                        val_at(cur, &["content", "parts"]),
                    );
                }
            }
            "poolside" => match typ.as_str() {
                "session.start" => self.declare(s, &str_at(o, &["session_start.session_id"])),
                "session.input" => {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).say(
                            &id,
                            "user",
                            &str_at(o, &["session_input.prompt"]),
                            &event_time(o),
                        );
                    }
                }
                "assistant_message.end" => {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).public(
                            &id,
                            "assistant",
                            &str_at(o, &["assistant_message_end.assistant_message"]),
                            &event_time(o),
                            true,
                        );
                    }
                }
                _ => {}
            },
            "evener" => {
                if str_at(o, &["kind"]) == "header" {
                    self.declare(s, &str_at(o, &["session_id"]));
                    return Ok(());
                }
                let turn = field(o, "turn").unwrap_or(&Value::Null);
                let role = match str_at(turn, &["kind"]).as_str() {
                    "USER_INPUT" => "user",
                    "ASSISTANT" => "assistant",
                    _ => "",
                };
                let tm = field(turn, "message").unwrap_or(&Value::Null);
                if let Some(idx) = self.t_idx {
                    emit(s.tr_mut(idx), turn, tm, role, &id, field(tm, "content"));
                }
            }
            "review" => {
                if typ == "session_end" {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).commit();
                    }
                    return Ok(());
                }
                self.select_id(s, &str_at(o, &["sessionId"]));
                if typ == "llm_response" && str_at(o, &["taskType"]) != "sub_task" {
                    if let Some(idx) = self.t_idx {
                        emit(s.tr_mut(idx), o, o, "assistant", &id, field(o, "content"));
                    }
                }
            }
            "fx" => {
                let e = field(o, "event").unwrap_or(&Value::Null);
                let at = event_time(o);
                if let Some(u) = field(e, "user") {
                    if u.is_object() {
                        if let Some(idx) = self.t_idx {
                            s.tr_mut(idx).say(&id, "user", &str_at(u, &["text"]), &at);
                        }
                    }
                }
                if let Some(a) = field(e, "assistant") {
                    if a.is_object() {
                        if let Some(idx) = self.t_idx {
                            s.tr_mut(idx).say(&id, "assistant", &str_at(a, &["text"]), &at);
                        }
                    }
                }
                if field(e, "turn_completed").is_some_and(|v| !v.is_null()) {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).commit();
                    }
                }
            }
            "kimi" => {
                if typ == "turn.prompt" {
                    if let Some(idx) = self.t_idx {
                        let t = s.tr_mut(idx);
                        t.pending.clear();
                        t.say(&id, "user", &visible(field(o, "input")), &event_time(o));
                    }
                    return Ok(());
                }
                if typ == "context.append_loop_event" {
                    let ev = field(o, "event").unwrap_or(&Value::Null);
                    match str_at(ev, &["type"]).as_str() {
                        "content.part" => {
                            if str_at(ev, &["part.type"]) == "text" {
                                if let Some(idx) = self.t_idx {
                                    s.tr_mut(idx).say(
                                        &id,
                                        "assistant",
                                        &str_at(ev, &["part.text"]),
                                        &event_time(o),
                                    );
                                }
                            }
                        }
                        "step.end" => {
                            if str_at(ev, &["finishReason"]) == "stop" {
                                if let Some(idx) = self.t_idx {
                                    s.tr_mut(idx).commit();
                                }
                            }
                        }
                        _ => {}
                    }
                    return Ok(());
                }
                match str_at(m, &["type"]).as_str() {
                    "TurnBegin" => {
                        if let Some(idx) = self.t_idx {
                            let t = s.tr_mut(idx);
                            t.pending.clear();
                            t.say(
                                &id,
                                "user",
                                &visible(field(m, "payload.user_input")),
                                &event_time(o),
                            );
                        }
                    }
                    "ContentPart" => {
                        if str_at(m, &["payload.type"]) == "text" {
                            if let Some(idx) = self.t_idx {
                                s.tr_mut(idx).say(
                                    &id,
                                    "assistant",
                                    &str_at(m, &["payload.text"]),
                                    &event_time(o),
                                );
                            }
                        }
                    }
                    "TurnEnd" => {
                        if let Some(idx) = self.t_idx {
                            s.tr_mut(idx).commit();
                        }
                    }
                    _ => {}
                }
                if typ.is_empty() && !m.is_object() {
                    if let Some(idx) = self.t_idx {
                        emit(
                            s.tr_mut(idx),
                            o,
                            o,
                            &str_at(o, &["role"]),
                            &id,
                            field(o, "content"),
                        );
                    }
                }
            }
            "kiro" => {
                let x = str_at(o, &["session_id"]);
                if !x.is_empty() {
                    self.declare(s, &x);
                    return Ok(());
                }
                let role = match str_at(o, &["kind"]).as_str() {
                    "Prompt" => "user",
                    "AssistantMessage" => "assistant",
                    _ => "",
                };
                if let Some(idx) = self.t_idx {
                    emit(s.tr_mut(idx), o, o, role, &id, field(o, "data.content"));
                }
            }
            "junie" => self.junie(o),
            "antigravity" => {
                let f3 = s.folder(3);
                self.declare(s, &f3);
                let p = Path::new(&s.path);
                let base_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if base_name.starts_with("transcript_full.") {
                    if let Some(dir) = p.parent() {
                        let sibling = dir.join("transcript.jsonl").to_string_lossy().into_owned();
                        if s.selected.contains(&sibling) {
                            return Ok(());
                        }
                    }
                }
                if str_at(o, &["status"]) != "DONE" {
                    return Ok(());
                }
                match str_at(o, &["type"]).as_str() {
                    "USER_INPUT" => {
                        if str_at(o, &["source"]) == "USER_EXPLICIT" {
                            if let Some(idx) = self.t_idx {
                                s.tr_mut(idx).say(
                                    &str_at(o, &["step_index"]),
                                    "user",
                                    &user_request(&str_at(o, &["content"])),
                                    &event_time(o),
                                );
                            }
                        }
                    }
                    "PLANNER_RESPONSE" => {
                        if str_at(o, &["source"]) == "MODEL" {
                            let is_final = list_opt(field(o, "tool_calls")).is_empty();
                            if let Some(idx) = self.t_idx {
                                s.tr_mut(idx).public(
                                    &str_at(o, &["step_index"]),
                                    "assistant",
                                    &str_at(o, &["content"]),
                                    &event_time(o),
                                    is_final,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            "otel" => s.otel(o),
            "ide" => return self.ide_patch(o),
            "muse" => {
                if field(o, "retained_frame").is_some_and(|v| !v.is_null()) {
                    for child in list_opt(field(o, "children")) {
                        let val = decode_str(&str_at(child, &["record_json"]))
                            .map_err(|_| anyhow::anyhow!("invalid retained Muse record"))?;
                        if !val.is_object() {
                            anyhow::bail!("invalid retained Muse record");
                        }
                        self.muse_record(s, &val);
                    }
                } else {
                    self.muse_record(s, o);
                }
            }
            "opencode" => return self.tree_event(s, o),
            _ => anyhow::bail!("unsupported line layout for {}", format_id),
        }
        Ok(())
    }

    fn muse_record(&mut self, s: &mut Scan, o: &Value) {
        if str_at(o, &["stream.kind"]) != "session"
            || str_at(o, &["payload_type"]) != "runtime.session"
            || str_at(o, &["payload.kind"]) != "run"
        {
            return;
        }
        let stream = str_at(o, &["stream.id"]);
        if stream.is_empty() || stream != s.folder(1) {
            return;
        }
        if self.turn.is_empty() {
            self.turn = stream.clone();
        }
        if self.turn != stream {
            return;
        }
        self.select_id(s, &stream);
        if s.folder(2) == "subagent" {
            let f3 = s.folder(3);
            if let Some(idx) = self.t_idx {
                s.tr_mut(idx).link(&f3, "subagent");
            }
        }
        let e = field(o, "payload.event").unwrap_or(&Value::Null);
        match str_at(e, &["kind"]).as_str() {
            "started" => {
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).say(
                        &str_at(o, &["id"]),
                        "user",
                        &str_at(e, &["prompt"]),
                        &event_time(o),
                    );
                }
            }
            "assistant_message_committed" => {
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).public(
                        &str_at(e, &["message_id"]),
                        "assistant",
                        &str_at(e, &["text"]),
                        &event_time(o),
                        true,
                    );
                }
            }
            _ => {}
        }
    }

    pub fn finish(&mut self, s: &mut Scan) -> anyhow::Result<()> {
        if self.t_idx.is_none() {
            return Ok(());
        }
        if !self.rollout_items.is_empty() {
            self.finish_rollout(s, false);
        }
        if !self.tree.is_empty() {
            self.apply_tree(s)?;
        }
        if !self.surface.is_empty() {
            return self.apply_surface(s);
        }
        if let Some(snap) = self.snapshot.take() {
            return s.snapshot(&snap);
        }
        Ok(())
    }

    fn tree_event(&mut self, s: &mut Scan, o: &Value) -> anyhow::Result<()> {
        let typ = str_at(o, &["type"]);
        let mut id = str_at(o, &["uuid", "id"]);
        let parent = str_at(o, &["parentUuid", "parentId", "parent_id"]);

        if typ == "session"
            || typ == "session_start"
            || (typ == "session_info" && s.format.id == "tau")
        {
            if claw_format(&s.format.id) && !id.is_empty() {
                id = claw_id(&s.path, &id);
            }
            self.declare(s, &id);
            if s.format.family == "pi" {
                if let Some(idx) = self.t_idx {
                    let mut par = str_at(o, &["branchedFrom", "parentSession"]);
                    if !par.is_empty() {
                        let norm = par.replace('\\', "/");
                        let base = Path::new(&norm)
                            .file_name()
                            .and_then(|x| x.to_str())
                            .unwrap_or(&norm);
                        par = base.strip_suffix(".jsonl").unwrap_or(base).to_string();
                        let rel = if s.format.id == "omp" { "" } else { "fork" };
                        s.tr_mut(idx).link(&par, rel);
                    }
                }
            }
            return Ok(());
        }

        let mut cleaned_sidechain_obj: Option<Value> = None;
        if !self.fixed_id.is_empty() {
            if typ == "assistant"
                || typ == "message"
                || typ == "system"
                || !str_at(o, &["sessionId"]).is_empty()
            {
                let fid = self.fixed_id.clone();
                self.declare(s, &fid);
            }
            if !self.child_parent.is_empty() || self.fixed_id.starts_with("agent-") {
                if self.child_parent.is_empty() {
                    let sid = str_at(o, &["sessionId", "session_id"]);
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).link(&sid, "subagent");
                    }
                }
                if bool_at(o, "isSidechain") {
                    let mut clone = o.clone();
                    if let Some(map) = clone.as_object_mut() {
                        map.remove("isSidechain");
                    }
                    cleaned_sidechain_obj = Some(clone);
                }
            } else if (s.format.id == "claude" || s.format.id == "iflow")
                && !self.parent_checked
                && !str_at(o, &["sessionId", "session_id"]).is_empty()
            {
                self.parent_checked = true;
                let sid = str_at(o, &["sessionId", "session_id"]);
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).link(&sid, "continuation");
                }
            }
        } else if claw_format(&s.format.id) {
            let is_identified = self.t_idx.is_some_and(|idx| s.tr(idx).identified);
            if !is_identified && !self.fallback_id.is_empty() {
                let cid = claw_id(&s.path, &self.fallback_id);
                self.declare(s, &cid);
            }
        } else {
            self.declare(s, &str_at(o, &["sessionId", "session_id"]));
        }

        let o = cleaned_sidechain_obj.as_ref().unwrap_or(o);

        if typ == "session_header" {
            self.select_id(s, &str_at(o, &["session_id"]));
            return Ok(());
        }
        if typ == "item" && s.format.id == "muse-personal" {
            if str_at(o, &["source"]) != "runtime" {
                return Ok(());
            }
            let im = field(o, "item").unwrap_or(&Value::Null);
            let ityp = str_at(im, &["type"]);
            if ityp == "message" || ityp == "message_parts" {
                if let Some(idx) = self.t_idx {
                    emit(
                        s.tr_mut(idx),
                        o,
                        im,
                        &str_at(im, &["role"]),
                        &str_at(o, &["seq"]),
                        val_at(im, &["parts", "text"]),
                    );
                }
            }
            return Ok(());
        }

        let m = field(o, "message").unwrap_or(&Value::Null);
        let channel = str_at(o, &["origin.kind"]) == "channel" && bool_at(o, "isMeta");
        let mut raw_user_visible = String::new();
        let mut has_raw_user_visible = false;
        let mut weight = false;
        if typ == "user"
            && (!bool_at(o, "isMeta") || channel)
            && !bool_at(o, "isCompactSummary")
        {
            raw_user_visible = visible(field(m, "content"));
            has_raw_user_visible = true;
            let raw_user = raw_user_visible.trim();
            weight = !claude_user_text(o, raw_user).is_empty()
                || (channel && !tag_body(raw_user, "channel").is_empty());
        }
        if hidden(o) {
            if !id.is_empty() {
                self.tree.push(Node {
                    key: id,
                    parent,
                    msg: Message::default(),
                    dropped: false,
                    weight,
                    channel,
                });
            }
            return Ok(());
        }
        if typ == "leaf" {
            self.turn = str_at(o, &["entry_id"]);
            return Ok(());
        }

        self.tmp.messages.clear();
        self.tmp.pending.clear();
        self.tmp.positions.clear();
        self.tmp.seq = 0;
        self.tmp.explicit = false;
        self.tmp.inventory = false;
        self.tmp.cur_byte_offset = s.cur_offset;
        self.tmp.cur_byte_len = s.cur_len;
        self.tmp.cur_line_no = s.cur_line;

        if typ == "message" || typ == "user" || typ == "assistant" {
            let mut role = str_at(m, &["role"]);
            if role.is_empty() {
                role = typ.clone();
            }
            let content = val_at(m, &["content", "parts"]);
            if role == "user" && s.format.family == "claude" {
                let text = if has_raw_user_visible && field(m, "content").is_some_and(|c| !c.is_null())
                {
                    claude_user_text(o, &raw_user_visible)
                } else {
                    claude_user_text(o, &visible(content))
                };
                let val_text = Value::String(text);
                emit(&mut self.tmp, o, m, &role, &id, Some(&val_text));
            } else {
                emit(&mut self.tmp, o, m, &role, &id, content);
            }
        }

        let mut n = Node {
            key: id.clone(),
            parent: parent.clone(),
            msg: Message::default(),
            dropped: false,
            weight,
            channel,
        };
        if let Some(first_pending) = self.tmp.pending.first() {
            n.msg = first_pending.clone();
        } else if let Some(first_msg) = self.tmp.messages.first() {
            n.msg = first_msg.clone();
        }
        if id.is_empty() {
            if !n.msg.role.is_empty() {
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx)
                        .publish("", &n.msg.role, &n.msg.text, &n.msg.at, n.msg.phase);
                }
            }
            return Ok(());
        }
        if !n.msg.role.is_empty() || !parent.is_empty() || typ == "user" || typ == "message" {
            self.tree.push(n);
        }
        Ok(())
    }

    fn claude_branches(&mut self, s: &mut Scan) -> anyhow::Result<bool> {
        let Some(t_idx) = self.t_idx else {
            return Ok(false);
        };
        let base_id = s.tr(t_idx).id.clone();
        let graph: Vec<BranchNode> = self
            .tree
            .iter()
            .map(|n| BranchNode {
                key: n.key.clone(),
                parent: n.parent.clone(),
                user: n.weight,
                channel: n.channel,
                enabled: false,
            })
            .collect();
        let Some(plan) = branches(&base_id, &graph, true)? else {
            return Ok(false);
        };
        for a in plan {
            let n = &self.tree[a.idx];
            if a.owner != base_id {
                s.tr_mut(t_idx).retract(&n.key, &n.msg.role);
            }
            if a.owner.is_empty() {
                continue;
            }
            let owner_idx = s.stream_idx(&a.owner);
            let t = s.tr_mut(owner_idx);
            t.identified = true;
            t.link(&a.parent, "fork");
            if !n.msg.role.is_empty() && !n.dropped {
                t.cur_byte_offset = n.msg.byte_offset;
                t.cur_byte_len = n.msg.byte_len;
                t.cur_line_no = n.msg.line_no;
                t.publish(&n.key, &n.msg.role, &n.msg.text, &n.msg.at, n.msg.phase);
            }
        }
        Ok(true)
    }

    fn apply_tree(&mut self, s: &mut Scan) -> anyhow::Result<()> {
        if s.format.id == "claude" && self.turn.is_empty() {
            if self.claude_branches(s)? {
                self.tree.clear();
                return Ok(());
            }
        }
        let Some(t_idx) = self.t_idx else {
            return Ok(());
        };
        let has_parents = s.format.family != "junie"
            && self.tree.iter().any(|n| !n.parent.is_empty());
        if has_parents {
            let mut by_id: HashMap<&str, usize> = HashMap::with_capacity(self.tree.len());
            for (idx, n) in self.tree.iter().enumerate() {
                by_id.insert(n.key.as_str(), idx);
            }
            let mut leaf = if !self.turn.is_empty() {
                self.turn.as_str()
            } else {
                self.tree.last().map(|n| n.key.as_str()).unwrap_or("")
            };
            let mut seen: HashSet<&str> = HashSet::with_capacity(self.tree.len());
            let mut chain: Vec<usize> = Vec::with_capacity(self.tree.len());
            while !leaf.is_empty() {
                let Some(&idx) = by_id.get(leaf) else {
                    break;
                };
                if !seen.insert(leaf) {
                    anyhow::bail!("cycle in message lineage");
                }
                chain.push(idx);
                leaf = self.tree[idx].parent.as_str();
            }
            let t = s.tr_mut(t_idx);
            if leaf.is_empty() {
                for n in &self.tree {
                    if !seen.contains(n.key.as_str()) {
                        t.retract(&n.key, &n.msg.role);
                    }
                }
            }
            for &idx in chain.iter().rev() {
                let n = &self.tree[idx];
                if !n.dropped && !n.msg.role.is_empty() {
                    t.cur_byte_offset = n.msg.byte_offset;
                    t.cur_byte_len = n.msg.byte_len;
                    t.cur_line_no = n.msg.line_no;
                    t.publish(&n.key, &n.msg.role, &n.msg.text, &n.msg.at, n.msg.phase);
                }
            }
            self.tree.clear();
            return Ok(());
        }
        let t = s.tr_mut(t_idx);
        for n in self.tree.drain(..) {
            if !n.dropped && !n.msg.role.is_empty() {
                t.cur_byte_offset = n.msg.byte_offset;
                t.cur_byte_len = n.msg.byte_len;
                t.cur_line_no = n.msg.line_no;
                t.publish(&n.key, &n.msg.role, &n.msg.text, &n.msg.at, n.msg.phase);
            }
        }
        Ok(())
    }

    fn junie(&mut self, o: &Value) {
        let kind = str_at(o, &["kind"]);
        let t = event_time(o);
        match kind.as_str() {
            "UserPromptEvent" => {
                self.tree.push(Node {
                    key: str_at(o, &["requestId"]),
                    msg: Message {
                        role: "user".to_string(),
                        text: str_at(o, &["presentablePrompt", "prompt"]),
                        at: t,
                        ..Default::default()
                    },
                    ..Default::default()
                });
            }
            "UserMessagesDroppedFromHistory"
            | "UserMessagesFailedInHistory"
            | "UserMessagesCommittedToHistory" => {
                let is_drop = kind != "UserMessagesCommittedToHistory";
                for v in list_opt(field(o, "userMessageIds")) {
                    let target = string_value(Some(v));
                    for node in &mut self.tree {
                        if node.key == target {
                            node.dropped = is_drop;
                        }
                    }
                }
            }
            "SessionA2uxEvent" => {
                let e = field(o, "event.agentEvent").unwrap_or(&Value::Null);
                if str_at(e, &["kind"]) == "ResultBlockUpdatedEvent"
                    && !bool_at(e, "cancelled")
                    && str_at(o, &["event.state"]) != "IN_PROGRESS"
                {
                    self.tree.push(Node {
                        key: str_at(e, &["stepId"]),
                        msg: Message {
                            role: "assistant".to_string(),
                            text: str_at(e, &["result"]),
                            at: t,
                            phase: ReplyPhase::Final,
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                }
            }
            _ => {}
        }
    }

    fn add_rollout(
        &mut self,
        s: &Scan,
        role: &str,
        id: &str,
        body: &str,
        at: &str,
        priority: usize,
        mut phase: ReplyPhase,
    ) {
        if (role != "user" && role != "assistant")
            || body.trim().is_empty()
            || (role == "user" && harness_frame(body))
        {
            return;
        }
        if role == "assistant" && is_assistant_tool_frame(body) {
            phase = ReplyPhase::Intermediate;
        }
        self.rollout_items.push(RolloutItem {
            msg: Message {
                phase,
                id: id.to_string(),
                role: role.to_string(),
                text: body.to_string(),
                at: at.to_string(),
                ends_turn: false,
                byte_offset: s.cur_offset,
                byte_len: s.cur_len,
                line_no: s.cur_line,
            },
            priority,
        });
    }

    fn finish_rollout(&mut self, s: &mut Scan, closed: bool) {
        let items = ordered_rollout(std::mem::take(&mut self.rollout_items));
        self.emit_rollout(s, &items, closed);
    }

    fn emit_rollout(&mut self, s: &mut Scan, items: &[RolloutItem], closed: bool) {
        let Some(t_idx) = self.t_idx else {
            return;
        };
        let t = s.tr_mut(t_idx);
        if closed {
            self.history.push(t.messages.len());
        }
        for item in items {
            let m = &item.msg;
            t.cur_byte_offset = m.byte_offset;
            t.cur_byte_len = m.byte_len;
            t.cur_line_no = m.line_no;
            t.publish(&m.id, &m.role, &m.text, &m.at, m.phase);
        }
        if closed {
            t.commit();
        }
    }

    fn start_rollout(&mut self, s: &mut Scan) {
        let items = ordered_rollout(std::mem::take(&mut self.rollout_items));
        for i in (0..items.len()).rev() {
            if items[i].msg.role == "assistant" && items[i].msg.phase != ReplyPhase::Intermediate {
                self.emit_rollout(s, &items[..=i], true);
                break;
            }
        }
        if let Some(t_idx) = self.t_idx {
            let t = s.tr_mut(t_idx);
            t.explicit = true;
            t.pending.clear();
        }
    }

    fn rollout_meta(&mut self, s: &mut Scan, p: &Value, ordinal: &str) {
        let id = str_at(p, &["id", "session_id"]);
        if id.is_empty() {
            return;
        }
        if !self.lineage.owner.is_empty() {
            if id == self.lineage.parent {
                self.lineage.begin_replay(s, &id);
            }
            return;
        }
        self.lineage.owner = id.clone();
        let sub = field(p, "source.subagent").is_some_and(|v| !v.is_null())
            || str_at(p, &["thread_source"]) == "subagent";
        let mut parent = str_at(p, &["source.subagent.thread_spawn.parent_thread_id"]);
        if sub && parent.is_empty() {
            parent = str_at(p, &["parent_thread_id"]);
        }
        let fork = str_at(p, &["forked_from_id"]);
        if !fork.is_empty() && parent.is_empty() {
            parent = fork.clone();
        }
        self.lineage.parent = parent.clone();

        if let Some((m1, m2)) = rollout_meta_owner_parts(&s.path, &id, &str_at(p, &["session_id"])) {
            let owner = format!("{m1}_{m2}");
            self.lineage.owner = owner.clone();
            self.declare(s, &owner);
            let base = str_at(p, &["history_base.rollout_id"]);
            let mut prev = if !base.is_empty() && base != m1 {
                format!("{m1}_{base}")
            } else {
                m1
            };
            let fork_ord = str_at(p, &["forked_from_ordinal_exclusive"]);
            if !fork.is_empty()
                && (base == fork
                    || (!fork_ord.is_empty()
                        && fork_ord == str_at(p, &["history_base.end_ordinal_exclusive"])))
            {
                prev = fork.clone();
            }
            if let Some(t_idx) = self.t_idx {
                s.tr_mut(t_idx).link(&prev, "continuation");
            }
        } else {
            self.declare(s, &id);
            if let Some(t_idx) = self.t_idx {
                if sub {
                    s.tr_mut(t_idx).link(&parent, "subagent");
                } else if !fork.is_empty() {
                    s.tr_mut(t_idx).link(&fork, "fork");
                }
            }
        }
        if let Some(t_idx) = self.t_idx {
            let sub_other = str_at(p, &["source.subagent.other"]).to_ascii_lowercase();
            let agent_role = str_at(p, &["agent_role"]).to_ascii_lowercase();
            let src_str = str_at(p, &["source"]).to_ascii_lowercase();
            let orig_lower = str_at(p, &["originator"]).to_ascii_lowercase();
            let t = s.tr_mut(t_idx);
            if sub_other == "guardian"
                || sub_other == "reviewer"
                || field(p, "source.subagent.review").is_some_and(|v| !v.is_null())
                || agent_role == "guardian"
                || agent_role == "reviewer"
            {
                t.origin_kind = "reviewer".to_string();
            } else if sub {
                t.origin_kind = "subagent".to_string();
            } else if matches!(src_str.as_str(), "exec" | "automation" | "cron")
                || orig_lower.contains("automation")
                || orig_lower.contains("cron")
            {
                t.origin_kind = "automated".to_string();
            }
        }
        if !fork.is_empty() && !referenced_fork(p, ordinal) {
            self.lineage.begin_replay(s, &fork);
        }
    }

    fn rollout(&mut self, s: &mut Scan, o: &Value) -> anyhow::Result<()> {
        let p = field(o, "payload").unwrap_or(&Value::Null);
        let typ = str_at(p, &["type"]);
        let event = str_at(o, &["type"]);

        if event.is_empty() && legacy_rollout_header(o) && self.lineage.owner.is_empty() {
            self.legacy_codex = true;
            let pn = plain_name(&s.path);
            let owner = pn.strip_suffix(".jsonl").unwrap_or(&pn).to_string();
            self.lineage.owner = owner.clone();
            self.declare(s, &owner);
            return Ok(());
        }
        if self.legacy_codex && event == "message" {
            let role = str_at(o, &["role"]);
            let body = visible(field(o, "content"));
            if !hidden(o) && (role != "user" || !harness_frame(&body)) {
                if let Some(t_idx) = self.t_idx {
                    s.tr_mut(t_idx).publish(
                        &str_at(o, &["id"]),
                        &role,
                        &body,
                        &event_time(o),
                        phase_of(&str_at(o, &["phase"])),
                    );
                }
            }
            return Ok(());
        }
        if event == "session_meta" {
            self.rollout_meta(s, p, &str_at(o, &["ordinal"]));
            return Ok(());
        }
        if self.lineage.suppress(&event, p) {
            return Ok(());
        }
        match event.as_str() {
            "history_mutation" => {
                let op = str_at(p, &["operation"]);
                if op != "append" {
                    anyhow::bail!("unsupported history mutation {:?}", op);
                }
                let ts = field(o, "timestamp").cloned().unwrap_or(Value::Null);
                for it in list_opt(field(p, "items")) {
                    let synth = json!({
                        "type": "response_item",
                        "timestamp": ts,
                        "payload": it,
                    });
                    self.rollout(s, &synth)?;
                }
            }
            "response_item" => {
                if (!typ.is_empty() && typ != "message") || hidden(p) || bool_at(p, "internal") {
                    return Ok(());
                }
                let role = str_at(p, &["role"]);
                self.add_rollout(
                    s,
                    &role,
                    &str_at(p, &["id"]),
                    &visible(field(p, "content")),
                    &event_time(o),
                    2,
                    phase_of(&str_at(p, &["phase"])),
                );
            }
            "event_msg" => match typ.as_str() {
                "task_started" | "turn_started" => self.start_rollout(s),
                "turn_aborted" | "task_aborted" => {
                    if let Some(t_idx) = self.t_idx {
                        s.tr_mut(t_idx).pending.clear();
                    }
                    self.rollout_items.clear();
                }
                "user_message" | "agent_message" => {
                    let role = if typ == "agent_message" {
                        "assistant"
                    } else {
                        "user"
                    };
                    self.add_rollout(
                        s,
                        role,
                        &str_at(p, &["id"]),
                        &str_at(p, &["message"]),
                        &event_time(o),
                        1,
                        phase_of(&str_at(p, &["phase"])),
                    );
                }
                "item_completed" => {
                    let i = field(p, "item").unwrap_or(&Value::Null);
                    let role = match str_at(i, &["type"]).as_str() {
                        "UserMessage" | "userMessage" => "user",
                        "AgentMessage" | "agentMessage" => "assistant",
                        _ => "",
                    };
                    self.add_rollout(
                        s,
                        role,
                        &str_at(i, &["id"]),
                        &visible(val_at(i, &["content", "text", "message"])),
                        &event_time(o),
                        3,
                        phase_of(&str_at(i, &["phase"])),
                    );
                }
                "task_complete" | "turn_complete" => {
                    if field(p, "error").is_some_and(|e| !e.is_null()) {
                        if let Some(t_idx) = self.t_idx {
                            s.tr_mut(t_idx).pending.clear();
                        }
                        self.rollout_items.clear();
                        return Ok(());
                    }
                    let body = str_at(p, &["last_agent_message"]);
                    if !body.is_empty()
                        && !self.rollout_items.iter().any(|m| {
                            m.msg.role == "assistant"
                                && (m.msg.phase != ReplyPhase::Intermediate
                                    || m.msg.text.trim() == body.trim())
                        })
                    {
                        self.add_rollout(
                            s,
                            "assistant",
                            "",
                            &body,
                            &event_time(o),
                            3,
                            ReplyPhase::Final,
                        );
                    }
                    self.finish_rollout(s, true);
                }
                "session_rolled_back" => {
                    let n = str_at(p, &["num_turns"]).parse::<usize>().unwrap_or(0);
                    if n > 0 && n <= self.history.len() {
                        let cut = self.history[self.history.len() - n];
                        if let Some(t_idx) = self.t_idx {
                            let t = s.tr_mut(t_idx);
                            let removed: Vec<(String, String)> = t.messages[cut..]
                                .iter()
                                .map(|m| (m.id.clone(), m.role.clone()))
                                .collect();
                            for (mid, mrole) in removed {
                                t.retract(&mid, &mrole);
                            }
                            t.messages.truncate(cut);
                            self.history.truncate(self.history.len() - n);
                            t.positions.clear();
                            for (i, m) in t.messages.iter().enumerate() {
                                t.positions.insert(format!("{}\0{}", m.role, m.id), i);
                            }
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
        Ok(())
    }
}

fn legacy_rollout_header(o: &Value) -> bool {
    let Some(map) = o.as_object() else {
        return false;
    };
    !str_at(o, &["id"]).is_empty()
        && map.contains_key("instructions")
        && map.get("payload").is_none_or(|v| v.is_null())
}

fn ordered_rollout(mut items: Vec<RolloutItem>) -> Vec<RolloutItem> {
    if items.len() < 2 {
        return items;
    }
    let mut slots = vec![0usize; items.len()];
    for role in ["user", "assistant"] {
        let mut copies: [Vec<usize>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let mut best = 0usize;
        for (i, m) in items.iter().enumerate() {
            if m.msg.role == role && m.priority < 4 {
                copies[m.priority].push(i);
                if m.priority > best {
                    best = m.priority;
                }
            }
        }
        if best == 0 {
            continue;
        }
        let best_indices = copies[best].clone();
        for (j, &at) in best_indices.iter().enumerate() {
            let mut first = at;
            for prio in 1..best {
                let indices = &copies[prio];
                if indices.len() == best_indices.len() {
                    let other_idx = indices[j];
                    if other_idx < first {
                        first = other_idx;
                    }
                    let other_phase = items[other_idx].msg.phase;
                    let same_text = items[at].msg.text == items[other_idx].msg.text;
                    let compat_id = items[at].msg.id.is_empty()
                        || items[other_idx].msg.id.is_empty()
                        || items[at].msg.id == items[other_idx].msg.id;
                    if items[at].msg.phase == ReplyPhase::Unmarked && same_text && compat_id {
                        items[at].msg.phase = other_phase;
                    }
                }
            }
            slots[first] = at + 1;
        }
    }
    let mut out = Vec::with_capacity(items.len());
    for at in slots {
        if at > 0 {
            out.push(items[at - 1].clone());
        }
    }
    out
}
