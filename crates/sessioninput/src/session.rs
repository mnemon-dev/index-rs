use std::collections::{HashMap, HashSet};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::envelopes::{codex_user_text, strip_user_envelopes};
use crate::formats::to_slash;
use crate::mask::mask_sensitive;
use crate::{
    indexed_message_text, is_assistant_tool_frame, InventorySession, Parent, ReadOptions, Record,
    Session,
};

pub(crate) const DEFAULT_MAX_INDEX_MESSAGE_BYTES: usize = 2 << 20;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum ReplyPhase {
    #[default]
    Unmarked,
    Intermediate,
    Final,
}

pub(crate) fn phase_of(phase: &str) -> ReplyPhase {
    match phase {
        "final_answer" | "final" => ReplyPhase::Final,
        "commentary" | "analysis" | "reasoning" | "thinking" | "tool_call" | "tool_result"
        | "progress" => ReplyPhase::Intermediate,
        _ => ReplyPhase::Unmarked,
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Message {
    pub id: String,
    pub role: String,
    pub text: String,
    pub at: String,
    pub phase: ReplyPhase,
    pub ends_turn: bool,
    pub byte_offset: i64,
    pub byte_len: usize,
    pub line_no: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Transcript {
    pub last_artifact: String,
    pub opaque: bool,
    pub decoded: bool,
    pub parents: HashMap<String, String>,
    pub identified: bool,
    pub inventory: bool,
    pub artifacts: HashSet<String>,
    pub withdrawn: HashMap<String, Message>,
    pub id: String,
    pub messages: Vec<Message>,
    pub pending: Vec<Message>,
    pub positions: HashMap<String, usize>,
    pub seq: usize,
    pub explicit: bool,
    pub cur_byte_offset: i64,
    pub cur_byte_len: usize,
    pub cur_line_no: usize,
    pub title: String,
    pub origin_kind: String,
    pub project_name: String,
    pub cwd: String,
    pub git_branch: String,
    pub primary_model: String,
    pub refs: Vec<String>,
    pub ref_set: HashSet<String>,
}

pub(crate) fn digest(s: &str) -> String {
    let sum = Sha256::digest(s.as_bytes());
    hex::encode(&sum[..16])
}

pub(crate) fn sha256_text(b: &[u8]) -> String {
    let sum = Sha256::digest(b);
    hex::encode(sum)
}

pub(crate) fn message_id1_and_prefix(m: &Message) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(m.role.as_bytes());
    hasher.update([0u8]);
    hasher.update(m.id.as_bytes());
    let sum = hasher.finalize();
    let hex16 = hex::encode(&sum[..16]);
    let prefix = format!("msg-{hex16}-");
    let id1 = format!("{prefix}1");
    (id1, prefix)
}

pub(crate) fn message_prefix(m: &Message) -> String {
    let mut hasher = Sha256::new();
    hasher.update(m.role.as_bytes());
    hasher.update([0u8]);
    hasher.update(m.id.as_bytes());
    let sum = hasher.finalize();
    format!("msg-{}-", hex::encode(&sum[..16]))
}

pub(crate) fn source_key(format: &str, id: &str) -> String {
    if format == "openclaw" || format == "qclaw" {
        if let Some(suffix) = id.strip_prefix("main:") {
            return suffix.to_string();
        }
        if id.contains(':') {
            return format!("\0scoped\0{id}");
        }
    }
    id.to_string()
}

pub(crate) fn source_id(format: &str, id: &str) -> String {
    format!("session-{format}-{}", digest(&source_key(format, id)))
}

pub(crate) fn locator_for(format: &str, session: &str, m: &Message) -> String {
    let locator = format!(
        "session://{format}/{}#{}/{}",
        fileidentity::path_escape(session),
        m.role,
        fileidentity::path_escape(&m.id)
    );
    if locator.len() > 2000 {
        format!(
            "session://{format}/{}#{}/{}",
            digest(session),
            m.role,
            digest(&m.id)
        )
    } else {
        locator
    }
}

pub(crate) fn summarize_title(s: &str) -> String {
    let mut trimmed = s.trim();
    if let Some(idx) = trimmed.find(['\r', '\n']) {
        trimmed = trimmed[..idx].trim();
    }
    let mut char_indices = trimmed.char_indices();
    if let Some((byte_idx, _)) = char_indices.nth(80) {
        trimmed[..byte_idx].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

impl Transcript {
    pub fn new(id: String, inventory: bool) -> Self {
        Self {
            id,
            inventory,
            ..Default::default()
        }
    }

    pub fn link(&mut self, parent: &str, relation: &str) {
        if parent.is_empty() || parent == self.id {
            return;
        }
        self.parents.insert(parent.to_string(), relation.to_string());
    }

    pub fn add_ref(&mut self, raw_ref: &str) {
        let r = raw_ref.trim();
        if r.is_empty() || r.len() > 260 || r.contains(['\r', '\n', '\0']) {
            return;
        }
        if self.refs.len() >= 256 {
            return;
        }
        if self.ref_set.insert(r.to_string()) {
            self.refs.push(r.to_string());
        }
    }

    pub fn say(&mut self, id: &str, role: &str, body: &str, at: &str) {
        self.say_phase(id, role, body, at, ReplyPhase::Unmarked);
    }

    pub fn say_phase(&mut self, id: &str, role: &str, body: &str, at: &str, phase: ReplyPhase) {
        if role != "user" && role != "assistant" {
            return;
        }
        let mut clean_body = if role == "user" {
            strip_user_envelopes(body)
        } else {
            body.to_string()
        };
        if clean_body.trim().is_empty() {
            return;
        }
        if self.inventory {
            clean_body.clear();
        }
        self.seq += 1;
        let msg_id = if id.is_empty() {
            format!("ordinal-{}", self.seq)
        } else {
            id.to_string()
        };
        self.pending.push(Message {
            id: msg_id,
            role: role.to_string(),
            text: clean_body,
            phase,
            at: at.to_string(),
            ends_turn: false,
            byte_offset: self.cur_byte_offset,
            byte_len: self.cur_byte_len,
            line_no: self.cur_line_no,
        });
    }

    pub fn commit(&mut self) {
        if self.explicit {
            if let Some(last) = self.pending.last_mut() {
                last.ends_turn = true;
            }
        }
        for m in self.pending.drain(..) {
            let k = format!("{}\0{}", m.role, m.id);
            if !self.withdrawn.is_empty() {
                self.withdrawn.remove(&k);
            }
            if let Some(&idx) = self.positions.get(&k) {
                self.messages[idx] = m;
            } else {
                let idx = self.messages.len();
                self.positions.insert(k, idx);
                self.messages.push(m);
            }
        }
    }

    pub fn public(&mut self, id: &str, role: &str, body: &str, at: &str, is_final: bool) {
        let phase = if is_final {
            ReplyPhase::Unmarked
        } else {
            ReplyPhase::Intermediate
        };
        self.publish(id, role, body, at, phase);
    }

    pub fn publish(&mut self, id: &str, role: &str, body: &str, at: &str, phase: ReplyPhase) {
        self.say_phase(id, role, body, at, phase);
        if !self.explicit
            && role == "assistant"
            && phase != ReplyPhase::Intermediate
            && !body.trim().is_empty()
        {
            self.commit();
        }
    }

    pub fn retract(&mut self, id: &str, role: &str) {
        if role.is_empty() || id.is_empty() {
            return;
        }
        let k = format!("{role}\0{id}");
        self.withdrawn.insert(
            k,
            Message {
                id: id.to_string(),
                role: role.to_string(),
                ..Default::default()
            },
        );
    }

    pub fn represented(&self) -> bool {
        self.identified || !self.messages.is_empty() || !self.pending.is_empty() || !self.withdrawn.is_empty()
    }

    pub fn summary(&self, format: &str) -> InventorySession {
        let mut msg_count = 0usize;
        for m in &self.messages {
            let k = format!("{}\0{}", m.role, m.id);
            if !self.withdrawn.contains_key(&k) {
                msg_count += 1;
            }
        }
        let pending = self.pending.len();
        let withdrawn = self.withdrawn.len();
        let status = if msg_count > 0 {
            "ready"
        } else if withdrawn > 0 {
            "withdrawals_only"
        } else if pending > 0 {
            "pending"
        } else if self.opaque && !self.decoded {
            "encrypted_identity_only"
        } else {
            "no_public_text"
        };
        let mut artifacts: Vec<String> = self.artifacts.iter().cloned().collect();
        artifacts.sort();
        let mut parents: Vec<Parent> = self
            .parents
            .iter()
            .map(|(pid, rel)| Parent {
                session_id: pid.clone(),
                source_id: source_id(format, pid),
                relation: rel.clone(),
            })
            .collect();
        parents.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        InventorySession {
            id: self.id.clone(),
            source_id: source_id(format, &self.id),
            status: status.to_string(),
            messages: msg_count,
            pending,
            withdrawn,
            parents,
            artifacts,
        }
    }

    pub fn final_dialogue(&self) -> Vec<Message> {
        let mut out = Vec::with_capacity(self.messages.len());
        let mut reply: Option<Message> = None;
        let flush = |reply: &mut Option<Message>, out: &mut Vec<Message>| {
            if let Some(r) = reply.take() {
                if r.role == "assistant" && r.phase != ReplyPhase::Intermediate {
                    out.push(r);
                }
            }
        };
        for orig in &self.messages {
            if !self.withdrawn.is_empty() {
                let k = format!("{}\0{}", orig.role, orig.id);
                if self.withdrawn.contains_key(&k) {
                    continue;
                }
            }
            if orig.role == "user" {
                flush(&mut reply, &mut out);
                out.push(orig.clone());
                continue;
            }
            if orig.role != "assistant" {
                continue;
            }
            let mut m = orig.clone();
            if is_assistant_tool_frame(&m.text)
                || is_tool_result_envelope_text(&m.text)
                || is_automated_assistant_noise(&m.text)
            {
                m.phase = ReplyPhase::Intermediate;
            }
            if reply.as_ref().map(|r| r.phase) == Some(ReplyPhase::Final)
                && m.phase == ReplyPhase::Final
            {
                flush(&mut reply, &mut out);
            }
            if reply.as_ref().map(|r| r.phase) != Some(ReplyPhase::Final) {
                reply = Some(m.clone());
            }
            if m.ends_turn {
                flush(&mut reply, &mut out);
            }
        }
        flush(&mut reply, &mut out);
        out
    }

    pub fn to_session(&mut self, format: &str, path: &str, opts: &ReadOptions) -> Session {
        if self.id.is_empty() {
            self.id = format!("file-{}", digest(&to_slash(path)));
        }
        let source = source_id(format, &self.id);
        let mut identity = self.id.as_str();
        if (format == "openclaw" || format == "qclaw") && identity.starts_with("main:") {
            identity = &identity["main:".len()..];
        }
        let mut project_name = self.project_name.clone();
        if project_name.is_empty() && !self.cwd.is_empty() {
            let cleaned = fileidentity::clean_native(&self.cwd);
            let base = fileidentity::base_native(&cleaned);
            if !base.is_empty() && base != "." && base != std::path::MAIN_SEPARATOR_STR {
                project_name = base;
            }
        }
        let summary = self.summary(format);
        let mut origin_kind = self.origin_kind.clone();
        if origin_kind.is_empty() {
            for p in &summary.parents {
                if p.relation == "subagent" {
                    origin_kind = "subagent".to_string();
                    break;
                }
            }
        }
        let mut owned_prefixes =
            HashMap::with_capacity(self.messages.len() + self.withdrawn.len());
        let mut withdrawn_locs = Vec::with_capacity(self.withdrawn.len());
        for m in self.withdrawn.values() {
            let loc = locator_for(format, identity, m);
            owned_prefixes.insert(loc.clone(), message_prefix(m));
            withdrawn_locs.push(loc);
        }
        withdrawn_locs.sort();

        let mut max_msg_bytes = opts.max_message_bytes;
        if opts.no_split && max_msg_bytes == 0 {
            max_msg_bytes = DEFAULT_MAX_INDEX_MESSAGE_BYTES;
        }
        let mut in_automated_turn = false;
        let mut user_turns_total = 0usize;
        let mut user_turns_automated = 0usize;
        let loc_base = format!("session://{format}/{}#", fileidentity::path_escape(identity));
        let user_loc_base = format!("{loc_base}user/");
        let asst_loc_base = format!("{loc_base}assistant/");

        let messages_storage;
        let messages: &[Message] = if opts.final_replies_only {
            messages_storage = self.final_dialogue();
            &messages_storage
        } else {
            &self.messages
        };

        let mut title = self.title.clone();
        let mut records = Vec::with_capacity(messages.len());

        for m in messages {
            if !self.withdrawn.is_empty() {
                let k = format!("{}\0{}", m.role, m.id);
                if self.withdrawn.contains_key(&k) {
                    continue;
                }
            }
            let raw_body = if format == "codex" && m.role == "user" {
                codex_user_text(&m.text)
            } else {
                m.text.clone()
            };
            let clean = indexed_message_text(&raw_body);
            if is_tool_result_envelope_text(&clean) {
                continue;
            }
            let mut turn_kind = String::new();
            if m.role == "user" {
                user_turns_total += 1;
                if is_automated_harness_frame(&clean) {
                    in_automated_turn = true;
                    user_turns_automated += 1;
                    turn_kind = "automated".to_string();
                } else {
                    in_automated_turn = false;
                }
            } else if in_automated_turn || is_automated_assistant_noise(&clean) {
                turn_kind = "automated".to_string();
            }
            if title.is_empty()
                && m.role == "user"
                && turn_kind != "automated"
                && !clean.trim().is_empty()
            {
                title = summarize_title(&clean);
            }
            let role_loc_base: String;
            let base_ref = match m.role.as_str() {
                "user" => user_loc_base.as_str(),
                "assistant" => asst_loc_base.as_str(),
                other => {
                    role_loc_base = format!("{loc_base}{other}/");
                    role_loc_base.as_str()
                }
            };
            let escaped_id = fileidentity::path_escape(&m.id);
            let locator = if base_ref.len() + escaped_id.len() > 2000 {
                format!(
                    "session://{format}/{}#{}/{}",
                    digest(identity),
                    m.role,
                    digest(&m.id)
                )
            } else {
                format!("{base_ref}{escaped_id}")
            };
            let (id1, prefix) = message_id1_and_prefix(m);
            owned_prefixes.insert(locator.clone(), prefix.clone());

            if opts.no_split {
                let mut body = clean;
                if body.len() > max_msg_bytes {
                    let mut size = max_msg_bytes;
                    while size > 0 && !body.is_char_boundary(size) {
                        size -= 1;
                    }
                    body.truncate(size);
                }
                records.push(Record {
                    id: id1,
                    native_msg_id: m.id.clone(),
                    role: m.role.clone(),
                    turn_kind,
                    title: String::new(),
                    content: body,
                    locator,
                    event_at: m.at.clone(),
                    byte_offset: m.byte_offset,
                    byte_len: m.byte_len,
                    line_no: m.line_no,
                });
                continue;
            }

            let mut rem = clean.as_str();
            let mut part = 1usize;
            while !rem.is_empty() {
                let mut size = rem.len().min(100_000);
                while size < rem.len() && !rem.is_char_boundary(size) {
                    size -= 1;
                }
                let rec_id = if part == 1 {
                    id1.clone()
                } else {
                    format!("{prefix}{part}")
                };
                records.push(Record {
                    id: rec_id,
                    native_msg_id: m.id.clone(),
                    role: m.role.clone(),
                    turn_kind: turn_kind.clone(),
                    title: String::new(),
                    content: rem[..size].to_string(),
                    locator: locator.clone(),
                    event_at: m.at.clone(),
                    byte_offset: m.byte_offset,
                    byte_len: m.byte_len,
                    line_no: m.line_no,
                });
                rem = &rem[size..];
                part += 1;
            }
        }

        if origin_kind.is_empty() && user_turns_total > 0 && user_turns_total == user_turns_automated
        {
            origin_kind = "automated".to_string();
        }
        if title.is_empty() {
            for rec in &records {
                if rec.role == "user" && !rec.content.trim().is_empty() {
                    title = summarize_title(&rec.content);
                    break;
                }
            }
        }

        Session {
            status: summary.status,
            parents: summary.parents,
            owned_prefixes,
            withdrawn: withdrawn_locs,
            artifacts: summary.artifacts,
            format: format.to_string(),
            id: self.id.clone(),
            source_id: source,
            origin_kind,
            title,
            project_name,
            cwd: self.cwd.clone(),
            git_branch: self.git_branch.clone(),
            primary_model: self.primary_model.clone(),
            refs: self.refs.clone(),
            records,
            pending: self.pending.len(),
        }
    }
}

pub(crate) fn is_tool_result_envelope_text(text: &str) -> bool {
    let trimmed = text.trim();
    for prefix in [
        "[external_agent_tool_result]",
        "<tool_response>",
        "<tool_response ",
        "<function_response>",
        "<function_response ",
        "<tool_output>",
        "<tool_output ",
    ] {
        if trimmed.starts_with(prefix) {
            return true;
        }
    }
    false
}

pub(crate) fn is_automated_assistant_noise(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed == "NO_REPLY" || trimmed == "HEARTBEAT_OK" {
        return true;
    }
    is_automated_harness_frame(trimmed)
}

pub(crate) fn is_automated_harness_frame(text: &str) -> bool {
    let trimmed = text.trim();
    if !trimmed.starts_with('<') {
        return false;
    }
    for prefix in [
        "<heartbeat>",
        "<heartbeat ",
        "<automation_id>",
        "<scheduled-task>",
        "<scheduled-task ",
        "<cron-trigger>",
        "<cron-trigger ",
        "<system-reminder>",
        "<system-reminder ",
        "<task-notification>",
        "<task-notification ",
        "<recommended_plugins>",
        "<recommended_plugins ",
        "<environment_context>",
        "<INSTRUCTIONS>",
    ] {
        if trimmed.starts_with(prefix) {
            return true;
        }
    }
    false
}

pub(crate) fn list(v: &Value) -> Option<&[Value]> {
    v.as_array().map(|a| a.as_slice())
}

pub(crate) fn list_opt<'a>(v: Option<&'a Value>) -> &'a [Value] {
    v.and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

pub(crate) fn field<'a>(mut v: &'a Value, mut path: &str) -> Option<&'a Value> {
    loop {
        let m = v.as_object()?;
        if let Some((head, tail)) = path.split_once('.') {
            v = m.get(head)?;
            path = tail;
        } else {
            return m.get(path);
        }
    }
}

pub(crate) fn string_value(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub(crate) fn str_at(v: &Value, paths: &[&str]) -> String {
    for &p in paths {
        let s = string_value(field(v, p));
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}

pub(crate) fn val_at<'a>(v: &'a Value, paths: &[&str]) -> Option<&'a Value> {
    for &p in paths {
        if let Some(x) = field(v, p) {
            if !x.is_null() {
                return Some(x);
            }
        }
    }
    None
}

pub(crate) fn bool_at(v: &Value, path: &str) -> bool {
    field(v, path).and_then(|x| x.as_bool()).unwrap_or(false)
}

pub(crate) fn role_of(s: &str) -> &'static str {
    match s {
        "user" | "human" => return "user",
        "assistant" | "agent" | "model" | "gemini" | "ai" | "grok" | "bot" => return "assistant",
        "" => return "",
        _ => {}
    }
    match s.to_ascii_lowercase().as_str() {
        "user" | "human" => "user",
        "assistant" | "agent" | "model" | "gemini" | "ai" | "grok" | "bot" => "assistant",
        _ => "",
    }
}

pub(crate) fn visible(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    let Some(items) = list(val) else {
        return String::new();
    };
    if items.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    for x in items {
        if let Some(s) = x.as_str() {
            parts.push(s.to_string());
        } else if x.is_object() {
            if bool_at(x, "thought")
                || bool_at(x, "hidden")
                || bool_at(x, "synthetic")
                || field(x, "functionCall").is_some_and(|f| !f.is_null())
                || field(x, "functionResponse").is_some_and(|f| !f.is_null())
            {
                continue;
            }
            match str_at(x, &["type", "kind"]).as_str() {
                "" | "text" | "input_text" | "output_text" | "Text" | "markdown" | "text/plain" => {
                    let p = str_at(x, &["text", "value", "data", "content"]);
                    if !p.is_empty() {
                        parts.push(p);
                    }
                }
                _ => continue,
            }
        }
    }
    parts.join("\n")
}

fn parse_2_digits(b: &[u8]) -> Option<u32> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some(((b[0] - b'0') as u32) * 10 + ((b[1] - b'0') as u32))
}

pub(crate) fn is_canonical_utc_rfc3339_nano(s: &str) -> bool {
    let b = s.as_bytes();
    let n = b.len();
    if !(20..=30).contains(&n)
        || b[n - 1] != b'Z'
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let (Some(y_hi), Some(y_lo), Some(mon), Some(day), Some(hr), Some(mn), Some(sc)) = (
        parse_2_digits(&b[0..2]),
        parse_2_digits(&b[2..4]),
        parse_2_digits(&b[5..7]),
        parse_2_digits(&b[8..10]),
        parse_2_digits(&b[11..13]),
        parse_2_digits(&b[14..16]),
        parse_2_digits(&b[17..19]),
    ) else {
        return false;
    };
    let year = y_hi * 100 + y_lo;
    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&mon)
        || day < 1
        || hr > 23
        || mn > 59
        || sc > 59
    {
        return false;
    }
    let max_day = match mon {
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 31,
    };
    if day > max_day {
        return false;
    }
    if n == 20 {
        return true;
    }
    if n == 21 || b[19] != b'.' || b[n - 2] == b'0' {
        return false;
    }
    b[20..n - 1].iter().all(|c| c.is_ascii_digit())
}

pub(crate) fn format_utc_rfc3339_nano(dt: DateTime<Utc>) -> String {
    let base = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
    let mut nanos = dt.timestamp_subsec_nanos();
    if nanos >= 1_000_000_000 {
        nanos -= 1_000_000_000;
    }
    if nanos == 0 {
        format!("{base}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{base}.{trimmed}Z")
    }
}

pub(crate) fn stamp(v: Option<&Value>) -> String {
    let s = string_value(v);
    stamp_str(&s)
}

fn parse_go_timestamp_layouts(s: &str) -> Option<DateTime<Utc>> {
    // Matches Go's three layouts in session.go:
    // 1. time.RFC3339Nano ("2006-01-02T15:04:05.999999999Z07:00")
    // 2. "2006-01-02T15:04:05.999999999"
    // 3. "2006-01-02 15:04:05.999999999"
    let b = s.as_bytes();
    if b.len() < 18 {
        return None;
    }
    if !b[0..4].iter().all(|c| c.is_ascii_digit())
        || b[4] != b'-'
        || !b[5..7].iter().all(|c| c.is_ascii_digit())
        || b[7] != b'-'
        || !b[8..10].iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let sep = b[10];
    if sep != b'T' && sep != b' ' {
        return None;
    }
    // stdHour ("15") in Go time.Parse accepts 1 or 2 digits (0..=23)
    let mut pos = 11usize;
    let hr_start = pos;
    while pos < b.len() && pos - hr_start < 2 && b[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos == hr_start {
        return None;
    }
    let hour: u32 = s[hr_start..pos].parse().ok()?;
    if hour > 23 {
        return None;
    }
    if pos + 6 > b.len()
        || b[pos] != b':'
        || !b[pos + 1..pos + 3].iter().all(|c| c.is_ascii_digit())
        || b[pos + 3] != b':'
        || !b[pos + 4..pos + 6].iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let minute: u32 = s[pos + 1..pos + 3].parse().ok()?;
    let second: u32 = s[pos + 4..pos + 6].parse().ok()?;
    if minute > 59 || second > 59 {
        return None;
    }
    pos += 6;

    let mut nanos: u32 = 0;
    if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 {
            return None;
        }
        // Go time.parseNanoseconds accepts >= 1 fractional digits and truncates after 9 digits.
        let keep = frac_len.min(9);
        let padded = format!("{:0<9}", &s[frac_start..frac_start + keep]);
        nanos = padded.parse().ok()?;
    }

    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_nano_opt(hour, minute, second, nanos)?;
    let ndt = NaiveDateTime::new(date, time);

    if pos == b.len() {
        // Matches "2006-01-02T15:04:05.999999999" or "2006-01-02 15:04:05.999999999"
        return Some(ndt.and_utc());
    }
    if sep != b'T' {
        // Space separator layout has no timezone component
        return None;
    }
    // RFC3339Nano timezone: 'Z' or ('+'|'-')HH:MM with Go's hr <= 24, mm <= 60 bounds
    if b[pos] == b'Z' && pos + 1 == b.len() {
        return Some(ndt.and_utc());
    }
    if (b[pos] == b'+' || b[pos] == b'-')
        && pos + 6 == b.len()
        && b[pos + 1..pos + 3].iter().all(|c| c.is_ascii_digit())
        && b[pos + 3] == b':'
        && b[pos + 4..pos + 6].iter().all(|c| c.is_ascii_digit())
    {
        let tz_hr: i64 = s[pos + 1..pos + 3].parse().ok()?;
        let tz_mm: i64 = s[pos + 4..pos + 6].parse().ok()?;
        if tz_hr > 24 || tz_mm > 60 {
            return None;
        }
        let mut zone_offset = (tz_hr * 60 + tz_mm) * 60;
        if b[pos] == b'-' {
            zone_offset = -zone_offset;
        }
        let utc_ndt = ndt - chrono::TimeDelta::seconds(zone_offset);
        return Some(utc_ndt.and_utc());
    }
    None
}

pub(crate) fn stamp_str(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    if is_canonical_utc_rfc3339_nano(s) {
        return s.to_string();
    }
    if let Some(dt) = parse_go_timestamp_layouts(s) {
        return format_utc_rfc3339_nano(dt);
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    let Ok(n) = whole.parse::<i64>() else {
        return String::new();
    };
    if n < 315_532_800 {
        return String::new();
    }
    let digits: usize = if n > 4_102_444_800_000_000_000 {
        return String::new();
    } else if n > 4_102_444_800_000_000 {
        0
    } else if n > 4_102_444_800_000 {
        3
    } else if n > 4_102_444_800 {
        6
    } else {
        9
    };
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    let frac_trunc = if frac.len() > digits {
        &frac[..digits]
    } else {
        frac
    };
    let extra: i64 = if digits > 0 {
        let padded = format!("{frac_trunc:0<width$}", width = digits);
        padded.parse::<i64>().unwrap_or(0)
    } else {
        0
    };
    let total_nanos: i128 = match digits {
        9 => (n as i128) * 1_000_000_000 + (extra as i128),
        6 => (n as i128) * 1_000_000 + (extra as i128),
        3 => (n as i128) * 1_000 + (extra as i128),
        _ => n as i128,
    };
    let secs = total_nanos.div_euclid(1_000_000_000) as i64;
    let sub_nanos = total_nanos.rem_euclid(1_000_000_000) as u32;
    DateTime::from_timestamp(secs, sub_nanos)
        .map(format_utc_rfc3339_nano)
        .unwrap_or_default()
}

pub(crate) fn event_time(o: &Value) -> String {
    stamp(val_at(
        o,
        &[
            "timestamp",
            "createdAt",
            "created_at",
            "time",
            "ts",
            "timestamp_ms",
            "timestampMs",
            "recorded_at",
            "create_time",
        ],
    ))
}

pub(crate) fn hidden(o: &Value) -> bool {
    if o.is_null() {
        return false;
    }
    bool_at(o, "isMeta")
        || bool_at(o, "isCompactSummary")
        || bool_at(o, "isSidechain")
        || bool_at(o, "hidden")
        || bool_at(o, "hide")
        || bool_at(o, "partial")
        || bool_at(o, "synthetic")
        || bool_at(o, "metadata.is_visually_hidden_from_conversation")
        || !str_at(o, &["synthetic_reason"]).is_empty()
        || str_at(o, &["visibility"]) == "llm_only"
}

pub(crate) fn is_ongoing_finish_reason(finish: &str) -> bool {
    matches!(
        finish,
        "tool_use"
            | "toolUse"
            | "tool_calls"
            | "tool-calls"
            | "function_call"
            | "error"
            | "aborted"
            | "length"
            | "max_tokens"
    )
}

pub(crate) fn is_tool_call_part_type(typ: &str) -> bool {
    matches!(
        typ,
        "tool_use" | "tool-call" | "tool_call" | "toolCall" | "function_call"
    )
}

pub(crate) fn emit(
    t: &mut Transcript,
    outer: &Value,
    inner: &Value,
    role: &str,
    id: &str,
    content: Option<&Value>,
) {
    if hidden(outer) || hidden(inner) {
        return;
    }
    let r = role_of(role);
    if r.is_empty() {
        return;
    }
    let finish = str_at(
        inner,
        &["stop_reason", "stopReason", "finish_reason", "finishReason"],
    );
    let mut at = event_time(outer);
    if at.is_empty() {
        at = event_time(inner);
    }
    let mut ongoing = is_ongoing_finish_reason(&finish)
        || !list_opt(field(inner, "tool_calls")).is_empty()
        || !list_opt(field(inner, "toolCalls")).is_empty();
    if !ongoing {
        for part in list_opt(content) {
            if is_tool_call_part_type(&str_at(part, &["type"]))
                || field(part, "functionCall").is_some_and(|f| !f.is_null())
            {
                ongoing = true;
                break;
            }
        }
    }
    let mut phase = phase_of(&str_at(inner, &["phase"]));
    if ongoing {
        phase = ReplyPhase::Intermediate;
    }
    t.publish(id, r, &visible(content), &at, phase);
}

pub(crate) fn harvest_metadata(t: &mut Transcript, o: &Value, decode_fn: fn(&[u8]) -> anyhow::Result<Value>) {
    if !o.is_object() {
        return;
    }
    if t.cwd.is_empty() {
        let c = str_at(
            o,
            &[
                "cwd",
                "payload.cwd",
                "data.cwd",
                "session.cwd",
                "working_directory",
                "workingDirectory",
                "workspace",
                "projectPath",
                "metadata.cwd",
            ],
        );
        if !c.is_empty() {
            t.cwd = fileidentity::clean_workspace(&c);
        }
    }
    if t.project_name.is_empty() {
        let p = str_at(
            o,
            &[
                "projectName",
                "project_name",
                "payload.projectName",
                "payload.project_name",
            ],
        );
        if !p.is_empty() {
            t.project_name = p;
        }
    }
    if t.git_branch.is_empty() {
        let b = str_at(
            o,
            &[
                "gitBranch",
                "git_branch",
                "payload.git.branch",
                "git.branch",
                "payload.git_branch",
                "data.gitBranch",
            ],
        );
        if !b.is_empty() {
            t.git_branch = b;
        }
    }
    if t.primary_model.is_empty() {
        let m = str_at(
            o,
            &[
                "message.model",
                "model",
                "payload.model",
                "data.model",
                "model_name",
                "payload.info.model",
            ],
        );
        if !m.is_empty() {
            t.primary_model = m;
        }
    }
    if t.title.is_empty() {
        let ttl = str_at(
            o,
            &[
                "title",
                "summary",
                "session_title",
                "payload.title",
                "data.title",
            ],
        );
        if !ttl.is_empty() {
            t.title = summarize_title(&ttl);
        }
    }
    harvest_tool_refs(t, o, decode_fn);
}

fn harvest_tool_refs(t: &mut Transcript, o: &Value, decode_fn: fn(&[u8]) -> anyhow::Result<Value>) {
    if let Some(msg) = field(o, "message") {
        if msg.is_object() {
            for part in list_opt(field(msg, "content")) {
                if !part.is_object() {
                    continue;
                }
                let pt = str_at(part, &["type"]);
                if matches!(pt.as_str(), "tool_use" | "tool-call" | "toolCall") {
                    if let Some(inp) = field(part, "input") {
                        extract_input_refs(t, inp);
                    }
                    if let Some(args) = field(part, "arguments") {
                        extract_input_refs(t, args);
                    }
                }
            }
            for tc in list_opt(field(msg, "tool_calls")) {
                if tc.is_object() {
                    if let Some(args) = field(tc, "function.arguments") {
                        extract_input_refs(t, args);
                    }
                    if let Some(inp) = field(tc, "input") {
                        extract_input_refs(t, inp);
                    }
                }
            }
        }
    }
    if let Some(p) = field(o, "payload") {
        if p.is_object() {
            let pt = str_at(p, &["type"]);
            if pt == "function_call" || pt == "custom_tool_call" {
                let raw_args = str_at(p, &["arguments", "input"]);
                if raw_args.trim_start().starts_with('{') {
                    if let Ok(v) = decode_fn(raw_args.as_bytes()) {
                        extract_input_refs(t, &v);
                    }
                }
            }
        }
    }
}

fn extract_input_refs(t: &mut Transcript, inp: &Value) {
    if !inp.is_object() {
        return;
    }
    for k in [
        "file_path",
        "path",
        "target_file",
        "TargetFile",
        "AbsolutePath",
        "filePath",
        "filename",
        "directory",
        "cwd",
        "commit",
        "sha",
    ] {
        let v = str_at(inp, &[k]);
        if !v.is_empty() {
            t.add_ref(&mask_sensitive(&v));
        }
    }
    for k in ["paths", "files"] {
        for item in list_opt(field(inp, k)) {
            let s = string_value(Some(item));
            if !s.is_empty() {
                t.add_ref(&mask_sensitive(&s));
            }
        }
    }
}
