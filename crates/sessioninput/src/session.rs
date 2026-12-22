use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::envelopes::{codex_user_text_cow, strip_user_envelopes_cow, trim_start_fast};
use crate::formats::to_slash;
use crate::mask::mask_sensitive_cow;
use crate::{
    indexed_message_text_cow, is_assistant_tool_frame, InventorySession, Parent, ReadOptions,
    Record, Session,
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

#[inline]
fn encode_hex_into(src: &[u8], dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = HEX[(b >> 4) as usize];
        dst[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
}

pub(crate) fn digest(s: &str) -> String {
    let sum = Sha256::digest(s.as_bytes());
    let mut buf = [0u8; 32];
    encode_hex_into(&sum[..16], &mut buf);
    String::from_utf8(buf.to_vec()).unwrap()
}

pub(crate) fn sha256_text(b: &[u8]) -> String {
    let sum = Sha256::digest(b);
    let mut buf = [0u8; 64];
    encode_hex_into(&sum, &mut buf);
    String::from_utf8(buf.to_vec()).unwrap()
}

pub(crate) fn message_id1_and_prefix(m: &Message) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(m.role.as_bytes());
    hasher.update([0u8]);
    hasher.update(m.id.as_bytes());
    let sum = hasher.finalize();
    let mut hex_buf = [0u8; 32];
    encode_hex_into(&sum[..16], &mut hex_buf);
    let hex16 = std::str::from_utf8(&hex_buf).unwrap();
    let mut prefix = String::with_capacity(37);
    prefix.push_str("msg-");
    prefix.push_str(hex16);
    prefix.push('-');
    let mut id1 = String::with_capacity(38);
    id1.push_str(&prefix);
    id1.push('1');
    (id1, prefix)
}

pub(crate) fn message_prefix(m: &Message) -> String {
    let mut hasher = Sha256::new();
    hasher.update(m.role.as_bytes());
    hasher.update([0u8]);
    hasher.update(m.id.as_bytes());
    let sum = hasher.finalize();
    let mut hex_buf = [0u8; 32];
    encode_hex_into(&sum[..16], &mut hex_buf);
    let hex16 = std::str::from_utf8(&hex_buf).unwrap();
    let mut prefix = String::with_capacity(37);
    prefix.push_str("msg-");
    prefix.push_str(hex16);
    prefix.push('-');
    prefix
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

#[inline]
fn fill_role_id_key(buf: &mut String, role: &str, id: &str) {
    buf.clear();
    buf.reserve(role.len() + 1 + id.len());
    buf.push_str(role);
    buf.push('\0');
    buf.push_str(id);
}

#[inline]
pub(crate) fn make_role_id_key(role: &str, id: &str) -> String {
    let mut k = String::with_capacity(role.len() + 1 + id.len());
    k.push_str(role);
    k.push('\0');
    k.push_str(id);
    k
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
        if let Some(existing) = self.parents.get_mut(parent) {
            if existing != relation {
                existing.clear();
                existing.push_str(relation);
            }
            return;
        }
        self.parents.insert(parent.to_string(), relation.to_string());
    }

    pub fn add_ref(&mut self, raw_ref: &str) {
        let r = raw_ref.trim();
        if r.is_empty() || r.len() > 260 || r.contains(['\r', '\n', '\0']) {
            return;
        }
        if self.refs.len() >= 256 || self.ref_set.contains(r) {
            return;
        }
        let owned = r.to_string();
        self.ref_set.insert(owned.clone());
        self.refs.push(owned);
    }

    pub fn say(&mut self, id: &str, role: &str, body: &str, at: &str) {
        self.say_phase_cow(id, role, Cow::Borrowed(body), at, ReplyPhase::Unmarked);
    }

    #[cfg(test)]
    pub fn say_phase(&mut self, id: &str, role: &str, body: &str, at: &str, phase: ReplyPhase) {
        self.say_phase_cow(id, role, Cow::Borrowed(body), at, phase);
    }

    pub fn say_phase_cow(
        &mut self,
        id: &str,
        role: &str,
        body: Cow<'_, str>,
        at: &str,
        phase: ReplyPhase,
    ) {
        if role != "user" && role != "assistant" {
            return;
        }
        let mut clean_body = if role == "user" {
            match body {
                Cow::Borrowed(b) => {
                    let stripped = strip_user_envelopes_cow(b);
                    if stripped.trim().is_empty() {
                        return;
                    }
                    if self.inventory {
                        String::new()
                    } else {
                        stripped.into_owned()
                    }
                }
                Cow::Owned(s) => {
                    let lead = trim_start_fast(&s);
                    if !lead.starts_with("<system-reminder") {
                        if lead.is_empty() {
                            return;
                        }
                        if self.inventory {
                            String::new()
                        } else {
                            s
                        }
                    } else {
                        let stripped = strip_user_envelopes_cow(&s);
                        if stripped.trim().is_empty() {
                            return;
                        }
                        if self.inventory {
                            String::new()
                        } else {
                            stripped.into_owned()
                        }
                    }
                }
            }
        } else {
            if trim_start_fast(body.as_ref()).is_empty() {
                return;
            }
            if self.inventory {
                String::new()
            } else {
                body.into_owned()
            }
        };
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
            let k = make_role_id_key(&m.role, &m.id);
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
        self.publish_cow(id, role, Cow::Borrowed(body), at, phase);
    }

    pub fn publish_cow(
        &mut self,
        id: &str,
        role: &str,
        body: Cow<'_, str>,
        at: &str,
        phase: ReplyPhase,
    ) {
        let should_commit = !self.explicit
            && role == "assistant"
            && phase != ReplyPhase::Intermediate
            && !trim_start_fast(body.as_ref()).is_empty();
        self.say_phase_cow(id, role, body, at, phase);
        if should_commit {
            self.commit();
        }
    }

    pub fn publish_owned_message(&mut self, m: Message) {
        self.cur_byte_offset = m.byte_offset;
        self.cur_byte_len = m.byte_len;
        self.cur_line_no = m.line_no;
        self.publish_cow(&m.id, &m.role, Cow::Owned(m.text), &m.at, m.phase);
    }

    pub fn retract(&mut self, id: &str, role: &str) {
        if role.is_empty() || id.is_empty() {
            return;
        }
        let k = make_role_id_key(role, id);
        if self.withdrawn.contains_key(&k) {
            return;
        }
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
        let msg_count = if self.withdrawn.is_empty() {
            self.messages.len()
        } else {
            let mut cnt = 0usize;
            let mut key_buf = String::with_capacity(64);
            for m in &self.messages {
                fill_role_id_key(&mut key_buf, &m.role, &m.id);
                if !self.withdrawn.contains_key(&key_buf) {
                    cnt += 1;
                }
            }
            cnt
        };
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
        let mut key_buf = String::new();
        for orig in &self.messages {
            if !self.withdrawn.is_empty() {
                fill_role_id_key(&mut key_buf, &orig.role, &orig.id);
                if self.withdrawn.contains_key(&key_buf) {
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
            let mut phase = orig.phase;
            if is_assistant_tool_frame(&orig.text)
                || is_tool_result_envelope_text(&orig.text)
                || is_automated_assistant_noise(&orig.text)
            {
                phase = ReplyPhase::Intermediate;
            }
            if reply.as_ref().map(|r| r.phase) == Some(ReplyPhase::Final)
                && phase == ReplyPhase::Final
            {
                flush(&mut reply, &mut out);
            }
            if reply.as_ref().map(|r| r.phase) != Some(ReplyPhase::Final) {
                let mut m = orig.clone();
                m.phase = phase;
                reply = Some(m);
            }
            if orig.ends_turn {
                flush(&mut reply, &mut out);
            }
        }
        flush(&mut reply, &mut out);
        out
    }

    #[cfg(test)]
    pub fn to_session(&mut self, format: &str, path: &str, opts: &ReadOptions) -> Session {
        self.clone().drain_to_session(format, path, opts)
    }

    pub fn drain_to_session(&mut self, format: &str, path: &str, opts: &ReadOptions) -> Session {
        if self.id.is_empty() {
            self.id = format!("file-{}", digest(&to_slash(path)));
        }
        let source = source_id(format, &self.id);
        let identity_owned: String;
        let identity: &str =
            if (format == "openclaw" || format == "qclaw") && self.id.starts_with("main:") {
                identity_owned = self.id["main:".len()..].to_string();
                &identity_owned
            } else {
                // Clone only if needed? Borrow check: we drain `self.messages` below, so owning `identity_owned` frees `&self.id`!
                identity_owned = self.id.clone();
                &identity_owned
            };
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
        let loc_base = format!("session://{format}/{}#", fileidentity::path_escape_cow(identity));
        let user_loc_base = format!("{loc_base}user/");
        let asst_loc_base = format!("{loc_base}assistant/");

        let messages: Vec<Message> = if opts.final_replies_only {
            self.final_dialogue()
        } else {
            std::mem::take(&mut self.messages)
        };

        let mut title = self.title.clone();
        let mut records = Vec::with_capacity(messages.len());
        let mut key_buf = String::new();
        let is_codex = format == "codex";

        for m in messages {
            if !self.withdrawn.is_empty() {
                fill_role_id_key(&mut key_buf, &m.role, &m.id);
                if self.withdrawn.contains_key(&key_buf) {
                    continue;
                }
            }
            let (id1, prefix) = message_id1_and_prefix(&m);
            let Message {
                id: msg_id,
                role: msg_role,
                text: msg_text,
                at: msg_at,
                byte_offset,
                byte_len,
                line_no,
                ..
            } = m;

            let clean_owned: String = if is_codex && msg_role == "user" {
                let raw_body = codex_user_text_cow(&msg_text);
                match indexed_message_text_cow(raw_body.as_ref()) {
                    Cow::Borrowed(s) if s.len() == msg_text.len() => msg_text,
                    other => other.into_owned(),
                }
            } else {
                match indexed_message_text_cow(&msg_text) {
                    Cow::Borrowed(_) => msg_text,
                    Cow::Owned(masked) => masked,
                }
            };

            if is_tool_result_envelope_text(&clean_owned) {
                continue;
            }
            let mut turn_kind = String::new();
            if msg_role == "user" {
                user_turns_total += 1;
                if is_automated_harness_frame(&clean_owned) {
                    in_automated_turn = true;
                    user_turns_automated += 1;
                    turn_kind = "automated".to_string();
                } else {
                    in_automated_turn = false;
                }
            } else if in_automated_turn || is_automated_assistant_noise(&clean_owned) {
                turn_kind = "automated".to_string();
            }
            if title.is_empty()
                && msg_role == "user"
                && turn_kind != "automated"
                && !trim_start_fast(&clean_owned).is_empty()
            {
                title = summarize_title(&clean_owned);
            }
            let role_loc_base: String;
            let base_ref = match msg_role.as_str() {
                "user" => user_loc_base.as_str(),
                "assistant" => asst_loc_base.as_str(),
                other => {
                    role_loc_base = format!("{loc_base}{other}/");
                    role_loc_base.as_str()
                }
            };
            let escaped_id = fileidentity::path_escape_cow(&msg_id);
            let locator = if base_ref.len() + escaped_id.len() > 2000 {
                format!(
                    "session://{format}/{}#{}/{}",
                    digest(identity),
                    msg_role,
                    digest(&msg_id)
                )
            } else {
                let mut loc = String::with_capacity(base_ref.len() + escaped_id.len());
                loc.push_str(base_ref);
                loc.push_str(&escaped_id);
                loc
            };

            if opts.no_split {
                owned_prefixes.insert(locator.clone(), prefix);
                let mut body = clean_owned;
                if body.len() > max_msg_bytes {
                    let mut size = max_msg_bytes;
                    while size > 0 && !body.is_char_boundary(size) {
                        size -= 1;
                    }
                    body.truncate(size);
                }
                records.push(Record {
                    id: id1,
                    native_msg_id: msg_id,
                    role: msg_role,
                    turn_kind,
                    title: String::new(),
                    content: body,
                    locator,
                    event_at: msg_at,
                    byte_offset,
                    byte_len,
                    line_no,
                });
                continue;
            }

            if clean_owned.len() <= 100_000 {
                owned_prefixes.insert(locator.clone(), prefix);
                if !clean_owned.is_empty() {
                    records.push(Record {
                        id: id1,
                        native_msg_id: msg_id,
                        role: msg_role,
                        turn_kind,
                        title: String::new(),
                        content: clean_owned,
                        locator,
                        event_at: msg_at,
                        byte_offset,
                        byte_len,
                        line_no,
                    });
                }
                continue;
            }

            owned_prefixes.insert(locator.clone(), prefix.clone());
            let mut rem = clean_owned.as_str();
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
                    native_msg_id: msg_id.clone(),
                    role: msg_role.clone(),
                    turn_kind: turn_kind.clone(),
                    title: String::new(),
                    content: rem[..size].to_string(),
                    locator: locator.clone(),
                    event_at: msg_at.clone(),
                    byte_offset,
                    byte_len,
                    line_no,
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
    let lead = trim_start_fast(text);
    match lead.as_bytes().first().copied() {
        Some(b'[') => lead.starts_with("[external_agent_tool_result]"),
        Some(b'<') => {
            for prefix in [
                "<tool_response>",
                "<tool_response ",
                "<function_response>",
                "<function_response ",
                "<tool_output>",
                "<tool_output ",
            ] {
                if lead.starts_with(prefix) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn is_automated_assistant_noise(text: &str) -> bool {
    let lead = trim_start_fast(text);
    match lead.as_bytes().first().copied() {
        Some(b'N') => lead.trim_end() == "NO_REPLY",
        Some(b'H') => lead.trim_end() == "HEARTBEAT_OK",
        Some(b'<') => is_automated_harness_frame_lead(lead),
        _ => false,
    }
}

#[inline]
fn is_automated_harness_frame_lead(lead: &str) -> bool {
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
        if lead.starts_with(prefix) {
            return true;
        }
    }
    false
}

pub(crate) fn is_automated_harness_frame(text: &str) -> bool {
    let lead = trim_start_fast(text);
    if !lead.starts_with('<') {
        return false;
    }
    is_automated_harness_frame_lead(lead)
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

#[inline]
pub(crate) fn string_value_cow<'a>(v: Option<&'a Value>) -> Cow<'a, str> {
    match v {
        Some(Value::String(s)) => Cow::Borrowed(s.as_str()),
        Some(Value::Number(n)) => Cow::Owned(n.to_string()),
        _ => Cow::Borrowed(""),
    }
}

pub(crate) fn string_value(v: Option<&Value>) -> String {
    string_value_cow(v).into_owned()
}

#[inline]
pub(crate) fn str_cow<'a>(v: &'a Value, paths: &[&str]) -> Cow<'a, str> {
    for &p in paths {
        let s = string_value_cow(field(v, p));
        if !s.is_empty() {
            return s;
        }
    }
    Cow::Borrowed("")
}

pub(crate) fn str_at(v: &Value, paths: &[&str]) -> String {
    str_cow(v, paths).into_owned()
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

pub(crate) fn visible_cow<'a>(v: Option<&'a Value>) -> Cow<'a, str> {
    let Some(val) = v else {
        return Cow::Borrowed("");
    };
    if let Some(s) = val.as_str() {
        return Cow::Borrowed(s);
    }
    let Some(items) = list(val) else {
        return Cow::Borrowed("");
    };
    if items.is_empty() {
        return Cow::Borrowed("");
    }
    let mut first: Option<Cow<'a, str>> = None;
    let mut multi: Option<String> = None;
    for x in items {
        let part: Cow<'a, str> = if let Some(s) = x.as_str() {
            Cow::Borrowed(s)
        } else if let Some(m) = x.as_object() {
            if m.get("thought").and_then(Value::as_bool).unwrap_or(false)
                || m.get("hidden").and_then(Value::as_bool).unwrap_or(false)
                || m.get("synthetic").and_then(Value::as_bool).unwrap_or(false)
                || m.get("functionCall").is_some_and(|f| !f.is_null())
                || m.get("functionResponse").is_some_and(|f| !f.is_null())
            {
                continue;
            }
            let kind = {
                let t = string_value_cow(m.get("type"));
                if !t.is_empty() {
                    t
                } else {
                    string_value_cow(m.get("kind"))
                }
            };
            match kind.as_ref() {
                "" | "text" | "input_text" | "output_text" | "Text" | "markdown" | "text/plain" => {
                    let mut p = Cow::Borrowed("");
                    for k in ["text", "value", "data", "content"] {
                        let cand = string_value_cow(m.get(k));
                        if !cand.is_empty() {
                            p = cand;
                            break;
                        }
                    }
                    if p.is_empty() {
                        continue;
                    }
                    p
                }
                _ => continue,
            }
        } else {
            continue;
        };
        if let Some(buf) = &mut multi {
            buf.push('\n');
            buf.push_str(&part);
        } else if let Some(prev) = first.take() {
            let mut buf = String::with_capacity(prev.len() + 1 + part.len() + 64);
            buf.push_str(&prev);
            buf.push('\n');
            buf.push_str(&part);
            multi = Some(buf);
        } else {
            first = Some(part);
        }
    }
    if let Some(buf) = multi {
        Cow::Owned(buf)
    } else if let Some(single) = first {
        single
    } else {
        Cow::Borrowed("")
    }
}

pub(crate) fn visible(v: Option<&Value>) -> String {
    visible_cow(v).into_owned()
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
    use chrono::{Datelike, Timelike};
    let year = dt.year();
    if !(0..=9999).contains(&year) {
        let base = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
        let mut nanos = dt.timestamp_subsec_nanos();
        if nanos >= 1_000_000_000 {
            nanos -= 1_000_000_000;
        }
        return if nanos == 0 {
            format!("{base}Z")
        } else {
            let frac = format!("{nanos:09}");
            let trimmed = frac.trim_end_matches('0');
            format!("{base}.{trimmed}Z")
        };
    }
    let y = year as u32;
    let mo = dt.month();
    let d = dt.day();
    let h = dt.hour();
    let mi = dt.minute();
    let s = dt.second();
    let mut nanos = dt.timestamp_subsec_nanos();
    if nanos >= 1_000_000_000 {
        nanos -= 1_000_000_000;
    }
    let mut buf = [0u8; 30];
    buf[0] = b'0' + ((y / 1000) % 10) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (mo / 10) as u8;
    buf[6] = b'0' + (mo % 10) as u8;
    buf[7] = b'-';
    buf[8] = b'0' + (d / 10) as u8;
    buf[9] = b'0' + (d % 10) as u8;
    buf[10] = b'T';
    buf[11] = b'0' + (h / 10) as u8;
    buf[12] = b'0' + (h % 10) as u8;
    buf[13] = b':';
    buf[14] = b'0' + (mi / 10) as u8;
    buf[15] = b'0' + (mi % 10) as u8;
    buf[16] = b':';
    buf[17] = b'0' + (s / 10) as u8;
    buf[18] = b'0' + (s % 10) as u8;
    if nanos == 0 {
        buf[19] = b'Z';
        return std::str::from_utf8(&buf[..20]).unwrap().to_string();
    }
    buf[19] = b'.';
    let mut n = nanos;
    for k in (20..29).rev() {
        buf[k] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let mut end = 29usize;
    while end > 20 && buf[end - 1] == b'0' {
        end -= 1;
    }
    buf[end] = b'Z';
    std::str::from_utf8(&buf[..=end]).unwrap().to_string()
}

pub(crate) fn stamp(v: Option<&Value>) -> String {
    let s = string_value_cow(v);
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
    let Some(m) = o.as_object() else {
        return false;
    };
    m.get("isMeta").and_then(Value::as_bool).unwrap_or(false)
        || m.get("isCompactSummary")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || m.get("isSidechain").and_then(Value::as_bool).unwrap_or(false)
        || m.get("hidden").and_then(Value::as_bool).unwrap_or(false)
        || m.get("hide").and_then(Value::as_bool).unwrap_or(false)
        || m.get("partial").and_then(Value::as_bool).unwrap_or(false)
        || m.get("synthetic").and_then(Value::as_bool).unwrap_or(false)
        || m.get("metadata")
            .and_then(Value::as_object)
            .and_then(|md| md.get("is_visually_hidden_from_conversation"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || !string_value_cow(m.get("synthetic_reason")).is_empty()
        || string_value_cow(m.get("visibility")).as_ref() == "llm_only"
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
    if hidden(outer) || (!std::ptr::eq(outer, inner) && hidden(inner)) {
        return;
    }
    let r = role_of(role);
    if r.is_empty() {
        return;
    }
    let finish = str_cow(
        inner,
        &["stop_reason", "stopReason", "finish_reason", "finishReason"],
    );
    let mut at = event_time(outer);
    if at.is_empty() && !std::ptr::eq(outer, inner) {
        at = event_time(inner);
    }
    let mut ongoing = is_ongoing_finish_reason(&finish)
        || !list_opt(field(inner, "tool_calls")).is_empty()
        || !list_opt(field(inner, "toolCalls")).is_empty();
    if !ongoing {
        for part in list_opt(content) {
            if is_tool_call_part_type(&str_cow(part, &["type"]))
                || field(part, "functionCall").is_some_and(|f| !f.is_null())
            {
                ongoing = true;
                break;
            }
        }
    }
    let mut phase = phase_of(&str_cow(inner, &["phase"]));
    if ongoing {
        phase = ReplyPhase::Intermediate;
    }
    t.publish_cow(id, r, visible_cow(content), &at, phase);
}

#[inline]
fn first_map_str<'a>(
    map: &'a serde_json::Map<String, Value>,
    keys: &[&str],
) -> Cow<'a, str> {
    for &k in keys {
        let s = string_value_cow(map.get(k));
        if !s.is_empty() {
            return s;
        }
    }
    Cow::Borrowed("")
}

pub(crate) fn harvest_metadata(
    t: &mut Transcript,
    o: &Value,
    decode_fn: fn(&[u8]) -> anyhow::Result<Value>,
) {
    let Some(map) = o.as_object() else {
        return;
    };
    let payload = map.get("payload").and_then(Value::as_object);
    let data = map.get("data").and_then(Value::as_object);
    let message = map.get("message").and_then(Value::as_object);

    if t.cwd.is_empty() {
        let mut c = string_value_cow(map.get("cwd"));
        if c.is_empty() {
            if let Some(p) = payload {
                c = string_value_cow(p.get("cwd"));
            }
        }
        if c.is_empty() {
            if let Some(d) = data {
                c = string_value_cow(d.get("cwd"));
            }
        }
        if c.is_empty() {
            if let Some(sess) = map.get("session").and_then(Value::as_object) {
                c = string_value_cow(sess.get("cwd"));
            }
        }
        if c.is_empty() {
            c = first_map_str(
                map,
                &[
                    "working_directory",
                    "workingDirectory",
                    "workspace",
                    "projectPath",
                ],
            );
        }
        if c.is_empty() {
            if let Some(md) = map.get("metadata").and_then(Value::as_object) {
                c = string_value_cow(md.get("cwd"));
            }
        }
        if !c.is_empty() {
            t.cwd = fileidentity::clean_workspace(&c);
        }
    }
    if t.project_name.is_empty() {
        let mut p = first_map_str(map, &["projectName", "project_name"]);
        if p.is_empty() {
            if let Some(pl) = payload {
                p = first_map_str(pl, &["projectName", "project_name"]);
            }
        }
        if !p.is_empty() {
            t.project_name = p.into_owned();
        }
    }
    if t.git_branch.is_empty() {
        let mut b = first_map_str(map, &["gitBranch", "git_branch"]);
        if b.is_empty() {
            if let Some(pl) = payload {
                if let Some(git) = pl.get("git").and_then(Value::as_object) {
                    b = string_value_cow(git.get("branch"));
                }
            }
        }
        if b.is_empty() {
            if let Some(git) = map.get("git").and_then(Value::as_object) {
                b = string_value_cow(git.get("branch"));
            }
        }
        if b.is_empty() {
            if let Some(pl) = payload {
                b = string_value_cow(pl.get("git_branch"));
            }
        }
        if b.is_empty() {
            if let Some(d) = data {
                b = string_value_cow(d.get("gitBranch"));
            }
        }
        if !b.is_empty() {
            t.git_branch = b.into_owned();
        }
    }
    if t.primary_model.is_empty() {
        let mut m = if let Some(msg) = message {
            string_value_cow(msg.get("model"))
        } else {
            Cow::Borrowed("")
        };
        if m.is_empty() {
            m = string_value_cow(map.get("model"));
        }
        if m.is_empty() {
            if let Some(pl) = payload {
                m = string_value_cow(pl.get("model"));
            }
        }
        if m.is_empty() {
            if let Some(d) = data {
                m = string_value_cow(d.get("model"));
            }
        }
        if m.is_empty() {
            m = string_value_cow(map.get("model_name"));
        }
        if m.is_empty() {
            if let Some(pl) = payload {
                if let Some(info) = pl.get("info").and_then(Value::as_object) {
                    m = string_value_cow(info.get("model"));
                }
            }
        }
        if !m.is_empty() {
            t.primary_model = m.into_owned();
        }
    }
    if t.title.is_empty() {
        let mut ttl = first_map_str(map, &["title", "summary", "session_title"]);
        if ttl.is_empty() {
            if let Some(pl) = payload {
                ttl = string_value_cow(pl.get("title"));
            }
        }
        if ttl.is_empty() {
            if let Some(d) = data {
                ttl = string_value_cow(d.get("title"));
            }
        }
        if !ttl.is_empty() {
            t.title = summarize_title(&ttl);
        }
    }
    if t.refs.len() < 256 {
        harvest_tool_refs(t, message, payload, decode_fn);
    }
}

fn harvest_tool_refs(
    t: &mut Transcript,
    message: Option<&serde_json::Map<String, Value>>,
    payload: Option<&serde_json::Map<String, Value>>,
    decode_fn: fn(&[u8]) -> anyhow::Result<Value>,
) {
    if let Some(msg) = message {
        for part in list_opt(msg.get("content")) {
            let Some(pm) = part.as_object() else {
                continue;
            };
            let pt = string_value_cow(pm.get("type"));
            if matches!(pt.as_ref(), "tool_use" | "tool-call" | "toolCall") {
                if let Some(inp) = pm.get("input") {
                    extract_input_refs(t, inp);
                }
                if let Some(args) = pm.get("arguments") {
                    extract_input_refs(t, args);
                }
            }
        }
        for tc in list_opt(msg.get("tool_calls")) {
            if let Some(tcm) = tc.as_object() {
                if let Some(args) = tcm
                    .get("function")
                    .and_then(Value::as_object)
                    .and_then(|f| f.get("arguments"))
                {
                    extract_input_refs(t, args);
                }
                if let Some(inp) = tcm.get("input") {
                    extract_input_refs(t, inp);
                }
            }
        }
    }
    if let Some(p) = payload {
        let pt = string_value_cow(p.get("type"));
        if pt.as_ref() == "function_call" || pt.as_ref() == "custom_tool_call" {
            let raw_args = {
                let a = string_value_cow(p.get("arguments"));
                if !a.is_empty() {
                    a
                } else {
                    string_value_cow(p.get("input"))
                }
            };
            if trim_start_fast(&raw_args).starts_with('{') {
                if let Ok(v) = decode_fn(raw_args.as_bytes()) {
                    extract_input_refs(t, &v);
                }
            }
        }
    }
}

pub(crate) fn extract_input_refs(t: &mut Transcript, inp: &Value) {
    let Some(map) = inp.as_object() else {
        return;
    };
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
        let v = string_value_cow(map.get(k));
        if !v.is_empty() {
            t.add_ref(&mask_sensitive_cow(&v));
        }
    }
    for k in ["paths", "files"] {
        for item in list_opt(map.get(k)) {
            let s = string_value_cow(Some(item));
            if !s.is_empty() {
                t.add_ref(&mask_sensitive_cow(&s));
            }
        }
    }
}
