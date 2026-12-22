use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::branches::{branches, BranchNode};
use crate::envelopes::{
    claude_user_text_cow, harness_frame, strip_user_envelopes_cow, tag_body, trim_start_fast,
    user_request_cow,
};
use crate::formats::{claude_companion, claw_file, claw_format, plain_name, posix_base, uuid_name_re};
use crate::is_assistant_tool_frame;
use crate::native_paths::{claw_id, grok_summary_parent, native_line_id};
use crate::read_engine::{decode_bytes, decode_str, Scan};
use crate::rollout_lineage::{referenced_fork, rollout_meta_owner_parts, RolloutLineage};
use crate::session::{
    bool_at, emit, event_time, extract_input_refs, field, hidden, is_ongoing_finish_reason,
    list_opt, make_role_id_key, phase_of, role_of, stamp, stamp_str, str_at, str_cow,
    string_value_cow, val_at, visible_cow, Message, ReplyPhase, Transcript,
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
    pub junie_index: HashMap<String, Vec<usize>>,
    pub antigravity_f3: String,
    pub antigravity_skip: bool,
    pub surface: Vec<SurfaceEvent>,
    pub turn: String,
    pub rollout_items: Vec<RolloutItem>,
    pub history: Vec<usize>,
    pub snapshot: Option<Value>,
    pub tmp: Transcript,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastContentPartObj<'a> {
    #[serde(rename = "type", default, borrow)]
    typ: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    text: Option<Cow<'a, str>>,
    #[serde(default)]
    thinking: Option<IgnoredAny>,
    #[serde(default)]
    signature: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FastContentPart<'a> {
    Str(#[serde(borrow)] Cow<'a, str>),
    Obj(#[serde(borrow)] FastContentPartObj<'a>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FastContent<'a> {
    Str(#[serde(borrow)] Cow<'a, str>),
    Parts(#[serde(borrow)] Vec<FastContentPart<'a>>),
}

impl<'a> FastContent<'a> {
    fn into_visible_cow(self) -> Option<Cow<'a, str>> {
        match self {
            FastContent::Str(s) => Some(s),
            FastContent::Parts(parts) => {
                let mut first: Option<Cow<'a, str>> = None;
                let mut multi: Option<String> = None;
                for item in parts {
                    let piece = match item {
                        FastContentPart::Str(s) => s,
                        FastContentPart::Obj(obj) => {
                            let _ = (obj.thinking, obj.signature);
                            let kind = obj.typ.as_deref().unwrap_or("");
                            match kind {
                                "" | "text" | "input_text" | "output_text" | "Text"
                                | "markdown" | "text/plain" => {
                                    let p = obj.text.unwrap_or(Cow::Borrowed(""));
                                    if p.is_empty() {
                                        continue;
                                    }
                                    p
                                }
                                "thinking" | "reasoning" => continue,
                                _ => return None,
                            }
                        }
                    };
                    if let Some(buf) = &mut multi {
                        buf.push('\n');
                        buf.push_str(&piece);
                    } else if let Some(prev) = first.take() {
                        let mut buf = String::with_capacity(prev.len() + 1 + piece.len() + 32);
                        buf.push_str(&prev);
                        buf.push('\n');
                        buf.push_str(&piece);
                        multi = Some(buf);
                    } else {
                        first = Some(piece);
                    }
                }
                Some(if let Some(buf) = multi {
                    Cow::Owned(buf)
                } else {
                    first.unwrap_or(Cow::Borrowed(""))
                })
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastRolloutPayload<'a> {
    #[serde(rename = "type", default, borrow)]
    typ: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    message: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    phase: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    last_agent_message: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    content: Option<FastContent<'a>>,
    #[serde(default, borrow)]
    arguments: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    input: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    call_id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    output: Option<Cow<'a, str>>,
    #[serde(default)]
    total: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastRolloutLine<'a> {
    #[serde(rename = "type", borrow)]
    event: &'a str,
    #[serde(default, borrow)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(borrow)]
    payload: FastRolloutPayload<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastClaudeMsg<'a> {
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(rename = "type", default, borrow)]
    msg_type: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    phase: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    stop_reason: Option<Cow<'a, str>>,
    #[serde(rename = "stopReason", default, borrow)]
    stop_reason_camel: Option<Cow<'a, str>>,
    #[serde(default)]
    stop_sequence: Option<IgnoredAny>,
    #[serde(default)]
    usage: Option<IgnoredAny>,
    #[serde(borrow)]
    content: FastContent<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastClaudeLine<'a> {
    #[serde(rename = "type", borrow)]
    typ: &'a str,
    #[serde(borrow)]
    uuid: Cow<'a, str>,
    #[serde(rename = "parentUuid", default, borrow)]
    parent_uuid: Option<Cow<'a, str>>,
    #[serde(rename = "sessionId", default, borrow)]
    session_id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    cwd: Option<Cow<'a, str>>,
    #[serde(rename = "gitBranch", default, borrow)]
    git_branch: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(rename = "userType", default)]
    user_type: Option<IgnoredAny>,
    #[serde(default)]
    version: Option<IgnoredAny>,
    #[serde(rename = "requestId", default)]
    request_id: Option<IgnoredAny>,
    #[serde(borrow)]
    message: FastClaudeMsg<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastDshSurfaceOp<'a> {
    #[serde(borrow)]
    op: Cow<'a, str>,
    #[serde(rename = "startSeq", default)]
    start_seq: Option<i64>,
    #[serde(rename = "endSeq", default)]
    end_seq: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastDshSource<'a> {
    #[serde(default, borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    plugin: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastDshReason<'a> {
    #[serde(default, borrow)]
    kind: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastDshData<'a> {
    #[serde(default, borrow)]
    turn: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    source: Option<FastDshSource<'a>>,
    #[serde(default, borrow)]
    content: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    reason: Option<FastDshReason<'a>>,
    #[serde(default, borrow)]
    phase: Option<Cow<'a, str>>,
    #[serde(rename = "finishReason", default, borrow)]
    finish_reason: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    finish_reason_snake: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastDshLine<'a> {
    seq: i64,
    #[serde(rename = "type", borrow)]
    typ: &'a str,
    #[serde(default, borrow)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    surface: Option<Cow<'a, str>>,
    #[serde(rename = "surfaceOp", default, borrow)]
    surface_op: Option<FastDshSurfaceOp<'a>>,
    #[serde(default, borrow)]
    data: Option<FastDshData<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastJunieAgentEvent<'a> {
    #[serde(borrow)]
    kind: Cow<'a, str>,
    #[serde(default)]
    cancelled: bool,
    #[serde(rename = "stepId", default, borrow)]
    step_id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    result: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastJunieEvent<'a> {
    #[serde(default, borrow)]
    state: Option<Cow<'a, str>>,
    #[serde(rename = "agentEvent", default, borrow)]
    agent_event: Option<FastJunieAgentEvent<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FastJunieLine<'a> {
    #[serde(borrow)]
    kind: &'a str,
    #[serde(rename = "requestId", default, borrow)]
    request_id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(rename = "presentablePrompt", default, borrow)]
    presentable_prompt: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    prompt: Option<Cow<'a, str>>,
    #[serde(rename = "userMessageIds", default, borrow)]
    user_message_ids: Option<Vec<Cow<'a, str>>>,
    #[serde(default, borrow)]
    event: Option<FastJunieEvent<'a>>,
}

impl LineReader {
    pub(crate) fn try_accept_fast_line(
        &mut self,
        s: &mut Scan,
        trimmed: &[u8],
    ) -> anyhow::Result<bool> {
        let Some(t_idx) = self.t_idx else {
            return Ok(false);
        };
        if trimmed.first().copied() != Some(b'{') {
            return Ok(false);
        }
        let Ok(raw_str) = std::str::from_utf8(trimmed) else {
            return Ok(false);
        };
        match s.format.family.as_str() {
            "rollout" => {
                if self.legacy_codex || self.lineage.replay || self.lineage.blocked {
                    return Ok(false);
                }
                let Ok(line) = serde_json::from_str::<FastRolloutLine<'_>>(raw_str) else {
                    return Ok(false);
                };
                let p = line.payload;
                let _ = (p.name, p.call_id, p.output, p.total);
                let typ = p.typ.as_deref().unwrap_or("");
                if typ == "function_call" || typ == "custom_tool_call" {
                    if s.tr(t_idx).refs.len() < 256 {
                        let raw_args = p
                            .arguments
                            .as_deref()
                            .filter(|a| !a.is_empty())
                            .or(p.input.as_deref())
                            .unwrap_or("");
                        if trim_start_fast(raw_args).starts_with('{') {
                            if let Ok(v) = decode_bytes(raw_args.as_bytes()) {
                                extract_input_refs(s.tr_mut(t_idx), &v);
                            }
                        }
                    }
                }
                match line.event {
                    "event_msg" => match typ {
                        "task_started" | "turn_started" => {
                            self.start_rollout(s);
                            Ok(true)
                        }
                        "turn_aborted" | "task_aborted" => {
                            s.tr_mut(t_idx).pending.clear();
                            self.rollout_items.clear();
                            Ok(true)
                        }
                        "user_message" | "agent_message" => {
                            let role = if typ == "agent_message" {
                                "assistant"
                            } else {
                                "user"
                            };
                            let id = p.id.as_deref().unwrap_or("");
                            let body = p.message.unwrap_or(Cow::Borrowed(""));
                            let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                            let ph = phase_of(p.phase.as_deref().unwrap_or(""));
                            self.add_rollout(s, role, id, body, &at, 1, ph);
                            Ok(true)
                        }
                        "task_complete" | "turn_complete" => {
                            let body = p.last_agent_message.unwrap_or(Cow::Borrowed(""));
                            if !body.is_empty()
                                && !self.rollout_items.iter().any(|m| {
                                    m.msg.role == "assistant"
                                        && (m.msg.phase != ReplyPhase::Intermediate
                                            || m.msg.text.trim() == body.trim())
                                })
                            {
                                let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                                self.add_rollout(
                                    s,
                                    "assistant",
                                    "",
                                    body,
                                    &at,
                                    3,
                                    ReplyPhase::Final,
                                );
                            }
                            self.finish_rollout(s, true);
                            Ok(true)
                        }
                        "item_completed" | "session_rolled_back" => Ok(false),
                        _ => Ok(true),
                    },
                    "response_item" => {
                        if !typ.is_empty() && typ != "message" {
                            return Ok(true);
                        }
                        let role = p.role.as_deref().unwrap_or("");
                        if role != "user" && role != "assistant" {
                            return Ok(true);
                        }
                        let body = match p.content {
                            Some(fc) => match fc.into_visible_cow() {
                                Some(b) => b,
                                None => return Ok(false),
                            },
                            None => Cow::Borrowed(""),
                        };
                        let id = p.id.as_deref().unwrap_or("");
                        let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                        let ph = phase_of(p.phase.as_deref().unwrap_or(""));
                        self.add_rollout(s, role, id, body, &at, 2, ph);
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            "claude" => {
                if s.format.id != "claude"
                    || self.fixed_id.is_empty()
                    || !self.child_parent.is_empty()
                    || self.fixed_id.starts_with("agent-")
                    || !self.parent_checked
                {
                    return Ok(false);
                }
                let Ok(line) = serde_json::from_str::<FastClaudeLine<'_>>(raw_str) else {
                    return Ok(false);
                };
                if (line.typ != "user" && line.typ != "assistant") || line.uuid.is_empty() {
                    return Ok(false);
                }
                let _ = (
                    line.user_type,
                    line.version,
                    line.request_id,
                    line.message.id,
                    line.message.msg_type,
                    line.message.stop_sequence,
                    line.message.usage,
                );
                let Some(vis_body) = line.message.content.into_visible_cow() else {
                    return Ok(false);
                };
                let sid_non_empty = line.session_id.as_deref().is_some_and(|x| !x.is_empty());
                if line.typ == "assistant" || sid_non_empty {
                    s.tr_mut(t_idx).identified = true;
                }
                {
                    let t = s.tr_mut(t_idx);
                    if t.cwd.is_empty() {
                        if let Some(c) = line.cwd.as_deref().filter(|c| !c.is_empty()) {
                            t.cwd = fileidentity::clean_workspace(c);
                        }
                    }
                    if t.git_branch.is_empty() {
                        if let Some(b) = line.git_branch.filter(|b| !b.is_empty()) {
                            t.git_branch = b.into_owned();
                        }
                    }
                    if t.primary_model.is_empty() {
                        if let Some(m) = line.message.model.filter(|m| !m.is_empty()) {
                            t.primary_model = m.into_owned();
                        }
                    }
                }
                let role_raw = line
                    .message
                    .role
                    .as_deref()
                    .filter(|r| !r.is_empty())
                    .unwrap_or(line.typ);
                let r = role_of(role_raw);
                if r.is_empty() {
                    return Ok(false);
                }
                let finish = line
                    .message
                    .stop_reason
                    .as_deref()
                    .filter(|f| !f.is_empty())
                    .or_else(|| line.message.stop_reason_camel.as_deref())
                    .unwrap_or("");
                let mut phase = phase_of(line.message.phase.as_deref().unwrap_or(""));
                if is_ongoing_finish_reason(finish) {
                    phase = ReplyPhase::Intermediate;
                }
                let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                let mut weight = false;
                let final_text: Option<String> = if line.typ == "user" {
                    let cleaned = claude_user_text_cow(&Value::Null, vis_body.as_ref());
                    weight = !trim_start_fast(&cleaned).is_empty();
                    if r == "user" {
                        let stripped = strip_user_envelopes_cow(&cleaned);
                        if trim_start_fast(&stripped).is_empty() {
                            None
                        } else {
                            Some(stripped.into_owned())
                        }
                    } else if trim_start_fast(&vis_body).is_empty() {
                        None
                    } else {
                        Some(vis_body.into_owned())
                    }
                } else if r == "user" {
                    let cleaned = claude_user_text_cow(&Value::Null, vis_body.as_ref());
                    let stripped = strip_user_envelopes_cow(&cleaned);
                    if trim_start_fast(&stripped).is_empty() {
                        None
                    } else {
                        Some(stripped.into_owned())
                    }
                } else if trim_start_fast(&vis_body).is_empty() {
                    None
                } else {
                    Some(vis_body.into_owned())
                };
                let parent = line.parent_uuid.map(Cow::into_owned).unwrap_or_default();
                let key = line.uuid.into_owned();
                let msg = match final_text {
                    Some(txt) => Message {
                        id: key.clone(),
                        role: r.to_string(),
                        text: txt,
                        at,
                        phase,
                        ends_turn: false,
                        byte_offset: s.cur_offset,
                        byte_len: s.cur_len,
                        line_no: s.cur_line,
                    },
                    None => Message::default(),
                };
                if !msg.role.is_empty() || !parent.is_empty() || line.typ == "user" {
                    self.tree.push(Node {
                        key,
                        parent,
                        msg,
                        dropped: false,
                        weight,
                        channel: false,
                    });
                }
                Ok(true)
            }
            "dsh" => {
                let Ok(line) = serde_json::from_str::<FastDshLine<'_>>(raw_str) else {
                    return Ok(false);
                };
                if !matches!(
                    line.typ,
                    "turn/start" | "turn/end" | "user/message" | "assistant/message"
                ) {
                    return Ok(false);
                }
                if let Some(op) = &line.surface_op {
                    if op.op.as_ref() != "replace" || op.start_seq.is_none() || op.end_seq.is_none()
                    {
                        return Ok(false);
                    }
                }
                if let Some(d) = &line.data {
                    if let Some(rsn) = &d.reason {
                        if let Some(rk) = &rsn.kind {
                            if rk.eq_ignore_ascii_case("compaction")
                                || rk.eq_ignore_ascii_case("compact")
                            {
                                return Ok(false);
                            }
                        }
                    }
                    if let Some(src) = &d.source {
                        if let Some(sk) = &src.kind {
                            if sk.eq_ignore_ascii_case("compaction")
                                || sk.eq_ignore_ascii_case("compact")
                            {
                                return Ok(false);
                            }
                        }
                    }
                }
                let expected = self.next_dsh_seq;
                if line.seq != expected {
                    anyhow::bail!("DSH sequence discontinuity: expected {}", expected);
                }
                self.next_dsh_seq += 1;
                let seq = line.seq;
                if seq < self.seed_length {
                    return Ok(true);
                }
                if let Some(op) = &line.surface_op {
                    let lo_raw = op.start_seq.unwrap();
                    let hi_raw = op.end_seq.unwrap();
                    let (lo, hi) = if lo_raw > hi_raw {
                        (hi_raw, lo_raw)
                    } else {
                        (lo_raw, hi_raw)
                    };
                    let end_hi = hi.min(seq - 1);
                    if lo <= end_hi {
                        let start_idx = self.surface.partition_point(|ev| ev.seq < lo);
                        for ev in &mut self.surface[start_idx..] {
                            if ev.seq > end_hi {
                                break;
                            }
                            ev.hidden = true;
                        }
                    }
                }
                let hidden_flag = line.surface.as_deref() == Some("shadowed");
                match line.typ {
                    "turn/start" => {
                        let turn = line
                            .data
                            .and_then(|d| d.turn)
                            .map(Cow::into_owned)
                            .unwrap_or_default();
                        self.surface.push(SurfaceEvent {
                            seq,
                            typ: "turn/start".to_string(),
                            turn,
                            msg: Message::default(),
                            hidden: hidden_flag,
                            input_only: false,
                        });
                    }
                    "turn/end" => {
                        let mut h = hidden_flag;
                        let mut input_only = false;
                        let mut turn = String::new();
                        if let Some(d) = line.data {
                            turn = d.turn.map(Cow::into_owned).unwrap_or_default();
                            match d.reason.and_then(|r| r.kind).as_deref().unwrap_or("") {
                                "" | "completed" => {}
                                "max-tokens" => input_only = true,
                                _ => h = true,
                            }
                        }
                        self.surface.push(SurfaceEvent {
                            seq,
                            typ: "turn/end".to_string(),
                            turn,
                            msg: Message::default(),
                            hidden: h,
                            input_only,
                        });
                    }
                    "user/message" | "assistant/message" => {
                        let Some(d) = line.data else {
                            return Ok(false);
                        };
                        let Some(body_cow) = d.content else {
                            return Ok(false);
                        };
                        let role = if line.typ == "user/message" {
                            "user"
                        } else {
                            "assistant"
                        };
                        if let Some(given) = d.role.as_deref().filter(|g| !g.is_empty()) {
                            if given != role {
                                return Ok(true);
                            }
                        }
                        let (src_kind, src_plugin) = match &d.source {
                            Some(src) => (
                                src.kind.as_deref().unwrap_or(""),
                                src.plugin.as_deref().unwrap_or(""),
                            ),
                            None => ("", ""),
                        };
                        if src_plugin == "dsh-mnemon"
                            || (role == "user" && src_kind != "user")
                            || (role == "assistant"
                                && !src_kind.is_empty()
                                && src_kind != "model"
                                && src_kind != "assistant")
                        {
                            return Ok(true);
                        }
                        let mut phase = phase_of(d.phase.as_deref().unwrap_or(""));
                        let finish = d
                            .finish_reason
                            .as_deref()
                            .filter(|f| !f.is_empty())
                            .or_else(|| d.finish_reason_snake.as_deref())
                            .unwrap_or("");
                        if is_ongoing_finish_reason(finish) {
                            phase = ReplyPhase::Intermediate;
                        }
                        let key = match d.id.filter(|k| !k.is_empty()) {
                            Some(k) => k.into_owned(),
                            None => seq.to_string(),
                        };
                        let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                        self.surface.push(SurfaceEvent {
                            seq,
                            typ: line.typ.to_string(),
                            turn: d.turn.map(Cow::into_owned).unwrap_or_default(),
                            msg: Message {
                                phase,
                                id: key,
                                role: role.to_string(),
                                text: body_cow.into_owned(),
                                at,
                                ends_turn: false,
                                byte_offset: s.cur_offset,
                                byte_len: s.cur_len,
                                line_no: s.cur_line,
                            },
                            hidden: hidden_flag,
                            input_only: false,
                        });
                    }
                    _ => unreachable!(),
                }
                Ok(true)
            }
            "junie" => {
                if !self.fixed_id.is_empty() {
                    s.tr_mut(t_idx).identified = true;
                }
                let Ok(line) = serde_json::from_str::<FastJunieLine<'_>>(raw_str) else {
                    return Ok(false);
                };
                match line.kind {
                    "UserPromptEvent" => {
                        let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                        let key = line.request_id.map(Cow::into_owned).unwrap_or_default();
                        let text = line
                            .presentable_prompt
                            .filter(|p| !p.is_empty())
                            .or(line.prompt)
                            .map(Cow::into_owned)
                            .unwrap_or_default();
                        let idx = self.tree.len();
                        if !key.is_empty() {
                            self.junie_index.entry(key.clone()).or_default().push(idx);
                        }
                        self.tree.push(Node {
                            key,
                            msg: Message {
                                role: "user".to_string(),
                                text,
                                at,
                                ..Default::default()
                            },
                            ..Default::default()
                        });
                        Ok(true)
                    }
                    "UserMessagesDroppedFromHistory"
                    | "UserMessagesFailedInHistory"
                    | "UserMessagesCommittedToHistory" => {
                        let is_drop = line.kind != "UserMessagesCommittedToHistory";
                        if let Some(ids) = line.user_message_ids {
                            for target in ids {
                                if let Some(indices) = self.junie_index.get(target.as_ref()) {
                                    for &idx in indices {
                                        self.tree[idx].dropped = is_drop;
                                    }
                                }
                            }
                        }
                        Ok(true)
                    }
                    "SessionA2uxEvent" => {
                        if let Some(ev) = line.event {
                            if ev.state.as_deref() != Some("IN_PROGRESS") {
                                if let Some(ae) = ev.agent_event {
                                    if ae.kind.as_ref() == "ResultBlockUpdatedEvent"
                                        && !ae.cancelled
                                    {
                                        let at = stamp_str(line.timestamp.as_deref().unwrap_or(""));
                                        let key = ae.step_id.map(Cow::into_owned).unwrap_or_default();
                                        let text = ae.result.map(Cow::into_owned).unwrap_or_default();
                                        let idx = self.tree.len();
                                        if !key.is_empty() {
                                            self.junie_index
                                                .entry(key.clone())
                                                .or_default()
                                                .push(idx);
                                        }
                                        self.tree.push(Node {
                                            key,
                                            msg: Message {
                                                role: "assistant".to_string(),
                                                text,
                                                at,
                                                phase: ReplyPhase::Final,
                                                ..Default::default()
                                            },
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }
            _ => Ok(false),
        }
    }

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
        if s.format.family == "antigravity" {
            self.antigravity_f3 = s.folder(3);
            let p = Path::new(&s.path);
            let base_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if base_name.starts_with("transcript_full.") {
                if let Some(dir) = p.parent() {
                    let sibling = dir.join("transcript.jsonl").to_string_lossy().into_owned();
                    if s.selected.contains(&sibling) {
                        self.antigravity_skip = true;
                    }
                }
            }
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
            let fid = std::mem::take(&mut self.fixed_id);
            self.select_id(s, &fid);
            self.fixed_id = fid;
            if self.t_idx.is_none() && !self.fallback_id.is_empty() && !claw_format(&s.format.id) {
                let fb = std::mem::take(&mut self.fallback_id);
                self.select_id(s, &fb);
                self.fallback_id = fb;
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
                    && str_cow(o, &["kind"]).as_ref() != "header"
                    && str_cow(o, &["session_id"]).is_empty());
            let t = s.tr_mut(idx);
            t.cur_byte_offset = off;
            t.cur_byte_len = len;
            t.cur_line_no = line;
            if mark_identified {
                t.identified = true;
            }
        }

        match s.format.family.as_str() {
            "claude" | "pi" | "codebuddy" | "opencode" => return self.tree_event(s, o),
            "rollout" => return self.rollout(s, o),
            "dsh" => return self.dsh(s, o),
            "junie" => {
                self.junie(o);
                return Ok(());
            }
            "ide" => return self.ide_patch(o),
            "otel" => {
                s.otel(o);
                return Ok(());
            }
            "antigravity" => {
                let f3 = std::mem::take(&mut self.antigravity_f3);
                self.declare(s, &f3);
                self.antigravity_f3 = f3;
                if self.antigravity_skip || str_cow(o, &["status"]).as_ref() != "DONE" {
                    return Ok(());
                }
                match str_cow(o, &["type"]).as_ref() {
                    "USER_INPUT" => {
                        if str_cow(o, &["source"]).as_ref() == "USER_EXPLICIT" {
                            if let Some(idx) = self.t_idx {
                                let content = str_cow(o, &["content"]);
                                s.tr_mut(idx).say_phase_cow(
                                    &str_cow(o, &["step_index"]),
                                    "user",
                                    Cow::Owned(user_request_cow(&content).into_owned()),
                                    &event_time(o),
                                    ReplyPhase::Unmarked,
                                );
                            }
                        }
                    }
                    "PLANNER_RESPONSE" => {
                        if str_cow(o, &["source"]).as_ref() == "MODEL" {
                            let is_final = list_opt(field(o, "tool_calls")).is_empty();
                            if let Some(idx) = self.t_idx {
                                s.tr_mut(idx).public(
                                    &str_cow(o, &["step_index"]),
                                    "assistant",
                                    &str_cow(o, &["content"]),
                                    &event_time(o),
                                    is_final,
                                );
                            }
                        }
                    }
                    _ => {}
                }
                return Ok(());
            }
            _ => {}
        }

        let typ = str_cow(o, &["type"]);
        let id = str_cow(o, &["uuid", "id", "message_id", "seq"]);
        let m = field(o, "message").unwrap_or(&Value::Null);

        match s.format.family.as_str() {
            "codex-cloud" => {
                let kind = str_cow(o, &["kind"]);
                if kind.as_ref() == "thread" {
                    self.select_id(s, &str_cow(o, &["data.id"]));
                    return Ok(());
                }
                if kind.as_ref() != "item" {
                    return Ok(());
                }
                let x = field(o, "data.item").unwrap_or(&Value::Null);
                let role = match str_cow(x, &["type"]).as_ref() {
                    "userMessage" => "user",
                    "agentMessage" => "assistant",
                    _ => "",
                };
                if field(o, "data.completedAtMs").is_none_or(|v| v.is_null()) {
                    return Ok(());
                }
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).publish_cow(
                        &str_cow(x, &["id"]),
                        role,
                        visible_cow(val_at(x, &["content", "text"])),
                        &stamp(field(o, "data.completedAtMs")),
                        phase_of(&str_cow(x, &["phase"])),
                    );
                }
            }
            "copilot" => {
                let d = field(o, "data").unwrap_or(&Value::Null);
                match typ.as_ref() {
                    "session.start" => self.select_id(s, &str_cow(d, &["sessionId"])),
                    "user.message" | "assistant.message" => {
                        if str_cow(d, &["source"]).as_ref() == "system" {
                            return Ok(());
                        }
                        let role = typ.strip_suffix(".message").unwrap_or("");
                        let is_final = list_opt(field(d, "toolRequests")).is_empty();
                        if let Some(idx) = self.t_idx {
                            let phase = if is_final {
                                ReplyPhase::Unmarked
                            } else {
                                ReplyPhase::Intermediate
                            };
                            s.tr_mut(idx).publish_cow(
                                &id,
                                role,
                                visible_cow(field(d, "content")),
                                &event_time(o),
                                phase,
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
                        &str_cow(o, &["role"]),
                        &id,
                        field(m, "content"),
                    );
                }
            }
            "gemini" | "workbuddy" | "grok" | "lines" | "state-db" => {
                if s.format.id == "zencoder" && str_cow(o, &["role"]).is_empty() {
                    self.select_id(s, &id);
                    return Ok(());
                }
                let mut cur = o;
                if s.format.id == "vibe" && typ.as_ref() == "message" && m.is_object() {
                    cur = m;
                }
                self.select_id(s, &str_cow(cur, &["sessionId", "session_id"]));
                let mut role = str_cow(cur, &["role", "type"]);
                if m.is_object() && role.as_ref() == "message" {
                    role = str_cow(m, &["role"]);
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
            "poolside" => match typ.as_ref() {
                "session.start" => self.declare(s, &str_cow(o, &["session_start.session_id"])),
                "session.input" => {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).say(
                            &id,
                            "user",
                            &str_cow(o, &["session_input.prompt"]),
                            &event_time(o),
                        );
                    }
                }
                "assistant_message.end" => {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).public(
                            &id,
                            "assistant",
                            &str_cow(o, &["assistant_message_end.assistant_message"]),
                            &event_time(o),
                            true,
                        );
                    }
                }
                _ => {}
            },
            "evener" => {
                if str_cow(o, &["kind"]).as_ref() == "header" {
                    self.declare(s, &str_cow(o, &["session_id"]));
                    return Ok(());
                }
                let turn = field(o, "turn").unwrap_or(&Value::Null);
                let role = match str_cow(turn, &["kind"]).as_ref() {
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
                if typ.as_ref() == "session_end" {
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).commit();
                    }
                    return Ok(());
                }
                self.select_id(s, &str_cow(o, &["sessionId"]));
                if typ.as_ref() == "llm_response"
                    && str_cow(o, &["taskType"]).as_ref() != "sub_task"
                {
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
                            s.tr_mut(idx).say(&id, "user", &str_cow(u, &["text"]), &at);
                        }
                    }
                }
                if let Some(a) = field(e, "assistant") {
                    if a.is_object() {
                        if let Some(idx) = self.t_idx {
                            s.tr_mut(idx).say(&id, "assistant", &str_cow(a, &["text"]), &at);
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
                if typ.as_ref() == "turn.prompt" {
                    if let Some(idx) = self.t_idx {
                        let t = s.tr_mut(idx);
                        t.pending.clear();
                        t.say_phase_cow(
                            &id,
                            "user",
                            visible_cow(field(o, "input")),
                            &event_time(o),
                            ReplyPhase::Unmarked,
                        );
                    }
                    return Ok(());
                }
                if typ.as_ref() == "context.append_loop_event" {
                    let ev = field(o, "event").unwrap_or(&Value::Null);
                    match str_cow(ev, &["type"]).as_ref() {
                        "content.part" => {
                            if str_cow(ev, &["part.type"]).as_ref() == "text" {
                                if let Some(idx) = self.t_idx {
                                    s.tr_mut(idx).say(
                                        &id,
                                        "assistant",
                                        &str_cow(ev, &["part.text"]),
                                        &event_time(o),
                                    );
                                }
                            }
                        }
                        "step.end" => {
                            if str_cow(ev, &["finishReason"]).as_ref() == "stop" {
                                if let Some(idx) = self.t_idx {
                                    s.tr_mut(idx).commit();
                                }
                            }
                        }
                        _ => {}
                    }
                    return Ok(());
                }
                match str_cow(m, &["type"]).as_ref() {
                    "TurnBegin" => {
                        if let Some(idx) = self.t_idx {
                            let t = s.tr_mut(idx);
                            t.pending.clear();
                            t.say_phase_cow(
                                &id,
                                "user",
                                visible_cow(field(m, "payload.user_input")),
                                &event_time(o),
                                ReplyPhase::Unmarked,
                            );
                        }
                    }
                    "ContentPart" => {
                        if str_cow(m, &["payload.type"]).as_ref() == "text" {
                            if let Some(idx) = self.t_idx {
                                s.tr_mut(idx).say(
                                    &id,
                                    "assistant",
                                    &str_cow(m, &["payload.text"]),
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
                            &str_cow(o, &["role"]),
                            &id,
                            field(o, "content"),
                        );
                    }
                }
            }
            "kiro" => {
                let x = str_cow(o, &["session_id"]);
                if !x.is_empty() {
                    self.declare(s, &x);
                    return Ok(());
                }
                let role = match str_cow(o, &["kind"]).as_ref() {
                    "Prompt" => "user",
                    "AssistantMessage" => "assistant",
                    _ => "",
                };
                if let Some(idx) = self.t_idx {
                    emit(s.tr_mut(idx), o, o, role, &id, field(o, "data.content"));
                }
            }
            "muse" => {
                if field(o, "retained_frame").is_some_and(|v| !v.is_null()) {
                    for child in list_opt(field(o, "children")) {
                        let val = decode_str(&str_cow(child, &["record_json"]))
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
            _ => anyhow::bail!("unsupported line layout for {}", s.format.id),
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
        let typ = str_cow(o, &["type"]);
        let mut id = str_cow(o, &["uuid", "id"]);
        let parent = str_cow(o, &["parentUuid", "parentId", "parent_id"]);

        if typ.as_ref() == "session"
            || typ.as_ref() == "session_start"
            || (typ.as_ref() == "session_info" && s.format.id == "tau")
        {
            if claw_format(&s.format.id) && !id.is_empty() {
                id = Cow::Owned(claw_id(&s.path, &id));
            }
            self.declare(s, &id);
            if s.format.family == "pi" {
                if let Some(idx) = self.t_idx {
                    let par = str_cow(o, &["branchedFrom", "parentSession"]);
                    if !par.is_empty() {
                        let norm: Cow<'_, str> = if par.contains('\\') {
                            Cow::Owned(par.replace('\\', "/"))
                        } else {
                            par
                        };
                        let base = posix_base(&norm);
                        let stem = base.strip_suffix(".jsonl").unwrap_or(base);
                        let rel = if s.format.id == "omp" { "" } else { "fork" };
                        s.tr_mut(idx).link(stem, rel);
                    }
                }
            }
            return Ok(());
        }

        let mut cleaned_sidechain_obj: Option<Value> = None;
        if !self.fixed_id.is_empty() {
            if typ.as_ref() == "assistant"
                || typ.as_ref() == "message"
                || typ.as_ref() == "system"
                || !str_cow(o, &["sessionId"]).is_empty()
            {
                let fid = std::mem::take(&mut self.fixed_id);
                self.declare(s, &fid);
                self.fixed_id = fid;
            }
            if !self.child_parent.is_empty() || self.fixed_id.starts_with("agent-") {
                if self.child_parent.is_empty() {
                    let sid = str_cow(o, &["sessionId", "session_id"]);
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
            {
                let sid = str_cow(o, &["sessionId", "session_id"]);
                if !sid.is_empty() {
                    self.parent_checked = true;
                    if let Some(idx) = self.t_idx {
                        s.tr_mut(idx).link(&sid, "continuation");
                    }
                }
            }
        } else if claw_format(&s.format.id) {
            let is_identified = self.t_idx.is_some_and(|idx| s.tr(idx).identified);
            if !is_identified && !self.fallback_id.is_empty() {
                let cid = claw_id(&s.path, &self.fallback_id);
                self.declare(s, &cid);
            }
        } else {
            self.declare(s, &str_cow(o, &["sessionId", "session_id"]));
        }

        let o = cleaned_sidechain_obj.as_ref().unwrap_or(o);

        if typ.as_ref() == "session_header" {
            self.select_id(s, &str_cow(o, &["session_id"]));
            return Ok(());
        }
        if typ.as_ref() == "item" && s.format.id == "muse-personal" {
            if str_cow(o, &["source"]).as_ref() != "runtime" {
                return Ok(());
            }
            let im = field(o, "item").unwrap_or(&Value::Null);
            let ityp = str_cow(im, &["type"]);
            if ityp.as_ref() == "message" || ityp.as_ref() == "message_parts" {
                if let Some(idx) = self.t_idx {
                    emit(
                        s.tr_mut(idx),
                        o,
                        im,
                        &str_cow(im, &["role"]),
                        &str_cow(o, &["seq"]),
                        val_at(im, &["parts", "text"]),
                    );
                }
            }
            return Ok(());
        }

        let m = field(o, "message").unwrap_or(&Value::Null);
        let channel =
            str_cow(o, &["origin.kind"]).as_ref() == "channel" && bool_at(o, "isMeta");
        let mut cached_claude_user: Option<String> = None;
        let mut weight = false;
        if typ.as_ref() == "user"
            && (!bool_at(o, "isMeta") || channel)
            && !bool_at(o, "isCompactSummary")
        {
            let m_content = field(m, "content");
            let raw_vis = visible_cow(m_content);
            let cleaned = claude_user_text_cow(o, raw_vis.as_ref());
            weight = !trim_start_fast(&cleaned).is_empty()
                || (channel && !tag_body(raw_vis.as_ref().trim(), "channel").is_empty());
            if m_content.is_some_and(|c| !c.is_null()) {
                cached_claude_user = Some(cleaned.into_owned());
            }
        }
        if hidden(o) {
            if !id.is_empty() {
                self.tree.push(Node {
                    key: id.into_owned(),
                    parent: parent.into_owned(),
                    msg: Message::default(),
                    dropped: false,
                    weight,
                    channel,
                });
            }
            return Ok(());
        }
        if typ.as_ref() == "leaf" {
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

        if typ.as_ref() == "message" || typ.as_ref() == "user" || typ.as_ref() == "assistant" {
            let role_cow = str_cow(m, &["role"]);
            let role_ref: &str = if role_cow.is_empty() {
                typ.as_ref()
            } else {
                role_cow.as_ref()
            };
            let content = val_at(m, &["content", "parts"]);
            if role_ref == "user" && s.format.family == "claude" {
                let text = match cached_claude_user {
                    Some(pre) => pre,
                    None => claude_user_text_cow(o, &visible_cow(content)).into_owned(),
                };
                let val_text = Value::String(text);
                emit(&mut self.tmp, o, m, role_ref, &id, Some(&val_text));
            } else {
                emit(&mut self.tmp, o, m, role_ref, &id, content);
            }
        }

        let extracted_msg = if !self.tmp.pending.is_empty() {
            self.tmp.pending.swap_remove(0)
        } else if !self.tmp.messages.is_empty() {
            self.tmp.messages.swap_remove(0)
        } else {
            Message::default()
        };

        if id.is_empty() {
            if !extracted_msg.role.is_empty() {
                if let Some(idx) = self.t_idx {
                    s.tr_mut(idx).publish_cow(
                        "",
                        &extracted_msg.role,
                        Cow::Owned(extracted_msg.text),
                        &extracted_msg.at,
                        extracted_msg.phase,
                    );
                }
            }
            return Ok(());
        }
        if !extracted_msg.role.is_empty()
            || !parent.is_empty()
            || typ.as_ref() == "user"
            || typ.as_ref() == "message"
        {
            self.tree.push(Node {
                key: id.into_owned(),
                parent: parent.into_owned(),
                msg: extracted_msg,
                dropped: false,
                weight,
                channel,
            });
        }
        Ok(())
    }

    fn claude_branches(&mut self, s: &mut Scan) -> anyhow::Result<bool> {
        let Some(t_idx) = self.t_idx else {
            return Ok(false);
        };
        let base_id = s.tr(t_idx).id.clone();
        let plan_opt = {
            let graph: Vec<BranchNode<'_>> = self
                .tree
                .iter()
                .map(|n| BranchNode {
                    key: n.key.as_str(),
                    parent: n.parent.as_str(),
                    user: n.weight,
                    channel: n.channel,
                    enabled: false,
                })
                .collect();
            branches(&base_id, &graph, true)?
        };
        let Some(plan) = plan_opt else {
            return Ok(false);
        };
        let mut owner_t_indices: Vec<Option<usize>> = vec![None; plan.owners.len()];
        for (node_idx, slot) in plan.assignments {
            let slot_idx = slot as usize;
            if slot_idx != 1 {
                let n = &self.tree[node_idx];
                s.tr_mut(t_idx).retract(&n.key, &n.msg.role);
            }
            if slot_idx == 0 {
                continue;
            }
            let owner_idx = match owner_t_indices[slot_idx] {
                Some(idx) => idx,
                None => {
                    let spec = &plan.owners[slot_idx];
                    let idx = s.stream_idx(&spec.owner);
                    let t = s.tr_mut(idx);
                    t.identified = true;
                    t.link(&spec.parent, "fork");
                    owner_t_indices[slot_idx] = Some(idx);
                    idx
                }
            };
            let n = &mut self.tree[node_idx];
            if !n.msg.role.is_empty() && !n.dropped {
                let mut msg = std::mem::take(&mut n.msg);
                msg.id = n.key.clone();
                s.tr_mut(owner_idx).publish_owned_message(msg);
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
            let (chain, leaf_empty, visited_mask) = {
                let mut by_id: HashMap<&str, usize> = HashMap::with_capacity(self.tree.len());
                for (idx, n) in self.tree.iter().enumerate() {
                    by_id.insert(n.key.as_str(), idx);
                }
                let mut leaf = if !self.turn.is_empty() {
                    self.turn.as_str()
                } else {
                    self.tree.last().map(|n| n.key.as_str()).unwrap_or("")
                };
                let mut visited = vec![false; self.tree.len()];
                let mut seen: HashSet<&str> = HashSet::with_capacity(self.tree.len());
                let mut chain: Vec<usize> = Vec::with_capacity(self.tree.len());
                while !leaf.is_empty() {
                    let Some(&idx) = by_id.get(leaf) else {
                        break;
                    };
                    if !seen.insert(leaf) {
                        anyhow::bail!("cycle in message lineage");
                    }
                    visited[idx] = true;
                    chain.push(idx);
                    leaf = self.tree[idx].parent.as_str();
                }
                // Also mark any duplicate keys matching `seen` so behavior matches `!seen.contains(n.key)` 1:1
                if leaf.is_empty() {
                    for (idx, n) in self.tree.iter().enumerate() {
                        if !visited[idx] && seen.contains(n.key.as_str()) {
                            visited[idx] = true;
                        }
                    }
                }
                (chain, leaf.is_empty(), visited)
            };
            let t = s.tr_mut(t_idx);
            if leaf_empty {
                for (idx, n) in self.tree.iter().enumerate() {
                    if !visited_mask[idx] {
                        t.retract(&n.key, &n.msg.role);
                    }
                }
            }
            for &idx in chain.iter().rev() {
                let n = &mut self.tree[idx];
                if !n.dropped && !n.msg.role.is_empty() {
                    let mut msg = std::mem::take(&mut n.msg);
                    msg.id = std::mem::take(&mut n.key);
                    t.publish_owned_message(msg);
                }
            }
            self.tree.clear();
            return Ok(());
        }
        let t = s.tr_mut(t_idx);
        for mut n in self.tree.drain(..) {
            if !n.dropped && !n.msg.role.is_empty() {
                n.msg.id = n.key;
                t.publish_owned_message(n.msg);
            }
        }
        self.junie_index.clear();
        Ok(())
    }

    fn junie(&mut self, o: &Value) {
        let kind = str_cow(o, &["kind"]);
        match kind.as_ref() {
            "UserPromptEvent" => {
                let t = event_time(o);
                let key = str_at(o, &["requestId"]);
                let idx = self.tree.len();
                if !key.is_empty() {
                    self.junie_index.entry(key.clone()).or_default().push(idx);
                }
                self.tree.push(Node {
                    key,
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
                let is_drop = kind.as_ref() != "UserMessagesCommittedToHistory";
                for v in list_opt(field(o, "userMessageIds")) {
                    let target = string_value_cow(Some(v));
                    if let Some(indices) = self.junie_index.get(target.as_ref()) {
                        for &idx in indices {
                            self.tree[idx].dropped = is_drop;
                        }
                    }
                }
            }
            "SessionA2uxEvent" => {
                let e = field(o, "event.agentEvent").unwrap_or(&Value::Null);
                if str_cow(e, &["kind"]).as_ref() == "ResultBlockUpdatedEvent"
                    && !bool_at(e, "cancelled")
                    && str_cow(o, &["event.state"]).as_ref() != "IN_PROGRESS"
                {
                    let t = event_time(o);
                    let key = str_at(e, &["stepId"]);
                    let idx = self.tree.len();
                    if !key.is_empty() {
                        self.junie_index.entry(key.clone()).or_default().push(idx);
                    }
                    self.tree.push(Node {
                        key,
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
        body: Cow<'_, str>,
        at: &str,
        priority: usize,
        mut phase: ReplyPhase,
    ) {
        if (role != "user" && role != "assistant")
            || trim_start_fast(body.as_ref()).is_empty()
            || (role == "user" && harness_frame(body.as_ref()))
        {
            return;
        }
        if role == "assistant" && is_assistant_tool_frame(body.as_ref()) {
            phase = ReplyPhase::Intermediate;
        }
        self.rollout_items.push(RolloutItem {
            msg: Message {
                phase,
                id: id.to_string(),
                role: role.to_string(),
                text: body.into_owned(),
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
        self.emit_rollout(s, items, closed);
    }

    fn emit_rollout(&mut self, s: &mut Scan, items: Vec<RolloutItem>, closed: bool) {
        let Some(t_idx) = self.t_idx else {
            return;
        };
        let t = s.tr_mut(t_idx);
        if closed {
            self.history.push(t.messages.len());
        }
        for item in items {
            t.publish_owned_message(item.msg);
        }
        if closed {
            t.commit();
        }
    }

    fn start_rollout(&mut self, s: &mut Scan) {
        let mut items = ordered_rollout(std::mem::take(&mut self.rollout_items));
        for i in (0..items.len()).rev() {
            if items[i].msg.role == "assistant" && items[i].msg.phase != ReplyPhase::Intermediate {
                items.truncate(i + 1);
                self.emit_rollout(s, items, true);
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
        let typ = str_cow(p, &["type"]);
        let event = str_cow(o, &["type"]);

        if event.is_empty() && legacy_rollout_header(o) && self.lineage.owner.is_empty() {
            self.legacy_codex = true;
            let pn = plain_name(&s.path);
            let owner = pn.strip_suffix(".jsonl").unwrap_or(&pn).to_string();
            self.lineage.owner = owner.clone();
            self.declare(s, &owner);
            return Ok(());
        }
        if self.legacy_codex && event.as_ref() == "message" {
            let role = str_cow(o, &["role"]);
            let body = visible_cow(field(o, "content"));
            if !hidden(o) && (role.as_ref() != "user" || !harness_frame(&body)) {
                if let Some(t_idx) = self.t_idx {
                    s.tr_mut(t_idx).publish_cow(
                        &str_cow(o, &["id"]),
                        &role,
                        body,
                        &event_time(o),
                        phase_of(&str_cow(o, &["phase"])),
                    );
                }
            }
            return Ok(());
        }
        if event.as_ref() == "session_meta" {
            self.rollout_meta(s, p, &str_cow(o, &["ordinal"]));
            return Ok(());
        }
        if self.lineage.suppress(&event, p) {
            return Ok(());
        }
        match event.as_ref() {
            "history_mutation" => {
                let op = str_cow(p, &["operation"]);
                if op.as_ref() != "append" {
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
                if (!typ.is_empty() && typ.as_ref() != "message")
                    || hidden(p)
                    || bool_at(p, "internal")
                {
                    return Ok(());
                }
                let role = str_cow(p, &["role"]);
                if role.as_ref() != "user" && role.as_ref() != "assistant" {
                    return Ok(());
                }
                self.add_rollout(
                    s,
                    &role,
                    &str_cow(p, &["id"]),
                    visible_cow(field(p, "content")),
                    &event_time(o),
                    2,
                    phase_of(&str_cow(p, &["phase"])),
                );
            }
            "event_msg" => match typ.as_ref() {
                "task_started" | "turn_started" => self.start_rollout(s),
                "turn_aborted" | "task_aborted" => {
                    if let Some(t_idx) = self.t_idx {
                        s.tr_mut(t_idx).pending.clear();
                    }
                    self.rollout_items.clear();
                }
                "user_message" | "agent_message" => {
                    let role = if typ.as_ref() == "agent_message" {
                        "assistant"
                    } else {
                        "user"
                    };
                    self.add_rollout(
                        s,
                        role,
                        &str_cow(p, &["id"]),
                        str_cow(p, &["message"]),
                        &event_time(o),
                        1,
                        phase_of(&str_cow(p, &["phase"])),
                    );
                }
                "item_completed" => {
                    let i = field(p, "item").unwrap_or(&Value::Null);
                    let role = match str_cow(i, &["type"]).as_ref() {
                        "UserMessage" | "userMessage" => "user",
                        "AgentMessage" | "agentMessage" => "assistant",
                        _ => return Ok(()),
                    };
                    self.add_rollout(
                        s,
                        role,
                        &str_cow(i, &["id"]),
                        visible_cow(val_at(i, &["content", "text", "message"])),
                        &event_time(o),
                        3,
                        phase_of(&str_cow(i, &["phase"])),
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
                    let body = str_cow(p, &["last_agent_message"]);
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
                            body,
                            &event_time(o),
                            3,
                            ReplyPhase::Final,
                        );
                    }
                    self.finish_rollout(s, true);
                }
                "session_rolled_back" => {
                    let n = str_cow(p, &["num_turns"]).parse::<usize>().unwrap_or(0);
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
                                t.positions.insert(make_role_id_key(&m.role, &m.id), i);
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
            out.push(std::mem::take(&mut items[at - 1]));
        }
    }
    out
}
