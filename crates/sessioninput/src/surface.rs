use std::borrow::Cow;

use serde_json::Value;

use crate::envelopes::trim_start_fast;
use crate::generations::is_known_dsh_event;
use crate::lines::LineReader;
use crate::read_engine::Scan;
use crate::session::{
    bool_at, event_time, field, hidden, is_ongoing_finish_reason, is_tool_call_part_type, list_opt,
    phase_of, str_cow, string_value_cow, val_at, Message, ReplyPhase,
};

#[derive(Clone, Debug, Default)]
pub(crate) struct SurfaceEvent {
    pub seq: i64,
    pub typ: String,
    pub turn: String,
    pub msg: Message,
    pub hidden: bool,
    pub input_only: bool,
}

impl LineReader {
    fn dsh_sequence(&mut self, o: &Value, typ: &str) -> anyhow::Result<i64> {
        let mut seq_field = "seq";
        let mut count = 1i64;
        match typ {
            "text-chunks" | "reasoning-chunks" | "tool-call-chunks" => {
                seq_field = "seq0";
                let items = val_at(o, &["data.texts", "data.args"]);
                let c = list_opt(items).len();
                let dt_len = list_opt(field(o, "data.dt")).len();
                if c == 0 || dt_len != c - 1 {
                    anyhow::bail!("invalid packed DSH sequence");
                }
                count = c as i64;
            }
            _ => {
                if !is_known_dsh_event(typ) && !bool_at(o, "ignorable") {
                    anyhow::bail!("unsupported required DSH event");
                }
            }
        }
        let seq = self.next_dsh_seq;
        let raw = str_cow(o, &[seq_field]);
        if !raw.is_empty() {
            let Ok(n) = raw.parse::<i64>() else {
                anyhow::bail!("DSH sequence discontinuity: expected {}", seq);
            };
            if n != seq {
                anyhow::bail!("DSH sequence discontinuity: expected {}", seq);
            }
        } else if self.strict_dsh {
            anyhow::bail!("missing DSH sequence number");
        }
        self.next_dsh_seq += count;
        Ok(seq)
    }

    pub(crate) fn dsh(&mut self, s: &mut Scan, o: &Value) -> anyhow::Result<()> {
        let typ = str_cow(o, &["type"]);
        if typ.as_ref() == "session" {
            let v = str_cow(o, &["version"]);
            if !v.is_empty() {
                self.strict_dsh = true;
                match v.parse::<i32>() {
                    Ok(n) if (0..=4).contains(&n) => {}
                    _ => anyhow::bail!("unsupported DSH session version {:?}", v),
                }
            }
            self.declare(s, &str_cow(o, &["id"]));
            self.seeded = bool_at(o, "isSeeded");
            let raw_seed = str_cow(o, &["seedLength"]);
            if !raw_seed.is_empty() {
                match raw_seed.parse::<i64>() {
                    Ok(n) if n >= 0 => self.seed_length = n,
                    _ => anyhow::bail!("invalid DSH seedLength"),
                }
            }
            let mut relation = "fork";
            let origin = str_cow(o, &["origin"]);
            let del_depth = str_cow(o, &["delegationDepth"]);
            if origin.eq_ignore_ascii_case("subagent") || (!del_depth.is_empty() && del_depth.as_ref() != "0") {
                relation = "subagent";
                if let Some(t_idx) = self.t_idx {
                    s.tr_mut(t_idx).origin_kind = "subagent".to_string();
                }
            } else if origin.eq_ignore_ascii_case("cron")
                || origin.eq_ignore_ascii_case("scheduled")
                || origin.eq_ignore_ascii_case("automation")
                || origin.eq_ignore_ascii_case("headless")
                || origin.eq_ignore_ascii_case("heartbeat")
            {
                if let Some(t_idx) = self.t_idx {
                    s.tr_mut(t_idx).origin_kind = "automated".to_string();
                }
            }
            let parent_sess = str_cow(o, &["parentSession"]);
            if let Some(t_idx) = self.t_idx {
                s.tr_mut(t_idx).link(&parent_sess, relation);
            }
            return Ok(());
        }

        let seq = self.dsh_sequence(o, &typ)?;
        if seq < self.seed_length {
            return Ok(());
        }
        if self.seeded && typ.as_ref() == "session/end-seed" && bool_at(o, "data.inherited") {
            self.surface.clear();
            return Ok(());
        }
        let d = field(o, "data").unwrap_or(&Value::Null);
        if let Some(op) = field(o, "surfaceOp") {
            if str_cow(op, &["op"]).as_ref() == "replace" && !is_dsh_compaction_surface_event(&typ, d) {
                let lo = str_cow(op, &["startSeq", "start"])
                    .parse::<i64>()
                    .map_err(|_| anyhow::anyhow!("invalid surface replacement"))?;
                let hi = str_cow(op, &["endSeq", "end"])
                    .parse::<i64>()
                    .map_err(|_| anyhow::anyhow!("invalid surface replacement"))?;
                let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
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
        }
        let mut e = SurfaceEvent {
            seq,
            typ: String::new(),
            turn: String::new(),
            msg: Message::default(),
            hidden: str_cow(o, &["surface"]).as_ref() == "shadowed",
            input_only: false,
        };
        let m = match field(d, "message") {
            Some(mv) if mv.is_object() => mv,
            _ => d,
        };
        match typ.as_ref() {
            "turn/start" => {
                e.typ = typ.into_owned();
                e.turn = str_cow(o, &["data.turn"]).into_owned();
            }
            "turn/end" => {
                e.typ = typ.into_owned();
                e.turn = str_cow(o, &["data.turn"]).into_owned();
                match str_cow(d, &["reason.kind"]).as_ref() {
                    "" | "completed" => {}
                    "max-tokens" => e.input_only = true,
                    _ => e.hidden = true,
                }
            }
            "user/message" | "assistant/message" => {
                let role: &'static str = if typ.as_ref() == "user/message" {
                    "user"
                } else {
                    "assistant"
                };
                let given = str_cow(m, &["role"]);
                if !given.is_empty() && given.as_ref() != role {
                    return Ok(());
                }
                let source = val_at(d, &["source", "message.source"]).unwrap_or(&Value::Null);
                let kind = str_cow(source, &["kind"]);
                if str_cow(source, &["plugin"]).as_ref() == "dsh-mnemon"
                    || (role == "user" && kind.as_ref() != "user")
                    || (role == "assistant"
                        && !kind.is_empty()
                        && kind.as_ref() != "model"
                        && kind.as_ref() != "assistant")
                {
                    return Ok(());
                }
                e.typ = typ.into_owned();
                e.turn = str_cow(o, &["data.turn"]).into_owned();
                let content = val_at(d, &["content", "message.content"]);
                let mut phase = phase_of(&str_cow(d, &["message.phase", "phase"]));
                let body = if let Some(s_lit) = content.and_then(|c| c.as_str()) {
                    s_lit.to_string()
                } else {
                    let mut first_part: Option<String> = None;
                    let mut multi_buf: Option<String> = None;
                    for part in list_opt(content) {
                        let pt = str_cow(part, &["type"]);
                        if is_tool_call_part_type(&pt) {
                            phase = ReplyPhase::Intermediate;
                        }
                        if pt.as_ref() == "text"
                            && !bool_at(part, "thought")
                            && !hidden(part)
                        {
                            let txt_cow = str_cow(part, &["text"]);
                            let trimmed = txt_cow.trim();
                            if !trimmed.is_empty() {
                                if let Some(buf) = &mut multi_buf {
                                    buf.push_str("\n\n");
                                    buf.push_str(trimmed);
                                } else if let Some(prev) = first_part.take() {
                                    let mut buf = String::with_capacity(prev.len() + 2 + trimmed.len() + 32);
                                    buf.push_str(&prev);
                                    buf.push_str("\n\n");
                                    buf.push_str(trimmed);
                                    multi_buf = Some(buf);
                                } else {
                                    first_part = Some(trimmed.to_string());
                                }
                            }
                        }
                    }
                    multi_buf.or(first_part).unwrap_or_default()
                };
                let key_cow = str_cow(m, &["id"]);
                let key = if key_cow.is_empty() {
                    seq.to_string()
                } else {
                    key_cow.into_owned()
                };
                let tool_calls = val_at(
                    d,
                    &[
                        "message.toolCalls",
                        "toolCalls",
                        "message.tool_calls",
                        "tool_calls",
                    ],
                );
                let finish = str_cow(
                    d,
                    &[
                        "message.finishReason",
                        "finishReason",
                        "message.finish_reason",
                        "finish_reason",
                    ],
                );
                if !list_opt(tool_calls).is_empty() || is_ongoing_finish_reason(&finish) {
                    phase = ReplyPhase::Intermediate;
                }
                e.msg = Message {
                    phase,
                    id: key,
                    role: role.to_string(),
                    text: body,
                    at: event_time(o),
                    ends_turn: false,
                    byte_offset: s.cur_offset,
                    byte_len: s.cur_len,
                    line_no: s.cur_line,
                };
            }
            _ => return Ok(()),
        }
        self.surface.push(e);
        Ok(())
    }

    pub(crate) fn apply_surface(&mut self, s: &mut Scan) -> anyhow::Result<()> {
        let Some(t_idx) = self.t_idx else {
            return Ok(());
        };
        let t = s.tr_mut(t_idx);
        t.explicit = true;
        let mut active = String::new();
        let mut opened = false;
        for e in self.surface.drain(..) {
            match e.typ.as_str() {
                "turn/start" => {
                    active = e.turn;
                    opened = !e.hidden;
                    t.pending.clear();
                }
                "turn/end" => {
                    if opened
                        && !e.hidden
                        && (e.turn.is_empty() || active.is_empty() || e.turn == active)
                    {
                        if e.input_only {
                            t.pending.retain(|m| m.role == "user");
                        }
                        t.commit();
                    } else {
                        t.pending.clear();
                    }
                    opened = false;
                }
                _ => {
                    if e.hidden {
                        t.retract(&e.msg.id, &e.msg.role);
                    } else if opened {
                        let m = e.msg;
                        t.cur_byte_offset = m.byte_offset;
                        t.cur_byte_len = m.byte_len;
                        t.cur_line_no = m.line_no;
                        if m.role == "assistant"
                            && m.phase == ReplyPhase::Intermediate
                            && trim_start_fast(&m.text).is_empty()
                        {
                            if let Some(last) = t.pending.last_mut() {
                                if last.role == "assistant" && last.phase == ReplyPhase::Unmarked {
                                    last.phase = ReplyPhase::Intermediate;
                                }
                            }
                        }
                        t.say_phase_cow(&m.id, &m.role, Cow::Owned(m.text), &m.at, m.phase);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn ide_patch(&mut self, o: &Value) -> anyhow::Result<()> {
        let kind = str_cow(o, &["kind"]);
        if kind.as_ref() == "0" {
            self.snapshot = field(o, "v").cloned();
            return Ok(());
        }
        let Some(cur) = self.snapshot.take() else {
            anyhow::bail!("chat patch without initial state");
        };
        let path = list_opt(field(o, "k"));
        if path.is_empty() || path.len() > 64 {
            self.snapshot = Some(cur);
            anyhow::bail!("invalid chat patch path");
        }
        match patch_value(cur, path, &kind, o) {
            Ok(next) => {
                self.snapshot = Some(next);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

fn patch_value(cur: Value, keys: &[Value], kind: &str, op: &Value) -> anyhow::Result<Value> {
    if keys.is_empty() {
        return match kind {
            "1" => Ok(field(op, "v").cloned().unwrap_or(Value::Null)),
            "2" => {
                let mut old = cur.as_array().cloned().unwrap_or_default();
                let at = str_cow(op, &["i"]);
                if !at.is_empty() {
                    let Ok(n) = at.parse::<usize>() else {
                        anyhow::bail!("bad splice index");
                    };
                    if n > old.len() {
                        anyhow::bail!("bad splice index");
                    }
                    old.truncate(n);
                }
                for item in list_opt(field(op, "v")) {
                    old.push(item.clone());
                }
                Ok(Value::Array(old))
            }
            "3" => Ok(Value::Null),
            _ => anyhow::bail!("unknown chat patch operation {:?}", kind),
        };
    }
    let key = &keys[0];
    match cur {
        Value::Object(mut map) => {
            let Some(k) = key.as_str() else {
                anyhow::bail!("non-string chat property");
            };
            if keys.len() == 1 && kind == "3" {
                map.remove(k);
                return Ok(Value::Object(map));
            }
            let child = map.remove(k).unwrap_or(Value::Null);
            let next = patch_value(child, &keys[1..], kind, op)?;
            map.insert(k.to_string(), next);
            Ok(Value::Object(map))
        }
        Value::Array(mut arr) => {
            let Ok(idx) = string_value_cow(Some(key)).parse::<usize>() else {
                anyhow::bail!("bad chat array index");
            };
            if idx >= arr.len() {
                anyhow::bail!("bad chat array index");
            }
            if keys.len() == 1 && kind == "3" {
                arr.remove(idx);
                return Ok(Value::Array(arr));
            }
            let child = std::mem::replace(&mut arr[idx], Value::Null);
            let next = patch_value(child, &keys[1..], kind, op)?;
            arr[idx] = next;
            Ok(Value::Array(arr))
        }
        _ => anyhow::bail!("invalid chat patch target"),
    }
}

pub(crate) fn is_dsh_compaction_surface_event(typ: &str, data: &Value) -> bool {
    let trimmed = typ.trim();
    if trimmed
        .get(..11)
        .is_some_and(|p| p.eq_ignore_ascii_case("compaction/"))
        || trimmed.eq_ignore_ascii_case("session/compact")
        || trimmed.eq_ignore_ascii_case("context/compact")
        || trimmed.eq_ignore_ascii_case("surface/compact")
    {
        return true;
    }
    if !data.is_object() {
        return false;
    }
    let reason = str_cow(data, &["reason", "reason.kind", "kind"]);
    if reason.eq_ignore_ascii_case("compaction") || reason.eq_ignore_ascii_case("compact") {
        return true;
    }
    let src = val_at(data, &["source", "message.source"]).unwrap_or(&Value::Null);
    let src_kind = str_cow(src, &["kind"]);
    src_kind.eq_ignore_ascii_case("compaction") || src_kind.eq_ignore_ascii_case("compact")
}
