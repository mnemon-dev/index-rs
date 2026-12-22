use std::collections::{HashMap, HashSet};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::formats::{plain_name, rollout_name_re};
use crate::read_engine::{
    decode_bytes, read_line_bounded, trim_go_space_bytes, with_transcript_reader, Scan,
    MAX_RECORD_BYTES,
};
use crate::session::{field, str_cow};
use crate::{Diagnostic, RolloutSet};

#[derive(Clone, Debug, Default)]
pub(crate) struct ParentHistory {
    pub turns: HashSet<String>,
    pub legacy: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RolloutIndex {
    pub files: Arc<HashMap<String, Vec<String>>>,
    pub turns: HashMap<String, Option<Arc<ParentHistory>>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RolloutLineage {
    pub owner: String,
    pub parent: String,
    pub history: Option<Arc<ParentHistory>>,
    pub legacy_pos: usize,
    pub replay: bool,
    pub blocked: bool,
}

#[inline]
fn contains_turn_context_marker(haystack: &[u8]) -> bool {
    const MARKER: &[u8] = b"\"turn_context\"";
    if haystack.len() < MARKER.len() {
        return false;
    }
    let mut i = 0usize;
    while let Some(rel) = haystack[i..].iter().position(|&b| b == b'_') {
        let pos = i + rel;
        if pos >= 5 && pos + 9 <= haystack.len() && &haystack[pos - 5..pos + 9] == MARKER {
            return true;
        }
        i = pos + 1;
    }
    false
}

pub(crate) fn record_digest(kind: &str, p: &Value) -> [u8; 32] {
    let payload = if p.is_object() { p.clone() } else { Value::Null };
    let arr = json!([kind, payload]);
    let raw = serde_json::to_vec(&arr).unwrap_or_default();
    let sum = Sha256::digest(&raw);
    let mut out = [0u8; 32];
    out.copy_from_slice(&sum);
    out
}

impl RolloutIndex {
    pub fn new(selected: Option<&RolloutSet>, input_paths: &[String]) -> Self {
        let files = match selected {
            Some(s) => Arc::clone(&s.files),
            None => crate::new_rollout_set(input_paths).files,
        };
        Self {
            files,
            turns: HashMap::new(),
        }
    }

    pub fn parent_turns(&mut self, id: &str, child: &str) -> Option<Arc<ParentHistory>> {
        if let Some(cached) = self.turns.get(id) {
            return cached.clone();
        }
        let Some(paths) = self.files.get(id) else {
            self.turns.insert(id.to_string(), None);
            return None;
        };
        let mut h = ParentHistory::default();
        let mut original = false;
        for p in paths.iter() {
            if p == child {
                continue;
            }
            let pn = plain_name(p);
            let stem = pn.strip_suffix(".jsonl").unwrap_or(&pn);
            let base = !stem.contains('_');
            let res = with_transcript_reader(Path::new(p), |reader, _| {
                let mut br = BufReader::with_capacity(65536, reader);
                let mut line = Vec::with_capacity(4096);
                loop {
                    line.clear();
                    let n = read_line_bounded(&mut br, &mut line, MAX_RECORD_BYTES)?;
                    if n == 0 {
                        break;
                    }
                    let trimmed = trim_go_space_bytes(&line);
                    if trimmed.is_empty() {
                        continue;
                    }
                    if !h.turns.is_empty() && !contains_turn_context_marker(trimmed) {
                        continue;
                    }
                    let ev = decode_bytes(trimmed)?;
                    let ev_type = str_cow(&ev, &["type"]);
                    let has_payload = ev.as_object().is_some_and(|m| m.contains_key("payload"));
                    let payload = field(&ev, "payload").unwrap_or(&Value::Null);
                    if ev_type.as_ref() == "turn_context" {
                        let tid = str_cow(payload, &["turn_id"]);
                        if !tid.is_empty() {
                            h.turns.insert(tid.into_owned());
                            h.legacy.clear();
                        }
                    } else if h.turns.is_empty()
                        && base
                        && ev_type.as_ref() != "session_meta"
                        && has_payload
                    {
                        h.legacy.push(record_digest(&ev_type, payload));
                    }
                }
                Ok(())
            });
            if res.is_err() {
                self.turns.insert(id.to_string(), None);
                return None;
            }
            original = original || base;
        }
        let final_hist = if original { Some(Arc::new(h)) } else { None };
        self.turns.insert(id.to_string(), final_hist.clone());
        final_hist
    }
}

pub(crate) fn referenced_fork(p: &Value, ordinal: &str) -> bool {
    let fork = str_cow(p, &["forked_from_id"]);
    let owner = str_cow(p, &["id", "session_id"]);
    let base = str_cow(p, &["history_base.thread_id"]);
    if base != fork {
        let Ok(offset) = str_cow(p, &["history_base.end_byte_offset"]).parse::<u64>() else {
            return false;
        };
        if offset == 0 || str_cow(p, &["session_id"]) != owner {
            return false;
        }
    }
    let Ok(end) = ordinal.parse::<u64>() else {
        return false;
    };
    end > 0
        && str_cow(p, &["history_mode"]).as_ref() == "paginated"
        && !fork.is_empty()
        && !base.is_empty()
        && base != owner
        && fork != owner
        && ordinal == str_cow(p, &["forked_from_ordinal_exclusive"]).as_ref()
        && ordinal == str_cow(p, &["history_base.end_ordinal_exclusive"]).as_ref()
}

impl RolloutLineage {
    pub fn begin_replay(&mut self, s: &mut Scan, parent: &str) {
        if parent.is_empty() || self.replay || self.blocked {
            return;
        }
        let found = s
            .rollouts
            .as_mut()
            .and_then(|r| r.parent_turns(parent, &s.path));
        match found {
            Some(set) => {
                self.history = Some(set);
                self.replay = true;
            }
            None => {
                self.blocked = true;
                s.diagnostics.push(Diagnostic {
                    path: s.path.clone(),
                    line: 0,
                    reason: "cannot isolate replayed Codex history; select the parent rollout together with its child".to_string(),
                });
            }
        }
    }

    pub fn suppress(&mut self, typ: &str, p: &Value) -> bool {
        if self.blocked {
            return true;
        }
        if !self.replay {
            return false;
        }
        let Some(hist) = &self.history else {
            self.replay = false;
            return false;
        };
        let id = str_cow(p, &["turn_id"]);
        if hist.turns.is_empty() {
            if self.legacy_pos < hist.legacy.len()
                && record_digest(typ, p) == hist.legacy[self.legacy_pos]
            {
                self.legacy_pos += 1;
                return true;
            }
            self.replay = false;
            return false;
        }
        if typ != "turn_context" || id.is_empty() || hist.turns.contains(id.as_ref()) {
            return true;
        }
        self.replay = false;
        false
    }
}

pub(crate) fn rollout_meta_owner_parts(path: &str, id: &str, session_id: &str) -> Option<(String, String)> {
    let pn = plain_name(path);
    let stem = pn.strip_suffix(".jsonl").unwrap_or(&pn);
    let caps = rollout_name_re().captures(stem)?;
    let m1 = caps.get(1)?.as_str();
    let m2 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    if !m2.is_empty() && (m1 == id || (m1 == session_id && m2 == id)) {
        Some((m1.to_string(), m2.to_string()))
    } else {
        None
    }
}
