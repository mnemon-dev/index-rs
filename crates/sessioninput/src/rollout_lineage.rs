use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::formats::{plain_name, rollout_name_re};
use crate::read_engine::{decode_bytes, with_transcript_reader, Scan};
use crate::session::{field, str_at};
use crate::{Diagnostic, RolloutSet};

#[derive(Clone, Debug, Default)]
pub(crate) struct ParentHistory {
    pub turns: HashSet<String>,
    pub legacy: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RolloutIndex {
    pub files: HashMap<String, Vec<String>>,
    pub turns: HashMap<String, Option<ParentHistory>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RolloutLineage {
    pub owner: String,
    pub parent: String,
    pub history: Option<ParentHistory>,
    pub legacy_pos: usize,
    pub replay: bool,
    pub blocked: bool,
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
            Some(s) => s.files.clone(),
            None => crate::new_rollout_set(input_paths).files,
        };
        Self {
            files,
            turns: HashMap::new(),
        }
    }

    pub fn parent_turns(&mut self, id: &str, child: &str) -> Option<ParentHistory> {
        if let Some(cached) = self.turns.get(id) {
            return cached.clone();
        }
        let paths = self.files.get(id).cloned().unwrap_or_default();
        let mut h = ParentHistory::default();
        let mut original = false;
        for p in paths {
            if p == child {
                continue;
            }
            let pn = plain_name(&p);
            let stem = pn.strip_suffix(".jsonl").unwrap_or(&pn);
            let base = !stem.contains('_');
            let res = with_transcript_reader(Path::new(&p), |reader, _| {
                let mut br = BufReader::with_capacity(65536, reader);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    let n = br.read_until(b'\n', &mut line)?;
                    if n == 0 {
                        break;
                    }
                    let trimmed = trim_ascii_space(&line);
                    if trimmed.is_empty() {
                        continue;
                    }
                    if !h.turns.is_empty()
                        && !trimmed
                            .windows(b"\"turn_context\"".len())
                            .any(|w| w == b"\"turn_context\"")
                    {
                        continue;
                    }
                    let ev = decode_bytes(trimmed)?;
                    let ev_type = str_at(&ev, &["type"]);
                    let payload = field(&ev, "payload").cloned().unwrap_or(Value::Null);
                    if ev_type == "turn_context" {
                        let tid = str_at(&payload, &["turn_id"]);
                        if !tid.is_empty() {
                            h.turns.insert(tid);
                            h.legacy.clear();
                        }
                    } else if h.turns.is_empty()
                        && base
                        && ev_type != "session_meta"
                        && !payload.is_null()
                    {
                        h.legacy.push(record_digest(&ev_type, &payload));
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
        let final_hist = if original { Some(h) } else { None };
        self.turns.insert(id.to_string(), final_hist.clone());
        final_hist
    }
}

fn trim_ascii_space(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

pub(crate) fn referenced_fork(p: &Value, ordinal: &str) -> bool {
    let fork = str_at(p, &["forked_from_id"]);
    let owner = str_at(p, &["id", "session_id"]);
    let base = str_at(p, &["history_base.thread_id"]);
    if base != fork {
        let Ok(offset) = str_at(p, &["history_base.end_byte_offset"]).parse::<u64>() else {
            return false;
        };
        if offset == 0 || str_at(p, &["session_id"]) != owner {
            return false;
        }
    }
    let Ok(end) = ordinal.parse::<u64>() else {
        return false;
    };
    end > 0
        && str_at(p, &["history_mode"]) == "paginated"
        && !fork.is_empty()
        && !base.is_empty()
        && base != owner
        && fork != owner
        && ordinal == str_at(p, &["forked_from_ordinal_exclusive"])
        && ordinal == str_at(p, &["history_base.end_ordinal_exclusive"])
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
        let id = str_at(p, &["turn_id"]);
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
        if typ != "turn_context" || id.is_empty() || hist.turns.contains(&id) {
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
