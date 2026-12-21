use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use crate::formats::{claw_format, plain_name, Format};
use crate::Diagnostic;

pub(crate) fn dsh_version(path: &str) -> Option<i32> {
    let name = plain_name(path);
    if name == "session.jsonl" {
        return Some(0);
    }
    let rest = name.strip_prefix("session.v")?;
    let num = rest.strip_suffix(".jsonl")?;
    if num.is_empty() || num.starts_with('0') {
        return None;
    }
    match num.parse::<i32>() {
        Ok(v) if v > 0 => Some(v),
        _ => None,
    }
}

pub(crate) fn input_rank(f: &Format, p: &str) -> i32 {
    if claw_format(&f.id) && plain_name(p).ends_with(".jsonl") {
        1
    } else {
        0
    }
}

pub(crate) fn select_dsh_generations(
    format_id: &str,
    input_paths: &[String],
    selected: &HashSet<String>,
    auxiliary: &mut HashSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if format_id != "deepseek-harness" {
        return;
    }
    let mut highest: HashMap<String, i32> = HashMap::new();
    for path in input_paths {
        if let Some(v) = dsh_version(path) {
            let dir = Path::new(path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            if v <= 4 {
                let entry = highest.entry(dir).or_insert(0);
                if v > *entry {
                    *entry = v;
                }
            }
        }
    }
    for path in input_paths {
        let Some(v) = dsh_version(path) else {
            continue;
        };
        if v > 4 {
            auxiliary.insert(path.clone());
            diagnostics.push(Diagnostic {
                path: path.clone(),
                line: 0,
                reason: "unsupported DSH storage generation".to_string(),
            });
            continue;
        }
        let dir_path = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
        let dir = dir_path.to_string_lossy().into_owned();
        if v < *highest.get(&dir).unwrap_or(&0) {
            auxiliary.insert(path.clone());
            continue;
        }
        let stem = plain_name(path);
        let base = dir_path.join(stem).to_string_lossy().into_owned();
        let mut copies = 0usize;
        for suffix in ["", ".zst", ".zstd"] {
            if selected.contains(&format!("{base}{suffix}")) {
                copies += 1;
            }
        }
        if copies > 1 {
            auxiliary.insert(path.clone());
            diagnostics.push(Diagnostic {
                path: path.clone(),
                line: 0,
                reason: "conflicting encodings of the same DSH generation; select one verified file"
                    .to_string(),
            });
        }
    }
}

pub(crate) fn is_known_dsh_event(typ: &str) -> bool {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        HashSet::from([
            "agent-preset/selected",
            "agent/inbox/spliced",
            "approval/asked",
            "approval/decided",
            "approval/policy",
            "assistant/attempt",
            "assistant/chunk",
            "assistant/message",
            "command/done",
            "command/run",
            "compaction/end",
            "compaction/prune",
            "compaction/start",
            "compaction/summary",
            "deliverables/presented",
            "developer/message",
            "feedback/message-delete",
            "feedback/message-put",
            "feedback/record",
            "goal/change",
            "hook/invoked",
            "hook/result",
            "image/offload",
            "job/registered",
            "job/settled",
            "llm/retry",
            "llm/retry-started",
            "model/selection",
            "permission/preset",
            "plan/mode",
            "request/context",
            "request/header",
            "sandbox/mode",
            "schedule/change",
            "session-log-deepseek/delivery-accepted",
            "session/end-seed",
            "session/title",
            "session/title-llm-request",
            "step/end",
            "step/start",
            "subagent/catalog",
            "subagent/descriptor",
            "subagent/model-selection-policy",
            "surface/change",
            "system/message",
            "team/member",
            "team/message/delivered",
            "team/message/queued",
            "team/task",
            "todo/write",
            "tool-workflow/agent-end",
            "tool-workflow/agent-start",
            "tool-workflow/run-end",
            "tool-workflow/run-start",
            "tool/call",
            "tool/code-dispatch",
            "tool/code-dispatch-start",
            "tool/ptc-dispatch",
            "tool/ptc-dispatch-start",
            "tool/result",
            "turn/end",
            "turn/start",
            "user/message",
            "web/deepseek-search-llm-request",
            "working-directory/change",
            "workspace/changes",
        ])
    })
    .contains(typ)
}
