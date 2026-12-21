use serde_json::Value;

use crate::formats::{go_ext, plain_name, valid_cline_id};
use crate::session::{digest, str_at, Transcript};

pub(crate) fn claw_scope(path: &str) -> String {
    let dir = fileidentity::dir_native(path);
    if fileidentity::base_native(&dir) == "sessions" {
        return fileidentity::base_native(&fileidentity::dir_native(&dir));
    }
    let base = fileidentity::base_native(path);
    if base == "openclaw-agent.sqlite" || base == "qclaw-agent.sqlite" {
        return fileidentity::base_native(&dir);
    }
    String::new()
}

pub(crate) fn claw_id(path: &str, native: &str) -> String {
    let scope = claw_scope(path);
    if !scope.is_empty() {
        format!("{scope}:{native}")
    } else {
        native.to_string()
    }
}

pub(crate) fn folder_at(path: &str, level: usize) -> String {
    let mut cur = path.to_string();
    for _ in 0..level {
        cur = fileidentity::dir_native(&cur);
    }
    fileidentity::base_native(&cur)
}

pub(crate) fn native_line_id(format_id: &str, path: &str, root: &str) -> String {
    let name = plain_name(path);
    let ext = go_ext(&name);
    let stem = if !ext.is_empty() {
        name.strip_suffix(ext).unwrap_or(&name)
    } else {
        name.as_str()
    };
    match format_id {
        "claude" | "openclaude" | "cursor" | "reasonix" => stem.to_string(),
        "hermes" => stem.strip_prefix("session_").unwrap_or(stem).to_string(),
        "iflow" => stem.strip_prefix("session-").unwrap_or(stem).to_string(),
        "tau" => {
            if stem == "default" {
                let eff_root = if !root.is_empty() {
                    root.to_string()
                } else {
                    fileidentity::dir_native(&fileidentity::dir_native(path))
                };
                let f1 = folder_at(path, 1);
                format!(
                    "default-{}-{}",
                    hex::encode(f1.as_bytes()),
                    digest(&fileidentity::clean_native(&eff_root))
                )
            } else {
                stem.to_string()
            }
        }
        "fx" | "gptme" | "grok" | "junie" => folder_at(path, 1),
        "kimi" | "kimi-work" => {
            if folder_at(path, 2) == "agents" {
                format!(
                    "{}:{}:{}",
                    folder_at(path, 4),
                    folder_at(path, 1),
                    folder_at(path, 3)
                )
            } else {
                format!("{}:{}", folder_at(path, 2), folder_at(path, 1))
            }
        }
        "poolside" => stem.strip_prefix("trajectory-").unwrap_or(stem).to_string(),
        _ => String::new(),
    }
}

pub(crate) fn grok_summary_parent(t: &mut Transcript, meta: &Value) {
    let parent = str_at(meta, &["parent_session_id"]);
    match str_at(
        meta,
        &[
            "session_kind",
            "producer_session_kind",
            "info.producerSessionKind",
        ],
    )
    .as_str()
    {
        "subagent" | "subagent_resume" => {}
        "subagent_fork" => t.link(&parent, "subagent"),
        _ => t.link(&parent, "fork"),
    }
}

pub(crate) fn cline_identity(
    owner: &str,
    stem: &str,
    data: &Value,
) -> anyhow::Result<(String, String)> {
    let Some((mut agent, nonce)) = stem.split_once("__") else {
        return Ok((stem.to_string(), String::new()));
    };
    if stem == owner {
        return Ok((stem.to_string(), String::new()));
    }
    let origin_sub = str_at(data, &["origin.subagent"]);
    if !origin_sub.is_empty() {
        agent = origin_sub.as_str();
    }
    if !valid_cline_id(owner)
        || !valid_cline_id(stem)
        || !valid_cline_id(agent)
        || agent.contains("__")
        || nonce.is_empty()
        || stem.ends_with("__")
    {
        anyhow::bail!("invalid Cline teammate identity");
    }
    let prefix = format!("{owner}__teamtask__");
    let mut id = format!("{prefix}{stem}");
    let candidate = str_at(data, &["sessionId", "origin.sessionId"]);
    if valid_cline_id(&candidate) {
        if let Some(rest) = candidate.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.starts_with('.') {
                id = candidate;
            }
        }
    }
    let mut parent = str_at(data, &["origin.parentThreadId"]);
    if parent.is_empty() {
        parent = owner.to_string();
    }
    Ok((id, parent))
}
