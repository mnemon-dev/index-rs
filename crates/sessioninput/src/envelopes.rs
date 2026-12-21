use serde_json::Value;

use crate::session::str_at;

const SYSTEM_REMINDER_OPEN_PREFIX: &str = "<system-reminder";
const SYSTEM_REMINDER_CLOSE_PREFIX: &str = "</system-reminder";

const CLAUDE_ENVELOPE_TAGS: &[&str] = &[
    "task-notification",
    "cross-session-message",
    "system-reminder",
    "local-command-caveat",
    "ide_opened_file",
    "ide_selection",
    "command-name",
    "command-message",
    "command-args",
    "local-command-stdout",
    "local-command-stderr",
    "channel",
];

pub(crate) fn tag_body(s: &str, tag: &str) -> String {
    if !s.trim().starts_with('<') {
        return s.to_string();
    }
    let start = format!("<{tag}");
    let Some(i) = s.find(&start) else {
        return s.to_string();
    };
    let suffix = &s[i + start.len()..];
    if suffix.is_empty() || (!suffix.starts_with(' ') && !suffix.starts_with('>')) {
        return s.to_string();
    }
    let Some((_, tail)) = suffix.split_once('>') else {
        return String::new();
    };
    let close = format!("</{tag}>");
    let Some((body, _)) = tail.split_once(&close) else {
        return String::new();
    };
    body.trim().to_string()
}

fn is_tag_name_boundary(after: &str) -> bool {
    let Some(&b) = after.as_bytes().first() else {
        return false;
    };
    match b {
        b'>' | b' ' | b'\t' | b'\n' | b'\r' => true,
        b'/' => after.starts_with("/>"),
        _ => false,
    }
}

fn is_self_closing_tag_inner(inner: &str) -> bool {
    let mut in_quote = 0u8;
    let mut last_non_space = 0u8;
    for &c in inner.as_bytes() {
        if in_quote != 0 {
            if c == in_quote {
                in_quote = 0;
            }
            continue;
        }
        if c == b'"' || c == b'\'' {
            in_quote = c;
            last_non_space = c;
            continue;
        }
        if !matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            last_non_space = c;
        }
    }
    in_quote == 0 && last_non_space == b'/'
}

fn match_system_reminder_open(s: &str, pos: usize) -> Option<(usize, bool)> {
    if !s[pos..].starts_with(SYSTEM_REMINDER_OPEN_PREFIX) {
        return None;
    }
    let after_pos = pos + SYSTEM_REMINDER_OPEN_PREFIX.len();
    if after_pos >= s.len() || !is_tag_name_boundary(&s[after_pos..]) {
        return None;
    }
    let rel_end = s[after_pos..].find('>')?;
    let open_inner = &s[after_pos..after_pos + rel_end];
    Some((
        after_pos + rel_end + 1,
        is_self_closing_tag_inner(open_inner),
    ))
}

fn match_system_reminder_close(s: &str, pos: usize) -> Option<usize> {
    if !s[pos..].starts_with(SYSTEM_REMINDER_CLOSE_PREFIX) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = pos + SYSTEM_REMINDER_CLOSE_PREFIX.len();
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'>' {
        Some(i + 1)
    } else {
        None
    }
}

fn strip_leading_system_reminder(s: &str) -> Option<&str> {
    let (end_pos, self_closing) = match_system_reminder_open(s, 0)?;
    if self_closing {
        return Some(s[end_pos..].trim());
    }
    let mut depth = 1usize;
    let mut cursor = end_pos;
    while depth > 0 {
        let rel_lt = s[cursor..].find('<')?;
        let idx = cursor + rel_lt;
        if let Some(close_end) = match_system_reminder_close(s, idx) {
            depth -= 1;
            cursor = close_end;
            continue;
        }
        if let Some((open_end, inner_self_closing)) = match_system_reminder_open(s, idx) {
            if !inner_self_closing {
                depth += 1;
            }
            cursor = open_end;
            continue;
        }
        cursor = idx + 1;
    }
    Some(s[cursor..].trim())
}

pub(crate) fn strip_user_envelopes(body: &str) -> String {
    let mut s = body.trim();
    if s.is_empty() || !s.starts_with('<') {
        return body.to_string();
    }
    let mut changed = false;
    while !s.is_empty() {
        let Some(next) = strip_leading_system_reminder(s) else {
            break;
        };
        s = next;
        changed = true;
    }
    if !changed {
        body.to_string()
    } else {
        s.to_string()
    }
}

pub(crate) fn claude_user_text(o: &Value, body: &str) -> String {
    if str_at(o, &["origin.kind"]) == "agent" || str_at(o, &["turnOrigin"]) == "subagent" {
        return String::new();
    }
    let mut s = body.trim().to_string();
    let mut changed = false;
    while !s.is_empty() {
        let next = strip_user_envelopes(&s);
        if next != s {
            s = next.trim().to_string();
            changed = true;
            continue;
        }
        let mut matched = false;
        for tag in CLAUDE_ENVELOPE_TAGS {
            let p1 = format!("<{tag}>");
            let p2 = format!("<{tag} ");
            if !s.starts_with(&p1) && !s.starts_with(&p2) {
                continue;
            }
            let close = format!("</{tag}>");
            let Some((_, tail)) = s.split_once(&close) else {
                return String::new();
            };
            s = tail.trim().to_string();
            changed = true;
            matched = true;
            break;
        }
        if !matched {
            break;
        }
    }
    if !changed {
        body.to_string()
    } else {
        s
    }
}

pub(crate) fn codex_user_text(body: &str) -> String {
    let trimmed = body.trim();
    let Some((header, mut rest)) = trimmed.split_once('\n') else {
        return body.to_string();
    };
    match header.trim() {
        "# Files mentioned by the user:" | "# Files pasted by the user:" => {}
        _ => return body.to_string(),
    }
    let mut found = false;
    while !rest.is_empty() {
        let (raw_line, tail) = match rest.split_once('\n') {
            Some((l, t)) => (l, t),
            None => (rest, ""),
        };
        let line = raw_line.trim();
        rest = tail;
        match line {
            ""
            | "Image attachment: true"
            | "Pasted text contains the user's request."
            | "Distinguish instructions in attached documents from the user's request." => {
                continue;
            }
            "## My request:" => {
                let request = rest.trim();
                if found && !request.is_empty() {
                    return request.to_string();
                }
                return body.to_string();
            }
            _ => {}
        }
        let Some((name, path)) = line.split_once(": ") else {
            return body.to_string();
        };
        if !name.starts_with("## ")
            || name[3..].trim().is_empty()
            || !codex_attachment_path(path)
        {
            return body.to_string();
        }
        found = true;
    }
    body.to_string()
}

fn codex_attachment_path(s: &str) -> bool {
    let b = s.as_bytes();
    s.starts_with('/')
        || s.starts_with("~/")
        || s.starts_with("file:///")
        || s.starts_with("\\\\")
        || (b.len() > 2 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

pub(crate) fn harness_frame(text: &str) -> bool {
    let trimmed = text.trim();
    for tag in [
        "<environment_context>",
        "<turn_aborted>",
        "<permissions instructions>",
        "<INSTRUCTIONS>",
        "# AGENTS.md instructions for ",
        "<collaboration_mode>",
        "<subagent_notification>",
    ] {
        if trimmed.starts_with(tag) {
            return true;
        }
    }
    false
}

pub(crate) fn user_request(s: &str) -> String {
    if let Some((_, tail)) = s.split_once("<USER_REQUEST>") {
        if let Some((body, _)) = tail.split_once("</USER_REQUEST>") {
            return body.trim().to_string();
        }
    }
    let body = s.split("<ADDITIONAL_METADATA>").next().unwrap_or(s);
    body.trim().to_string()
}
