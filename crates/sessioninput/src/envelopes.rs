use std::borrow::Cow;

use serde_json::Value;

use crate::session::str_cow;

const SYSTEM_REMINDER_OPEN_PREFIX: &str = "<system-reminder";
const SYSTEM_REMINDER_CLOSE_PREFIX: &str = "</system-reminder";

const CLAUDE_ENVELOPE_SPECS: &[(&str, &str)] = &[
    ("task-notification", "</task-notification>"),
    ("cross-session-message", "</cross-session-message>"),
    ("system-reminder", "</system-reminder>"),
    ("local-command-caveat", "</local-command-caveat>"),
    ("ide_opened_file", "</ide_opened_file>"),
    ("ide_selection", "</ide_selection>"),
    ("command-name", "</command-name>"),
    ("command-message", "</command-message>"),
    ("command-args", "</command-args>"),
    ("local-command-stdout", "</local-command-stdout>"),
    ("local-command-stderr", "</local-command-stderr>"),
    ("channel", "</channel>"),
];

#[inline]
pub(crate) fn trim_start_fast(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
            i += 1;
            continue;
        }
        if b < 0x80 {
            return &s[i..];
        }
        return s[i..].trim_start();
    }
    ""
}

pub(crate) fn tag_body<'a>(s: &'a str, tag: &str) -> Cow<'a, str> {
    let lead = trim_start_fast(s);
    if !lead.starts_with('<') {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut search_pos = 0usize;
    let found_idx = loop {
        let Some(rel_lt) = s[search_pos..].find('<') else {
            return Cow::Borrowed(s);
        };
        let lt = search_pos + rel_lt;
        if lt + 1 + tag_bytes.len() <= bytes.len()
            && &bytes[lt + 1..lt + 1 + tag_bytes.len()] == tag_bytes
        {
            break lt;
        }
        search_pos = lt + 1;
    };
    let suffix = &s[found_idx + 1 + tag_bytes.len()..];
    if suffix.is_empty() || (!suffix.starts_with(' ') && !suffix.starts_with('>')) {
        return Cow::Borrowed(s);
    }
    let Some((_, tail)) = suffix.split_once('>') else {
        return Cow::Borrowed("");
    };
    // Find "</tag>" without heap allocation when possible
    let mut close_search = 0usize;
    let tail_bytes = tail.as_bytes();
    while let Some(rel_lt) = tail[close_search..].find("</") {
        let pos = close_search + rel_lt;
        let after = pos + 2 + tag_bytes.len();
        if after < tail_bytes.len()
            && &tail_bytes[pos + 2..after] == tag_bytes
            && tail_bytes[after] == b'>'
        {
            return Cow::Borrowed(tail[..pos].trim());
        }
        close_search = pos + 2;
    }
    Cow::Borrowed("")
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

pub(crate) fn strip_user_envelopes_cow(body: &str) -> Cow<'_, str> {
    let lead = trim_start_fast(body);
    if !lead.starts_with(SYSTEM_REMINDER_OPEN_PREFIX) {
        return Cow::Borrowed(body);
    }
    let mut s = lead.trim_end();
    let mut changed = false;
    while !s.is_empty() {
        let Some(next) = strip_leading_system_reminder(s) else {
            break;
        };
        s = next;
        changed = true;
    }
    if !changed {
        Cow::Borrowed(body)
    } else {
        Cow::Borrowed(s)
    }
}

#[cfg(test)]
pub(crate) fn strip_user_envelopes(body: &str) -> String {
    strip_user_envelopes_cow(body).into_owned()
}

pub(crate) fn claude_user_text_cow<'a>(o: &Value, body: &'a str) -> Cow<'a, str> {
    if str_cow(o, &["origin.kind"]).as_ref() == "agent"
        || str_cow(o, &["turnOrigin"]).as_ref() == "subagent"
    {
        return Cow::Borrowed("");
    }
    let lead = trim_start_fast(body);
    if !lead.starts_with('<') {
        return Cow::Borrowed(body);
    }
    let mut s = lead.trim_end();
    let mut changed = false;
    while s.starts_with('<') {
        if let Some(next) = strip_leading_system_reminder(s) {
            s = next;
            changed = true;
            continue;
        }
        let s_bytes = s.as_bytes();
        let mut matched = false;
        for &(tag, close) in CLAUDE_ENVELOPE_SPECS {
            let tb = tag.as_bytes();
            if s_bytes.len() > tb.len() + 1
                && &s_bytes[1..1 + tb.len()] == tb
                && (s_bytes[1 + tb.len()] == b'>' || s_bytes[1 + tb.len()] == b' ')
            {
                let Some((_, tail)) = s.split_once(close) else {
                    return Cow::Borrowed("");
                };
        s = tail.trim();
        changed = true;
        matched = true;
        break;
            }
        }
        if !matched {
            break;
        }
    }
    if !changed {
        Cow::Borrowed(body)
    } else {
        Cow::Borrowed(s)
    }
}

pub(crate) fn codex_user_text_cow(body: &str) -> Cow<'_, str> {
    let lead = trim_start_fast(body);
    if !lead.starts_with("# Files ") {
        return Cow::Borrowed(body);
    }
    let trimmed = lead.trim_end();
    let Some((header, mut rest)) = trimmed.split_once('\n') else {
        return Cow::Borrowed(body);
    };
    match header.trim() {
        "# Files mentioned by the user:" | "# Files pasted by the user:" => {}
        _ => return Cow::Borrowed(body),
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
                    return Cow::Borrowed(request);
                }
                return Cow::Borrowed(body);
            }
            _ => {}
        }
        let Some((name, path)) = line.split_once(": ") else {
            return Cow::Borrowed(body);
        };
        if !name.starts_with("## ")
            || name[3..].trim().is_empty()
            || !codex_attachment_path(path)
        {
            return Cow::Borrowed(body);
        }
        found = true;
    }
    Cow::Borrowed(body)
}

#[cfg(test)]
pub(crate) fn codex_user_text(body: &str) -> String {
    codex_user_text_cow(body).into_owned()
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
    let lead = trim_start_fast(text);
    match lead.as_bytes().first().copied() {
        Some(b'<') => {
            for tag in [
                "<environment_context>",
                "<turn_aborted>",
                "<permissions instructions>",
                "<INSTRUCTIONS>",
                "<collaboration_mode>",
                "<subagent_notification>",
            ] {
                if lead.starts_with(tag) {
                    return true;
                }
            }
            false
        }
        Some(b'#') => lead.starts_with("# AGENTS.md instructions for "),
        _ => false,
    }
}

pub(crate) fn user_request_cow(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().contains(&b'<') {
        return Cow::Borrowed(s.trim());
    }
    if let Some((_, tail)) = s.split_once("<USER_REQUEST>") {
        if let Some((body, _)) = tail.split_once("</USER_REQUEST>") {
            return Cow::Borrowed(body.trim());
        }
    }
    let body = s.split("<ADDITIONAL_METADATA>").next().unwrap_or(s);
    Cow::Borrowed(body.trim())
}
