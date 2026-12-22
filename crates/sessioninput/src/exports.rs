use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;

use chrono::{FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde_json::Value;

use crate::envelopes::tag_body;
use crate::formats::posix_base;
use crate::html_entities::{lookup_entity1, lookup_entity2, LONGEST_ENTITY_WITHOUT_SEMICOLON};
use crate::native_paths::native_line_id;
use crate::read_engine::{bounded_read, decode_bytes, Scan, MAX_SNAPSHOT_BYTES};
use crate::session::{
    bool_at, digest, event_time, field, hidden, list, list_opt, role_of, sha256_text, stamp,
    str_cow, string_value_cow, visible_cow,
};

/// Matches Go's `filepath.IsLocal(filepath.FromSlash(name))` 1:1.
pub(crate) fn is_local_zip_path(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    #[cfg(not(windows))]
    {
        if name.starts_with('/') {
            return false;
        }
        let has_dots = name.split('/').any(|part| part == "." || part == "..");
        let cleaned = if has_dots {
            fileidentity::clean_posix(name)
        } else {
            name.to_string()
        };
        cleaned != ".." && !cleaned.starts_with("../")
    }
    #[cfg(windows)]
    {
        if name.starts_with('/') || name.starts_with('\\') {
            return false;
        }
        let bytes = name.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
        let norm = name.replace('/', "\\");
        let mut has_dots = false;
        for part in norm.split('\\') {
            if part == "." || part == ".." {
                has_dots = true;
            }
            let stem = part.split(['.', ':']).next().unwrap_or(part);
            if is_windows_reserved_name(stem) {
                return false;
            }
        }
        let cleaned = if has_dots {
            fileidentity::clean_windows(&norm)
        } else {
            norm
        };
        cleaned != ".." && !cleaned.starts_with("..\\")
    }
}

#[cfg(windows)]
fn is_windows_reserved_name(stem: &str) -> bool {
    let up = stem.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

impl Scan {
    pub(crate) fn archive(&mut self) -> anyhow::Result<()> {
        let f = File::open(&self.path)?;
        let mut z = zip::ZipArchive::new(f)?;
        let mut used = 0usize;
        let mut total_size = 0u64;
        let res = (|| -> anyhow::Result<()> {
            for i in 0..z.len() {
                let mut entry = z.by_index(i)?;
                let entry_name = entry.name().to_string();
                let name = posix_base(&entry_name).to_string();
                let lower = name.to_ascii_lowercase();
                let json_match = lower.ends_with(".json")
                    && (lower == "conversations.json"
                        || lower.starts_with("conversations-")
                        || (self.format.id == "grok-web" && lower.contains("responses")));
                let html_match = self.format.id == "gemini-apps"
                    && lower.ends_with(".html")
                    && entry_name.to_ascii_lowercase().contains("gemini");
                if !json_match && !html_match {
                    continue;
                }
                if !entry.is_file() || entry.is_symlink() || !is_local_zip_path(&entry_name) {
                    continue;
                }
                let uncomp = entry.size();
                if uncomp > MAX_SNAPSHOT_BYTES as u64 || total_size + uncomp > (2u64 << 30) {
                    anyhow::bail!("oversize conversation export");
                }
                total_size += uncomp;
                let b = bounded_read(&mut entry, MAX_SNAPSHOT_BYTES)?;
                drop(entry);
                self.member = entry_name;
                let step_res = if html_match {
                    self.takeout(&b)
                } else {
                    decode_bytes(&b).and_then(|v| self.export(&v))
                };
                if let Err(e) = step_res {
                    anyhow::bail!("{}: {}", name, e);
                }
                used += 1;
            }
            if used == 0 {
                anyhow::bail!("archive has no matching conversation export");
            }
            Ok(())
        })();
        self.member.clear();
        res
    }

    pub(crate) fn export(&mut self, v: &Value) -> anyhow::Result<()> {
        if let Some(rows) = v.as_array() {
            for conv in rows {
                self.export(conv)?;
            }
            return Ok(());
        }
        let sid = str_cow(
            v,
            &["uuid", "conversation_id", "conversationId", "id"],
        );
        let t_idx = self.stream_idx(&sid);
        match self.format.id.as_str() {
            "chatgpt" => {
                let Some(nodes) = field(v, "mapping").and_then(|x| x.as_object()) else {
                    anyhow::bail!("missing ChatGPT message mapping");
                };
                let leaf = str_cow(v, &["current_node"]);
                if leaf.is_empty() {
                    anyhow::bail!("ChatGPT export has no selected node");
                }
                let chain = ancestors_from_map(nodes, &leaf, "parent", false)?;
                let t = self.tr_mut(t_idx);
                for other in nodes.values() {
                    let m = field(other, "message").unwrap_or(&Value::Null);
                    t.retract(&str_cow(m, &["id"]), role_of(&str_cow(m, &["author.role"])));
                }
                for node in chain {
                    let Some(m) = field(node, "message") else {
                        continue;
                    };
                    if !m.is_object() || hidden(m) {
                        continue;
                    }
                    let recip = str_cow(m, &["recipient"]);
                    if !recip.is_empty() && recip.as_ref() != "all" {
                        continue;
                    }
                    let ch = str_cow(m, &["channel"]);
                    if !ch.is_empty() && ch.as_ref() != "final" {
                        continue;
                    }
                    let status = str_cow(m, &["status"]);
                    if !status.is_empty() && status.as_ref() != "finished_successfully" {
                        continue;
                    }
                    let kind = str_cow(m, &["content.content_type"]);
                    if kind.as_ref() != "text" && kind.as_ref() != "multimodal_text" {
                        continue;
                    }
                    let role = role_of(&str_cow(m, &["author.role"]));
                    t.say_phase_cow(
                        &str_cow(m, &["id"]),
                        role,
                        visible_cow(field(m, "content.parts")),
                        &event_time(m),
                        crate::session::ReplyPhase::Unmarked,
                    );
                    t.commit();
                }
            }
            "claude-ai" => {
                let Some(rows) = field(v, "chat_messages").and_then(list) else {
                    anyhow::bail!("missing Claude.ai chat_messages");
                };
                let mut idx_map: HashMap<Cow<'_, str>, &Value> = HashMap::with_capacity(rows.len());
                for x in rows {
                    idx_map.insert(str_cow(x, &["uuid"]), x);
                }
                let leaf = str_cow(v, &["current_leaf_message_uuid"]);
                let ordered: Vec<&Value> = if !leaf.is_empty() {
                    {
                        let t = self.tr_mut(t_idx);
                        for other in rows {
                            t.retract(
                                &str_cow(other, &["uuid"]),
                                role_of(&str_cow(other, &["sender"])),
                            );
                        }
                    }
                    ancestors_from_ref_map(&idx_map, &leaf, "parent_message_uuid", false)?
                } else {
                    rows.iter().collect()
                };
                let t = self.tr_mut(t_idx);
                for m in ordered {
                    if hidden(m) {
                        continue;
                    }
                    let content_field = field(m, "content");
                    let body = if list_opt(content_field).is_empty() {
                        str_cow(m, &["text"])
                    } else {
                        visible_cow(content_field)
                    };
                    t.say_phase_cow(
                        &str_cow(m, &["uuid"]),
                        role_of(&str_cow(m, &["sender"])),
                        body,
                        &event_time(m),
                        crate::session::ReplyPhase::Unmarked,
                    );
                    t.commit();
                }
            }
            "grok-web" => {
                let rows = field(v, "responses")
                    .and_then(list)
                    .or_else(|| field(v, "responses.responses").and_then(list));
                let Some(rows) = rows else {
                    anyhow::bail!("missing Grok responses");
                };
                let mut idx_map: HashMap<Cow<'_, str>, &Value> = HashMap::with_capacity(rows.len());
                let mut leaf: Cow<'_, str> = Cow::Borrowed("");
                let mut latest: Cow<'_, str> = Cow::Borrowed("");
                {
                    let t = self.tr_mut(t_idx);
                    for item in rows {
                        let id = str_cow(item, &["responseId"]);
                        t.retract(&id, role_of(&str_cow(item, &["sender"])));
                        let ct = str_cow(item, &["createTime"]);
                        if !bool_at(item, "partial")
                            && !str_cow(item, &["message"]).is_empty()
                            && ct >= latest
                        {
                            latest = ct;
                            leaf = id.clone();
                        }
                        idx_map.insert(id, item);
                    }
                }
                let chain = ancestors_from_ref_map(&idx_map, &leaf, "parentResponseId", true)?;
                let t = self.tr_mut(t_idx);
                for m in chain {
                    if !bool_at(m, "partial") {
                        t.say_phase_cow(
                            &str_cow(m, &["responseId"]),
                            role_of(&str_cow(m, &["sender"])),
                            str_cow(m, &["message"]),
                            &stamp(field(m, "createTime")),
                            crate::session::ReplyPhase::Unmarked,
                        );
                        t.commit();
                    }
                }
            }
            "gemini-apps" => {
                let Some(pages) = field(v, "turns").and_then(list) else {
                    anyhow::bail!("expected a Gemini Apps conversation or Takeout HTML");
                };
                let mut turns: Vec<&Value> = Vec::new();
                for p in pages {
                    for item in list_opt(Some(p)) {
                        turns.push(item);
                    }
                }
                turns.reverse();
                let t = self.tr_mut(t_idx);
                for item in turns {
                    let id = string_value_cow(arr_idx(arr_idx(Some(item), 0), 1));
                    let prompt = string_value_cow(arr_idx(arr_idx(arr_idx(Some(item), 2), 0), 0));
                    let replies = arr_idx(Some(item), 3);
                    let sel = string_value_cow(arr_idx(replies, 3));
                    let choices = list_opt(arr_idx(replies, 0));
                    t.say(&id, "user", &prompt, "");
                    for (i, c) in choices.iter().enumerate() {
                        if string_value_cow(arr_idx(Some(c), 0)) == sel || (sel.is_empty() && i == 0) {
                            t.say_phase_cow(
                                &id,
                                "assistant",
                                visible_cow(arr_idx(Some(c), 1)),
                                "",
                                crate::session::ReplyPhase::Unmarked,
                            );
                            break;
                        }
                    }
                    t.commit();
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn text_file(&mut self, ext: &str, b: &[u8]) -> anyhow::Result<()> {
        if self.format.id == "gemini-apps" && ext == ".html" {
            return self.takeout(b);
        }
        if self.format.id != "aider" && self.format.id != "cursor" {
            anyhow::bail!("unrecognized text transcript");
        }
        let is_aider = self.format.id == "aider";
        let is_cursor = self.format.id == "cursor";
        let mut t_idx: Option<usize> = None;
        let mut role = String::new();
        let mut lines_buf: Vec<String> = Vec::new();

        let flush = |s: &mut Scan,
                     t_idx: Option<usize>,
                     role: &str,
                     lines_buf: &mut Vec<String>| {
            if let Some(idx) = t_idx {
                if !role.is_empty() {
                    let mut body = lines_buf.join("\n").trim().to_string();
                    if is_cursor && role == "user" {
                        body = tag_body(&body, "user_query").into_owned();
                    }
                    s.tr_mut(idx).public("", role, &body, "", true);
                }
            }
            lines_buf.clear();
        };

        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut fence = false;
        let raw_utf8 = String::from_utf8_lossy(b);
        let text: Cow<'_, str> = if raw_utf8.contains("\r\n") {
            Cow::Owned(raw_utf8.replace("\r\n", "\n"))
        } else {
            raw_utf8
        };
        for line in text.split('\n') {
            if is_aider {
                if !fence && line.starts_with("# aider chat started at ") {
                    flush(self, t_idx, &role, &mut lines_buf);
                    let ts = line
                        .strip_prefix("# aider chat started at ")
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let cnt = *counts.get(&ts).unwrap_or(&0);
                    let key_bytes = format!("{}\0{ts}\0{cnt}", self.path);
                    let sid = sha256_text(key_bytes.as_bytes());
                    t_idx = Some(self.stream_idx(&sid));
                    counts.insert(ts, cnt + 1);
                    role.clear();
                    continue;
                }
                if !fence && line.starts_with("#### ") {
                    flush(self, t_idx, &role, &mut lines_buf);
                    role = "user".to_string();
                    lines_buf = vec![line.strip_prefix("#### ").unwrap_or("").to_string()];
                    continue;
                }
                if !fence && line.starts_with("> ") {
                    continue;
                }
                if role == "user" && !line.trim().is_empty() {
                    flush(self, t_idx, &role, &mut lines_buf);
                    role = "assistant".to_string();
                }
            } else {
                if t_idx.is_none() {
                    let nid = native_line_id(&self.format.id, &self.path, &self.root);
                    t_idx = Some(self.stream_idx(&nid));
                }
                let trimmed = line.trim();
                if !fence && (trimmed == "user:" || trimmed == "assistant:") {
                    flush(self, t_idx, &role, &mut lines_buf);
                    role = trimmed.trim_end_matches(':').to_string();
                    continue;
                }
                if !fence
                    && (line.starts_with("[Tool call]")
                        || line.starts_with("[Tool result]")
                        || line.starts_with("[Thinking]"))
                {
                    flush(self, t_idx, &role, &mut lines_buf);
                    role.clear();
                    continue;
                }
            }
            if line.trim().starts_with("```") {
                fence = !fence;
            }
            lines_buf.push(line.to_string());
        }
        flush(self, t_idx, &role, &mut lines_buf);
        Ok(())
    }

    pub(crate) fn takeout(&mut self, b: &[u8]) -> anyhow::Result<()> {
        let html_text = String::from_utf8_lossy(b);
        let doc = parse_html_doc(&html_text);
        let mut count = 0usize;
        self.walk_takeout_node(&doc, &mut count)?;
        if count == 0 {
            anyhow::bail!("no Gemini Apps Prompted activities");
        }
        Ok(())
    }

    fn walk_takeout_node(&mut self, n: &HtmlNode, count: &mut usize) -> anyhow::Result<()> {
        if !n.has_class("outer-cell") {
            if let HtmlNode::Element { children, .. } = n {
                for c in children {
                    self.walk_takeout_node(c, count)?;
                }
            }
            return Ok(());
        }
        let (Some(h), Some(body)) = (n.find_class("header-cell"), n.find_class("content-cell"))
        else {
            return Ok(());
        };
        let header = element_text(h);
        let mut lines = element_text(body);
        if !header.iter().any(|s| s == "Gemini Apps") || lines.is_empty() {
            return Ok(());
        }
        let prompt: String;
        let mut reply = String::new();
        let mut at = String::new();
        let mut clock = String::new();

        if header.iter().any(|s| s == "Prompted") {
            prompt = lines[0].clone();
            for line in &header {
                if let Some(value) = takeout_stamp(line) {
                    at = value;
                    clock = line.clone();
                    break;
                }
            }
        } else {
            let first_word = lines[0].split_whitespace().next().unwrap_or("");
            if first_word != "Prompted" {
                return Ok(());
            }
            lines[0] = lines[0]
                .trim()
                .strip_prefix("Prompted")
                .unwrap_or(&lines[0])
                .trim()
                .to_string();
            let mut cut: Option<usize> = None;
            for (i, line) in lines.iter().enumerate() {
                if let Some(value) = takeout_stamp(line) {
                    if cut.is_some() {
                        anyhow::bail!("ambiguous Gemini activity timestamp");
                    }
                    cut = Some(i);
                    at = value;
                    clock = line.clone();
                }
            }
            let Some(cut_idx) = cut else {
                anyhow::bail!("Gemini activity lacks a prompt/reply boundary");
            };
            prompt = lines[..cut_idx].join("\n").trim().to_string();
            reply = lines[cut_idx + 1..].join("\n");
        }
        if prompt.is_empty() {
            anyhow::bail!("Gemini activity lacks a public prompt");
        }
        let sid = format!("activity-{}", digest(&format!("{clock}\0{prompt}")));
        let t_idx = self.stream_idx(&sid);
        let t = self.tr_mut(t_idx);
        t.say("prompt", "user", &prompt, &at);
        t.say("reply", "assistant", &reply, &at);
        t.commit();
        *count += 1;
        Ok(())
    }
}

fn arr_idx(v: Option<&Value>, i: usize) -> Option<&Value> {
    v.and_then(|x| x.as_array()).and_then(|a| a.get(i))
}

fn ancestors_from_map<'a>(
    nodes: &'a serde_json::Map<String, Value>,
    initial_leaf: &'a str,
    parent_key: &str,
    allow_missing_root: bool,
) -> anyhow::Result<Vec<&'a Value>> {
    let mut chain = Vec::new();
    let mut seen: HashSet<Cow<'a, str>> = HashSet::new();
    let mut leaf: Cow<'a, str> = Cow::Borrowed(initial_leaf);
    while !leaf.is_empty()
        && leaf.as_ref() != "00000000-0000-4000-8000-000000000000"
        && leaf.as_ref() != "00000000-0000-0000-0000-000000000000"
    {
        let Some(v) = nodes.get(leaf.as_ref()) else {
            if !seen.insert(leaf) {
                anyhow::bail!("cyclic conversation branch");
            }
            if allow_missing_root && !chain.is_empty() {
                break;
            }
            anyhow::bail!("incomplete selected conversation branch");
        };
        if !seen.insert(leaf) {
            anyhow::bail!("cyclic conversation branch");
        }
        chain.push(v);
        leaf = str_cow(v, &[parent_key]);
    }
    chain.reverse();
    Ok(chain)
}

fn ancestors_from_ref_map<'a>(
    nodes: &HashMap<Cow<'a, str>, &'a Value>,
    initial_leaf: &'a str,
    parent_key: &str,
    allow_missing_root: bool,
) -> anyhow::Result<Vec<&'a Value>> {
    let mut chain = Vec::new();
    let mut seen: HashSet<Cow<'a, str>> = HashSet::new();
    let mut leaf: Cow<'a, str> = Cow::Borrowed(initial_leaf);
    while !leaf.is_empty()
        && leaf.as_ref() != "00000000-0000-4000-8000-000000000000"
        && leaf.as_ref() != "00000000-0000-0000-0000-000000000000"
    {
        if !seen.insert(leaf.clone()) {
            anyhow::bail!("cyclic conversation branch");
        }
        let Some(&v) = nodes.get(leaf.as_ref()) else {
            if allow_missing_root && !chain.is_empty() {
                break;
            }
            anyhow::bail!("incomplete selected conversation branch");
        };
        chain.push(v);
        leaf = str_cow(v, &[parent_key]);
    }
    chain.reverse();
    Ok(chain)
}

/// Parses a Takeout timestamp line like `"Jan 2, 2025, 3:04:05 PM EDT"`.
/// Returns `Some(iso_or_empty)` when the line is a valid Takeout timestamp, `None` otherwise.
fn takeout_stamp(line: &str) -> Option<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.len() < 5 {
        return None;
    }
    let local = parse_takeout_clock(&words[..5])?;
    if words.len() != 6 {
        return if words.len() == 5 {
            Some(String::new())
        } else {
            None
        };
    }
    let zone = words[5];
    let named_offset_hours = match zone {
        "GMT" | "UTC" => Some(0),
        "PST" => Some(-8),
        "PDT" => Some(-7),
        "MST" => Some(-7),
        "MDT" => Some(-6),
        "CST" => Some(-6),
        "CDT" => Some(-5),
        "EST" => Some(-5),
        "EDT" => Some(-4),
        _ => None,
    };
    if let Some(hours) = named_offset_hours {
        let off = FixedOffset::east_opt(hours * 3600)?;
        let dt = off.from_local_datetime(&local).single()?.with_timezone(&Utc);
        return Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    if let Some(rest) = zone.strip_prefix("GMT") {
        if let Some(off_secs) = parse_tz_offset_secs(rest) {
            if let Some(off) = FixedOffset::east_opt(off_secs) {
                if let Some(dt) = off.from_local_datetime(&local).single() {
                    return Some(dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string());
                }
            }
        }
    }
    Some(String::new())
}

fn parse_takeout_clock(w: &[&str]) -> Option<NaiveDateTime> {
    // Format: "Jan" "2," "2006," "3:04:05" "PM"
    let mon = match w[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day_str = w[1].strip_suffix(',')?;
    let day: u32 = day_str.parse().ok()?;
    let year_str = w[2].strip_suffix(',')?;
    let year: i32 = year_str.parse().ok()?;
    let mut hms = w[3].split(':');
    let mut hour: u32 = hms.next()?.parse().ok()?;
    let min: u32 = hms.next()?.parse().ok()?;
    let sec: u32 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || !(1..=12).contains(&hour) {
        return None;
    }
    match w[4] {
        "AM" => {
            if hour == 12 {
                hour = 0;
            }
        }
        "PM" => {
            if hour != 12 {
                hour += 12;
            }
        }
        _ => return None,
    }
    let date = NaiveDate::from_ymd_opt(year, mon, day)?;
    let time = NaiveTime::from_hms_opt(hour, min, sec)?;
    Some(NaiveDateTime::new(date, time))
}

fn parse_tz_offset_secs(s: &str) -> Option<i32> {
    // Expects "-07:00" or "+05:30"
    let b = s.as_bytes();
    if b.len() != 6 || (b[0] != b'+' && b[0] != b'-') || b[3] != b':' {
        return None;
    }
    let sign = if b[0] == b'-' { -1 } else { 1 };
    let hh: i32 = s[1..3].parse().ok()?;
    let mm: i32 = s[4..6].parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 3600 + mm * 60))
}

#[derive(Debug)]
enum HtmlNode {
    Element {
        tag: String,
        classes: Vec<String>,
        children: Vec<HtmlNode>,
    },
    Text(String),
}

impl HtmlNode {
    fn has_class(&self, target: &str) -> bool {
        match self {
            HtmlNode::Element { classes, .. } => classes.iter().any(|c| c == target),
            HtmlNode::Text(_) => false,
        }
    }

    fn find_class<'a>(&'a self, target: &str) -> Option<&'a HtmlNode> {
        if self.has_class(target) {
            return Some(self);
        }
        if let HtmlNode::Element { children, .. } = self {
            for c in children {
                if let Some(hit) = c.find_class(target) {
                    return Some(hit);
                }
            }
        }
        None
    }
}

fn element_text(n: &HtmlNode) -> Vec<String> {
    let mut lines = Vec::new();
    let mut content = String::new();
    let flush = |content: &mut String, lines: &mut Vec<String>| {
        let s = content.trim();
        if !s.is_empty() {
            lines.push(s.to_string());
        }
        content.clear();
    };
    fn walk(
        n: &HtmlNode,
        content: &mut String,
        lines: &mut Vec<String>,
        flush: &dyn Fn(&mut String, &mut Vec<String>),
    ) {
        match n {
            HtmlNode::Text(data) => content.push_str(data),
            HtmlNode::Element { tag, children, .. } => {
                match tag.as_str() {
                    "script" | "style" | "template" | "noscript" => return,
                    "br" | "p" | "h3" | "div" | "li" | "pre" => flush(content, lines),
                    _ => {}
                }
                for c in children {
                    walk(c, content, lines, flush);
                }
                if matches!(tag.as_str(), "p" | "h3" | "div" | "li" | "pre") {
                    flush(content, lines);
                }
            }
        }
    }
    walk(n, &mut content, &mut lines, &flush);
    flush(&mut content, &mut lines);
    lines
}

fn is_void_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_rcdata_html_tag(tag: &str) -> bool {
    matches!(tag, "textarea" | "title")
}

fn is_rawtext_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript"
    )
}

fn is_special_html_element(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "applet"
            | "area"
            | "article"
            | "aside"
            | "base"
            | "basefont"
            | "bgsound"
            | "blockquote"
            | "body"
            | "br"
            | "button"
            | "caption"
            | "center"
            | "col"
            | "colgroup"
            | "dd"
            | "details"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "embed"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "frame"
            | "frameset"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "header"
            | "hgroup"
            | "hr"
            | "html"
            | "iframe"
            | "img"
            | "input"
            | "keygen"
            | "li"
            | "link"
            | "listing"
            | "main"
            | "marquee"
            | "menu"
            | "meta"
            | "nav"
            | "noembed"
            | "noframes"
            | "noscript"
            | "object"
            | "ol"
            | "p"
            | "param"
            | "plaintext"
            | "pre"
            | "script"
            | "section"
            | "select"
            | "source"
            | "style"
            | "summary"
            | "table"
            | "tbody"
            | "td"
            | "template"
            | "textarea"
            | "tfoot"
            | "th"
            | "thead"
            | "title"
            | "tr"
            | "track"
            | "ul"
            | "wbr"
            | "xmp"
    )
}

const HTML_WHITESPACE: &[char] = &[' ', '\t', '\r', '\n', '\x0c'];

const QUIRKY_DOCTYPE_IDS: &[&str] = &[
    "+//silmaril//dtd html pro v0r11 19970101//",
    "-//advasoft ltd//dtd html 3.0 aswedit + extensions//",
    "-//as//dtd html 3.0 aswedit + extensions//",
    "-//ietf//dtd html 2.0 level 1//",
    "-//ietf//dtd html 2.0 level 2//",
    "-//ietf//dtd html 2.0 strict level 1//",
    "-//ietf//dtd html 2.0 strict level 2//",
    "-//ietf//dtd html 2.0 strict//",
    "-//ietf//dtd html 2.0//",
    "-//ietf//dtd html 2.1e//",
    "-//ietf//dtd html 3.0//",
    "-//ietf//dtd html 3.2 final//",
    "-//ietf//dtd html 3.2//",
    "-//ietf//dtd html 3//",
    "-//ietf//dtd html level 0//",
    "-//ietf//dtd html level 1//",
    "-//ietf//dtd html level 2//",
    "-//ietf//dtd html level 3//",
    "-//ietf//dtd html strict level 0//",
    "-//ietf//dtd html strict level 1//",
    "-//ietf//dtd html strict level 2//",
    "-//ietf//dtd html strict level 3//",
    "-//ietf//dtd html strict//",
    "-//ietf//dtd html//",
    "-//metrius//dtd metrius presentational//",
    "-//microsoft//dtd internet explorer 2.0 html strict//",
    "-//microsoft//dtd internet explorer 2.0 html//",
    "-//microsoft//dtd internet explorer 2.0 tables//",
    "-//microsoft//dtd internet explorer 3.0 html strict//",
    "-//microsoft//dtd internet explorer 3.0 html//",
    "-//microsoft//dtd internet explorer 3.0 tables//",
    "-//netscape comm. corp.//dtd html//",
    "-//netscape comm. corp.//dtd strict html//",
    "-//o'reilly and associates//dtd html 2.0//",
    "-//o'reilly and associates//dtd html extended 1.0//",
    "-//o'reilly and associates//dtd html extended relaxed 1.0//",
    "-//softquad software//dtd hotmetal pro 6.0::19990601::extensions to html 4.0//",
    "-//softquad//dtd hotmetal pro 4.0::19971010::extensions to html 4.0//",
    "-//spyglass//dtd html 2.0 extended//",
    "-//sq//dtd html 2.0 hotmetal + extensions//",
    "-//sun microsystems corp.//dtd hotjava html//",
    "-//sun microsystems corp.//dtd hotjava strict html//",
    "-//w3c//dtd html 3 1995-03-24//",
    "-//w3c//dtd html 3.2 draft//",
    "-//w3c//dtd html 3.2 final//",
    "-//w3c//dtd html 3.2//",
    "-//w3c//dtd html 3.2s draft//",
    "-//w3c//dtd html 4.0 frameset//",
    "-//w3c//dtd html 4.0 transitional//",
    "-//w3c//dtd html experimental 19960712//",
    "-//w3c//dtd html experimental 970421//",
    "-//w3c//dtd w3 html//",
    "-//w3o//dtd w3 html 3.0//",
    "-//webtechs//dtd mozilla html 2.0//",
    "-//webtechs//dtd mozilla html//",
];

/// Exact port of `golang.org/x/net/html.parseDoctype` quirks-mode determination.
fn parse_doctype_is_quirks(mut s: &str) -> bool {
    let space = s.find(HTML_WHITESPACE).unwrap_or(s.len());
    let name = &s[..space];
    // Comparison to "html" is case-sensitive in golang.org/x/net/html/doctype.go:26.
    let mut quirks = name != "html";
    s = s[space..].trim_start_matches(HTML_WHITESPACE);
    if s.len() < 6 {
        return quirks || !s.is_empty();
    }
    if !s.is_char_boundary(6) {
        return true;
    }
    let mut key = s[..6].to_ascii_lowercase();
    s = &s[6..];
    let mut attrs: Vec<(String, String)> = Vec::new();
    while key == "public" || key == "system" {
        s = s.trim_start_matches(HTML_WHITESPACE);
        if s.is_empty() {
            break;
        }
        let quote = s.as_bytes()[0];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        let qch = quote as char;
        s = &s[1..];
        let id = if let Some(q) = s.find(qch) {
            let v = &s[..q];
            s = &s[q + 1..];
            v.to_string()
        } else {
            let v = s.to_string();
            s = "";
            v
        };
        attrs.push((key.clone(), id));
        if key == "public" {
            key = "system".to_string();
        } else {
            key.clear();
        }
    }
    if !key.is_empty() || !s.is_empty() {
        quirks = true;
    } else if !attrs.is_empty() {
        if attrs[0].0 == "public" {
            let public = attrs[0].1.to_ascii_lowercase();
            match public.as_str() {
                "-//w3o//dtd w3 html strict 3.0//en//"
                | "-/w3d/dtd html 4.0 transitional/en"
                | "html" => {
                    quirks = true;
                }
                _ => {
                    if QUIRKY_DOCTYPE_IDS.iter().any(|q| public.starts_with(q)) {
                        quirks = true;
                    }
                }
            }
            if attrs.len() == 1
                && (public.starts_with("-//w3c//dtd html 4.01 frameset//")
                    || public.starts_with("-//w3c//dtd html 4.01 transitional//"))
            {
                quirks = true;
            }
        }
        if let Some(last) = attrs.last() {
            if last.0 == "system"
                && last
                    .1
                    .eq_ignore_ascii_case("http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd")
            {
                quirks = true;
            }
        }
    }
    quirks
}

fn convert_html_newlines(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

/// Scans past an HTML5 comment body starting right after `"<!--"` (`golang.org/x/net/html.readComment`).
fn scan_html_comment_end(bytes: &[u8], after_open: usize) -> usize {
    let mut dash_count = 0usize;
    let mut beginning = true;
    let mut i = after_open;
    while i < bytes.len() {
        let c = bytes[i];
        i += 1;
        match c {
            b'-' => {
                dash_count += 1;
                continue;
            }
            b'>' => {
                if dash_count >= 2 || beginning {
                    return i;
                }
            }
            b'!' => {
                if dash_count >= 2 {
                    if i >= bytes.len() {
                        return bytes.len();
                    }
                    let c2 = bytes[i];
                    i += 1;
                    if c2 == b'>' {
                        return i;
                    } else if c2 == b'-' {
                        dash_count = 1;
                        beginning = false;
                        continue;
                    }
                }
            }
            _ => {}
        }
        dash_count = 0;
        beginning = false;
    }
    bytes.len()
}

fn find_raw_end_tag(bytes: &[u8], start: usize, tag_lower: &[u8]) -> (usize, usize) {
    let mut i = start;
    let pat_len = 2 + tag_lower.len();
    while i + pat_len <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let mut matched = true;
            for k in 0..tag_lower.len() {
                if bytes[i + 2 + k].to_ascii_lowercase() != tag_lower[k] {
                    matched = false;
                    break;
                }
            }
            if matched {
                let after = i + pat_len;
                if after < bytes.len()
                    && matches!(
                        bytes[after],
                        b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'/'
                    )
                {
                    let mut close = after;
                    while close < bytes.len() && bytes[close] != b'>' {
                        close += 1;
                    }
                    let next_pos = if close < bytes.len() {
                        close + 1
                    } else {
                        bytes.len()
                    };
                    return (i, next_pos);
                }
            }
        }
        i += 1;
    }
    (bytes.len(), bytes.len())
}

fn parse_html_doc(src: &str) -> HtmlNode {
    struct Frame {
        tag: String,
        classes: Vec<String>,
        children: Vec<HtmlNode>,
        had_child: bool,
    }
    let mut stack = vec![Frame {
        tag: "#document".to_string(),
        classes: Vec::new(),
        children: Vec::new(),
        had_child: false,
    }];
    let mut initial_mode = true;
    let mut quirks = false;

    let pop_frame = |stack: &mut Vec<Frame>| {
        if stack.len() > 1 {
            let f = stack.pop().unwrap();
            let parent = stack.last_mut().unwrap();
            parent.had_child = true;
            parent.children.push(HtmlNode::Element {
                tag: f.tag,
                classes: f.classes,
                children: f.children,
            });
        }
    };

    let bytes = src.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            let next_lt = src[pos..]
                .find('<')
                .map(|i| pos + i)
                .unwrap_or(bytes.len());
            let norm = convert_html_newlines(&src[pos..next_lt]);
            let mut decoded = decode_html_entities(&norm, false);
            pos = next_lt;

            if initial_mode {
                let trimmed = decoded.trim_start_matches(HTML_WHITESPACE);
                if trimmed.is_empty() {
                    continue;
                }
                quirks = true;
                initial_mode = false;
                decoded = trimmed.to_string();
            }

            {
                let top = stack.last_mut().unwrap();
                if !top.had_child && matches!(top.tag.as_str(), "pre" | "listing") {
                    if let Some(rest) = decoded.strip_prefix('\n') {
                        decoded = rest.to_string();
                    }
                }
                if decoded.as_bytes().contains(&0) {
                    decoded = decoded.replace('\0', "");
                }
                if !decoded.is_empty() {
                    top.had_child = true;
                    top.children.push(HtmlNode::Text(decoded));
                }
            }
            continue;
        }

        // Comment <!-- ... -->
        if src[pos..].starts_with("<!--") {
            pos = scan_html_comment_end(bytes, pos + 4);
            if !initial_mode {
                stack.last_mut().unwrap().had_child = true;
            }
            continue;
        }
        // Markup declaration <!DOCTYPE ...> or bogus comment <! ... > or PI <? ... >
        if pos + 1 < bytes.len() && (bytes[pos + 1] == b'!' || bytes[pos + 1] == b'?') {
            if bytes[pos + 1] == b'!'
                && pos + 9 <= bytes.len()
                && src[pos + 2..pos + 9].eq_ignore_ascii_case("DOCTYPE")
            {
                let mut p = pos + 9;
                while p < bytes.len()
                    && matches!(bytes[p], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
                {
                    p += 1;
                }
                let dt_end = src[p..]
                    .find('>')
                    .map(|rel| p + rel)
                    .unwrap_or(bytes.len());
                let raw_dt = &src[p..dt_end];
                pos = if dt_end < bytes.len() {
                    dt_end + 1
                } else {
                    bytes.len()
                };
                if initial_mode {
                    let dt_norm = convert_html_newlines(raw_dt).replace('\0', "\u{FFFD}");
                    let dt_unesc = decode_html_entities(&dt_norm, false);
                    quirks = parse_doctype_is_quirks(&dt_unesc);
                    initial_mode = false;
                }
                continue;
            }
            if !initial_mode {
                stack.last_mut().unwrap().had_child = true;
            }
            if let Some(end) = src[pos + 2..].find('>') {
                pos = pos + 2 + end + 1;
            } else {
                break;
            }
            continue;
        }
        // End tag </tag>
        if pos + 2 < bytes.len() && bytes[pos + 1] == b'/' {
            if bytes[pos + 2] == b'>' {
                // "</>" is treated as an empty comment token in x/net/html/token.go:1112
                pos += 3;
                if !initial_mode {
                    stack.last_mut().unwrap().had_child = true;
                }
                continue;
            }
            if !bytes[pos + 2].is_ascii_alphabetic() {
                // "</..." non-alpha is a bogus comment up to '>' in x/net/html/token.go:1128
                if !initial_mode {
                    stack.last_mut().unwrap().had_child = true;
                }
                if let Some(end) = src[pos + 2..].find('>') {
                    pos = pos + 2 + end + 1;
                } else {
                    break;
                }
                continue;
            }
            let Some((end_pos, raw_tag, _, _)) = scan_html_tag(src, pos + 2) else {
                break;
            };
            if initial_mode {
                quirks = true;
                initial_mode = false;
            }
            pos = end_pos;
            let tag = if raw_tag.as_bytes().contains(&0) {
                raw_tag.replace('\0', "\u{FFFD}").to_ascii_lowercase()
            } else {
                raw_tag.to_ascii_lowercase()
            };
            if tag == "br" {
                let top = stack.last_mut().unwrap();
                top.had_child = true;
                top.children.push(HtmlNode::Element {
                    tag,
                    classes: Vec::new(),
                    children: Vec::new(),
                });
                continue;
            }
            if tag == "p" {
                if let Some(p_idx) = find_p_in_button_scope(&stack, |f| f.tag.as_str()) {
                    while stack.len() > p_idx {
                        pop_frame(&mut stack);
                    }
                } else {
                    let top = stack.last_mut().unwrap();
                    top.had_child = true;
                    top.children.push(HtmlNode::Element {
                        tag,
                        classes: Vec::new(),
                        children: Vec::new(),
                    });
                }
                continue;
            }
            if matches!(tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
                if let Some(match_idx) = stack[1..]
                    .iter()
                    .rposition(|f| matches!(f.tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6"))
                {
                    let target_len = match_idx + 1;
                    while stack.len() > target_len {
                        pop_frame(&mut stack);
                    }
                }
                continue;
            }
            if let Some(match_idx) = stack[1..].iter().rposition(|f| f.tag == tag) {
                let target_len = match_idx + 1;
                while stack.len() > target_len {
                    pop_frame(&mut stack);
                }
            }
            continue;
        }
        // Start tag <tag ...>
        if pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_alphabetic() {
            let Some((end_pos, raw_tag, classes, self_closing)) = scan_html_tag(src, pos + 1)
            else {
                break;
            };
            if initial_mode {
                quirks = true;
                initial_mode = false;
            }
            pos = end_pos;
            let mut tag = if raw_tag.as_bytes().contains(&0) {
                raw_tag.replace('\0', "\u{FFFD}").to_ascii_lowercase()
            } else {
                raw_tag.to_ascii_lowercase()
            };
            if tag == "image" {
                tag = "img".to_string();
            }

            // Sibling auto-closing for <li>, <dd>/<dt>, and table cells/rows
            if tag == "li" {
                for i in (1..stack.len()).rev() {
                    let st = stack[i].tag.as_str();
                    if st == "li" {
                        while stack.len() > i {
                            pop_frame(&mut stack);
                        }
                        break;
                    }
                    if matches!(st, "address" | "div" | "p") || !is_special_html_element(st) {
                        continue;
                    }
                    break;
                }
            } else if tag == "dd" || tag == "dt" {
                for i in (1..stack.len()).rev() {
                    let st = stack[i].tag.as_str();
                    if st == "dd" || st == "dt" {
                        while stack.len() > i {
                            pop_frame(&mut stack);
                        }
                        break;
                    }
                    if matches!(st, "address" | "div" | "p") || !is_special_html_element(st) {
                        continue;
                    }
                    break;
                }
            } else if tag == "td" || tag == "th" {
                for i in (1..stack.len()).rev() {
                    let st = stack[i].tag.as_str();
                    if st == "td" || st == "th" {
                        while stack.len() > i {
                            pop_frame(&mut stack);
                        }
                        break;
                    }
                    if matches!(st, "table" | "tr" | "tbody" | "thead" | "tfoot" | "template" | "html") {
                        break;
                    }
                }
            } else if tag == "tr" {
                for i in (1..stack.len()).rev() {
                    let st = stack[i].tag.as_str();
                    if st == "tr" {
                        while stack.len() > i {
                            pop_frame(&mut stack);
                        }
                        break;
                    }
                    if matches!(st, "table" | "tbody" | "thead" | "tfoot" | "template" | "html") {
                        break;
                    }
                }
            }

            // Auto-close open <p> in button scope when any HTML5 <p>-closing block element opens
            // (with <table> gated on !quirks per golang.org/x/net/html/parse.go:1034).
            let should_close_p = if tag == "table" {
                !quirks
            } else {
                closes_open_p_tag(&tag)
            };
            if should_close_p {
                if let Some(p_idx) = find_p_in_button_scope(&stack, |f| f.tag.as_str()) {
                    while stack.len() > p_idx {
                        pop_frame(&mut stack);
                    }
                }
            }
            if matches!(tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
                && matches!(
                    stack.last().unwrap().tag.as_str(),
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                )
            {
                pop_frame(&mut stack);
            }

            if is_void_html_tag(&tag) || (self_closing && matches!(tag.as_str(), "math" | "svg")) {
                let top = stack.last_mut().unwrap();
                top.had_child = true;
                top.children.push(HtmlNode::Element {
                    tag,
                    classes,
                    children: Vec::new(),
                });
                continue;
            }
            if tag == "plaintext" {
                let text = convert_html_newlines(&src[pos..]).replace('\0', "\u{FFFD}");
                let mut children = Vec::new();
                if !text.is_empty() {
                    children.push(HtmlNode::Text(text));
                }
                let top = stack.last_mut().unwrap();
                top.had_child = true;
                top.children.push(HtmlNode::Element {
                    tag,
                    classes,
                    children,
                });
                break;
            }
            if is_rcdata_html_tag(&tag) || is_rawtext_html_tag(&tag) {
                let (raw_end, next_pos) = find_raw_end_tag(bytes, pos, tag.as_bytes());
                let raw_content = &src[pos..raw_end];
                let mut text = convert_html_newlines(raw_content).replace('\0', "\u{FFFD}");
                if is_rcdata_html_tag(&tag) {
                    text = decode_html_entities(&text, false);
                }
                if tag == "textarea" {
                    if let Some(rest) = text.strip_prefix('\n') {
                        text = rest.to_string();
                    }
                }
                let mut children = Vec::new();
                if !text.is_empty() {
                    children.push(HtmlNode::Text(text));
                }
                let top = stack.last_mut().unwrap();
                top.had_child = true;
                top.children.push(HtmlNode::Element {
                    tag,
                    classes,
                    children,
                });
                pos = next_pos;
                continue;
            }
            stack.push(Frame {
                tag,
                classes,
                children: Vec::new(),
                had_child: false,
            });
            continue;
        }
        if initial_mode {
            quirks = true;
            initial_mode = false;
        }
        let top = stack.last_mut().unwrap();
        top.had_child = true;
        top.children.push(HtmlNode::Text("<".to_string()));
        pos += 1;
    }

    while stack.len() > 1 {
        pop_frame(&mut stack);
    }
    let root = stack.pop().unwrap();
    HtmlNode::Element {
        tag: root.tag,
        classes: root.classes,
        children: root.children,
    }
}

fn scan_html_tag(src: &str, start: usize) -> Option<(usize, &str, Vec<String>, bool)> {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && bytes[i] != b'>'
        && bytes[i] != b'/'
    {
        i += 1;
    }
    if i == start {
        return None;
    }
    let tag_name = &src[start..i];
    let mut classes = Vec::new();
    let mut self_closing = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'>' {
            return Some((i + 1, tag_name, classes, self_closing));
        }
        if bytes[i] == b'/' {
            self_closing = true;
            i += 1;
            continue;
        }
        self_closing = false;
        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_slice = &src[attr_start..i];
        let attr_name: Cow<'_, str> = if attr_slice.as_bytes().contains(&0) {
            Cow::Owned(attr_slice.replace('\0', "\u{FFFD}"))
        } else {
            Cow::Borrowed(attr_slice)
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let raw_val = convert_html_newlines(&src[v_start..i]).replace('\0', "\u{FFFD}");
                attr_val = decode_html_entities(&raw_val, true);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                let raw_val = convert_html_newlines(&src[v_start..i]).replace('\0', "\u{FFFD}");
                attr_val = decode_html_entities(&raw_val, true);
            }
        }
        if attr_name.eq_ignore_ascii_case("class") {
            for cls in attr_val.split_whitespace() {
                classes.push(cls.to_string());
            }
        }
    }
    None
}

fn closes_open_p_tag(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "center"
            | "dd"
            | "details"
            | "dialog"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "hr"
            | "li"
            | "listing"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "p"
            | "plaintext"
            | "pre"
            | "search"
            | "section"
            | "summary"
            | "ul"
            | "xmp"
    )
}

fn find_p_in_button_scope<T, F>(stack: &[T], tag_of: F) -> Option<usize>
where
    F: Fn(&T) -> &str,
{
    for (idx, frame) in stack.iter().enumerate().rev() {
        if idx == 0 {
            break;
        }
        let tag = tag_of(frame);
        if tag == "p" {
            return Some(idx);
        }
        if matches!(
            tag,
            "applet"
                | "caption"
                | "html"
                | "table"
                | "td"
                | "th"
                | "marquee"
                | "object"
                | "template"
                | "button"
        ) {
            return None;
        }
    }
    None
}

const HTML5_WINDOWS_1252_REPLACEMENTS: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Exact port of `golang.org/x/net/html.unescapeEntity(s, attribute)`.
fn unescape_html_entity_at(s: &str, attribute: bool) -> (char, Option<char>, usize) {
    let b = s.as_bytes();
    if b.len() <= 1 {
        return ('&', None, 1);
    }
    let mut i = 1usize;
    if b[i] == b'#' {
        if b.len() <= 2 {
            return ('&', None, 1);
        }
        i += 1;
        let mut is_hex = false;
        if b[i] == b'x' || b[i] == b'X' {
            is_hex = true;
            i += 1;
        }
        let i0 = i;
        let mut x: u32 = 0;
        while i < b.len() {
            let c = b[i];
            let (mult, d) = if is_hex {
                if c.is_ascii_digit() {
                    (16u32, (c - b'0') as u32)
                } else if (b'a'..=b'f').contains(&c) {
                    (16u32, (c - b'a' + 10) as u32)
                } else if (b'A'..=b'F').contains(&c) {
                    (16u32, (c - b'A' + 10) as u32)
                } else {
                    break;
                }
            } else if c.is_ascii_digit() {
                (10u32, (c - b'0') as u32)
            } else {
                break;
            };
            if x <= 0x10FFFF {
                x = x.saturating_mul(mult).saturating_add(d);
            }
            i += 1;
        }
        if i == i0 {
            return ('&', None, 1);
        }
        if i < b.len() && b[i] == b';' {
            i += 1;
        }
        let ch = if (0x80..=0x9F).contains(&x) {
            HTML5_WINDOWS_1252_REPLACEMENTS[(x - 0x80) as usize]
        } else if x == 0 || (0xD800..=0xDFFF).contains(&x) || x > 0x10FFFF {
            '\u{FFFD}'
        } else {
            char::from_u32(x).unwrap_or('\u{FFFD}')
        };
        return (ch, None, i);
    }

    while i < b.len() {
        let c = b[i];
        i += 1;
        if c.is_ascii_alphanumeric() {
            continue;
        }
        if c != b';' {
            i -= 1;
        }
        break;
    }

    let entity_name = &s[1..i];
    if !entity_name.is_empty() {
        if attribute && !entity_name.ends_with(';') && b.len() > i && b[i] == b'=' {
            // Do not consume legacy semicolon-less entity before `=` in attributes
        } else if let Some(c1) = lookup_entity1(entity_name) {
            return (c1, None, i);
        } else if let Some((c1, c2)) = lookup_entity2(entity_name) {
            return (c1, Some(c2), i);
        } else if !attribute {
            let max_len = entity_name
                .len()
                .saturating_sub(1)
                .min(LONGEST_ENTITY_WITHOUT_SEMICOLON);
            for j in (2..=max_len).rev() {
                if let Some(c1) = lookup_entity1(&entity_name[..j]) {
                    return (c1, None, j + 1);
                }
            }
        }
    }
    ('&', None, 1)
}

pub(crate) fn decode_html_entities(s: &str, attribute: bool) -> String {
    let Some(first_amp) = s.find('&') else {
        return s.to_string();
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first_amp]);
    let mut pos = first_amp;
    let bytes = s.as_bytes();
    while pos < bytes.len() {
        if bytes[pos] != b'&' {
            let next = s[pos..]
                .find('&')
                .map(|rel| pos + rel)
                .unwrap_or(bytes.len());
            out.push_str(&s[pos..next]);
            pos = next;
            continue;
        }
        let (c1, c2, consumed) = unescape_html_entity_at(&s[pos..], attribute);
        out.push(c1);
        if let Some(second) = c2 {
            out.push(second);
        }
        pos += consumed;
    }
    out
}
