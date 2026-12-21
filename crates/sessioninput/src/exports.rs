use std::collections::{HashMap, HashSet};
use std::fs::File;

use chrono::{FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde_json::Value;

use crate::envelopes::tag_body;
use crate::formats::posix_base;
use crate::native_paths::native_line_id;
use crate::read_engine::{bounded_read, decode_bytes, Scan, MAX_SNAPSHOT_BYTES};
use crate::session::{
    bool_at, digest, event_time, field, hidden, list, list_opt, role_of, sha256_text, stamp,
    str_at, string_value, visible,
};

fn is_local_zip_path(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\0')
    {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for seg in name.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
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
        let sid = str_at(
            v,
            &["uuid", "conversation_id", "conversationId", "id"],
        );
        let t_idx = self.stream_idx(&sid);
        match self.format.id.as_str() {
            "chatgpt" => {
                let Some(nodes) = field(v, "mapping").and_then(|x| x.as_object()) else {
                    anyhow::bail!("missing ChatGPT message mapping");
                };
                let leaf = str_at(v, &["current_node"]);
                if leaf.is_empty() {
                    anyhow::bail!("ChatGPT export has no selected node");
                }
                let chain = ancestors_from_map(nodes, &leaf, "parent", false)?;
                let t = self.tr_mut(t_idx);
                for other in nodes.values() {
                    let m = field(other, "message").unwrap_or(&Value::Null);
                    t.retract(&str_at(m, &["id"]), role_of(&str_at(m, &["author.role"])));
                }
                for node in chain {
                    let Some(m) = field(node, "message") else {
                        continue;
                    };
                    if !m.is_object() || hidden(m) {
                        continue;
                    }
                    let recip = str_at(m, &["recipient"]);
                    if !recip.is_empty() && recip != "all" {
                        continue;
                    }
                    let ch = str_at(m, &["channel"]);
                    if !ch.is_empty() && ch != "final" {
                        continue;
                    }
                    let status = str_at(m, &["status"]);
                    if !status.is_empty() && status != "finished_successfully" {
                        continue;
                    }
                    let kind = str_at(m, &["content.content_type"]);
                    if kind != "text" && kind != "multimodal_text" {
                        continue;
                    }
                    let role = role_of(&str_at(m, &["author.role"]));
                    t.say(
                        &str_at(m, &["id"]),
                        role,
                        &visible(field(m, "content.parts")),
                        &event_time(m),
                    );
                    t.commit();
                }
            }
            "claude-ai" => {
                let Some(rows) = field(v, "chat_messages").and_then(list) else {
                    anyhow::bail!("missing Claude.ai chat_messages");
                };
                let mut idx_map: HashMap<String, &Value> = HashMap::with_capacity(rows.len());
                for x in rows {
                    idx_map.insert(str_at(x, &["uuid"]), x);
                }
                let leaf = str_at(v, &["current_leaf_message_uuid"]);
                let ordered: Vec<&Value> = if !leaf.is_empty() {
                    {
                        let t = self.tr_mut(t_idx);
                        for other in rows {
                            t.retract(
                                &str_at(other, &["uuid"]),
                                role_of(&str_at(other, &["sender"])),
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
                    let mut body = visible(field(m, "content"));
                    if list_opt(field(m, "content")).is_empty() {
                        body = str_at(m, &["text"]);
                    }
                    t.say(
                        &str_at(m, &["uuid"]),
                        role_of(&str_at(m, &["sender"])),
                        &body,
                        &event_time(m),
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
                let mut idx_map: HashMap<String, &Value> = HashMap::with_capacity(rows.len());
                let mut leaf = String::new();
                let mut latest = String::new();
                {
                    let t = self.tr_mut(t_idx);
                    for item in rows {
                        let id = str_at(item, &["responseId"]);
                        idx_map.insert(id.clone(), item);
                        t.retract(&id, role_of(&str_at(item, &["sender"])));
                        let ct = str_at(item, &["createTime"]);
                        if !bool_at(item, "partial")
                            && !str_at(item, &["message"]).is_empty()
                            && ct >= latest
                        {
                            latest = ct;
                            leaf = id;
                        }
                    }
                }
                let chain = ancestors_from_ref_map(&idx_map, &leaf, "parentResponseId", true)?;
                let t = self.tr_mut(t_idx);
                for m in chain {
                    if !bool_at(m, "partial") {
                        t.say(
                            &str_at(m, &["responseId"]),
                            role_of(&str_at(m, &["sender"])),
                            &str_at(m, &["message"]),
                            &stamp(field(m, "createTime")),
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
                    let id = string_value(arr_idx(arr_idx(Some(item), 0), 1));
                    let prompt = string_value(arr_idx(arr_idx(arr_idx(Some(item), 2), 0), 0));
                    let replies = arr_idx(Some(item), 3);
                    let sel = string_value(arr_idx(replies, 3));
                    let choices = list_opt(arr_idx(replies, 0));
                    t.say(&id, "user", &prompt, "");
                    for (i, c) in choices.iter().enumerate() {
                        if string_value(arr_idx(Some(c), 0)) == sel || (sel.is_empty() && i == 0) {
                            t.say(&id, "assistant", &visible(arr_idx(Some(c), 1)), "");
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
                        body = tag_body(&body, "user_query");
                    }
                    s.tr_mut(idx).public("", role, &body, "", true);
                }
            }
            lines_buf.clear();
        };

        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut fence = false;
        let text = String::from_utf8_lossy(b).replace("\r\n", "\n");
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
    initial_leaf: &str,
    parent_key: &str,
    allow_missing_root: bool,
) -> anyhow::Result<Vec<&'a Value>> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut leaf = initial_leaf.to_string();
    while !leaf.is_empty()
        && leaf != "00000000-0000-4000-8000-000000000000"
        && leaf != "00000000-0000-0000-0000-000000000000"
    {
        if !seen.insert(leaf.clone()) {
            anyhow::bail!("cyclic conversation branch");
        }
        let Some(v) = nodes.get(&leaf) else {
            if allow_missing_root && !chain.is_empty() {
                break;
            }
            anyhow::bail!("incomplete selected conversation branch");
        };
        chain.push(v);
        leaf = str_at(v, &[parent_key]);
    }
    chain.reverse();
    Ok(chain)
}

fn ancestors_from_ref_map<'a>(
    nodes: &HashMap<String, &'a Value>,
    initial_leaf: &str,
    parent_key: &str,
    allow_missing_root: bool,
) -> anyhow::Result<Vec<&'a Value>> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut leaf = initial_leaf.to_string();
    while !leaf.is_empty()
        && leaf != "00000000-0000-4000-8000-000000000000"
        && leaf != "00000000-0000-0000-0000-000000000000"
    {
        if !seen.insert(leaf.clone()) {
            anyhow::bail!("cyclic conversation branch");
        }
        let Some(&v) = nodes.get(&leaf) else {
            if allow_missing_root && !chain.is_empty() {
                break;
            }
            anyhow::bail!("incomplete selected conversation branch");
        };
        chain.push(v);
        leaf = str_at(v, &[parent_key]);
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
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_raw_text_html_tag(tag: &str) -> bool {
    matches!(tag, "script" | "style" | "textarea" | "title")
}

fn parse_html_doc(src: &str) -> HtmlNode {
    struct Frame {
        tag: String,
        classes: Vec<String>,
        children: Vec<HtmlNode>,
    }
    let mut stack = vec![Frame {
        tag: "#document".to_string(),
        classes: Vec::new(),
        children: Vec::new(),
    }];

    let pop_frame = |stack: &mut Vec<Frame>| {
        if stack.len() > 1 {
            let f = stack.pop().unwrap();
            stack.last_mut().unwrap().children.push(HtmlNode::Element {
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
            let decoded = decode_html_entities(&src[pos..next_lt]);
            if !decoded.is_empty() {
                stack
                    .last_mut()
                    .unwrap()
                    .children
                    .push(HtmlNode::Text(decoded));
            }
            pos = next_lt;
            continue;
        }

        // Comment <!-- ... -->
        if src[pos..].starts_with("<!--") {
            if let Some(end) = src[pos + 4..].find("-->") {
                pos = pos + 4 + end + 3;
            } else {
                break;
            }
            continue;
        }
        // Declaration <! ... > or PI <? ... >
        if pos + 1 < bytes.len() && (bytes[pos + 1] == b'!' || bytes[pos + 1] == b'?') {
            if let Some(end) = src[pos + 2..].find('>') {
                pos = pos + 2 + end + 1;
            } else {
                break;
            }
            continue;
        }
        // End tag </tag>
        if pos + 2 < bytes.len() && bytes[pos + 1] == b'/' {
            let Some((end_pos, raw_tag, _, _)) = scan_html_tag(src, pos + 2) else {
                stack
                    .last_mut()
                    .unwrap()
                    .children
                    .push(HtmlNode::Text("<".to_string()));
                pos += 1;
                continue;
            };
            pos = end_pos;
            let tag = raw_tag.to_ascii_lowercase();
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
                stack
                    .last_mut()
                    .unwrap()
                    .children
                    .push(HtmlNode::Text("<".to_string()));
                pos += 1;
                continue;
            };
            pos = end_pos;
            let tag = raw_tag.to_ascii_lowercase();
            // Auto-close open <p> when block element opens, matching HTML5 tree construction
            if matches!(
                tag.as_str(),
                "p" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "li" | "pre"
            ) && stack.last().unwrap().tag == "p"
            {
                pop_frame(&mut stack);
            }
            if tag == "li" && stack.last().unwrap().tag == "li" {
                pop_frame(&mut stack);
            }
            if is_void_html_tag(&tag) || self_closing {
                stack.last_mut().unwrap().children.push(HtmlNode::Element {
                    tag,
                    classes,
                    children: Vec::new(),
                });
                continue;
            }
            if is_raw_text_html_tag(&tag) {
                let close_pat = format!("</{tag}");
                let mut raw_end = bytes.len();
                let mut next_pos = bytes.len();
                let mut search = pos;
                while let Some(rel) = src[search..].to_ascii_lowercase().find(&close_pat) {
                    let cand = search + rel;
                    let after = cand + close_pat.len();
                    if after < bytes.len()
                        && matches!(bytes[after], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
                    {
                        raw_end = cand;
                        next_pos = src[after..]
                            .find('>')
                            .map(|g| after + g + 1)
                            .unwrap_or(bytes.len());
                        break;
                    }
                    search = cand + 2;
                }
                let raw_content = &src[pos..raw_end];
                let mut children = Vec::new();
                if !raw_content.is_empty() {
                    children.push(HtmlNode::Text(raw_content.to_string()));
                }
                stack.last_mut().unwrap().children.push(HtmlNode::Element {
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
            });
            continue;
        }
        stack
            .last_mut()
            .unwrap()
            .children
            .push(HtmlNode::Text("<".to_string()));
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
        let attr_name = &src[attr_start..i];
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
                attr_val = decode_html_entities(&src[v_start..i]);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                attr_val = decode_html_entities(&src[v_start..i]);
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

fn decode_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rem = s;
    while let Some(amp) = rem.find('&') {
        out.push_str(&rem[..amp]);
        let after = &rem[amp + 1..];
        let max_scan = after.len().min(32);
        if let Some(semi) = after[..max_scan].find(';') {
            let entity = &after[..semi];
            if let Some(ch_str) = resolve_html_entity(entity) {
                out.push_str(&ch_str);
                rem = &after[semi + 1..];
                continue;
            }
        }
        // Also support legacy &nbsp without trailing semicolon if followed by non-alnum
        if after.starts_with("nbsp")
            && after
                .as_bytes()
                .get(4)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            out.push('\u{00a0}');
            rem = &after[4..];
            continue;
        }
        out.push('&');
        rem = after;
    }
    out.push_str(rem);
    out
}

fn resolve_html_entity(entity: &str) -> Option<String> {
    if let Some(num) = entity.strip_prefix('#') {
        let code = if let Some(hex_str) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            u32::from_str_radix(hex_str, 16).ok()?
        } else {
            num.parse::<u32>().ok()?
        };
        let ch = if code == 0 {
            '\u{fffd}'
        } else {
            char::from_u32(code).unwrap_or('\u{fffd}')
        };
        return Some(ch.to_string());
    }
    let s = match entity {
        "amp" | "AMP" => "&",
        "lt" | "LT" => "<",
        "gt" | "GT" => ">",
        "quot" | "QUOT" => "\"",
        "apos" | "#39" => "'",
        "nbsp" | "NBSP" => "\u{00a0}",
        "ndash" => "\u{2013}",
        "mdash" => "\u{2014}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "hellip" => "\u{2026}",
        "copy" => "\u{00a9}",
        "reg" => "\u{00ae}",
        "trade" => "\u{2122}",
        _ => return None,
    };
    Some(s.to_string())
}
