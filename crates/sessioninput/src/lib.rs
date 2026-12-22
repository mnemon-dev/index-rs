pub(crate) mod branches;
pub(crate) mod envelopes;
pub(crate) mod exports;
pub mod formats;
pub(crate) mod generations;
pub(crate) mod html_entities;
pub(crate) mod lines;
pub(crate) mod mask;
pub(crate) mod native_paths;
pub(crate) mod origins;
pub(crate) mod read_engine;
pub(crate) mod rollout_lineage;
pub(crate) mod root_rules;
pub(crate) mod session;
pub(crate) mod snapshots;
pub(crate) mod sqlite;
pub mod sqlite_open;
pub(crate) mod surface;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use formats::{
    format_by_id, formats, installed, local_formats, matches_file, parser_version, Format,
};
pub use sqlite_open::{open_sqlite_read_only, SQLiteSnapshot};

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Diagnostic {
    pub path: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Parent {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "sourceId")]
    pub source_id: String,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Record {
    pub id: String,
    #[serde(skip)]
    pub native_msg_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(rename = "turnKind", default, skip_serializing_if = "String::is_empty")]
    pub turn_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub content: String,
    pub locator: String,
    #[serde(rename = "eventAt", default, skip_serializing_if = "String::is_empty")]
    pub event_at: String,
    #[serde(skip)]
    pub byte_offset: i64,
    #[serde(skip)]
    pub byte_len: usize,
    #[serde(skip)]
    pub line_no: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Session {
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<Parent>,
    #[serde(skip)]
    pub(crate) owned_prefixes: HashMap<String, String>,
    #[serde(rename = "withdrawnLocators", default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawn: Vec<String>,
    pub artifacts: Vec<String>,
    pub format: String,
    #[serde(rename = "sessionId")]
    pub id: String,
    #[serde(rename = "sourceId")]
    pub source_id: String,
    #[serde(rename = "originKind", default, skip_serializing_if = "String::is_empty")]
    pub origin_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(rename = "projectName", default, skip_serializing_if = "String::is_empty")]
    pub project_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(rename = "gitBranch", default, skip_serializing_if = "String::is_empty")]
    pub git_branch: String,
    #[serde(rename = "primaryModel", default, skip_serializing_if = "String::is_empty")]
    pub primary_model: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    pub records: Vec<Record>,
    #[serde(rename = "pendingMessages", default, skip_serializing_if = "is_zero_usize")]
    pub pending: usize,
}

impl Session {
    /// Reports whether a remote document ID belongs to the native message at this locator.
    pub fn owns_chunk(&self, locator: &str, id: &str) -> bool {
        let Some(prefix) = self.owned_prefixes.get(locator) else {
            return false;
        };
        let Some(part) = id.strip_prefix(prefix.as_str()) else {
            return false;
        };
        match part.parse::<u64>() {
            Ok(n) => n > 0 && n.to_string() == part,
            Err(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReadResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
    pub files: usize,
    pub sessions: Vec<Session>,
}

/// Alias matching Go's `sessioninput.Result`.
pub type Result = ReadResult;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InventorySession {
    #[serde(rename = "sessionId")]
    pub id: String,
    #[serde(rename = "sourceId")]
    pub source_id: String,
    pub status: String,
    #[serde(rename = "publicMessages")]
    pub messages: usize,
    #[serde(rename = "pendingMessages", default, skip_serializing_if = "is_zero_usize")]
    pub pending: usize,
    #[serde(rename = "withdrawnMessages", default, skip_serializing_if = "is_zero_usize")]
    pub withdrawn: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<Parent>,
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Inventory {
    pub format: String,
    pub files: usize,
    pub sessions: Vec<InventorySession>,
    #[serde(rename = "auxiliaryArtifacts", default, skip_serializing_if = "Vec::is_empty")]
    pub auxiliary: Vec<String>,
    #[serde(rename = "unidentifiedArtifacts", default, skip_serializing_if = "Vec::is_empty")]
    pub unidentified: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

/// Restricts ancestry checks to files explicitly selected in the same scan.
#[derive(Debug, Clone, Default)]
pub struct RolloutSet {
    pub(crate) files: Arc<HashMap<String, Vec<String>>>,
}

impl RolloutSet {
    pub fn new<S: AsRef<str>>(paths: &[S]) -> Self {
        new_rollout_set(paths)
    }
}

pub fn new_rollout_set<S: AsRef<str>>(paths: &[S]) -> RolloutSet {
    let mut files: HashMap<String, Vec<String>> = HashMap::with_capacity(paths.len());
    let re = formats::rollout_name_re();
    for p in paths {
        let path = p.as_ref();
        let pn = formats::plain_name(path);
        let stem = pn.strip_suffix(".jsonl").unwrap_or(&pn);
        if let Some(caps) = re.captures(stem) {
            if let Some(m1) = caps.get(1) {
                files
                    .entry(m1.as_str().to_string())
                    .or_default()
                    .push(path.to_string());
            }
        } else if let Some(id) = stem.strip_prefix("rollout-") {
            if !id.is_empty() {
                files
                    .entry(id.to_string())
                    .or_default()
                    .push(path.to_string());
            }
        }
    }
    RolloutSet {
        files: Arc::new(files),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReadOptions {
    pub final_replies_only: bool,
    pub selected_rollouts: Option<RolloutSet>,
    pub no_split: bool,
    pub max_message_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct OffsetReadResult {
    pub result: ReadResult,
    pub new_offset: i64,
    pub line_count: usize,
    pub tail_anchor_digest: String,
    pub fell_back_full: bool,
}

#[inline]
pub fn indexed_message_text_cow(text: &str) -> Cow<'_, str> {
    mask::indexed_text_single_pass_cow(text)
}

pub fn indexed_message_text(text: &str) -> String {
    indexed_message_text_cow(text).into_owned()
}

pub fn is_assistant_tool_frame(text: &str) -> bool {
    let lead = envelopes::trim_start_fast(text);
    if !lead.starts_with("[external_agent_tool_") {
        return false;
    }
    let trimmed = lead.trim_end();
    let Some((header, rest)) = trimmed.split_once(']') else {
        return false;
    };
    if header.contains(['\r', '\n']) {
        return false;
    }
    if let Some(first_ch) = rest.chars().next() {
        if !matches!(first_ch, ' ' | '\r' | '\n' | '\t') {
            return false;
        }
    }
    let tag = header.split(':').next().unwrap_or(header);
    tag == "[external_agent_tool_call" || tag == "[external_agent_tool_result"
}

pub fn last_complete_line_offset<P: AsRef<Path>>(path: P, max_offset: i64) -> i64 {
    if max_offset <= 0 {
        return 0;
    }
    let Ok(mut fh) = File::open(path.as_ref()) else {
        return 0;
    };
    const CHUNK_SIZE: i64 = 4096;
    let mut buf = [0u8; CHUNK_SIZE as usize];
    let mut pos = max_offset;
    while pos > 0 {
        let read_start = (pos - CHUNK_SIZE).max(0);
        let to_read = (pos - read_start) as usize;
        if fh.seek(SeekFrom::Start(read_start as u64)).is_err() {
            return 0;
        }
        let mut n = 0usize;
        while n < to_read {
            match fh.read(&mut buf[n..to_read]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(_) => return 0,
            }
        }
        if n > 0 {
            if let Some(idx) = buf[..n].iter().rposition(|&b| b == b'\n') {
                return read_start + idx as i64 + 1;
            }
        }
        pos = read_start;
    }
    0
}

pub fn tail_anchor_digest<P: AsRef<Path>>(path: P, offset: i64) -> anyhow::Result<String> {
    if offset <= 0 {
        return Ok(String::new());
    }
    let mut fh = File::open(path.as_ref())?;
    let start = (offset - 512).max(0);
    fh.seek(SeekFrom::Start(start as u64))?;
    let mut buf = vec![0u8; (offset - start) as usize];
    let mut n = 0usize;
    while n < buf.len() {
        match fh.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let sum = Sha256::digest(&buf[..n]);
    Ok(hex::encode(&sum[..16]))
}

pub fn read<P: AsRef<Path>>(format: &str, target: P) -> anyhow::Result<ReadResult> {
    read_paths(format, &[target])
}

pub fn read_paths<P: AsRef<Path>>(format: &str, targets: &[P]) -> anyhow::Result<ReadResult> {
    read_paths_with_options(format, targets, &ReadOptions::default())
}

pub fn read_paths_with_options<P: AsRef<Path>>(
    format: &str,
    targets: &[P],
    opts: &ReadOptions,
) -> anyhow::Result<ReadResult> {
    read_engine::read_paths_with_options_impl(format, targets, opts)
}

pub fn read_from_offset<P: AsRef<Path>>(
    format: &str,
    path: P,
    start_offset: i64,
    prev_lines: usize,
    opts: &ReadOptions,
) -> anyhow::Result<OffsetReadResult> {
    read_engine::read_from_offset_impl(format, path, start_offset, prev_lines, opts)
}

pub fn inspect<P: AsRef<Path>>(format: &str, targets: &[P]) -> anyhow::Result<Inventory> {
    read_engine::inspect_impl(format, targets)
}
