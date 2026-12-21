use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::formats::{claw_file, claw_format, format_by_id, to_slash, Format};
use crate::generations::{input_rank, select_dsh_generations};
use crate::lines::LineReader;
use crate::native_paths::folder_at;
use crate::rollout_lineage::RolloutIndex;
use crate::session::{digest, harvest_metadata, Transcript};
use crate::{
    last_complete_line_offset, tail_anchor_digest, Diagnostic, Inventory, OffsetReadResult,
    ReadOptions, ReadResult, RolloutSet, Session,
};

pub(crate) const MAX_RECORD_BYTES: usize = 64 << 20;
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 256 << 20;

#[derive(Clone, Debug)]
pub(crate) struct InputFile {
    pub path: String,
    pub root: String,
}

pub(crate) struct Scan {
    pub selected: HashSet<String>,
    pub auxiliary: HashSet<String>,
    pub spawn_parents: HashMap<String, String>,
    pub inventory: bool,
    pub inputs: Vec<InputFile>,
    pub rollouts: Option<RolloutIndex>,
    pub diagnostics: Vec<Diagnostic>,
    pub format: Format,
    pub member: String,
    pub root: String,
    pub path: String,
    pub stream_map: HashMap<String, usize>,
    pub transcripts: Vec<Transcript>,
    pub files: usize,
    pub cur_offset: i64,
    pub cur_len: usize,
    pub cur_line: usize,
}

impl Scan {
    pub fn new(format: Format, inventory: bool) -> Self {
        Self {
            selected: HashSet::new(),
            auxiliary: HashSet::new(),
            spawn_parents: HashMap::new(),
            inventory,
            inputs: Vec::new(),
            rollouts: None,
            diagnostics: Vec::new(),
            format,
            member: String::new(),
            root: String::new(),
            path: String::new(),
            stream_map: HashMap::new(),
            transcripts: Vec::new(),
            files: 0,
            cur_offset: 0,
            cur_len: 0,
            cur_line: 0,
        }
    }

    pub fn stream_idx(&mut self, id: &str) -> usize {
        let mut artifact = to_slash(&self.path);
        if !self.member.is_empty() {
            artifact.push_str("!/");
            artifact.push_str(&self.member);
        }
        let eff_id = if id.is_empty() {
            format!("file-{}", digest(&artifact))
        } else {
            id.to_string()
        };
        let idx = if let Some(&existing) = self.stream_map.get(&eff_id) {
            existing
        } else {
            let idx = self.transcripts.len();
            self.transcripts
                .push(Transcript::new(eff_id.clone(), self.inventory));
            self.stream_map.insert(eff_id, idx);
            idx
        };
        let reset_open_turn = claw_format(&self.format.id)
            || self.format.family == "rollout"
            || self.format.id == "claude";
        let t = &mut self.transcripts[idx];
        if t.last_artifact != artifact && !t.last_artifact.is_empty() && reset_open_turn {
            t.pending.clear();
            t.explicit = false;
            t.seq = 0;
        }
        t.last_artifact = artifact.clone();
        t.artifacts.insert(artifact);
        idx
    }

    pub fn tr(&self, idx: usize) -> &Transcript {
        &self.transcripts[idx]
    }

    pub fn tr_mut(&mut self, idx: usize) -> &mut Transcript {
        &mut self.transcripts[idx]
    }

    pub fn folder(&self, level: usize) -> String {
        folder_at(&self.path, level)
    }

    pub fn prepare_inputs(&mut self, selected: Option<&RolloutSet>) {
        if self.format.family != "rollout" {
            return;
        }
        let input_paths: Vec<String> = self.inputs.iter().map(|f| f.path.clone()).collect();
        self.rollouts = Some(RolloutIndex::new(selected, &input_paths));
    }

    pub fn pending_only(&self) -> bool {
        let mut pending = false;
        for t in &self.transcripts {
            if !t.messages.is_empty() || !t.withdrawn.is_empty() {
                return false;
            }
            pending = pending || !t.pending.is_empty();
        }
        pending && self.diagnostics.is_empty()
    }

    pub fn process_file(&mut self) -> anyhow::Result<()> {
        let p = Path::new(&self.path);
        let base_name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if self.format.id == "vibe" && base_name == "CURRENT" {
            return self.vibe_unified();
        }
        let lower_name = base_name.to_ascii_lowercase();
        let ext = Path::new(&lower_name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        if matches!(ext.as_str(), ".db" | ".sqlite" | ".sqlite3" | ".vscdb") {
            return self.database();
        }
        if ext == ".pb" && (self.format.id == "antigravity" || self.format.id == "antigravity-cli")
        {
            let mut id = base_name.strip_suffix(".pb").unwrap_or(base_name).to_string();
            if self.folder(1) == "implicit" {
                id = format!("implicit-{id}");
            }
            let idx = self.stream_idx(&id);
            let t = self.tr_mut(idx);
            t.identified = true;
            t.opaque = true;
            return Ok(());
        }
        if ext == ".zip" {
            return self.archive();
        }

        let path_clone = PathBuf::from(&self.path);
        with_transcript_reader(&path_clone, |reader, inner_name| {
            let mut inner_ext = Path::new(inner_name)
                .extension()
                .and_then(|s| s.to_str())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            if claw_format(&self.format.id) && claw_file(inner_name).is_some() {
                inner_ext = ".jsonl".to_string();
            }
            if matches!(inner_ext.as_str(), ".md" | ".txt" | ".html") {
                let b = bounded_read(reader, MAX_SNAPSHOT_BYTES)?;
                return self.text_file(&inner_ext, &b);
            }
            if inner_ext == ".jsonl" || inner_ext == ".ndjson" {
                return self.lines_from_offset(reader, 0, 0, None);
            }
            let b = bounded_read(reader, MAX_SNAPSHOT_BYTES)?;
            let v = decode_bytes(&b)?;
            self.snapshot(&v)
        })
    }

    pub fn lines_from_offset(
        &mut self,
        r: &mut dyn Read,
        base_offset: i64,
        base_line: usize,
        seeded: Option<LineReader>,
    ) -> anyhow::Result<()> {
        let mut br = BufReader::with_capacity(65536, r);
        let mut state = match seeded {
            Some(lr) => lr,
            None => {
                let mut lr = LineReader::default();
                lr.prepare(self)?;
                lr
            }
        };
        let mut n = base_line;
        let mut offset = base_offset;
        let mut line_bytes = Vec::new();
        loop {
            line_bytes.clear();
            let read_len = read_line_bounded(&mut br, &mut line_bytes, MAX_RECORD_BYTES)?;
            if read_len == 0 {
                break;
            }
            let line_offset = offset;
            let line_len = line_bytes.len();
            offset += line_len as i64;
            n += 1;

            let trimmed = trim_ascii_bytes(&line_bytes);
            if trimmed.is_empty() {
                continue;
            }
            let v = match decode_bytes(trimmed) {
                Ok(val) => val,
                Err(_) => {
                    self.diagnostics.push(Diagnostic {
                        path: self.path.clone(),
                        line: n,
                        reason: "malformed JSON; showing only the verified prefix".to_string(),
                    });
                    break;
                }
            };
            if !v.is_object() {
                anyhow::bail!("expected object at line {}", n);
            }
            self.cur_offset = line_offset;
            self.cur_len = line_len;
            self.cur_line = n;
            if let Some(t_idx) = state.t_idx {
                let t = self.tr_mut(t_idx);
                t.cur_byte_offset = line_offset;
                t.cur_byte_len = line_len;
                t.cur_line_no = n;
            }
            if let Err(err) = state.accept(self, &v) {
                anyhow::bail!("line {}: {}", n, err);
            }
            if let Some(t_idx) = state.t_idx {
                harvest_metadata(self.tr_mut(t_idx), &v, decode_bytes);
            }
        }
        state.finish(self)
    }
}

fn trim_ascii_bytes(mut b: &[u8]) -> &[u8] {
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

fn read_line_bounded<B: BufRead>(
    br: &mut B,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> anyhow::Result<usize> {
    let mut total = 0usize;
    loop {
        let buf = br.fill_buf()?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if total + take > max_bytes {
                anyhow::bail!("line exceeds {} bytes", max_bytes);
            }
            out.extend_from_slice(&buf[..take]);
            br.consume(take);
            total += take;
            return Ok(total);
        }
        let chunk_len = buf.len();
        if total + chunk_len > max_bytes {
            anyhow::bail!("line exceeds {} bytes", max_bytes);
        }
        out.extend_from_slice(buf);
        br.consume(chunk_len);
        total += chunk_len;
    }
}

pub(crate) fn decode_bytes(b: &[u8]) -> anyhow::Result<Value> {
    let s = std::str::from_utf8(b).map_err(|_| anyhow::anyhow!("invalid UTF-8"))?;
    decode_str(s)
}

pub(crate) fn decode_str(s: &str) -> anyhow::Result<Value> {
    let v: Value = serde_json::from_str(s)?;
    Ok(v)
}

pub(crate) fn bounded_read<R: Read>(r: R, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    r.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        anyhow::bail!("snapshot exceeds {} bytes", max_bytes);
    }
    Ok(buf)
}

pub(crate) fn json_file(path: &Path) -> anyhow::Result<Value> {
    let f = File::open(path)?;
    let data = bounded_read(f, MAX_SNAPSHOT_BYTES)?;
    decode_bytes(&data)
}

pub(crate) fn with_transcript_reader<F>(path: &Path, fn_cb: F) -> anyhow::Result<()>
where
    F: FnOnce(&mut dyn Read, &str) -> anyhow::Result<()>,
{
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    let mut f = File::open(path)?;
    if ext == ".zst" || ext == ".zstd" {
        let mut z = zstd::stream::read::Decoder::new(f)?;
        let inner_name = name.strip_suffix(&ext).unwrap_or(name);
        fn_cb(&mut z, inner_name)
    } else {
        fn_cb(&mut f, name)
    }
}

pub(crate) fn each_line<R: Read, F>(r: R, mut fn_cb: F) -> anyhow::Result<()>
where
    F: FnMut(&Value) -> anyhow::Result<()>,
{
    let mut br = BufReader::with_capacity(65536, r);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = read_line_bounded(&mut br, &mut line, MAX_RECORD_BYTES)?;
        if n == 0 {
            break;
        }
        let trimmed = trim_ascii_bytes(&line);
        if trimmed.is_empty() {
            continue;
        }
        let v = decode_bytes(trimmed)?;
        fn_cb(&v)?;
    }
    Ok(())
}

fn walk_dir_sorted(
    cur: &Path,
    root: &Path,
    root_is_dir: bool,
    selected_root: &str,
    format: &Format,
    inventory: bool,
    seen: &mut HashSet<String>,
    inputs: &mut Vec<InputFile>,
    diagnostics: &mut Vec<Diagnostic>,
) -> anyhow::Result<()> {
    let rd = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(e) => {
            if !inventory {
                return Err(e.into());
            }
            diagnostics.push(Diagnostic {
                path: cur.to_string_lossy().into_owned(),
                line: 0,
                reason: e.to_string(),
            });
            return Ok(());
        }
    };
    let mut entries = Vec::new();
    for item in rd {
        match item {
            Ok(e) => entries.push(e),
            Err(err) => {
                if !inventory {
                    return Err(err.into());
                }
                diagnostics.push(Diagnostic {
                    path: cur.to_string_lossy().into_owned(),
                    line: 0,
                    reason: err.to_string(),
                });
            }
        }
    }
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        let p = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                if !inventory {
                    return Err(err.into());
                }
                diagnostics.push(Diagnostic {
                    path: p.to_string_lossy().into_owned(),
                    line: 0,
                    reason: err.to_string(),
                });
                continue;
            }
        };
        if ft.is_dir() {
            let name = entry.file_name();
            if p != root && (name == ".git" || name == "node_modules") {
                continue;
            }
            walk_dir_sorted(
                &p,
                root,
                root_is_dir,
                selected_root,
                format,
                inventory,
                seen,
                inputs,
                diagnostics,
            )?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let p_str = p.to_string_lossy().into_owned();
        if (root_is_dir && !format.matches(&to_slash(&p_str))) || seen.contains(&p_str) {
            continue;
        }
        seen.insert(p_str.clone());
        inputs.push(InputFile {
            path: p_str,
            root: selected_root.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn scan_inputs<P: AsRef<Path>>(
    format: &str,
    targets: &[P],
    inventory: bool,
    selected_rollouts: Option<&RolloutSet>,
) -> anyhow::Result<Scan> {
    let Some(f) = format_by_id(format) else {
        anyhow::bail!("unknown session format {:?}", format);
    };
    if targets.is_empty() {
        anyhow::bail!("a local session input is required");
    }
    let mut s = Scan::new(f.clone(), inventory);
    let mut seen: HashSet<String> = HashSet::new();

    for target in targets {
        let target_str = target.as_ref().to_string_lossy().into_owned();
        let abs_root = fileidentity::abs_lexical(&target_str)
            .unwrap_or_else(|| target_str.clone());
        let meta = match fs::symlink_metadata(&abs_root) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    let msg = "session input must be a regular file or directory";
                    if !inventory {
                        anyhow::bail!(msg);
                    }
                    s.diagnostics.push(Diagnostic {
                        path: abs_root,
                        line: 0,
                        reason: msg.to_string(),
                    });
                    continue;
                }
                m
            }
            Err(e) => {
                if !inventory {
                    return Err(e.into());
                }
                s.diagnostics.push(Diagnostic {
                    path: abs_root,
                    line: 0,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let canonical = match fs::canonicalize(&abs_root) {
            Ok(c) => c,
            Err(e) => {
                if !inventory {
                    return Err(e.into());
                }
                s.diagnostics.push(Diagnostic {
                    path: target_str,
                    line: 0,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let root_str = canonical.to_string_lossy().into_owned();
        if meta.is_dir() {
            walk_dir_sorted(
                &canonical,
                &canonical,
                true,
                &root_str,
                &f,
                inventory,
                &mut seen,
                &mut s.inputs,
                &mut s.diagnostics,
            )?;
        } else if meta.is_file() && !seen.contains(&root_str) {
            seen.insert(root_str.clone());
            s.inputs.push(InputFile {
                path: root_str,
                root: String::new(),
            });
        }
    }

    s.inputs.sort_by(|a, b| {
        let ra = input_rank(&f, &a.path);
        let rb = input_rank(&f, &b.path);
        ra.cmp(&rb).then_with(|| a.path.cmp(&b.path))
    });
    s.selected = seen;

    let input_paths: Vec<String> = s.inputs.iter().map(|i| i.path.clone()).collect();
    select_dsh_generations(
        &f.id,
        &input_paths,
        &s.selected,
        &mut s.auxiliary,
        &mut s.diagnostics,
    );

    if f.family == "antigravity" {
        for v in &s.inputs {
            let vp = Path::new(&v.path);
            if vp.file_name().and_then(|n| n.to_str()) == Some("transcript_full.jsonl") {
                if let Some(dir) = vp.parent() {
                    let sibling = dir.join("transcript.jsonl").to_string_lossy().into_owned();
                    if s.selected.contains(&sibling) {
                        s.auxiliary.insert(v.path.clone());
                    }
                }
            }
        }
    }

    s.prepare_inputs(selected_rollouts);

    let files_to_scan = s.inputs.clone();
    for file in files_to_scan {
        s.path = file.path.clone();
        s.root = file.root;
        s.files += 1;
        if s.auxiliary.contains(&file.path) {
            continue;
        }
        if let Err(err) = s.process_file() {
            if !inventory {
                anyhow::bail!("{}: {}: {}", file.path, format, err);
            }
            s.diagnostics.push(Diagnostic {
                path: file.path,
                line: 0,
                reason: format!("{format}: {err}"),
            });
        }
    }

    let spawns: Vec<(String, String)> = s
        .spawn_parents
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (id, parent) in spawns {
        if let Some(&idx) = s.stream_map.get(&id) {
            let t = s.tr_mut(idx);
            if format == "grok" {
                t.parents.clear();
            }
            t.link(&parent, "subagent");
        }
    }
    Ok(s)
}

pub(crate) fn read_paths_with_options_impl<P: AsRef<Path>>(
    format: &str,
    targets: &[P],
    opts: &ReadOptions,
) -> anyhow::Result<ReadResult> {
    let mut s = scan_inputs(format, targets, false, opts.selected_rollouts.as_ref())?;
    if s.files == 0 {
        anyhow::bail!("no matching session artifacts in selected path");
    }
    let last_path = s.path.clone();
    let mut sessions: Vec<Session> = Vec::new();
    for t in &mut s.transcripts {
        if t.represented() {
            sessions.push(t.to_session(format, &last_path, opts));
        }
    }
    sessions.sort_by(|a, b| a.source_id.cmp(&b.source_id));
    Ok(ReadResult {
        diagnostics: s.diagnostics,
        files: s.files,
        sessions,
    })
}

pub(crate) fn inspect_impl<P: AsRef<Path>>(
    format: &str,
    targets: &[P],
) -> anyhow::Result<Inventory> {
    let s = scan_inputs(format, targets, true, None)?;
    let failed: HashSet<&str> = s.diagnostics.iter().map(|d| d.path.as_str()).collect();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut sessions = Vec::new();

    for t in &s.transcripts {
        if !t.represented() {
            continue;
        }
        let mut m = t.summary(format);
        for a in &m.artifacts {
            let file = a.split("!/").next().unwrap_or(a);
            claimed.insert(file.to_string());
            if failed.contains(file) {
                m.status = "incomplete".to_string();
            }
        }
        sessions.push(m);
    }

    let mut auxiliary = Vec::new();
    let mut unidentified = Vec::new();
    for a in &s.inputs {
        let is_ag_summary = (format == "antigravity" || format == "antigravity-cli")
            && Path::new(&a.path).file_name().and_then(|n| n.to_str())
                == Some("conversation_summaries.db");
        if s.auxiliary.contains(&a.path) || is_ag_summary {
            auxiliary.push(a.path.clone());
            continue;
        }
        if !claimed.contains(&to_slash(&a.path)) && !claimed.contains(&a.path) {
            unidentified.push(a.path.clone());
        }
    }
    sessions.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Inventory {
        format: format.to_string(),
        files: s.files,
        sessions,
        auxiliary,
        unidentified,
        diagnostics: s.diagnostics,
    })
}

pub(crate) fn read_from_offset_impl<P: AsRef<Path>>(
    format: &str,
    path_ref: P,
    start_offset: i64,
    prev_lines: usize,
    opts: &ReadOptions,
) -> anyhow::Result<OffsetReadResult> {
    let Some(f) = format_by_id(format) else {
        anyhow::bail!("unknown session format {:?}", format);
    };
    let path = path_ref.as_ref();
    let path_str = path.to_string_lossy().into_owned();
    let info = fs::metadata(path)?;
    let size = info.len() as i64;
    let mut tail_digest = tail_anchor_digest(path, size).unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    let mut is_plain_lines = ext == ".jsonl" || ext == ".ndjson";
    if claw_format(format) {
        let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if claw_file(base).is_some() && ext != ".zst" && ext != ".zstd" {
            is_plain_lines = true;
        }
    }

    let can_tail = is_plain_lines && start_offset > 0 && start_offset <= size;
    if can_tail && start_offset == size {
        return Ok(OffsetReadResult {
            result: ReadResult {
                diagnostics: Vec::new(),
                files: 1,
                sessions: Vec::new(),
            },
            new_offset: size,
            line_count: prev_lines,
            tail_anchor_digest: tail_digest,
            fell_back_full: false,
        });
    }

    if can_tail {
        if let Ok(mut fh) = File::open(path) {
            let delta_len = size - start_offset;
            if delta_len > 0 && (delta_len as usize) <= MAX_SNAPSHOT_BYTES {
                if fh.seek(SeekFrom::Start(start_offset as u64)).is_ok() {
                    let mut delta_bytes = Vec::with_capacity(delta_len as usize);
                    if fh
                        .take(delta_len as u64)
                        .read_to_end(&mut delta_bytes)
                        .is_ok()
                    {
                        let Some(last_nl) = delta_bytes.iter().rposition(|&b| b == b'\n') else {
                            let prev_digest =
                                tail_anchor_digest(path, start_offset).unwrap_or_default();
                            return Ok(OffsetReadResult {
                                result: ReadResult {
                                    diagnostics: Vec::new(),
                                    files: 1,
                                    sessions: Vec::new(),
                                },
                                new_offset: start_offset,
                                line_count: prev_lines,
                                tail_anchor_digest: prev_digest,
                                fell_back_full: false,
                            });
                        };
                        let complete_delta = &delta_bytes[..=last_nl];
                        let safe_end_offset = start_offset + complete_delta.len() as i64;
                        if !delta_requires_full_reparse(format, complete_delta) {
                            let mut sc = Scan::new(f, false);
                            sc.path = path_str.clone();
                            sc.files = 1;
                            sc.prepare_inputs(opts.selected_rollouts.as_ref());
                            let seeded_lr = seed_header(&mut sc, path);
                            let mut cursor = Cursor::new(complete_delta);
                            if sc
                                .lines_from_offset(&mut cursor, start_offset, prev_lines, seeded_lr)
                                .is_ok()
                            {
                                if sc.pending_only() {
                                    let anchor = tail_anchor_digest(path, start_offset)?;
                                    return Ok(OffsetReadResult {
                                        result: ReadResult {
                                            diagnostics: Vec::new(),
                                            files: 1,
                                            sessions: Vec::new(),
                                        },
                                        new_offset: start_offset,
                                        line_count: prev_lines,
                                        tail_anchor_digest: anchor,
                                        fell_back_full: false,
                                    });
                                }
                                let mut has_pending_or_synthetic = !sc.diagnostics.is_empty();
                                let mut sessions = Vec::new();
                                for t in &mut sc.transcripts {
                                    if !t.pending.is_empty() {
                                        has_pending_or_synthetic = true;
                                        break;
                                    }
                                    if t.represented() {
                                        let sess = t.to_session(format, &path_str, opts);
                                        if opts.final_replies_only
                                            && sess
                                                .records
                                                .first()
                                                .is_some_and(|r| r.role == "assistant")
                                        {
                                            has_pending_or_synthetic = true;
                                            break;
                                        }
                                        if sess.records.iter().any(|rec| {
                                            rec.native_msg_id.starts_with("ordinal-")
                                                || rec.id.starts_with("ordinal-")
                                        }) {
                                            has_pending_or_synthetic = true;
                                            break;
                                        }
                                        sessions.push(sess);
                                    }
                                }
                                if !has_pending_or_synthetic {
                                    sessions.sort_by(|a, b| a.source_id.cmp(&b.source_id));
                                    let safe_digest = tail_anchor_digest(path, safe_end_offset)
                                        .unwrap_or_default();
                                    let nl_count =
                                        complete_delta.iter().filter(|&&b| b == b'\n').count();
                                    return Ok(OffsetReadResult {
                                        result: ReadResult {
                                            diagnostics: sc.diagnostics,
                                            files: 1,
                                            sessions,
                                        },
                                        new_offset: safe_end_offset,
                                        line_count: prev_lines + nl_count,
                                        tail_anchor_digest: safe_digest,
                                        fell_back_full: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let res = read_paths_with_options_impl(format, &[path], opts)?;
    let mut safe_offset = size;
    let mut line_count = prev_lines;
    if is_plain_lines {
        safe_offset = last_complete_line_offset(path, size);
        if res.sessions.iter().any(|s| s.pending > 0) {
            safe_offset = 0;
        }
        line_count = count_file_lines_up_to(path, safe_offset);
        tail_digest = tail_anchor_digest(path, safe_offset).unwrap_or_default();
    }
    Ok(OffsetReadResult {
        result: res,
        new_offset: safe_offset,
        line_count,
        tail_anchor_digest: tail_digest,
        fell_back_full: true,
    })
}

fn count_file_lines_up_to(path: &Path, limit: i64) -> usize {
    if limit <= 0 {
        return 0;
    }
    let Ok(fh) = File::open(path) else {
        return 0;
    };
    let mut r = fh.take(limit as u64);
    let mut buf = [0u8; 32 * 1024];
    let mut count = 0usize;
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => count += buf[..n].iter().filter(|&&b| b == b'\n').count(),
            Err(_) => break,
        }
    }
    count
}

fn delta_requires_full_reparse(format: &str, delta: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"\"surfaceOp\"",
        b"\"session_rolled_back\"",
        b"\"UserMessagesDroppedFromHistory\"",
        b"\"UserMessagesFailedInHistory\"",
        b"\"type\":\"leaf\"",
        b"\"type\": \"leaf\"",
        b"\"parentUuid\"",
        b"\"parentId\"",
        b"\"parent_id\"",
    ];
    for marker in MARKERS {
        if delta.windows(marker.len()).any(|w| w == *marker) {
            return true;
        }
    }
    matches!(
        format,
        "deepseek-harness"
            | "vscode-copilot"
            | "positron"
            | "claude"
            | "openclaude"
            | "pi"
            | "omp"
            | "omo"
    )
}

fn seed_header(sc: &mut Scan, path: &Path) -> Option<LineReader> {
    let fh = File::open(path).ok()?;
    let mut br = BufReader::with_capacity(32768, fh);
    let mut line = Vec::new();
    let n = read_line_bounded(&mut br, &mut line, 1 << 20).ok()?;
    if n == 0 {
        return None;
    }
    let v = decode_bytes(trim_ascii_bytes(&line)).ok()?;
    if !v.is_object() {
        return None;
    }
    let mut lr = LineReader::default();
    lr.prepare(sc).ok()?;
    let _ = lr.accept(sc, &v);
    lr.tree.clear();
    lr.rollout_items.clear();
    lr.surface.clear();
    if let Some(t_idx) = lr.t_idx {
        let t = sc.tr_mut(t_idx);
        harvest_metadata(t, &v, decode_bytes);
        t.messages.clear();
        t.pending.clear();
        t.positions.clear();
    }
    Some(lr)
}
