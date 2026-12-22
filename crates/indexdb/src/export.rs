use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use sessioninput::Format;

use crate::schema::{content_sha256, SessionInput};
use crate::sync::{
    export_sessions, project_export, read_session_log, walk_source_root, CandidateFile, SourceRoot,
};
use crate::{
    compute_sqlite_watermark, deserialize_null_default, is_zero_i64, is_zero_isize, is_zero_usize,
    slash_path, CancelToken, IndexError,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportRequest {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub sources: Vec<SourceRoot>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub checkpoints: BTreeMap<String, ExportCheckpoint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportCheckpoint {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub version: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub inode: i64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub offset: i64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_isize"
    )]
    pub lines: isize,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub anchor: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub sessions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionChanges {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub snapshots: Vec<SessionInput>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub appends: Vec<SessionInput>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub checkpoints: BTreeMap<String, ExportCheckpoint>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub failed: usize,
}

struct ExportGroup {
    key: String,
    files: Vec<CandidateFile>,
    tail: bool,
}

fn export_groups(cancel: &CancelToken, src: &SourceRoot, f: &Format) -> Vec<ExportGroup> {
    let (files, _) = walk_source_root(cancel, src, 0, "", "", None);
    let mut groups: Vec<ExportGroup> = Vec::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    for file in files {
        if file.size == 0 || !sessioninput::matches_file(&f.id, &slash_path(&file.path)) {
            continue;
        }
        let shared = f.snapshot_group(&file.path);
        let name = if shared.is_empty() {
            file.path.clone()
        } else {
            shared.clone()
        };
        let idx = if let Some(&i) = by_id.get(&name) {
            i
        } else {
            let i = groups.len();
            by_id.insert(name.clone(), i);
            groups.push(ExportGroup {
                key: content_sha256(&format!("{}\0{}", f.id, name)),
                files: Vec::new(),
                tail: shared.is_empty() && file.format_kind == "jsonl",
            });
            i
        };
        groups[idx].files.push(file);
    }
    groups
}

impl ExportGroup {
    fn version(&self) -> String {
        use std::fmt::Write as _;
        let mut b = String::with_capacity(self.files.len() * 96);
        for cf in &self.files {
            let _ = write!(b, "{}\0{}:{}:{}", cf.path, cf.inode, cf.size, cf.mtime_ns);
            if cf.format_kind == "sqlite" {
                b.push_str(&compute_sqlite_watermark(&cf.path, cf.size, cf.mtime_ns));
            }
            b.push('\0');
        }
        content_sha256(&b)
    }

    fn read(
        &self,
        prev: &ExportCheckpoint,
        next: &mut ExportCheckpoint,
    ) -> Result<(Vec<SessionInput>, bool), IndexError> {
        let file = &self.files[0];
        if self.tail {
            next.inode = file.inode;
            let delta = read_session_log(
                file,
                prev.inode,
                prev.offset,
                prev.lines.max(0) as usize,
                &prev.anchor,
            )?;
            next.offset = delta.new_offset;
            next.lines = delta.line_count as isize;
            next.anchor = delta.tail_anchor_digest;
            let sessions = project_export(delta.result)?;
            return Ok((sessions, delta.fell_back_full));
        }
        let paths: Vec<String> = self.files.iter().map(|f| f.path.clone()).collect();
        let mut sessions = export_sessions(&file.agent, &paths)?;
        if file.format_kind == "sqlite" {
            let mut sess_hashes = BTreeMap::new();
            let mut changed = Vec::new();
            for s in sessions.drain(..) {
                let raw = go_json_marshal_string(&s)?;
                let hash = content_sha256(&raw);
                let prev_hash = prev.sessions.get(&s.session_uid).map(|x| x.as_str());
                sess_hashes.insert(s.session_uid.clone(), hash.clone());
                if prev_hash != Some(hash.as_str()) {
                    changed.push(s);
                }
            }
            next.sessions = sess_hashes;
            sessions = changed;
        }
        Ok((sessions, true))
    }
}

fn go_json_marshal_string<T: Serialize>(val: &T) -> Result<String, IndexError> {
    let s = serde_json::to_string(val)?;
    if !s.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return Ok(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

pub fn export_changes(
    cancel: &CancelToken,
    req: &ExportRequest,
) -> Result<SessionChanges, IndexError> {
    let mut out = SessionChanges::default();
    let mut pending_groups: Vec<(ExportGroup, ExportCheckpoint, ExportCheckpoint)> = Vec::new();

    for src in &req.sources {
        let Some(f) = sessioninput::format_by_id(&src.agent) else {
            out.failed += 1;
            continue;
        };
        for mut g in export_groups(cancel, src, &f) {
            cancel.check()?;
            g.files.sort_by(|a, b| a.path.cmp(&b.path));
            let prev = req.checkpoints.get(&g.key).cloned().unwrap_or_default();
            let next = ExportCheckpoint {
                version: g.version(),
                ..Default::default()
            };
            if next.version == prev.version {
                continue;
            }
            pending_groups.push((g, prev, next));
        }
    }

    if pending_groups.len() <= 1 {
        for (g, prev, mut next) in pending_groups {
            cancel.check()?;
            let (sessions, full) = match g.read(&prev, &mut next) {
                Ok(v) => v,
                Err(_) => {
                    out.failed += 1;
                    continue;
                }
            };
            out.checkpoints.insert(g.key, next);
            if full {
                out.snapshots.extend(sessions);
            } else {
                out.appends.extend(sessions);
            }
            if out.snapshots.len() + out.appends.len() >= 50 {
                cancel.check()?;
                return Ok(out);
            }
        }
        cancel.check()?;
        return Ok(out);
    }

    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);

    const WINDOW_SIZE: usize = 32;
    for chunk in pending_groups.chunks_mut(WINDOW_SIZE) {
        cancel.check()?;
        let n_chunk = chunk.len();
        let workers = max_workers.min(n_chunk);
        let mut results: Vec<Option<Result<(Vec<SessionInput>, bool, ExportCheckpoint), IndexError>>> =
            (0..n_chunk).map(|_| None).collect();

        if workers <= 1 {
            for (i, (g, prev, next)) in chunk.iter_mut().enumerate() {
                let mut cp = next.clone();
                results[i] = Some(g.read(prev, &mut cp).map(|(s, full)| (s, full, cp)));
            }
        } else {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let chunk_ref: &[(ExportGroup, ExportCheckpoint, ExportCheckpoint)] = chunk;
            let out_slots = parking_lot::Mutex::new(&mut results);
            std::thread::scope(|s| {
                for _ in 0..workers {
                    let idx_ref = &next_idx;
                    let slots_ref = &out_slots;
                    s.spawn(move || loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n_chunk {
                            break;
                        }
                        let (g, prev, next_base) = &chunk_ref[i];
                        let mut cp = next_base.clone();
                        let res = g.read(prev, &mut cp).map(|(sess, full)| (sess, full, cp));
                        slots_ref.lock()[i] = Some(res);
                    });
                }
            });
        }

        for (i, (g, _, _)) in chunk.iter().enumerate() {
            cancel.check()?;
            let Some(res) = results[i].take() else {
                cancel.check()?;
                continue;
            };
            let (sessions, full, next) = match res {
                Ok(v) => v,
                Err(_) => {
                    out.failed += 1;
                    continue;
                }
            };
            out.checkpoints.insert(g.key.clone(), next);
            if full {
                out.snapshots.extend(sessions);
            } else {
                out.appends.extend(sessions);
            }
            if out.snapshots.len() + out.appends.len() >= 50 {
                cancel.check()?;
                return Ok(out);
            }
        }
    }

    cancel.check()?;
    Ok(out)
}
