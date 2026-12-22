use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::local_scanners::{detect_local_mime, file_path_to_uri};
use crate::schema::{
    content_sha256, CachedDocLines, CachedDocText, CachedReadFile, Store, StoreCache,
    SCHEMA_VERSION,
};
use crate::{
    deserialize_null_default, fi_inode, is_zero_i32, is_zero_isize, is_zero_usize,
    metadata_mtime_ns, IndexError,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolveRequest {
    #[serde(
        rename = "messageUid",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub message_uid: String,
    #[serde(
        rename = "startByte",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_isize"
    )]
    pub start_byte: isize,
    #[serde(
        rename = "endByte",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_isize"
    )]
    pub end_byte: isize,
    #[serde(
        rename = "expectedSha256",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub expected_sha256: String,
    #[serde(
        rename = "contextLines",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i32"
    )]
    pub context_lines: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMessage {
    #[serde(rename = "messageUid")]
    pub message_uid: String,
    pub ordinal: i32,
    pub role: String,
    #[serde(
        rename = "createdAt",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub created_at: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolveResult {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i32,
    #[serde(rename = "messageUid")]
    pub message_uid: String,
    #[serde(
        rename = "sourceKind",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub source_kind: String,
    #[serde(rename = "storeId", default, skip_serializing_if = "String::is_empty")]
    pub store_id: String,
    #[serde(
        rename = "deviceId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub device_id: String,
    #[serde(
        rename = "sessionUid",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub session_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(
        rename = "headingPath",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub heading_path: String,
    #[serde(rename = "startLine", default, skip_serializing_if = "is_zero_i32")]
    pub start_line: i32,
    #[serde(rename = "endLine", default, skip_serializing_if = "is_zero_i32")]
    pub end_line: i32,
    #[serde(
        rename = "createdAt",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub created_at: String,
    #[serde(
        rename = "sourcePath",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub source_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uri: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mime: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub anchor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(
        rename = "locatorKind",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub locator_kind: String,
    #[serde(
        rename = "sourceLocator",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub source_locator: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quote: String,
    #[serde(
        rename = "fullText",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub full_text: String,
    #[serde(
        rename = "startByte",
        default,
        skip_serializing_if = "is_zero_usize"
    )]
    pub start_byte: usize,
    #[serde(rename = "endByte", default, skip_serializing_if = "is_zero_usize")]
    pub end_byte: usize,
    #[serde(rename = "byteLen", default, skip_serializing_if = "is_zero_usize")]
    pub byte_len: usize,
    #[serde(
        rename = "contentSha256",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub content_sha256: String,
    pub status: String,
    #[serde(rename = "hashVerified")]
    pub hash_verified: bool,
    #[serde(
        rename = "rawSourceLine",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub raw_source_line: String,
    #[serde(
        rename = "contextBefore",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub context_before: Vec<ContextMessage>,
    #[serde(
        rename = "contextAfter",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub context_after: Vec<ContextMessage>,
}

impl Store {
    pub fn resolve(&self, req: &ResolveRequest) -> Result<ResolveResult, IndexError> {
        let mut res = ResolveResult {
            schema_version: SCHEMA_VERSION,
            message_uid: req.message_uid.clone(),
            status: "missing".to_string(),
            ..Default::default()
        };
        if req.message_uid.trim().is_empty() {
            return Err(IndexError::msg("resolve: message_uid is required"));
        }
        if req.message_uid.starts_with("docsec:") {
            if let Some(doc_res) = self.resolve_doc_section(req)? {
                return Ok(doc_res);
            }
        }

        let (row_opt, mut ctx_before, mut ctx_after) = {
            let conn = self.db.lock();
            let mut stmt = conn.prepare_cached(
                "SELECT m.session_uid,s.agent,s.cwd,s.device_id,s.store_id,m.ordinal,m.role,m.created_at,m.dialogue_text,m.byte_len,m.content_sha256,m.locator_kind,m.source_locator,f.path FROM idx_messages m JOIN idx_sessions s ON s.session_uid=m.session_uid LEFT JOIN idx_files f ON f.file_id=m.source_file_id WHERE m.message_uid=?1",
            )?;
            let row = stmt
                .query_row(params![req.message_uid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i32>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, Option<String>>(13)?,
                    ))
                })
                .optional()?;
            drop(stmt);
            let mut cb = Vec::new();
            let mut ca = Vec::new();
            if let Some((ref suid, _, _, _, _, ord, _, _, _, _, _, _, _, _)) = row {
                if req.context_lines > 0 {
                    (cb, ca) = fetch_neighbor_context_conn(&conn, suid, ord, req.context_lines);
                }
            }
            (row, cb, ca)
        };

        let Some((
            session_uid,
            agent,
            cwd,
            device_id,
            store_id,
            _ord,
            role,
            created_at,
            full_text,
            byte_len,
            content_sha,
            locator_kind,
            loc_json,
            src_path_opt,
        )) = row_opt
        else {
            if !req.message_uid.starts_with("docsec:") {
                if let Some(doc_res) = self.resolve_doc_section(req)? {
                    return Ok(doc_res);
                }
            }
            return Ok(res);
        };

        res.session_uid = session_uid;
        res.agent = agent;
        res.cwd = cwd;
        res.device_id = device_id;
        res.store_id = store_id;
        res.role = role;
        res.created_at = created_at;
        res.full_text = full_text;
        res.byte_len = byte_len.max(0) as usize;
        res.content_sha256 = content_sha;
        res.locator_kind = locator_kind;
        res.source_kind = "chat".to_string();
        res.source_path = src_path_opt.unwrap_or_default();

        let is_virtual_edge = res.source_path.starts_with("edge://");
        if !res.source_path.is_empty() {
            res.uri = if is_virtual_edge {
                res.source_path.clone()
            } else {
                file_path_to_uri(&res.source_path)
            };
        }
        res.mime = "application/vnd.mnemon.session".to_string();
        let has_loc_map = if let Ok(map) = serde_json::from_str::<BTreeMap<String, Value>>(&loc_json)
        {
            res.source_locator = map;
            true
        } else {
            false
        };

        let req_sb = req.start_byte.max(0) as usize;
        let req_eb = req.end_byte.max(0) as usize;
        let eb = if req_eb == 0 || req_eb > res.full_text.len() {
            res.full_text.len()
        } else {
            req_eb
        };
        let sb = req_sb.min(eb);
        res.start_byte = sb;
        res.end_byte = eb;
        res.quote = slice_bytes_utf8_safe(&res.full_text, sb, eb);

        let mut verified = req.expected_sha256.is_empty()
            || req
                .expected_sha256
                .eq_ignore_ascii_case(&res.content_sha256);
        let mut missing_file = false;
        if res.locator_kind == "jsonl_offset"
            && !res.source_path.is_empty()
            && !is_virtual_edge
            && has_loc_map
        {
            let (raw_line, ok, missing) =
                self.read_cached_jsonl_byte_range(&res.source_path, &res.source_locator);
            if missing {
                verified = false;
                missing_file = true;
            } else if ok {
                let (line, matches) = verify_jsonl_quote(&raw_line, &res.quote);
                res.raw_source_line = line;
                verified = verified && matches;
            } else {
                verified = false;
            }
        }
        res.hash_verified = verified;
        res.status = if verified {
            "verified".to_string()
        } else if missing_file {
            "missing".to_string()
        } else {
            "modified".to_string()
        };
        if req.context_lines > 0 {
            res.context_before = std::mem::take(&mut ctx_before);
            res.context_after = std::mem::take(&mut ctx_after);
        }
        Ok(res)
    }

    fn resolve_doc_section(&self, req: &ResolveRequest) -> Result<Option<ResolveResult>, IndexError> {
        let mut res = ResolveResult {
            schema_version: SCHEMA_VERSION,
            message_uid: req.message_uid.clone(),
            source_kind: "wiki_md".to_string(),
            locator_kind: "md_heading".to_string(),
            status: "missing".to_string(),
            ..Default::default()
        };

        let (row_opt, mut doc_before, mut doc_after) = {
            let conn = self.db.lock();
            let Ok(mut stmt) = conn.prepare_cached(
                "SELECT d.doc_id,d.store_id,d.device_id,d.path,d.uri,d.mime,d.provider,d.workspace_key,d.title,d.updated_at,sec.ordinal,sec.heading_path,sec.start_line,sec.end_line,sec.anchor,sec.meta_json,sec.content_text,sec.content_sha256
		FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE sec.section_uid=?1",
            ) else {
                return Ok(None);
            };
            let row = match stmt
                .query_row(params![req.message_uid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, i32>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, i32>(12)?,
                        r.get::<_, i32>(13)?,
                        r.get::<_, String>(14)?,
                        r.get::<_, String>(15)?,
                        r.get::<_, String>(16)?,
                        r.get::<_, String>(17)?,
                    ))
                })
                .optional()
            {
                Ok(opt) => opt,
                Err(_) => return Ok(None),
            };
            drop(stmt);
            let mut cb = Vec::new();
            let mut ca = Vec::new();
            if let Some((ref doc_id, _, _, _, _, _, _, _, _, _, ord, _, _, _, _, _, _, _)) = row {
                if req.context_lines > 0 && ord > 0 {
                    (cb, ca) =
                        fetch_neighbor_doc_sections_conn(&conn, doc_id, ord, req.context_lines);
                }
            }
            (row, cb, ca)
        };

        let Some((
            doc_id,
            store_id,
            device_id,
            source_path,
            uri,
            mime_type,
            provider,
            cwd,
            title,
            updated_at,
            ord,
            heading_path,
            start_line,
            end_line,
            anchor,
            meta_json,
            full_text,
            content_sha,
        )) = row_opt
        else {
            return Ok(None);
        };

        res.store_id = store_id;
        res.device_id = device_id;
        res.source_path = source_path;
        res.cwd = cwd;
        res.heading_path = heading_path;
        res.start_line = start_line;
        res.end_line = end_line;
        res.full_text = full_text;
        res.content_sha256 = content_sha;
        res.session_uid = doc_id.clone();
        res.uri = if uri.is_empty() && !res.source_path.is_empty() {
            file_path_to_uri(&res.source_path)
        } else {
            uri
        };
        res.mime = if mime_type.is_empty() {
            detect_local_mime(&res.source_path).to_string()
        } else {
            mime_type
        };
        res.title = title.clone();
        res.anchor = anchor;
        res.agent = if !provider.is_empty() {
            provider
        } else if res.mime == "application/pdf" {
            "PDF".to_string()
        } else if res.mime.starts_with("image/") {
            "Image".to_string()
        } else if res.mime == "application/vnd.sqlite3" {
            "SQLite".to_string()
        } else {
            "markdown".to_string()
        };

        let (sk, lk) = if res.mime == "application/pdf" {
            ("local_pdf", "pdf_page")
        } else if res.mime.starts_with("image/") {
            ("local_image", "image_ocr")
        } else if res.mime == "application/vnd.sqlite3" {
            ("ext_sqlite", "sqlite_row")
        } else {
            ("wiki_md", "md_heading")
        };
        res.source_kind = sk.to_string();
        res.locator_kind = lk.to_string();
        res.role = "document".to_string();
        res.created_at = updated_at;
        res.byte_len = res.full_text.len();

        let mut sl = BTreeMap::new();
        sl.insert("anchor".to_string(), json!(res.anchor));
        sl.insert("docId".to_string(), json!(doc_id));
        sl.insert("endLine".to_string(), json!(res.end_line));
        sl.insert("headingPath".to_string(), json!(res.heading_path));
        sl.insert("mime".to_string(), json!(res.mime));
        sl.insert("startLine".to_string(), json!(res.start_line));
        sl.insert("title".to_string(), json!(title));
        sl.insert("uri".to_string(), json!(res.uri));
        if !meta_json.is_empty() && meta_json != "{}" {
            if let Ok(m) = serde_json::from_str::<Value>(&meta_json) {
                if m.is_object() {
                    sl.insert("meta".to_string(), m);
                }
            }
        }
        res.source_locator = sl;

        let req_sb = req.start_byte.max(0) as usize;
        let req_eb = req.end_byte.max(0) as usize;
        let eb = if req_eb == 0 || req_eb > res.full_text.len() {
            res.full_text.len()
        } else {
            req_eb
        };
        let sb = req_sb.min(eb);
        res.start_byte = sb;
        res.end_byte = eb;
        res.quote = slice_bytes_utf8_safe(&res.full_text, sb, eb);

        let mut verified = req.expected_sha256.is_empty()
            || req
                .expected_sha256
                .eq_ignore_ascii_case(&res.content_sha256);
        if !res.source_path.is_empty() {
            if res.mime == "text/markdown" || res.mime == "text/plain" {
            match self.read_cached_doc_slice(&res.source_path, res.start_line, res.end_line) {
                    Err((_, missing)) => {
                        if missing {
                            res.status = "missing".to_string();
                            res.hash_verified = false;
                            return Ok(Some(res));
                        }
                        verified = false;
                    }
                    Ok(Some(slice_trimmed)) => {
                        verified = verified
                            && content_sha256(&slice_trimmed)
                                .eq_ignore_ascii_case(&res.content_sha256);
                        res.raw_source_line = slice_trimmed;
                    }
                    Ok(None) => {
                        verified = false;
                    }
                }
            } else if let Err(e) = fs::metadata(&res.source_path) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    res.status = "missing".to_string();
                    res.hash_verified = false;
                    return Ok(Some(res));
                }
            }
        }
        res.hash_verified = verified;
        res.status = if verified {
            "verified".to_string()
        } else {
            "modified".to_string()
        };
        if req.context_lines > 0 && ord > 0 {
            res.context_before = std::mem::take(&mut doc_before);
            res.context_after = std::mem::take(&mut doc_after);
        }
        Ok(Some(res))
    }

    fn read_cached_jsonl_byte_range(
        &self,
        path: &str,
        loc: &BTreeMap<String, Value>,
    ) -> (String, bool, bool) {
        let p = Path::new(path);
        let fi = match fs::metadata(p) {
            Ok(m) => m,
            Err(e) => {
                let mut cache = self.mu.lock();
                evict_cached_file_locked(&mut cache, path);
                return (
                    String::new(),
                    false,
                    e.kind() == std::io::ErrorKind::NotFound,
                );
            }
        };
        let Some(off_val) = loc.get("byteOffset").and_then(val_as_i64) else {
            return (String::new(), false, false);
        };
        let Some(len_val) = loc.get("byteLen").and_then(val_as_i64) else {
            return (String::new(), false, false);
        };
        if off_val < 0 || len_val <= 0 || len_val > (4 << 20) {
            return (String::new(), false, false);
        }
        let ino = fi_inode(p, &fi);
        let mut buf = vec![0u8; len_val as usize];
        let mut cache = self.mu.lock();
        let needs_open = match cache.file_cache.get(path) {
            None => true,
            Some(cf) => ino != 0 && cf.inode != ino,
        };
        if needs_open {
            evict_cached_file_locked(&mut cache, path);
            while cache.file_cache_order.len() >= 16 {
                let oldest = cache.file_cache_order[0].clone();
                evict_cached_file_locked(&mut cache, &oldest);
            }
            let fh = match File::open(p) {
                Ok(f) => f,
                Err(e) => {
                    return (
                        String::new(),
                        false,
                        e.kind() == std::io::ErrorKind::NotFound,
                    )
                }
            };
            cache
                .file_cache
                .insert(path.to_string(), CachedReadFile { inode: ino, fh });
            cache.file_cache_order.push(path.to_string());
        }
        let Some(cf) = cache.file_cache.get(path) else {
            return (String::new(), false, false);
        };
        let read_res = read_at_bytes(&cf.fh, &mut buf, off_val as u64);
        drop(cache);
        match read_res {
            Ok(n) if n > 0 => (
                String::from_utf8_lossy(&buf[..n]).trim().to_string(),
                true,
                false,
            ),
            _ => (String::new(), false, false),
        }
    }

    fn read_cached_doc_slice(
        &self,
        path: &str,
        start_line: i32,
        end_line: i32,
    ) -> Result<Option<String>, (std::io::Error, bool)> {
        let p = Path::new(path);
        let fi = match fs::metadata(p) {
            Ok(m) => m,
            Err(e) => {
                let mut cache = self.mu.lock();
                evict_cached_doc_locked(&mut cache, path);
                let missing = e.kind() == std::io::ErrorKind::NotFound;
                return Err((e, missing));
            }
        };
        let ino = fi_inode(p, &fi);
        let sz = fi.len() as i64;
        let mt = metadata_mtime_ns(&fi);
        {
            let cache = self.mu.lock();
            if let Some(ent) = cache.doc_cache.get(path) {
                if ent.size == sz && ent.mtime_ns == mt && (ino == 0 || ent.inode == ino) {
                    return Ok(slice_doc_lines(
                        &ent.doc.text,
                        &ent.doc.line_starts,
                        start_line,
                        end_line,
                    ));
                }
            }
        }
        let raw = match fs::read(p) {
            Ok(b) => b,
            Err(e) => {
                let mut cache = self.mu.lock();
                evict_cached_doc_locked(&mut cache, path);
                let missing = e.kind() == std::io::ErrorKind::NotFound;
                return Err((e, missing));
            }
        };
        let mut text = String::from_utf8_lossy(&raw).into_owned();
        if text.contains('\r') {
            text = text.replace("\r\n", "\n");
        }
        if raw.len() <= (2 << 20) {
            let mut starts = Vec::with_capacity((text.len() / 48).max(16));
            starts.push(0usize);
            for (idx, b) in text.bytes().enumerate() {
                if b == b'\n' {
                    starts.push(idx + 1);
                }
            }
            let out = slice_doc_lines(&text, &starts, start_line, end_line);
            let doc = CachedDocText {
                text: Arc::new(text),
                line_starts: Arc::new(starts),
            };
            let mut cache = self.mu.lock();
            evict_cached_doc_locked(&mut cache, path);
            while cache.doc_cache_order.len() >= 16
                || (cache.doc_cache_bytes + raw.len() > (4 << 20)
                    && !cache.doc_cache_order.is_empty())
            {
                let oldest = cache.doc_cache_order[0].clone();
                evict_cached_doc_locked(&mut cache, &oldest);
            }
            cache.doc_cache.insert(
                path.to_string(),
                CachedDocLines {
                    inode: ino,
                    size: sz,
                    mtime_ns: mt,
                    byte_len: raw.len(),
                    doc,
                },
            );
            cache.doc_cache_order.push(path.to_string());
            cache.doc_cache_bytes += raw.len();
            return Ok(out);
        }

        if start_line < 1 {
            return Ok(None);
        }
        let want_start = start_line as usize;
        let want_end = end_line.max(start_line) as usize;
        let mut cur_line = 1usize;
        let mut byte_start: Option<usize> = if want_start == 1 { Some(0) } else { None };
        let mut byte_end: Option<usize> = None;
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                if cur_line == want_end {
                    byte_end = Some(idx);
                    break;
                }
                cur_line += 1;
                if cur_line == want_start {
                    byte_start = Some(idx + 1);
                }
            }
        }
        let Some(bs) = byte_start else {
            return Ok(None);
        };
        let be = byte_end.unwrap_or(text.len());
        Ok(Some(text[bs..be].trim().to_string()))
    }
}

fn slice_doc_lines(
    text: &str,
    line_starts: &[usize],
    start_line: i32,
    end_line: i32,
) -> Option<String> {
    let num_lines = line_starts.len();
    if start_line < 1 || (start_line as usize) > num_lines {
        return None;
    }
    let s_idx = start_line as usize;
    let e_idx = (end_line.max(start_line) as usize).min(num_lines);
    let bs = line_starts[s_idx - 1];
    let be = if e_idx < num_lines {
        line_starts[e_idx].saturating_sub(1)
    } else {
        text.len()
    };
    Some(text[bs..be].trim().to_string())
}

fn fetch_neighbor_context_conn(
    conn: &rusqlite::Connection,
    session_uid: &str,
    ord: i32,
    ctx: i32,
) -> (Vec<ContextMessage>, Vec<ContextMessage>) {
    if ctx <= 0 {
        return (Vec::new(), Vec::new());
    }
    let has_before = (ord - 1) > 0;
    let has_after = (ord.saturating_add(ctx)) > 0;
    if !has_before && !has_after {
        return (Vec::new(), Vec::new());
    }
    let lo = if has_before {
        ord.saturating_sub(ctx)
    } else {
        ord.saturating_add(1)
    };
    let hi = if has_after {
        ord.saturating_add(ctx)
    } else {
        ord - 1
    };
    if hi < lo {
        return (Vec::new(), Vec::new());
    }
    let Ok(mut stmt) = conn.prepare_cached(
        "SELECT message_uid,ordinal,role,created_at,dialogue_text FROM idx_messages WHERE session_uid=?1 AND ordinal BETWEEN ?2 AND ?3 AND ordinal<>?4 ORDER BY ordinal ASC",
    ) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(rows) = stmt.query_map(params![session_uid, lo, hi, ord], |r| {
        Ok(ContextMessage {
            message_uid: r.get(0)?,
            ordinal: r.get(1)?,
            role: r.get(2)?,
            created_at: r.get(3)?,
            text: r.get(4)?,
        })
    }) else {
        return (Vec::new(), Vec::new());
    };
    let mut before = Vec::with_capacity(ctx as usize);
    let mut after = Vec::with_capacity(ctx as usize);
    for cm in rows.flatten() {
        if cm.ordinal < ord && has_before {
            before.push(cm);
        } else if cm.ordinal > ord && has_after {
            after.push(cm);
        }
    }
    (before, after)
}

fn fetch_neighbor_doc_sections_conn(
    conn: &rusqlite::Connection,
    doc_id: &str,
    ord: i32,
    ctx: i32,
) -> (Vec<ContextMessage>, Vec<ContextMessage>) {
    if ctx <= 0 || ord <= 0 {
        return (Vec::new(), Vec::new());
    }
    let has_before = (ord - 1) > 0;
    let lo = if has_before {
        ord.saturating_sub(ctx)
    } else {
        ord.saturating_add(1)
    };
    let hi = ord.saturating_add(ctx);
    let Ok(mut stmt) = conn.prepare_cached(
        "SELECT section_uid,ordinal,content_text FROM idx_doc_sections WHERE doc_id=?1 AND ordinal BETWEEN ?2 AND ?3 AND ordinal<>?4 ORDER BY ordinal ASC",
    ) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(rows) = stmt.query_map(params![doc_id, lo, hi, ord], |r| {
        Ok(ContextMessage {
            message_uid: r.get(0)?,
            ordinal: r.get(1)?,
            role: "document".to_string(),
            created_at: String::new(),
            text: r.get(2)?,
        })
    }) else {
        return (Vec::new(), Vec::new());
    };
    let mut before = Vec::with_capacity(ctx as usize);
    let mut after = Vec::with_capacity(ctx as usize);
    for cm in rows.flatten() {
        if cm.ordinal < ord && has_before {
            before.push(cm);
        } else if cm.ordinal > ord {
            after.push(cm);
        }
    }
    (before, after)
}

fn val_as_i64(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        Some(i)
    } else {
        v.as_f64().map(|f| f as i64)
    }
}

#[cfg(unix)]
fn read_at_bytes(fh: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut total = 0usize;
    while total < buf.len() {
        let n = fh.read_at(&mut buf[total..], offset + total as u64)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

#[cfg(windows)]
fn read_at_bytes(fh: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut total = 0usize;
    while total < buf.len() {
        let n = fh.seek_read(&mut buf[total..], offset + total as u64)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn evict_cached_file_locked(cache: &mut StoreCache, path: &str) {
    if cache.file_cache.remove(path).is_some() {
        cache.file_cache_order.retain(|p| p != path);
    }
}

fn evict_cached_doc_locked(cache: &mut StoreCache, path: &str) {
    if let Some(ent) = cache.doc_cache.remove(path) {
        cache.doc_cache_bytes = cache.doc_cache_bytes.saturating_sub(ent.byte_len);
        cache.doc_cache_order.retain(|p| p != path);
    }
}

pub fn slice_bytes_utf8_safe(s: &str, mut start: usize, mut end: usize) -> String {
    if start == 0 && end >= s.len() {
        return s.to_string();
    }
    end = end.min(s.len());
    while start > 0 && start < s.len() && !s.is_char_boundary(start) {
        start -= 1;
    }
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    if start >= end {
        return String::new();
    }
    s[start..end].to_string()
}

fn verify_jsonl_quote(raw_line: &str, quote: &str) -> (String, bool) {
    let Ok(parsed) = serde_json::from_str::<Value>(raw_line) else {
        return (String::new(), false);
    };
    let mut was_masked = false;
    if !quote.contains('\n') {
        let mut matched = quote.is_empty();
        scan_jsonl_single_quote(&parsed, quote, &mut matched, &mut was_masked);
        let out_raw_line = if was_masked {
            String::new()
        } else {
            raw_line.to_string()
        };
        return (out_raw_line, matched);
    }
    let mut values: Vec<String> = Vec::with_capacity(16);
    collect_jsonl_strings(&parsed, &mut values, &mut was_masked);
    let out_raw_line = if was_masked {
        String::new()
    } else {
        raw_line.to_string()
    };
    let contains = |part: &str| -> bool { values.iter().any(|t| t.contains(part)) };
    if quote.is_empty() || contains(quote) {
        return (out_raw_line, true);
    }
    let mut matched = false;
    for part in quote.split('\n') {
        let p = part.trim();
        if !p.is_empty() {
            if !contains(p) {
                return (out_raw_line, false);
            }
            matched = true;
        }
    }
    (out_raw_line, matched)
}

fn scan_jsonl_single_quote(v: &Value, quote: &str, matched: &mut bool, was_masked: &mut bool) {
    if *matched && *was_masked {
        return;
    }
    match v {
        Value::String(x) => {
            if !x.is_empty() {
                let text = sessioninput::indexed_message_text_cow(x);
                if text.as_ref() != x.as_str() {
                    *was_masked = true;
                }
                if !*matched && text.contains(quote) {
                    *matched = true;
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_jsonl_single_quote(item, quote, matched, was_masked);
                if *matched && *was_masked {
                    return;
                }
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                scan_jsonl_single_quote(item, quote, matched, was_masked);
                if *matched && *was_masked {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn collect_jsonl_strings(v: &Value, values: &mut Vec<String>, was_masked: &mut bool) {
    match v {
        Value::String(x) => {
            if !x.is_empty() {
                let text = sessioninput::indexed_message_text_cow(x);
                if text.as_ref() != x.as_str() {
                    *was_masked = true;
                }
                values.push(text.into_owned());
            } else {
                values.push(String::new());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_jsonl_strings(item, values, was_masked);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_jsonl_strings(item, values, was_masked);
            }
        }
        _ => {}
    }
}
