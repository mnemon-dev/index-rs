use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use flate2::read::ZlibDecoder;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::schema::{
    bytes_sha256_16, content_sha256, dedup_strings, open_ro_uri_conn, sqlite_uri, user_home_dir,
    Store, SCHEMA_VERSION,
};
use crate::sqlguard::canonical_cwd;
use crate::v3_unified::{
    file_stem_fallback, parse_atx_heading, DocumentInput, DocumentSectionInput, IngestBatch,
    IngestResult, RouteStore,
};
use crate::{compute_sqlite_watermark, fi_uri, is_false, metadata_mtime_ns, IndexError};

const PDF_TEXT_VERSION: i32 = 2;
const MAX_PDF_ZLIB_BYTES: usize = 2 << 20;
const MAX_VLM_RAW_BYTES: usize = 12 << 20;
const MAX_VLM_RESP_BYTES: usize = 512 << 10;

#[derive(Clone, Copy)]
enum LocalScanner {
    MarkdownText,
    Pdf,
    Image,
}

impl LocalScanner {
    fn matches(self, _path: &str, mime: &str) -> bool {
        match self {
            Self::MarkdownText => mime == "text/markdown" || mime == "text/plain",
            Self::Pdf => mime == "application/pdf",
            Self::Image => mime.starts_with("image/"),
        }
    }

    fn extract(
        self,
        path: &str,
        mime: &str,
        raw: &[u8],
    ) -> Result<(String, String, String, Vec<DocumentSectionInput>), IndexError> {
        match self {
            Self::MarkdownText => extract_markdown_or_text(path, mime, raw),
            Self::Pdf => extract_pdf_content(path, raw),
            Self::Image => extract_image_content(path, mime, raw),
        }
    }
}

const DEFAULT_LOCAL_SCANNERS: [LocalScanner; 3] = [
    LocalScanner::MarkdownText,
    LocalScanner::Pdf,
    LocalScanner::Image,
];

fn find_local_scanner(path: &str, mime: &str) -> Option<LocalScanner> {
    DEFAULT_LOCAL_SCANNERS
        .into_iter()
        .find(|sc| sc.matches(path, mime))
}

fn filepath_ext(path: &str) -> &str {
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if b == b'/' || b == std::path::MAIN_SEPARATOR as u8 {
            return "";
        }
        if b == b'.' {
            return &path[i..];
        }
    }
    ""
}

fn filepath_base(path: &str) -> &str {
    if path.is_empty() {
        return ".";
    }
    let trimmed = path.trim_end_matches(['/', std::path::MAIN_SEPARATOR]);
    if trimmed.is_empty() {
        return std::path::MAIN_SEPARATOR_STR;
    }
    match trimmed.rfind(['/', std::path::MAIN_SEPARATOR]) {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

pub(crate) fn file_path_to_uri(path: &str) -> String {
    let p = path.trim();
    if p.is_empty() {
        return String::new();
    }
    let low = p.to_lowercase();
    for prefix in [
        "file://",
        "http://",
        "https://",
        "mcp://",
        "mnemon://",
        "mailto:",
    ] {
        if low.starts_with(prefix) {
            return p.to_string();
        }
    }
    fi_uri(p, "")
}

pub(crate) fn detect_local_mime(path: &str) -> &'static str {
    let ext = filepath_ext(path.trim()).to_ascii_lowercase();
    match ext.as_str() {
        ".md" | ".markdown" | ".mdx" => "text/markdown",
        ".txt" | ".log" => "text/plain",
        ".pdf" => "application/pdf",
        ".png" => "image/png",
        ".jpg" | ".jpeg" => "image/jpeg",
        ".webp" => "image/webp",
        ".gif" => "image/gif",
        ".heic" => "image/heic",
        ".mp4" | ".m4v" => "video/mp4",
        ".mov" => "video/quicktime",
        ".mp3" => "audio/mpeg",
        ".m4a" => "audio/mp4",
        ".wav" => "audio/wav",
        ".db" | ".sqlite" | ".sqlite3" => "application/vnd.sqlite3",
        ".json" => "application/json",
        _ => "application/octet-stream",
    }
}

pub(crate) fn expand_user_home_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    let p = without_scheme.trim();
    if p == "~" || p.starts_with("~/") {
        if let Ok(home) = user_home_dir() {
            let home_str = home.to_string_lossy();
            if !home_str.is_empty() {
                if p == "~" {
                    return home_str.into_owned();
                }
                let rel = p[2..].trim_start_matches(['/', '\\']);
                if rel.is_empty() {
                    return fileidentity::clean_native(&home_str);
                }
                return fileidentity::clean_native(&home.join(rel).to_string_lossy());
            }
        }
    }
    p.to_string()
}

pub(crate) fn allowed_extensions_from_config(
    cfg: Option<&BTreeMap<String, Value>>,
) -> Option<HashSet<String>> {
    let cfg = cfg?;
    if cfg.is_empty() {
        return None;
    }
    let arr = cfg.get("extensions")?.as_array()?;
    let mut out = HashSet::new();
    for item in arr {
        if let Some(raw_s) = item.as_str() {
            let mut s = raw_s.trim().to_lowercase();
            if !s.is_empty() {
                if !s.starts_with('.') {
                    s.insert(0, '.');
                }
                out.insert(s);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn format_line_anchor(start_line: i32, end_line: i32) -> String {
    if end_line > start_line {
        format!("line={start_line}-{end_line}")
    } else {
        format!("line={}", start_line.max(1))
    }
}

fn extract_markdown_fast(path: &str, raw: &[u8]) -> (String, String, Vec<DocumentSectionInput>) {
    let text = String::from_utf8_lossy(raw);
    let normalized: Cow<'_, str> = if text.contains("\r\n") {
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        text
    };
    let norm = normalized.as_ref();

    let mut title = String::new();
    let mut tags: Vec<String> = Vec::new();
    let mut body_pos: Option<usize> = Some(0);
    let mut start_idx: usize = 0;

    if let Some(nl0) = norm.find('\n') {
        if norm[..nl0].trim() == "---" {
            let mut pos = nl0 + 1;
            let mut end_fm: Option<usize> = None;
            let mut end_fm_at_last = false;
            let mut after_end_fm_pos = 0usize;

            for i in 1..120 {
                let (line, next_pos, at_last) = match norm[pos..].find('\n') {
                    Some(nl) => (&norm[pos..pos + nl], pos + nl + 1, false),
                    None => (&norm[pos..], norm.len(), true),
                };
                let t = line.trim();
                if t == "---" || t == "..." {
                    end_fm = Some(i);
                    end_fm_at_last = at_last;
                    after_end_fm_pos = next_pos;
                    break;
                }
                if at_last {
                    break;
                }
                pos = next_pos;
            }

            if let Some(efm) = end_fm {
                if efm >= 2 || !end_fm_at_last {
                    let mut in_tags_list = false;
                    let mut f_pos = nl0 + 1;
                    for _ in 1..efm {
                        let nl = norm[f_pos..].find('\n').unwrap_or(norm.len() - f_pos);
                        let line = &norm[f_pos..f_pos + nl];
                        f_pos = (f_pos + nl + 1).min(norm.len());
                        let trim = line.trim();
                        if trim.is_empty() || trim.starts_with('#') {
                            continue;
                        }
                        if in_tags_list && (trim.starts_with("- ") || trim.starts_with("* ")) {
                            let tag = trim[2..].trim().trim_matches(['"', '\'']);
                            if !tag.is_empty() {
                                tags.push(tag.to_string());
                            }
                            continue;
                        }
                        in_tags_list = false;
                        if let Some((k_raw, v_raw)) = trim.split_once(':') {
                            let k = k_raw.trim().to_lowercase();
                            let v = v_raw.trim();
                            if k == "tags" || k == "tag" || k == "keywords" {
                                if v.is_empty() {
                                    in_tags_list = true;
                                } else {
                                    let v_clean = v.trim_matches(['[', ']']);
                                    for part in v_clean.split(',') {
                                        let tag = part.trim().trim_matches(['"', '\'']);
                                        if !tag.is_empty() {
                                            tags.push(tag.to_string());
                                        }
                                    }
                                }
                            } else if !v.is_empty() && k == "title" && title.is_empty() {
                                title = v.trim_matches(['"', '\'']).to_string();
                            }
                        }
                    }
                    start_idx = efm + 1;
                    body_pos = if end_fm_at_last {
                        None
                    } else {
                        Some(after_end_fm_pos)
                    };
                }
            }
        }
    }

    struct HeadingFrame {
        level: usize,
        text: String,
    }

    let mut stack: Vec<HeadingFrame> = Vec::with_capacity(8);
    let mut fallback_title = String::new();
    let get_fallback = |cache: &mut String| -> String {
        if cache.is_empty() {
            *cache = file_stem_fallback(path);
        }
        cache.clone()
    };

    let mut sections: Vec<DocumentSectionInput> = Vec::with_capacity(8);
    let mut cur_start_line = (start_idx + 1) as i32;
    let mut cur_level = 0usize;
    let mut cur_heading_path = String::new();
    let mut cur_has_lines = false;
    let mut cur_start_byte = 0usize;
    let mut cur_end_byte = 0usize;
    let mut in_fence = false;
    let mut fence_char = 0u8;
    let mut fence_len = 0usize;

    let flush = |end_line: i32,
                 cur_has_lines: bool,
                 cur_start_byte: usize,
                 cur_end_byte: usize,
                 cur_heading_path: &str,
                 cur_level: usize,
                 cur_start_line: i32,
                 title: &str,
                 fallback_title: &mut String,
                 sections: &mut Vec<DocumentSectionInput>| {
        if !cur_has_lines {
            return;
        }
        let body = norm[cur_start_byte..cur_end_byte].trim();
        if body.is_empty() {
            return;
        }
        let hp = if !cur_heading_path.is_empty() {
            cur_heading_path.to_string()
        } else if !title.is_empty() {
            title.to_string()
        } else {
            get_fallback(fallback_title)
        };
        let e_line = cur_start_line.max(end_line);
        sections.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: (sections.len() + 1) as isize,
            heading_path: hp,
            heading_level: cur_level as isize,
            start_line: cur_start_line,
            end_line: e_line,
            anchor: format_line_anchor(cur_start_line, e_line),
            meta_json: String::new(),
            content_text: body.to_string(),
            content_sha256: content_sha256(body),
        });
    };

    let mut total_lines = start_idx;
    if let Some(mut pos) = body_pos {
        let mut i = start_idx;
        loop {
            total_lines = i + 1;
            let (line_start, line_end, next_pos, at_last) = match norm[pos..].find('\n') {
                Some(nl) => (pos, pos + nl, pos + nl + 1, false),
                None => (pos, norm.len(), norm.len(), true),
            };
            let line = &norm[line_start..line_end];
            let line_bytes = line.as_bytes();

            let mut first_idx = 0usize;
            while first_idx < line_bytes.len()
                && (line_bytes[first_idx] == b' ' || line_bytes[first_idx] == b'\t')
            {
                first_idx += 1;
            }
            let needs_check = if first_idx < line_bytes.len() {
                let ch0 = line_bytes[first_idx];
                ch0 == b'`' || ch0 == b'~' || ch0 == b'#' || ch0 <= b' ' || ch0 >= 0x80
            } else {
                false
            };

            let mut handled = false;
            if needs_check {
                let trimmed = line.trim();
                let tb = trimmed.as_bytes();
                if tb.len() >= 3 && (tb[0] == b'`' || tb[0] == b'~') {
                    let ch = tb[0];
                    let cnt = tb.iter().take_while(|&&b| b == ch).count();
                    if cnt >= 3 {
                        if !in_fence {
                            in_fence = true;
                            fence_char = ch;
                            fence_len = cnt;
                        } else if ch == fence_char
                            && cnt >= fence_len
                            && trimmed[cnt..].trim().is_empty()
                        {
                            in_fence = false;
                        }
                        if !cur_has_lines {
                            cur_start_byte = line_start;
                            cur_has_lines = true;
                        }
                        cur_end_byte = line_end;
                        handled = true;
                    }
                }
                if !handled && !in_fence {
                    if let Some((lvl, h_text)) = parse_atx_heading(line) {
                        flush(
                            i as i32,
                            cur_has_lines,
                            cur_start_byte,
                            cur_end_byte,
                            &cur_heading_path,
                            cur_level,
                            cur_start_line,
                            &title,
                            &mut fallback_title,
                            &mut sections,
                        );
                        if lvl == 1 && title.is_empty() {
                            title = h_text.clone();
                        }
                        while let Some(last) = stack.last() {
                            if last.level >= lvl {
                                stack.pop();
                            } else {
                                break;
                            }
                        }
                        stack.push(HeadingFrame {
                            level: lvl,
                            text: h_text,
                        });
                        if stack.len() == 1 {
                            cur_heading_path = stack[0].text.clone();
                        } else {
                            let mut hp_sb = String::new();
                            for (idx, f) in stack.iter().enumerate() {
                                if idx > 0 {
                                    hp_sb.push_str(" > ");
                                }
                                hp_sb.push_str(&f.text);
                            }
                            cur_heading_path = hp_sb;
                        }
                        cur_level = lvl;
                        cur_start_line = (i + 1) as i32;
                        cur_start_byte = line_start;
                        cur_end_byte = line_end;
                        cur_has_lines = true;
                        handled = true;
                    }
                }
            }
            if !handled {
                if !cur_has_lines {
                    cur_start_byte = line_start;
                    cur_has_lines = true;
                }
                cur_end_byte = line_end;
            }
            if at_last {
                break;
            }
            pos = next_pos;
            i += 1;
        }
    }

    flush(
        total_lines as i32,
        cur_has_lines,
        cur_start_byte,
        cur_end_byte,
        &cur_heading_path,
        cur_level,
        cur_start_line,
        &title,
        &mut fallback_title,
        &mut sections,
    );

    if title.is_empty() {
        title = get_fallback(&mut fallback_title);
    }
    if sections.is_empty() && !norm.trim().is_empty() {
        let body = norm.trim();
        let e_line = (total_lines as i32).max(1);
        sections.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: 1,
            heading_path: title.clone(),
            heading_level: 0,
            start_line: 1,
            end_line: e_line,
            anchor: format_line_anchor(1, e_line),
            meta_json: String::new(),
            content_text: body.to_string(),
            content_sha256: content_sha256(body),
        });
    }
    let tags_text = if tags.is_empty() {
        String::new()
    } else {
        dedup_strings(&tags).join(",")
    };
    (title, tags_text, sections)
}

pub fn extract_markdown_or_text(
    path: &str,
    mime: &str,
    raw: &[u8],
) -> Result<(String, String, String, Vec<DocumentSectionInput>), IndexError> {
    if mime == "text/markdown" {
        let (title, tags, secs) = extract_markdown_fast(path, raw);
        return Ok((title, tags, "Markdown".to_string(), secs));
    }

    let text = String::from_utf8_lossy(raw);
    let normalized: Cow<'_, str> = if text.contains("\r\n") {
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        text
    };
    let norm = normalized.as_ref();
    let title = file_stem_fallback(path);
    const CHUNK_LINES: usize = 40;
    let mut secs = Vec::with_capacity((norm.len() / 2048).max(4));
    let mut pos = 0usize;
    let mut line_idx = 0usize;
    let mut done = false;

    while !done {
        let chunk_start_byte = pos;
        let start_line = (line_idx + 1) as i32;
        let mut count = 0usize;
        let mut chunk_end_byte = norm.len();
        while count < CHUNK_LINES {
            count += 1;
            line_idx += 1;
            match norm[pos..].find('\n') {
                Some(nl) => {
                    chunk_end_byte = pos + nl;
                    pos = chunk_end_byte + 1;
                }
                None => {
                    chunk_end_byte = norm.len();
                    done = true;
                    break;
                }
            }
        }
        let end_line = line_idx as i32;
        let body = norm[chunk_start_byte..chunk_end_byte].trim();
        if !body.is_empty() {
            secs.push(DocumentSectionInput {
                section_uid: String::new(),
                ordinal: (secs.len() + 1) as isize,
                heading_path: title.clone(),
                heading_level: 0,
                start_line,
                end_line,
                anchor: format!("line={start_line}-{end_line}"),
                meta_json: String::new(),
                content_text: body.to_string(),
                content_sha256: content_sha256(body),
            });
        }
    }
    Ok((title, String::new(), "文本".to_string(), secs))
}

#[derive(Serialize, Deserialize)]
struct PdfSectionMeta {
    #[serde(default)]
    mime: String,
    #[serde(default)]
    page: i32,
    #[serde(rename = "textVersion", default)]
    text_version: i32,
    #[serde(rename = "emptyText", default, skip_serializing_if = "is_false")]
    empty_text: bool,
}

fn pdf_metadata(page: i32, empty: bool) -> String {
    serde_json::to_string(&PdfSectionMeta {
        mime: "application/pdf".to_string(),
        page,
        text_version: PDF_TEXT_VERSION,
        empty_text: empty,
    })
    .unwrap_or_else(|_| "{}".to_string())
}

fn old_pdf_decoder(meta: &str) -> bool {
    match serde_json::from_str::<PdfSectionMeta>(meta) {
        Ok(src) => src.text_version < PDF_TEXT_VERSION,
        Err(_) => true,
    }
}

fn run_cmd_with_timeout(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().ok()?;

    let writer_handle = match (child.stdin.take(), stdin_data) {
        (Some(mut stdin), Some(data)) => {
            let owned = data.to_vec();
            Some(std::thread::spawn(move || {
                let _ = stdin.write_all(&owned);
            }))
        }
        _ => None,
    };

    let stdout_handle = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = stdout.read_to_end(&mut out);
            out
        })
    });

    let deadline = Instant::now() + timeout;
    let mut sleep_ms = 5u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let rem = deadline - now;
                std::thread::sleep(rem.min(Duration::from_millis(sleep_ms)));
                sleep_ms = (sleep_ms * 2).min(25);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    if let Some(wh) = writer_handle {
        let _ = wh.join();
    }
    let out = stdout_handle.and_then(|sh| sh.join().ok())?;
    if status?.success() {
        Some(out)
    } else {
        None
    }
}

fn decode_pdf_text(raw: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    if !cfg!(windows) {
        return run_cmd_with_timeout("pdftotext", &["-enc", "UTF-8", "-", "-"], Some(raw), timeout);
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "mnemon-pdf-{}-{}",
        std::process::id(),
        crate::schema::random_hex(4)
    ));
    fs::create_dir_all(&tmp_dir).ok()?;
    let src = tmp_dir.join("input.pdf");
    let dst = tmp_dir.join("output.txt");
    let res = (|| {
        fs::write(&src, raw).ok()?;
        let src_s = src.to_string_lossy();
        let dst_s = dst.to_string_lossy();
        run_cmd_with_timeout(
            "pdftotext",
            &["-enc", "UTF-8", &src_s, &dst_s],
            None,
            timeout,
        )?;
        fs::read(&dst).ok()
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn extract_pdf_pages_darwin_pdfkit(raw: &[u8]) -> Vec<String> {
    const SCRIPT: &str = r#"ObjC.import("Foundation");
ObjC.import("PDFKit");
function run() {
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var doc = $.PDFDocument.alloc.initWithData(data);
  if (!doc || doc.isNil()) return "[]";
  var n = doc.pageCount;
  var out = [];
  for (var i = 0; i < n; i++) {
    var p = doc.pageAtIndex(i);
    out.push(p && !p.isNil() ? (ObjC.unwrap(p.string) || "").slice(0,8000) : "");
  }
  return JSON.stringify(out);
}"#;
    let Some(out) = run_cmd_with_timeout(
        "/usr/bin/osascript",
        &["-l", "JavaScript", "-e", SCRIPT],
        Some(raw),
        Duration::from_secs(8),
    ) else {
        return Vec::new();
    };
    let trimmed = String::from_utf8_lossy(&out);
    serde_json::from_str::<Vec<String>>(trimmed.trim()).unwrap_or_default()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let max_pos = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= max_pos {
        let rel = haystack[i..=max_pos].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn local_pdf_pages(raw: &[u8]) -> Vec<String> {
    if contains_subslice(raw, b"/ToUnicode")
        || contains_subslice(raw, b"/Identity-H")
        || contains_subslice(raw, b"/Identity-V")
    {
        if cfg!(target_os = "macos") {
            return extract_pdf_pages_darwin_pdfkit(raw);
        }
        let Some(text_bytes) = decode_pdf_text(raw, Duration::from_secs(8)) else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&text_bytes);
        let stripped = text.strip_prefix('\u{feff}').unwrap_or(&text);
        return stripped.split('\x0c').map(|s| s.to_string()).collect();
    }

    let pages = extract_pdf_pages_pure_rust(raw);
    if cfg!(target_os = "macos")
        && local_ocr_fallback_enabled()
        && !pages.iter().any(|p| p.trim().len() >= 6)
    {
        let mac_pages = extract_pdf_pages_darwin_pdfkit(raw);
        if !mac_pages.is_empty() {
            return mac_pages;
        }
    }
    pages
}

fn extract_pdf_content(
    path: &str,
    raw: &[u8],
) -> Result<(String, String, String, Vec<DocumentSectionInput>), IndexError> {
    let title = filepath_base(path).to_string();
    let pages = local_pdf_pages(raw);
    let mut secs = Vec::new();

    for (i, page_text) in pages.iter().enumerate() {
        let mut clean = page_text.trim();
        if clean.is_empty() {
            continue;
        }
        if clean.len() > 8000 {
            let mut end = 8000usize;
            while !clean.is_char_boundary(end) {
                end -= 1;
            }
            clean = &clean[..end];
        }
        let page_no = (i + 1) as i32;
        secs.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: (secs.len() + 1) as isize,
            heading_path: format!("{title} · 第 {page_no} 页"),
            heading_level: 0,
            start_line: page_no,
            end_line: page_no,
            anchor: format!("page={page_no}"),
            meta_json: pdf_metadata(page_no, false),
            content_text: clean.to_string(),
            content_sha256: content_sha256(clean),
        });
    }

    if secs.is_empty() {
        let fallback = format!("PDF 文档：{title}");
        let sha = content_sha256(&fallback);
        secs.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: 1,
            heading_path: title.clone(),
            heading_level: 0,
            start_line: 1,
            end_line: 1,
            anchor: "page=1".to_string(),
            meta_json: pdf_metadata(1, true),
            content_text: fallback,
            content_sha256: sha,
        });
    }
    Ok((title, "pdf".to_string(), "PDF".to_string(), secs))
}

fn has_valid_zlib_header(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let cmf = data[0];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return false;
    }
    (((cmf as u16) << 8) | (data[1] as u16)).is_multiple_of(31)
}

fn try_decompress_pdf_zlib(data: &[u8]) -> Cow<'_, [u8]> {
    if !has_valid_zlib_header(data) {
        return Cow::Borrowed(data);
    }
    let mut zr = ZlibDecoder::new(data);
    let mut out = Vec::with_capacity(16384);
    let mut chunk = [0u8; 8192];
    let mut rem = MAX_PDF_ZLIB_BYTES;
    while rem > 0 {
        let avail = chunk.len().min(rem);
        match zr.read(&mut chunk[..avail]) {
            Ok(0) => {
                if !out.is_empty() {
                    return Cow::Owned(out);
                }
                return Cow::Borrowed(data);
            }
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                rem -= n;
            }
            Err(_) => {
                return Cow::Borrowed(data);
            }
        }
    }
    if !out.is_empty() {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(data)
    }
}

fn is_pdf_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_pdf_re2_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
}

fn is_pdf_hex_byte(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn utf8_decode_rune_width(slice: &[u8]) -> usize {
    if slice.is_empty() {
        return 0;
    }
    let take = slice.len().min(4);
    match std::str::from_utf8(&slice[..take]) {
        Ok(s) => s.chars().next().map(|c| c.len_utf8()).unwrap_or(1),
        Err(e) => {
            if e.valid_up_to() > 0 {
                std::str::from_utf8(&slice[..e.valid_up_to()])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map(|c| c.len_utf8())
                    .unwrap_or(1)
            } else {
                1
            }
        }
    }
}

fn scan_pdf_literal_span(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < b.len() {
        let c = b[j];
        if c == b'\\' {
            if j + 1 >= b.len() || b[j + 1] == b'\n' {
                return None;
            }
            if b[j + 1] < 0x80 {
                j += 2;
            } else {
                let w = utf8_decode_rune_width(&b[j + 1..]);
                j += 1 + w;
            }
            continue;
        }
        if c == b')' {
            return Some(j + 1);
        }
        if c == b'(' {
            return None;
        }
        j += 1;
    }
    None
}

fn scan_pdf_hex_span(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < b.len() && (is_pdf_hex_byte(b[j]) || is_pdf_re2_space(b[j])) {
        j += 1;
    }
    if j > start + 1 && j < b.len() && b[j] == b'>' {
        Some(j + 1)
    } else {
        None
    }
}

fn match_pdf_single_tj_op(b: &[u8], after_tok: usize) -> Option<usize> {
    let mut k = after_tok;
    while k < b.len() && is_pdf_re2_space(b[k]) {
        k += 1;
    }
    if k >= b.len() {
        return None;
    }
    if b[k] == b'\'' || b[k] == b'"' {
        return Some(k + 1);
    }
    if k + 1 < b.len() && b[k] == b'T' && b[k + 1] == b'j' {
        return Some(k + 2);
    }
    None
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_decoded_pdf_bytes(sb: &mut String, b: &[u8]) {
    if b.len() >= 2 && b[0] == 0xFE && b[1] == 0xFF {
        let n_pairs = (b.len() - 2) / 2;
        let mut u16_units = Vec::with_capacity(n_pairs);
        let mut i = 2usize;
        while i + 1 < b.len() {
            u16_units.push(u16::from_be_bytes([b[i], b[i + 1]]));
            i += 2;
        }
        for decoded in char::decode_utf16(u16_units) {
            sb.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
        return;
    }
    if let Ok(s) = std::str::from_utf8(b) {
        sb.push_str(s);
    }
}

fn write_decoded_pdf_token(sb: &mut String, tok: &[u8]) {
    if tok.len() < 2 {
        return;
    }
    if tok[0] == b'(' && tok[tok.len() - 1] == b')' {
        let inner = &tok[1..tok.len() - 1];
        if !inner.contains(&b'\\') {
            write_decoded_pdf_bytes(sb, inner);
            return;
        }
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    other => out.push(other),
                }
                i += 1;
                continue;
            }
            out.push(inner[i]);
            i += 1;
        }
        write_decoded_pdf_bytes(sb, &out);
        return;
    }
    if tok[0] == b'<' && tok[tok.len() - 1] == b'>' {
        let inner = &tok[1..tok.len() - 1];
        let mut out = Vec::with_capacity(inner.len().div_ceil(2));
        let mut hi = 0u8;
        let mut have_hi = false;
        for &b in inner {
            let Some(nib) = hex_nibble(b) else {
                continue;
            };
            if !have_hi {
                hi = nib;
                have_hi = true;
            } else {
                out.push((hi << 4) | nib);
                have_hi = false;
            }
        }
        if have_hi {
            out.push(hi << 4);
        }
        write_decoded_pdf_bytes(sb, &out);
    }
}

fn extract_pdf_block_ops(block: &[u8], sb: &mut String) {
    let mut i = 0usize;
    while i < block.len() {
        match block[i] {
            b'(' => {
                if let Some(tok_end) = scan_pdf_literal_span(block, i) {
                    if let Some(op_end) = match_pdf_single_tj_op(block, tok_end) {
                        write_decoded_pdf_token(sb, &block[i..tok_end]);
                        sb.push(' ');
                        i = op_end;
                        continue;
                    }
                }
            }
            b'<' => {
                if let Some(tok_end) = scan_pdf_hex_span(block, i) {
                    if let Some(op_end) = match_pdf_single_tj_op(block, tok_end) {
                        write_decoded_pdf_token(sb, &block[i..tok_end]);
                        sb.push(' ');
                        i = op_end;
                        continue;
                    }
                }
            }
            b'[' => {
                let mut j = i + 1;
                let mut closed: Option<usize> = None;
                while j < block.len() {
                    if block[j] == b']' {
                        closed = Some(j);
                        break;
                    }
                    if block[j] == b'[' {
                        break;
                    }
                    if block[j] == b'(' {
                        if let Some(lit_end) = scan_pdf_literal_span(block, j) {
                            j = lit_end;
                            continue;
                        }
                    }
                    j += 1;
                }
                if let Some(cl) = closed {
                    let mut k = cl + 1;
                    while k < block.len() && is_pdf_re2_space(block[k]) {
                        k += 1;
                    }
                    if k + 1 < block.len() && block[k] == b'T' && block[k + 1] == b'J' {
                        let arr = &block[i + 1..cl];
                        let mut p = 0usize;
                        while p < arr.len() {
                            if arr[p] == b'(' {
                                if let Some(end) = scan_pdf_literal_span(arr, p) {
                                    write_decoded_pdf_token(sb, &arr[p..end]);
                                    p = end;
                                    continue;
                                }
                            } else if arr[p] == b'<' {
                                if let Some(end) = scan_pdf_hex_span(arr, p) {
                                    write_decoded_pdf_token(sb, &arr[p..end]);
                                    p = end;
                                    continue;
                                }
                            }
                            p += 1;
                        }
                        sb.push(' ');
                        i = k + 2;
                        continue;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn clean_pdf_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ln in s.split('\n') {
        let mut wrote_word = false;
        for w in ln.split_whitespace() {
            if !wrote_word {
                if !out.is_empty() {
                    out.push('\n');
                }
                wrote_word = true;
            } else {
                out.push(' ');
            }
            out.push_str(w);
        }
    }
    out
}

fn extract_pdf_stream_page(data: &[u8], sb: &mut String) -> Option<String> {
    let mut found_block = false;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(bt_rel) = find_subslice(&data[pos..], b"BT") else {
            break;
        };
        let bt_pos = pos + bt_rel;
        let block_start = bt_pos + 2;
        if block_start < data.len() && is_pdf_word_byte(data[block_start]) {
            pos = block_start;
            continue;
        }
        let mut search_et = block_start;
        let mut et_found: Option<usize> = None;
        while search_et < data.len() {
            let Some(et_rel) = find_subslice(&data[search_et..], b"ET") else {
                break;
            };
            let cand = search_et + et_rel;
            if cand > 0 && !is_pdf_word_byte(data[cand - 1]) {
                et_found = Some(cand);
                break;
            }
            search_et = cand + 2;
        }
        let Some(et_idx) = et_found else {
            break;
        };
        if !found_block {
            sb.clear();
            found_block = true;
        }
        extract_pdf_block_ops(&data[block_start..et_idx], sb);
        sb.push('\n');
        pos = et_idx + 2;
    }
    if !found_block {
        return None;
    }
    let txt = clean_pdf_text(sb);
    if txt.is_empty() {
        None
    } else {
        Some(txt)
    }
}

pub fn extract_pdf_pages_pure_rust(raw: &[u8]) -> Vec<String> {
    let mut pages = Vec::new();
    let mut sb = String::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(idx) = find_subslice(&raw[cursor..], b"stream") else {
            break;
        };
        let s_pos = cursor + idx;
        let after = s_pos + 6;
        let data_start = if after < raw.len() && raw[after] == b'\n' {
            after + 1
        } else if after + 1 < raw.len() && raw[after] == b'\r' && raw[after + 1] == b'\n' {
            after + 2
        } else {
            cursor = after;
            continue;
        };
        let Some(rel) = find_subslice(&raw[data_start..], b"\nendstream") else {
            break;
        };
        let end_nl = data_start + rel;
        let mut data_end = end_nl;
        if data_end > data_start && raw[data_end - 1] == b'\r' {
            data_end -= 1;
        }
        cursor = end_nl + b"\nendstream".len();

        let data = try_decompress_pdf_zlib(&raw[data_start..data_end]);
        if let Some(txt) = extract_pdf_stream_page(&data, &mut sb) {
            pages.push(txt);
        }
    }
    pages
}

fn local_ocr_fallback_enabled() -> bool {
    if std::env::var("MNEMON_DISABLE_OCR").ok().as_deref() == Some("1") {
        return false;
    }
    let v = std::env::var("MNEMON_LOCAL_OCR_FALLBACK")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    matches!(v.as_str(), "1" | "true" | "yes")
}

fn vlm_endpoint_configured() -> (String, String, String) {
    let base_url = std::env::var("MNEMON_VLM_URL")
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    let model = std::env::var("MNEMON_VLM_MODEL")
        .unwrap_or_default()
        .trim()
        .to_string();
    let api_key = std::env::var("MNEMON_VLM_KEY")
        .unwrap_or_default()
        .trim()
        .to_string();
    (base_url, model, api_key)
}

pub(crate) fn decode_image_dimensions(raw: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + 4-byte chunk len + "IHDR" + BE u32 width + BE u32 height
    if raw.len() >= 24 && &raw[0..8] == b"\x89PNG\r\n\x1a\n" && &raw[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let h = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }

    // GIF: "GIF87a" / "GIF89a" + LE u16 width + LE u16 height
    if raw.len() >= 10 && (&raw[0..6] == b"GIF87a" || &raw[0..6] == b"GIF89a") {
        let w = u16::from_le_bytes([raw[6], raw[7]]) as u32;
        let h = u16::from_le_bytes([raw[8], raw[9]]) as u32;
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }

    // JPEG: 0xFF 0xD8 ... SOF marker (0xC0..=0xCF excluding 0xC4, 0xC8, 0xCC)
    if raw.len() >= 4 && raw[0] == 0xFF && raw[1] == 0xD8 {
        let mut i = 2usize;
        while i + 1 < raw.len() {
            if raw[i] != 0xFF {
                i += 1;
                continue;
            }
            while i < raw.len() && raw[i] == 0xFF {
                i += 1;
            }
            if i >= raw.len() {
                break;
            }
            let marker = raw[i];
            i += 1;
            if marker == 0x00
                || marker == 0x01
                || marker == 0xD8
                || (0xD0..=0xD7).contains(&marker)
            {
                continue;
            }
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            if i + 2 > raw.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([raw[i], raw[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > raw.len() {
                break;
            }
            if (0xC0..=0xCF).contains(&marker)
                && marker != 0xC4
                && marker != 0xC8
                && marker != 0xCC
            {
                if seg_len >= 7 {
                    let h = u16::from_be_bytes([raw[i + 3], raw[i + 4]]) as u32;
                    let w = u16::from_be_bytes([raw[i + 5], raw[i + 6]]) as u32;
                    if w > 0 && h > 0 {
                        return Some((w, h));
                    }
                }
                break;
            }
            i += seg_len;
        }
    }

    // WebP: "RIFF" <4-byte size> "WEBP" ("VP8 " | "VP8L" | "VP8X")
    if raw.len() >= 25 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        match &raw[12..16] {
            b"VP8 " if raw.len() >= 30 => {
                if raw[23] == 0x9D && raw[24] == 0x01 && raw[25] == 0x2A {
                    let w = (u16::from_le_bytes([raw[26], raw[27]]) & 0x3FFF) as u32;
                    let h = (u16::from_le_bytes([raw[28], raw[29]]) & 0x3FFF) as u32;
                    if w > 0 && h > 0 {
                        return Some((w, h));
                    }
                }
            }
            b"VP8L" if raw[20] == 0x2F => {
                let bits = u32::from_le_bytes([raw[21], raw[22], raw[23], raw[24]]);
                let w = (bits & 0x3FFF) + 1;
                let h = ((bits >> 14) & 0x3FFF) + 1;
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            b"VP8X" if raw.len() >= 30 => {
                let w = (raw[24] as u32 | ((raw[25] as u32) << 8) | ((raw[26] as u32) << 16)) + 1;
                let h = (raw[27] as u32 | ((raw[28] as u32) << 8) | ((raw[29] as u32) << 16)) + 1;
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            _ => {}
        }
    }

    None
}

pub(crate) fn base64_encode_std(raw: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if raw.is_empty() {
        return String::new();
    }
    let out_len = raw.len().div_ceil(3) * 4;
    let mut out = Vec::with_capacity(out_len);
    let mut chunks = raw.chunks_exact(3);
    for c in &mut chunks {
        let b0 = c[0];
        let b1 = c[1];
        let b2 = c[2];
        out.push(TABLE[(b0 >> 2) as usize]);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize]);
        out.push(TABLE[(b2 & 0x3F) as usize]);
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let b0 = rem[0];
        out.push(TABLE[(b0 >> 2) as usize]);
        out.push(TABLE[((b0 & 0x03) << 4) as usize]);
        out.push(b'=');
        out.push(b'=');
    } else if rem.len() == 2 {
        let b0 = rem[0];
        let b1 = rem[1];
        out.push(TABLE[(b0 >> 2) as usize]);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(TABLE[((b1 & 0x0F) << 2) as usize]);
        out.push(b'=');
    }
    // SAFETY: TABLE and '=' are strictly ASCII bytes.
    String::from_utf8(out).unwrap_or_default()
}

fn parse_http_url_target(rest: &str) -> Option<(&str, &str, String)> {
    let (authority, target) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let connect_addr = if authority.starts_with('[') {
        let close = authority.find(']')?;
        if authority[close + 1..].starts_with(':') {
            authority.to_string()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Some((authority, target, connect_addr))
}

fn http_post_json_tcp(
    rest_after_http: &str,
    api_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let (authority, target, connect_addr) = parse_http_url_target(rest_after_http)?;
    let addrs = connect_addr.to_socket_addrs().ok()?;
    let mut stream: Option<TcpStream> = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, timeout) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = stream?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req_head = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n"
    );
    if !api_key.is_empty() {
        req_head.push_str(&format!("Authorization: Bearer {api_key}\r\n"));
    }
    req_head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));

    stream.write_all(req_head.as_bytes()).ok()?;
    stream.write_all(body).ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).ok()? == 0 {
        return None;
    }
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    if !(200..300).contains(&status_code) {
        return None;
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_bytes = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_bytes += n;
        if header_bytes > (64 << 10) {
            return None;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_low == "content-length" {
                content_length = v_trim.parse::<usize>().ok();
            } else if k_low == "transfer-encoding"
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut out = Vec::new();
    if is_chunked {
        loop {
            let mut chunk_hdr = String::new();
            if reader.read_line(&mut chunk_hdr).ok()? == 0 {
                break;
            }
            let hex_part = chunk_hdr.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() {
                continue;
            }
            let chunk_size = usize::from_str_radix(hex_part, 16).ok()?;
            if chunk_size == 0 {
                break;
            }
            let keep = chunk_size.min(MAX_VLM_RESP_BYTES.saturating_sub(out.len()));
            if keep > 0 {
                let prev_len = out.len();
                out.resize(prev_len + keep, 0);
                reader.read_exact(&mut out[prev_len..]).ok()?;
            }
            if out.len() >= MAX_VLM_RESP_BYTES || keep < chunk_size {
                break;
            }
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(cl) = content_length {
        let limit = cl.min(MAX_VLM_RESP_BYTES) as u64;
        let _ = (&mut reader).take(limit).read_to_end(&mut out);
    } else {
        let _ = (&mut reader)
            .take(MAX_VLM_RESP_BYTES as u64)
            .read_to_end(&mut out);
    }
    Some(out)
}

fn https_post_json_curl(endpoint: &str, api_key: &str, body: &[u8]) -> Option<Vec<u8>> {
    let curl_bin = if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    };
    let mut args = vec![
        "-sS",
        "-f",
        "-m",
        "25",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
    ];
    let auth_header;
    if !api_key.is_empty() {
        auth_header = format!("Authorization: Bearer {api_key}");
        args.push("-H");
        args.push(&auth_header);
    }
    args.push("--data-binary");
    args.push("@-");
    args.push(endpoint);

    let mut out = run_cmd_with_timeout(curl_bin, &args, Some(body), Duration::from_secs(26))?;
    if out.len() > MAX_VLM_RESP_BYTES {
        out.truncate(MAX_VLM_RESP_BYTES);
    }
    Some(out)
}

fn run_portable_vlm_analyze(
    base_url: &str,
    model: &str,
    api_key: &str,
    mime: &str,
    raw: &[u8],
) -> String {
    if raw.is_empty() || raw.len() > MAX_VLM_RAW_BYTES {
        return String::new();
    }
    let mut endpoint = base_url.trim_end_matches('/').to_string();
    if !endpoint.ends_with("/chat/completions") {
        endpoint.push_str("/chat/completions");
    }
    let mime_trimmed = mime.trim();
    let data_mime = if mime_trimmed.is_empty() {
        "image/png"
    } else {
        mime_trimmed
    };
    let data_uri = format!("data:{data_mime};base64,{}", base64_encode_std(raw));

    let out_lang = std::env::var("MNEMON_OUTPUT_LANGUAGE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("MNEMON_HORIZON_OUTPUT_LANGUAGE")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let lang_tail = match out_lang.trim().to_lowercase().as_str() {
        "zh" | "zh-cn" | "zh-hans" => {
            "Reply concisely in Simplified Chinese (keep code, IDs, and proper nouns as-is)."
        }
        "zh-hant" | "zh-tw" | "zh-hk" => {
            "Reply concisely in Traditional Chinese (keep code, IDs, and proper nouns as-is)."
        }
        "en" | "en-us" | "en-gb" => {
            "Reply concisely in English (keep code, IDs, and proper nouns as-is)."
        }
        "ja" | "ja-jp" => "Reply concisely in Japanese (keep code, IDs, and proper nouns as-is).",
        "ko" | "ko-kr" => "Reply concisely in Korean (keep code, IDs, and proper nouns as-is).",
        _ => "Reply concisely in the image's primary language.",
    };

    let payload = json!({
        "model": model,
        "max_tokens": 512,
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": format!(
                            "Extract key visible text and briefly describe the visual content, layout, or diagram relationships in this image for search indexing. {lang_tail}"
                        ),
                    },
                    {
                        "type": "image_url",
                        "image_url": { "url": data_uri },
                    }
                ]
            }
        ]
    });

    let Ok(body_bytes) = serde_json::to_vec(&payload) else {
        return String::new();
    };

    let low_ep = endpoint.to_ascii_lowercase();
    let raw_resp = if low_ep.starts_with("http://") {
        http_post_json_tcp(&endpoint[7..], api_key, &body_bytes, Duration::from_secs(25))
    } else if low_ep.starts_with("https://") {
        https_post_json_curl(&endpoint, api_key, &body_bytes)
    } else {
        None
    };

    let Some(raw_resp) = raw_resp else {
        return String::new();
    };
    let Ok(parsed) = serde_json::from_slice::<Value>(&raw_resp) else {
        return String::new();
    };
    let Some(content) = parsed
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|first| first.get("message"))
        .and_then(|msg| msg.get("content"))
    else {
        return String::new();
    };

    match content {
        Value::String(s) => s.trim().to_string(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        parts.push(trimmed);
                    }
                }
            }
            parts.join("\n").trim().to_string()
        }
        _ => String::new(),
    }
}

fn run_local_platform_ocr(path: &str) -> (String, String) {
    if cfg!(target_os = "macos") {
        const SCRIPT: &str = r#"ObjC.import("Foundation");
ObjC.import("Vision");
function run(argv) {
  if (!argv || argv.length === 0) return "";
  var url = $.NSURL.fileURLWithPath(argv[0]);
  var req = $.VNRecognizeTextRequest.alloc.init;
  req.recognitionLanguages = $(["zh-Hans", "en-US"]);
  req.recognitionLevel = 0;
  req.usesLanguageCorrection = false;
  var handler = $.VNImageRequestHandler.alloc.initWithURLOptions(url, $({}));
  handler.performRequestsError($([req]), Ref());
  var res = req.results;
  var lines = [];
  if (res) {
    for (var i = 0; i < res.count; i++) {
      var cands = res.objectAtIndex(i).topCandidates(1);
      if (cands && cands.count > 0) lines.push(ObjC.unwrap(cands.objectAtIndex(0).string));
    }
  }
  return lines.join("\n");
}"#;
        if let Some(out) = run_cmd_with_timeout(
            "/usr/bin/osascript",
            &["-l", "JavaScript", "-e", SCRIPT, path],
            None,
            Duration::from_secs(15),
        ) {
            let txt = String::from_utf8_lossy(&out).trim().to_string();
            if !txt.is_empty() {
                return (txt, "macOS Apple Vision".to_string());
            }
        }
        return (String::new(), String::new());
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    for lang in ["chi_sim+eng", "eng"] {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Some(out) = run_cmd_with_timeout(
            "tesseract",
            &[path, "stdout", "-l", lang],
            None,
            deadline - now,
        ) {
            let txt = String::from_utf8_lossy(&out).trim().to_string();
            if !txt.is_empty() {
                return (txt, "Tesseract OCR".to_string());
            }
        }
    }
    (String::new(), String::new())
}

fn extract_image_content(
    path: &str,
    mime: &str,
    raw: &[u8],
) -> Result<(String, String, String, Vec<DocumentSectionInput>), IndexError> {
    let title = filepath_base(path).to_string();
    let (width, height) = decode_image_dimensions(raw).unwrap_or((0, 0));
    let mut provider = "图片".to_string();
    let mut meta = BTreeMap::<String, Value>::new();
    meta.insert("mime".to_string(), json!(mime));
    meta.insert("mode".to_string(), json!("metadata"));
    if width > 0 && height > 0 {
        meta.insert("width".to_string(), json!(width));
        meta.insert("height".to_string(), json!(height));
    }

    let mut body = String::new();
    let (vlm_url, vlm_model, vlm_key) = vlm_endpoint_configured();
    if !vlm_url.is_empty() && !vlm_model.is_empty() {
        let vlm_text = run_portable_vlm_analyze(&vlm_url, &vlm_model, &vlm_key, mime, raw);
        if !vlm_text.is_empty() {
            body = vlm_text;
            provider = "VLM".to_string();
            meta.insert("mode".to_string(), json!("vlm"));
            meta.insert("hasVlm".to_string(), json!(true));
            meta.insert("vlmModel".to_string(), json!(vlm_model));
        }
    }
    if body.is_empty() && local_ocr_fallback_enabled() {
        let (ocr_text, engine) = run_local_platform_ocr(path);
        if !ocr_text.is_empty() {
            body = ocr_text;
            meta.insert("mode".to_string(), json!("local_ocr"));
            meta.insert("hasOcr".to_string(), json!(true));
            if !engine.is_empty() {
                meta.insert("ocrEngine".to_string(), json!(engine));
            }
        }
    }
    if body.is_empty() {
        if width > 0 && height > 0 {
            body = format!("图片：{title} ({width}×{height})");
        } else {
            body = format!("图片：{title}");
        }
    }

    let meta_json = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
    let sha = content_sha256(&body);
    let sec = DocumentSectionInput {
        section_uid: String::new(),
        ordinal: 1,
        heading_path: title.clone(),
        heading_level: 0,
        start_line: 0,
        end_line: 0,
        anchor: String::new(),
        meta_json,
        content_text: body,
        content_sha256: sha,
    };
    Ok((title, "image".to_string(), provider, vec![sec]))
}

struct ExistingLocalDoc {
    doc_id: String,
    mtime_ns: i64,
    size: i64,
    sha: String,
    provider: String,
    meta: String,
}

struct PendingLocalDocFile {
    path_buf: std::path::PathBuf,
    path_str: String,
    mime_type: &'static str,
    scanner: LocalScanner,
    size: i64,
    mtime_ns: i64,
    prev_sha: Option<String>,
    refresh: bool,
}

#[allow(clippy::too_many_arguments)]
fn collect_local_directory_candidates(
    root_dir: &Path,
    cur_dir: &Path,
    allowed_ext: Option<&HashSet<String>>,
    existing: &HashMap<String, ExistingLocalDoc>,
    vlm_active: bool,
    local_fallback_active: bool,
    seen_paths: &mut HashSet<String>,
    pending: &mut Vec<PendingLocalDocFile>,
) {
    if cur_dir == root_dir {
        let Ok(meta) = fs::symlink_metadata(cur_dir) else {
            return;
        };
        if !meta.file_type().is_dir() {
            return;
        }
    }
    let Ok(rd) = fs::read_dir(cur_dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let p_buf = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_dir() {
            if p_buf != root_dir
                && (name.starts_with('.')
                    || matches!(
                        name.as_str(),
                        "node_modules" | "target" | "dist" | "vendor"
                    ))
            {
                continue;
            }
            collect_local_directory_candidates(
                root_dir,
                &p_buf,
                allowed_ext,
                existing,
                vlm_active,
                local_fallback_active,
                seen_paths,
                pending,
            );
            continue;
        }

        let ext = filepath_ext(&name).to_ascii_lowercase();
        if let Some(allow) = allowed_ext {
            if !allow.contains(&ext) {
                continue;
            }
        }
        let mime_type = detect_local_mime(&name);
        let Some(scanner) = find_local_scanner(&name, mime_type) else {
            continue;
        };
        let Ok(info) = entry.metadata() else {
            continue;
        };
        let max_bytes: u64 = if mime_type == "text/markdown" || mime_type == "text/plain" {
            8 << 20
        } else {
            24 << 20
        };
        let size = info.len();
        if size == 0 || size > max_bytes {
            continue;
        }

        let p = p_buf.to_string_lossy().into_owned();
        let mtime_ns = metadata_mtime_ns(&info);
        seen_paths.insert(p.clone());

        let prev_opt = existing.get(&p);
        let prev_provider = prev_opt.map(|pr| pr.provider.as_str()).unwrap_or("");
        let prev_meta = prev_opt.map(|pr| pr.meta.as_str()).unwrap_or("");
        let force_vision_upgrade = mime_type.starts_with("image/")
            && ((vlm_active && prev_provider != "VLM")
                || (local_fallback_active
                    && !prev_meta.contains("\"hasVlm\":true")
                    && !prev_meta.contains("\"hasOcr\":true")));
        let refresh = force_vision_upgrade
            || (mime_type == "application/pdf"
                && prev_opt.is_some()
                && old_pdf_decoder(prev_meta));

        if let Some(prev) = prev_opt {
            if !refresh && prev.mtime_ns == mtime_ns && prev.size == size as i64 {
                continue;
            }
        }

        pending.push(PendingLocalDocFile {
            path_buf: p_buf,
            path_str: p,
            mime_type,
            scanner,
            size: size as i64,
            mtime_ns,
            prev_sha: prev_opt.map(|pr| pr.sha.clone()),
            refresh,
        });
    }
}

fn extract_one_local_doc(
    cand: &PendingLocalDocFile,
    device_id: &str,
    store_id: &str,
    ws_key: &str,
) -> Option<DocumentInput> {
    let raw = fs::read(&cand.path_buf).ok()?;
    let sha = bytes_sha256_16(&raw);
    if let Some(ref prev_sha) = cand.prev_sha {
        if !cand.refresh && prev_sha == &sha {
            return None;
        }
    }
    let (title, tags_text, provider, secs) = cand
        .scanner
        .extract(&cand.path_str, cand.mime_type, &raw)
        .ok()?;
    if secs.is_empty() {
        return None;
    }
    Some(DocumentInput {
        device_id: device_id.to_string(),
        store_id: store_id.to_string(),
        store_kind: "markdown_dir".to_string(),
        path: cand.path_str.clone(),
        uri: file_path_to_uri(&cand.path_str),
        mime: cand.mime_type.to_string(),
        provider,
        title,
        tags_text,
        workspace_key: ws_key.to_string(),
        content_sha256: sha,
        mtime_ns: cand.mtime_ns,
        size_bytes: cand.size,
        sections: secs,
        ..Default::default()
    })
}

fn is_safe_read_only_select_sql(q: &str) -> bool {
    let s = q.trim();
    if s.is_empty() || s.contains(';') {
        return false;
    }
    let up = s.to_uppercase();
    if !up.starts_with("SELECT ") && !up.starts_with("WITH ") {
        return false;
    }
    for bad in [
        "INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "ATTACH ", "DETACH ", "PRAGMA ",
        "CREATE ", "REPLACE ", "VACUUM",
    ] {
        if up.contains(bad) {
            return false;
        }
    }
    true
}

fn sql_quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn write_json_quoted_string(sb: &mut String, s: &str) {
    if let Ok(encoded) = serde_json::to_string(s) {
        sb.push_str(&encoded);
    } else {
        sb.push_str("\"\"");
    }
}

fn contains_any_col(cols: &[String], candidates: &[&str]) -> bool {
    candidates.iter().any(|c| cols.iter().any(|col| col == c))
}

fn pick_first_col<'a>(cols: &[String], candidates: &[&'a str]) -> &'a str {
    for &c in candidates {
        if cols.iter().any(|col| col == c) {
            return c;
        }
    }
    ""
}

fn extract_sqlite_ro_memory_sections(
    conn: &Connection,
    db_path: &str,
    cfg: &BTreeMap<String, Value>,
) -> Result<(String, Vec<DocumentSectionInput>), IndexError> {
    if let Some(custom_q) = cfg.get("query").and_then(|v| v.as_str()) {
        if !custom_q.trim().is_empty() {
            if !is_safe_read_only_select_sql(custom_q) {
                return Err(IndexError::msg(
                    "sqlite_ro custom query must be a single read-only SELECT",
                ));
            }
            let secs = scan_sqlite_query(conn, "custom", custom_q)?;
            return Ok(("SQLite".to_string(), secs));
        }
    }

    let mut table_names: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            if let Ok(name) = r.get::<_, String>(0) {
                let low = name.to_lowercase();
                if low.contains("_fts") || low.contains("_trigram") || low.starts_with("idx_") {
                    continue;
                }
                table_names.push(name);
            }
        }
    }

    let mut tables: HashMap<String, Vec<String>> = HashMap::new();
    for tbl in &table_names {
        let pragma_q = format!("PRAGMA table_info({})", sql_quote_ident(tbl));
        let Ok(mut stmt) = conn.prepare(&pragma_q) else {
            continue;
        };
        let Ok(mut rows) = stmt.query([]) else {
            continue;
        };
        let mut cols = Vec::new();
        while let Ok(Some(r)) = rows.next() {
            if let Ok(cname) = r.get::<_, String>(1) {
                cols.push(cname.to_lowercase());
            }
        }
        tables.insert(tbl.to_lowercase(), cols);
    }

    let has_cols = |tbl: &str, want: &[&str]| -> bool {
        let Some(cols) = tables.get(tbl) else {
            return false;
        };
        want.iter().all(|w| cols.iter().any(|c| c == w))
    };

    if has_cols("insights", &["content"]) {
        let secs = scan_sqlite_table_preset(conn, "insights", "Mnemon", &tables["insights"])?;
        return Ok(("Mnemon".to_string(), secs));
    }
    if has_cols("history", &["memory_id", "new_value"]) {
        let secs = scan_sqlite_table_preset(conn, "history", "Mem0", &tables["history"])?;
        return Ok(("Mem0".to_string(), secs));
    }
    if has_cols("facts", &["value"])
        || has_cols("facts", &["content"])
        || has_cols("facts", &["object"])
    {
        let secs = scan_sqlite_table_preset(conn, "facts", "Holographic", &tables["facts"])?;
        return Ok(("Holographic".to_string(), secs));
    }
    if has_cols("memories", &["content"])
        || has_cols("memories", &["text"])
        || has_cols("memories", &["memory"])
    {
        let secs = scan_sqlite_table_preset(conn, "memories", "MemoryDB", &tables["memories"])?;
        return Ok(("MemoryDB".to_string(), secs));
    }

    let mut all = Vec::new();
    let label = filepath_base(db_path);
    for tbl in &table_names {
        let Some(cols) = tables.get(&tbl.to_lowercase()) else {
            continue;
        };
        if !contains_any_col(
            cols,
            &[
                "content",
                "text",
                "body",
                "summary",
                "value",
                "note",
                "memo",
                "description",
                "message",
                "fact",
            ],
        ) {
            continue;
        }
        if let Ok(secs) = scan_sqlite_table_preset(conn, tbl, label, cols) {
            all.extend(secs);
            if all.len() >= 2000 {
                break;
            }
        }
    }
    Ok(("SQLite".to_string(), all))
}

fn scan_sqlite_table_preset(
    conn: &Connection,
    tbl: &str,
    label: &str,
    cols: &[String],
) -> Result<Vec<DocumentSectionInput>, IndexError> {
    let id_col = pick_first_col(
        cols,
        &["id", "fact_id", "memory_id", "insight_id", "uid"],
    );
    let title_col = pick_first_col(
        cols,
        &["key", "subject", "title", "category", "topic", "entity"],
    );
    let val_col = pick_first_col(
        cols,
        &[
            "new_value",
            "content",
            "value",
            "text",
            "body",
            "summary",
            "memory",
            "note",
            "memo",
            "description",
            "message",
            "fact",
            "object",
        ],
    );
    if val_col.is_empty() {
        return Ok(Vec::new());
    }
    let time_col = pick_first_col(cols, &["updated_at", "created_at", "timestamp"]);

    let mut select_parts = vec!["rowid".to_string()];
    if !id_col.is_empty() {
        select_parts.push(format!("COALESCE(CAST({} AS TEXT),'')", sql_quote_ident(id_col)));
    } else {
        select_parts.push("CAST(rowid AS TEXT)".to_string());
    }
    if !title_col.is_empty() && title_col != val_col {
        select_parts.push(format!(
            "COALESCE(CAST({} AS TEXT),'')",
            sql_quote_ident(title_col)
        ));
    } else {
        select_parts.push("''".to_string());
    }
    select_parts.push(format!(
        "COALESCE(CAST({} AS TEXT),'')",
        sql_quote_ident(val_col)
    ));
    if !time_col.is_empty() {
        select_parts.push(format!(
            "COALESCE(CAST({} AS TEXT),'')",
            sql_quote_ident(time_col)
        ));
    } else {
        select_parts.push("''".to_string());
    }

    let where_clause = if cols.iter().any(|c| c == "deleted_at") {
        " WHERE deleted_at IS NULL OR deleted_at=''"
    } else if cols.iter().any(|c| c == "event") {
        " WHERE UPPER(COALESCE(event,'')) <> 'DELETE'"
    } else {
        ""
    };
    let order_clause = if !time_col.is_empty() {
        format!(" ORDER BY {} DESC, rowid DESC", sql_quote_ident(time_col))
    } else {
        " ORDER BY rowid DESC".to_string()
    };

    let q = format!(
        "SELECT {} FROM {}{}{} LIMIT 1000",
        select_parts.join(","),
        sql_quote_ident(tbl),
        where_clause,
        order_clause
    );
    let mut stmt = conn.prepare(&q)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::with_capacity(32);
    let mut meta_sb = String::new();

    while let Some(r) = rows.next()? {
        let (Ok(row_id), Ok(ext_id), Ok(key_raw), Ok(val_raw), Ok(at_txt)) = (
            r.get::<_, i64>(0),
            r.get::<_, String>(1),
            r.get::<_, String>(2),
            r.get::<_, String>(3),
            r.get::<_, String>(4),
        ) else {
            continue;
        };
        let val_txt = val_raw.trim();
        if val_txt.is_empty() {
            continue;
        }
        let key_txt = key_raw.trim();
        let body = if key_txt.is_empty() {
            val_txt.to_string()
        } else {
            format!("{key_txt}：{val_txt}")
        };
        let ext_trimmed = ext_id.trim();
        let row_key = if ext_trimmed.is_empty() {
            row_id.to_string()
        } else {
            ext_trimmed.to_string()
        };
        let heading_path = if key_txt.is_empty() {
            format!("{label} · {tbl} #{row_key}")
        } else {
            key_txt.to_string()
        };

        meta_sb.clear();
        meta_sb.push_str("{\"at\":");
        write_json_quoted_string(&mut meta_sb, &at_txt);
        meta_sb.push_str(",\"fields\":[{\"k\":\"数据表\",\"v\":");
        write_json_quoted_string(&mut meta_sb, tbl);
        meta_sb.push('}');
        if !key_txt.is_empty() {
            meta_sb.push_str(",{\"k\":\"条目\",\"v\":");
            write_json_quoted_string(&mut meta_sb, key_txt);
            meta_sb.push('}');
        }
        if !at_txt.is_empty() {
            meta_sb.push_str(",{\"k\":\"时间\",\"v\":");
            write_json_quoted_string(&mut meta_sb, &at_txt);
            meta_sb.push('}');
        }
        meta_sb.push_str("],\"preset\":");
        write_json_quoted_string(&mut meta_sb, label);
        meta_sb.push_str(",\"row\":");
        write_json_quoted_string(&mut meta_sb, &row_key);
        meta_sb.push_str(",\"table\":");
        write_json_quoted_string(&mut meta_sb, tbl);
        meta_sb.push('}');

        let sha = content_sha256(&body);
        out.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: (out.len() + 1) as isize,
            heading_path,
            heading_level: 0,
            start_line: row_id as i32,
            end_line: row_id as i32,
            anchor: format!("table={tbl}&row={row_key}"),
            meta_json: meta_sb.clone(),
            content_text: body,
            content_sha256: sha,
        });
    }
    Ok(out)
}

fn scan_sqlite_query(
    conn: &Connection,
    tbl: &str,
    q: &str,
) -> Result<Vec<DocumentSectionInput>, IndexError> {
    let mut stmt = conn.prepare(q)?;
    let cols: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    if cols.is_empty() {
        return Ok(Vec::new());
    }
    let mut rows = stmt.query([])?;
    let mut out = Vec::with_capacity(32);
    let mut body_sb = String::new();
    let mut meta_sb = String::new();

    while let Some(r) = rows.next()? {
        if out.len() >= 1000 {
            break;
        }
        body_sb.clear();
        meta_sb.clear();
        meta_sb.push_str("{\"fields\":[");
        let mut field_count = 0usize;
        let mut part_count = 0usize;

        for (i, c) in cols.iter().enumerate() {
            let Ok(vref) = r.get_ref(i) else {
                continue;
            };
            let s = match vref {
                rusqlite::types::ValueRef::Null => continue,
                rusqlite::types::ValueRef::Text(b) => {
                    String::from_utf8_lossy(b).trim().to_string()
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    String::from_utf8_lossy(b).trim().to_string()
                }
                rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                rusqlite::types::ValueRef::Real(f) => f.to_string(),
            };
            if s.is_empty() || s == "<nil>" {
                continue;
            }
            if part_count > 0 {
                body_sb.push_str(" | ");
            }
            body_sb.push_str(c);
            body_sb.push_str(": ");
            body_sb.push_str(&s);
            part_count += 1;

            if field_count < 6 {
                if field_count > 0 {
                    meta_sb.push(',');
                }
                meta_sb.push_str("{\"k\":");
                write_json_quoted_string(&mut meta_sb, c);
                meta_sb.push_str(",\"v\":");
                write_json_quoted_string(&mut meta_sb, &s);
                meta_sb.push('}');
                field_count += 1;
            }
        }
        if part_count == 0 {
            continue;
        }
        let body = body_sb.clone();
        let ord = out.len() + 1;
        let ord_str = ord.to_string();
        meta_sb.push_str("],\"row\":");
        write_json_quoted_string(&mut meta_sb, &ord_str);
        meta_sb.push_str(",\"table\":");
        write_json_quoted_string(&mut meta_sb, tbl);
        meta_sb.push('}');

        let sha = content_sha256(&body);
        out.push(DocumentSectionInput {
            section_uid: String::new(),
            ordinal: ord as isize,
            heading_path: format!("SQLite #{ord_str}"),
            heading_level: 0,
            start_line: ord as i32,
            end_line: ord as i32,
            anchor: format!("table={tbl}&row={ord_str}"),
            meta_json: meta_sb.clone(),
            content_text: body,
            content_sha256: sha,
        });
    }
    Ok(out)
}

fn non_empty_or(primary: &str, fallback: &str) -> String {
    if !primary.is_empty() {
        primary.to_string()
    } else {
        fallback.to_string()
    }
}

impl Store {
    pub fn sync_local_directory(
        &self,
        store_id: &str,
        device_id: &str,
        root_dir: &str,
        workspace_key: &str,
        cfg: Option<&BTreeMap<String, Value>>,
    ) -> Result<IngestResult, IndexError> {
        let mut root_dir = expand_user_home_path(root_dir);
        if root_dir.is_empty() {
            return Err(IndexError::msg("local rootDir is required"));
        }
        if let Some(abs) = fileidentity::abs_lexical(&root_dir) {
            root_dir = abs;
        }
        let device_id = non_empty_or(device_id.trim(), "local");
        let store_id = if store_id.trim().is_empty() {
            format!("dir:{}", &content_sha256(&root_dir)[..10])
        } else {
            store_id.trim().to_string()
        };

        let scope_policy = cfg
            .and_then(|m| m.get("scopePolicy"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_default();
        let mut ws_key = workspace_key.trim().to_string();
        match scope_policy.as_str() {
            "global" => ws_key.clear(),
            "workspace" => {
                if ws_key.is_empty() {
                    ws_key = canonical_cwd(&root_dir);
                }
            }
            "isolated" => {
                ws_key = format!("store:{store_id}");
            }
            _ => {
                if !ws_key.is_empty() {
                    ws_key = canonical_cwd(&ws_key);
                }
            }
        }
        let allowed_ext = allowed_extensions_from_config(cfg);

        let mut existing: HashMap<String, ExistingLocalDoc> = HashMap::new();
        {
            let conn = self.db.lock();
            if let Ok(mut stmt) = conn.prepare_cached(
                "SELECT d.doc_id,d.path,d.mtime_ns,d.size_bytes,d.content_sha256,d.provider,CASE WHEN d.mime LIKE 'image/%' OR d.mime='application/pdf' THEN COALESCE((SELECT sec.meta_json FROM idx_doc_sections sec WHERE sec.doc_id=d.doc_id ORDER BY sec.ordinal ASC LIMIT 1),'') ELSE '' END FROM idx_docs d WHERE d.device_id=?1 AND d.store_id=?2 AND d.status='active'",
            ) {
                if let Ok(mut rows) = stmt.query(params![device_id, store_id]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let (
                            Ok(did),
                            Ok(p),
                            Ok(mt),
                            Ok(sz),
                            Ok(sha),
                            Ok(prov),
                            Ok(meta),
                        ) = (
                            r.get::<_, String>(0),
                            r.get::<_, String>(1),
                            r.get::<_, i64>(2),
                            r.get::<_, i64>(3),
                            r.get::<_, String>(4),
                            r.get::<_, String>(5),
                            r.get::<_, String>(6),
                        ) {
                            existing.insert(
                                p,
                                ExistingLocalDoc {
                                    doc_id: did,
                                    mtime_ns: mt,
                                    size: sz,
                                    sha,
                                    provider: prov,
                                    meta,
                                },
                            );
                        }
                    }
                }
            };
        }

        let (vlm_url, vlm_model, _) = vlm_endpoint_configured();
        let vlm_active = !vlm_url.is_empty() && !vlm_model.is_empty();
        let local_fallback_active = local_ocr_fallback_enabled();

        let mut seen_paths: HashSet<String> = HashSet::with_capacity(existing.len().max(16));
        let mut pending: Vec<PendingLocalDocFile> = Vec::new();
        let root_path = Path::new(&root_dir);
        collect_local_directory_candidates(
            root_path,
            root_path,
            allowed_ext.as_ref(),
            &existing,
            vlm_active,
            local_fallback_active,
            &mut seen_paths,
            &mut pending,
        );

        let mut docs: Vec<DocumentInput> = Vec::with_capacity(pending.len());
        if pending.len() <= 2 {
            for cand in &pending {
                if let Some(d) = extract_one_local_doc(cand, &device_id, &store_id, &ws_key) {
                    docs.push(d);
                }
            }
        } else {
            let max_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 8);
            const DOC_WINDOW: usize = 32;
            for chunk in pending.chunks(DOC_WINDOW) {
                let n_chunk = chunk.len();
                let workers = max_workers.min(n_chunk);
                let mut slots: Vec<Option<DocumentInput>> = (0..n_chunk).map(|_| None).collect();
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let slots_mu = parking_lot::Mutex::new(&mut slots);
                let dev_ref = device_id.as_str();
                let st_ref = store_id.as_str();
                let ws_ref = ws_key.as_str();
                std::thread::scope(|s| {
                    for _ in 0..workers {
                        let idx_ref = &next_idx;
                        let out_ref = &slots_mu;
                        s.spawn(move || loop {
                            let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= n_chunk {
                                break;
                            }
                            if let Some(doc) =
                                extract_one_local_doc(&chunk[i], dev_ref, st_ref, ws_ref)
                            {
                                out_ref.lock()[i] = Some(doc);
                            }
                        });
                    }
                });
                for item in slots.into_iter().flatten() {
                    docs.push(item);
                }
            }
        }

        let mut missing_by_sha: HashMap<String, Vec<String>> = HashMap::new();
        for (old_path, prev) in &existing {
            if !seen_paths.contains(old_path) && !prev.sha.is_empty() {
                missing_by_sha
                    .entry(prev.sha.clone())
                    .or_default()
                    .push(old_path.clone());
            }
        }
        let mut new_by_sha: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, d) in docs.iter().enumerate() {
            if !existing.contains_key(&d.path) && !d.content_sha256.is_empty() {
                new_by_sha
                    .entry(d.content_sha256.clone())
                    .or_default()
                    .push(i);
            }
        }
        let mut moved_old: HashSet<String> = HashSet::new();
        for (sha, old_paths) in &missing_by_sha {
            if old_paths.len() == 1 {
                if let Some(new_indices) = new_by_sha.get(sha) {
                    if new_indices.len() == 1 {
                        let old_p = &old_paths[0];
                        let idx = new_indices[0];
                        docs[idx].moved_from_path = old_p.clone();
                        docs[idx].doc_id = existing[old_p].doc_id.clone();
                        moved_old.insert(old_p.clone());
                    }
                }
            };
        }
        for (old_path, prev) in &existing {
            if !seen_paths.contains(old_path) && !moved_old.contains(old_path) {
                docs.push(DocumentInput {
                    doc_id: prev.doc_id.clone(),
                    device_id: device_id.clone(),
                    store_id: store_id.clone(),
                    store_kind: "markdown_dir".to_string(),
                    path: old_path.clone(),
                    workspace_key: ws_key.clone(),
                    deleted: true,
                    ..Default::default()
                });
            }
        }

        let mut store_name = filepath_base(&root_dir).to_string();
        {
            let conn = self.db.lock();
            if let Ok(Some(existing_name)) = conn
                .query_row(
                    "SELECT name FROM idx_route_stores WHERE store_id=?1",
                    params![store_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            {
                if !existing_name.trim().is_empty() {
                    store_name = existing_name.trim().to_string();
                }
            };
        }

        let batch = IngestBatch {
            device_id: device_id.clone(),
            store_id: store_id.clone(),
            workspace_key: ws_key.clone(),
            stores: vec![RouteStore {
                store_id,
                kind: "markdown_dir".to_string(),
                name: store_name,
                device_id,
                uri: root_dir,
                workspace_key: ws_key,
                access_mode: "derived_fts".to_string(),
                trust_level: "ground_truth".to_string(),
                config: cfg.cloned().unwrap_or_default(),
                enabled: true,
                status: "active".to_string(),
                item_count: seen_paths.len() as isize,
                updated_at: String::new(),
            }],
            sessions: Vec::new(),
            documents: docs,
            full_session_scan: false,
        };
        self.commit_ingest(batch)
    }

    pub fn sync_sqlite_ro_store(&self, rs: &RouteStore) -> Result<IngestResult, IndexError> {
        let mut db_path = expand_user_home_path(&rs.uri);
        if db_path.is_empty() {
            return Err(IndexError::msg("sqlite_ro uri is required"));
        }
        if let Some(abs) = fileidentity::abs_lexical(&db_path) {
            db_path = abs;
        }
        let dev_id = non_empty_or(rs.device_id.trim(), "local");
        let store_id = if rs.store_id.trim().is_empty() {
            format!("sqlite:{}", &content_sha256(&db_path)[..10])
        } else {
            rs.store_id.trim().to_string()
        };
        let parent_dir = Path::new(&db_path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or(".");
        let ws_key = if rs.workspace_key.trim().is_empty() {
            canonical_cwd(parent_dir)
        } else {
            rs.workspace_key.trim().to_string()
        };

        let fi = match fs::metadata(&db_path) {
            Ok(meta) => meta,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::NotFound
                    && fs::metadata(parent_dir)
                        .map(|m| m.is_dir())
                        .unwrap_or(false)
                {
                    let existing_doc_id = {
                        let conn = self.db.lock();
                        conn.query_row(
                            "SELECT doc_id FROM idx_docs WHERE device_id=?1 AND store_id=?2 AND path=?3 AND status='active'",
                            params![dev_id, store_id, db_path],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                    };
                    if !existing_doc_id.is_empty() {
                        return self.commit_ingest(IngestBatch {
                            device_id: dev_id.clone(),
                            store_id: store_id.clone(),
                            workspace_key: ws_key.clone(),
                            stores: vec![RouteStore {
                                store_id: store_id.clone(),
                                kind: "sqlite_ro".to_string(),
                                name: non_empty_or(rs.name.trim(), filepath_base(&db_path)),
                                device_id: dev_id.clone(),
                                uri: db_path.clone(),
                                workspace_key: ws_key.clone(),
                                access_mode: "attach_ro".to_string(),
                                trust_level: non_empty_or(rs.trust_level.trim(), "ground_truth"),
                                config: rs.config.clone(),
                                enabled: rs.enabled,
                                status: "missing".to_string(),
                                item_count: 0,
                                updated_at: String::new(),
                            }],
                            sessions: Vec::new(),
                            documents: vec![DocumentInput {
                                doc_id: existing_doc_id,
                                device_id: dev_id,
                                store_id,
                                store_kind: "sqlite_ro".to_string(),
                                path: db_path,
                                workspace_key: ws_key,
                                deleted: true,
                                ..Default::default()
                            }],
                            full_session_scan: false,
                        });
                    }
                }
                return Err(IndexError::Io(err));
            }
        };

        if fi.is_dir() {
            return Err(IndexError::msg("sqlite_ro path must be a file"));
        }

        let mtime_ns = metadata_mtime_ns(&fi);
        let size_bytes = fi.len() as i64;
        let wm = compute_sqlite_watermark(&db_path, size_bytes, mtime_ns);
        let wm_sha = content_sha256(&wm);

        {
            let conn = self.db.lock();
            if let Ok(Some(prev_sha)) = conn
                .query_row(
                    "SELECT content_sha256 FROM idx_docs WHERE device_id=?1 AND store_id=?2 AND path=?3 AND status='active'",
                    params![dev_id, store_id, db_path],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            {
                if prev_sha == wm_sha {
                    return Ok(IngestResult {
                        schema_version: SCHEMA_VERSION,
                        ..Default::default()
                    });
                }
            };
        }

        let open_and_extract = |uri_or_path: &str,
                                use_uri: bool|
         -> Result<(String, Vec<DocumentSectionInput>), IndexError> {
            let ext_conn = open_ro_uri_conn(uri_or_path, use_uri)?;
            let _ = ext_conn.busy_timeout(Duration::from_millis(1500));
            let _ = ext_conn.execute_batch("PRAGMA query_only=ON;");
            extract_sqlite_ro_memory_sections(&ext_conn, &db_path, &rs.config)
        };

        let mut extracted = open_and_extract(&db_path, false);
        if extracted.is_err() {
            if let Err(wal_err) = fs::metadata(format!("{db_path}-wal")) {
                if wal_err.kind() == std::io::ErrorKind::NotFound {
                    let imm_uri = sqlite_uri(&db_path, "mode=ro&immutable=1");
                    if let Ok(ok_res) = open_and_extract(&imm_uri, true) {
                        extracted = Ok(ok_res);
                    }
                }
            };
        }
        let (preset, sections) = extracted?;

        let rs_name_trim = rs.name.trim();
        let provider = if !rs_name_trim.is_empty() {
            rs_name_trim.to_string()
        } else if !preset.is_empty() {
            preset.clone()
        } else {
            "SQLite".to_string()
        };
        let title = non_empty_or(rs_name_trim, filepath_base(&db_path));
        let tags_text = non_empty_or(&preset, "sqlite").to_lowercase();
        let sec_count = sections.len();

        let doc = DocumentInput {
            device_id: dev_id.clone(),
            store_id: store_id.clone(),
            store_kind: "sqlite_ro".to_string(),
            path: db_path.clone(),
            uri: file_path_to_uri(&db_path),
            mime: "application/vnd.sqlite3".to_string(),
            provider: provider.clone(),
            title,
            tags_text,
            workspace_key: ws_key.clone(),
            content_sha256: wm_sha,
            mtime_ns,
            size_bytes,
            sections,
            ..Default::default()
        };

        let batch = IngestBatch {
            device_id: dev_id.clone(),
            store_id: store_id.clone(),
            workspace_key: ws_key.clone(),
            stores: vec![RouteStore {
                store_id,
                kind: "sqlite_ro".to_string(),
                name: provider,
                device_id: dev_id,
                uri: db_path,
                workspace_key: ws_key,
                access_mode: "attach_ro".to_string(),
                trust_level: non_empty_or(rs.trust_level.trim(), "ground_truth"),
                config: rs.config.clone(),
                enabled: true,
                status: "active".to_string(),
                item_count: sec_count as isize,
                updated_at: String::new(),
            }],
            sessions: Vec::new(),
            documents: vec![doc],
            full_session_scan: false,
        };
        self.commit_ingest(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use parking_lot::{Mutex, MutexGuard};

    use crate::locator::ResolveRequest;
    use crate::schema::{MessageInput, SessionInput};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const TRACKED_ENV_KEYS: [&str; 7] = [
        "MNEMON_DISABLE_OCR",
        "MNEMON_LOCAL_OCR_FALLBACK",
        "MNEMON_VLM_URL",
        "MNEMON_VLM_MODEL",
        "MNEMON_VLM_KEY",
        "MNEMON_OUTPUT_LANGUAGE",
        "MNEMON_HORIZON_OUTPUT_LANGUAGE",
    ];

    struct EnvGuard {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new() -> Self {
            let lock = ENV_LOCK.lock();
            let saved = TRACKED_ENV_KEYS
                .into_iter()
                .map(|k| (k, std::env::var(k).ok()))
                .collect();
            for k in TRACKED_ENV_KEYS {
                std::env::remove_var(k);
            }
            Self { _lock: lock, saved }
        }

        fn set(&self, key: &str, val: &str) {
            std::env::set_var(key, val);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, val) in &self.saved {
                match val {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "mnemon-idx-scanners-{}-{}-{}",
                prefix,
                std::process::id(),
                crate::schema::random_hex(6)
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let crc = crc32_ieee(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    fn build_minimal_test_png(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::from(&b"\x89PNG\r\n\x1a\n"[..]);
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        write_png_chunk(&mut out, b"IHDR", &ihdr);

        let mut row = Vec::with_capacity(w as usize * 4 + 1);
        row.push(0u8); // filter: None
        for _ in 0..w {
            row.extend_from_slice(&[245, 242, 235, 255]);
        }
        let mut raw_scanlines = Vec::with_capacity(row.len() * h as usize);
        for _ in 0..h {
            raw_scanlines.extend_from_slice(&row);
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw_scanlines).expect("zlib encode png");
        let idat = enc.finish().expect("zlib finish png");
        write_png_chunk(&mut out, b"IDAT", &idat);
        write_png_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn build_minimal_test_pdf(page_texts: &[&str]) -> Vec<u8> {
        let mut buf = String::from("%PDF-1.4\n");
        for (i, txt) in page_texts.iter().enumerate() {
            let escaped = txt.replace(')', "\\)");
            let stream = format!("BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET");
            buf.push_str("% page\n");
            buf.push_str(&" ".repeat(i));
            buf.push_str("stream\n");
            buf.push_str(&stream);
            buf.push_str("\nendstream\n");
        }
        buf.push_str("%%EOF\n");
        buf.into_bytes()
    }

    fn mapped_font_pdf() -> Vec<u8> {
        const CMAP: &str = "/CIDInit /ProcSet findresource begin
12 dict begin begincmap
/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
/CMapName /Adobe-Identity-UCS def /CMapType 2 def
1 begincodespacerange <0000> <FFFF> endcodespacerange
4 beginbfchar <0041> <5929> <0042> <6C14> <0043> <6674> <0044> <6717> endbfchar
endcmap CMapName currentdict /CMap defineresource pop end end";
        let mk_stream = |s: &str| format!("<< /Length {} >>\nstream\n{}\nendstream", s.len(), s);
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>".to_string(),
            "<< /Type /Font /Subtype /Type0 /BaseFont /Example /Encoding /Identity-H /DescendantFonts [5 0 R] /ToUnicode 7 0 R >>".to_string(),
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Example /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 8 0 R /CIDToGIDMap /Identity /DW 1000 >>".to_string(),
            mk_stream("BT /F1 12 Tf 30 250 Td <0041004200430044> Tj ET"),
            mk_stream(CMAP),
            "<< /Type /FontDescriptor /FontName /Example /Flags 4 /FontBBox [0 -200 1000 800] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 710 /StemV 90 >>".to_string(),
        ];

        let mut doc = String::from("%PDF-1.5\n");
        let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
        for (i, obj) in objects.iter().enumerate() {
            xref.push_str(&format!("{:010} 00000 n \n", doc.len()));
            doc.push_str(&format!("{} 0 obj\n{}\nendobj\n", i + 1, obj));
        }
        let offset = doc.len();
        doc.push_str(&xref);
        doc.push_str(&format!(
            "trailer\n<< /Root 1 0 R /Size {} >>\nstartxref\n{}\n%%EOF\n",
            objects.len() + 1,
            offset
        ));
        doc.into_bytes()
    }

    #[test]
    fn test_local_directory_multimodal_scanners() {
        let env = EnvGuard::new();
        env.set("MNEMON_DISABLE_OCR", "1");

        let tmp = TempTestDir::new("multimodal");
        let db_path = tmp.path.join("index.db").to_string_lossy().into_owned();
        let store = Store::open(&db_path).expect("open store");

        let dir = tmp.path.join("docs");
        fs::create_dir_all(&dir).expect("mkdir docs");
        let md_path = dir.join("kyoto.md");
        let pdf_path = dir.join("kikunoi-confirm.pdf");
        let img_path = dir.join("jr-ticket.png");

        fs::write(
            &md_path,
            b"# Kyoto Plan\n\n## Morning\nVisit Tofukuji at 07:10.\n",
        )
        .expect("write md");
        fs::write(
            &pdf_path,
            build_minimal_test_pdf(&[
                "Booking Reference KKN-1115",
                "No shellfish kaiseki matsutake duck menu confirmed",
            ]),
        )
        .expect("write pdf");
        fs::write(&img_path, build_minimal_test_png(64, 32)).expect("write png");

        let dir_str = dir.to_string_lossy().into_owned();
        let res = store
            .sync_local_directory("dir-kyoto", "dev-1", &dir_str, "", None)
            .expect("sync_local_directory");
        assert_eq!(res.docs_written, 3, "expected 3 docs (md+pdf+png)");

        let pdf_sec_uid: String = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT sec.section_uid FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.mime='application/pdf' AND sec.anchor='page=2'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .expect("query pdf page=2");
        let pdf_res = store
            .resolve(&ResolveRequest {
                message_uid: pdf_sec_uid,
                context_lines: 1,
                ..Default::default()
            })
            .expect("resolve pdf");
        assert_eq!(pdf_res.mime, "application/pdf");
        assert_eq!(pdf_res.anchor, "page=2");
        assert!(pdf_res.uri.starts_with("file://"));
        assert_eq!(pdf_res.status, "verified");
        assert!(pdf_res.quote.contains("matsutake"));
        assert_eq!(pdf_res.context_before.len(), 1);

        let img_sec_uid: String = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT sec.section_uid FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.mime='image/png'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .expect("query png section");
        let img_res = store
            .resolve(&ResolveRequest {
                message_uid: img_sec_uid,
                ..Default::default()
            })
            .expect("resolve image");
        assert_eq!(img_res.mime, "image/png");
        assert_eq!(img_res.status, "verified");
        assert!(
            img_res.quote.contains("64×32"),
            "unexpected quote: {}",
            img_res.quote
        );

        let res2 = store
            .sync_local_directory("dir-kyoto", "dev-1", &dir_str, "", None)
            .expect("second sync");
        assert_eq!(res2.docs_written, 0, "expected 0 docs written on unchanged dir");
    }

    #[test]
    fn test_sqlite_ro_memory_db_presets_and_safety() {
        let tmp = TempTestDir::new("sqlite-ro");
        let store =
            Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open index store");

        let mnemon_db_path = tmp.path.join("mnemon.db").to_string_lossy().into_owned();
        {
            let mdb = Connection::open(&mnemon_db_path).expect("open mnemon.db");
            mdb.execute_batch(
                "CREATE TABLE insights (id TEXT PRIMARY KEY, content TEXT, category TEXT, updated_at TEXT);
                 INSERT INTO insights VALUES ('ins-1', 'Prefer quiet early morning temple walks in Kyoto', 'travel', '2026-12-01T08:00:00Z');",
            )
            .expect("seed mnemon.db");
        }

        let holo_db_path = tmp
            .path
            .join("holographic.db")
            .to_string_lossy()
            .into_owned();
        {
            let hdb = Connection::open(&holo_db_path).expect("open holographic.db");
            hdb.execute_batch(
                "CREATE TABLE facts (fact_id TEXT PRIMARY KEY, key TEXT, value TEXT, updated_at TEXT);
                 INSERT INTO facts VALUES ('f-1', 'Allergy', 'No shellfish in Japanese kaiseki meals', '2026-12-02T09:00:00Z');",
            )
            .expect("seed holographic.db");
        }

        let mem0_db_path = tmp.path.join("history.db").to_string_lossy().into_owned();
        {
            let zdb = Connection::open(&mem0_db_path).expect("open history.db");
            zdb.execute_batch(
                "CREATE TABLE history (id TEXT PRIMARY KEY, memory_id TEXT, prev_value TEXT, new_value TEXT, event TEXT, updated_at TEXT);
                 INSERT INTO history VALUES ('h-1', 'mem-9', '6 days', '8 days Kansai trip with Kumano Kodo', 'UPDATE', '2026-12-03T10:00:00Z');
                 INSERT INTO history VALUES ('h-2', 'mem-old', 'old', 'should skip deleted', 'DELETE', '2026-12-03T11:00:00Z');",
            )
            .expect("seed history.db");
        }

        for (id, path, want_provider, want_anchor, want_sections) in [
            ("st-mnemon", &mnemon_db_path, "Mnemon", "table=insights&row=ins-1", 1usize),
            ("st-holo", &holo_db_path, "Holographic", "table=facts&row=f-1", 1usize),
            ("st-mem0", &mem0_db_path, "Mem0", "table=history&row=h-1", 1usize),
        ] {
            let rs = RouteStore {
                store_id: id.to_string(),
                kind: "sqlite_ro".to_string(),
                uri: path.clone(),
                enabled: true,
                ..Default::default()
            };
            let ir = store.sync_sqlite_ro_store(&rs).expect("sync_sqlite_ro_store");
            assert_eq!(ir.sections_written, want_sections, "{id} sections_written");

            let (sec_uid, provider, anchor, body, meta): (String, String, String, String, String) =
                store
                    .with_conn(|conn| {
                        Ok(conn.query_row(
                            "SELECT sec.section_uid, d.provider, sec.anchor, sec.content_text, sec.meta_json FROM idx_doc_sections sec JOIN idx_docs d ON d.doc_id=sec.doc_id WHERE d.store_id=?1",
                            params![id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                        )?)
                    })
                    .expect("query indexed sqlite section");
            assert_eq!(provider, want_provider);
            assert_eq!(anchor, want_anchor);
            assert!(meta.contains("\"数据表\""));
            if id == "st-holo" {
                assert!(
                    body.starts_with("Allergy："),
                    "expected fullwidth colon in {body}"
                );
                assert!(meta.contains("\"条目\""));
            }

            let res = store
                .resolve(&ResolveRequest {
                    message_uid: sec_uid,
                    ..Default::default()
                })
                .expect("resolve sqlite section");
            assert_eq!(res.mime, "application/vnd.sqlite3");
            assert_eq!(res.status, "verified");
        }

        let ir_skip = store
            .sync_sqlite_ro_store(&RouteStore {
                store_id: "st-mnemon".to_string(),
                kind: "sqlite_ro".to_string(),
                uri: mnemon_db_path.clone(),
                enabled: true,
                ..Default::default()
            })
            .expect("unchanged sqlite_ro skip");
        assert_eq!(ir_skip.docs_written, 0);

        let mut bad_cfg = BTreeMap::new();
        bad_cfg.insert("query".to_string(), json!("DELETE FROM insights"));
        let bad_res = store.sync_sqlite_ro_store(&RouteStore {
            store_id: "st-bad".to_string(),
            kind: "sqlite_ro".to_string(),
            uri: mnemon_db_path.clone(),
            enabled: true,
            config: bad_cfg,
            ..Default::default()
        });
        assert!(bad_res.is_err(), "expected mutating custom query to be rejected");

        let mut ok_cfg = BTreeMap::new();
        ok_cfg.insert(
            "query".to_string(),
            json!("SELECT id, content FROM insights"),
        );
        let custom_res = store
            .sync_sqlite_ro_store(&RouteStore {
                store_id: "st-custom".to_string(),
                kind: "sqlite_ro".to_string(),
                uri: mnemon_db_path,
                enabled: true,
                config: ok_cfg,
                ..Default::default()
            })
            .expect("custom select query");
        assert_eq!(custom_res.sections_written, 1);
    }

    fn spawn_mock_vlm_server(
        use_chunked: bool,
        expected_reqs: usize,
    ) -> (
        String,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vlm");
        let addr = listener.local_addr().expect("local addr");
        let saw_image_url = Arc::new(AtomicBool::new(false));
        let saw_auth = Arc::new(AtomicBool::new(false));
        let saw_img_clone = Arc::clone(&saw_image_url);
        let saw_auth_clone = Arc::clone(&saw_auth);
        let served = Arc::new(AtomicUsize::new(0));

        let handle = std::thread::spawn(move || {
            while served.load(Ordering::SeqCst) < expected_reqs {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                served.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut reader = BufReader::new(stream);
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    let Ok(n) = reader.read_line(&mut line) else {
                        break;
                    };
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    let low = line.to_ascii_lowercase();
                    if low.starts_with("content-length:") {
                        content_len = line[15..].trim().parse().unwrap_or(0);
                    } else if low.starts_with("authorization:")
                        && line.contains("Bearer test-vlm-key")
                    {
                        saw_auth_clone.store(true, Ordering::SeqCst);
                    }
                }
                let mut req_body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut req_body);
                if String::from_utf8_lossy(&req_body).contains("data:image/png;base64,") {
                    saw_img_clone.store(true, Ordering::SeqCst);
                }

                let json_body = r#"{"choices":[{"message":{"content":"架构图：Mnemon 联邦来源协议，连接本机索引与标准 MCP。"}}]}"#;
                let mut stream = reader.into_inner();
                if use_chunked {
                    let b = json_body.as_bytes();
                    let split = b.len() / 2;
                    let part1 = &b[..split];
                    let part2 = &b[split..];
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n",
                        part1.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(part1);
                    let _ = stream.write_all(format!("\r\n{:X}\r\n", part2.len()).as_bytes());
                    let _ = stream.write_all(part2);
                    let _ = stream.write_all(b"\r\n0\r\n\r\n");
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_body.len(),
                        json_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), saw_image_url, saw_auth, handle)
    }

    #[test]
    fn test_portable_vlm_image_indexing() {
        let env = EnvGuard::new();
        let tmp = TempTestDir::new("vlm");
        let store = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open store");

        let docs_dir = tmp.path.join("img_docs");
        fs::create_dir_all(&docs_dir).expect("mkdir img_docs");
        fs::write(docs_dir.join("diagram.png"), build_minimal_test_png(24, 16))
            .expect("write diagram.png");

        env.set("MNEMON_VLM_URL", "");
        env.set("MNEMON_VLM_MODEL", "");
        env.set("MNEMON_LOCAL_OCR_FALLBACK", "0");

        let docs_dir_str = docs_dir.to_string_lossy().into_owned();
        store
            .sync_local_directory("st-img", "dev-1", &docs_dir_str, "", None)
            .expect("first sync without vlm");

        let (provider1, content1): (String, String) = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT d.provider, s.content_text FROM idx_doc_sections s JOIN idx_docs d ON d.doc_id=s.doc_id WHERE d.store_id='st-img'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .expect("query metadata image");
        assert_eq!(provider1, "图片");
        assert!(content1.contains("24×16"), "got content1={content1}");

        // Test Content-Length VLM upgrade via SyncLocalDirectory
        let (srv_url, saw_image_url, saw_auth, handle) = spawn_mock_vlm_server(false, 1);
        env.set("MNEMON_VLM_URL", &srv_url);
        env.set("MNEMON_VLM_MODEL", "deepseek-ai/DeepSeek-OCR");
        env.set("MNEMON_VLM_KEY", "test-vlm-key");
        env.set("MNEMON_OUTPUT_LANGUAGE", "zh-CN");

        store
            .sync_local_directory("st-img", "dev-1", &docs_dir_str, "", None)
            .expect("second sync with vlm");
        let _ = handle.join();

        assert!(
            saw_image_url.load(Ordering::SeqCst),
            "expected base64 image_url payload"
        );
        assert!(
            saw_auth.load(Ordering::SeqCst),
            "expected Authorization Bearer header"
        );

        let (provider2, content2): (String, String) = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT d.provider, s.content_text FROM idx_doc_sections s JOIN idx_docs d ON d.doc_id=s.doc_id WHERE d.store_id='st-img'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .expect("query upgraded vlm image");
        assert_eq!(provider2, "VLM");
        assert!(
            content2.contains("联邦来源协议"),
            "got content2={content2}"
        );

        // Also test Transfer-Encoding: chunked directly on run_portable_vlm_analyze
        let (chunked_url, saw_img_chunked, _, chunked_handle) = spawn_mock_vlm_server(true, 1);
        let chunked_text = run_portable_vlm_analyze(
            &chunked_url,
            "deepseek-ai/DeepSeek-OCR",
            "test-vlm-key",
            "image/png",
            &build_minimal_test_png(8, 8),
        );
        let _ = chunked_handle.join();
        assert!(saw_img_chunked.load(Ordering::SeqCst));
        assert!(chunked_text.contains("联邦来源协议"));
    }

    #[test]
    fn test_sync_local_directory_move_modify_delete_and_resolve() {
        let env = EnvGuard::new();
        env.set("MNEMON_DISABLE_OCR", "1");

        let tmp = TempTestDir::new("move-mod-del");
        let store = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open store");

        let docs_dir = tmp.path.join("docs");
        fs::create_dir_all(&docs_dir).expect("mkdir docs");
        let docs_dir_str = docs_dir.to_string_lossy().into_owned();

        let orig_path = docs_dir.join("spec.md");
        let orig_body = "# Architecture Spec\n\nPrimary transport is gRPC with HTTP/2.\n";
        fs::write(&orig_path, orig_body).expect("write spec.md");

        let res1 = store
            .sync_local_directory("st-docs", "dev-1", &docs_dir_str, "", None)
            .expect("sync 1");
        assert_eq!(res1.docs_written, 1);

        let (orig_doc_id, sec_uid): (String, String) = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT d.doc_id, s.section_uid FROM idx_doc_sections s JOIN idx_docs d ON d.doc_id=s.doc_id WHERE d.store_id='st-docs'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .expect("query orig doc");

        let moved_path = docs_dir.join("architecture-v2.md");
        fs::rename(&orig_path, &moved_path).expect("rename spec.md");
        let moved_path_str = fileidentity::abs_lexical(&moved_path.to_string_lossy())
            .unwrap_or_else(|| moved_path.to_string_lossy().into_owned());

        let res_move = store
            .sync_local_directory("st-docs", "dev-1", &docs_dir_str, "", None)
            .expect("sync move");
        assert_eq!(res_move.docs_moved, 1);
        assert_eq!(res_move.docs_deleted, 0);

        let (after_move_doc_id, after_move_path): (String, String) = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT doc_id, path FROM idx_docs WHERE store_id='st-docs'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .expect("query moved doc");
        assert_eq!(after_move_doc_id, orig_doc_id);
        assert_eq!(after_move_path, moved_path_str);

        let resolved_moved = store
            .resolve(&ResolveRequest {
                message_uid: sec_uid.clone(),
                ..Default::default()
            })
            .expect("resolve moved");
        assert_eq!(resolved_moved.status, "verified");
        assert_eq!(resolved_moved.source_path, moved_path_str);

        let mod_body = "# Architecture Spec\n\nPrimary transport switched to QUIC over HTTP/3.\n";
        fs::write(&moved_path, mod_body).expect("modify moved file");
        let resolved_drift = store
            .resolve(&ResolveRequest {
                message_uid: sec_uid.clone(),
                ..Default::default()
            })
            .expect("resolve drift");
        assert_eq!(resolved_drift.status, "modified");

        let res_mod = store
            .sync_local_directory("st-docs", "dev-1", &docs_dir_str, "", None)
            .expect("sync mod");
        assert_eq!(res_mod.docs_written, 1);

        fs::remove_file(&moved_path).expect("remove moved file");
        let resolved_gone = store
            .resolve(&ResolveRequest {
                message_uid: sec_uid,
                ..Default::default()
            })
            .expect("resolve missing");
        assert_eq!(resolved_gone.status, "missing");

        let res_del = store
            .sync_local_directory("st-docs", "dev-1", &docs_dir_str, "", None)
            .expect("sync del");
        assert_eq!(res_del.docs_deleted, 1);

        let cnt: i64 = store
            .with_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT COUNT(*) FROM idx_doc_sections WHERE doc_id=?1",
                    params![orig_doc_id],
                    |r| r.get(0),
                )?)
            })
            .expect("count sections");
        assert_eq!(cnt, 0);
    }

    #[test]
    fn test_sync_sqlite_ro_store_deleted_purges_index() {
        let tmp = TempTestDir::new("sqlite-del");
        let store = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open store");

        let ext_dir = tmp.path.join("ext");
        fs::create_dir_all(&ext_dir).expect("mkdir ext");
        let ext_db_path = ext_dir.join("mem0.db").to_string_lossy().into_owned();
        {
            let ext_db = Connection::open(&ext_db_path).expect("open mem0.db");
            ext_db
                .execute_batch(
                    "CREATE TABLE memories (id TEXT PRIMARY KEY, memory TEXT);
                     INSERT INTO memories VALUES ('m1','Always use strict JSON schemas');",
                )
                .expect("seed memories");
        }

        let rs = RouteStore {
            store_id: "sq-mem0".to_string(),
            kind: "sqlite_ro".to_string(),
            name: "Mem0".to_string(),
            device_id: "dev-1".to_string(),
            uri: ext_db_path.clone(),
            enabled: true,
            ..Default::default()
        };
        let res1 = store.sync_sqlite_ro_store(&rs).expect("sync 1");
        assert_eq!(res1.docs_written, 1);
        assert!(res1.sections_written >= 1);

        fs::remove_file(&ext_db_path).expect("remove ext db");
        let res_del = store.sync_sqlite_ro_store(&rs).expect("sync after delete");
        assert_eq!(res_del.docs_deleted, 1);

        let (sec_cnt, st_status): (i64, String) = store
            .with_conn(|conn| {
                let cnt: i64 =
                    conn.query_row("SELECT COUNT(*) FROM idx_doc_sections", [], |r| r.get(0))?;
                let st: String = conn.query_row(
                    "SELECT status FROM idx_route_stores WHERE store_id='sq-mem0'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((cnt, st))
            })
            .expect("query purged sqlite store");
        assert_eq!(sec_cnt, 0);
        assert_eq!(st_status, "missing");
    }

    #[test]
    fn test_resolve_virtual_edge_session_skips_local_stat() {
        let tmp = TempTestDir::new("edge");
        let store = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open store");

        store
            .commit_ingest(IngestBatch {
                device_id: "dev-shanghai".to_string(),
                store_id: "edge-dev-shanghai".to_string(),
                sessions: vec![SessionInput {
                    session_uid: "claude:dev-shanghai:s1".to_string(),
                    agent: "claude".to_string(),
                    native_session_id: "s1.jsonl".to_string(),
                    cwd: "/workspace/nebula-db".to_string(),
                    messages: vec![MessageInput {
                        message_uid: "edge:abc:1:def".to_string(),
                        native_msg_id: "m1".to_string(),
                        role: "user".to_string(),
                        turn_kind: "human".to_string(),
                        created_at: "2026-12-10T01:00:00Z".to_string(),
                        dialogue_text:
                            "NebulaDB uses Multi-Raft and zstd level 3 WAL compression."
                                .to_string(),
                        ordinal: 1,
                        locator_kind: "jsonl_offset".to_string(),
                        source_locator: "{\"byteOffset\":0,\"byteLen\":128}".to_string(),
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .expect("commit_ingest edge");

        let res = store
            .resolve(&ResolveRequest {
                message_uid: "edge:abc:1:def".to_string(),
                ..Default::default()
            })
            .expect("resolve edge");
        assert_eq!(res.device_id, "dev-shanghai");
        assert_eq!(res.store_id, "edge-dev-shanghai");
        assert_eq!(res.status, "verified");
        assert!(res.uri.starts_with("edge://"));
    }

    #[test]
    fn test_pdf_text_layer_is_independent_of_image_ocr() {
        let env = EnvGuard::new();
        env.set("MNEMON_DISABLE_OCR", "1");

        let tmp = TempTestDir::new("pdf-cmap");
        let dir = tmp.path.join("lib");
        fs::create_dir_all(&dir).expect("mkdir lib");
        let pdf_path = dir.join("notes.pdf");
        fs::write(&pdf_path, mapped_font_pdf()).expect("write notes.pdf");

        let db = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open db");
        let dir_str = dir.to_string_lossy().into_owned();

        let sync_dir = |writes: usize| {
            let got = db
                .sync_local_directory("library", "desk", &dir_str, "", None)
                .expect("sync_local_directory");
            assert_eq!(got.docs_written, writes);
        };

        sync_dir(1);
        let text: String = db
            .with_conn(|conn| {
                Ok(conn.query_row("SELECT content_text FROM idx_doc_sections", [], |r| {
                    r.get(0)
                })?)
            })
            .expect("read pdf content_text");

        let has_pdftotext = run_cmd_with_timeout(
            "pdftotext",
            &["-v"],
            None,
            Duration::from_secs(2),
        )
        .is_some();
        if cfg!(target_os = "macos") || has_pdftotext {
            let joined: String = text.split_whitespace().collect();
            assert_eq!(joined, "天气晴朗", "font glyphs used as text: {text:?}");
        } else {
            assert!(
                text.contains("notes.pdf"),
                "presented glyph codes without a decoder: {text:?}"
            );
        }

        sync_dir(0);
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE idx_doc_sections SET meta_json='{\"page\":1,\"mime\":\"application/pdf\"}'",
                [],
            )?;
            Ok(())
        })
        .expect("downgrade meta_json");
        sync_dir(1);
        sync_dir(0);
    }

    #[test]
    fn test_pdf_page_bound_keeps_utf8() {
        let env = EnvGuard::new();
        env.set("MNEMON_DISABLE_OCR", "1");

        let snow = "雪".repeat(3000);
        let raw = build_minimal_test_pdf(&[&snow]);
        let (_, _, _, sections) =
            extract_pdf_content("plain.pdf", &raw).expect("extract_pdf_content");
        assert_eq!(sections.len(), 1);
        assert!(sections[0].content_text.len() <= 8000);
        assert_eq!(sections[0].content_text.len(), 7998);
        assert!(std::str::from_utf8(sections[0].content_text.as_bytes()).is_ok());
    }

    #[test]
    fn test_image_dimensions_png_gif_jpeg_webp_and_base64() {
        // Base64 RFC 4648 test vectors
        assert_eq!(base64_encode_std(b""), "");
        assert_eq!(base64_encode_std(b"f"), "Zg==");
        assert_eq!(base64_encode_std(b"fo"), "Zm8=");
        assert_eq!(base64_encode_std(b"foo"), "Zm9v");
        assert_eq!(base64_encode_std(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode_std(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode_std(b"foobar"), "Zm9vYmFy");

        // PNG
        let png = build_minimal_test_png(320, 180);
        assert_eq!(decode_image_dimensions(&png), Some((320, 180)));

        // GIF89a (width=1024, height=768 LE)
        let mut gif = Vec::from(&b"GIF89a"[..]);
        gif.extend_from_slice(&1024u16.to_le_bytes());
        gif.extend_from_slice(&768u16.to_le_bytes());
        assert_eq!(decode_image_dimensions(&gif), Some((1024, 768)));

        // JPEG with APP0 before SOF0 (height=480, width=640 BE)
        let mut jpg = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x06, 0x4A, 0x46, 0x49, 0x46, // APP0 len=6
            0xFF, 0xFF, 0xC0, 0x00, 0x0B, 0x08, // fill + SOF0 len=11 precision=8
        ];
        jpg.extend_from_slice(&480u16.to_be_bytes()); // Y = height
        jpg.extend_from_slice(&640u16.to_be_bytes()); // X = width
        jpg.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
        assert_eq!(decode_image_dimensions(&jpg), Some((640, 480)));

        // WebP VP8 (lossy)
        let mut vp8 = Vec::from(&b"RIFF\x24\x00\x00\x00WEBPVP8 \x0E\x00\x00\x00\x00\x00\x00\x9D\x01\x2A"[..]);
        vp8.extend_from_slice(&(800u16 | 0x4000).to_le_bytes()); // scale bits ignored via & 0x3FFF
        vp8.extend_from_slice(&(600u16 | 0x8000).to_le_bytes());
        assert_eq!(decode_image_dimensions(&vp8), Some((800, 600)));

        // WebP VP8L (lossless: width=500, height=300)
        let mut vp8l = Vec::from(&b"RIFF\x18\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2F"[..]);
        let packed: u32 = (500 - 1) | ((300 - 1) << 14);
        vp8l.extend_from_slice(&packed.to_le_bytes());
        assert_eq!(decode_image_dimensions(&vp8l), Some((500, 300)));

        // WebP VP8X (extended: width=1920, height=1080)
        let mut vp8x = Vec::from(&b"RIFF\x1E\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00\x00\x00\x00\x00"[..]);
        let w_m1 = 1920u32 - 1;
        let h_m1 = 1080u32 - 1;
        vp8x.extend_from_slice(&[
            (w_m1 & 0xFF) as u8,
            ((w_m1 >> 8) & 0xFF) as u8,
            ((w_m1 >> 16) & 0xFF) as u8,
            (h_m1 & 0xFF) as u8,
            ((h_m1 >> 8) & 0xFF) as u8,
            ((h_m1 >> 16) & 0xFF) as u8,
        ]);
        assert_eq!(decode_image_dimensions(&vp8x), Some((1920, 1080)));
    }

    #[test]
    fn test_pdf_pure_rust_zlib_utf16_surrogates_and_tj_arrays() {
        // Build a zlib-compressed content stream containing TJ array + UTF-16BE surrogate pair (U+1F600 = D83D DE00)
        let raw_ops = b"BT [(Hello ) -120 <FEFFD83DDE000020548C>] TJ (World\\nNext) ' ET";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_ops).expect("zlib write");
        let compressed = enc.finish().expect("zlib finish");

        let mut pdf = Vec::from(&b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\r\n"[..]);
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\r\nendstream\nendobj\n%%EOF\n");

        let pages = extract_pdf_pages_pure_rust(&pdf);
        assert_eq!(pages.len(), 1);
        assert!(
            pages[0].contains("Hello 😀 和"),
            "unexpected decoded UTF-16BE + TJ text: {:?}",
            pages[0]
        );
        assert!(pages[0].contains("World"));
        assert!(pages[0].contains("Next"));
    }

    #[test]
    fn test_markdown_frontmatter_fences_plain_text_and_mime() {
        assert_eq!(detect_local_mime("foo.mdx"), "text/markdown");
        assert_eq!(detect_local_mime("app.log"), "text/plain");
        assert_eq!(detect_local_mime("doc.PDF"), "application/pdf");
        assert_eq!(detect_local_mime("photo.WEBP"), "image/webp");
        assert_eq!(detect_local_mime("mem.sqlite3"), "application/vnd.sqlite3");
        assert_eq!(detect_local_mime("bin.unknown"), "application/octet-stream");

        let md = b"---\ntitle: \"Custom Title\"\ntags:\n  - rust\n  - \"sqlite\"\nkeywords: [fts5, rust]\n---\nIntro text\n\n```sh\n# Not a heading\n```\n\n## Section A\nBody A\n\n### Sub A1\nBody A1\n";
        let (title, tags, provider, secs) =
            extract_markdown_or_text("/tmp/guide.md", "text/markdown", md).expect("extract md");
        assert_eq!(title, "Custom Title");
        assert_eq!(tags, "rust,sqlite,fts5");
        assert_eq!(provider, "Markdown");
        assert_eq!(secs.len(), 3);
        assert_eq!(secs[0].heading_path, "Custom Title");
        assert!(secs[0].content_text.contains("# Not a heading"));
        assert_eq!(secs[1].heading_path, "Section A");
        assert_eq!(secs[2].heading_path, "Section A > Sub A1");

        // Plain text 40-line chunking
        let mut lines = Vec::new();
        for idx in 1..=55 {
            lines.push(format!("Log line {idx}"));
        }
        let txt = lines.join("\n");
        let (t_title, t_tags, t_prov, t_secs) =
            extract_markdown_or_text("/var/log/server.log", "text/plain", txt.as_bytes())
                .expect("extract text");
        assert_eq!(t_title, "server");
        assert_eq!(t_tags, "");
        assert_eq!(t_prov, "文本");
        assert_eq!(t_secs.len(), 2);
        assert_eq!(t_secs[0].anchor, "line=1-40");
        assert_eq!(t_secs[1].anchor, "line=41-55");
    }

    #[test]
    fn test_scope_policies_extensions_ignored_dirs_and_generic_sqlite() {
        let env = EnvGuard::new();
        env.set("MNEMON_DISABLE_OCR", "1");

        if let Ok(home) = user_home_dir() {
            let home_s = home.to_string_lossy().into_owned();
            assert_eq!(expand_user_home_path("~"), home_s);
            assert_eq!(
                expand_user_home_path("file://~/notes/a.md"),
                fileidentity::clean_native(&home.join("notes/a.md").to_string_lossy())
            );
        }
        assert_eq!(
            file_path_to_uri("https://example.com/a.md"),
            "https://example.com/a.md"
        );

        let tmp = TempTestDir::new("scope-ext");
        let store = Store::open(&tmp.path.join("index.db").to_string_lossy()).expect("open store");

        let root = tmp.path.join("vault");
        fs::create_dir_all(root.join(".hidden")).expect("mkdir .hidden");
        fs::create_dir_all(root.join("node_modules/pkg")).expect("mkdir node_modules");
        fs::create_dir_all(root.join("target/debug")).expect("mkdir target");
        fs::create_dir_all(root.join("sub")).expect("mkdir sub");

        fs::write(root.join(".hidden/secret.md"), b"# Secret\n").expect("write secret");
        fs::write(root.join("node_modules/pkg/readme.md"), b"# Pkg\n").expect("write pkg");
        fs::write(root.join("target/debug/out.md"), b"# Out\n").expect("write out");
        fs::write(root.join("sub/keep.md"), b"# Keep\nKept content\n").expect("write keep.md");
        fs::write(root.join("sub/skip.txt"), b"Should be filtered by extensions\n")
            .expect("write skip.txt");

        store
            .upsert_route_store(RouteStore {
                store_id: "st-vault".to_string(),
                kind: "markdown_dir".to_string(),
                name: "Custom Vault Name".to_string(),
                uri: root.to_string_lossy().into_owned(),
                enabled: true,
                ..Default::default()
            })
            .expect("upsert route store");

        let mut cfg = BTreeMap::new();
        cfg.insert("scopePolicy".to_string(), json!("isolated"));
        cfg.insert("extensions".to_string(), json!(["md"]));

        let res = store
            .sync_local_directory(
                "st-vault",
                "dev-1",
                &root.to_string_lossy(),
                "/ignored/ws",
                Some(&cfg),
            )
            .expect("sync vault");
        assert_eq!(res.docs_written, 1, "only sub/keep.md should be indexed");

        let (ws_key, preserved_name): (String, String) = store
            .with_conn(|conn| {
                let ws: String = conn.query_row(
                    "SELECT workspace_key FROM idx_docs WHERE store_id='st-vault'",
                    [],
                    |r| r.get(0),
                )?;
                let nm: String = conn.query_row(
                    "SELECT name FROM idx_route_stores WHERE store_id='st-vault'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((ws, nm))
            })
            .expect("query ws & store name");
        assert_eq!(ws_key, "store:st-vault");
        assert_eq!(preserved_name, "Custom Vault Name");

        // Generic SQLite table fallback + deleted_at filtering
        let gen_db_path = tmp.path.join("notes.sqlite").to_string_lossy().into_owned();
        {
            let gdb = Connection::open(&gen_db_path).expect("open generic db");
            gdb.execute_batch(
                "CREATE TABLE project_notes (uid TEXT PRIMARY KEY, title TEXT, summary TEXT, deleted_at TEXT, created_at TEXT);
                 INSERT INTO project_notes VALUES ('n1', 'Milestone', 'Ship v1.0 Rust index', NULL, '2026-12-15T00:00:00Z');
                 INSERT INTO project_notes VALUES ('n2', 'Old', 'Soft-deleted row', '2026-12-16T00:00:00Z', '2026-12-14T00:00:00Z');",
            )
            .expect("seed generic db");
        }
        let gen_res = store
            .sync_sqlite_ro_store(&RouteStore {
                store_id: "st-generic".to_string(),
                kind: "sqlite_ro".to_string(),
                uri: gen_db_path,
                enabled: true,
                ..Default::default()
            })
            .expect("sync generic sqlite");
        assert_eq!(gen_res.sections_written, 1);
    }
}
