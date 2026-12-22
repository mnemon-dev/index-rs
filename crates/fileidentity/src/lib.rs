use std::borrow::Cow;
use std::fs::Metadata;
use std::path::Path;

#[cfg(unix)]
pub fn inode<P: AsRef<Path>>(_path: P, meta: &Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino() as i64
}

#[cfg(windows)]
pub fn inode<P: AsRef<Path>>(path: P, _meta: &Metadata) -> i64 {
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    #[repr(C)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(
            h_file: Handle,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    let os_str = path.as_ref().as_os_str();
    let mut wide: Vec<u16> = os_str.encode_wide().collect();
    if wide.contains(&0) {
        return 0;
    }
    wide.push(0);

    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            0,
            share,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return 0;
        }
        let mut info = core::mem::zeroed::<ByHandleFileInformation>();
        let ok = GetFileInformationByHandle(h, &mut info);
        CloseHandle(h);
        if ok == 0 {
            return 0;
        }
        (((info.file_index_high as u64) << 32) | (info.file_index_low as u64)) as i64
    }
}

#[cfg(not(any(unix, windows)))]
pub fn inode<P: AsRef<Path>>(_path: P, _meta: &Metadata) -> i64 {
    0
}

pub fn inode_from_path<P: AsRef<Path>>(path: P) -> i64 {
    let p = path.as_ref();
    match std::fs::metadata(p) {
        Ok(meta) => inode(p, &meta),
        Err(_) => 0,
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum EncodeMode {
    Path,
    PathSegment,
}

fn should_escape(c: u8, mode: EncodeMode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            EncodeMode::Path => c == b'?',
            EncodeMode::PathSegment => c == b'/' || c == b';' || c == b',' || c == b'?',
        },
        _ => true,
    }
}

fn escape_into(out: &mut String, s: &str, mode: EncodeMode) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = s.as_bytes();
    let mut clean_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if should_escape(b, mode) {
            if clean_start < i {
                out.push_str(&s[clean_start..i]);
            }
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
            clean_start = i + 1;
        }
    }
    if clean_start < bytes.len() {
        out.push_str(&s[clean_start..]);
    }
}

/// Appends `s` escaped identically to Go's `net/url.PathEscape` directly into `out`.
#[inline]
pub fn path_escape_into(out: &mut String, s: &str) {
    escape_into(out, s, EncodeMode::PathSegment);
}

/// Escapes a string identically to Go's `net/url.PathEscape`, borrowing when no byte needs escaping.
#[inline]
pub fn path_escape_cow(s: &str) -> Cow<'_, str> {
    if !s
        .as_bytes()
        .iter()
        .any(|&b| should_escape(b, EncodeMode::PathSegment))
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    escape_into(&mut out, s, EncodeMode::PathSegment);
    Cow::Owned(out)
}

/// Escapes a string identically to Go's `net/url.PathEscape`.
pub fn path_escape(s: &str) -> String {
    if !s
        .as_bytes()
        .iter()
        .any(|&b| should_escape(b, EncodeMode::PathSegment))
    {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    escape_into(&mut out, s, EncodeMode::PathSegment);
    out
}

/// Returns an escaped file URL for a local path and an already-encoded query,
/// matching Go's `fileidentity.URI`.
pub fn uri(name: &str, raw_query: &str) -> String {
    let resolved = abs_lexical(name).unwrap_or_else(|| name.to_string());
    file_uri(&resolved, raw_query, cfg!(windows))
}

/// Internal/testable file URI builder matching Go's `fileURI(name, rawQuery, windows)`.
pub fn file_uri(name: &str, raw_query: &str, windows: bool) -> String {
    let mut p = name.to_string();
    if windows {
        p = p.replace('\\', "/");
        if p.len() >= 2 && p.as_bytes()[1] == b':' {
            p.insert(0, '/');
        }
    }
    let mut out = String::with_capacity(7 + p.len() + raw_query.len() + 1);
    out.push_str("file:");
    if !p.is_empty() {
        out.push_str("//");
    }
    if p == "*" {
        out.push('*');
    } else {
        escape_into(&mut out, &p, EncodeMode::Path);
    }
    if !raw_query.is_empty() {
        out.push('?');
        out.push_str(raw_query);
    }
    out
}

/// Lexically resolves `name` against the current working directory if relative,
/// matching Go's `filepath.Abs`.
pub fn abs_lexical(name: &str) -> Option<String> {
    let p = Path::new(name);
    if p.is_absolute() {
        Some(clean_native(name))
    } else {
        let cwd = std::env::current_dir().ok()?;
        let joined = cwd.join(if name.is_empty() { "." } else { name });
        Some(clean_native(&joined.to_string_lossy()))
    }
}

/// Reports an absolute POSIX session path on Windows. UNC paths start with two
/// slashes and retain the host's native handling.
pub fn imported_posix(name: &str) -> bool {
    std::path::MAIN_SEPARATOR != '/' && name.starts_with('/') && !name.starts_with("//")
}

/// Preserves the path syntax of a session imported from another host so
/// parsing, ingestion and scoped lookup agree.
pub fn clean_workspace(name: &str) -> String {
    if imported_posix(name) {
        clean_posix(name)
    } else {
        clean_native(name)
    }
}

#[inline]
fn is_already_clean_posix(p: &str) -> bool {
    let b = p.as_bytes();
    if b.is_empty() {
        return false;
    }
    if p == "/" || p == "." || p == ".." {
        return true;
    }
    if b[b.len() - 1] == b'/' {
        return false;
    }
    let mut seg_start = if b[0] == b'/' { 1 } else { 0 };
    let mut i = seg_start;
    while i <= b.len() {
        if i == b.len() || b[i] == b'/' {
            let seg = &b[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    true
}

/// Lexically cleans a POSIX slash-separated path identically to Go's `path.Clean`.
pub fn clean_posix(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    if is_already_clean_posix(p) {
        return p.to_string();
    }
    let rooted = p.starts_with('/');
    let mut stack: Vec<&str> = Vec::with_capacity(16);
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                    } else if !rooted {
                        stack.push("..");
                    }
                } else if !rooted {
                    stack.push("..");
                }
            }
            _ => stack.push(seg),
        }
    }
    if stack.is_empty() {
        return if rooted {
            "/".to_string()
        } else {
            ".".to_string()
        };
    }
    let mut out = String::with_capacity(p.len());
    if rooted {
        out.push('/');
    }
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

pub fn clean_native(p: &str) -> String {
    #[cfg(not(windows))]
    {
        clean_posix(p)
    }
    #[cfg(windows)]
    {
        clean_windows(p)
    }
}

/// Lexically extracts the last path element identically to Go's `path.Base`.
pub fn base_posix(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(idx) => trimmed[idx + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// Lexically extracts the parent directory identically to Go's `path.Dir`.
pub fn dir_posix(p: &str) -> String {
    match p.rfind('/') {
        Some(idx) => {
            let head = &p[..idx];
            clean_posix(if head.is_empty() { "/" } else { head })
        }
        None => ".".to_string(),
    }
}

pub fn base_native(p: &str) -> String {
    #[cfg(not(windows))]
    {
        base_posix(p)
    }
    #[cfg(windows)]
    {
        base_windows(p)
    }
}

pub fn dir_native(p: &str) -> String {
    #[cfg(not(windows))]
    {
        dir_posix(p)
    }
    #[cfg(windows)]
    {
        dir_windows(p)
    }
}

fn windows_vol_len(norm: &str) -> usize {
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return 2;
    }
    if norm.starts_with("\\\\") {
        let rest = &norm[2..];
        if let Some(idx1) = rest.find('\\') {
            if idx1 > 0 {
                let after_server = &rest[idx1 + 1..];
                if !after_server.is_empty() && !after_server.starts_with('\\') {
                    return match after_server.find('\\') {
                        Some(idx2) => 2 + idx1 + 1 + idx2,
                        None => norm.len(),
                    };
                }
            }
        }
    }
    0
}

pub fn base_windows(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let norm = p.replace('/', "\\");
    let vol_len = windows_vol_len(&norm);
    let tail = norm[vol_len..].trim_end_matches('\\');
    if tail.is_empty() {
        return "\\".to_string();
    }
    match tail.rfind('\\') {
        Some(idx) => tail[idx + 1..].to_string(),
        None => tail.to_string(),
    }
}

pub fn dir_windows(p: &str) -> String {
    let norm = p.replace('/', "\\");
    let vol_len = windows_vol_len(&norm);
    let vol = &norm[..vol_len];
    let tail = &norm[vol_len..];
    let dir_tail = match tail.rfind('\\') {
        Some(idx) => &tail[..idx + 1],
        None => "",
    };
    clean_windows(&format!("{vol}{dir_tail}"))
}

/// Lexically cleans a Windows path identically to Go's `filepath.Clean`.
pub fn clean_windows(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let norm = p.replace('/', "\\");
    let vol_len = windows_vol_len(&norm);
    let vol = &norm[..vol_len];
    let tail = &norm[vol_len..];
    let rooted = tail.starts_with('\\');
    let mut stack: Vec<&str> = Vec::new();
    for seg in tail.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                    } else if !rooted {
                        stack.push("..");
                    }
                } else if !rooted {
                    stack.push("..");
                }
            }
            _ => stack.push(seg),
        }
    }
    let mut out = String::from(vol);
    if rooted || (vol_len > 2 && stack.is_empty()) {
        out.push('\\');
    }
    if stack.is_empty() {
        if out.is_empty() {
            return ".".to_string();
        }
        if vol_len == 2 && !rooted {
            out.push('.');
        }
        return out;
    }
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 {
            out.push('\\');
        }
        out.push_str(seg);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_uri() {
        let cases = [
            (
                r"D:\work\100% #1\db.sqlite",
                true,
                "file:///D:/work/100%25%20%231/db.sqlite",
            ),
            (
                "c:/用户/index.db",
                true,
                "file:///c:/%E7%94%A8%E6%88%B7/index.db",
            ),
            (
                r"\\server\share\my db",
                true,
                "file:////server/share/my%20db",
            ),
            (r"/tmp/a\b?x.db", false, "file:///tmp/a%5Cb%3Fx.db"),
        ];
        for (name, windows, want) in cases {
            let got = file_uri(name, "mode=ro", windows);
            let expected = format!("{want}?mode=ro");
            assert_eq!(got, expected, "file_uri({name:?})");
        }
    }

    #[test]
    fn test_clean_posix() {
        assert_eq!(clean_posix(""), ".");
        assert_eq!(clean_posix("/"), "/");
        assert_eq!(clean_posix("///a/b/../c/./d/"), "/a/c/d");
        assert_eq!(clean_posix("../a/../b"), "../b");
        assert_eq!(clean_posix("/../a"), "/a");
        assert_eq!(base_posix(".."), "..");
        assert_eq!(dir_posix("/"), "/");
        assert_eq!(dir_posix("README.md"), ".");
    }

    #[test]
    fn test_clean_windows() {
        assert_eq!(clean_windows(""), ".");
        assert_eq!(clean_windows("C:"), "C:.");
        assert_eq!(clean_windows(r"C:a\.."), "C:.");
        assert_eq!(clean_windows(r"C:\"), r"C:\");
        assert_eq!(clean_windows(r"C:\a\.."), r"C:\");
        assert_eq!(clean_windows(r"C:a\b\..\c"), r"C:a\c");
        assert_eq!(clean_windows(r"\\server\share"), r"\\server\share\");
        assert_eq!(clean_windows(r"\\server\share\a\.."), r"\\server\share\");
    }

    #[test]
    fn test_inode() {
        let tmp = std::env::temp_dir();
        let meta = std::fs::metadata(&tmp).unwrap();
        assert!(inode(&tmp, &meta) > 0);
    }
}
