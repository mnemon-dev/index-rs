use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

#[derive(Clone)]
struct FileStamp {
    inode: i64,
    size: u64,
    mtime: Option<SystemTime>,
}

fn stat_regular(path: &Path) -> anyhow::Result<Option<FileStamp>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                anyhow::bail!("SQLite input must be a regular file: {}", path.display());
            }
            Ok(Some(FileStamp {
                inode: fileidentity::inode(path, &meta),
                size: meta.len(),
                mtime: meta.modified().ok(),
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn same_stamp(a: &Option<FileStamp>, b: &Option<FileStamp>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            (x.inode == 0 || y.inode == 0 || x.inode == y.inode)
                && x.size == y.size
                && x.mtime == y.mtime
        }
        _ => false,
    }
}

pub struct SQLiteSnapshot {
    pub path: PathBuf,
    pub immutable: bool,
    check_targets: Option<(PathBuf, Option<FileStamp>, PathBuf, Option<FileStamp>)>,
    temp_dir: Option<PathBuf>,
}

impl SQLiteSnapshot {
    pub fn check(&self) -> anyhow::Result<()> {
        if let Some((db_path, db_before, wal_path, wal_before)) = &self.check_targets {
            let db_after = stat_regular(db_path)?;
            let wal_after = stat_regular(wal_path)?;
            if !same_stamp(db_before, &db_after) || !same_stamp(wal_before, &wal_after) {
                anyhow::bail!("SQLite input changed during snapshot; retry");
            }
        }
        Ok(())
    }

    pub fn close(mut self) {
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl Drop for SQLiteSnapshot {
    fn drop(&mut self) {
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

pub fn open_sqlite_read_only<P: AsRef<Path>>(path: P) -> anyhow::Result<SQLiteSnapshot> {
    let p = path.as_ref();
    let db = stat_regular(p)?;
    if db.is_none() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "file does not exist").into());
    }
    let wal_path = PathBuf::from(format!("{}-wal", p.display()));
    let shm_path = PathBuf::from(format!("{}-shm", p.display()));
    let wal = stat_regular(&wal_path)?;
    let shm = stat_regular(&shm_path)?;

    let mut f = File::open(p)?;
    let mut header = [0u8; 20];
    f.read_exact(&mut header)?;
    drop(f);

    if header[18] != 2 || header[19] != 2 {
        return Ok(SQLiteSnapshot {
            path: p.to_path_buf(),
            immutable: false,
            check_targets: None,
            temp_dir: None,
        });
    }

    let immutable = match &wal {
        None => true,
        Some(w) => w.size == 0,
    };
    if immutable {
        return Ok(SQLiteSnapshot {
            path: p.to_path_buf(),
            immutable: true,
            check_targets: Some((p.to_path_buf(), db, wal_path, wal)),
            temp_dir: None,
        });
    }
    if shm.is_some() {
        return Ok(SQLiteSnapshot {
            path: p.to_path_buf(),
            immutable: false,
            check_targets: None,
            temp_dir: None,
        });
    }

    let dir = make_sqlite_temp_dir()?;
    let snap_db = dir.join("snapshot.db");
    let snap_wal = PathBuf::from(format!("{}-wal", snap_db.display()));
    let copy_res = copy_sqlite_file(p, &snap_db).and_then(|_| copy_sqlite_file(&wal_path, &snap_wal));
    if let Err(e) = copy_res {
        let _ = fs::remove_dir_all(&dir);
        return Err(e);
    }

    let check_snap = SQLiteSnapshot {
        path: snap_db.clone(),
        immutable: false,
        check_targets: Some((p.to_path_buf(), db, wal_path, wal)),
        temp_dir: None,
    };
    if let Err(e) = check_snap.check() {
        let _ = fs::remove_dir_all(&dir);
        return Err(e);
    }

    Ok(SQLiteSnapshot {
        path: snap_db,
        immutable: false,
        check_targets: None,
        temp_dir: Some(dir),
    })
}

fn make_sqlite_temp_dir() -> anyhow::Result<PathBuf> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..1000 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("horizon-session-sqlite-{pid}-{nanos}-{n}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("failed to create temporary SQLite snapshot directory")
}

fn copy_sqlite_file(from: &Path, to: &Path) -> anyhow::Result<()> {
    let mut src = File::open(from)?;
    let mut opt = OpenOptions::new();
    opt.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    let mut dst = opt.open(to)?;
    std::io::copy(&mut src, &mut dst)?;
    Ok(())
}
