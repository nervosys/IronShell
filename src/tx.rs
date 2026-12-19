//! Filesystem transactions / checkpoints (docs/AGENTIC_FIRST_DESIGN.md §9).
//!
//! A capability no conventional shell offers: bracket a multi-step,
//! file-effecting agent action between `tx_begin` and `tx_commit`/`tx_rollback`,
//! and a failure midway can be **undone**. While a transaction is active,
//! effecting builtins call [`snapshot`] before they modify or delete a path; the
//! journal records the pre-modification state (a backup copy, or a "did not
//! exist" marker for newly-created paths). `rollback` replays those records in
//! reverse to restore the workspace to its pre-transaction state.
//!
//! **Nesting.** `begin` nests: a second `begin` while one is active pushes a child
//! frame (SQL nested-transaction semantics). A child `commit` keeps the child's
//! changes but folds them into the parent (so a later parent `rollback` still
//! undoes them — nothing is durable until the **outermost** commit); a child
//! `rollback` reverts only the child's operations, leaving the parent open. Each
//! frame keeps its own `seen` set and captures its own pre-image, so an inner
//! rollback restores a path to its pre-*inner* state even when an outer frame
//! also touched it, and replaying inner-then-outer undos in reverse restores the
//! pre-*outer* state. Named savepoints (`savepoint`/`rollback_to`) give SQL-style
//! partial rollback within the innermost frame. Files **and directory trees** (a
//! recursive `rmdir` backs up and restores the whole tree). All frames share one
//! backup store under `<workspace>/.ironshell/tx/<root-id>/`, removed when the outermost
//! frame ends. Pairs naturally with the safety model — a destructive batch can be
//! planned, approved, attempted, and rolled back atomically.

use anyhow::Result;
use lazy_static::lazy_static;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Undo {
    original: PathBuf,
    /// Backup copy of the prior content, or `None` if the path did not exist.
    backup: Option<PathBuf>,
    existed: bool,
    /// Whether the snapshotted path was a directory tree (vs a single file).
    is_dir: bool,
    /// Set for a metadata-only record (permissions and, on Unix, ownership):
    /// no content is backed up and the content fields above are unused.
    meta: Option<MetaSnap>,
    /// The prior content of a file kept in memory only, never on disk: its
    /// path or its content held a secret entered privately (round 103 S-M4).
    held: Option<zeroize::Zeroizing<Vec<u8>>>,
    /// Why the record on disk lacks what a rollback needs (see
    /// [`crate::secret_input::TX_WITHHELD`]). A record read back from disk
    /// with this set is reported, never replayed.
    withheld: Option<String>,
}

/// The largest file whose prior content a transaction holds in memory when
/// it may not go to disk.
const HELD_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Whether the file at `path`, or a file or a name in the tree at `path`,
/// holds a registered secret.
fn holds_secret_on_disk(path: &Path) -> bool {
    if !crate::secret_input::active() {
        return false;
    }
    if crate::secret_input::holds_secret(&path.to_string_lossy()) {
        return true;
    }
    let Ok(md) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if md.is_file() {
        use std::io::Read;
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let mut scan = crate::secret_input::SecretScan::new();
        let mut buf = vec![0u8; 1 << 16];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            scan.feed(&buf[..n]);
            if scan.found() {
                return true;
            }
        }
        return false;
    }
    if md.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return false;
        };
        return entries.flatten().any(|e| holds_secret_on_disk(&e.path()));
    }
    false
}

/// Permissions (and on Unix uid/gid) of the path as resolved through symlinks,
/// matching what `fs_chmod`/`fs_chown` change, plus its modified and accessed
/// times, which `touch` changes. Either time is `None` where the platform or
/// filesystem does not report it; such a time is left alone on restore.
struct MetaSnap {
    permissions: std::fs::Permissions,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    modified: Option<std::time::SystemTime>,
    accessed: Option<std::time::SystemTime>,
}

/// Open `path` only to set its times. A directory cannot be opened for
/// writing, so it is opened read-only on Unix (futimens needs ownership, not
/// a write handle) and with backup semantics and attribute access on Windows.
pub(crate) fn open_for_times(path: &Path) -> std::io::Result<std::fs::File> {
    if std::fs::metadata(path)?.is_dir() {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            return std::fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path);
        }
        #[cfg(not(windows))]
        return std::fs::File::open(path);
    }
    std::fs::File::options().write(true).open(path)
}

/// Set a path's modified and accessed times (a `None` leaves that time as it
/// is). Setting times needs a handle with write access, which a read-only file
/// refuses (on Windows always; on Unix for a non-owner). In that case the file
/// is made writable for this call only: `restore_one` restores the recorded
/// mode after it, so the temporary bits never outlive the rollback. That is
/// why the `set_readonly(false)` lint (which flags world-writable files) is
/// allowed here.
#[allow(clippy::permissions_set_readonly_false)]
fn set_times_of(
    path: &Path,
    accessed: Option<std::time::SystemTime>,
    modified: Option<std::time::SystemTime>,
) -> std::io::Result<()> {
    let mut times = std::fs::FileTimes::new();
    if let Some(t) = accessed {
        times = times.set_accessed(t);
    }
    if let Some(t) = modified {
        times = times.set_modified(t);
    }
    let open = || open_for_times(path);
    let file = match open() {
        Ok(f) => f,
        Err(e) => {
            let mut perms = std::fs::metadata(path)?.permissions();
            if !perms.readonly() {
                return Err(e);
            }
            // Only the owner's write bit, for as long as the times take; the
            // recorded mode goes back on right after. `set_readonly(false)`
            // on Unix would make the file writable by everyone meanwhile.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200);
            }
            #[cfg(not(unix))]
            perms.set_readonly(false);
            std::fs::set_permissions(path, perms)?;
            open()?
        }
    };
    file.set_times(times)
}

/// Recursively copy a directory tree `src` → `dst` (files and subdirectories;
/// symlinks are skipped in v1). Used to back up and restore directory trees.
fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_file() {
            copy_file(&from, &to)?;
        }
    }
    Ok(())
}

/// Copy a file's content, then its permissions where the filesystem allows.
///
/// `std::fs::copy` fails as a whole when it cannot set the copy's permissions,
/// which a non-owner cannot do on some mounts (WSL's /mnt/c, many network
/// shares). The content had been copied, but the error made `snapshot` keep no
/// backup, so a rollback restored nothing and still reported success. The
/// content is what a rollback needs; the mode is restored when it can be.
///
/// On Unix the destination is created 0600, so the content is never in a wider
/// file while it is copied. A file that already exists keeps its mode until the
/// best-effort step below. If that step fails, a new copy stays at 0600, the
/// safe direction.
fn copy_file(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut src = std::fs::File::open(from)?;
    #[cfg(unix)]
    let mut dst = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(to)?
    };
    #[cfg(not(unix))]
    let mut dst = std::fs::File::create(to)?;
    std::io::copy(&mut src, &mut dst)?;
    drop(dst);
    if let Ok(md) = std::fs::metadata(from) {
        let _ = std::fs::set_permissions(to, md.permissions());
    }
    Ok(())
}

/// A rollback that could not put everything back. The transaction is over
/// either way; the journal directory is kept, so what was not restored can be
/// recovered by hand.
fn rollback_incomplete(
    builtin: &str,
    failures: &[String],
    journal: Option<&Path>,
) -> anyhow::Error {
    let kept = journal
        .map(|d| format!("; the journal is kept at `{}`", d.display()))
        .unwrap_or_default();
    anyhow::Error::new(crate::safety::SafetyError {
        code: crate::safety::ErrorCode::Io,
        message: format!(
            "{builtin}: {} change(s) could not be restored: {}{kept}",
            failures.len(),
            failures.join("; ")
        ),
        builtin: builtin.to_string(),
        hint: "check those paths by hand; the rest of the transaction was undone".to_string(),
        approval: None,
        did_you_mean: Vec::new(),
        expected: String::new(),
        got: String::new(),
        extra: serde_json::Map::new(),
    })
}

/// One nesting level. `start` is the index into the shared `undos` where this
/// frame began; `seen` dedups snapshots *within this frame* so each level captures
/// its own pre-image; `savepoints` are partial-rollback markers within the frame.
struct Frame {
    id: String,
    start: usize,
    seen: HashSet<PathBuf>,
    /// Separate dedup set for metadata snapshots, so a content snapshot of a path
    /// never suppresses its metadata snapshot (or the reverse).
    seen_meta: HashSet<PathBuf>,
    savepoints: Vec<(String, usize)>,
}

/// The active transaction: a shared append-only undo journal plus a stack of
/// nesting frames (`frames[0]` is outermost). One backup directory + counter is
/// shared across all frames.
struct TxState {
    dir: PathBuf,
    undos: Vec<Undo>,
    n: u64,
    frames: Vec<Frame>,
}

/// Restore a single recorded path to its pre-modification state. Returns whether
/// anything was restored. Shared by full `rollback`, `commit`-fold, and `rollback_to`.
/// Undo one record. `Ok(true)` restored something, `Ok(false)` had nothing to
/// undo (a path that was to be created never was), and `Err` names what could
/// not be put back.
fn restore_one(u: &Undo) -> std::result::Result<bool, String> {
    let at = u.original.display();
    if let Some(m) = &u.meta {
        // Order: owner, then times, then the mode, last. chown can clear
        // setuid/setgid bits, so the mode follows it. Times need a writable
        // file, and the recorded mode may be read-only (the file was read-only
        // before the transaction, or fs_chmod made it so inside it): applying
        // that mode first would make the times write fail on Windows. Times
        // come first, and `set_times_of` copes with a file that is read-only
        // right now. The mode is applied even when the times fail, so a failed
        // time restore never leaves the wrong mode behind; the failure is still
        // reported.
        #[cfg(unix)]
        std::os::unix::fs::chown(&u.original, Some(m.uid), Some(m.gid))
            .map_err(|e| format!("`{at}` owner: {e}"))?;
        let times = if m.modified.is_some() || m.accessed.is_some() {
            set_times_of(&u.original, m.accessed, m.modified)
                .map_err(|e| format!("`{at}` times: {e}"))
        } else {
            Ok(())
        };
        std::fs::set_permissions(&u.original, m.permissions.clone())
            .map_err(|e| format!("`{at}` permissions: {e}"))?;
        times?;
        return Ok(true);
    }
    if u.original.as_os_str().is_empty() {
        // A record read back from disk whose path was withheld.
        return Err(format!(
            "a change in this transaction: {}",
            u.withheld.as_deref().unwrap_or("its record names no path")
        ));
    }
    if u.existed && !u.is_dir {
        if let Some(bytes) = &u.held {
            if let Some(parent) = u.original.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if crate::safety::hard_link_count(&u.original).is_some_and(|n| n > 1) {
                std::fs::remove_file(&u.original).map_err(|e| format!("`{at}`: {e}"))?;
            }
            std::fs::write(&u.original, bytes.as_slice()).map_err(|e| format!("`{at}`: {e}"))?;
            return Ok(true);
        }
    }
    if u.existed {
        let Some(b) = &u.backup else {
            return Err(match &u.withheld {
                Some(why) => format!("`{at}`: {why}"),
                None => format!("`{at}`: no backup could be taken before it changed"),
            });
        };
        if u.is_dir {
            // What cannot be cleared stays beside the restored tree, so the
            // directory is not what it was. Restore what can be, then say so:
            // this failure was dropped and the rollback reported success.
            let cleared = match std::fs::remove_dir_all(&u.original) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    Err(format!("`{at}` could not be cleared before restoring: {e}"))
                }
                _ => Ok(()),
            };
            copy_tree(b, &u.original).map_err(|e| format!("`{at}`: {e}"))?;
            cleared?;
        } else {
            if let Some(parent) = u.original.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // A file with other hard links is replaced, not written into:
            // writing through it would change the other names' file, which may
            // lie outside the workspace (round 75).
            if crate::safety::hard_link_count(&u.original).is_some_and(|n| n > 1) {
                std::fs::remove_file(&u.original).map_err(|e| format!("`{at}`: {e}"))?;
            }
            copy_file(b, &u.original).map_err(|e| format!("`{at}`: {e}"))?;
            // copy_file sets the mode on a best-effort basis. A rollback that put
            // the content back under the wrong mode must not report success.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = |p: &Path| -> Result<u32, String> {
                    let m = std::fs::metadata(p).map_err(|e| format!("`{at}`: {e}"))?;
                    Ok(m.permissions().mode() & 0o7777)
                };
                let want = mode(b.as_path())?;
                let got = mode(u.original.as_path())?;
                if got != want {
                    return Err(format!(
                        "`{at}` was restored, but its mode could not be: {got:o} instead of {want:o}"
                    ));
                }
            }
        }
        Ok(true)
    } else if let Some(removed) = remove_created_symlink(&u.original) {
        if removed {
            Ok(true)
        } else {
            Err(format!("`{at}`: the link it created could not be removed"))
        }
    } else if u.original.is_file() {
        std::fs::remove_file(&u.original).map_err(|e| format!("`{at}`: {e}"))?;
        Ok(true)
    } else if u.original.is_dir() {
        std::fs::remove_dir_all(&u.original).map_err(|e| format!("`{at}`: {e}"))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// If `path` is itself a symlink, remove the link (never its target) and return
/// `Some(true)`; return `None` when it is not a symlink. `is_file`/`is_dir`
/// follow links, so a link to a directory would reach `remove_dir_all` on the
/// link path and a dangling link would be left behind; `symlink_metadata`
/// inspects the link itself and deletion must never follow it.
fn remove_created_symlink(path: &Path) -> Option<bool> {
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.file_type().is_symlink() {
        return None;
    }
    #[cfg(windows)]
    let result = {
        use std::os::windows::fs::FileTypeExt;
        if md.file_type().is_symlink_dir() {
            std::fs::remove_dir(path)
        } else {
            std::fs::remove_file(path)
        }
    };
    #[cfg(not(windows))]
    let result = std::fs::remove_file(path);
    Some(result.is_ok())
}

lazy_static! {
    static ref TX: Mutex<Option<TxState>> = Mutex::new(None);
}

// ── On-disk record, for a run that ends without rolling back ─────────────
//
// Each transaction directory holds `owner.json` (the pid and start time of the
// process that holds it) and `undo.jsonl` (one line per recorded change, in the
// order recorded, with the name of its backup in the directory). A process
// that dies with the transaction open (killed, or crashed) leaves both behind;
// the next process lists it as stale in `tx_status()` and `tx_rollback()`
// replays it, newest change first, as the dead process would have.

const OWNER_FILE: &str = "owner.json";
const UNDO_FILE: &str = "undo.jsonl";

/// The start time (seconds since 1970) of process `pid`, or `None` when there
/// is no such process now.
fn process_start(pid: u32) -> Option<u64> {
    let spid = sysinfo::Pid::from_u32(pid);
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[spid]), true);
    sys.process(spid).map(|p| p.start_time())
}

/// Open a file of a transaction's record for writing (appending when `append`),
/// created 0600 on Unix: like the backups, the record names the files the
/// transaction touched and their modes, and is private to the user.
fn open_private(path: &Path, append: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true);
    if append {
        o.append(true);
    } else {
        o.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

fn write_owner(dir: &Path) {
    let pid = std::process::id();
    let owner = serde_json::json!({
        "pid": pid,
        "start_time": process_start(pid).unwrap_or(0),
        "began": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    });
    if let Ok(mut f) = open_private(&dir.join(OWNER_FILE), false) {
        use std::io::Write as _;
        let _ = f.write_all(owner.to_string().as_bytes());
    }
}

fn system_time_nanos(t: Option<std::time::SystemTime>) -> serde_json::Value {
    t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| serde_json::Value::from(d.as_nanos() as u64))
        .unwrap_or(serde_json::Value::Null)
}

fn nanos_time(v: &serde_json::Value) -> Option<std::time::SystemTime> {
    v.as_u64()
        .map(|n| std::time::UNIX_EPOCH + std::time::Duration::from_nanos(n))
}

/// Append `u` to the transaction's on-disk record. Best effort: the in-memory
/// record is what this process rolls back with.
fn persist_undo(dir: &Path, u: &Undo) {
    use std::io::Write as _;
    let mut line = serde_json::json!({
        "original": u.original.to_string_lossy(),
        "backup": u.backup.as_ref().and_then(|b| b.file_name()).map(|n| n.to_string_lossy().into_owned()),
        "existed": u.existed,
        "is_dir": u.is_dir,
    });
    // A path that holds a secret entered privately is not written: the record
    // is kept, and reported on a later rollback, without it.
    let path_secret =
        crate::secret_input::touches_secret([u.original.to_string_lossy().as_bytes()]);
    if path_secret {
        line["original"] = serde_json::Value::from("");
    }
    if u.withheld.is_some() || path_secret {
        let why = u
            .withheld
            .as_deref()
            .unwrap_or(crate::secret_input::TX_WITHHELD);
        line["withheld"] = serde_json::Value::from(why);
    }
    if let Some(m) = &u.meta {
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            serde_json::Value::from(m.permissions.mode())
        };
        #[cfg(not(unix))]
        let mode = serde_json::Value::Null;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut meta = serde_json::json!({
            "readonly": m.permissions.readonly(),
            "mode": mode,
            "modified": system_time_nanos(m.modified),
            "accessed": system_time_nanos(m.accessed),
        });
        #[cfg(unix)]
        {
            meta["uid"] = serde_json::Value::from(m.uid);
            meta["gid"] = serde_json::Value::from(m.gid);
        }
        line["meta"] = meta;
    }
    if let Ok(mut f) = open_private(&dir.join(UNDO_FILE), true) {
        let _ = writeln!(f, "{line}");
    }
}

/// The records of a transaction directory, in the order recorded. `None` when
/// it has no readable record (a directory left by an older version).
fn load_undos(dir: &Path) -> Option<Vec<Undo>> {
    let text = std::fs::read_to_string(dir.join(UNDO_FILE)).ok()?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).ok()?;
        let original = PathBuf::from(v.get("original")?.as_str()?);
        let withheld = v
            .get("withheld")
            .and_then(|w| w.as_str())
            .map(str::to_string);
        let meta = match v.get("meta") {
            // A record whose path was withheld is reported, never replayed.
            _ if original.as_os_str().is_empty() => None,
            Some(m) if m.is_object() => {
                // The permissions object is built from the path's current
                // metadata, then set to what was recorded.
                let mut permissions = std::fs::metadata(&original).ok()?.permissions();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Some(mode) = m.get("mode").and_then(|x| x.as_u64()) {
                        permissions.set_mode(mode as u32);
                    }
                }
                #[cfg(not(unix))]
                permissions.set_readonly(m.get("readonly").and_then(|x| x.as_bool()) == Some(true));
                Some(MetaSnap {
                    permissions,
                    #[cfg(unix)]
                    uid: m.get("uid").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                    #[cfg(unix)]
                    gid: m.get("gid").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                    modified: m.get("modified").and_then(nanos_time),
                    accessed: m.get("accessed").and_then(nanos_time),
                })
            }
            _ => None,
        };
        out.push(Undo {
            original,
            backup: v
                .get("backup")
                .and_then(|b| b.as_str())
                .map(|name| dir.join(name)),
            existed: v.get("existed").and_then(|x| x.as_bool()).unwrap_or(false),
            is_dir: v.get("is_dir").and_then(|x| x.as_bool()).unwrap_or(false),
            meta,
            held: None,
            withheld,
        });
    }
    Some(out)
}

/// A transaction left open by a process that is gone.
pub struct Stale {
    pub id: String,
    pub dir: PathBuf,
    pub pid: Option<u32>,
    /// The recorded changes, or `None` when the directory has no readable
    /// record and cannot be rolled back.
    pub operations: Option<usize>,
    /// When it began (seconds since 1970), for ordering.
    pub began: u64,
    /// The recorded changes no later process can put back, each with why: the
    /// record was written without a copy of what the change replaced, because
    /// that held a secret entered privately (round 106b S-L2). Empty when
    /// every change can be put back.
    pub not_restorable: Vec<String>,
}

/// Why a process other than the one that recorded `u` cannot put its change
/// back, or `None` when it can. A withheld record keeps no copy on disk of
/// what the change replaced (see [`crate::secret_input::TX_WITHHELD`]): a
/// record whose path was withheld names nothing to restore, and one whose
/// earlier content was withheld has no backup to restore from. A withheld
/// record of a path the transaction created can still be undone: the path is
/// removed.
fn not_restorable_later(u: &Undo) -> Option<String> {
    let why = u.withheld.as_deref()?;
    if u.original.as_os_str().is_empty() {
        return Some(format!("a change in this transaction: {why}"));
    }
    if u.meta.is_none() && u.existed && u.backup.is_none() && u.held.is_none() {
        return Some(format!("`{}`: {why}", u.original.display()));
    }
    None
}

/// The transactions under this workspace's `.ironshell/tx` whose process is
/// gone (no process with that pid, or one that started at another time),
/// newest first. The transaction this process holds is never among them.
pub fn stale() -> Vec<Stale> {
    let root = crate::safety::workspace_root()
        .join(".ironshell")
        .join("tx");
    let Ok(rd) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mine = TX
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.dir.clone()));
    let mut out = Vec::new();
    for e in rd.flatten() {
        let dir = e.path();
        if !dir.is_dir() || Some(&dir) == mine.as_ref() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        let owner: Option<serde_json::Value> = std::fs::read_to_string(dir.join(OWNER_FILE))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let pid = owner
            .as_ref()
            .and_then(|o| o.get("pid"))
            .and_then(|p| p.as_u64())
            .map(|p| p as u32)
            // An older directory has no owner file: its id names the pid.
            .or_else(|| id.strip_prefix("tx_")?.split('_').next()?.parse().ok());
        let start = owner
            .as_ref()
            .and_then(|o| o.get("start_time"))
            .and_then(|p| p.as_u64());
        let live = match pid {
            Some(p) if p == std::process::id() => true,
            Some(p) => match (process_start(p), start) {
                (None, _) => false,
                (Some(now), Some(then)) if then != 0 => now == then,
                (Some(_), _) => true,
            },
            None => false,
        };
        if live {
            continue;
        }
        let began = owner
            .as_ref()
            .and_then(|o| o.get("began"))
            .and_then(|p| p.as_u64())
            .unwrap_or(0);
        let undos = load_undos(&dir);
        out.push(Stale {
            id,
            operations: undos.as_ref().map(|u| u.len()),
            not_restorable: undos
                .iter()
                .flatten()
                .filter_map(not_restorable_later)
                .collect(),
            dir,
            pid,
            began,
        });
    }
    out.sort_by(|a, b| b.began.cmp(&a.began).then(b.id.cmp(&a.id)));
    out
}

/// What [`recover_stale`] did: the transactions rolled back, the paths
/// restored, and the changes no later process could put back, each with why
/// (see [`Stale::not_restorable`]).
pub struct Recovered {
    pub ids: Vec<String>,
    pub restored: usize,
    pub not_restored: Vec<String>,
}

/// Roll back every stale transaction (see [`stale`]) that has a record,
/// newest first, replaying each one's changes newest first, and remove its
/// directory. A change whose record was written without a copy of what it
/// replaced (it held a secret) cannot be put back by this process: it is
/// reported in [`Recovered::not_restored`], not as a failure, and the rest of
/// that transaction is rolled back. Any other change that cannot be put back
/// is E_IO naming it; that transaction's directory is kept.
pub fn recover_stale() -> Result<Recovered> {
    let mut ids = Vec::new();
    let mut not_restored = Vec::new();
    let mut restored = 0usize;
    let mut failures = Vec::new();
    let mut kept = None;
    let workspace = crate::safety::workspace_root();
    for s in stale() {
        let Some(undos) = load_undos(&s.dir) else {
            continue;
        };
        // The record is a file on disk, not this process's memory: every path
        // in it is judged again before anything is written or removed. One
        // record that names a path outside the workspace, or a backup outside
        // the transaction's directory, refuses the whole transaction, which is
        // left on disk as it is.
        let refused: Vec<String> = undos
            .iter()
            .filter_map(|u| record_refusal(u, &s.dir, &workspace))
            .collect();
        if !refused.is_empty() {
            failures.extend(refused);
            kept = Some(s.dir.clone());
            continue;
        }
        let before = failures.len();
        for u in undos.iter().rev() {
            if let Some(why) = not_restorable_later(u) {
                not_restored.push(why);
                continue;
            }
            match restore_one(u) {
                Ok(true) => restored += 1,
                Ok(false) => {}
                Err(why) => failures.push(why),
            }
        }
        if failures.len() == before {
            discard_journal(&s.dir);
        } else {
            kept = Some(s.dir.clone());
        }
        ids.push(s.id);
    }
    if !failures.is_empty() {
        return Err(rollback_incomplete(
            "tx_rollback",
            &failures,
            kept.as_deref(),
        ));
    }
    Ok(Recovered {
        ids,
        restored,
        not_restored,
    })
}

/// Why the record `u` of the stale transaction in `dir` may not be replayed in
/// the workspace `workspace`, if it may not. The record came from a file, which
/// a process other than this shell may have written, so nothing in it is
/// trusted: the path must be absolute with no `..`, not a network share, its
/// folder must resolve inside the workspace (links resolved, so a link or
/// junction that leads out is out), it must not be the workspace itself or the
/// shell's own `.ironshell` state, and a link at the path itself is never
/// followed for a write: one that leads out is refused. A backup must be a
/// `b<n>` or `d<n>` file directly in `dir`.
fn record_refusal(u: &Undo, dir: &Path, workspace: &Path) -> Option<String> {
    // A record whose path was withheld writes nothing: `restore_one` reports it.
    if u.withheld.is_some() && u.original.as_os_str().is_empty() {
        return None;
    }
    let at = u.original.display().to_string();
    let refuse = |why: &str| {
        Some(format!(
            "`{at}`: the transaction record {why}, so it was not replayed (the record is kept)"
        ))
    };
    let text = u.original.to_string_lossy();
    if crate::safety::names_a_remote_share(&text) {
        return refuse("names a network share");
    }
    if !u.original.is_absolute() {
        return refuse("names a relative path");
    }
    if u.original
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return refuse("names a path with `..`");
    }
    let Some(parent) = u.original.parent() else {
        return refuse("names no file");
    };
    if !crate::safety::within_root(&parent.to_string_lossy(), workspace) {
        return refuse("names a path outside the workspace");
    }
    let Ok(root) = workspace.canonicalize() else {
        return refuse("belongs to a workspace that cannot be resolved");
    };
    // Where the path lands, its folder's links resolved: the deepest folder
    // that exists now, canonical, and the rest as written (it holds no `..`).
    // An earlier record of the same transaction may put the rest back.
    let Some(leaf) = u.original.file_name() else {
        return refuse("names no file");
    };
    let resolved = parent
        .ancestors()
        .find_map(|anc| {
            let canon = anc.canonicalize().ok()?;
            Some(canon.join(parent.strip_prefix(anc).ok()?))
        })
        .map(|p| p.join(leaf));
    let Some(resolved) = resolved else {
        return refuse("names a path that cannot be resolved");
    };
    if resolved == root || !resolved.starts_with(&root) {
        return refuse("names the workspace itself, or a path outside it");
    }
    if names_state_dir(&resolved, &root) {
        return refuse("names the shell's own state");
    }
    // A file with other hard links shares its content and mode with a file
    // that may lie outside the workspace (a package store links them so):
    // changing its mode or times would change that file too. Content is put
    // back by replacing the file (see `restore_one`), which a link does not
    // follow, so only a metadata record is refused.
    if u.meta.is_some() && crate::safety::hard_link_count(&u.original).is_some_and(|n| n > 1) {
        return refuse("names a file with other hard links");
    }
    let is_link = std::fs::symlink_metadata(&u.original).is_ok_and(|m| m.file_type().is_symlink());
    // Removing what the transaction created removes a link itself and never
    // follows it; restoring content or metadata would follow it.
    if is_link && (u.existed || u.meta.is_some()) && !crate::safety::within_root(&text, workspace) {
        return refuse("names a link that leads outside the workspace");
    }
    if let Some(b) = &u.backup {
        let name = b.file_name().map(|n| n.to_string_lossy().into_owned());
        let well_formed = name.as_deref().is_some_and(|n| {
            n.len() > 1 && n.starts_with(['b', 'd']) && n[1..].bytes().all(|c| c.is_ascii_digit())
        });
        if b.parent() != Some(dir) || !well_formed {
            return refuse("names a backup outside its transaction's directory");
        }
    }
    None
}

/// Whether `resolved`, a path under the canonical workspace `root`, is in the
/// shell's own `.ironshell` folder, however it is spelled (round 75): the name
/// is compared without regard to case, and on Windows with trailing dots and
/// spaces and a `:stream` suffix removed, as Windows opens it (`.IRONSHELL`,
/// `.ironshell.`, `.ironshell::$INDEX_ALLOCATION`); a short 8.3 name
/// (`IRONSH~1`) or any other alias is caught by resolving the first folder
/// under the root when it exists.
fn names_state_dir(resolved: &Path, root: &Path) -> bool {
    let Ok(rel) = resolved.strip_prefix(root) else {
        return false;
    };
    let Some(first) = rel.components().next() else {
        return false;
    };
    let name = first.as_os_str().to_string_lossy().to_lowercase();
    let name = if cfg!(windows) {
        let stem = name.split(':').next().unwrap_or("");
        stem.trim_end_matches(['.', ' ']).to_string()
    } else {
        name
    };
    if name == ".ironshell" {
        return true;
    }
    let state = root.join(".ironshell");
    match (root.join(first).canonicalize(), state.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// End of a run (`ish -c`, a script file): a transaction still open was never
/// committed, so it is rolled back, every frame, newest change first, as
/// `tx_rollback()` would. Returns the outermost id and how many paths were
/// restored, or `None` when no transaction was open. A failure to put a path
/// back is returned as the error `tx_rollback` gives.
pub fn end_of_run() -> Option<Result<(String, usize)>> {
    let id = {
        let g = TX.lock().ok()?;
        g.as_ref()?.frames.first()?.id.clone()
    };
    let mut restored = 0usize;
    while is_active() {
        match rollback() {
            Ok(n) => restored += n,
            Err(e) => return Some(Err(e)),
        }
    }
    Some(Ok((id, restored)))
}

fn absolutize(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        crate::safety::workspace_root().join(p)
    }
}

fn new_id() -> String {
    format!(
        "tx_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Builtins whose effect a rollback cannot restore: they send, start, stop,
/// install, signal or commit something, or write through an external tool
/// that no snapshot names, or end the process, or spawn a program, or change
/// a store that other builtins read back (RBAC grants, sessions, registries,
/// the RAG index, workspaces) which a rollback would not restore. Changes to
/// process settings and caches are not listed: a rollback need not undo them,
/// as `tests/tx_irreversible.rs` `HARMLESS` records. The dispatcher refuses them while a transaction is
/// active, before validation or the body runs, so `tx_rollback` never reports
/// a clean undo over a change it left in place. A name served by the fallback
/// `match` (`FALLBACK_BUILTINS`) is listed by its canonical spelling and every
/// spelling of its arm is refused. Builtins that refuse or
/// snapshot in their own bodies are not listed. `tests/tx_irreversible.rs`
/// pins this list against every builtin classified as more than a read.
pub const IRREVERSIBLE: &[&str] = &[
    "a2a_broadcast",
    "a2a_receive",
    "a2a_register",
    "a2a_send",
    "a2a_unregister",
    "act",
    "add_entity",
    "add_node",
    "add_relation",
    "age_decrypt",
    "age_encrypt",
    "age_keygen",
    "agent",
    "agent_with_mcp",
    "ai",
    "ai_add_route",
    "ai_convert_model",
    "ai_local_generate",
    "ai_reset_usage",
    "ai_set_default",
    "ai_set_load_balancing",
    "ansible_galaxy",
    "ansible_playbook",
    "ansible_vault",
    "asdf_install",
    "black",
    "buildah_build",
    "bun_install",
    "bun_run",
    "bzip2_decompress",
    "cargo_build_cmd",
    "cargo_run",
    "cargo_test_cmd",
    "chgrp",
    "clipboard_clear",
    "clipboard_set",
    "clipboard_set_image",
    "cloud_config",
    "cloud_instance_destroy",
    "cluster",
    "cluster_remove_node",
    "cmake_build",
    "cmake_configure",
    "config_init",
    "config_set",
    "create_role",
    "db_sqlite_open",
    "delete_role",
    "deno_run",
    "deno_task",
    "diag_all",
    "diag_check",
    "diag_errors",
    "diag_fix",
    "diag_lint",
    "diag_warnings",
    "direnv_allow",
    "docker_build",
    "docker_compose_down",
    "docker_compose_up",
    "docker_cp",
    "docker_exec",
    "docker_pull",
    "docker_push",
    "docker_rm",
    "docker_run",
    "docker_stop",
    "docker_tag",
    "docs_generate",
    "exit",
    "finetune_cancel",
    "gdb",
    "gh_issue",
    "gh_pr",
    "git_add",
    "git_checkout",
    "git_cherry_pick",
    "git_clean",
    "git_commit",
    "git_fetch",
    "git_merge",
    "git_pull",
    "git_push",
    "git_rebase",
    "git_reset",
    "git_stash",
    "git_stash_pop",
    "git_tag",
    "glab_issue",
    "glab_mr",
    "go_build",
    "go_run",
    "go_test",
    "gpg_decrypt",
    "gpg_encrypt",
    "grant_permission",
    "gui_close_window",
    "gui_focus_window",
    "gui_key_combo",
    "gui_key_press",
    "gui_maximize_window",
    "gui_minimize_window",
    "gui_mouse_click",
    "gui_mouse_double_click",
    "gui_mouse_drag",
    "gui_mouse_move",
    "gui_mouse_scroll",
    "gui_move_window",
    "gui_notify",
    "gui_resize_window",
    "gui_screenshot",
    "gui_type_text",
    "handle_drop",
    "helm_install",
    "helm_uninstall",
    "helm_upgrade",
    "hyperfine",
    "im_approve",
    "im_benchmarks_import",
    "im_bridge_sync",
    "im_calibrate",
    "im_call",
    "im_delegate",
    "im_deny",
    "im_director_steer",
    "im_export",
    "im_found",
    "im_hire",
    "im_init",
    "im_irongate_charge",
    "im_judge",
    "im_launch",
    "im_lease_block",
    "im_lease_unblock",
    "im_memory_remember",
    "im_memory_sync",
    "im_plan",
    "im_probe",
    "im_propose",
    "im_provider_add",
    "im_provider_remove",
    "im_reclaim",
    "im_report",
    "im_report_done",
    "im_resolve",
    "im_run",
    "im_serve_stop",
    "im_steer",
    "im_suggest",
    "im_sweep",
    "index_docs",
    "init_sso",
    "job_cancel",
    "journal_clear",
    "just",
    "k8s_apply",
    "k8s_context",
    "k8s_delete",
    "k8s_exec",
    "k8s_rollout_restart",
    "k8s_scale",
    "kill",
    "lazygit",
    "lldb",
    "logout_sso",
    "logrotate",
    "ltrace",
    "mage",
    "make_run",
    "marketplace_install",
    "marketplace_publish",
    "marketplace_rate",
    "marketplace_uninstall",
    "mcp_call",
    "mise_use",
    "monitor_alert_create",
    "monitor_alert_remove",
    "monitor_perf_record",
    "monitor_perf_stat",
    "nanda_abort",
    "nanda_commit",
    "nanda_propose",
    "nanda_vote",
    "ninja_build",
    "node_run",
    "npm_install",
    "npm_run",
    "openssl_genrsa",
    "pipx_install",
    "pkill",
    "platform_check_reqs",
    "platform_db_delete",
    "platform_db_import",
    "platform_db_init",
    "platform_db_store",
    "platform_require",
    "platform_satisfies",
    "plugin_disable",
    "plugin_enable",
    "plugin_load",
    "plugin_unload",
    "pnpm_install",
    "pnpm_run",
    "podman_build",
    "podman_exec",
    "podman_pull",
    "podman_rm",
    "podman_run",
    "podman_stop",
    "poetry_install",
    "poetry_run",
    "pre_commit_install",
    "pre_commit_run",
    "prettier",
    "proc_resume",
    "proc_set_priority",
    "proc_spawn",
    "proc_suspend",
    "pytest",
    "rag_clear",
    "rbac_grant",
    "rbac_login",
    "rbac_logout",
    "rbac_principal",
    "rbac_register",
    "recursive_agent",
    "refactor_remove_unused",
    "remove_node",
    "repl_disconnect",
    "revoke_permission",
    "rewind",
    "rlm_spawn",
    "role_create",
    "role_grant",
    "role_revoke",
    "rsync",
    "ruff_format",
    "rustup_update",
    "scp_download",
    "scp_upload",
    "screen_attach",
    "screen_new",
    "sess_eval",
    "session_checkpoint",
    "session_end",
    "session_redo",
    "session_restore",
    "session_rollback",
    "session_undo",
    "sh",
    "skopeo_copy",
    "ssh_copy_id",
    "ssh_exec",
    "ssh_keygen",
    "ssh_tunnel",
    "sso_logout",
    "strace",
    "svc_disable",
    "svc_enable",
    "svc_restart",
    "svc_start",
    "svc_stop",
    "swarm",
    "syntax_add",
    "tar_create",
    "task_run",
    "terraform_apply",
    "terraform_destroy",
    "terraform_init",
    "terraform_workspace",
    "test_bench",
    "test_list",
    "test_run",
    "test_run_file",
    "test_run_function",
    "test_watch",
    "timeout",
    "tmux_attach",
    "tmux_kill",
    "tmux_new",
    "tmux_send",
    "tool_exec",
    "undo",
    "uv_pip",
    "uv_run",
    "uv_venv",
    "valgrind",
    "valgrind_memcheck",
    "vault_convert",
    "web_browser_open",
    "web_form_submit",
    "web_graphql",
    "web_json_post",
    "web_open_url",
    "web_post",
    "web_rest_api",
    "web_upload_file",
    "web_websocket",
    "workspace_create",
    "workspace_join",
    "workspace_leave",
    "workspace_share_agent",
    "xargs",
    "xz_compress",
    "xz_decompress",
    "yarn_install",
    "yarn_run",
    "zoxide_add",
    "zstd_compress",
    "zstd_decompress",
];

/// Whether a transaction is currently active (any nesting depth).
pub fn is_active() -> bool {
    TX.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Current nesting depth (0 when no transaction is active).
pub fn depth() -> usize {
    TX.lock()
        .ok()
        .and_then(|g| g.as_ref().map(|t| t.frames.len()))
        .unwrap_or(0)
}

/// `(innermost frame id, total recorded operation count)` if active.
pub fn status() -> Option<(String, usize)> {
    TX.lock().ok().and_then(|g| {
        g.as_ref().map(|t| {
            let id = t.frames.last().map(|f| f.id.clone()).unwrap_or_default();
            (id, t.undos.len())
        })
    })
}

/// Remove a finished transaction's journal. Its result stands either way, but
/// what is left holds copies of the files the transaction changed, so say so.
fn discard_journal(dir: &Path) {
    if let Err(e) = std::fs::remove_dir_all(dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(
                target: "journal",
                "transaction journal {} could not be removed and holds copies of changed files: {e}",
                dir.display()
            );
        }
    }
}

/// Begin a transaction, or **nest** a child frame if one is already active.
/// Returns the new frame's id.
pub fn begin() -> Result<String> {
    let mut g = TX
        .lock()
        .map_err(|_| crate::safety::lock_poisoned("tx_begin", "the transaction state"))?;
    let id = new_id();
    match g.as_mut() {
        Some(tx) => {
            // Nested begin: push a child frame over the shared journal.
            let start = tx.undos.len();
            tx.frames.push(Frame {
                id: id.clone(),
                start,
                seen: HashSet::new(),
                seen_meta: HashSet::new(),
                savepoints: Vec::new(),
            });
        }
        None => {
            let dir = crate::safety::workspace_root()
                .join(".ironshell")
                .join("tx")
                .join(&id);
            // Coded, so a read-only or full workspace reads as that, not as
            // an unknown fault.
            std::fs::create_dir_all(&dir)
                .map_err(|e| crate::safety::fs_error("tx_begin", &dir, &e))?;
            // The backups are prior file contents, so they are private to the
            // user. The transaction does not start if that cannot be made so.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| crate::safety::fs_error("tx_begin", &dir, &e))?;
            }
            write_owner(&dir);
            *g = Some(TxState {
                dir,
                undos: Vec::new(),
                n: 0,
                frames: vec![Frame {
                    id: id.clone(),
                    start: 0,
                    seen: HashSet::new(),
                    seen_meta: HashSet::new(),
                    savepoints: Vec::new(),
                }],
            });
        }
    }
    Ok(id)
}

/// Record the pre-modification state of `path` in the innermost frame. No-op when
/// no transaction is active or when this frame already captured the path. Call
/// this *before* a builtin modifies or deletes the path.
pub fn snapshot(path: &str) {
    let mut g = match TX.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let tx = match g.as_mut() {
        Some(t) => t,
        None => return,
    };
    let abs = absolutize(path);
    // Per-frame dedup: the innermost frame captures its own pre-image even if an
    // outer frame already snapshotted this path (so inner rollback is correct).
    let already_captured = match tx.frames.last_mut() {
        Some(f) => !f.seen.insert(abs.clone()),
        None => return,
    };
    if already_captured {
        return;
    }
    // symlink_metadata: a dangling link exists (as a link) even though `exists()`
    // follows it and says no.
    let existed = std::fs::symlink_metadata(&abs).is_ok();
    let is_dir = existed && abs.is_dir();
    // A path, or prior content, that holds a secret entered privately is never
    // copied into the transaction's directory, where a crash would leave it
    // (round 103 S-M4): a file's content is held in memory, so this process
    // can still roll it back, and a tree is not backed up.
    if holds_secret_on_disk(&abs) {
        let held = if existed && abs.is_file() {
            std::fs::metadata(&abs)
                .ok()
                .filter(|m| m.len() <= HELD_MAX_BYTES)
                .and_then(|_| std::fs::read(&abs).ok())
                .map(zeroize::Zeroizing::new)
        } else {
            None
        };
        let why = if is_dir {
            format!(
                "{}; the folder was not backed up, so a rollback cannot restore it",
                crate::secret_input::TX_WITHHELD
            )
        } else if existed && held.is_none() {
            format!(
                "{}; the file could not be held in memory, so a rollback cannot restore it",
                crate::secret_input::TX_WITHHELD
            )
        } else {
            crate::secret_input::TX_WITHHELD.to_string()
        };
        let undo = Undo {
            original: abs,
            backup: None,
            existed,
            is_dir,
            meta: None,
            held,
            withheld: Some(why),
        };
        persist_undo(&tx.dir, &undo);
        tx.undos.push(undo);
        return;
    }
    let backup = if existed && abs.is_file() {
        let bpath = tx.dir.join(format!("b{}", tx.n));
        tx.n += 1;
        copy_file(&abs, &bpath).ok().map(|_| bpath)
    } else if is_dir {
        // Back up the whole tree so a recursive delete can be undone.
        let bpath = tx.dir.join(format!("d{}", tx.n));
        tx.n += 1;
        copy_tree(&abs, &bpath).ok().map(|_| bpath)
    } else {
        None
    };
    let undo = Undo {
        original: abs,
        backup,
        existed,
        is_dir,
        meta: None,
        held: None,
        withheld: None,
    };
    persist_undo(&tx.dir, &undo);
    tx.undos.push(undo);
}

/// Record the permissions, the modified and accessed times (and, on Unix,
/// uid/gid) of `path` in the innermost frame, without backing up content. Symlinks are followed, matching `fs_chmod`
/// and `fs_chown`. No-op when inactive, when the frame already captured this
/// path's metadata, or when the path cannot be inspected (the change will then
/// fail on its own).
pub fn snapshot_metadata(path: &str) {
    let mut g = match TX.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let tx = match g.as_mut() {
        Some(t) => t,
        None => return,
    };
    let abs = absolutize(path);
    let md = match std::fs::metadata(&abs) {
        Ok(m) => m,
        Err(_) => return,
    };
    match tx.frames.last_mut() {
        Some(f) => {
            if !f.seen_meta.insert(abs.clone()) {
                return;
            }
        }
        None => return,
    }
    #[cfg(unix)]
    let (uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (md.uid(), md.gid())
    };
    let undo = Undo {
        original: abs,
        backup: None,
        existed: true,
        is_dir: false,
        meta: Some(MetaSnap {
            permissions: md.permissions(),
            #[cfg(unix)]
            uid,
            #[cfg(unix)]
            gid,
            modified: md.modified().ok(),
            accessed: md.accessed().ok(),
        }),
        held: None,
        withheld: None,
    };
    persist_undo(&tx.dir, &undo);
    tx.undos.push(undo);
}

/// Commit the innermost frame. A **nested** commit keeps the frame's changes but
/// folds its undos into the parent (so a later parent rollback still reverts them
/// — nothing is durable until the outermost commit). The **outermost** commit makes
/// all changes durable and discards the journal. Returns the number of operations
/// recorded in the committed frame.
pub fn commit() -> Result<usize> {
    let mut g = TX
        .lock()
        .map_err(|_| crate::safety::lock_poisoned("tx_commit", "the transaction state"))?;
    let tx = g.as_mut().ok_or_else(|| {
        crate::safety::bad_state("tx_commit", "no active transaction", "tx_begin")
    })?;
    let frame = tx.frames.pop().ok_or_else(|| {
        crate::safety::bad_state("tx_commit", "no active transaction", "tx_begin")
    })?;
    let ops = tx.undos.len().saturating_sub(frame.start);
    if tx.frames.is_empty() {
        // Outermost commit: changes become durable, journal discarded.
        let dir = tx.dir.clone();
        *g = None;
        discard_journal(&dir);
    }
    // Nested commit: leave `undos` in place — they are now owned by the parent
    // frame's range and will be reverted by a parent rollback if it occurs.
    Ok(ops)
}

/// Roll back the innermost frame: restore the paths it recorded (replaying its
/// undos in reverse), leaving any parent frame open. If it was the outermost
/// frame, the journal is discarded. Returns the number of paths restored.
pub fn rollback() -> Result<usize> {
    let mut g = TX
        .lock()
        .map_err(|_| crate::safety::lock_poisoned("tx_rollback", "the transaction state"))?;
    let tx = g.as_mut().ok_or_else(|| {
        crate::safety::bad_state("tx_rollback", "no active transaction", "tx_begin")
    })?;
    let frame = tx.frames.pop().ok_or_else(|| {
        crate::safety::bad_state("tx_rollback", "no active transaction", "tx_begin")
    })?;
    let tail: Vec<Undo> = tx.undos.drain(frame.start..).collect();
    let mut restored = 0usize;
    let mut failures = Vec::new();
    for u in tail.iter().rev() {
        match restore_one(u) {
            Ok(true) => restored += 1,
            Ok(false) => {}
            Err(why) => failures.push(why),
        }
    }
    let mut kept = None;
    if tx.frames.is_empty() {
        let dir = tx.dir.clone();
        *g = None;
        if failures.is_empty() {
            discard_journal(&dir);
        } else {
            kept = Some(dir);
        }
    }
    if !failures.is_empty() {
        return Err(rollback_incomplete(
            "tx_rollback",
            &failures,
            kept.as_deref(),
        ));
    }
    Ok(restored)
}

/// Mark a named savepoint within the innermost frame. A later `rollback_to`
/// reverts only the operations recorded after this point. Errors if no
/// transaction is active. Re-using a name adds a new savepoint; `rollback_to`
/// targets the most recent one with that name (SQL semantics).
pub fn savepoint(name: &str) -> Result<()> {
    let mut g = TX
        .lock()
        .map_err(|_| crate::safety::lock_poisoned("tx_savepoint", "the transaction state"))?;
    let tx = g.as_mut().ok_or_else(|| {
        crate::safety::bad_state("tx_savepoint", "no active transaction", "tx_begin")
    })?;
    let idx = tx.undos.len();
    let frame = tx.frames.last_mut().ok_or_else(|| {
        crate::safety::bad_state("tx_savepoint", "no active transaction", "tx_begin")
    })?;
    frame.savepoints.push((name.to_string(), idx));
    // A path captured before this point is in `seen`, so a later write to it
    // would not be snapshotted again, and rollback_to could not undo that
    // write. Forget the dedup sets: the next write re-captures the state the
    // savepoint froze. Replaying undos in reverse still restores the earlier
    // pre-image on a full rollback.
    frame.seen.clear();
    frame.seen_meta.clear();
    Ok(())
}

/// Roll back to a named savepoint within the innermost frame: revert (in reverse)
/// every operation recorded after it, leaving the transaction open and the
/// savepoint itself intact (so it can be rolled back to again). Savepoints created
/// after it are released. Returns the number of paths restored. Errors if no
/// transaction is active or the savepoint is unknown.
pub fn rollback_to(name: &str) -> Result<usize> {
    let mut g = TX
        .lock()
        .map_err(|_| crate::safety::lock_poisoned("tx_rollback_to", "the transaction state"))?;
    let tx = g.as_mut().ok_or_else(|| {
        crate::safety::bad_state("tx_rollback_to", "no active transaction", "tx_begin")
    })?;
    let (idx, pos) = {
        let frame = tx.frames.last().ok_or_else(|| {
            crate::safety::bad_state("tx_rollback_to", "no active transaction", "tx_begin")
        })?;
        let pos = frame
            .savepoints
            .iter()
            .rposition(|(n, _)| n == name)
            .ok_or_else(|| {
                crate::safety::bad_state_with_hint(
                    "tx_rollback_to",
                    &format!("no savepoint named '{}'", name),
                    "tx_savepoint(name) inside the transaction",
                )
            })?;
        (frame.savepoints[pos].1, pos)
    };
    // Detach the operations recorded after the savepoint, then revert them so
    // their paths can be re-snapshotted (within this frame) if modified again.
    let tail: Vec<Undo> = tx.undos.drain(idx..).collect();
    let mut restored = 0usize;
    let mut failures = Vec::new();
    {
        let frame = tx.frames.last_mut().unwrap();
        for u in tail.iter().rev() {
            if u.meta.is_some() {
                frame.seen_meta.remove(&u.original);
            } else {
                frame.seen.remove(&u.original);
            }
            match restore_one(u) {
                Ok(true) => restored += 1,
                Ok(false) => {}
                Err(why) => failures.push(why),
            }
        }
        // Release savepoints created after the targeted one (keep it).
        frame.savepoints.truncate(pos + 1);
    }
    if !failures.is_empty() {
        return Err(rollback_incomplete("tx_rollback_to", &failures, None));
    }
    Ok(restored)
}
