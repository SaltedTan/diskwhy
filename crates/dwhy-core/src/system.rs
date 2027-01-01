//! Facts about the running system: host, uid, users, open-but-deleted files.

use std::collections::{HashMap, HashSet};
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::{fs, io};

use rustix::fs::OFlags;

use crate::report::DeletedOpen;

pub fn hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
}

pub fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Whether process `pid` has exited: it no longer exists or is a zombie.
#[cfg(target_os = "linux")]
pub fn process_gone(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
        {
            true
        }
        Err(_) => false,
    }
}

/// Whether process `pid` has exited: it no longer exists or is a zombie.
#[cfg(target_os = "macos")]
pub fn process_gone(pid: u32) -> bool {
    crate::macos::process_gone(pid)
}

pub fn create_new_file_nofollow(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

/// diskwhy's own state: `$XDG_STATE_HOME/diskwhy`, else
/// `$HOME/.local/state/diskwhy`. A relative or empty `XDG_STATE_HOME` is
/// ignored, as the XDG spec says; a relative or empty `HOME` gives `None`,
/// so state never lands under the current directory.
pub fn state_dir() -> Option<PathBuf> {
    xdg_dir("XDG_STATE_HOME", ".local/state")
}

fn xdg_dir(key: &str, fallback: &str) -> Option<PathBuf> {
    let absolute = |var: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = absolute(key).or_else(|| absolute("HOME").map(|home| home.join(fallback)))?;
    Some(base.join("diskwhy"))
}

/// diskwhy's config: `$XDG_CONFIG_HOME/diskwhy`, else
/// `$HOME/.config/diskwhy`. A relative or empty `XDG_CONFIG_HOME` is
/// ignored, and a relative or empty `HOME` gives `None`, as in
/// [`state_dir`].
pub fn config_dir() -> Option<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME", ".config")
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub home: PathBuf,
}

/// Users from `/etc/passwd` (empty on error).
#[cfg(target_os = "linux")]
pub fn users() -> Vec<User> {
    fs::read_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default()
}

/// Users from the system's directory services (`getpwent`).
#[cfg(target_os = "macos")]
pub fn users() -> Vec<User> {
    crate::macos::users()
}

pub fn parse_passwd(s: &str) -> Vec<User> {
    s.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(User {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                home: PathBuf::from(f[5]),
            })
        })
        .collect()
}

/// Members of a group by name from `/etc/group`, plus its gid.
pub fn group(name: &str) -> Option<(u32, Vec<String>)> {
    let s = fs::read_to_string("/etc/group").ok()?;
    s.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && f[0] == name {
            let members = f[3]
                .split(',')
                .filter(|m| !m.is_empty())
                .map(String::from)
                .collect();
            Some((f[2].parse().ok()?, members))
        } else {
            None
        }
    })
}

/// True if the current process has `gid` as its effective or a supplementary group.
pub fn in_group(gid: u32) -> bool {
    if rustix::process::getegid().as_raw() == gid {
        return true;
    }
    rustix::process::getgroups()
        .map(|g| g.iter().any(|g| g.as_raw() == gid))
        .unwrap_or(false)
}

/// Deleted files still held open, grouped by device.
#[derive(Debug, Clone, Default)]
pub struct DeletedOpenScan {
    pub per_dev: HashMap<u64, DeletedOpen>,
    /// Processes whose open files could not be listed.
    pub processes_unreadable: u64,
}

impl DeletedOpenScan {
    pub fn for_dev(&self, dev: u64) -> DeletedOpen {
        DeletedOpen {
            processes_unreadable: self.processes_unreadable,
            ..self.per_dev.get(&dev).copied().unwrap_or_default()
        }
    }
}

/// Deleted files still held open, from `/proc/*/fd`. Only processes whose
/// fds this user may inspect are counted, so the figures are a lower bound.
#[cfg(target_os = "linux")]
pub fn deleted_open_files() -> DeletedOpenScan {
    deleted_open_files_in(Path::new("/proc"))
}

/// Deleted files still held open, from `libproc`. Only processes whose fds
/// this user may inspect are counted, so the figures are a lower bound.
#[cfg(target_os = "macos")]
pub fn deleted_open_files() -> DeletedOpenScan {
    let (files, processes_unreadable) = crate::macos::deleted_files();
    let mut out = DeletedOpenScan {
        processes_unreadable,
        ..DeletedOpenScan::default()
    };
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    for f in files {
        if seen.insert((f.dev, f.ino)) {
            let e = out.per_dev.entry(f.dev).or_default();
            e.files += 1;
            e.bytes += f.bytes;
        }
    }
    out
}

/// [`deleted_open_files`] from the proc filesystem at `proc`.
#[cfg(any(target_os = "linux", test))]
fn deleted_open_files_in(proc: &Path) -> DeletedOpenScan {
    let mut out: HashMap<u64, DeletedOpen> = HashMap::new();
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut unreadable = 0u64;
    let Ok(rd) = fs::read_dir(proc) else {
        return DeletedOpenScan::default();
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let fd_dir = ent.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            unreadable += 1;
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if !target.to_string_lossy().ends_with(" (deleted)") {
                continue;
            }
            // stat through the magic link reaches the still-open inode.
            let Ok(md) = fs::metadata(fd.path()) else {
                continue;
            };
            if !md.is_file() || md.nlink() != 0 || !seen.insert((md.dev(), md.ino())) {
                continue;
            }
            let e = out.entry(md.dev()).or_default();
            e.files += 1;
            e.bytes += md.blocks().saturating_mul(512);
        }
    }
    DeletedOpenScan {
        per_dev: out,
        processes_unreadable: unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn passwd_parsing() {
        let u = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n# comment\nbad\nalice:x:1001:1001::/home/alice:/bin/sh\n",
        );
        assert_eq!(u.len(), 2);
        assert_eq!(u[1].name, "alice");
        assert_eq!(u[1].uid, 1001);
        assert_eq!(u[1].home, PathBuf::from("/home/alice"));
    }

    #[test]
    fn finds_our_own_deleted_open_file() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("gone");
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(&vec![7u8; 256 * 1024]).unwrap();
        f.sync_all().unwrap();
        fs::remove_file(&p).unwrap();
        let md = f.metadata().unwrap();

        // Expose only this unlinked inode, twice, through a synthetic proc
        // directory. Its descriptor still supplies the real stat results.
        let fd = dir.path().join("123/fd");
        fs::create_dir_all(&fd).unwrap();
        let deleted = dir.path().join("gone (deleted)");
        let fds = if cfg!(target_os = "macos") {
            "/dev/fd"
        } else {
            "/proc/self/fd"
        };
        symlink(format!("{fds}/{}", f.as_raw_fd()), &deleted).unwrap();
        symlink(&deleted, fd.join("5")).unwrap();
        symlink(&deleted, fd.join("7")).unwrap();

        let d = deleted_open_files_in(dir.path()).for_dev(
            // macOS gives files seen through /dev/fd the device of /dev.
            fs::metadata(&deleted).unwrap().dev(),
        );
        assert_eq!(d.files, 1);
        assert_eq!(d.bytes, md.blocks() * 512);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn counts_a_deleted_file_once_however_often_it_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("gone");
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(&vec![7u8; 256 * 1024]).unwrap();
        f.sync_all().unwrap();
        let _again = f.try_clone().unwrap();
        let md = f.metadata().unwrap();
        let ours = |files: &[crate::macos::DeletedFile]| {
            files
                .iter()
                .filter(|d| (d.dev, d.ino) == (md.dev(), md.ino()))
                .map(|d| d.bytes)
                .collect::<Vec<_>>()
        };
        assert!(ours(&crate::macos::deleted_files().0).is_empty());
        fs::remove_file(&p).unwrap();
        // Another test may fork a child that inherits these for a moment.
        let found = ours(&crate::macos::deleted_files().0);
        assert!(found.len() >= 2, "both descriptors: {found:?}");
        assert!(found.iter().all(|&b| b == md.blocks() * 512));
        let total = deleted_open_files().for_dev(md.dev());
        assert!(total.files >= 1 && total.bytes >= md.blocks() * 512);
    }
}
