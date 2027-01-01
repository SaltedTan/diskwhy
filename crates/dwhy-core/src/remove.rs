//! Removing a finding's root (docs/DESIGN.md "Safety rules"): a path
//! removal limited to that root, which never follows a symlink and never
//! crosses a filesystem boundary.
//!
//! - The parent is reached from `/` one component at a time with
//!   `O_NOFOLLOW`, so a symlink anywhere in the path stops the removal.
//! - The root is `lstat`ed through the parent: a symlink root is refused,
//!   and so is a root whose device and inode differ from the expected pair.
//! - A root with a mount point at or below it is refused before anything is
//!   removed (bind mounts of the same filesystem have the same `st_dev`).
//! - Each directory is opened with `O_NOFOLLOW` relative to its parent's
//!   descriptor, and checked to be the inode just `lstat`ed; entries are
//!   removed with `unlinkat`, so a symlink inside is unlinked, never
//!   followed. An entry on another device than the root stops the removal
//!   (a btrfs subvolume inside the root too: removal does not cross into
//!   another subvolume; `btrfs subvolume delete` removes one).
//! - A directory of the caller's own without write or search permission
//!   (Go's read-only module cache) gets `u+rwx` before it is emptied; it is
//!   inside the root being removed. The mode is only ever changed through a
//!   descriptor already checked to be that directory. macOS gives none for a
//!   directory that cannot be read, so one stops the removal there.
//! - On macOS, nothing is removed from a volume that ignores ownership
//!   (`noowners`), where the owner check means nothing, and a file or
//!   directory whose contents are not on the disk (evicted from iCloud)
//!   stops the removal: unlinking it may delete the only copy, in iCloud.

use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
use rustix::fd::AsRawFd;
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::fsutil::{RawDir, SEARCH, ignores_ownership, is_dataless, never_materialize, stat_dev};
use crate::mounts::MountTable;

/// What a removal took away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    /// Non-directories unlinked (files, symlinks, sockets...).
    pub files: u64,
    pub dirs: u64,
    /// Allocated bytes of unlinked files that had no other link.
    pub bytes: u64,
}

/// Removes `path` (a directory and everything in it, or a single file).
/// `expect` is the root's expected `(st_dev, st_ino)`, taken from the fresh
/// measurement when called by `apply`. `mounts` is the mount table. A mount
/// point at or below the root stops removal. On error, part of the tree may
/// already be gone. The error says where removal stopped.
pub fn remove_tree(
    path: &Path,
    expect: Option<(u64, u64)>,
    mounts: &MountTable,
) -> Result<Removed, String> {
    let (parent, name, st) = checked_root(path, expect, mounts, crate::system::euid(), false)?;
    let mut done = Removed::default();
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Symlink => {
            return Err(format!(
                "{} is a symlink; symlinks are never followed",
                path.display()
            ));
        }
        FileType::Directory => {
            let fd = open_dir_at(&parent, name, &st, path)?;
            empty(&fd, stat_dev(&st), path, &mut done, &classify_boundary)?;
            drop(fd);
            rustix::fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)
                .map_err(|e| at(path, "cannot remove", e))?;
            done.dirs += 1;
        }
        _ => {
            require_ownership(&parent, path)?;
            rustix::fs::unlinkat(&parent, name, AtFlags::empty())
                .map_err(|e| at(path, "cannot remove", e))?;
            done.files += 1;
            done.bytes += own_bytes(&st);
        }
    }
    Ok(done)
}

fn checked_root<'a>(
    path: &'a Path,
    expect: Option<(u64, u64)>,
    mounts: &MountTable,
    uid: u32,
    allow_mounted_root: bool,
) -> Result<(OwnedFd, &'a OsStr, Stat), String> {
    never_materialize();
    let names = components(path)?;
    if let Some(m) = mounts
        .mounts
        .iter()
        .find(|m| m.mount_point.starts_with(path) && !(allow_mounted_root && m.mount_point == path))
    {
        return Err(format!(
            "{} is a mount point at or below the cleanup root; refusing to cross a filesystem boundary",
            m.mount_point.display()
        ));
    }
    if mounts.for_path(path).is_some_and(|m| m.ignore_ownership) {
        return Err(ownership_ignored(path));
    }
    let (parent, name) = open_parent(path, &names)?;
    let st = rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| at(path, "cannot stat", e))?;
    if let Some((dev, ino)) = expect
        && (stat_dev(&st), st.st_ino) != (dev, ino)
    {
        return Err(format!(
            "{} is not the inode the plan recorded; refusing",
            path.display()
        ));
    }
    require_own_and_local(&st, path, uid)?;
    Ok((parent, name, st))
}

fn ownership_ignored(path: &Path) -> String {
    format!(
        "cannot verify the owner of {} because the volume ignores ownership (noowners)",
        path.display()
    )
}

/// Refuses a volume mounted to ignore ownership, going by the open file
/// `fd` (the mount table may be out of date).
fn require_ownership(fd: &impl AsFd, path: &Path) -> Result<(), String> {
    match ignores_ownership(fd) {
        Ok(false) => Ok(()),
        Ok(true) => Err(ownership_ignored(path)),
        Err(e) => Err(at(path, "cannot check the filesystem of", e)),
    }
}

fn require_local(st: &Stat, path: &Path) -> Result<(), String> {
    if is_dataless(st) {
        return Err(format!(
            "the contents of {} are not on this disk (cloud placeholder)",
            path.display()
        ));
    }
    Ok(())
}

fn require_own_and_local(st: &Stat, path: &Path, uid: u32) -> Result<(), String> {
    require_local(st, path)?;
    if st.st_uid != uid {
        return Err(format!(
            "{} belongs to uid {}, expected uid {uid}",
            path.display(),
            st.st_uid
        ));
    }
    Ok(())
}

/// Read-only preflight for both native commands and path removals. Unlike
/// removal, inspection must never change permissions to gain access.
/// `allow_mounted_root` accepts a mount exactly at `path`, for native
/// commands; a mount below it is always refused.
pub(crate) fn check_ownership(
    path: &Path,
    expect: (u64, u64),
    mounts: &MountTable,
    uid: u32,
    allow_mounted_root: bool,
) -> Result<(), String> {
    let (parent, name, st) = checked_root(path, Some(expect), mounts, uid, allow_mounted_root)?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Symlink => Err(format!("{} is a symlink", path.display())),
        FileType::Directory => {
            let fd = open_to_inspect(&parent, name, &st, path)?;
            require_ownership(&fd, path)?;
            check_contents(&fd, &st, path, uid)
        }
        _ => require_ownership(&parent, path),
    }
}

fn open_to_inspect(
    parent: &OwnedFd,
    name: &OsStr,
    st: &Stat,
    path: &Path,
) -> Result<OwnedFd, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(parent, name, flags, Mode::empty())
        .map_err(|e| at(path, "cannot inspect", e))?;
    same_inode(&fd, st, path)?;
    Ok(fd)
}

/// Checks everything below the directory `fd`, which has the stat `st`.
fn check_contents(fd: &OwnedFd, st: &Stat, path: &Path, uid: u32) -> Result<(), String> {
    let mut buf = vec![MaybeUninit::<u8>::uninit(); 8192];
    let mut dir = RawDir::new(fd, &mut buf);
    while let Some(ent) = dir.next() {
        let ent = ent.map_err(|e| at(path, "cannot list", e))?;
        let n = ent.file_name().to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        let name = OsStr::from_bytes(n);
        let child = path.join(name);
        let entry = rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| at(&child, "cannot inspect", e))?;
        if entry.st_dev != st.st_dev {
            return Err(format!("{} is on another filesystem", child.display()));
        }
        require_own_and_local(&entry, &child, uid)?;
        if FileType::from_raw_mode(entry.st_mode) == FileType::Directory {
            let sub = open_to_inspect(fd, name, &entry, &child)?;
            check_contents(&sub, &entry, &child, uid)?;
        }
    }
    Ok(())
}

/// Normalizes interior dots in an absolute path, refusing `..` and paths
/// less than two levels deep (`/`, `/home`).
fn components(path: &Path) -> Result<Vec<&OsStr>, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => out.push(n),
            _ => {
                return Err(format!(
                    "{} has `.` or `..` in it; refusing",
                    path.display()
                ));
            }
        }
    }
    if out.len() < 2 {
        return Err(format!(
            "{} is too close to / to remove; refusing",
            path.display()
        ));
    }
    Ok(out)
}

/// Opens the parent of `path` from `/` without following any symlink.
fn open_parent<'a>(path: &Path, names: &[&'a OsStr]) -> Result<(OwnedFd, &'a OsStr), String> {
    let flags = SEARCH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = rustix::fs::open("/", flags, Mode::empty())
        .map_err(|e| at(Path::new("/"), "cannot open", e))?;
    let (last, dirs) = names.split_last().expect("at least two components");
    let mut so_far = PathBuf::from("/");
    for n in dirs {
        so_far.push(n);
        fd = rustix::fs::openat(&fd, *n, flags, Mode::empty()).map_err(|e| match e {
            Errno::LOOP | Errno::NOTDIR => format!(
                "{} is a symlink or not a directory; symlinks are never followed (opening {})",
                so_far.display(),
                path.display()
            ),
            e => at(&so_far, "cannot open", e),
        })?;
    }
    Ok((fd, last))
}

/// Opens directory `name` in `parent` for reading, without following a
/// symlink, and checks it is the inode `st`. A directory of ours without
/// write or search permission gets `u+rwx`, and on Linux one without read
/// permission too.
fn open_dir_at(
    parent: &impl AsFd,
    name: &OsStr,
    st: &Stat,
    path: &Path,
) -> Result<OwnedFd, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(parent, name, flags, Mode::empty()) {
        #[cfg(target_os = "linux")]
        Err(Errno::ACCESS) => {
            make_accessible(parent, name, st, path)?;
            rustix::fs::openat(parent, name, flags, Mode::empty())
                .map_err(|e| at(path, "cannot open", e))?
        }
        r => r.map_err(|e| at(path, "cannot open", e))?,
    };
    same_inode(&fd, st, path)?;
    // Even changing the mode requires verified ownership.
    require_ownership(&fd, path)?;
    if st.st_mode & 0o300 != 0o300 {
        let mode = Mode::from_raw_mode(st.st_mode & 0o7777) | Mode::RWXU;
        rustix::fs::fchmod(&fd, mode).map_err(|e| at(path, "cannot make writable", e))?;
    }
    Ok(fd)
}

/// Gives the directory `name` in `parent`, the inode `st`, `u+rwx`.
#[cfg(target_os = "linux")]
fn make_accessible(parent: &impl AsFd, name: &OsStr, st: &Stat, path: &Path) -> Result<(), String> {
    // Grant ourselves access through an O_PATH descriptor of this
    // very inode (/proc/self/fd/N names it, not a path that a
    // symlink could replace).
    let p = rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| at(path, "cannot open", e))?;
    same_inode(&p, st, path)?;
    let mode = Mode::from_raw_mode(st.st_mode & 0o7777) | Mode::RWXU;
    rustix::fs::chmod(format!("/proc/self/fd/{}", p.as_raw_fd()), mode)
        .map_err(|e| at(path, "cannot make writable", e))
}

/// Checks that the open file `fd` is the inode `st`, and still on this disk.
fn same_inode(fd: &impl AsFd, st: &Stat, path: &Path) -> Result<(), String> {
    let now = rustix::fs::fstat(fd).map_err(|e| at(path, "cannot stat", e))?;
    require_local(&now, path)?;
    if (now.st_dev, now.st_ino, now.st_uid) != (st.st_dev, st.st_ino, st.st_uid) {
        return Err(format!(
            "{} changed while it was being checked; stopped",
            path.display()
        ));
    }
    Ok(())
}

/// What lies past an entry on another device than the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    /// Another filesystem (or one the kernel cannot tell apart from it).
    Filesystem,
    /// A btrfs subvolume that is not mounted on its own.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    BtrfsSubvolume,
}

/// Tells what entry `name` of directory `dir` is, given that it is on
/// another device than the root being removed ([`classify_boundary`]
/// outside tests).
type Classify = dyn Fn(&OwnedFd, &OsStr) -> Boundary;

/// [`Classify`]: an entry reached through the same mount as its btrfs
/// directory, though on another device, is a btrfs subvolume. Reads only.
#[cfg(target_os = "linux")]
fn classify_boundary(dir: &OwnedFd, name: &OsStr) -> Boundary {
    use rustix::fs::{Statx, StatxFlags, statx};
    let mount = |st: Statx| (st.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(st.stx_mnt_id);
    let here = statx(dir, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .ok()
        .and_then(mount);
    let there = statx(
        dir,
        name,
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
        StatxFlags::MNT_ID,
    )
    .ok()
    .and_then(mount);
    if here.is_some() && here == there && crate::mounts::on_btrfs(dir) {
        Boundary::BtrfsSubvolume
    } else {
        Boundary::Filesystem
    }
}

/// macOS has no btrfs, so another device is another filesystem.
#[cfg(target_os = "macos")]
fn classify_boundary(_: &OwnedFd, _: &OsStr) -> Boundary {
    Boundary::Filesystem
}

/// Removes everything in the directory `fd` (at `path`), staying on device
/// `dev`. `classify` words the error at an entry on another device.
fn empty(
    fd: &OwnedFd,
    dev: u64,
    path: &Path,
    done: &mut Removed,
    classify: &Classify,
) -> Result<(), String> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut buf = vec![MaybeUninit::<u8>::uninit(); 32 << 10];
    let mut dir = RawDir::new(fd, &mut buf);
    while let Some(ent) = dir.next() {
        let ent = ent.map_err(|e| at(path, "cannot list", e))?;
        let n = ent.file_name().to_bytes();
        if n != b"." && n != b".." {
            names.push(n.to_vec());
        }
    }
    for n in names {
        let name = OsStr::from_bytes(&n);
        let child = path.join(name);
        let st = match rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(at(&child, "cannot stat", e)),
        };
        require_own_and_local(&st, &child, crate::system::euid())?;
        if stat_dev(&st) != dev {
            return Err(match classify(fd, name) {
                Boundary::BtrfsSubvolume => format!(
                    "{} is a btrfs subvolume; stopped there (removal does not cross into another \
                     subvolume; `btrfs subvolume delete` removes it)",
                    child.display()
                ),
                Boundary::Filesystem => format!(
                    "{} is on another filesystem; stopped there (nothing crosses a filesystem boundary)",
                    child.display()
                ),
            });
        }
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = open_dir_at(fd, name, &st, &child)?;
            empty(&sub, dev, &child, done, classify)?;
            drop(sub);
            rustix::fs::unlinkat(fd, name, AtFlags::REMOVEDIR)
                .map_err(|e| at(&child, "cannot remove", e))?;
            done.dirs += 1;
        } else {
            rustix::fs::unlinkat(fd, name, AtFlags::empty())
                .map_err(|e| at(&child, "cannot remove", e))?;
            done.files += 1;
            done.bytes += own_bytes(&st);
        }
    }
    Ok(())
}

/// Allocated bytes freed by unlinking a file with this stat.
fn own_bytes(st: &Stat) -> u64 {
    if st.st_nlink <= 1 {
        (st.st_blocks as u64).saturating_mul(512)
    } else {
        0
    }
}

fn at(path: &Path, what: &str, e: Errno) -> String {
    format!(
        "{what} {}: {}",
        path.display(),
        std::io::Error::from_raw_os_error(e.raw_os_error())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::tests::WithMode;
    use std::fs;

    /// Empties a fixture root as if it were on another device than its
    /// entries, with `classify` telling what that boundary is.
    fn empty_across_a_boundary(classify: &Classify) -> String {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap().join("r");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/f"), "x").unwrap();
        let st = rustix::fs::lstat(&root).unwrap();
        let fd = rustix::fs::open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        let mut done = Removed::default();
        let err = empty(
            &fd,
            stat_dev(&st).wrapping_add(1),
            &root,
            &mut done,
            classify,
        )
        .unwrap_err();
        assert!(root.join("sub/f").exists(), "nothing was removed");
        assert_eq!(done, Removed::default());
        assert!(
            err.starts_with(&root.join("sub").display().to_string()),
            "{err}"
        );
        err
    }

    #[test]
    fn emptying_stops_at_another_device() {
        let err = empty_across_a_boundary(&|_, _| Boundary::Filesystem);
        assert!(
            err.contains("is on another filesystem; stopped there"),
            "{err}"
        );
    }

    #[test]
    fn emptying_stops_at_a_btrfs_subvolume_and_says_so() {
        let err = empty_across_a_boundary(&|_, name| {
            assert_eq!(name, "sub");
            Boundary::BtrfsSubvolume
        });
        assert!(err.contains("is a btrfs subvolume; stopped there"), "{err}");
        assert!(err.contains("btrfs subvolume delete"), "{err}");
        assert!(!err.contains("another filesystem"), "{err}");
    }

    #[test]
    fn a_boundary_off_btrfs_is_another_filesystem() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let fd = rustix::fs::open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        // `sub` is on the same mount as its directory; off btrfs that is
        // still another filesystem, as the mount table tells independently.
        let mounts = MountTable::read().unwrap();
        if mounts.for_path(&root).is_some_and(|m| m.fstype != "btrfs") {
            assert_eq!(
                classify_boundary(&fd, OsStr::new("sub")),
                Boundary::Filesystem
            );
        }
        assert_eq!(
            classify_boundary(&fd, OsStr::new("missing")),
            Boundary::Filesystem
        );
    }

    #[test]
    fn ownership_is_checked_at_the_root_and_inside_without_following_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("target");
        fs::create_dir(&root).unwrap();
        let file = root.join("nested");
        fs::write(&file, "keep").unwrap();
        let st = rustix::fs::lstat(&root).unwrap();
        let id = (stat_dev(&st), st.st_ino);
        let mounts = MountTable::default();
        let foreign = st.st_uid.wrapping_add(1);
        let err = check_ownership(&root, id, &mounts, foreign, false).unwrap_err();
        assert!(err.contains("belongs to uid"), "{err}");
        // Inject a different expected owner for just the directory entries.
        let (parent, name) = open_parent(&root, &components(&root).unwrap()).unwrap();
        let fd = open_to_inspect(&parent, name, &st, &root).unwrap();
        let err = check_contents(&fd, &st, &root, foreign).unwrap_err();
        assert!(err.contains("nested belongs to uid"), "{err}");
        std::os::unix::fs::symlink("/", root.join("link")).unwrap();
        check_ownership(&root, id, &mounts, st.st_uid, false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
    }

    #[test]
    fn a_mounted_root_still_needs_its_identity_and_ownership_checked() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("target");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file"), "keep").unwrap();
        let st = rustix::fs::lstat(&root).unwrap();
        let id = (stat_dev(&st), st.st_ino);
        let mounts = MountTable::parse(&format!(
            "36 35 98:0 / {} rw - ext4 /dev/sdb1 rw\n",
            root.display()
        ));
        check_ownership(&root, id, &mounts, st.st_uid, true).unwrap();
        let foreign = st.st_uid.wrapping_add(1);
        let err = check_ownership(&root, id, &mounts, foreign, true).unwrap_err();
        assert!(err.contains("belongs to uid"), "{err}");
        let other = (id.0, id.1.wrapping_add(1));
        let err = check_ownership(&root, other, &mounts, st.st_uid, true).unwrap_err();
        assert!(err.contains("not the inode"), "{err}");
    }

    #[test]
    fn shallow_or_relative_paths_are_refused() {
        for p in ["/", "/home", "relative/path", "/home/me/../etc", "/./home"] {
            assert!(components(Path::new(p)).is_err(), "{p}");
        }
        assert_eq!(
            components(Path::new("/home/./me")).unwrap(),
            [OsStr::new("home"), OsStr::new("me")]
        );
    }

    #[test]
    fn read_only_directories_are_removed() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("root");
        fs::create_dir_all(root.join("module/deeper")).unwrap();
        fs::write(root.join("module/deeper/f"), "x").unwrap();
        // As Go leaves its module cache.
        let _inner = WithMode::new(root.join("module/deeper"), 0o555);
        let _outer = WithMode::new(root.join("module"), 0o555);
        let done = remove_tree(&root, None, &MountTable::default()).unwrap();
        assert_eq!((done.files, done.dirs), (1, 3));
        assert!(!root.exists());
    }

    #[test]
    fn nothing_is_removed_from_a_volume_that_ignores_ownership() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("volume");
        let dir = root.join("cache");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        fs::write(&file, "keep").unwrap();
        let mut mounts = MountTable::parse(&format!(
            "36 35 98:0 / {} rw - apfs /dev/disk9s2 rw\n",
            root.display()
        ));
        for ignored in [true, false] {
            mounts.mounts[0].ignore_ownership = ignored;
            for path in [&dir, &file] {
                let st = rustix::fs::lstat(path).unwrap();
                let id = (stat_dev(&st), st.st_ino);
                // Path removals, and commands.
                for allow_mounted_root in [false, true] {
                    let checked = check_ownership(path, id, &mounts, st.st_uid, allow_mounted_root);
                    assert_eq!(checked.is_err(), ignored, "{checked:?}");
                }
                if ignored {
                    let err = remove_tree(path, Some(id), &mounts).unwrap_err();
                    assert!(err.contains("ignores ownership"), "{err}");
                    assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
                }
            }
        }
        // A command whose target is the mount itself.
        mounts.mounts[0].ignore_ownership = true;
        let st = rustix::fs::lstat(&root).unwrap();
        let id = (stat_dev(&st), st.st_ino);
        let err = check_ownership(&root, id, &mounts, st.st_uid, true).unwrap_err();
        assert!(err.contains("ignores ownership"), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn what_is_not_on_this_disk_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        fs::write(&path, "x").unwrap();
        let mut st = rustix::fs::lstat(&path).unwrap();
        require_own_and_local(&st, &path, st.st_uid).unwrap();
        // Only the system can set the flag on disk, so set it on the stat.
        st.st_flags |= 0x4000_0000;
        let err = require_own_and_local(&st, &path, st.st_uid).unwrap_err();
        assert!(err.contains("not on this disk"), "{err}");
    }

    #[test]
    fn a_closed_directory_is_removed_or_left_alone_and_links_out_are_not_followed() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "keep").unwrap();
        let _outside = WithMode::new(&outside, 0o500);
        let root = base.join("root");
        fs::create_dir_all(root.join("closed/deeper")).unwrap();
        fs::write(root.join("closed/deeper/f"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("closed/link")).unwrap();
        // Innermost first; dropped, and so reopened, outermost first.
        let _inner = WithMode::new(root.join("closed/deeper"), 0);
        let _middle = WithMode::new(root.join("closed"), 0);
        let _outer = WithMode::new(&root, 0);
        let st = rustix::fs::lstat(&root).unwrap();
        let removed = remove_tree(
            &root,
            Some((stat_dev(&st), st.st_ino)),
            &MountTable::default(),
        );
        if cfg!(target_os = "macos") && crate::system::euid() != 0 {
            // Nothing can hold a directory that may not be opened, so its
            // mode is left alone.
            let err = removed.unwrap_err();
            assert!(err.starts_with("cannot open"), "{err}");
            let mode = fs::symlink_metadata(&root).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0);
        } else {
            let done = removed.unwrap();
            assert_eq!((done.files, done.dirs), (2, 3));
            assert!(!root.exists());
        }
        assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "keep");
        let mode = fs::metadata(&outside).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o500);
    }

    #[test]
    fn a_closed_directory_replaced_since_its_stat_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let target = base.join("target");
        fs::create_dir(&target).unwrap();
        let st = rustix::fs::lstat(&target).unwrap();
        fs::rename(&target, base.join("moved")).unwrap();
        fs::create_dir(&target).unwrap();
        let _mode = WithMode::new(&target, 0);
        let (parent, name) = open_parent(&target, &components(&target).unwrap()).unwrap();
        let err = open_dir_at(&parent, name, &st, &target).unwrap_err();
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        let expected = if cfg!(target_os = "macos") && crate::system::euid() != 0 {
            "cannot open"
        } else {
            "changed while"
        };
        assert!(err.contains(expected), "{err}");
        assert_eq!(mode & 0o777, 0o000);
    }
}
