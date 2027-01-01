//! Directory reads shared by detectors that look at files.

use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::fsutil::{RawDir, stat_dev};

pub(super) const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The directory `name` in `dir` and its `fstat`: `Some(None)` when there
/// is none, `None` when it is there but is a symlink, not a directory, on
/// another device than `dev`, cannot be opened, or is not the inode just
/// stat'ed.
pub(super) fn subdir(dir: &OwnedFd, name: &[u8], dev: u64) -> Option<Option<(OwnedFd, Stat)>> {
    let name = OsStr::from_bytes(name);
    let st = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Some(None),
        Err(_) => return None,
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || stat_dev(&st) != dev {
        return None;
    }
    let fd = rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()).ok()?;
    let fst = rustix::fs::fstat(&fd).ok()?;
    ((fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino)).then_some(Some((fd, fst)))
}

/// The entries of `dir` on device `dev`, `fstatat`ed without following
/// symlinks; entries gone before the stat are left out. `None` when the
/// directory cannot be read to the end.
pub(super) fn entries(dir: &OwnedFd, dev: u64) -> Option<Vec<(Vec<u8>, Stat)>> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut buf = vec![MaybeUninit::<u8>::uninit(); 16 << 10];
    let mut raw = RawDir::new(dir, &mut buf);
    while let Some(ent) = raw.next() {
        let n = ent.ok()?.file_name().to_bytes().to_vec();
        if n != b"." && n != b".." {
            names.push(n);
        }
    }
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        match rustix::fs::statat(dir, OsStr::from_bytes(&n), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if stat_dev(&st) == dev => out.push((n, st)),
            Ok(_) | Err(Errno::NOENT) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

pub(super) fn is_regular(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
}
