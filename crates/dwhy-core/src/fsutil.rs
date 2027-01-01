//! Filesystem primitives whose shape differs between Linux and macOS:
//! device numbers, search-only directory handles, directory listing, files
//! whose contents are not on the disk, and mounts that ignore ownership.

use std::io;
use std::path::Path;

use rustix::fd::AsFd;
use rustix::fs::{Dev, OFlags, Stat};
use rustix::io::Errno;

/// The device of `st`, as [`std::os::unix::fs::MetadataExt::dev`] gives it.
/// `dev_t` is a signed 32-bit integer on macOS, and is sign-extended.
#[allow(clippy::unnecessary_cast)]
pub fn stat_dev(st: &Stat) -> u64 {
    st.st_dev as u64
}

/// The device number with this major and minor, comparable with [`stat_dev`].
#[allow(clippy::unnecessary_cast)]
pub fn makedev(major: u32, minor: u32) -> u64 {
    rustix::fs::makedev(major, minor) as u64
}

#[allow(clippy::unnecessary_cast)]
pub fn dev_major(dev: u64) -> u32 {
    rustix::fs::major(dev as Dev)
}

#[allow(clippy::unnecessary_cast)]
pub fn dev_minor(dev: u64) -> u32 {
    rustix::fs::minor(dev as Dev)
}

/// Opens a directory as a starting point for `*at` calls only. It needs
/// search permission on the directory's ancestors, never read permission on
/// the directory. Combine with `DIRECTORY | NOFOLLOW | CLOEXEC`.
#[cfg(target_os = "linux")]
pub(crate) const SEARCH: OFlags = OFlags::PATH;
/// As on Linux, except that opening needs search permission on the
/// directory itself too (Linux asks for it at the first `*at` call).
#[cfg(target_os = "macos")]
pub(crate) const SEARCH: OFlags = OFlags::from_bits_retain(libc::O_SEARCH as u32);

/// Whether `st` is an APFS placeholder whose contents are not on this disk
/// (an evicted iCloud Drive file or directory). Reading one, or listing it,
/// downloads it, so nothing here may open one.
#[cfg(target_os = "macos")]
pub(crate) fn is_dataless(st: &Stat) -> bool {
    /// `SF_DATALESS` (`sys/stat.h`).
    const SF_DATALESS: u32 = 0x4000_0000;
    st.st_flags & SF_DATALESS != 0
}

/// Linux has no such files.
#[cfg(target_os = "linux")]
pub(crate) fn is_dataless(_: &Stat) -> bool {
    false
}

/// Makes the kernel refuse to download evicted files for this process, in
/// case one is opened in spite of [`is_dataless`]. Does nothing on Linux.
pub(crate) fn never_materialize() {
    #[cfg(target_os = "macos")]
    crate::macos::never_materialize();
}

/// [`std::fs::read_dir`], refusing a directory whose entries are not on this
/// disk.
pub(crate) fn read_dir(path: &Path) -> io::Result<std::fs::ReadDir> {
    never_materialize();
    if cfg!(target_os = "macos") && is_dataless(&rustix::fs::stat(path)?) {
        return Err(io::Error::other("its contents are not on this disk"));
    }
    std::fs::read_dir(path)
}

/// Whether the filesystem holding the open file `fd` ignores ownership
/// (macOS `noowners`): every file there then seems to belong to whoever asks.
#[cfg(target_os = "macos")]
pub(crate) fn ignores_ownership(fd: impl AsFd) -> Result<bool, Errno> {
    Ok(crate::macos::ignores_ownership(
        rustix::fs::fstatfs(fd)?.f_flags,
    ))
}

/// Linux has no such mounts.
#[cfg(target_os = "linux")]
pub(crate) fn ignores_ownership(_: impl AsFd) -> Result<bool, Errno> {
    Ok(false)
}

#[cfg(target_os = "linux")]
pub(crate) use rustix::fs::RawDir;

#[cfg(target_os = "macos")]
pub(crate) use listing::RawDir;

/// [`rustix::fs::RawDir`]'s interface over `readdir`, for the same callers.
#[cfg(target_os = "macos")]
mod listing {
    use std::mem::MaybeUninit;

    use rustix::fd::OwnedFd;
    use rustix::fs::{Dir, DirEntry};
    use rustix::io::Errno;

    pub(crate) struct RawDir {
        /// An error from opening the stream is returned by the first `next`.
        dir: Result<Dir, Option<Errno>>,
    }

    impl RawDir {
        /// Lists `fd`, sharing its offset as `getdents` does. The stream
        /// buffers for itself, so `_buf` is unused. The descriptor is
        /// duplicated instead of reopened (`Dir::read_from`), because
        /// opening `.` fails in a directory that is readable but not
        /// searchable, whose names can still be listed.
        pub(crate) fn new(fd: &OwnedFd, _buf: &mut [MaybeUninit<u8>]) -> RawDir {
            RawDir {
                dir: rustix::io::fcntl_dupfd_cloexec(fd, 0)
                    .and_then(Dir::new)
                    .map_err(Some),
            }
        }

        pub(crate) fn next(&mut self) -> Option<Result<DirEntry, Errno>> {
            match &mut self.dir {
                Ok(dir) => dir.read(),
                Err(e) => e.take().map(Err),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// Gives a directory a mode, and `0700` again when dropped.
    pub(crate) struct WithMode(std::path::PathBuf);

    impl WithMode {
        pub(crate) fn new(path: impl Into<std::path::PathBuf>, mode: u32) -> WithMode {
            let guard = WithMode(path.into());
            guard.set(mode).unwrap();
            guard
        }

        fn set(&self, mode: u32) -> std::io::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode))
        }
    }

    impl Drop for WithMode {
        fn drop(&mut self) {
            let _ = self.set(0o700);
        }
    }

    #[test]
    fn device_numbers_round_trip_and_match_std() {
        for path in ["/", "/dev"] {
            let dev = std::fs::symlink_metadata(path).unwrap().dev();
            assert_eq!(stat_dev(&rustix::fs::lstat(path).unwrap()), dev, "{path}");
            assert_eq!(makedev(dev_major(dev), dev_minor(dev)), dev, "{path}");
        }
    }

    #[test]
    fn listing_reads_every_name_without_search_permission() {
        use rustix::fs::Mode;

        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        for i in 0..500 {
            std::fs::write(dir.join(format!("file-{i}")), "").unwrap();
        }
        let _mode = WithMode::new(&dir, 0o400);
        let fd = rustix::fs::open(&dir, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let mut buf = vec![std::mem::MaybeUninit::uninit(); 4096];
        let mut names = std::collections::HashSet::new();
        let mut raw = RawDir::new(&fd, &mut buf);
        while let Some(ent) = raw.next() {
            names.insert(ent.unwrap().file_name().to_bytes().to_vec());
        }
        assert_eq!(names.len(), 502, "500 files, `.` and `..`");
    }
}
