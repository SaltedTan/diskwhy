//! Mount table (`/proc/self/mountinfo`, or `getfsstat` on macOS) and
//! `statvfs` figures.

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::fsutil;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub id: u32,
    pub parent: u32,
    pub major: u32,
    pub minor: u32,
    /// The directory of the filesystem mounted here (`/` unless this is a
    /// bind mount of a subdirectory or a btrfs subvolume other than the
    /// top-level one).
    pub root: PathBuf,
    pub mount_point: PathBuf,
    pub fstype: String,
    pub source: String,
    /// The mount ignores who owns what (macOS `noowners`, the default for
    /// external disks): every file seems to belong to whoever asks, so
    /// ownership says nothing there. Always false on Linux.
    pub ignore_ownership: bool,
}

impl Mount {
    pub fn dev(&self) -> u64 {
        fsutil::makedev(self.major, self.minor)
    }

    pub fn is_virtual(&self) -> bool {
        is_virtual_fstype(&self.fstype)
    }

    /// Whether the whole filesystem is visible below this mount point, so
    /// that a walk from it can account for everything `statvfs` counts.
    pub fn is_whole_filesystem(&self) -> bool {
        self.root == Path::new("/")
    }
}

/// Filesystem types that hold no disk data and are never entered.
pub fn is_virtual_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "pstore"
            | "bpf"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "binfmt_misc"
            | "efivarfs"
            | "nsfs"
            | "rpc_pipefs"
            | "selinuxfs"
            // macOS
            | "devfs"
            | "volfs"
            | "nullfs"
            | "fdesc"
            | "devicefs"
    )
}

#[derive(Debug, Clone, Default)]
pub struct MountTable {
    /// In mountinfo order; later entries shadow earlier ones at the same mount point.
    pub mounts: Vec<Mount>,
    /// Directories that show one of the macOS data volume though their path
    /// is below `/` (`/Users`). Empty elsewhere. They are not mount points:
    /// both volumes have one `st_dev`, and a walk of `/` goes through them.
    pub firmlinks: Vec<PathBuf>,
}

/// Where macOS mounts the volume that firmlinks lead to.
const DATA_VOLUME: &str = "/System/Volumes/Data";

impl MountTable {
    #[cfg(target_os = "linux")]
    pub fn read() -> io::Result<Self> {
        let bytes = std::fs::read("/proc/self/mountinfo")?;
        Ok(Self::parse_bytes(&bytes))
    }

    #[cfg(target_os = "macos")]
    pub fn read() -> io::Result<Self> {
        crate::macos::mount_table()
    }

    pub fn parse(s: &str) -> Self {
        Self::parse_bytes(s.as_bytes())
    }

    pub(crate) fn parse_bytes(bytes: &[u8]) -> Self {
        MountTable {
            mounts: bytes
                .split(|&b| b == b'\n')
                .filter_map(parse_line)
                .collect(),
            firmlinks: Vec::new(),
        }
    }

    /// The mount that `path` (absolute, canonical) lives on: the longest
    /// mount-point prefix, with later mounts winning ties. Below a firmlink
    /// that is the data volume, unless something is mounted further down.
    pub fn for_path(&self, path: &Path) -> Option<&Mount> {
        let mut best: Option<&Mount> = None;
        for m in &self.mounts {
            if path.starts_with(&m.mount_point) {
                let better = match best {
                    None => true,
                    Some(b) => m.mount_point.as_os_str().len() >= b.mount_point.as_os_str().len(),
                };
                if better {
                    best = Some(m);
                }
            }
        }
        if let (Some(b), Some(link)) = (best, self.firmlink_above(path))
            && !b.mount_point.starts_with(link)
        {
            return self.at(Path::new(DATA_VOLUME)).or(best);
        }
        best
    }

    /// The firmlink that is `path` or an ancestor of it.
    pub(crate) fn firmlink_above(&self, path: &Path) -> Option<&Path> {
        self.firmlinks
            .iter()
            .map(PathBuf::as_path)
            .find(|link| path.starts_with(link))
    }

    /// The two names of `path` when it is at or below a firmlink: as seen
    /// through the firmlink (`/Users/me`), and on the data volume
    /// (`/System/Volumes/Data/Users/me`). Otherwise `path` twice.
    pub(crate) fn spellings(&self, path: &Path) -> [PathBuf; 2] {
        let on_data = |below: &Path| Path::new(DATA_VOLUME).join(below);
        if let Ok(below) = path.strip_prefix(DATA_VOLUME) {
            let through = Path::new("/").join(below);
            if self.firmlink_above(&through).is_some() {
                return [through, path.to_path_buf()];
            }
        } else if self.firmlink_above(path).is_some()
            && let Ok(below) = path.strip_prefix("/")
        {
            return [path.to_path_buf(), on_data(below)];
        }
        [path.to_path_buf(), path.to_path_buf()]
    }

    /// The mount mounted exactly at `path`, if any (last one wins).
    pub fn at(&self, path: &Path) -> Option<&Mount> {
        self.mounts.iter().rev().find(|m| m.mount_point == path)
    }

    pub fn by_id(&self, id: u32) -> Option<&Mount> {
        self.mounts.iter().find(|m| m.id == id)
    }

    /// Mounts stacked directly on `parent` (each hides whatever `parent` holds
    /// at that mount point).
    pub fn children_of<'a>(&'a self, parent: &'a Mount) -> impl Iterator<Item = &'a Mount> {
        self.mounts
            .iter()
            .filter(move |m| m.parent == parent.id && m.id != parent.id)
    }
}

fn parse_line(line: &[u8]) -> Option<Mount> {
    // 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
    let mut fields = line.split(|&b| b == b' ');
    let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let parent = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let (major, minor) = std::str::from_utf8(fields.next()?).ok()?.split_once(':')?;
    // Kernel paths can contain arbitrary bytes. Only display fields can
    // tolerate a lossy conversion.
    let root = unescape(fields.next()?);
    let mount_point = unescape(fields.next()?);
    fields.find(|&field| field == b"-")?;
    let fstype = String::from_utf8_lossy(fields.next()?).into_owned();
    let source = unescape(fields.next().unwrap_or(b"none"))
        .to_string_lossy()
        .into_owned();
    Some(Mount {
        id,
        parent,
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
        root: PathBuf::from(root),
        mount_point: PathBuf::from(mount_point),
        fstype,
        source,
        ignore_ownership: false,
    })
}

/// mountinfo escapes space, tab, newline and backslash as `\ooo`.
fn unescape(b: &[u8]) -> OsString {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && b[i + 2..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    OsString::from_vec(out)
}

/// `df`-style figures for the filesystem containing `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStats {
    pub size: u64,
    pub used: u64,
    pub avail: u64,
}

#[cfg(target_os = "linux")]
pub fn statvfs(path: &Path) -> io::Result<FsStats> {
    let s = rustix::fs::statvfs(path)?;
    let frsize = if s.f_frsize > 0 {
        s.f_frsize
    } else {
        s.f_bsize
    };
    Ok(FsStats {
        size: s.f_blocks.saturating_mul(frsize),
        used: s.f_blocks.saturating_sub(s.f_bfree).saturating_mul(frsize),
        avail: s.f_bavail.saturating_mul(frsize),
    })
}

/// `statfs`, whose block counts are 64-bit (`statvfs` has 32), in units of
/// `f_bsize`. The volumes of an APFS container share its free space, so the
/// blocks not free are used by all of them; `used` is this volume's own.
#[cfg(target_os = "macos")]
pub fn statvfs(path: &Path) -> io::Result<FsStats> {
    Ok(volume_stats(path)?.0)
}

/// [`statvfs`], and whether `used` is the volume's own. When macOS does not
/// tell, it is what all volumes of the container use.
#[cfg(target_os = "macos")]
fn volume_stats(path: &Path) -> io::Result<(FsStats, bool)> {
    let s = rustix::fs::statfs(path)?;
    let unit = u64::from(s.f_bsize);
    let own = crate::macos::mount_point_of(&s).and_then(|m| crate::macos::volume_used(&m));
    let stats = FsStats {
        size: s.f_blocks.saturating_mul(unit),
        used: own.unwrap_or_else(|| s.f_blocks.saturating_sub(s.f_bfree).saturating_mul(unit)),
        avail: s.f_bavail.saturating_mul(unit),
    };
    Ok((stats, own.is_some()))
}

/// What the system and data volumes use together, each given with whether
/// the figure is the volume's own. One that is not covers the whole
/// container, the other volume included, so the two are not added.
#[cfg(target_os = "macos")]
fn used_by_both(system: (u64, bool), data: (u64, bool)) -> u64 {
    if system.1 && data.1 {
        system.0.saturating_add(data.0)
    } else {
        system.0.max(data.0)
    }
}

/// The figures a walk from the mount point `path` accounts for.
#[cfg(target_os = "linux")]
pub fn walked_stats(path: &Path) -> io::Result<FsStats> {
    statvfs(path)
}

/// The figures a walk from the mount point `path` accounts for. That is
/// [`statvfs`], except at `/`: the walk goes through firmlinks into the data
/// volume, so `used` includes what that volume uses.
#[cfg(target_os = "macos")]
pub fn walked_stats(path: &Path) -> io::Result<FsStats> {
    let (mut stats, own) = volume_stats(path)?;
    if let Some(data) = crate::macos::data_volume_below(path) {
        let (data, data_own) = volume_stats(data)?;
        stats.used = used_by_both((stats.used, own), (data.used, data_own));
    }
    Ok(stats)
}

/// A queued walk may reopen a path after any of its components changed.
/// Reject symlinks throughout, including on older kernels without openat2.
/// O_PATH without O_DIRECTORY may return a handle to a final symlink itself.
#[cfg(target_os = "linux")]
pub(crate) fn open_nofollow(path: &Path, access: OFlags) -> Result<OwnedFd, Errno> {
    let flags = access | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        flags,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    ) {
        Err(Errno::NOSYS | Errno::PERM) => open_by_component(path, flags),
        result => result,
    }
}

/// Opens `path` without following a symlink in any of its components, which
/// macOS has to be asked for one at a time.
#[cfg(target_os = "macos")]
pub(crate) fn open_nofollow(path: &Path, access: OFlags) -> Result<OwnedFd, Errno> {
    open_by_component(path, access | OFlags::NOFOLLOW | OFlags::CLOEXEC)
}

fn open_by_component(path: &Path, flags: OFlags) -> Result<OwnedFd, Errno> {
    let search = fsutil::SEARCH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parts = path.components();
    let last = parts.next_back().ok_or(Errno::NOENT)?;
    let Some(first) = parts.next() else {
        return rustix::fs::open(last.as_os_str(), flags, Mode::empty());
    };
    let mut dir = rustix::fs::open(first.as_os_str(), search, Mode::empty())?;
    for part in parts {
        dir = rustix::fs::openat(&dir, part.as_os_str(), search, Mode::empty())?;
    }
    rustix::fs::openat(dir, last.as_os_str(), flags, Mode::empty())
}

/// The id (as in `/proc/self/mountinfo`) of the mount through which `path`
/// is reached, provided `path` is on device `dev`. A btrfs subvolume that
/// is not mounted on its own has its own `st_dev` but is reached through
/// the mount holding it, so this is how a walk tells it apart from a
/// filesystem mounted since the mount table was read. (`statfs` `f_fsid`
/// cannot: btrfs mixes each subvolume's id into it.) `None` if `path` is
/// gone, is no longer on `dev`, or the kernel cannot report mount ids.
/// Uses a path-only descriptor without following symlinks or triggering an automount.
#[cfg(target_os = "linux")]
pub fn mount_id(path: &Path, dev: u64) -> Option<u32> {
    use rustix::fs::{AtFlags, StatxFlags};
    let fd = open_nofollow(path, OFlags::PATH).ok()?;
    let st = rustix::fs::statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
        StatxFlags::MNT_ID,
    )
    .ok()?;
    if st.stx_mask & StatxFlags::MNT_ID.bits() == 0
        || fsutil::makedev(st.stx_dev_major, st.stx_dev_minor) != dev
    {
        return None;
    }
    u32::try_from(st.stx_mnt_id).ok()
}

/// macOS has no mount ids, and no btrfs subvolumes to tell apart with them.
#[cfg(target_os = "macos")]
pub fn mount_id(_: &Path, _: u64) -> Option<u32> {
    None
}

/// `BTRFS_SUPER_MAGIC` (`linux/magic.h`), as `statfs` reports it.
#[cfg(target_os = "linux")]
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;

/// Whether the open file `fd` is on btrfs.
#[cfg(target_os = "linux")]
pub fn on_btrfs(fd: impl rustix::fd::AsFd) -> bool {
    // The magic is 32 bits; `f_type`'s width varies by target.
    rustix::fs::fstatfs(fd).is_ok_and(|s| s.f_type as u32 == BTRFS_SUPER_MAGIC)
}

/// macOS has no btrfs.
#[cfg(target_os = "macos")]
pub fn on_btrfs(_: impl rustix::fd::AsFd) -> bool {
    false
}

/// What `BTRFS_IOC_GET_SUBVOL_INFO` reports about a btrfs subvolume, as far
/// as a walk needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtrfsSubvolInfo {
    /// `btrfs_root_item.flags`.
    pub flags: u64,
    /// UUID of the subvolume this one is a snapshot of; all zero for a
    /// subvolume that is not a snapshot.
    pub parent_uuid: [u8; 16],
}

impl BtrfsSubvolInfo {
    /// `BTRFS_ROOT_SUBVOL_RDONLY` (`linux/btrfs_tree.h`). The ioctl copies
    /// the root item's flags, so this is not `BTRFS_SUBVOL_RDONLY` (bit 1)
    /// from `linux/btrfs.h`, which is for the subvolume-creation ioctls.
    pub const ROOT_SUBVOL_RDONLY: u64 = 1 << 0;

    pub fn is_snapshot(&self) -> bool {
        self.parent_uuid != [0; 16]
    }

    pub fn is_read_only(&self) -> bool {
        self.flags & Self::ROOT_SUBVOL_RDONLY != 0
    }

    /// Whether a walk leaves this subvolume out: a snapshot shares its
    /// extents with its source, so walking both counts them twice, and
    /// nothing in a read-only subvolume can be removed.
    pub fn skipped_by_walk(&self) -> bool {
        self.is_snapshot() || self.is_read_only()
    }
}

/// `struct btrfs_ioctl_timespec` (`linux/btrfs.h`).
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct BtrfsIoctlTimespec {
    sec: u64,
    nsec: u32,
}

/// `struct btrfs_ioctl_get_subvol_info_args` (`linux/btrfs.h`).
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct BtrfsIoctlGetSubvolInfoArgs {
    treeid: u64,
    name: [u8; 256],
    parent_id: u64,
    dirid: u64,
    generation: u64,
    flags: u64,
    uuid: [u8; 16],
    parent_uuid: [u8; 16],
    received_uuid: [u8; 16],
    ctransid: u64,
    otransid: u64,
    stransid: u64,
    rtransid: u64,
    ctime: BtrfsIoctlTimespec,
    otime: BtrfsIoctlTimespec,
    stime: BtrfsIoctlTimespec,
    rtime: BtrfsIoctlTimespec,
    reserved: [u64; 8],
}

// The sizes the kernel headers give (the ioctl number encodes the size).
#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<BtrfsIoctlTimespec>() == 16);
#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<BtrfsIoctlGetSubvolInfoArgs>() == 504);
#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, flags) == 288);
#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, parent_uuid) == 312);

/// `BTRFS_IOC_GET_SUBVOL_INFO`: `_IOR(0x94, 60, struct btrfs_ioctl_get_subvol_info_args)`.
#[cfg(target_os = "linux")]
const BTRFS_IOC_GET_SUBVOL_INFO: rustix::ioctl::Opcode =
    rustix::ioctl::opcode::read::<BtrfsIoctlGetSubvolInfoArgs>(0x94, 60);

/// What btrfs reports about the subvolume holding the directory `path`,
/// provided `path` is on device `dev`. Needs no privileges (Linux 4.18+).
/// `None` when `path` cannot be opened (it is gone, is not a directory, is
/// a symlink, or is not readable), is no longer on `dev`, or is not on
/// btrfs (or the kernel lacks the ioctl). Opens `path` read-only without
/// following a symlink; the ioctl only reads.
#[cfg(target_os = "linux")]
pub fn btrfs_subvol_info(path: &Path, dev: u64) -> Option<BtrfsSubvolInfo> {
    // Not O_PATH: ioctls fail on such descriptors.
    let fd = open_nofollow(path, OFlags::RDONLY | OFlags::DIRECTORY).ok()?;
    // Checked on the open descriptor, so a swap after the caller's stat
    // cannot make this describe another directory, and confirm the
    // descriptor is on btrfs before issuing a btrfs ioctl.
    if fsutil::stat_dev(&rustix::fs::fstat(&fd).ok()?) != dev || !on_btrfs(&fd) {
        return None;
    }
    let args = get_subvol_info(&fd)?;
    Some(BtrfsSubvolInfo {
        flags: args.flags,
        parent_uuid: args.parent_uuid,
    })
}

/// macOS has no btrfs.
#[cfg(target_os = "macos")]
pub fn btrfs_subvol_info(_: &Path, _: u64) -> Option<BtrfsSubvolInfo> {
    None
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn get_subvol_info(fd: &rustix::fd::OwnedFd) -> Option<BtrfsIoctlGetSubvolInfoArgs> {
    // SAFETY: the caller checked `on_btrfs(fd)`, the opcode is
    // BTRFS_IOC_GET_SUBVOL_INFO built from a `#[repr(C)]` struct whose size
    // and field offsets match the kernel header (checked above), and the
    // kernel fills the entire struct via `kzalloc` + `copy_to_user`.
    unsafe {
        rustix::ioctl::ioctl(
            fd,
            rustix::ioctl::Getter::<BTRFS_IOC_GET_SUBVOL_INFO, BtrfsIoctlGetSubvolInfoArgs>::new(),
        )
    }
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
22 1 259:7 / / rw,relatime shared:1 - ext4 /dev/nvme1n1p3 rw,errors=remount-ro
23 22 0:21 / /proc rw,nosuid shared:12 - proc proc rw
24 22 0:47 / /tmp rw,nosuid shared:20 - tmpfs tmpfs rw
25 22 259:9 / /boot/efi rw,relatime shared:30 - vfat /dev/nvme1n1p4 rw
26 22 259:7 /home/x /mnt/with\\040space rw shared:1 - ext4 /dev/nvme1n1p3 rw
27 24 0:50 / /tmp rw shared:21 - tmpfs tmpfs2 rw
";

    #[test]
    fn raw_mount_paths_remain_distinct_from_replacement_characters() {
        use std::os::unix::ffi::OsStrExt;

        let table = MountTable::parse_bytes(
            b"1 0 8:1 / / rw - ext4 /dev/root rw\n\
              2 1 8:1 /data\xfe /mnt/\xff\\040dir rw - ext4 /dev/\xfd rw\n\
              3 1 0:4 / /proc rw - proc proc rw\n",
        );
        assert_eq!(table.mounts.len(), 3);
        let mount = table
            .at(Path::new(std::ffi::OsStr::from_bytes(b"/mnt/\xff dir")))
            .unwrap();
        assert_eq!(mount.root.as_os_str().as_bytes(), b"/data\xfe");
        assert_eq!(mount.source, "/dev/\u{fffd}");
        assert!(table.at(Path::new("/mnt/\u{fffd} dir")).is_none());
        assert!(table.at(Path::new("/proc")).unwrap().is_virtual());
    }

    #[test]
    fn parses_mountinfo() {
        let t = MountTable::parse(SAMPLE);
        assert_eq!(t.mounts.len(), 6);
        assert_eq!(t.mounts[0].fstype, "ext4");
        assert_eq!(t.mounts[0].source, "/dev/nvme1n1p3");
        assert_eq!((t.mounts[0].major, t.mounts[0].minor), (259, 7));
        assert_eq!(t.mounts[4].mount_point, PathBuf::from("/mnt/with space"));
        assert!(t.mounts[1].is_virtual());
        assert!(!t.mounts[2].is_virtual());
    }

    #[test]
    fn parses_mount_root() {
        let t = MountTable::parse(concat!(
            "22 1 259:7 / / rw - ext4 /dev/a rw\n",
            "26 22 259:7 /home/x /mnt/x rw shared:1 - ext4 /dev/a rw\n",
            "27 22 259:7 /sub\\040dir /mnt/y rw - ext4 /dev/a rw\n",
            "28 1 0:27 /@ / rw - btrfs /dev/b rw,subvol=/@\n",
        ));
        let roots: Vec<&Path> = t.mounts.iter().map(|m| m.root.as_path()).collect();
        assert_eq!(
            roots,
            [
                Path::new("/"),
                Path::new("/home/x"),
                Path::new("/sub dir"),
                Path::new("/@")
            ]
        );
        let whole: Vec<bool> = t.mounts.iter().map(Mount::is_whole_filesystem).collect();
        assert_eq!(whole, [true, false, false, false]);
        assert_eq!(t.by_id(27).unwrap().mount_point, Path::new("/mnt/y"));
        assert!(t.by_id(99).is_none());
    }

    #[test]
    fn component_fallback_never_follows_directory_links() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        std::fs::create_dir_all(root.join("real/child")).unwrap();
        std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
        assert!(open_by_component(&root.join("real/child"), flags).is_ok());
        assert!(open_by_component(&root.join("alias/child"), flags).is_err());
        assert!(open_by_component(&root.join("alias"), flags).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_id_matches_mountinfo_on_the_same_device_only() {
        let d = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(d.path()).unwrap();
        let dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(&path).unwrap());
        let table = MountTable::read().unwrap();
        let expected = table.for_path(&path).map(|m| m.id);
        assert!(expected.is_some());
        assert_eq!(mount_id(&path, dev), expected);
        assert_eq!(mount_id(&path, dev.wrapping_add(1)), None);
        assert_eq!(mount_id(&path.join("missing"), dev), None);
        let link = path.join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        let root_dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata("/").unwrap());
        if root_dev != dev {
            assert_eq!(mount_id(&link, root_dev), None, "not followed");
        }
    }

    #[test]
    fn subvolume_info_flags_snapshots_and_read_only_subvolumes() {
        let info = |flags: u64, parent_uuid: [u8; 16]| BtrfsSubvolInfo { flags, parent_uuid };
        let plain = info(0, [0; 16]);
        assert!(!plain.is_snapshot() && !plain.is_read_only() && !plain.skipped_by_walk());
        let snapshot = info(0, [7; 16]);
        assert!(snapshot.is_snapshot() && snapshot.skipped_by_walk());
        // BTRFS_ROOT_SUBVOL_RDONLY is bit 0 of the root item's flags.
        let read_only = info(1, [0; 16]);
        assert!(read_only.is_read_only() && read_only.skipped_by_walk());
        // Bit 1 (BTRFS_SUBVOL_RDONLY of the creation ioctls) is not it.
        assert!(!info(1 << 1, [0; 16]).skipped_by_walk());
    }

    #[test]
    fn subvolume_info_needs_a_directory_on_the_given_device() {
        let d = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(d.path()).unwrap();
        let dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(&path).unwrap());
        assert_eq!(btrfs_subvol_info(&path, dev.wrapping_add(1)), None);
        assert_eq!(btrfs_subvol_info(&path.join("missing"), dev), None);
        std::fs::write(path.join("file"), "x").unwrap();
        assert_eq!(btrfs_subvol_info(&path.join("file"), dev), None);
        let link = path.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(btrfs_subvol_info(&link, dev), None, "not followed");
        let mounts = MountTable::read().unwrap();
        if let Some(m) = mounts.for_path(&path) {
            assert_eq!(btrfs_subvol_info(&path, dev).is_some(), m.fstype == "btrfs");
        }
    }

    #[test]
    fn longest_prefix_and_shadowing() {
        let t = MountTable::parse(SAMPLE);
        assert_eq!(
            t.for_path(Path::new("/home/a")).unwrap().mount_point,
            Path::new("/")
        );
        assert_eq!(
            t.for_path(Path::new("/boot/efi/EFI")).unwrap().fstype,
            "vfat"
        );
        // The later /tmp mount shadows the earlier one.
        assert_eq!(t.for_path(Path::new("/tmp/x")).unwrap().source, "tmpfs2");
        assert_eq!(t.at(Path::new("/tmp")).unwrap().source, "tmpfs2");
        // /tmpfoo is not under /tmp.
        assert_eq!(
            t.for_path(Path::new("/tmpfoo")).unwrap().mount_point,
            Path::new("/")
        );
        let root = t.at(Path::new("/")).unwrap();
        let kids: Vec<_> = t.children_of(root).map(|m| m.mount_point.clone()).collect();
        assert!(kids.contains(&PathBuf::from("/boot/efi")));
        assert!(!kids.contains(&PathBuf::from("/")));
        // Mount 27 sits on mount 24 (the first /tmp), not on /.
        assert_eq!(
            kids.iter()
                .filter(|k| k.as_path() == Path::new("/tmp"))
                .count(),
            1
        );
    }

    #[test]
    fn statvfs_root_is_consistent() {
        let s = statvfs(Path::new("/")).unwrap();
        assert!(s.size > 0);
        assert!(s.used <= s.size);
        assert!(s.avail <= s.size);
    }

    #[test]
    fn firmlinked_paths_belong_to_the_data_volume_unless_something_is_mounted_there() {
        let mut t = MountTable::parse(concat!(
            "1 0 1:18 / / ro - apfs /dev/disk3s1s1 ro\n",
            "2 1 1:18 / /System/Volumes/Data rw - apfs /dev/disk3s5 rw\n",
            "3 2 1:37 / /Volumes/T7 rw - apfs /dev/disk9s2 rw\n",
        ));
        t.firmlinks = vec!["/Users".into(), "/Volumes".into()];
        let id = |p: &str| t.for_path(Path::new(p)).unwrap().id;
        assert_eq!(id("/"), 1);
        assert_eq!(id("/usr/lib"), 1);
        assert_eq!(id("/Usersfoo"), 1);
        assert_eq!(id("/Users"), 2);
        assert_eq!(id("/Users/me/x"), 2);
        assert_eq!(id("/System/Volumes/Data/Users/me"), 2);
        assert_eq!(id("/Volumes/other"), 2);
        assert_eq!(id("/Volumes/T7/x"), 3);

        let both = |p: &str| t.spellings(Path::new(p)).map(|p| p.display().to_string());
        let me = ["/Users/me", "/System/Volumes/Data/Users/me"];
        assert_eq!(both(me[0]), me);
        assert_eq!(both(me[1]), me);
        for p in ["/", "/usr/lib", "/Usersfoo", "/System/Volumes/Data/other"] {
            assert_eq!(both(p), [p, p]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn container_wide_figures_are_never_added_up() {
        assert_eq!(used_by_both((10, true), (200, true)), 210);
        // 250: what every volume in the container uses.
        assert_eq!(used_by_both((250, false), (250, false)), 250);
        assert_eq!(used_by_both((250, false), (200, true)), 250);
        assert_eq!(used_by_both((10, true), (250, false)), 250);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn statvfs_matches_df() {
        for path in ["/", "/System/Volumes/Data"] {
            let df = || -> Option<Vec<u64>> {
                let out = std::process::Command::new("/bin/df")
                    .args(["-k", path])
                    .output()
                    .ok()?;
                let text = String::from_utf8(out.stdout).ok()?;
                text.lines()
                    .nth(1)?
                    .split_ascii_whitespace()
                    .skip(1)
                    .take(3)
                    .map(|f| f.parse::<u64>().ok().map(|k| k * 1024))
                    .collect()
            };
            let Some(df) = df() else {
                continue;
            };
            let s = statvfs(Path::new(path)).unwrap();
            assert_eq!(s.size, df[0], "{path}");
            // Other processes write meanwhile.
            let close = |a: u64, b: u64| a.abs_diff(b) < 2 << 30;
            assert!(close(s.used, df[1]), "{path}: {s:?} {df:?}");
            assert!(close(s.avail, df[2]), "{path}: {s:?} {df:?}");
        }
        let (root, walked) = (
            statvfs(Path::new("/")).unwrap(),
            walked_stats(Path::new("/")).unwrap(),
        );
        assert!(walked.used >= root.used);
    }
}
