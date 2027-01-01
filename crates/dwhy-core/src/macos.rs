//! What macOS offers instead of `/proc`, `/etc/passwd` and mountinfo:
//! `libproc`, `getpwent` and `getfsstat`. All of diskwhy's macOS FFI is
//! here. Everything only reads, and needs no privileges: other users'
//! processes are reported as unreadable.

use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once};

use libc::{c_char, c_int, c_void};
use rustix::fs::OFlags;
use rustix::io::Errno;

use crate::fsutil;
use crate::mounts::{Mount, MountTable};
use crate::system::User;

/// The volume holding everything writable. It and the sealed system volume
/// at `/` form one volume group and report one `st_dev`.
const DATA_VOLUME: &str = "/System/Volumes/Data";

/// Memory regions looked at per process. Real processes have up to some tens
/// of thousands; a process that keeps mapping memory must not hold us up.
const MAX_REGIONS: usize = 200_000;

/// The bytes of a C string field, up to its NUL or its end.
fn c_bytes<'a>(chars: impl IntoIterator<Item = &'a c_char>) -> Vec<u8> {
    chars
        .into_iter()
        .map(|&c| c.cast_unsigned())
        .take_while(|&b| b != 0)
        .collect()
}

fn c_path<'a>(chars: impl IntoIterator<Item = &'a c_char>) -> PathBuf {
    OsString::from_vec(c_bytes(chars)).into()
}

fn last_errno() -> Errno {
    Errno::from_io_error(&io::Error::last_os_error()).unwrap_or(Errno::IO)
}

// Files whose contents are not on this disk

// `sys/resource.h` parts libc lacks.
const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: c_int = 3;
const IOPOL_SCOPE_PROCESS: c_int = 0;
const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: c_int = 1;

#[allow(unsafe_code)]
unsafe extern "C" {
    fn setiopolicy_np(iotype: c_int, scope: c_int, policy: c_int) -> c_int;
    #[cfg(test)]
    fn getiopolicy_np(iotype: c_int, scope: c_int) -> c_int;
}

/// Makes reading or listing an evicted iCloud file fail in this process (and
/// the children it starts) instead of downloading it. Best effort: callers
/// look for such files themselves.
#[allow(unsafe_code)]
pub(crate) fn never_materialize() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: takes three integers and changes only this process's policy.
        unsafe {
            setiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_PROCESS,
                IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            );
        }
    });
}

// Mounts

/// Whether `f_flags` has `MNT_IGNORE_OWNERSHIP` (`noowners`).
pub(crate) fn ignores_ownership(f_flags: u32) -> bool {
    f_flags & libc::MNT_IGNORE_OWNERSHIP.cast_unsigned() != 0
}

/// The mounted filesystems, as the kernel has them cached (`MNT_NOWAIT`, so
/// an unresponsive network mount cannot block this).
#[allow(unsafe_code)]
fn getfsstat() -> io::Result<Vec<libc::statfs>> {
    let mut cap = 64usize;
    loop {
        let mut buf: Vec<libc::statfs> = Vec::with_capacity(cap);
        let bytes = c_int::try_from(cap * size_of::<libc::statfs>())
            .map_err(|_| io::Error::other("too many mounts"))?;
        // SAFETY: `buf` has room for `bytes` bytes of `statfs`, and the
        // kernel writes at most that.
        let n = unsafe { libc::getfsstat(buf.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        // A full buffer may have been too small.
        if n < cap {
            // SAFETY: the kernel filled the first `n` elements, `n < cap`.
            unsafe { buf.set_len(n) };
            return Ok(buf);
        }
        cap *= 2;
    }
}

/// The `st_dev` of the files on a mount. The system volume at `/` reports
/// the device of its volume group, not that of its own `f_fsid`, so a local
/// filesystem is asked. Others (network mounts, automounts) might block or
/// be mounted by that, and use `f_fsid`.
#[allow(unsafe_code)]
fn mount_dev(fs: &libc::statfs, mount_point: &Path) -> u64 {
    if fs.f_flags & libc::MNT_LOCAL.cast_unsigned() != 0
        && let Ok(st) = rustix::fs::lstat(mount_point)
    {
        return fsutil::stat_dev(&st);
    }
    // SAFETY: `fsid_t` is `struct { int32_t val[2]; }`, whose field libc
    // keeps private; the sizes are checked at compile time.
    let [dev, _] = unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(fs.f_fsid) };
    i64::from(dev).cast_unsigned()
}

/// The mount table. A filesystem mounted below a firmlink is listed twice:
/// at its mount point and, before that, at the same place seen through the
/// data volume (`/System/Volumes/Data/Volumes/X` for `/Volumes/X`).
pub(crate) fn mount_table() -> io::Result<MountTable> {
    let mut mounts: Vec<Mount> = Vec::new();
    for fs in getfsstat()? {
        let mount_point = c_path(&fs.f_mntonname);
        let dev = mount_dev(&fs, &mount_point);
        mounts.push(Mount {
            id: mounts.len() as u32 + 1,
            parent: 0,
            major: fsutil::dev_major(dev),
            minor: fsutil::dev_minor(dev),
            root: PathBuf::from("/"),
            mount_point,
            fstype: String::from_utf8_lossy(&c_bytes(&fs.f_fstypename)).into_owned(),
            source: String::from_utf8_lossy(&c_bytes(&fs.f_mntfromname)).into_owned(),
            ignore_ownership: ignores_ownership(fs.f_flags),
        });
    }
    let mut table = MountTable {
        mounts,
        firmlinks: Vec::new(),
    };
    if table.at(Path::new(DATA_VOLUME)).is_some() {
        table.firmlinks = firmlinks();
    }
    let parents: Vec<u32> = table
        .mounts
        .iter()
        .map(|m| {
            m.mount_point
                .parent()
                .and_then(|p| table.for_path(p))
                .map_or(0, |p| p.id)
        })
        .collect();
    for (m, parent) in table.mounts.iter_mut().zip(parents) {
        m.parent = parent;
    }
    let mut next = table.mounts.len() as u32;
    let mut all: Vec<Mount> = table
        .mounts
        .iter()
        .filter(|m| table.firmlink_above(&m.mount_point).is_some())
        .map(|m| {
            next += 1;
            let below = m.mount_point.strip_prefix("/").unwrap_or(&m.mount_point);
            Mount {
                id: next,
                // Hides nothing that the first spelling does not.
                parent: next,
                mount_point: Path::new(DATA_VOLUME).join(below),
                ..m.clone()
            }
        })
        .collect();
    all.append(&mut table.mounts);
    table.mounts = all;
    Ok(table)
}

/// The directories of `/` that are really directories of the data volume
/// (`/Users` is `/System/Volumes/Data/Users`), confirmed to be the same inode.
/// Only those with the same path below both, which is all macOS has.
fn firmlinks() -> Vec<PathBuf> {
    let list = std::fs::read("/usr/share/firmlinks").unwrap_or_default();
    list.split(|&b| b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&b| b == b'\t');
            let link = Path::new(OsStr::from_bytes(fields.next()?));
            let target = Path::new(DATA_VOLUME).join(OsStr::from_bytes(fields.next()?));
            let (a, b) = (
                rustix::fs::lstat(link).ok()?,
                rustix::fs::lstat(&target).ok()?,
            );
            (link.strip_prefix("/").ok() == target.strip_prefix(DATA_VOLUME).ok()
                && (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
                .then(|| link.to_path_buf())
        })
        .collect()
}

/// Bytes used by the volume mounted at `mount_point`, as `df` shows them.
/// `f_blocks - f_bfree` is what all volumes in the APFS container use.
#[allow(unsafe_code)]
pub(crate) fn volume_used(mount_point: &CStr) -> Option<u64> {
    #[repr(C, packed(4))]
    struct Reply {
        length: u32,
        used: i64,
    }
    let mut attrs = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_SPACEUSED,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut reply = Reply { length: 0, used: 0 };
    // SAFETY: `mount_point` is NUL-terminated, `attrs` is a valid request
    // for one `off_t`, and the kernel writes at most `size_of::<Reply>()`
    // bytes to `reply`, whose layout (4-byte packed) is the documented one.
    let r = unsafe {
        libc::getattrlist(
            mount_point.as_ptr(),
            (&raw mut attrs).cast::<c_void>(),
            (&raw mut reply).cast::<c_void>(),
            size_of::<Reply>(),
            0,
        )
    };
    let (length, used) = (reply.length, reply.used);
    (r == 0 && length as usize == size_of::<Reply>())
        .then(|| u64::try_from(used).ok())
        .flatten()
}

/// The `statfs` mount point (`f_mntonname`) as a C string.
pub(crate) fn mount_point_of(fs: &rustix::fs::StatFs) -> Option<std::ffi::CString> {
    std::ffi::CString::new(c_bytes(&fs.f_mntonname)).ok()
}

/// The mount point of the data volume, when `path` is the system
/// volume's root: both are one device, so a walk of `/` measures both.
pub(crate) fn data_volume_below(path: &Path) -> Option<&'static Path> {
    let data = Path::new(DATA_VOLUME);
    let same = path == Path::new("/")
        && rustix::fs::lstat(path).ok()?.st_dev == rustix::fs::lstat(data).ok()?.st_dev;
    same.then_some(data)
}

/// `path` as the kernel names it in the paths it reports for processes:
/// through firmlinks (`/Users`, not `/System/Volumes/Data/Users`) and in the
/// case the disk has. `None` when `path` cannot be opened without following
/// a symlink. Opens it for events only, which reads nothing.
pub(crate) fn kernel_path(path: &Path) -> Option<PathBuf> {
    let access = OFlags::from_bits_retain(libc::O_EVTONLY.cast_unsigned()) | OFlags::NONBLOCK;
    let fd = crate::mounts::open_nofollow(path, access)
        .or_else(|_| crate::mounts::open_nofollow(path, fsutil::SEARCH | OFlags::DIRECTORY))
        .ok()?;
    let p = rustix::fs::getpath(&fd).ok()?;
    Some(OsString::from_vec(p.into_bytes()).into())
}

// Processes

// `sys/proc_info.h` parts libc lacks.
const PROC_PIDREGIONPATHINFO: c_int = 8;
/// As above for file-backed regions only, which are few. Not in the public
/// header (xnu's `sys/proc_info_private.h` has it), so it may go away.
const PROC_PIDREGIONPATHINFO2: c_int = 22;
const PROC_PIDFDVNODEPATHINFO: c_int = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcRegionInfo {
    /// `pri_protection` to `pri_flags`.
    _head: [u32; 4],
    _offset: u64,
    /// `pri_behavior` to `pri_depth`.
    _counters: [u32; 14],
    address: u64,
    size: u64,
}

/// `struct proc_regionwithpathinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct RegionWithPath {
    region: ProcRegionInfo,
    vnode: libc::vnode_info_path,
}

/// `struct vnode_fdinfowithpath`; `_file` is its `struct proc_fileinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct FdWithPath {
    _file: [u64; 3],
    vnode: libc::vnode_info_path,
}

// The sizes and offsets the system headers give. The kernel checks sizes too.
const _: () = assert!(size_of::<libc::vnode_info_path>() == 1176);
const _: () = assert!(size_of::<ProcRegionInfo>() == 96);
const _: () = assert!(std::mem::offset_of!(ProcRegionInfo, address) == 80);
const _: () = assert!(size_of::<RegionWithPath>() == 1272);
const _: () = assert!(size_of::<FdWithPath>() == 1200);

/// A struct `proc_pidinfo` fills for one flavor.
///
/// # Safety
///
/// The type must be the C struct that `FLAVOR` writes, made only of integers
/// (so that any bytes are a valid value).
#[allow(unsafe_code)]
unsafe trait PidInfo: Copy {
    const FLAVOR: c_int;
}

// SAFETY: `struct proc_bsdinfo`, integers only.
#[allow(unsafe_code)]
unsafe impl PidInfo for libc::proc_bsdinfo {
    const FLAVOR: c_int = libc::PROC_PIDTBSDINFO;
}

// SAFETY: `struct proc_bsdshortinfo`, integers only.
#[allow(unsafe_code)]
unsafe impl PidInfo for libc::proc_bsdshortinfo {
    const FLAVOR: c_int = libc::PROC_PIDT_SHORTBSDINFO;
}

// SAFETY: `struct proc_vnodepathinfo`, integers only.
#[allow(unsafe_code)]
unsafe impl PidInfo for libc::proc_vnodepathinfo {
    const FLAVOR: c_int = libc::PROC_PIDVNODEPATHINFO;
}

// SAFETY: laid out as `struct proc_regionwithpathinfo` (checked above),
// integers only.
#[allow(unsafe_code)]
unsafe impl PidInfo for RegionWithPath {
    const FLAVOR: c_int = PROC_PIDREGIONPATHINFO2;
}

/// `ESRCH` when `pid` is gone or a zombie, `EPERM` when it may not be inspected.
#[allow(unsafe_code)]
fn pid_info<T: PidInfo>(pid: c_int, arg: u64) -> Result<T, Errno> {
    // SAFETY: `PidInfo` promises that `T` is what its flavor writes.
    unsafe { pid_info_as(pid, T::FLAVOR, arg) }
}

/// # Safety
///
/// `T` must be the C struct that `flavor` writes, made only of integers.
#[allow(unsafe_code)]
unsafe fn pid_info_as<T>(pid: c_int, flavor: c_int, arg: u64) -> Result<T, Errno> {
    let mut out = MaybeUninit::<T>::zeroed();
    let size = size_of::<T>() as c_int;
    // SAFETY: `out` is `size` writable bytes, and the kernel writes at most that.
    let n = unsafe { libc::proc_pidinfo(pid, flavor, arg, out.as_mut_ptr().cast(), size) };
    check_reply(n, size)?;
    // SAFETY: zeroed, then written by the kernel; the caller promises that
    // any bytes are a valid `T`.
    Ok(unsafe { out.assume_init() })
}

/// What `libproc` returned for a fixed-size request: `errno` when nothing
/// was written, and `EIO` for a reply of another size than `expected`, which
/// is not the struct asked for.
fn check_reply(written: c_int, expected: c_int) -> Result<(), Errno> {
    match written {
        n if n == expected => Ok(()),
        n if n <= 0 => Err(last_errno()),
        _ => Err(Errno::IO),
    }
}

/// Calls `fill(buffer, bytes)`, which returns how many bytes it wrote, with a
/// growing buffer until the result fits with room to spare.
///
/// # Safety
///
/// `fill` must initialize the bytes it reports as written, and `T` must be
/// valid for what it writes.
#[allow(unsafe_code)]
unsafe fn read_list<T>(fill: impl Fn(*mut c_void, c_int) -> c_int) -> Result<Vec<T>, Errno> {
    let mut cap = 1024usize;
    loop {
        let mut buf: Vec<T> = Vec::with_capacity(cap);
        let bytes = c_int::try_from(cap * size_of::<T>()).map_err(|_| Errno::NOMEM)?;
        // An empty list and a failure both return 0; only errno tells.
        // SAFETY: `__error` returns this thread's errno.
        unsafe { *libc::__error() = 0 };
        let n = fill(buf.as_mut_ptr().cast(), bytes);
        if n <= 0 {
            return match io::Error::last_os_error().raw_os_error() {
                Some(0) | None if n == 0 => Ok(Vec::new()),
                Some(0) | None => Err(Errno::IO),
                Some(e) => Err(Errno::from_raw_os_error(e)),
            };
        }
        if n > bytes || !(n as usize).is_multiple_of(size_of::<T>()) {
            return Err(Errno::IO);
        }
        let n = n as usize / size_of::<T>();
        if n < cap {
            // SAFETY: the caller promises the first `n` elements are written.
            unsafe { buf.set_len(n) };
            return Ok(buf);
        }
        cap *= 2;
    }
}

/// Every process id except the kernel's (0). Never empty: this process runs.
#[allow(unsafe_code)]
fn pids() -> Result<Vec<c_int>, Errno> {
    /// `PROC_ALL_PIDS` (`sys/proc_info.h`).
    const PROC_ALL_PIDS: u32 = 1;
    // SAFETY: `proc_listpids` writes `pid_t`s and returns their size in bytes.
    let mut all: Vec<c_int> =
        unsafe { read_list(|buf, size| libc::proc_listpids(PROC_ALL_PIDS, 0, buf, size)) }?;
    all.retain(|&pid| pid > 0);
    // This process must appear in a complete enumeration.
    if !all.contains(&std::process::id().cast_signed()) {
        return Err(Errno::IO);
    }
    Ok(all)
}

/// The executable of `pid`. Works for other users' processes too.
#[allow(unsafe_code)]
fn exe(pid: c_int) -> Option<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is that many writable bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    buf.truncate(usize::try_from(n).ok().filter(|&n| n > 0)?);
    Some(OsString::from_vec(buf).into())
}

/// The files `pid` holds open (not sockets, pipes and the like), and whether
/// that is all of them: false when some descriptor could not be looked at.
#[allow(unsafe_code)]
fn open_vnodes(pid: c_int) -> Result<(Vec<libc::vnode_info_path>, bool), Errno> {
    // SAFETY: `PROC_PIDLISTFDS` writes `struct proc_fdinfo`s and returns
    // their size in bytes.
    let fds: Vec<libc::proc_fdinfo> = unsafe {
        read_list(|buf, size| libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buf, size))
    }?;
    collect_open(
        fds.iter()
            .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_VNODE.cast_unsigned())
            .map(|f| fd_vnode(pid, f.proc_fd)),
    )
}

/// The file behind descriptor `fd` of `pid`.
#[allow(unsafe_code)]
fn fd_vnode(pid: c_int, fd: c_int) -> Result<libc::vnode_info_path, Errno> {
    let mut out = MaybeUninit::<FdWithPath>::zeroed();
    let size = size_of::<FdWithPath>() as c_int;
    // SAFETY: `out` is `size` writable bytes, and the kernel writes at most
    // that.
    let n = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDVNODEPATHINFO,
            out.as_mut_ptr().cast(),
            size,
        )
    };
    check_reply(n, size)?;
    // SAFETY: zeroed, then written by the kernel; integers only.
    Ok(unsafe { out.assume_init() }.vnode)
}

/// The files among per-descriptor replies, and whether every descriptor
/// still open was looked at. `ESRCH` when the process is gone.
fn collect_open<T>(
    replies: impl Iterator<Item = Result<T, Errno>>,
) -> Result<(Vec<T>, bool), Errno> {
    let mut files = Vec::new();
    let mut complete = true;
    for reply in replies {
        match reply {
            Ok(v) => files.push(v),
            // Closed since the descriptors were listed.
            Err(Errno::BADF | Errno::NOENT) => {}
            Err(Errno::SRCH) => return Err(Errno::SRCH),
            Err(_) => complete = false,
        }
    }
    Ok((files, complete))
}

fn vnode_path(v: &libc::vnode_info_path) -> Option<PathBuf> {
    let p = c_path(v.vip_path.iter().flatten());
    p.is_absolute().then_some(p)
}

/// Adds the files mapped into `pid` to `out`; false when not all regions
/// could be looked at.
fn mapped_files(pid: c_int, out: &mut Vec<PathBuf>) -> bool {
    // Refused at the first address as an unknown flavor is, or because the
    // process maps no file; the slower query that lists every region tells.
    if pid_info::<RegionWithPath>(pid, 0).is_err() {
        return mapped_files_with(every_region, pid, out);
    }
    mapped_files_with(pid_info::<RegionWithPath>, pid, out)
}

/// The first region of any kind at or above `address`.
#[allow(unsafe_code)]
fn every_region(pid: c_int, address: u64) -> Result<RegionWithPath, Errno> {
    // SAFETY: both region flavors write `struct proc_regionwithpathinfo`.
    unsafe { pid_info_as(pid, PROC_PIDREGIONPATHINFO, address) }
}

fn mapped_files_with(
    region_from: impl Fn(c_int, u64) -> Result<RegionWithPath, Errno>,
    pid: c_int,
    out: &mut Vec<PathBuf>,
) -> bool {
    let mut address = 0u64;
    for _ in 0..MAX_REGIONS {
        let r = match region_from(pid, address) {
            Ok(r) => r,
            // Past the last region, or the process is gone.
            Err(Errno::INVAL | Errno::SRCH) => return true,
            Err(_) => return false,
        };
        if let Some(p) = vnode_path(&r.vnode)
            // One file is usually mapped as several adjacent regions.
            && out.last() != Some(&p)
        {
            out.push(p);
        }
        match r.region.address.checked_add(r.region.size) {
            Some(next) if r.region.size > 0 && next > address => address = next,
            // Not a region at or above `address`: what follows is unknown.
            _ => return false,
        }
    }
    false
}

/// What can be seen of one live process.
pub(crate) struct Process {
    pub(crate) pid: u32,
    pub(crate) name: String,
    pub(crate) cwd: Option<PathBuf>,
    /// Executable, open files and mapped files, sorted.
    pub(crate) open: Vec<PathBuf>,
    /// Whether its directory, open files and mappings could all be read.
    pub(crate) complete: bool,
}

/// `None` for a process that is gone or a zombie.
fn inspect(pid: c_int) -> Option<Process> {
    let (name, status) = match pid_info::<libc::proc_bsdinfo>(pid, 0) {
        Ok(i) => {
            let name = c_bytes(&i.pbi_name);
            let name = if name.is_empty() {
                c_bytes(&i.pbi_comm)
            } else {
                name
            };
            (name, i.pbi_status)
        }
        Err(Errno::SRCH) => return None,
        // Another user's: only the short form is allowed.
        Err(_) => match pid_info::<libc::proc_bsdshortinfo>(pid, 0) {
            Ok(i) => (c_bytes(&i.pbsi_comm), i.pbsi_status),
            Err(Errno::SRCH) => return None,
            Err(_) => (Vec::new(), 0),
        },
    };
    if status == libc::SZOMB {
        return None;
    }
    let mut open: Vec<PathBuf> = exe(pid).into_iter().collect();
    let mut complete = true;
    let cwd = match pid_info::<libc::proc_vnodepathinfo>(pid, 0) {
        Ok(i) => vnode_path(&i.pvi_cdir),
        Err(Errno::SRCH) => return None,
        Err(_) => {
            complete = false;
            None
        }
    };
    match open_vnodes(pid) {
        Ok((files, all)) => {
            open.extend(files.iter().filter_map(vnode_path));
            complete = complete && all;
        }
        Err(Errno::SRCH) => return None,
        Err(_) => complete = false,
    }
    // Not worth asking when the rest was refused.
    complete = complete && mapped_files(pid, &mut open);
    open.sort();
    open.dedup();
    Some(Process {
        pid: pid.cast_unsigned(),
        name: String::from_utf8_lossy(&name).into_owned(),
        cwd,
        open,
        complete,
    })
}

/// Whether process `pid` has exited: it no longer exists or is a zombie.
pub(crate) fn process_gone(pid: u32) -> bool {
    let Ok(pid) = c_int::try_from(pid) else {
        return true;
    };
    match pid_info::<libc::proc_bsdinfo>(pid, 0) {
        Ok(info) => info.pbi_status == libc::SZOMB,
        Err(Errno::SRCH) => true,
        Err(_) => false,
    }
}

/// Every live process except this one and the kernel.
pub(crate) fn processes() -> Result<Vec<Process>, Errno> {
    use rayon::prelude::*;
    let me = std::process::id();
    Ok(pids()?
        .into_par_iter()
        .filter(|pid| pid.cast_unsigned() != me)
        .filter_map(inspect)
        .collect())
}

/// The executable of every running process.
pub(crate) fn running_executables() -> Vec<PathBuf> {
    pids()
        .unwrap_or_default()
        .into_iter()
        .filter_map(exe)
        .collect()
}

/// A regular file with no name left that a process holds open.
pub(crate) struct DeletedFile {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) bytes: u64,
}

/// The deleted files open in any process, once per descriptor, and the
/// number of live processes whose descriptors could not all be looked at.
pub(crate) fn deleted_files() -> (Vec<DeletedFile>, u64) {
    let mut out = Vec::new();
    let mut unreadable = 0;
    for pid in pids().unwrap_or_default() {
        let files = match open_vnodes(pid) {
            Ok((files, all)) => {
                unreadable += u64::from(!all);
                files
            }
            Err(Errno::SRCH) => continue,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        out.extend(
            files
                .iter()
                .map(|f| &f.vip_vi.vi_stat)
                .filter(|st| st.vst_nlink == 0 && st.vst_mode & libc::S_IFMT == libc::S_IFREG)
                .map(|st| DeletedFile {
                    dev: i64::from(st.vst_dev.cast_signed()).cast_unsigned(),
                    ino: st.vst_ino,
                    bytes: u64::try_from(st.vst_blocks)
                        .unwrap_or(0)
                        .saturating_mul(512),
                }),
        );
    }
    (out, unreadable)
}

// Users

/// Every account the system's directory services list. macOS keeps people's
/// accounts there, not in `/etc/passwd`.
#[allow(unsafe_code)]
pub(crate) fn users() -> Vec<User> {
    /// `getpwent` walks one cursor and returns one buffer per process.
    static CURSOR: Mutex<()> = Mutex::new(());
    let _guard = CURSOR.lock().unwrap_or_else(|e| e.into_inner());
    let text = |p: *const c_char| -> Option<Vec<u8>> {
        // SAFETY: a non-null string field of the entry `getpwent` returned
        // last, NUL-terminated and valid until the next call, which `CURSOR`
        // keeps other callers of this function from making.
        (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    };
    let mut out: Vec<User> = Vec::new();
    // SAFETY: no arguments; the cursor is ours while `_guard` lives.
    unsafe { libc::setpwent() };
    loop {
        // SAFETY: as above. The result is null or points to an entry valid
        // until the next call, and is copied before that.
        let Some(entry) = (unsafe { libc::getpwent().as_ref() }) else {
            break;
        };
        let (Some(name), Some(home)) = (text(entry.pw_name), text(entry.pw_dir)) else {
            continue;
        };
        out.push(User {
            name: String::from_utf8_lossy(&name).into_owned(),
            uid: entry.pw_uid,
            home: OsString::from_vec(home).into(),
        });
    }
    // SAFETY: as for `setpwent`.
    unsafe { libc::endpwent() };
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn mount_devices_match_lstat() {
        let table = mount_table().unwrap();
        assert!(table.at(Path::new("/")).is_some());
        assert!(table.at(Path::new("/dev")).unwrap().is_virtual());
        let mut ids: Vec<u32> = table.mounts.iter().map(|m| m.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), table.mounts.len(), "ids are unique");
        for m in table.mounts.iter().filter(|m| m.fstype == "apfs") {
            // Unmounted since, or not ours to look at.
            let Ok(md) = std::fs::symlink_metadata(&m.mount_point) else {
                continue;
            };
            assert_eq!(m.dev(), md.dev(), "{}", m.mount_point.display());
        }
    }

    #[test]
    fn firmlinked_paths_are_on_the_data_volume() {
        let table = mount_table().unwrap();
        let data = Path::new(DATA_VOLUME);
        if table.at(data).is_none() {
            return;
        }
        assert!(table.firmlinks.contains(&PathBuf::from("/Users")));
        let at = |p: &str| table.for_path(Path::new(p)).unwrap().mount_point.clone();
        assert_eq!(at("/Users/nobody/x"), data);
        assert_eq!(at("/System/Volumes/Data/Users"), data);
        assert_eq!(at("/usr/bin"), Path::new("/"));
        assert_eq!(at("/Usersfoo"), Path::new("/"));
        for m in table
            .mounts
            .iter()
            .filter(|m| m.mount_point.starts_with("/Volumes"))
        {
            assert_eq!(table.by_id(m.parent).unwrap().mount_point, data);
            let alias = data.join(m.mount_point.strip_prefix("/").unwrap());
            assert_eq!(table.at(&alias).unwrap().dev(), m.dev());
        }
    }

    #[test]
    fn kernel_paths_go_through_firmlinks_and_do_not_follow_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        std::fs::write(root.join("File"), "x").unwrap();
        std::os::unix::fs::symlink("File", root.join("link")).unwrap();
        assert_eq!(kernel_path(&root).as_deref(), Some(&*root));
        let file = root.join("File");
        assert_eq!(kernel_path(&file).as_deref(), Some(&*file));
        assert_eq!(kernel_path(&root.join("link")), None);
        let through_data = Path::new(DATA_VOLUME).join(root.strip_prefix("/").unwrap());
        if through_data.exists() {
            assert_eq!(kernel_path(&through_data).as_deref(), Some(&*root));
        }
    }

    #[test]
    fn both_region_queries_find_the_same_mapped_files() {
        // A child, whose mappings do not change while they are compared.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id().cast_signed();
        // Until it has started running /bin/sleep.
        for _ in 0..500 {
            if exe(pid).is_some_and(|p| p == Path::new("/bin/sleep")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        let list = |all: bool| {
            let mut v = Vec::new();
            let complete = if all {
                mapped_files_with(every_region, pid, &mut v)
            } else {
                mapped_files(pid, &mut v)
            };
            v.sort();
            v.dedup();
            (complete, v)
        };
        let (some, all) = (list(false), list(true));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(some.0 && some.1.contains(&"/bin/sleep".into()), "{some:?}");
        assert_eq!(some, all);
    }

    fn region(address: u64, size: u64) -> RegionWithPath {
        // SAFETY: integers only.
        #[allow(unsafe_code)]
        let mut r: RegionWithPath = unsafe { std::mem::zeroed() };
        (r.region.address, r.region.size) = (address, size);
        r
    }

    #[test]
    fn a_region_listing_that_makes_no_progress_is_incomplete() {
        let listed = |reply: &dyn Fn(u64) -> Result<RegionWithPath, Errno>| {
            mapped_files_with(|_, at| reply(at), 1, &mut Vec::new())
        };
        let end = |at| {
            if at < 0x3000 {
                Ok(at)
            } else {
                Err(Errno::INVAL)
            }
        };
        assert!(listed(&|at| end(at).map(|at| region(at, 0x1000))));
        assert!(!listed(&|at| Ok(region(at, 0))), "empty region");
        assert!(!listed(&|at| end(at).map(|at| region(at + 0x1000, 0))));
        assert!(!listed(&|_| Ok(region(0, 0x1000))), "the same region again");
        assert!(!listed(&|_| Ok(region(u64::MAX, 2))), "overflow");
        assert!(!listed(&|_| Err(Errno::PERM)));
        assert!(!listed(&|_| Err(Errno::IO)));
    }

    #[test]
    fn only_closed_descriptors_may_be_missing_from_a_complete_listing() {
        let collect = |replies: &[Result<u8, Errno>]| collect_open(replies.iter().copied());
        assert_eq!(
            collect(&[Ok(1), Err(Errno::BADF), Err(Errno::NOENT), Ok(2)]),
            Ok((vec![1, 2], true))
        );
        for e in [Errno::PERM, Errno::IO] {
            assert_eq!(collect(&[Ok(1), Err(e), Ok(2)]), Ok((vec![1, 2], false)));
        }
        assert_eq!(collect(&[Ok(1), Err(Errno::SRCH)]), Err(Errno::SRCH));
    }

    #[test]
    fn incomplete_list_entries_are_rejected() {
        for bytes in [-1, 1, 5] {
            // SAFETY: initialize the entire buffer, even for an invalid reply.
            #[allow(unsafe_code)]
            let result = unsafe {
                read_list::<c_int>(|buf, size| {
                    buf.write_bytes(0, size as usize);
                    bytes
                })
            };
            assert_eq!(result, Err(Errno::IO));
        }
    }

    #[test]
    fn a_reply_of_another_size_is_an_error() {
        assert_eq!(check_reply(136, 136), Ok(()));
        for n in [1, 135, 137] {
            assert_eq!(check_reply(n, 136), Err(Errno::IO), "{n}");
        }
        assert!(check_reply(0, 136).is_err());
        // Nothing has this pid.
        assert_eq!(
            pid_info::<libc::proc_bsdinfo>(c_int::MAX, 0).err(),
            Some(Errno::SRCH)
        );
    }

    #[test]
    fn evicted_files_are_not_downloaded_by_this_process() {
        never_materialize();
        // SAFETY: takes two integers and only reads the policy.
        #[allow(unsafe_code)]
        let policy = unsafe {
            getiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_PROCESS,
            )
        };
        assert_eq!(policy, IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    }

    #[test]
    fn mount_flags_tell_whether_ownership_is_ignored() {
        assert!(ignores_ownership(0x0020_0000));
        assert!(ignores_ownership(u32::MAX));
        assert!(!ignores_ownership(!0x0020_0000));
        // The open-descriptor check agrees with the table, whatever is mounted.
        for m in mount_table()
            .unwrap()
            .mounts
            .iter()
            .filter(|m| m.fstype == "apfs")
        {
            let access = fsutil::SEARCH | OFlags::DIRECTORY;
            if let Ok(fd) = crate::mounts::open_nofollow(&m.mount_point, access) {
                assert_eq!(
                    fsutil::ignores_ownership(&fd),
                    Ok(m.ignore_ownership),
                    "{}",
                    m.mount_point.display()
                );
            }
        }
    }

    #[test]
    fn users_include_this_one() {
        let uid = crate::system::uid();
        let all = users();
        let me = all.iter().find(|u| u.uid == uid).unwrap();
        assert!(me.home.is_absolute());
        assert!(all.iter().any(|u| u.uid == 0 && u.name == "root"));
    }

    #[test]
    fn this_executable_is_running() {
        let me = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert!(
            running_executables()
                .iter()
                .any(|p| std::fs::canonicalize(p).is_ok_and(|p| p == me))
        );
    }
}
