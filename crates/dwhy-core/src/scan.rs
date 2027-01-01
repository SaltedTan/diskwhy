//! Parallel, read-only directory walk.
//!
//! * Never follows symlinks: every entry is `lstat`ed, and a symlink is
//!   counted as a symlink (its own blocks), never descended into.
//! * Stays on the root's filesystem by default (`-x`). Mount points are
//!   recorded as skipped. A btrfs subvolume that is not mounted on its own
//!   has its own `st_dev` but is part of the same filesystem, and is
//!   entered, unless it is a snapshot or read-only (recorded as skipped,
//!   even when crossing filesystems). Virtual filesystems (proc, sysfs, ...)
//!   are never entered, even when crossing filesystems.
//! * Counts each inode with more than one link once, keyed by (dev, inode).
//! * Records directories it cannot list or whose entries it cannot stat,
//!   instead of skipping them silently. One whose entries are not on this
//!   disk (evicted from iCloud) is not opened, and recorded as well.
//!
//! The walk opens directories read-only (`O_NOFOLLOW`) and `fstatat`s each
//! entry relative to its directory with `AT_SYMLINK_NOFOLLOW`; it never
//! writes, and changes nothing beyond the atime a directory read may set.

use std::cell::OnceCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, OFlags, Stat};
use rustix::io::Errno;

use crate::fsutil::{self, RawDir, is_dataless, stat_dev};
use crate::mounts::{self, BtrfsSubvolInfo, MountTable};
pub use crate::report::{SkipReason, Totals, UnreadableReason};
use crate::tree::{self, Markers, NO_PARENT, NodeId, NodeTotals, ScanTree, TreeNode};

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Stay on each root's filesystem (default true).
    pub one_filesystem: bool,
    /// Directories at least this large (allocated, recursive) are recorded.
    pub min_dir_bytes: u64,
    /// Worker threads; 0 means one per CPU.
    pub threads: usize,
    /// Cap on non-permission errors kept with paths (all are counted).
    pub max_errors: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            one_filesystem: true,
            min_dir_bytes: 1 << 20,
            threads: 0,
            max_errors: 200,
        }
    }
}

/// Live counters, readable from another thread while a scan runs.
#[derive(Debug, Default)]
pub struct Progress {
    pub entries: AtomicU64,
    pub allocated: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct RootResult {
    pub path: PathBuf,
    pub dev: u64,
    pub totals: Totals,
    /// Allocated bytes this root's walk reached, per device (`st_dev`). An
    /// inode with several links counts in every root that reached one.
    pub per_dev: HashMap<u64, Totals>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRecord {
    pub path: PathBuf,
    pub depth: u32,
    pub totals: Totals,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableRecord {
    pub path: PathBuf,
    pub dev: u64,
    pub reason: UnreadableReason,
    pub entries_unknown: u64,
    /// Allocated bytes of the directory inode itself (already in the totals).
    pub known_bytes: u64,
    pub owner_uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRecord {
    pub path: PathBuf,
    /// Device of the filesystem the mount point sits on.
    pub parent_dev: u64,
    pub fstype: Option<String>,
    pub reason: SkipReason,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub one_filesystem: bool,
    pub min_dir_bytes: u64,
    pub roots: Vec<RootResult>,
    /// Sorted largest first.
    pub dirs: Vec<DirRecord>,
    /// Sorted by path.
    pub unreadable: Vec<UnreadableRecord>,
    /// Sorted by path.
    pub skipped_mounts: Vec<SkippedRecord>,
    /// Allocated bytes counted per device (`st_dev`).
    pub per_dev: HashMap<u64, Totals>,
    /// For each device the walk reached, the id of the mount (in the mount
    /// table the scan ran with) it was reached through. Nested btrfs
    /// subvolumes map to the mount of the subvolume holding them.
    pub dev_mounts: HashMap<u64, u32>,
    /// Ids of mounts entered at their mount point while crossing
    /// filesystems.
    pub entered_mounts: BTreeSet<u32>,
    pub errors: Vec<(PathBuf, String)>,
    pub error_count: u64,
    pub elapsed: Duration,
    /// Every directory scanned, for detectors.
    pub tree: ScanTree,
}

impl ScanResult {
    pub fn totals(&self) -> Totals {
        let mut t = Totals::default();
        for r in &self.roots {
            t += r.totals;
        }
        t
    }
}

#[derive(Debug)]
pub enum ScanError {
    Root { path: PathBuf, source: io::Error },
    ThreadPool(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::Root { path, source } => write!(f, "{}: {source}", path.display()),
            ScanError::ThreadPool(e) => write!(f, "cannot start worker threads: {e}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Makes each root absolute without following a symlink in its last
/// component, and drops roots already covered by another root. A root in a
/// btrfs snapshot or read-only subvolume below another root, or at or below
/// a same-device bind mount there, is kept: the walk of the outer root skips
/// those. On macOS, two names of one directory (`/Users/me` and
/// `/System/Volumes/Data/Users/me`) are one root, under the shorter name.
pub fn prepare_roots(paths: &[PathBuf], one_filesystem: bool) -> Result<Vec<PathBuf>, ScanError> {
    prepare_roots_with(
        paths,
        one_filesystem,
        &|| MountTable::read().ok(),
        &mounts::mount_id,
        &mounts::btrfs_subvol_info,
        &|p| lstat(p).ok().map(|m| stat_dev(&m)),
    )
}

/// [`prepare_roots`] with the mount table (read only when needed), the
/// mount id and btrfs subvolume lookups, and `lstat`'s device supplied.
fn prepare_roots_with(
    paths: &[PathBuf],
    one_filesystem: bool,
    read_mounts: &dyn Fn() -> Option<MountTable>,
    mount_id: &dyn Fn(&Path, u64) -> Option<u32>,
    subvol_info: &dyn Fn(&Path, u64) -> Option<BtrfsSubvolInfo>,
    dev_of: &dyn Fn(&Path) -> Option<u64>,
) -> Result<Vec<PathBuf>, ScanError> {
    fsutil::never_materialize();
    let mut out: Vec<(PathBuf, u64)> = Vec::new();
    for p in paths {
        let abs = absolute_nofollow(p).map_err(|source| ScanError::Root {
            path: p.clone(),
            source,
        })?;
        let md = lstat(&abs).map_err(|source| ScanError::Root {
            path: p.clone(),
            source,
        })?;
        out.push((abs, stat_dev(&md)));
    }
    Ok(drop_covered(
        out,
        one_filesystem,
        read_mounts,
        mount_id,
        subvol_info,
        dev_of,
    ))
}

/// The roots of `out` (absolute, each with its device) that no other root's
/// walk reaches, shortest first.
fn drop_covered(
    mut out: Vec<(PathBuf, u64)>,
    one_filesystem: bool,
    read_mounts: &dyn Fn() -> Option<MountTable>,
    mount_id: &dyn Fn(&Path, u64) -> Option<u32>,
    subvol_info: &dyn Fn(&Path, u64) -> Option<BtrfsSubvolInfo>,
    dev_of: &dyn Fn(&Path) -> Option<u64>,
) -> Vec<PathBuf> {
    // Shorter paths first so that ancestors are kept and descendants dropped.
    let length = |p: &Path| p.as_os_str().len();
    out.sort_by_key(|a| length(&a.0));
    let mut kept: Vec<(PathBuf, u64)> = Vec::new();
    let table: OnceCell<Option<MountTable>> = OnceCell::new();
    // macOS firmlinks give a directory two names, which the table tells.
    let two_names = cfg!(target_os = "macos") && out.len() > 1;
    if two_names && let Some(t) = table.get_or_init(read_mounts) {
        // On the data volume an ancestor always has the shorter name.
        out.sort_by_cached_key(|a| {
            let [_, on_data] = t.spellings(&a.0);
            length(&on_data)
        });
    }
    for (p, dev) in out {
        // `p` and `k` are names of the root looked at and of a kept one.
        let reached_from = |p: &Path, k: &Path, kdev: &u64| {
            if !p.starts_with(k) {
                return false;
            }
            let mounts = table.get_or_init(read_mounts).as_ref();
            // Even with crossing enabled a same-device bind is skipped.
            // Check the entire route, including a bind above the inner root.
            if let Some(t) = mounts {
                let device = |a: &Path| {
                    if a == p {
                        Some(dev)
                    } else if a == k {
                        Some(*kdev)
                    } else {
                        dev_of(a)
                    }
                };
                for a in p.ancestors().take_while(|&a| a != k) {
                    if let Some(m) = t.at(a)
                        && (one_filesystem
                            || m.is_virtual()
                            || device(a)
                                .zip(a.parent().and_then(device))
                                .is_none_or(|(d, parent)| d == parent))
                    {
                        return false;
                    }
                }
            }
            (!one_filesystem
                || *kdev == dev
                || mounts.is_some_and(|t| in_nested_subvolume(t, k, p, dev, mount_id)))
                && (*kdev == dev
                    || !in_skipped_subvolume(mounts, (k, *kdev), (p, dev), subvol_info, dev_of))
        };
        let covered = kept.iter().any(|(k, kdev)| {
            reached_from(&p, k, kdev)
                || (two_names
                    && table.get_or_init(read_mounts).as_ref().is_some_and(|t| {
                        let (p, k) = (t.spellings(&p), t.spellings(k));
                        p.iter().zip(&k).any(|(p, k)| reached_from(p, k, kdev))
                    }))
        });
        if !covered {
            kept.push((p, dev));
        }
    }
    kept.sort_by_key(|k| length(&k.0));
    kept.into_iter().map(|(p, _)| p).collect()
}

/// Whether a one-filesystem walk from `outer` reaches `inner` (below it,
/// on another device): `inner` is in a btrfs subvolume reached through the
/// btrfs mount holding `outer`, with no mount point below `outer` on the way.
fn in_nested_subvolume(
    mounts: &MountTable,
    outer: &Path,
    inner: &Path,
    inner_dev: u64,
    mount_id: &dyn Fn(&Path, u64) -> Option<u32>,
) -> bool {
    mounts.for_path(inner).is_some_and(|m| {
        m.fstype == "btrfs"
            && outer.starts_with(&m.mount_point)
            && mount_id(inner, inner_dev) == Some(m.id)
    })
}

/// Whether `inner` (on `inner_dev`, below `outer` on `outer_dev`) lies in
/// a btrfs subvolume below `outer` that a walk from `outer` skips
/// ([`SkipReason::BtrfsSnapshot`]): one whose top directory, a device
/// change on the way from `outer` that is not a mount point in `mounts`,
/// is a snapshot or read-only. `dev_of` gives each directory's device.
fn in_skipped_subvolume(
    mounts: Option<&MountTable>,
    (outer, outer_dev): (&Path, u64),
    (inner, inner_dev): (&Path, u64),
    subvol_info: &dyn Fn(&Path, u64) -> Option<BtrfsSubvolInfo>,
    dev_of: &dyn Fn(&Path) -> Option<u64>,
) -> bool {
    if inner_dev == outer_dev {
        return false;
    }
    // The ancestor just below the one being looked at, with its device.
    let mut below: Option<(&Path, u64)> = None;
    for a in inner.ancestors() {
        let dev = if a == inner {
            Some(inner_dev)
        } else if a == outer {
            Some(outer_dev)
        } else {
            dev_of(a)
        };
        if let (Some(dev), Some((top, top_dev))) = (dev, below)
            && dev != top_dev
            && mounts.is_none_or(|t| t.at(top).is_none())
            && subvol_info(top, top_dev).is_some_and(|i| i.skipped_by_walk())
        {
            return true;
        }
        if a == outer {
            break;
        }
        below = dev.map(|d| (a, d));
    }
    false
}

pub fn absolute_nofollow(p: &Path) -> io::Result<PathBuf> {
    let abs = std::path::absolute(p)?;
    match (abs.parent(), abs.file_name()) {
        (Some(parent), Some(name)) => Ok(fs::canonicalize(parent)?.join(name)),
        // "/" or a path ending in ".." — canonicalizing is safe: there is no
        // final symlink component to avoid following.
        _ => fs::canonicalize(&abs),
    }
}

const LINK_SHARDS: usize = 64;

/// No further link in a [`Link`]'s list.
const NO_MORE: u32 = u32::MAX;

/// What kind of non-directory a [`Link`] is, as counted in [`Totals`].
const KIND_FILE: u8 = 0;
const KIND_SYMLINK: u8 = 1;
const KIND_OTHER: u8 = 2;

/// An inode with more than one link. It is counted once and attributed to
/// its lexicographically smallest path, so per-directory sizes do not depend
/// on which thread reached a link first.
///
/// Kept small and free of heap allocations: a pnpm or uv store has one per
/// file. Each link seen is a (directory node, file name) pair; the first is
/// stored inline, any others in [`LinkShard::extra`]. Paths are only built
/// after the walk, and only for inodes with more than one link seen.
struct Link {
    allocated: u64,
    apparent: u64,
    /// Directory node of the first link seen.
    first_node: NodeId,
    /// That link's file name in [`LinkShard::names`]; empty for a
    /// non-directory root, whose node name is its whole path.
    first_name_start: u32,
    first_name_len: u32,
    /// Index of the latest other link seen in [`LinkShard::extra`], or
    /// [`NO_MORE`].
    more_head: u32,
    /// `st_nlink`; Linux keeps it in 32 bits.
    nlink: u32,
    kind: u8,
}

impl Link {
    /// The inode's counts, as one entry.
    fn leaf(&self) -> Totals {
        let mut t = Totals {
            allocated: self.allocated,
            apparent: self.apparent,
            ..Totals::default()
        };
        match self.kind {
            KIND_FILE => t.files = 1,
            KIND_SYMLINK => t.symlinks = 1,
            _ => t.other = 1,
        }
        t
    }
}

/// A link to an inode already in a [`LinkShard`]'s map, after the first.
struct ExtraLoc {
    node: NodeId,
    name_start: u32,
    name_len: u32,
    /// The previous one for the same inode, or [`NO_MORE`].
    next: u32,
}

/// One shard of the hardlink table.
#[derive(Default)]
struct LinkShard {
    map: HashMap<(u64, u64), Link>,
    /// File names of the links seen, back to back.
    names: Vec<u8>,
    extra: Vec<ExtraLoc>,
}

/// A hardlinked entry found while listing a directory, kept until the
/// directory has a node id.
struct PendingLink {
    key: (u64, u64),
    allocated: u64,
    apparent: u64,
    nlink: u32,
    kind: u8,
    name_start: u32,
    name_len: u32,
}

impl PendingLink {
    fn new(st: &Stat, name: (u32, u32)) -> PendingLink {
        PendingLink {
            key: (stat_dev(st), st.st_ino),
            allocated: bytes(st),
            apparent: st.st_size as u64,
            nlink: u32::try_from(nlink(st)).unwrap_or(u32::MAX),
            kind: match FileType::from_raw_mode(st.st_mode) {
                FileType::RegularFile => KIND_FILE,
                FileType::Symlink => KIND_SYMLINK,
                _ => KIND_OTHER,
            },
            name_start: name.0,
            name_len: name.1,
        }
    }
}

/// Looks up the id of the mount through which a path on a given device is
/// reached ([`mounts::mount_id`] outside tests).
type MountId<'a> = &'a (dyn Fn(&Path, u64) -> Option<u32> + Sync);

/// Looks up what btrfs reports about the subvolume at a path on a given
/// device ([`mounts::btrfs_subvol_info`] outside tests).
type SubvolInfo<'a> = &'a (dyn Fn(&Path, u64) -> Option<BtrfsSubvolInfo> + Sync);

/// What a walk does at a btrfs subvolume that is not mounted on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subvolume {
    /// A writable subvolume, not a snapshot (or one btrfs would not
    /// describe, such as a directory this user cannot open): entered.
    Enter,
    /// A snapshot or read-only subvolume: skipped as
    /// [`SkipReason::BtrfsSnapshot`].
    Skip,
}

struct Shared<'a> {
    opts: &'a ScanOptions,
    mounts: &'a MountTable,
    mount_points: HashSet<&'a Path>,
    mount_parents: HashSet<&'a Path>,
    /// Directories of the macOS data volume that another root's walk reaches
    /// through a firmlink ([`firmlinked_twice`]).
    firmlinked: HashSet<PathBuf>,
    mount_id: MountId<'a>,
    subvol_info: SubvolInfo<'a>,
    /// Devices found to be reached through a given btrfs mount: nested
    /// subvolumes, and what the walk does at each.
    on_mount: Mutex<HashMap<(u64, u32), Subvolume>>,
    dev_mounts: Mutex<HashMap<u64, u32>>,
    entered_mounts: Mutex<BTreeSet<u32>>,
    /// The tree's nodes and their name arena.
    nodes: Mutex<(Vec<TreeNode>, Vec<u8>)>,
    links: Vec<Mutex<LinkShard>>,
    unreadable: Mutex<Vec<UnreadableRecord>>,
    skipped: Mutex<Vec<SkippedRecord>>,
    per_dev: Mutex<HashMap<u64, Totals>>,
    errors: Mutex<Vec<(PathBuf, String)>>,
    error_count: AtomicU64,
    progress: &'a Progress,
}

impl<'a> Shared<'a> {
    fn new(
        opts: &'a ScanOptions,
        mounts: &'a MountTable,
        progress: &'a Progress,
        mount_id: MountId<'a>,
        subvol_info: SubvolInfo<'a>,
    ) -> Self {
        Shared {
            opts,
            mounts,
            mount_points: mounts
                .mounts
                .iter()
                .map(|m| m.mount_point.as_path())
                .collect(),
            mount_parents: mounts
                .mounts
                .iter()
                .filter_map(|m| m.mount_point.parent())
                .collect(),
            firmlinked: HashSet::new(),
            mount_id,
            subvol_info,
            on_mount: Mutex::default(),
            dev_mounts: Mutex::default(),
            entered_mounts: Mutex::default(),
            nodes: Mutex::default(),
            links: (0..LINK_SHARDS).map(|_| Mutex::default()).collect(),
            unreadable: Mutex::default(),
            skipped: Mutex::default(),
            per_dev: Mutex::default(),
            errors: Mutex::default(),
            error_count: AtomicU64::new(0),
            progress,
        }
    }

    /// Adds `node`, named `name`, and returns its id.
    fn push_node(&self, mut node: TreeNode, name: &[u8]) -> NodeId {
        let mut guard = self.nodes.lock().unwrap();
        let (nodes, names) = &mut *guard;
        let id = NodeId::try_from(nodes.len())
            .ok()
            .filter(|&id| id != NO_PARENT)
            .expect("more than 4 billion directories");
        (node.name_start, node.name_len) = tree::push_name(names, name);
        nodes.push(node);
        id
    }

    /// Records a link to a hardlinked inode: the entry `name` in directory
    /// `node` (for a non-directory root, the root node and an empty name).
    fn add_link(&self, l: &PendingLink, node: NodeId, name: &[u8]) {
        let key = l.key;
        let shard = ((key.1 ^ key.0.rotate_left(17)) as usize) % LINK_SHARDS;
        let mut guard = self.links[shard].lock().unwrap();
        let LinkShard { map, names, extra } = &mut *guard;
        let (name_start, name_len) = tree::push_name(names, name);
        match map.entry(key) {
            Entry::Vacant(v) => {
                v.insert(Link {
                    allocated: l.allocated,
                    apparent: l.apparent,
                    first_node: node,
                    first_name_start: name_start,
                    first_name_len: name_len,
                    more_head: NO_MORE,
                    nlink: l.nlink,
                    kind: l.kind,
                });
            }
            Entry::Occupied(mut o) => {
                let link = o.get_mut();
                let idx = u32::try_from(extra.len())
                    .ok()
                    .filter(|&i| i != NO_MORE)
                    .expect("more than 4 billion hardlinks in one shard");
                extra.push(ExtraLoc {
                    node,
                    name_start,
                    name_len,
                    next: link.more_head,
                });
                link.more_head = idx;
            }
        }
    }

    fn error(&self, path: &Path, e: &io::Error) {
        let n = self.error_count.fetch_add(1, Ordering::Relaxed);
        if (n as usize) < self.opts.max_errors {
            self.errors
                .lock()
                .unwrap()
                .push((path.to_path_buf(), e.to_string()));
        }
    }

    fn add_dev(&self, dev: u64, t: Totals) {
        *self.per_dev.lock().unwrap().entry(dev).or_default() += t;
    }

    fn skip(&self, path: PathBuf, parent_dev: u64, reason: SkipReason) {
        let mount = match reason {
            // Not a mount point: it is on the btrfs mount holding it.
            SkipReason::BtrfsSnapshot => self.mounts.for_path(&path),
            _ => self.mounts.at(&path),
        };
        let fstype = mount.map(|m| m.fstype.clone());
        self.skipped.lock().unwrap().push(SkippedRecord {
            path,
            parent_dev,
            fstype,
            reason,
        });
    }

    /// Records the mount through which the walk reached device `dev` at
    /// `path` (a root, or an entry entered on a new device).
    fn note_dev(&self, path: &Path, dev: u64) {
        let mut map = self.dev_mounts.lock().unwrap();
        if let Entry::Vacant(v) = map.entry(dev)
            && let Some(m) = self.mounts.for_path(path)
        {
            v.insert(m.id);
        }
    }

    /// Records that the walk entered `path` (on device `dev`, not its
    /// parent's), which [`Self::crosses_boundary`] let it enter.
    fn note_entered(&self, path: &Path, dev: u64) {
        if self.mount_points.contains(path)
            && let Some(m) = self.mounts.at(path)
        {
            self.entered_mounts.lock().unwrap().insert(m.id);
        }
        self.note_dev(path, dev);
    }

    /// Whether `path` (on `dev`) is a btrfs subvolume that is not mounted
    /// on its own (it is reached through the btrfs mount holding it), and
    /// if so, whether the walk enters it. Each subvolume is looked up once
    /// per mount it is reached through.
    fn nested_subvolume(&self, path: &Path, dev: u64) -> Option<Subvolume> {
        if self.mount_points.contains(path) {
            return None;
        }
        let m = self.mounts.for_path(path).filter(|m| m.fstype == "btrfs")?;
        if let Some(&s) = self.on_mount.lock().unwrap().get(&(dev, m.id)) {
            return Some(s);
        }
        if (self.mount_id)(path, dev) != Some(m.id) {
            return None;
        }
        let s = if (self.subvol_info)(path, dev).is_some_and(|i| i.skipped_by_walk()) {
            Subvolume::Skip
        } else {
            Subvolume::Enter
        };
        self.on_mount.lock().unwrap().insert((dev, m.id), s);
        Some(s)
    }

    /// Decides whether to descend into `path` (on `dev`), found inside a
    /// directory on `parent_dev`.
    fn crosses_boundary(&self, path: &Path, dev: u64, parent_dev: u64) -> Option<SkipReason> {
        if self.firmlinked.contains(path) {
            return Some(SkipReason::BindMount);
        }
        let other_dev = dev != parent_dev;
        // A bind mount of the same filesystem keeps st_dev; the mount table still knows it.
        let is_mount_point = other_dev || self.mount_points.contains(path);
        if !is_mount_point {
            return None;
        }
        // A btrfs subvolume has its own st_dev but is the same filesystem.
        // Anything else on another device that the mount table does not
        // list (mounted after it was read) still counts as a boundary.
        // Snapshots and read-only subvolumes are left out, crossing
        // filesystems or not: their extents are shared with what the walk
        // counts elsewhere, and nothing in them can be removed.
        if other_dev && let Some(s) = self.nested_subvolume(path, dev) {
            return match s {
                Subvolume::Enter => None,
                Subvolume::Skip => Some(SkipReason::BtrfsSnapshot),
            };
        }
        let is_virtual = self
            .mounts
            .at(path)
            .map(|m| m.is_virtual())
            .unwrap_or(false);
        if is_virtual {
            Some(SkipReason::Virtual)
        } else if !other_dev {
            // Its contents are reachable at the original location; entering
            // would count them twice.
            Some(SkipReason::BindMount)
        } else if self.opts.one_filesystem {
            Some(SkipReason::OtherFilesystem)
        } else {
            None
        }
    }
}

fn is_perm(e: Errno) -> bool {
    e == Errno::ACCESS || e == Errno::PERM
}

fn bytes(st: &Stat) -> u64 {
    (st.st_blocks as u64).saturating_mul(512)
}

/// mtime in seconds; `st_mtime` is narrower than i64 on 32-bit targets.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn mtime(st: &Stat) -> i64 {
    st.st_mtime as i64
}

/// Link count; `st_nlink` is narrower than u64 on some targets.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn nlink(st: &Stat) -> u64 {
    st.st_nlink as u64
}

#[cfg(target_os = "linux")]
fn lstat(path: &Path) -> io::Result<Stat> {
    let fd = mounts::open_nofollow(path, OFlags::PATH)?;
    Ok(rustix::fs::fstat(fd)?)
}

#[cfg(target_os = "macos")]
fn lstat(path: &Path) -> io::Result<Stat> {
    Ok(crate::plan::stat_nofollow(path)?)
}

/// Counts for one non-directory entry.
fn leaf_totals(st: &Stat) -> Totals {
    let mut t = Totals {
        allocated: bytes(st),
        apparent: st.st_size as u64,
        ..Totals::default()
    };
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => t.files = 1,
        FileType::Symlink => t.symlinks = 1,
        _ => t.other = 1,
    }
    t
}

/// The directories of the macOS data volume behind firmlinks that the walk
/// of one of `roots` goes through. A walk of the data volume by its own name
/// leaves them out, as it would a bind mount: with the roots `/` and
/// `/System/Volumes/Data`, `/Users` is counted once.
fn firmlinked_twice(roots: &[PathBuf], mounts: &MountTable) -> HashSet<PathBuf> {
    if roots.len() < 2 {
        return HashSet::new();
    }
    mounts
        .firmlinks
        .iter()
        .filter(|link| roots.iter().any(|r| link.starts_with(r)))
        .map(|link| {
            let [_, on_data] = mounts.spellings(link);
            on_data
        })
        .collect()
}

/// Scans `roots` (already prepared with [`prepare_roots`]).
pub fn scan(
    roots: &[PathBuf],
    opts: &ScanOptions,
    mounts: &MountTable,
    progress: &Progress,
) -> Result<ScanResult, ScanError> {
    let start = Instant::now();
    fsutil::never_materialize();
    let mut shared = Shared::new(
        opts,
        mounts,
        progress,
        &mounts::mount_id,
        &mounts::btrfs_subvol_info,
    );
    shared.firmlinked = firmlinked_twice(roots, mounts);

    let mut builder = rayon::ThreadPoolBuilder::new()
        .stack_size(16 << 20)
        .thread_name(|i| format!("dwhy-scan-{i}"));
    if opts.threads > 0 {
        builder = builder.num_threads(opts.threads);
    }
    let pool = builder
        .build()
        .map_err(|e| ScanError::ThreadPool(e.to_string()))?;

    let mut root_nodes = Vec::new();
    for root in roots {
        let st = lstat(root).map_err(|source| ScanError::Root {
            path: root.clone(),
            source,
        })?;
        shared.note_dev(root, stat_dev(&st));
        let id = if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            pool.install(|| walk_dir(&shared, root.clone(), &st, 0, NO_PARENT))
        } else {
            let linked = st.st_nlink > 1;
            let own = if linked {
                Totals::default()
            } else {
                leaf_totals(&st)
            };
            shared.add_dev(stat_dev(&st), own);
            let id = shared.push_node(
                TreeNode {
                    parent: NO_PARENT,
                    depth: 0,
                    is_dir: false,
                    name_start: 0,
                    name_len: 0,
                    direct_allocated: own.allocated,
                    direct_apparent: own.apparent,
                    has_direct_files: false,
                    total: NodeTotals::from_totals(&own),
                    markers: Markers::empty(),
                    newest_mtime: mtime(&st),
                    shared: 0,
                    dev: stat_dev(&st),
                    ino: st.st_ino,
                },
                root.as_os_str().as_bytes(),
            );
            if linked {
                // The node's name is the whole path: the link has no file
                // name of its own.
                shared.add_link(&PendingLink::new(&st, (0, 0)), id, b"");
            }
            id
        };
        let reached = std::mem::take(&mut *shared.per_dev.lock().unwrap());
        root_nodes.push((root.clone(), stat_dev(&st), id, reached));
    }

    let (mut nodes, names) = shared.nodes.into_inner().unwrap();
    let mut per_dev: HashMap<u64, Totals> = HashMap::new();
    for (_, _, _, reached) in &root_nodes {
        for (d, t) in reached {
            *per_dev.entry(*d).or_default() += *t;
        }
    }
    // Per-node change in `shared`: a linked inode is shared by its attributed
    // node and every ancestor strictly below the lowest common ancestor of
    // all its links, or every ancestor when some link was not scanned.
    let mut shared_delta = vec![0i64; nodes.len()];
    // Scratch space reused across links.
    let mut best = PathBuf::new();
    let mut candidate = PathBuf::new();
    let mut chain: Vec<NodeId> = Vec::new();
    let mut in_roots: Vec<NodeId> = Vec::new();
    // One shard at a time, each freed once it is done.
    for shard in shared.links {
        let LinkShard {
            map,
            names: link_names,
            extra,
        } = shard.into_inner().unwrap();
        let link_name =
            |start: u32, len: u32| &link_names[start as usize..start as usize + len as usize];
        for ((dev, _), l) in map {
            let mut seen = 1u64;
            let mut winner = l.first_node;
            in_roots.clear();
            in_roots.push(root_of(&nodes, l.first_node));
            let mut lca = Some(l.first_node);
            if l.more_head != NO_MORE {
                tree::fill_path(
                    &nodes,
                    &names,
                    l.first_node,
                    link_name(l.first_name_start, l.first_name_len),
                    &mut best,
                    &mut chain,
                );
                let mut i = l.more_head;
                while i != NO_MORE {
                    let e = &extra[i as usize];
                    seen += 1;
                    in_roots.push(root_of(&nodes, e.node));
                    lca = lca.and_then(|a| common_ancestor(&nodes, a, e.node));
                    tree::fill_path(
                        &nodes,
                        &names,
                        e.node,
                        link_name(e.name_start, e.name_len),
                        &mut candidate,
                        &mut chain,
                    );
                    if candidate < best {
                        std::mem::swap(&mut best, &mut candidate);
                        winner = e.node;
                    }
                    i = e.next;
                }
            }
            let leaf = l.leaf();
            let mut t = leaf;
            t.hardlinks_deduped = seen - 1;
            t.hardlink_bytes_deduped = (seen - 1) * leaf.allocated;
            let w = &mut nodes[winner as usize];
            w.total.add(&NodeTotals::from_totals(&t));
            w.direct_allocated += leaf.allocated;
            w.direct_apparent += leaf.apparent;
            *per_dev.entry(dev).or_default() += t;
            in_roots.sort_unstable();
            in_roots.dedup();
            for &r in &in_roots {
                if let Some((_, _, _, reached)) = root_nodes.iter_mut().find(|x| x.2 == r) {
                    *reached.entry(dev).or_default() += leaf;
                }
            }
            let b = leaf.allocated as i64;
            shared_delta[winner as usize] += b;
            if seen >= u64::from(l.nlink)
                && let Some(lca) = lca
            {
                shared_delta[lca as usize] -= b;
            }
        }
    }
    drop((best, candidate, chain, in_roots));

    // Each node's `total` holds its own entries so far. Sum them exactly
    // per root (node counts saturate), then into subtree totals: children
    // always come after their parent.
    let mut root_totals = vec![Totals::default(); root_nodes.len()];
    {
        let mut root_index = vec![0u32; nodes.len()];
        for i in 0..nodes.len() {
            let p = nodes[i].parent;
            root_index[i] = if p == NO_PARENT {
                root_nodes
                    .iter()
                    .position(|r| r.2 as usize == i)
                    .unwrap_or(0) as u32
            } else {
                root_index[p as usize]
            };
            root_totals[root_index[i] as usize] += nodes[i].total.totals();
        }
    }
    for i in (0..nodes.len()).rev() {
        nodes[i].shared = shared_delta[i] as u64;
        let p = nodes[i].parent;
        if p != NO_PARENT {
            let (t, m) = (nodes[i].total, nodes[i].newest_mtime);
            shared_delta[p as usize] += shared_delta[i];
            let parent = &mut nodes[p as usize];
            parent.total.add(&t);
            parent.newest_mtime = parent.newest_mtime.max(m);
        }
    }
    drop(shared_delta);
    let tree = ScanTree::new(nodes, names, root_nodes.iter().map(|r| r.2).collect());

    let mut dirs: Vec<DirRecord> = tree
        .ids()
        .filter(|&i| {
            let n = tree.node(i);
            n.is_dir && n.total.allocated >= opts.min_dir_bytes
        })
        .map(|i| DirRecord {
            path: tree.path(i),
            depth: tree.node(i).depth,
            totals: tree.node(i).total.totals(),
        })
        .collect();
    dirs.sort_by(|a, b| {
        b.totals
            .allocated
            .cmp(&a.totals.allocated)
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut unreadable = shared.unreadable.into_inner().unwrap();
    unreadable.sort_by(|a, b| a.path.cmp(&b.path));
    let mut skipped_mounts = shared.skipped.into_inner().unwrap();
    skipped_mounts.sort_by(|a, b| a.path.cmp(&b.path));
    let mut errors = shared.errors.into_inner().unwrap();
    errors.sort();
    let dev_mounts = shared.dev_mounts.into_inner().unwrap();
    let entered_mounts = shared.entered_mounts.into_inner().unwrap();

    Ok(ScanResult {
        one_filesystem: opts.one_filesystem,
        min_dir_bytes: opts.min_dir_bytes,
        roots: root_nodes
            .into_iter()
            .zip(root_totals)
            .map(|((path, dev, _, reached), totals)| RootResult {
                path,
                dev,
                totals,
                per_dev: reached,
            })
            .collect(),
        dirs,
        unreadable,
        skipped_mounts,
        per_dev,
        dev_mounts,
        entered_mounts,
        errors,
        error_count: shared.error_count.into_inner(),
        elapsed: start.elapsed(),
        tree,
    })
}

/// The root `n` lies under.
fn root_of(nodes: &[TreeNode], mut n: NodeId) -> NodeId {
    while nodes[n as usize].parent != NO_PARENT {
        n = nodes[n as usize].parent;
    }
    n
}

/// The lowest node that is `a` or an ancestor of it and `b` or an ancestor of
/// it; `None` when they lie under different roots.
fn common_ancestor(nodes: &[TreeNode], mut a: NodeId, mut b: NodeId) -> Option<NodeId> {
    while nodes[a as usize].depth > nodes[b as usize].depth {
        a = nodes[a as usize].parent;
    }
    while nodes[b as usize].depth > nodes[a as usize].depth {
        b = nodes[b as usize].parent;
    }
    while a != b {
        a = nodes[a as usize].parent;
        b = nodes[b as usize].parent;
        if a == NO_PARENT || b == NO_PARENT {
            return None;
        }
    }
    Some(a)
}

/// The worker must list the same directory the parent measured.
fn open_dir(path: &Path, expected: &Stat) -> Result<OwnedFd, Errno> {
    let fd = mounts::open_nofollow(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let actual = rustix::fs::fstat(&fd)?;
    if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino) {
        return Err(Errno::STALE);
    }
    Ok(fd)
}

thread_local! {
    static DIRENT_BUFFER: std::cell::RefCell<Vec<MaybeUninit<u8>>> =
        std::cell::RefCell::new(vec![MaybeUninit::uninit(); 32 << 10]);
}

/// Walks one directory and, in parallel, its subdirectories. Returns its node id.
fn walk_dir(sh: &Shared<'_>, path: PathBuf, st: &Stat, depth: u32, parent: u32) -> u32 {
    let dev = stat_dev(st);
    let directory_allocated = bytes(st);
    // Like GNU du (coreutils >= 9.2), a directory's st_size is not counted as
    // apparent size: it is filesystem-specific bookkeeping, not data.
    let mut own = Totals {
        allocated: directory_allocated,
        dirs: 1,
        ..Totals::default()
    };
    let mut markers = Markers::empty();
    let mut newest_mtime = mtime(st);
    // Files bind-mounted from another filesystem (only when crossing).
    let mut foreign = Totals::default();
    let mut subdirs: Vec<(PathBuf, Stat)> = Vec::new();
    // Hardlinked entries, and their names back to back.
    let mut linked: Vec<PendingLink> = Vec::new();
    let mut linked_names: Vec<u8> = Vec::new();
    let unreadable = |reason| UnreadableRecord {
        path: path.clone(),
        dev,
        reason,
        entries_unknown: 0,
        known_bytes: directory_allocated,
        owner_uid: st.st_uid,
    };
    // Listing an evicted iCloud directory would download it. None of it is on
    // this disk, but it is not empty either.
    match (!is_dataless(st)).then(|| open_dir(&path, st)) {
        None => {
            let record = unreadable(UnreadableReason::Dataless);
            sh.unreadable.lock().unwrap().push(record);
        }
        Some(Err(e)) => {
            if is_perm(e) {
                let record = unreadable(UnreadableReason::PermissionDenied);
                sh.unreadable.lock().unwrap().push(record);
            } else if e != Errno::NOENT {
                sh.error(&path, &e.into());
            }
        }
        Some(Ok(fd)) => {
            let mut denied = 0u64;
            let mut seen = 0u64;
            // Avoid constructing a path for every ordinary file in the scan.
            let has_mounts = sh.mount_parents.contains(path.as_path());
            // One getdents buffer per worker thread. It is only borrowed
            // while this loop runs, which makes no rayon calls, so a nested
            // walk_dir on the same thread never sees it borrowed.
            DIRENT_BUFFER.with_borrow_mut(|buf| {
                let mut dir = RawDir::new(&fd, buf);
                while let Some(ent) = dir.next() {
                    let ent = match ent {
                        Ok(e) => e,
                        Err(e) => {
                            sh.error(&path, &e.into());
                            break;
                        }
                    };
                    let fname = ent.file_name();
                    let nb = fname.to_bytes();
                    if nb == b"." || nb == b".." {
                        continue;
                    }
                    seen += 1;
                    let cst = match rustix::fs::statat(&fd, fname, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(m) => m,
                        Err(e) if is_perm(e) => {
                            denied += 1;
                            continue;
                        }
                        // Removed between readdir and stat.
                        Err(Errno::NOENT) => continue,
                        Err(e) => {
                            sh.error(&path.join(OsStr::from_bytes(nb)), &e.into());
                            continue;
                        }
                    };
                    let child_dev = stat_dev(&cst);
                    let ft = FileType::from_raw_mode(cst.st_mode);
                    if has_mounts && child_dev == dev && ft != FileType::Directory {
                        let child = path.join(OsStr::from_bytes(nb));
                        if let Some(reason) = sh.crosses_boundary(&child, child_dev, dev) {
                            sh.skip(child, dev, reason);
                            continue;
                        }
                    }
                    markers.insert(Markers::for_entry(
                        nb,
                        ft == FileType::RegularFile,
                        ft == FileType::Directory,
                    ));
                    if ft != FileType::Directory {
                        newest_mtime = newest_mtime.max(mtime(&cst));
                    }
                    if ft == FileType::Directory {
                        let child = path.join(OsStr::from_bytes(nb));
                        if let Some(reason) = sh.crosses_boundary(&child, child_dev, dev) {
                            sh.skip(child, dev, reason);
                        } else {
                            if child_dev != dev {
                                sh.note_entered(&child, child_dev);
                            }
                            subdirs.push((child, cst));
                        }
                    } else if child_dev != dev {
                        // A file bind-mounted from another filesystem.
                        let child = path.join(OsStr::from_bytes(nb));
                        if let Some(reason) = sh.crosses_boundary(&child, child_dev, dev) {
                            sh.skip(child, dev, reason);
                        } else {
                            sh.note_entered(&child, child_dev);
                            let t = leaf_totals(&cst);
                            sh.add_dev(child_dev, t);
                            foreign += t;
                        }
                    } else if cst.st_nlink > 1 {
                        let name = tree::push_name(&mut linked_names, nb);
                        linked.push(PendingLink::new(&cst, name));
                    } else {
                        own += leaf_totals(&cst);
                    }
                }
            });
            if denied > 0 {
                sh.unreadable.lock().unwrap().push(UnreadableRecord {
                    path: path.clone(),
                    dev,
                    reason: UnreadableReason::EntriesDenied,
                    entries_unknown: denied,
                    known_bytes: 0,
                    owner_uid: st.st_uid,
                });
            }
            sh.progress.entries.fetch_add(seen, Ordering::Relaxed);
        }
    }
    sh.add_dev(dev, own);
    own += foreign;
    let has_direct_files = own.files > 0 || own.symlinks > 0 || own.other > 0 || !linked.is_empty();
    sh.progress
        .allocated
        .fetch_add(own.allocated, Ordering::Relaxed);

    // A root's name is its whole path; anything else, its last component.
    let name = match parent {
        NO_PARENT => path.as_os_str(),
        _ => path.file_name().unwrap_or(path.as_os_str()),
    };
    let id = sh.push_node(
        TreeNode {
            parent,
            depth,
            is_dir: true,
            name_start: 0,
            name_len: 0,
            direct_allocated: own.allocated - directory_allocated,
            direct_apparent: own.apparent,
            has_direct_files,
            total: NodeTotals::from_totals(&own),
            markers,
            newest_mtime,
            shared: 0,
            dev,
            ino: st.st_ino,
        },
        name.as_bytes(),
    );
    for l in &linked {
        let start = l.name_start as usize;
        sh.add_link(l, id, &linked_names[start..start + l.name_len as usize]);
    }
    drop((linked, linked_names, path));
    subdirs.into_par_iter().for_each(|(p, m)| {
        walk_dir(sh, p, &m, depth + 1, id);
    });
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::AtomicUsize;

    /// A btrfs filesystem at /mnt/b with a subvolume also mounted on its own
    /// at /mnt/b/mounted, the same filesystem mounted again at /mnt/c, and
    /// an ext4 filesystem at /mnt/e.
    const TABLE: &str = "\
1 0 0:27 / /mnt/b rw - btrfs /dev/b rw,subvol=/
2 1 0:27 /mounted /mnt/b/mounted rw - btrfs /dev/b rw,subvol=/mounted
4 0 0:27 / /mnt/c rw - btrfs /dev/b rw,subvol=/
3 0 259:7 / /mnt/e rw - ext4 /dev/e rw
";

    /// What `statx` reports as the mount id: a subvolume that is not
    /// mounted on its own (devices 31 to 35) is reached through the mount
    /// holding it; device 40 was mounted at /mnt/b/other after the table was
    /// read, so its mount id is new; 50 is on the ext4 mount.
    fn mount_id(p: &Path, dev: u64) -> Option<u32> {
        match dev {
            31..=35 if p.starts_with("/mnt/b/mounted") => Some(2),
            31..=35 if p.starts_with("/mnt/c") => Some(4),
            31..=35 => Some(1),
            40 => Some(9),
            50 => Some(3),
            _ => None,
        }
    }

    /// What `BTRFS_IOC_GET_SUBVOL_INFO` reports, by device: 31 and 32 are
    /// writable subvolumes, 33 a snapshot, 34 read-only, and 35 one this
    /// user cannot open. Nothing else is on btrfs.
    fn subvol_info(_: &Path, dev: u64) -> Option<BtrfsSubvolInfo> {
        let info = |flags, parent_uuid| Some(BtrfsSubvolInfo { flags, parent_uuid });
        match dev {
            27 | 28 | 31 | 32 => info(0, [0; 16]),
            33 => info(0, [9; 16]),
            34 => info(BtrfsSubvolInfo::ROOT_SUBVOL_RDONLY, [0; 16]),
            _ => None,
        }
    }

    fn shared<'a>(
        opts: &'a ScanOptions,
        mounts: &'a MountTable,
        progress: &'a Progress,
    ) -> Shared<'a> {
        Shared::new(opts, mounts, progress, &mount_id, &subvol_info)
    }

    fn check(one_filesystem: bool, path: &str, dev: u64, parent_dev: u64) -> Option<SkipReason> {
        let opts = ScanOptions {
            one_filesystem,
            ..ScanOptions::default()
        };
        let mounts = MountTable::parse(TABLE);
        let progress = Progress::default();
        shared(&opts, &mounts, &progress).crosses_boundary(Path::new(path), dev, parent_dev)
    }

    #[test]
    fn explicit_roots_at_or_below_a_same_device_bind_are_kept() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let bind = root.join("shared");
        let child = bind.join("project");
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("data"), b"payload").unwrap();
        let dev = fs::metadata(&root).unwrap().dev();
        let table = MountTable::parse(&format!(
            "2 1 {}:{} /elsewhere {} rw - ext4 /dev/fake rw\n",
            crate::fsutil::dev_major(dev),
            crate::fsutil::dev_minor(dev),
            bind.display()
        ));
        for one_filesystem in [true, false] {
            for inner in [&bind, &child] {
                let paths = prepare_roots_with(
                    &[inner.clone(), root.clone(), child.clone()],
                    one_filesystem,
                    &|| Some(table.clone()),
                    &mount_id,
                    &subvol_info,
                    &|_| Some(dev),
                )
                .unwrap();
                assert_eq!(paths, [root.clone(), inner.clone()]);
                let opts = ScanOptions {
                    one_filesystem,
                    threads: 2,
                    ..Default::default()
                };
                let res = scan(&paths, &opts, &table, &Progress::default()).unwrap();
                assert_eq!(res.skipped_mounts[0].path, bind);
                assert_eq!(res.roots[0].totals.files, 0);
                assert_eq!(res.roots[1].totals.apparent, 7);
            }
        }
    }

    #[test]
    fn cross_filesystems_covers_an_explicit_root_on_another_device() {
        let roots = vec![("/mnt/b".into(), 28), ("/mnt/b/mounted".into(), 32)];
        let kept = |one_filesystem| {
            drop_covered(
                roots.clone(),
                one_filesystem,
                &|| Some(MountTable::parse(TABLE)),
                &mount_id,
                &subvol_info,
                &|_| None,
            )
        };
        assert_eq!(kept(false), [PathBuf::from("/mnt/b")]);
        assert_eq!(
            kept(true),
            [PathBuf::from("/mnt/b"), "/mnt/b/mounted".into()]
        );
    }

    #[test]
    fn queued_walk_rejects_a_swapped_ancestor_and_a_replacement_directory() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        let parent = root.join("parent");
        let child = parent.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("file"), b"data").unwrap();
        let recorded = lstat(&child).unwrap();
        let moved = root.join("moved");
        fs::rename(&parent, &moved).unwrap();
        // The link still reaches the original inode, so checking only its
        // identity would let a symlink ancestor through.
        std::os::unix::fs::symlink(&moved, &parent).unwrap();
        let check = || {
            let opts = ScanOptions::default();
            let table = MountTable::default();
            let progress = Progress::default();
            let sh = shared(&opts, &table, &progress);
            walk_dir(&sh, child.clone(), &recorded, 0, NO_PARENT);
            assert_eq!(sh.error_count.load(Ordering::Relaxed), 1);
            assert_eq!(progress.entries.load(Ordering::Relaxed), 0);
        };
        check();
        fs::remove_file(&parent).unwrap();
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("different"), b"other").unwrap();
        check();
    }

    #[test]
    fn nested_btrfs_subvolume_is_entered_on_one_filesystem() {
        assert_eq!(check(true, "/mnt/b/sub", 31, 28), None);
        assert_eq!(check(true, "/mnt/c/sub", 31, 28), None);
        assert_eq!(check(false, "/mnt/b/sub", 31, 28), None);
    }

    #[test]
    fn nested_btrfs_snapshots_and_read_only_subvolumes_are_skipped() {
        for one_filesystem in [true, false] {
            assert_eq!(
                check(one_filesystem, "/mnt/b/.snapshots/1/snapshot", 33, 28),
                Some(SkipReason::BtrfsSnapshot)
            );
            assert_eq!(
                check(one_filesystem, "/mnt/b/ro", 34, 28),
                Some(SkipReason::BtrfsSnapshot)
            );
            // Nested in a writable subvolume, and reached through another mount.
            assert_eq!(
                check(one_filesystem, "/mnt/b/sub/snap", 33, 31),
                Some(SkipReason::BtrfsSnapshot)
            );
            assert_eq!(
                check(one_filesystem, "/mnt/c/snap", 33, 28),
                Some(SkipReason::BtrfsSnapshot)
            );
        }
    }

    #[test]
    fn nested_subvolume_btrfs_cannot_describe_is_entered() {
        // As for a root-only directory: entering records it as unreadable
        // instead of calling it a snapshot.
        assert_eq!(check(true, "/mnt/b/private", 35, 28), None);
    }

    #[test]
    fn a_skipped_snapshot_records_the_btrfs_mount_holding_it() {
        let opts = ScanOptions::default();
        let mounts = MountTable::parse(TABLE);
        let progress = Progress::default();
        let sh = shared(&opts, &mounts, &progress);
        let path = Path::new("/mnt/b/snap");
        let reason = sh.crosses_boundary(path, 33, 28).unwrap();
        sh.skip(path.to_path_buf(), 28, reason);
        // Something mounted since the table was read is not on /mnt/b's fs.
        let other = Path::new("/mnt/b/other");
        let reason = sh.crosses_boundary(other, 40, 28).unwrap();
        sh.skip(other.to_path_buf(), 28, reason);
        let skipped = sh.skipped.into_inner().unwrap();
        assert_eq!(
            skipped,
            [
                SkippedRecord {
                    path: path.into(),
                    parent_dev: 28,
                    fstype: Some("btrfs".into()),
                    reason: SkipReason::BtrfsSnapshot,
                },
                SkippedRecord {
                    path: other.into(),
                    parent_dev: 28,
                    fstype: None,
                    reason: SkipReason::OtherFilesystem,
                },
            ]
        );
    }

    #[test]
    fn mounted_btrfs_subvolume_is_a_boundary() {
        assert_eq!(
            check(true, "/mnt/b/mounted", 32, 28),
            Some(SkipReason::OtherFilesystem)
        );
        assert_eq!(check(false, "/mnt/b/mounted", 32, 28), None);
    }

    #[test]
    fn filesystem_mounted_since_the_table_was_read_is_a_boundary() {
        assert_eq!(
            check(true, "/mnt/b/other", 40, 28),
            Some(SkipReason::OtherFilesystem)
        );
        // Unknown mount id: fail safe.
        assert_eq!(
            check(true, "/mnt/b/gone", 99, 28),
            Some(SkipReason::OtherFilesystem)
        );
    }

    #[test]
    fn unlisted_device_change_off_btrfs_is_a_boundary() {
        assert_eq!(
            check(true, "/mnt/e/x", 50, 51),
            Some(SkipReason::OtherFilesystem)
        );
    }

    #[test]
    fn mount_ids_are_looked_up_once_per_device_and_mount() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static INFO_CALLS: AtomicUsize = AtomicUsize::new(0);
        let counting = |p: &Path, dev: u64| {
            CALLS.fetch_add(1, Ordering::Relaxed);
            mount_id(p, dev)
        };
        let counting_info = |p: &Path, dev: u64| {
            INFO_CALLS.fetch_add(1, Ordering::Relaxed);
            subvol_info(p, dev)
        };
        let opts = ScanOptions::default();
        let mounts = MountTable::parse(TABLE);
        let progress = Progress::default();
        let sh = Shared::new(&opts, &mounts, &progress, &counting, &counting_info);
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/b/a"), 31, 28), None);
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/b/a/b"), 32, 31), None);
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/b/c"), 31, 28), None);
        // The same subvolume reached through the other mount.
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/c/a"), 31, 28), None);
        let snap = Some(SkipReason::BtrfsSnapshot);
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/b/s"), 33, 28), snap);
        assert_eq!(sh.crosses_boundary(Path::new("/mnt/b/s2"), 33, 28), snap);
        // Not on btrfs, or not reached through the mount: never asked.
        sh.crosses_boundary(Path::new("/mnt/e/x"), 50, 51);
        sh.crosses_boundary(Path::new("/mnt/b/other"), 40, 28);
        assert_eq!(
            CALLS.load(Ordering::Relaxed),
            5,
            "31, 32 and 33 on 1, 31 on 4, 40"
        );
        assert_eq!(
            INFO_CALLS.load(Ordering::Relaxed),
            4,
            "31, 32, 33 on 1, 31 on 4"
        );
    }

    #[test]
    fn nested_root_is_covered_only_inside_an_unmounted_subvolume() {
        let t = MountTable::parse(TABLE);
        let covered = |outer: &str, inner: &str, dev: u64| {
            in_nested_subvolume(&t, Path::new(outer), Path::new(inner), dev, &mount_id)
        };
        assert!(covered("/mnt/b", "/mnt/b/sub/x", 31));
        assert!(covered("/mnt/b/sub", "/mnt/b/sub/deeper/x", 32));
        // The walk of /mnt/b stops at the mount point /mnt/b/mounted.
        assert!(!covered("/mnt/b", "/mnt/b/mounted", 32));
        assert!(!covered("/mnt/b", "/mnt/b/mounted/x", 32));
        assert!(!covered("/mnt/b", "/mnt/b/other", 40));
        assert!(!covered("/mnt/e", "/mnt/e/x", 50));
    }

    // Devices of directories between the roots: /mnt/b/snap is a
    // snapshot (33), /mnt/b/sub a writable subvolume (31) holding a
    // read-only one at /mnt/b/sub/ro (34), and /mnt/b/snap/sub a
    // writable subvolume (32) inside the snapshot.
    fn dev_of(p: &Path) -> Option<u64> {
        Some(if p.starts_with("/mnt/b/snap/sub") {
            32
        } else if p.starts_with("/mnt/b/snap") {
            33
        } else if p.starts_with("/mnt/b/sub/ro") {
            34
        } else if p.starts_with("/mnt/b/sub") {
            31
        } else if p.starts_with("/mnt/b/mounted") {
            33
        } else {
            28
        })
    }

    #[test]
    fn a_root_inside_a_skipped_subvolume_is_not_reached_from_above() {
        let t = MountTable::parse(TABLE);
        let skipped = |outer: &str, inner: &str| {
            let (outer, inner) = (Path::new(outer), Path::new(inner));
            let devs = (dev_of(outer).unwrap(), dev_of(inner).unwrap());
            in_skipped_subvolume(
                Some(&t),
                (outer, devs.0),
                (inner, devs.1),
                &subvol_info,
                &dev_of,
            )
        };
        // The snapshot itself, a directory in it, and a writable subvolume
        // inside it are all left out of a walk from /mnt/b.
        assert!(skipped("/mnt/b", "/mnt/b/snap"));
        assert!(skipped("/mnt/b", "/mnt/b/snap/x/file"));
        assert!(skipped("/mnt/b", "/mnt/b/snap/sub/x"));
        assert!(skipped("/mnt/b", "/mnt/b/sub/ro/x"));
        assert!(skipped("/mnt/b/sub", "/mnt/b/sub/ro"));
        // A walk from inside the snapshot reaches what is below it.
        assert!(!skipped("/mnt/b/snap", "/mnt/b/snap/x"));
        assert!(!skipped("/mnt/b/snap", "/mnt/b/snap/sub/x"));
        // Writable subvolumes are entered.
        assert!(!skipped("/mnt/b", "/mnt/b/sub/x"));
        // A snapshot mounted on its own is a mount point, not skipped as
        // a snapshot (a one-filesystem walk stops there anyway).
        assert!(!skipped("/mnt/b", "/mnt/b/mounted/x"));
    }

    #[test]
    fn a_root_inside_a_skipped_subvolume_is_kept() {
        let keep = |paths: &[&str], one_filesystem: bool| -> Vec<PathBuf> {
            let roots = paths
                .iter()
                .map(|p| (PathBuf::from(p), dev_of(Path::new(p)).unwrap()))
                .collect();
            drop_covered(
                roots,
                one_filesystem,
                &|| Some(MountTable::parse(TABLE)),
                &mount_id,
                &subvol_info,
                &dev_of,
            )
        };
        let paths = |ps: &[&str]| ps.iter().map(PathBuf::from).collect::<Vec<_>>();
        for one_filesystem in [true, false] {
            assert_eq!(
                keep(&["/mnt/b", "/mnt/b/snap"], one_filesystem),
                paths(&["/mnt/b", "/mnt/b/snap"])
            );
            assert_eq!(
                keep(&["/mnt/b/snap/x", "/mnt/b"], one_filesystem),
                paths(&["/mnt/b", "/mnt/b/snap/x"])
            );
            assert_eq!(
                keep(&["/mnt/b", "/mnt/b/sub/x"], one_filesystem),
                paths(&["/mnt/b"])
            );
            assert_eq!(
                keep(&["/mnt/b/snap", "/mnt/b/snap/x"], one_filesystem),
                paths(&["/mnt/b/snap"])
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn two_names_of_one_directory_are_one_root() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/file"), vec![1; 100 << 10]).unwrap();
        let on_data = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
        if !on_data.exists() {
            return;
        }
        let (sub, sub_on_data) = (root.join("sub"), on_data.join("sub"));
        for one_filesystem in [true, false] {
            for (given, kept) in [
                ([&root, &on_data], &root),
                ([&on_data, &root], &root),
                ([&root, &sub_on_data], &root),
                ([&sub, &on_data], &on_data),
            ] {
                let paths = given.map(PathBuf::clone);
                let roots = prepare_roots(&paths, one_filesystem).unwrap();
                assert_eq!(roots, std::slice::from_ref(kept), "{given:?}");
                let opts = ScanOptions {
                    one_filesystem,
                    threads: 2,
                    ..ScanOptions::default()
                };
                let table = MountTable::read().unwrap();
                let res = scan(&roots, &opts, &table, &Progress::default()).unwrap();
                assert_eq!(res.totals().files, 1);
                assert_eq!(res.totals().apparent, 100 << 10);
            }
            // Neither holds the other.
            let other = root.join("other");
            fs::create_dir_all(&other).unwrap();
            let roots = prepare_roots(&[other.clone(), sub_on_data.clone()], one_filesystem);
            assert_eq!(roots.unwrap(), [other, sub_on_data.clone()]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_data_volume_as_a_root_leaves_out_what_firmlinks_already_reach() {
        let mut table = MountTable::parse(concat!(
            "1 0 1:18 / / ro - apfs /dev/disk3s1s1 ro\n",
            "2 1 1:18 / /System/Volumes/Data rw - apfs /dev/disk3s5 rw\n",
        ));
        table.firmlinks = vec!["/Users".into(), "/usr/local".into()];
        let dev = crate::fsutil::makedev(1, 18);
        let data = "/System/Volumes/Data";
        let kept = |roots: &[&str], one_filesystem| {
            drop_covered(
                roots.iter().map(|r| (r.into(), dev)).collect(),
                one_filesystem,
                &|| Some(table.clone()),
                &mount_id,
                &subvol_info,
                &|_| Some(dev),
            )
        };
        for one_filesystem in [true, false] {
            let paths = |p: &[&str]| p.iter().map(PathBuf::from).collect::<Vec<_>>();
            let kept = |roots: &[&str]| kept(roots, one_filesystem);
            assert_eq!(kept(&["/", "/System/Volumes/Data/Users/me"]), paths(&["/"]));
            assert_eq!(kept(&["/Users/me", data]), paths(&[data]));
            // Each holds something the other's walk does not reach.
            assert_eq!(kept(&["/", data]), paths(&["/", data]));
            assert_eq!(kept(&["/usr", data]), paths(&["/usr", data]));
            let odd = "/System/Volumes/Data/other";
            assert_eq!(kept(&["/", odd]), paths(&["/", odd]));
        }

        let opts = ScanOptions::default();
        let progress = Progress::default();
        let skipped = |roots: &[&str]| {
            let roots: Vec<PathBuf> = roots.iter().map(PathBuf::from).collect();
            let mut sh = shared(&opts, &table, &progress);
            sh.firmlinked = firmlinked_twice(&roots, &table);
            ["Users", "usr/local", "usr", "other"]
                .map(|d| sh.crosses_boundary(&Path::new(data).join(d), dev, dev))
                .map(|s| s == Some(SkipReason::BindMount))
        };
        assert_eq!(skipped(&["/", data]), [true, true, false, false]);
        assert_eq!(skipped(&["/usr", data]), [false, true, false, false]);
        assert_eq!(skipped(&[data]), [false; 4]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_evicted_icloud_directory_is_recorded_as_unreadable_and_not_listed() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::write(root.join("file"), b"data").unwrap();
        let opts = ScanOptions::default();
        let table = MountTable::default();
        // Only the system can set the flag on disk, so set it on the stat.
        let entries = |flags: u32| {
            let mut st = lstat(&root).unwrap();
            st.st_flags |= flags;
            let progress = Progress::default();
            let sh = shared(&opts, &table, &progress);
            walk_dir(&sh, root.clone(), &st, 0, NO_PARENT);
            assert_eq!(sh.error_count.load(Ordering::Relaxed), 0);
            assert_eq!(sh.nodes.lock().unwrap().0.len(), 1);
            let unreadable = sh.unreadable.into_inner().unwrap();
            let reasons: Vec<_> = unreadable.iter().map(|u| (&*u.path, u.reason)).collect();
            if flags == 0 {
                assert_eq!(reasons, []);
            } else {
                assert_eq!(reasons, [(&*root, UnreadableReason::Dataless)]);
            }
            progress.entries.load(Ordering::Relaxed)
        };
        assert_eq!(entries(0), 1);
        assert_eq!(entries(0x4000_0000), 0);
    }
}
