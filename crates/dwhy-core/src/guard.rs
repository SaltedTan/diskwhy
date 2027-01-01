//! Guards return pass, warn or block with evidence for proposed removals
//! and findings inspected by `explain`. See the Guards decision in
//! `docs/DESIGN.md`.
//!
//! For a filesystem finding:
//!
//! - `ownership`: a user cleanup target or its contents belong to another
//!   uid, ownership cannot be established, or a mount lies below the target
//!   (for direct removal, at the target too).
//! - `in-use-cwd`: a process has its working directory inside it.
//! - `in-use-open`: a process has a file inside it open, mapped, or as its
//!   executable. For snap-specific checks, see the Snap revisions decision
//!   in `docs/DESIGN.md`.
//!
//!   Both block when the process list is incomplete, except for
//!   `snap-revisions`, which is advice only.
//! - `git-dirty`: a git worktree inside it (or the finding itself) has
//!   uncommitted changes, untracked files included.
//! - `git-unpublished`: removing it would lose commits. For a repository
//!   whose git directory is inside the finding (a `.git` directory, or a
//!   `.git` file pointing inside it: a submodule of a superproject in the
//!   finding, a `--separate-git-dir` clone), that is anything reachable from
//!   a local ref, stash or worktree HEAD that is on no remote branch. For a
//!   linked worktree or submodule whose git directory is outside, the
//!   repository lives on, so only commits reachable from HEAD and from no
//!   branch or remote are lost (block); unpushed commits on its branch stay
//!   in the repository (warn).
//! - `git-linked-worktrees`: a repository inside the finding has worktrees
//!   outside it, which removing the repository would break: linked
//!   worktrees, and work trees in the scan whose `.git` file points at it.
//!
//! Repositories are found from the scan tree: directories holding `.git`,
//! and git directories without one (a bare repository, or the target of
//! `--separate-git-dir`: a `HEAD` file plus `objects/` and `refs/`). A git
//! directory gets `git-unpublished` and `git-linked-worktrees` only; no
//! `git status` runs there. A git directory whose `HEAD` the enclosing work
//! tree tracks (a test fixture of a source tree) is part of that
//! repository's history and is not checked on its own; an untracked or
//! ignored one is. A bare or mirror clone has no remote-tracking refs, so
//! every commit in it counts as on no remote and it blocks; linked
//! worktrees of such a clone warn about their whole branch for the same
//! reason. A `.git` file is resolved by reading it and the `commondir` it
//! leads to, not by asking git.
//!
//! Git runs none of the repository's own programs: fsmonitor and every
//! configured filter driver are switched off, and `git status` does not look
//! inside submodules (each is checked as a repository of its own), though a
//! submodule checked out at a commit other than the recorded one still
//! makes the superproject dirty.
//!
//! For a Docker volume, `container-mount`: mounted by a running container
//! (block) or a stopped one (warn).
//!
//! For an `old-kernels` finding, `apt-removal-set`
//! ([`crate::detectors::removal_set_guard`]): read afresh, the version must
//! not be the running kernel (`uname`), one of the two newest installed or
//! a `/boot/vmlinuz` or `vmlinuz.old` target, no listed package may belong
//! to such a kernel, the listed packages must be exactly the version's
//! packages dpkg reports now (each `ii` or `rc`), and
//! `LANG=C apt-get -s remove --purge --no-auto-remove <packages>` (apt's
//! caches built in memory) must succeed and purge exactly those packages,
//! installing nothing. It blocks otherwise, and when any of that cannot be
//! checked. Like every guard, it runs when `plan` builds a plan and again
//! when `apply` checks it; `apply` also runs it once more right before each
//! `old-kernels` command, since an earlier purge in the same apply can
//! change what a later one removes, and skips an item it blocks then.
//!
//! Git guards skip repositories inside a cache (below a `CACHEDIR.TAG`)
//! and do not apply to `user-cache` and `tool-versions` findings: those
//! repositories are the tools' own checkouts. Neither git nor process
//! guards apply to `journald`: `systemd-journald` always has the active
//! journals open, and the vacuum removes only closed archived files. Git
//! guards do not apply to `apt-cache` either (`apt-get clean` removes only
//! apt's cache files), but process guards do: `apt` and `dpkg` hold
//! `archives/lock` open while they work. Git guards do not apply to
//! `old-kernels` because `apt-get remove --purge` removes only the
//! packages' files. Their process guards check the modules directory and
//! the version's `/usr/src/linux-headers-*` and `linux-tools` directories,
//! so a DKMS build or a `perf` running from them blocks. See the Snap
//! revisions decision for the diagnostics on `snap-revisions` findings.
//!
//! Identities are checked again at this boundary, before any git state is
//! read: a finding root or repository that is no longer the directory the
//! walk measured (gone, replaced, a symlink, or behind a symlink or
//! non-directory) is not read. Such a root gets a blocking
//! `changed-since-scan`, and such a repository inside a finding blocks it
//! as one git could not check. A `.git` file whose `gitdir:` or `commondir`
//! leads into a changed root or repository is not followed. A work tree in
//! the scan that changed (but is not gone) may use any git directory, so a
//! finding that holds one cannot be cleared by `git-linked-worktrees`.
//!
//! A blocking guard moves the finding to the `blocked` tier.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, FileType};
use rustix::io::Errno;

use crate::detect::DetectContext;
use crate::fsutil::stat_dev;
use crate::gitcmd::Git;
use crate::mounts::MountTable;
use crate::plan::{self, Measured};
use crate::report::{ActionKind, Finding, GuardResult, GuardStatus, Tier};
use crate::tree::{Markers, ScanTree};

/// Most processes or repositories named in one guard's detail.
const MAX_NAMED: usize = 3;
const PF_KTHREAD: u32 = 0x0020_0000;
const SNAP_MOUNT_DIRS: [&str; 2] = ["/snap", "/var/lib/snapd/snap"];

type DirectoryIdentity = (u64, u64);

/// One running process, its root, working directory and open files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    /// Command name (`/proc/<pid>/comm` on Linux).
    pub name: String,
    /// Device and inode of the process's filesystem root, when accessible.
    pub root: Option<DirectoryIdentity>,
    pub cwd: Option<PathBuf>,
    /// Executable, open files and mapped files.
    pub open: Vec<PathBuf>,
}

/// The processes guards look at.
#[derive(Debug, Clone, Default)]
pub struct Processes {
    pub procs: Vec<Proc>,
    /// Live processes whose path checks were skipped.
    pub unreadable: usize,
    pub proc_dir: Option<PathBuf>,
    /// Some processes may be missing from `procs`; all of them when it is
    /// empty.
    pub enumeration_incomplete: bool,
}

impl Processes {
    /// Reads every process in `/proc` except this one.
    #[cfg(target_os = "linux")]
    pub fn read() -> Processes {
        Self::read_from(Path::new("/proc"))
    }

    /// Reads every process except this one through `libproc`. Another
    /// user's process shows its executable only, and counts as unreadable.
    #[cfg(target_os = "macos")]
    pub fn read() -> Processes {
        let Ok(mut found) = crate::macos::processes() else {
            return Processes {
                enumeration_incomplete: true,
                ..Processes::default()
            };
        };
        found.sort_by_key(|p| p.pid);
        Processes {
            unreadable: found.iter().filter(|p| !p.complete).count(),
            procs: found
                .into_iter()
                .map(|p| Proc {
                    pid: p.pid,
                    name: p.name,
                    root: None,
                    cwd: p.cwd,
                    open: p.open,
                })
                .collect(),
            ..Processes::default()
        }
    }

    pub fn read_from(proc_dir: &Path) -> Processes {
        let me = std::process::id();
        let mut out = Processes {
            proc_dir: Some(proc_dir.to_path_buf()),
            ..Processes::default()
        };
        let Ok(rd) = std::fs::read_dir(proc_dir) else {
            out.enumeration_incomplete = true;
            return out;
        };
        for entry in rd {
            let Ok(e) = entry else {
                out.enumeration_incomplete = true;
                continue;
            };
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid == me {
                continue;
            }
            let dir = e.path();
            let cwd = read_link(&dir.join("cwd"));
            let exe = read_link(&dir.join("exe"));
            let mut open = Vec::new();
            if cwd.is_none() && exe.is_none() {
                if !live_userspace_process(&dir) {
                    continue;
                }
                out.unreadable += 1;
            } else {
                open.extend(exe);
                if let Ok(fds) = std::fs::read_dir(dir.join("fd")) {
                    open.extend(fds.flatten().filter_map(|fd| read_link(&fd.path())));
                }
                if let Ok(maps) = std::fs::read(dir.join("maps")) {
                    for line in maps.split(|&b| b == b'\n') {
                        // Only the pathname can contain a slash. Keep its
                        // original bytes, including any trailing spaces.
                        if let Some(i) = line.iter().position(|&b| b == b'/') {
                            open.push(strip_deleted(&line[i..]).into());
                        }
                    }
                }
                open.sort();
                open.dedup();
            }
            let name = std::fs::read_to_string(dir.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            out.procs.push(Proc {
                pid,
                name,
                root: None,
                cwd,
                open,
            });
        }
        out.procs.sort_by_key(|p| p.pid);
        out
    }

    fn with_roots(&self, proc_dir: &Path) -> Processes {
        let mut sampled = self.clone();
        for proc in &mut sampled.procs {
            proc.root = proc
                .root
                .or_else(|| process_root(&proc_dir.join(proc.pid.to_string()).join("root")));
        }
        sampled
    }
}

/// Follow the procfs magic link since readlink can report "/" for different
/// roots. Ask for cached attributes to avoid forcing a remote filesystem
/// to refresh them. Permission failures leave the path checks intact.
#[cfg(target_os = "linux")]
fn process_root(path: &Path) -> Option<DirectoryIdentity> {
    use rustix::fs::{AtFlags, StatxFlags};
    match fs::statx(
        fs::CWD,
        path,
        AtFlags::STATX_DONT_SYNC | AtFlags::NO_AUTOMOUNT,
        StatxFlags::INO,
    ) {
        Ok(st) if st.stx_mask & StatxFlags::INO.bits() != 0 => Some((
            crate::fsutil::makedev(st.stx_dev_major, st.stx_dev_minor),
            st.stx_ino,
        )),
        Err(Errno::NOSYS) => fs::stat(path).ok().map(|st| (stat_dev(&st), st.st_ino)),
        _ => None,
    }
}

/// Only for a procfs given to [`Processes::read_from`]; macOS has none.
#[cfg(target_os = "macos")]
fn process_root(path: &Path) -> Option<DirectoryIdentity> {
    let st = fs::stat(path).ok()?;
    Some((stat_dev(&st), st.st_ino))
}

fn live_userspace_process(dir: &Path) -> bool {
    let stat = match std::fs::read(dir.join("stat")) {
        Ok(stat) => stat,
        Err(e) => return e.kind() == std::io::ErrorKind::PermissionDenied,
    };
    let Some(comm_end) = stat.iter().rposition(|&byte| byte == b')') else {
        return false;
    };
    let mut fields = std::str::from_utf8(&stat[comm_end + 1..])
        .unwrap_or_default()
        .split_ascii_whitespace();
    let state = fields.next();
    let flags = fields
        .nth(9 - 4)
        .and_then(|field| field.parse::<u32>().ok());
    let threads = fields
        .nth(20 - 10)
        .and_then(|field| field.parse::<u32>().ok());
    let (Some(state), Some(flags), Some(threads)) = (state, flags, threads) else {
        return false;
    };
    flags & PF_KTHREAD == 0 && (!matches!(state, "Z" | "X" | "x") || threads > 1)
}

/// An absolute link target, without a ` (deleted)` suffix. Sockets, pipes
/// and anonymous inodes are not paths.
fn read_link(p: &Path) -> Option<PathBuf> {
    let t = std::fs::read_link(p).ok()?;
    t.is_absolute()
        .then(|| strip_deleted(t.as_os_str().as_bytes()).into())
}

fn strip_deleted(s: &[u8]) -> &OsStr {
    OsStr::from_bytes(s.strip_suffix(b" (deleted)").unwrap_or(s))
}

/// Runs the guards on every finding: appends their results and moves a
/// finding with a blocking result to `blocked`. `tree` must hold the
/// scanned paths (git repositories are found through it).
pub fn check(findings: &mut [Finding], tree: &ScanTree, ctx: &DetectContext, procs: &Processes) {
    use rayon::prelude::*;
    // Identities first: nothing below a root that changed since the walk is
    // read. A root the scan did not measure has no repositories of its own
    // in the tree; those are checked one by one below.
    let root_changes: Vec<Option<String>> = findings
        .par_iter()
        .map(|f| {
            if !f.path.starts_with('/') {
                return None;
            }
            match plan::measured(&f.path, f.file_identity, tree) {
                Measured::Unknown => None,
                m => plan::changed_root(Path::new(&f.path), m, false),
            }
        })
        .collect();
    let changed_roots: Vec<&Path> = findings
        .iter()
        .zip(&root_changes)
        .filter(|(_, c)| c.is_some())
        .map(|(f, _)| Path::new(&f.path))
        .collect();
    let fs_roots: Vec<&Path> = findings
        .iter()
        .zip(&root_changes)
        .filter(|(f, c)| c.is_none() && f.path.starts_with('/') && git_guarded(f))
        .map(|(f, _)| Path::new(&f.path))
        .collect();
    let mut repos = repositories(tree);
    // The work trees (every one: their `.git` files are read for `users`)
    // and the repositories in a finding, checked against the walk.
    let changed_repos: HashMap<Repo, String> = repos
        .par_iter()
        .filter(|r| {
            matches!(r, Repo::WorkTree(_)) || fs_roots.iter().any(|root| r.path().starts_with(root))
        })
        .filter_map(|r| {
            let detail = match changed_roots.iter().find(|c| r.path().starts_with(c)) {
                Some(c) => format!("{} changed since the scan", c.display()),
                None => {
                    let id = tree.find(r.path()).map(|id| tree.node(id))?;
                    plan::changed_root(r.path(), Measured::Inode(id.dev, id.ino), false)?
                }
            };
            Some((r.clone(), detail))
        })
        .collect();
    let mut changed: Vec<PathBuf> = changed_roots.iter().map(|p| p.to_path_buf()).collect();
    changed.extend(changed_repos.keys().map(|r| r.path().to_path_buf()));
    let git_cmd = ctx.tool_command("git");
    let git = git_cmd.as_deref().map(|cmd| Git {
        cmd,
        cancel: &ctx.cancel,
    });
    if let Some(git) = git {
        let tracked: HashSet<Repo> = repos
            .par_iter()
            .filter(|r| {
                matches!(r, Repo::GitDir(_))
                    && !changed_repos.contains_key(r)
                    && fs_roots.iter().any(|root| r.path().starts_with(root))
                    && tracked_by_work_tree(git, r.path(), &repos, &changed)
            })
            .cloned()
            .collect();
        repos.retain(|r| !tracked.contains(r));
    }
    // The work trees in the scan that use each git directory through a
    // `.git` file, and those whose git directory is not known because they
    // (or what their `.git` file points into) changed since the walk. A
    // work tree that is gone uses nothing.
    let mut users: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
    let mut unknown_users: Vec<PathBuf> = Vec::new();
    for r in &repos {
        let Repo::WorkTree(dir) = r else {
            continue;
        };
        if changed_repos.contains_key(r) {
            if !plan::removal_path_absent(dir) {
                unknown_users.push(dir.clone());
            }
            continue;
        }
        match common_dir(&dir.join(".git"), &changed) {
            Ok(common) => users.entry(common).or_default().push(dir.clone()),
            Err(Pointer::IntoChanged(_)) => unknown_users.push(dir.clone()),
            Err(Pointer::Unreadable(_)) => {}
        }
    }
    let inside = |f: &Finding| -> Vec<&Repo> {
        if !f.path.starts_with('/') || !git_guarded(f) {
            return Vec::new();
        }
        let root = Path::new(&f.path);
        repos
            .iter()
            .filter(|r| r.path().starts_with(root))
            .collect()
    };
    // Every repository any finding needs, with the outermost finding it is
    // in, read once and in parallel.
    let mut needed: HashMap<&Repo, PathBuf> = HashMap::new();
    for (f, _) in findings
        .iter()
        .zip(&root_changes)
        .filter(|(_, c)| c.is_none())
    {
        for r in inside(f) {
            let root = PathBuf::from(&f.path);
            let outer = needed.entry(r).or_insert_with(|| root.clone());
            if outer.starts_with(&root) {
                *outer = root;
            }
        }
    }
    let states: HashMap<&Repo, RepoState> = needed
        .par_iter()
        .map(|(r, outer)| {
            let state = match changed_repos.get(*r) {
                Some(detail) => RepoState::Failed(detail.clone()),
                None => RepoState::read(git, r, outer, &changed),
            };
            (*r, state)
        })
        .collect();
    let mounts = OnceCell::new();
    let snap_processes = OnceCell::new();
    let snap_mount_evidence = OnceCell::new();
    for (f, root_change) in findings.iter_mut().zip(root_changes) {
        let mut results = Vec::new();
        if f.path.starts_with('/') {
            let root = PathBuf::from(&f.path);
            if process_guarded(f) {
                let roots = process_roots(f, &root);
                results.push(in_use_cwd(&roots, procs));
                let open_procs = match &procs.proc_dir {
                    Some(proc_dir) if !roots.snap_mounts.is_empty() => {
                        snap_processes.get_or_init(|| procs.with_roots(proc_dir))
                    }
                    _ => procs,
                };
                results.push(in_use_open(&roots, open_procs, &snap_mount_evidence));
            }
            if let Some(detail) = root_change {
                plan::add_changed_guard(&mut results, detail);
            } else {
                if let Measured::Inode(dev, ino) = plan::measured(&f.path, f.file_identity, tree)
                    && let Some(block) = ownership_block(f, (dev, ino), || {
                        mounts
                            .get_or_init(host_mounts)
                            .as_ref()
                            .map_err(|e| format!("cannot check mount boundaries: {e}"))
                    })
                {
                    results.push(block);
                }
                if f.detector == "old-kernels" {
                    results.push(crate::detectors::removal_set_guard(
                        f,
                        ctx,
                        crate::detectors::running_release(),
                    ));
                }
                let mine: Vec<(&Repo, &RepoState)> =
                    inside(f).into_iter().map(|r| (r, &states[r])).collect();
                if !mine.is_empty() {
                    results.extend(git_guards(&root, &mine, &users, &unknown_users));
                }
            }
        } else if let Some(name) = f.path.strip_prefix("docker://volume/") {
            results.push(container_mount(name, ctx));
        }
        for r in results {
            // A detector may already have set this guard (docker-volume's
            // container-mount): the fresh result replaces it.
            f.guards.retain(|g| g.name != r.name);
            f.guards.push(r);
        }
        if f.guards.iter().any(|g| g.status == GuardStatus::Block) {
            f.tier = Tier::Blocked;
        }
    }
}

/// System managers operate on their own stores. User commands (including
/// Cargo and Git) get the same ownership check as direct path removals,
/// except that their target may itself be a mount point.
pub(crate) fn ownership_block<'a>(
    f: &Finding,
    inode: (u64, u64),
    mounts: impl FnOnce() -> Result<&'a MountTable, String>,
) -> Option<GuardResult> {
    if f.action.kind == ActionKind::Advice
        || (f.action.kind == ActionKind::Command
            && matches!(
                f.detector.as_str(),
                "apt-cache" | "journald" | "old-kernels"
            ))
    {
        return None;
    }
    mounts()
        .and_then(|table| {
            crate::remove::check_ownership(
                Path::new(&f.path),
                inode,
                table,
                crate::system::euid(),
                f.action.kind == ActionKind::Command,
            )
        })
        .err()
        .map(|detail| GuardResult {
            name: "ownership".into(),
            status: GuardStatus::Block,
            detail,
        })
}

/// Whether the git guards apply: not to tool-managed caches and tool
/// versions, whose repositories are the tools' own checkouts (Cargo's git
/// dependencies, uv's source builds, VS Code's servers).
///
/// Nor to `journald`, `apt-cache` and `old-kernels`, whose cleanup commands
/// operate on files managed by their respective tools. `snap-revisions`
/// has only diagnostic checks.
///
/// Nor to `ios-simulator`, whose devices `simctl` manages, and `vm-disk`,
/// which is advice only.
pub(crate) fn git_guarded(f: &Finding) -> bool {
    !matches!(
        f.detector.as_str(),
        "user-cache"
            | "tool-versions"
            | "journald"
            | "apt-cache"
            | "snap-revisions"
            | "old-kernels"
            | "ios-simulator"
            | "vm-disk"
    )
}

/// Whether `in-use-cwd` and `in-use-open` apply. Not to `journald`:
/// `systemd-journald` always has the active journals in `/var/log/journal`
/// open, so the guards would block every finding, and the action
/// (`journalctl --vacuum-time`) removes only closed archived files, leaving
/// the directory and the active journals in place. `changed-since-scan`
/// still applies.
fn process_guarded(f: &Finding) -> bool {
    f.detector != "journald"
}

#[derive(Default)]
struct ProcessRoots {
    paths: Vec<PathBuf>,
    snap_mounts: Vec<PathBuf>,
    /// The results only inform: the finding has nothing to run.
    diagnostic: bool,
}

/// Where `in-use-cwd` and `in-use-open` look: the finding's root, and for
/// `snap-revisions` also the revision's mount (`/snap/<name>/<rev>`, or
/// `/var/lib/snapd/snap/<name>/<rev>` where snapd mounts there) and its
/// system data directory (`/var/snap/<name>/<rev>`). The kernel's loop
/// device holds the `.snap` file while an app runs from its mount, and
/// `snap remove --revision` deletes the data directory under it. For
/// a parallel instance (`<name>_<key>`) the same paths without the key
/// are checked too: inside the instance's mount namespace snap-confine
/// maps its directories onto `/snap/<name>` and `/var/snap/<name>`, which
/// is what its processes show. The name and revision come from the
/// validated filename so `explain` can check advice-only findings.
///
/// A `base` or `os` revision can provide the app's root or runtime bind
/// mounts whose paths carry no `/snap/<base>/<rev>` prefix.
///
/// For `old-kernels`, also the version's `/usr/src/linux-headers-*` and
/// `linux-tools` directories ([`crate::detectors::old_kernel_process_roots`]).
fn process_roots(f: &Finding, root: &Path) -> ProcessRoots {
    let mut roots = ProcessRoots::default();
    roots.paths.push(root.to_path_buf());
    // Processes report the kernel's spelling of a path.
    #[cfg(target_os = "macos")]
    roots
        .paths
        .extend(crate::macos::kernel_path(root).filter(|p| p != root));
    if f.detector == "old-kernels" {
        roots
            .paths
            .extend(crate::detectors::old_kernel_process_roots(f));
        return roots;
    }
    if f.detector != "snap-revisions" {
        return roots;
    }
    roots.diagnostic = true;
    if let Some((name, rev)) = crate::detectors::SnapRevisions::instance_revision(root) {
        let names = std::iter::once(name).chain(name.split_once('_').map(|(n, _)| n));
        for n in names {
            for base in SNAP_MOUNT_DIRS.into_iter().chain(["/var/snap"]) {
                roots.paths.push(Path::new(base).join(n).join(rev));
            }
        }
        // Only the actual instance has a host mount. Its namespace alias
        // can name a different snap on the host.
        if matches!(f.snap_type.as_deref(), Some("base" | "os"))
            && let Some(prefix) = root
                .parent()
                .and_then(Path::to_str)
                .and_then(|p| p.strip_suffix("/var/lib/snapd/snaps"))
        {
            roots.snap_mounts.extend(SNAP_MOUNT_DIRS.map(|base| {
                PathBuf::from(format!("{prefix}{base}"))
                    .join(name)
                    .join(rev)
            }));
        }
    }
    roots
}

/// What the git guards check. Work trees sort before git directories, so
/// a repository found both ways is named by its work tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Repo {
    /// A directory holding `.git` (a directory or a file).
    WorkTree(PathBuf),
    /// A git directory with no `.git` entry: a bare repository or the
    /// target of `--separate-git-dir`.
    GitDir(PathBuf),
}

impl Repo {
    fn path(&self) -> &Path {
        match self {
            Repo::WorkTree(p) | Repo::GitDir(p) => p,
        }
    }
}

/// Work trees (directories holding `.git`) and git directories (a regular
/// `HEAD` file plus `objects/` and `refs/`, other than `.git` itself) in
/// the tree, except those inside a cache (a directory above them holds
/// `CACHEDIR.TAG`): a tool's checkouts, such as uv's source builds.
fn repositories(tree: &ScanTree) -> Vec<Repo> {
    let in_cache = |mut id| {
        while let Some(p) = tree.parent(id) {
            if tree.node(p).markers.contains(Markers::CACHEDIR_TAG) {
                return true;
            }
            id = p;
        }
        false
    };
    let mut out: Vec<Repo> = tree
        .ids()
        .filter_map(|id| {
            let n = tree.node(id);
            if !n.is_dir {
                return None;
            }
            let repo = if n.markers.contains(Markers::DOT_GIT) {
                Repo::WorkTree(tree.path(id))
            } else if n.markers.contains(Markers::GIT_HEAD)
                && tree.name(id) != OsStr::new(".git")
                && ["objects", "refs"]
                    .iter()
                    .all(|c| tree.child_named(id, c).is_some())
            {
                Repo::GitDir(tree.path(id))
            } else {
                return None;
            };
            (!in_cache(id)).then_some(repo)
        })
        .collect();
    out.sort();
    out
}

/// Whether the work tree around the git directory `dir` tracks its `HEAD`:
/// a test fixture of a source tree, kept by that repository's history.
fn tracked_by_work_tree(git: Git<'_>, dir: &Path, repos: &[Repo], changed: &[PathBuf]) -> bool {
    let Some(work_tree) = repos
        .iter()
        .filter_map(|r| match r {
            Repo::WorkTree(w) if dir.starts_with(w) => Some(w),
            _ => None,
        })
        .max_by_key(|w| w.as_os_str().len())
    else {
        return false;
    };
    if changed.iter().any(|c| work_tree.starts_with(c)) {
        return false;
    }
    let git_dir = work_tree.join(".git");
    if !std::fs::symlink_metadata(&git_dir).is_ok_and(|m| m.is_dir())
        && common_dir(&git_dir, changed).is_err()
    {
        return false;
    }
    let Some(head) = dir
        .strip_prefix(work_tree)
        .ok()
        .and_then(|rel| rel.join("HEAD").to_str().map(String::from))
    else {
        return false;
    };
    crate::gitcmd::run(
        git,
        work_tree,
        &[
            "--literal-pathspecs",
            "ls-files",
            "-z",
            "--error-unmatch",
            "--",
            &head,
        ],
    )
    .is_ok()
}

fn named(procs: &[&Proc]) -> String {
    list(
        &procs
            .iter()
            .map(|p| format!("{} (pid {})", p.name, p.pid))
            .collect::<Vec<_>>(),
    )
}

fn unread_path_note(procs: &Processes) -> String {
    if procs.unreadable > 0 {
        format!(
            "; incomplete process path checks ({} skipped)",
            procs.unreadable
        )
    } else {
        String::new()
    }
}

/// Missing processes could be using the target even if none listed are.
fn incomplete_process_list(
    name: &str,
    roots: &ProcessRoots,
    procs: &Processes,
) -> Option<GuardResult> {
    (!roots.diagnostic && procs.enumeration_incomplete).then(|| GuardResult {
        name: name.into(),
        status: GuardStatus::Block,
        detail: if procs.procs.is_empty() {
            "running processes could not be listed".into()
        } else {
            "the list of running processes is incomplete".into()
        },
    })
}

fn in_use_cwd(roots: &ProcessRoots, procs: &Processes) -> GuardResult {
    if let Some(block) = incomplete_process_list("in-use-cwd", roots, procs) {
        return block;
    }
    let hits: Vec<&Proc> = procs
        .procs
        .iter()
        .filter(|p| {
            p.cwd
                .as_deref()
                .is_some_and(|c| roots.paths.iter().any(|r| c.starts_with(r)))
        })
        .collect();
    if hits.is_empty() {
        GuardResult {
            name: "in-use-cwd".into(),
            status: GuardStatus::Pass,
            detail: format!(
                "no process has its working directory in it{}",
                unread_path_note(procs)
            ),
        }
    } else {
        GuardResult {
            name: "in-use-cwd".into(),
            status: GuardStatus::Block,
            detail: format!("working directory of {}", named(&hits)),
        }
    }
}

#[derive(Default)]
struct SnapMountEvidence<'a> {
    host: MountTable,
    users: HashMap<u64, Vec<&'a Proc>>,
    incomplete: bool,
}

impl<'a> SnapMountEvidence<'a> {
    fn read(procs: &'a Processes) -> Self {
        let mut evidence = Self::default();
        let Some(proc_dir) = &procs.proc_dir else {
            evidence.incomplete = true;
            return evidence;
        };
        let Ok(host) = read_mountinfo(&proc_dir.join("self/mountinfo")) else {
            evidence.incomplete = true;
            return evidence;
        };
        evidence.host = host;

        for proc in &procs.procs {
            let dir = proc_dir.join(proc.pid.to_string());
            let table = match read_mountinfo(&dir.join("mountinfo")) {
                Ok(table) => table,
                Err(e) => {
                    if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::InvalidInput)
                        || live_userspace_process(&dir)
                    {
                        evidence.incomplete = true;
                    }
                    continue;
                }
            };
            let mut devices: HashSet<_> = table
                .mounts
                .iter()
                .filter(|m| {
                    !m.is_whole_filesystem()
                        && m.mount_point != Path::new("/")
                        && !m.mount_point.starts_with("/var/lib/snapd/hostfs")
                        && !SNAP_MOUNT_DIRS
                            .iter()
                            .any(|dir| m.mount_point.starts_with(dir))
                })
                .map(|m| m.dev())
                .collect();
            if proc.root.is_none()
                && let Some(root) = table.at(Path::new("/"))
                && root.is_whole_filesystem()
            {
                devices.insert(root.dev());
            }
            for dev in devices {
                evidence.users.entry(dev).or_default().push(proc);
            }
        }
        evidence
    }
}

/// The mount table, or an error when any of it could not be read.
#[cfg(target_os = "linux")]
fn host_mounts() -> io::Result<MountTable> {
    read_mountinfo(Path::new("/proc/self/mountinfo"))
}

#[cfg(target_os = "macos")]
fn host_mounts() -> io::Result<MountTable> {
    MountTable::read()
}

fn read_mountinfo(path: &Path) -> io::Result<MountTable> {
    let bytes = std::fs::read(path)?;
    let table = MountTable::parse_bytes(&bytes);
    if table.mounts.len() != bytes.split_inclusive(|b| *b == b'\n').count() {
        return Err(io::Error::new(ErrorKind::InvalidData, "invalid mountinfo"));
    }
    Ok(table)
}

fn in_use_open<'a>(
    roots: &ProcessRoots,
    procs: &'a Processes,
    snap_mount_evidence: &OnceCell<SnapMountEvidence<'a>>,
) -> GuardResult {
    if let Some(block) = incomplete_process_list("in-use-open", roots, procs) {
        return block;
    }
    let mut mounts_incomplete = false;
    for mount in &roots.snap_mounts {
        let st = match plan::stat_nofollow(mount) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => st,
            // Only one layout need exist. /snap can itself be a symlink
            // to the other location, which we check separately.
            Ok(_) | Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            Err(e) => {
                return GuardResult {
                    name: "in-use-open".into(),
                    status: GuardStatus::Block,
                    detail: format!("cannot check snap mount {}: {e}", mount.display()),
                };
            }
        };
        let hits: Vec<_> = procs
            .procs
            .iter()
            .filter(|p| p.root == Some((stat_dev(&st), st.st_ino)))
            .collect();
        if !hits.is_empty() {
            return GuardResult {
                name: "in-use-open".into(),
                status: GuardStatus::Block,
                detail: format!(
                    "{} is the filesystem root of {}",
                    mount.display(),
                    named(&hits)
                ),
            };
        }
        if procs.procs.is_empty() {
            continue;
        }
        let evidence = snap_mount_evidence.get_or_init(|| SnapMountEvidence::read(procs));
        mounts_incomplete |= evidence.incomplete;
        if evidence
            .host
            .at(mount)
            .is_some_and(|m| m.is_whole_filesystem() && m.dev() == stat_dev(&st))
            && let Some(hits) = evidence.users.get(&stat_dev(&st))
        {
            return GuardResult {
                name: "in-use-open".into(),
                status: GuardStatus::Block,
                detail: format!(
                    "{} supplies the filesystem root or runtime mounts for {}",
                    mount.display(),
                    named(hits)
                ),
            };
        }
    }
    let within = |o: &Path| roots.paths.iter().any(|r| o.starts_with(r));
    let hits: Vec<&Proc> = procs
        .procs
        .iter()
        .filter(|p| p.open.iter().any(|o| within(o)))
        .collect();
    if hits.is_empty() {
        let mut detail = format!(
            "no process has a file in it open{}",
            unread_path_note(procs)
        );
        if !roots.snap_mounts.is_empty() {
            if procs.enumeration_incomplete {
                detail.push_str("; process enumeration incomplete");
            }
            if procs.procs.iter().any(|p| p.root.is_none()) {
                detail.push_str("; some process roots could not be checked");
            }
        }
        if mounts_incomplete {
            detail.push_str("; some process mounts could not be checked");
        }
        GuardResult {
            name: "in-use-open".into(),
            status: GuardStatus::Pass,
            detail,
        }
    } else {
        let example = hits[0]
            .open
            .iter()
            .find(|o| within(o))
            .map(|o| format!(", e.g. {}", o.display()))
            .unwrap_or_default();
        GuardResult {
            name: "in-use-open".into(),
            status: GuardStatus::Block,
            detail: format!("open in {}{example}", named(&hits)),
        }
    }
}

/// What git says about one repository or worktree.
#[derive(Debug, Clone)]
enum RepoState {
    Failed(String),
    Read {
        /// The repository's git directory (shared by all its worktrees):
        /// when it is inside a finding, the repository goes with it.
        common: PathBuf,
        dirty: usize,
        /// Commits on no remote branch, from every local ref, stash and
        /// worktree HEAD; counted when `common` is inside a finding.
        unpublished: usize,
        /// Linked worktrees of the repository (their directories); read
        /// when `common` is inside a finding.
        linked: Vec<PathBuf>,
        /// Commits reachable from HEAD and from no branch or remote.
        lost: usize,
        /// Unpushed commits on the worktree's branch (they stay in the repo).
        unpushed_kept: usize,
        branch: Option<String>,
    },
}

impl RepoState {
    /// Reads `repo`; `outer` is the outermost finding it is in, and
    /// `changed` the roots and repositories not to follow a `.git` file into.
    fn read(git: Option<Git<'_>>, repo: &Repo, outer: &Path, changed: &[PathBuf]) -> RepoState {
        let Some(git) = git else {
            return RepoState::Failed("git is not installed".into());
        };
        let read = match repo {
            Repo::WorkTree(dir) => Self::read_work_tree(git, dir, outer, changed),
            Repo::GitDir(dir) => Self::read_git_dir(git, dir),
        };
        match read {
            Ok(s) => s,
            Err(e) => RepoState::Failed(e),
        }
    }

    /// A bare repository or separate git dir: no work tree to look at.
    fn read_git_dir(git: Git<'_>, dir: &Path) -> Result<RepoState, String> {
        Ok(RepoState::Read {
            common: dir.to_path_buf(),
            dirty: 0,
            unpublished: count(
                git,
                dir,
                &[
                    "--git-dir=.",
                    "--work-tree=.",
                    "rev-list",
                    "--count",
                    "--all",
                    "--not",
                    "--remotes",
                ],
            )?,
            linked: linked_worktrees(dir),
            lost: 0,
            unpushed_kept: 0,
            branch: None,
        })
    }

    fn read_work_tree(
        git: Git<'_>,
        dir: &Path,
        outer: &Path,
        changed: &[PathBuf],
    ) -> Result<RepoState, String> {
        let git_dir = dir.join(".git");
        let gitfile = !std::fs::symlink_metadata(&git_dir).is_ok_and(|m| m.is_dir());
        let common = if gitfile {
            common_dir(&git_dir, changed).map_err(Pointer::into_message)?
        } else {
            git_dir
        };
        // One call for the changes, the branch and whether HEAD exists.
        let status = git_status(git, dir)?;
        let mut dirty = 0;
        let mut branch = None;
        let mut has_head = true;
        for entry in status.split('\0') {
            if let Some(h) = entry.strip_prefix("# branch.head ") {
                branch = (h != "(detached)").then(|| h.to_string());
            } else if entry == "# branch.oid (initial)" {
                has_head = false;
            } else if ["1 ", "2 ", "u ", "? "]
                .iter()
                .any(|p| entry.starts_with(p))
            {
                dirty += 1;
            }
        }
        let (unpublished, linked) = if common.starts_with(outer) {
            // Everything local (branches, tags, stash, every worktree's
            // HEAD) that no remote branch has.
            (
                count(
                    git,
                    dir,
                    &["rev-list", "--count", "--all", "--not", "--remotes"],
                )?,
                linked_worktrees(&common),
            )
        } else {
            (0, Vec::new())
        };
        let (lost, unpushed_kept) = if gitfile && has_head {
            let lost = count(
                git,
                dir,
                &[
                    "rev-list",
                    "--count",
                    "HEAD",
                    "--not",
                    "--branches",
                    "--remotes",
                ],
            )?;
            let unpushed = if branch.is_some() {
                count(
                    git,
                    dir,
                    &["rev-list", "--count", "HEAD", "--not", "--remotes"],
                )?
            } else {
                0
            };
            (lost, unpushed)
        } else {
            (0, 0)
        };
        Ok(RepoState::Read {
            common,
            dirty,
            unpublished,
            linked,
            lost,
            unpushed_kept,
            branch,
        })
    }
}

fn git_status(git: Git<'_>, dir: &Path) -> Result<String, String> {
    let mut args = no_filters(git, dir)?;
    args.extend(
        [
            "status",
            "--porcelain=v2",
            "--branch",
            "-z",
            "--untracked-files=normal",
            "--ignore-submodules=dirty",
        ]
        .map(String::from),
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::gitcmd::run(git, dir, &args)
}

/// The commit id of HEAD (`"unborn"` before the first commit) and the
/// entries of `git status --porcelain=v2 -z` with untracked files, for a
/// plan's fingerprint of the work tree `dir`. The branch headers are left
/// out: ahead/behind counts change with every fetch. Runs no filter driver
/// or fsmonitor, like the guards.
pub(crate) fn work_tree_state(git: Git<'_>, dir: &Path) -> Result<(String, String), String> {
    let status = git_status(git, dir)?;
    let mut head = None;
    let mut entries = String::new();
    for entry in status.split('\0') {
        if let Some(oid) = entry.strip_prefix("# branch.oid ") {
            head = Some(if oid == "(initial)" { "unborn" } else { oid }.to_string());
        } else if !entry.starts_with("# ") && !entry.is_empty() {
            entries.push_str(entry);
            entries.push('\0');
        }
    }
    let head = head.ok_or_else(|| "git status printed no HEAD".to_string())?;
    Ok((head, entries))
}

/// Runs a git command that prints a count.
fn count(git: Git<'_>, dir: &Path, args: &[&str]) -> Result<usize, String> {
    let out = crate::gitcmd::run(git, dir, args)?;
    out.trim()
        .parse()
        .map_err(|_| format!("unexpected git output: {}", out.trim()))
}

/// Why a `.git` file was not resolved.
enum Pointer {
    /// It, or the `commondir` it leads to, could not be read or parsed.
    Unreadable(String),
    /// It leads into a root or repository that changed since the walk.
    IntoChanged(String),
}

impl Pointer {
    fn into_message(self) -> String {
        match self {
            Pointer::Unreadable(e) | Pointer::IntoChanged(e) => e,
        }
    }
}

/// The git directory shared by all worktrees of the repository whose `.git`
/// file is `dot_git`: the file's `gitdir:` target, or the `commondir` named
/// there. Relative paths are resolved as git does, against the directory
/// holding the file. A target inside one of the `changed` paths is not
/// read or returned.
fn common_dir(dot_git: &Path, changed: &[PathBuf]) -> Result<PathBuf, Pointer> {
    let into_changed = |p: &Path| -> Result<(), Pointer> {
        match changed.iter().find(|c| p.starts_with(c)) {
            Some(c) => Err(Pointer::IntoChanged(format!(
                "{} points into {}, which changed since the scan",
                dot_git.display(),
                c.display()
            ))),
            None => Ok(()),
        }
    };
    let gitdir = gitfile_target(dot_git).map_err(Pointer::Unreadable)?;
    into_changed(&gitdir)?;
    let commondir = gitdir.join("commondir");
    if std::fs::symlink_metadata(&commondir).is_err() {
        return Ok(gitdir);
    }
    let common = normalize(&gitdir.join(first_line(&commondir).map_err(Pointer::Unreadable)?));
    into_changed(&common)?;
    Ok(common)
}

/// The first line of the file at `p`, without a trailing newline or blanks.
fn first_line(p: &Path) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    let text = crate::detectors::read_head(p, 4096)
        .ok_or_else(|| format!("cannot read {}", p.display()))?;
    let line = text.split(|&b| b == b'\n').next().unwrap_or_default();
    Ok(PathBuf::from(OsStr::from_bytes(line.trim_ascii_end())))
}

/// The `gitdir:` target of the `.git` file `dot_git`, resolved against the
/// directory holding it.
fn gitfile_target(dot_git: &Path) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    let line = first_line(dot_git)?;
    let target = line
        .as_os_str()
        .as_bytes()
        .strip_prefix(b"gitdir: ")
        .filter(|t| !t.is_empty())
        .ok_or_else(|| format!("{} is not a gitfile", dot_git.display()))?;
    let base = dot_git.parent().unwrap_or(Path::new("/"));
    Ok(normalize(&base.join(OsStr::from_bytes(target))))
}

/// `-c` options switching off every filter driver in the repository's
/// config, so that `git status` runs none of their programs when it hashes
/// a file.
fn no_filters(git: Git<'_>, dir: &Path) -> Result<Vec<String>, String> {
    let keys = crate::gitcmd::run(git, dir, &["config", "--list", "--name-only", "-z"])?;
    let mut drivers: Vec<&str> = keys
        .split('\0')
        .filter_map(|k| Some(k.strip_prefix("filter.")?.rsplit_once('.')?.0))
        .collect();
    drivers.sort();
    drivers.dedup();
    let mut out = Vec::new();
    for d in drivers {
        if d.contains('=') {
            return Err(format!("cannot switch off filter driver {d:?}"));
        }
        for kv in ["clean=", "smudge=", "process=", "required=false"] {
            out.push("-c".to_string());
            out.push(format!("filter.{d}.{kv}"));
        }
    }
    Ok(out)
}

/// Directories of the linked worktrees that still exist, from each
/// `<git dir>/worktrees/<name>/gitdir` (the path of the worktree's `.git`
/// file, relative to that admin directory when git wrote it relative).
fn linked_worktrees(git_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = crate::fsutil::read_dir(&git_dir.join("worktrees")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let Some(text) = crate::detectors::read_head(&e.path().join("gitdir"), 4096) else {
            continue;
        };
        let path = text.strip_suffix(b"\n").unwrap_or(&text);
        let p = PathBuf::from(OsStr::from_bytes(path));
        let p = if p.is_absolute() {
            p
        } else {
            normalize(&e.path().join(p))
        };
        if let Some(wt) = p.parent()
            && std::fs::symlink_metadata(&p).is_ok()
        {
            out.push(wt.to_path_buf());
        }
    }
    out.sort();
    out
}

/// Resolves `.` and `..` without touching the filesystem.
pub(crate) fn normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn list(dirs: &[String]) -> String {
    let mut s = dirs
        .iter()
        .take(MAX_NAMED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if dirs.len() > MAX_NAMED {
        s.push_str(&format!(" and {} more", dirs.len() - MAX_NAMED));
    }
    s
}

/// `users` maps a git directory to the work trees in the scan that use it;
/// `unknown_users` are the work trees in the scan whose git directory is
/// not known because they changed since the walk.
fn git_guards(
    root: &Path,
    repos: &[(&Repo, &RepoState)],
    users: &HashMap<PathBuf, Vec<PathBuf>>,
    unknown_users: &[PathBuf],
) -> Vec<GuardResult> {
    let mut failed = Vec::new();
    let mut dirty = Vec::new();
    let mut lost = Vec::new();
    let mut kept = Vec::new();
    let mut linked_out = Vec::new();
    // A repository going with the finding is reported once, under its
    // first work tree, however many of its work trees are inside.
    let mut gone: HashSet<&PathBuf> = HashSet::new();
    for (repo, state) in repos {
        let d = repo.path().display();
        match state {
            RepoState::Failed(e) => failed.push(format!("{d}: {e}")),
            RepoState::Read {
                common,
                dirty: n_dirty,
                unpublished,
                linked,
                lost: n_lost,
                unpushed_kept,
                branch,
            } => {
                if *n_dirty > 0 {
                    dirty.push(format!("{d} ({n_dirty} changed or untracked)"));
                }
                if common.starts_with(root) {
                    if !gone.insert(common) {
                        continue;
                    }
                    if *unpublished > 0 {
                        lost.push(format!("{d} ({} on no remote)", commits(*unpublished)));
                    }
                    let mut outside: Vec<&PathBuf> = linked
                        .iter()
                        .chain(users.get(common).into_iter().flatten())
                        .filter(|w| !w.starts_with(root))
                        .collect();
                    outside.sort();
                    outside.dedup();
                    for w in outside {
                        linked_out.push(format!("{} (of {d})", w.display()));
                    }
                } else {
                    if *n_lost > 0 {
                        lost.push(format!("{d} ({} on no branch or remote)", commits(*n_lost)));
                    }
                    if *unpushed_kept > 0 {
                        kept.push(format!(
                            "{d} ({} unpushed on {})",
                            commits(*unpushed_kept),
                            branch.as_deref().unwrap_or("its branch")
                        ));
                    }
                }
            }
        }
    }
    let trees = repos
        .iter()
        .filter(|(r, _)| matches!(r, Repo::WorkTree(_)))
        .count();
    let dirs = repos.len() - trees;
    let checked = [
        (trees, "git worktree", "git worktrees"),
        (dirs, "git directory", "git directories"),
    ]
    .into_iter()
    .filter(|(n, ..)| *n > 0)
    .map(|(n, one, many)| format!("{n} {}", if n == 1 { one } else { many }))
    .collect::<Vec<_>>()
    .join(" and ")
        + " checked";
    let result = |name: &str, block: &[String], what: &str| {
        if !failed.is_empty() {
            GuardResult {
                name: name.into(),
                status: GuardStatus::Block,
                detail: format!("could not check: {}", list(&failed)),
            }
        } else if !block.is_empty() {
            GuardResult {
                name: name.into(),
                status: GuardStatus::Block,
                detail: format!("{what}: {}", list(block)),
            }
        } else {
            GuardResult {
                name: name.into(),
                status: GuardStatus::Pass,
                detail: checked.clone(),
            }
        }
    };
    let mut out = vec![
        result("git-dirty", &dirty, "uncommitted changes in"),
        result("git-unpublished", &lost, "commits would be lost in"),
    ];
    if failed.is_empty() && lost.is_empty() && !kept.is_empty() {
        out[1] = GuardResult {
            name: "git-unpublished".into(),
            status: GuardStatus::Warn,
            detail: format!(
                "unpushed commits stay in the repository's branch: {}",
                list(&kept)
            ),
        };
    }
    let unknown: Vec<String> = unknown_users
        .iter()
        .filter(|w| !gone.is_empty() && !w.starts_with(root))
        .map(|w| w.display().to_string())
        .collect();
    if !unknown.is_empty() {
        out.push(GuardResult {
            name: "git-linked-worktrees".into(),
            status: GuardStatus::Block,
            detail: format!(
                "could not check: work trees changed since the scan, so the git directories they use are not known: {}",
                list(&unknown)
            ),
        });
    } else if !linked_out.is_empty() {
        out.push(GuardResult {
            name: "git-linked-worktrees".into(),
            status: GuardStatus::Block,
            detail: format!(
                "the repository has worktrees outside it that removal would break: {}",
                list(&linked_out)
            ),
        });
    }
    out
}

fn container_mount(volume: &str, ctx: &DetectContext) -> GuardResult {
    let snap = match ctx.docker.get() {
        Ok(s) => s,
        Err(e) => {
            return GuardResult {
                name: "container-mount".into(),
                status: GuardStatus::Block,
                detail: format!("could not check: {e}"),
            };
        }
    };
    let users = crate::detectors::volume_users(&snap, volume);
    let who = || {
        list(
            &users
                .iter()
                .map(|(name, state)| format!("{name} ({state})"))
                .collect::<Vec<_>>(),
        )
    };
    if users.iter().any(|(_, state)| *state == "running") {
        GuardResult {
            name: "container-mount".into(),
            status: GuardStatus::Block,
            detail: format!("mounted by {}", who()),
        }
    } else if !users.is_empty() {
        GuardResult {
            name: "container-mount".into(),
            status: GuardStatus::Warn,
            detail: format!("mounted by stopped {}", who()),
        }
    } else {
        GuardResult {
            name: "container-mount".into(),
            status: GuardStatus::Pass,
            detail: "not mounted by any container".into(),
        }
    }
}

fn commits(n: usize) -> String {
    format!("{n} commit{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_native_commands_accept_a_mounted_root_and_none_accept_nested_mounts() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap().join("cache");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let st = plan::stat_nofollow(&root).unwrap();
        let blocked = |kind: &str, mounted: &[&Path]| {
            let f: Finding = serde_json::from_value(serde_json::json!({
                "id": "f", "detector": "user-cache", "path": root, "bytes": 1,
                "tier": "regenerable", "reason": "", "guards": [],
                "action": { "kind": kind, "text": "", "argv": ["true"] },
                "recovery": { "cost": "", "how": null },
            }))
            .unwrap();
            let table = MountTable::parse(
                &mounted
                    .iter()
                    .map(|p| format!("36 35 98:0 / {} rw - ext4 /dev/sdb1 rw\n", p.display()))
                    .collect::<String>(),
            );
            ownership_block(&f, (stat_dev(&st), st.st_ino), || Ok(&table)).is_some()
        };
        let nested = root.join("sub");
        assert!(!blocked("command", &[&root]));
        assert!(blocked("remove_path", &[&root]));
        for kind in ["command", "remove_path"] {
            assert!(!blocked(kind, &[]), "{kind}");
            assert!(blocked(kind, &[&nested]), "{kind}");
            assert!(blocked(kind, &[&root, &nested]), "{kind}");
        }
    }

    #[test]
    fn processes_that_could_not_be_listed_block_unless_there_is_nothing_to_run() {
        let roots = |diagnostic| ProcessRoots {
            paths: vec!["/home/me/cache".into()],
            diagnostic,
            ..ProcessRoots::default()
        };
        let results = |roots: &ProcessRoots, procs: &Processes| {
            [
                in_use_cwd(roots, procs),
                in_use_open(roots, procs, &OnceCell::new()),
            ]
        };
        let none = Processes {
            enumeration_incomplete: true,
            ..Processes::default()
        };
        for g in results(&roots(false), &none) {
            assert_eq!(g.status, GuardStatus::Block, "{g:?}");
            assert!(g.detail.contains("could not be listed"), "{g:?}");
        }
        for g in results(&roots(true), &none) {
            assert_eq!(g.status, GuardStatus::Pass, "{g:?}");
        }
        // The missing part of a partial list could include a process using it.
        let some = Processes {
            procs: vec![Proc {
                cwd: Some("/elsewhere".into()),
                ..Proc::default()
            }],
            ..none
        };
        for g in results(&roots(false), &some) {
            assert_eq!(g.status, GuardStatus::Block, "{g:?}");
            assert!(g.detail.contains("incomplete"), "{g:?}");
        }
        for g in results(&roots(false), &Processes::default()) {
            assert!(!g.detail.contains("incomplete"), "{g:?}");
        }
    }

    #[test]
    fn a_target_on_a_volume_that_ignores_ownership_is_blocked() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let st = plan::stat_nofollow(&root).unwrap();
        let mut table = MountTable::parse("36 35 98:0 / / rw - apfs /dev/disk9s2 rw\n");
        for ignored in [false, true] {
            table.mounts[0].ignore_ownership = ignored;
            for kind in ["command", "remove_path", "advice"] {
                let f: Finding = serde_json::from_value(serde_json::json!({
                    "id": "f", "detector": "user-cache", "path": root, "bytes": 1,
                    "tier": "regenerable", "reason": "", "guards": [],
                    "action": { "kind": kind, "text": "", "argv": ["true"] },
                    "recovery": { "cost": "", "how": null },
                }))
                .unwrap();
                let block = ownership_block(&f, (stat_dev(&st), st.st_ino), || Ok(&table));
                assert_eq!(block.is_some(), ignored && kind != "advice", "{block:?}");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_child_process_is_seen_by_its_directory_and_open_and_mapped_files() {
        use std::process::{Command, Stdio};

        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let cwd = root.join("cwd");
        let open = root.join("open");
        std::fs::create_dir(&cwd).unwrap();
        std::fs::write(&open, "x").unwrap();
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .current_dir(&cwd)
            .stdin(Stdio::from(std::fs::File::open(&open).unwrap()))
            .spawn()
            .unwrap();
        let procs = Processes::read();
        let seen = procs.procs.iter().find(|p| p.pid == child.id()).cloned();
        let verdicts = |path: &Path| {
            let roots = ProcessRoots {
                paths: vec![path.to_path_buf()],
                ..ProcessRoots::default()
            };
            (
                in_use_cwd(&roots, &procs).status,
                in_use_open(&roots, &procs, &OnceCell::new()).status,
            )
        };
        let (on_cwd, on_open) = (verdicts(&cwd), verdicts(&open));
        child.kill().unwrap();
        child.wait().unwrap();

        let seen = seen.expect("the child is listed");
        assert_eq!(seen.name, "sleep");
        assert_eq!(seen.cwd.as_deref(), Some(&*cwd));
        assert!(seen.open.contains(&open), "{seen:?}");
        assert!(seen.open.contains(&"/bin/sleep".into()), "{seen:?}");
        // Only ever a mapping, never an open descriptor.
        assert!(seen.open.contains(&"/usr/lib/dyld".into()), "{seen:?}");
        assert_eq!(on_cwd, (GuardStatus::Block, GuardStatus::Pass));
        assert_eq!(on_open, (GuardStatus::Pass, GuardStatus::Block));

        assert!(!procs.enumeration_incomplete);
        assert!(procs.procs.iter().all(|p| p.pid != std::process::id()));
        let gone = Processes::read();
        assert!(gone.procs.iter().all(|p| p.pid != child.id()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_root_spelled_through_the_data_volume_is_also_checked_as_processes_name_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let spelled = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
        if !spelled.exists() {
            return;
        }
        let f: Finding = serde_json::from_value(serde_json::json!({
            "id": "f", "detector": "user-cache", "path": spelled, "bytes": 1,
            "tier": "regenerable", "reason": "", "guards": [],
            "action": { "kind": "remove_path", "text": "", "argv": null },
            "recovery": { "cost": "", "how": null },
        }))
        .unwrap();
        assert_eq!(process_roots(&f, &spelled).paths, [spelled, root]);
    }
}
