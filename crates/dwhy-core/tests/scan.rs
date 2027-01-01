//! Scanner behaviour on temp-dir fixtures. Nothing outside the fixtures is
//! modified; the `/dev` test only reads.

pub mod common;

use common::system::{Chmod, allocated as alloc, running_as_root};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use dwhy_core::account::{self, ReportEnv};
use dwhy_core::mounts::{FsStats, MountTable};
use dwhy_core::report::{DeletedOpen, HintKind, SkipReason, Totals, UnreadableReason};
use dwhy_core::scan::{self, Progress, ScanOptions, ScanResult, UnreadableRecord};
use dwhy_core::system::DeletedOpenScan;

fn opts() -> ScanOptions {
    ScanOptions {
        min_dir_bytes: 0,
        threads: 4,
        ..ScanOptions::default()
    }
}

fn run(roots: &[&Path], opts: &ScanOptions) -> ScanResult {
    let roots: Vec<PathBuf> = roots.iter().map(|p| p.to_path_buf()).collect();
    let roots = scan::prepare_roots(&roots, opts.one_filesystem).unwrap();
    let mounts = MountTable::read().unwrap();
    scan::scan(&roots, opts, &mounts, &Progress::default()).unwrap()
}

/// Writes `len` bytes of real (non-sparse) data.
fn write_file(p: &Path, len: usize) {
    fs::write(p, vec![0xa5u8; len]).unwrap();
}

#[test]
fn hardlinks_are_counted_once() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    fs::create_dir_all(r.join("a")).unwrap();
    fs::create_dir_all(r.join("b/c")).unwrap();
    write_file(&r.join("a/big"), 1 << 20);
    fs::hard_link(r.join("a/big"), r.join("a/big2")).unwrap();
    fs::hard_link(r.join("a/big"), r.join("b/c/big3")).unwrap();
    write_file(&r.join("b/small"), 100);

    let res = run(&[r], &opts());
    let tot = res.totals();
    assert_eq!(tot.files, 2, "big counted once, plus small");
    assert_eq!(tot.hardlinks_deduped, 2);
    assert_eq!(tot.hardlink_bytes_deduped, 2 * alloc(&r.join("a/big")));
    // Directories count 0 apparent bytes, like GNU du.
    assert_eq!(tot.apparent, (1 << 20) + 100);
    let dirs_alloc: u64 = [r.to_path_buf(), r.join("a"), r.join("b"), r.join("b/c")]
        .iter()
        .map(|d| alloc(d))
        .sum();
    assert_eq!(
        tot.allocated,
        dirs_alloc + alloc(&r.join("a/big")) + alloc(&r.join("b/small"))
    );
    assert_eq!(tot.dirs, 4);
    // The per-device figure (used for `unaccounted`) agrees with the total.
    let dev = fs::metadata(r).unwrap().dev();
    assert_eq!(res.per_dev[&dev].allocated, tot.allocated);
}

#[test]
fn hardlinks_are_attributed_to_the_smallest_path() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    // Many sibling dirs so threads race for the links.
    for i in 0..32 {
        fs::create_dir(r.join(format!("d{i:02}"))).unwrap();
    }
    write_file(&r.join("d17/f"), 512 << 10);
    for i in 0..32 {
        if i != 17 {
            fs::hard_link(r.join("d17/f"), r.join(format!("d{i:02}/f"))).unwrap();
        }
    }
    for _ in 0..10 {
        let res = run(&[&r], &opts());
        let d00 = res.dirs.iter().find(|d| d.path == r.join("d00")).unwrap();
        assert_eq!(d00.totals.files, 1);
        assert_eq!(d00.totals.hardlinks_deduped, 31);
        for d in res
            .dirs
            .iter()
            .filter(|d| d.depth == 1 && d.path != r.join("d00"))
        {
            assert_eq!(d.totals.files, 0, "{}", d.path.display());
        }
    }
}

/// Size of `p` in bytes (`st_size`).
fn apparent(p: &Path) -> u64 {
    fs::symlink_metadata(p).unwrap().size()
}

#[test]
fn hardlinks_go_to_the_smallest_path_component_by_component() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    // Two links. Bytewise "d-e/f" < "d/f", but paths compare by component
    // and "d" < "d-e".
    for d in ["d", "d-e"] {
        fs::create_dir(r.join(d)).unwrap();
    }
    write_file(&r.join("d-e/f"), 40 << 10);
    fs::hard_link(r.join("d-e/f"), r.join("d/f")).unwrap();
    // Three links, nested: x/f2 < x/y/f < x/y/z/f3 ("f2" < "y").
    fs::create_dir_all(r.join("x/y/z")).unwrap();
    write_file(&r.join("x/y/z/f3"), 24 << 10);
    write_file(&r.join("x/own"), 3000);
    fs::hard_link(r.join("x/y/z/f3"), r.join("x/y/f")).unwrap();
    fs::hard_link(r.join("x/y/z/f3"), r.join("x/f2")).unwrap();
    // Non-UTF-8 directory names, which are the same once made lossy:
    // 0x80 sorts before 0xff. APFS refuses them.
    let non_utf8 = common::supports_non_utf8(&r);
    let (hi, lo) = (
        r.join(OsStr::from_bytes(b"n\xffdir")),
        r.join(OsStr::from_bytes(b"n\x80dir")),
    );
    if non_utf8 {
        fs::create_dir(&hi).unwrap();
        fs::create_dir(&lo).unwrap();
        write_file(&hi.join(OsStr::from_bytes(b"\xfe")), 16 << 10);
        fs::hard_link(
            hi.join(OsStr::from_bytes(b"\xfe")),
            lo.join(OsStr::from_bytes(b"\xfe")),
        )
        .unwrap();
    }

    for threads in [1, 4, 16] {
        let res = run(&[&r], &ScanOptions { threads, ..opts() });
        let tree = &res.tree;
        let id = |p: &Path| tree.find(p).unwrap();
        let node = |p: &Path| tree.node(id(p));

        let f = alloc(&r.join("d/f"));
        assert_eq!(node(&r.join("d")).direct_allocated, f);
        assert_eq!(node(&r.join("d")).direct_apparent, 40 << 10);
        assert_eq!(node(&r.join("d")).total.files, 1);
        assert_eq!(node(&r.join("d")).total.hardlinks_deduped, 1);
        assert_eq!(node(&r.join("d-e")).direct_allocated, 0);
        assert_eq!(node(&r.join("d-e")).total.files, 0);
        // Each holds one of the two links: removing either frees nothing.
        assert_eq!(node(&r.join("d")).shared, f);
        assert_eq!(node(&r.join("d")).freeable(), alloc(&r.join("d")));
        assert_eq!(node(&r.join("d-e")).shared, 0);

        let f3 = alloc(&r.join("x/f2"));
        let x = node(&r.join("x"));
        assert_eq!(x.direct_allocated, f3 + alloc(&r.join("x/own")));
        assert_eq!(x.direct_apparent, (24 << 10) + 3000);
        assert_eq!(x.total.files, 2);
        assert_eq!(x.total.hardlinks_deduped, 2);
        assert_eq!(x.total.hardlink_bytes_deduped, 2 * f3);
        // All three links lie under x: removing x frees the inode.
        assert_eq!(x.shared, 0);
        assert_eq!(x.freeable(), x.total.allocated);
        for d in ["x/y", "x/y/z"] {
            assert_eq!(node(&r.join(d)).direct_allocated, 0, "{d}");
            assert_eq!(node(&r.join(d)).total.files, 0, "{d}");
            assert_eq!(node(&r.join(d)).shared, 0, "{d}");
        }

        if non_utf8 {
            let e = alloc(&lo.join(OsStr::from_bytes(b"\xfe")));
            assert_eq!(node(&lo).direct_allocated, e);
            assert_eq!(node(&lo).direct_apparent, 16 << 10);
            assert_eq!(node(&lo).shared, e);
            assert_eq!(node(&hi).direct_allocated, 0);
            assert_eq!(node(&hi).total.files, 0);
        }

        assert_eq!(node(&r).shared, 0, "every link is under the root");
        assert_eq!(res.totals().files, if non_utf8 { 4 } else { 3 });
        assert_eq!(res.totals().hardlinks_deduped, if non_utf8 { 4 } else { 3 });
        // The directory inode, its entries and its subdirectories add up.
        for i in tree.ids() {
            let p = tree.path(i);
            assert_eq!(tree.directory_allocated(i), alloc(&p), "{}", p.display());
        }
    }
}

#[test]
fn hardlinked_file_root_is_attributed_by_its_whole_path() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    for d in ["a", "b", "z"] {
        fs::create_dir(r.join(d)).unwrap();
    }
    write_file(&r.join("a/f"), 48 << 10);
    fs::hard_link(r.join("a/f"), r.join("b/g")).unwrap();
    fs::hard_link(r.join("a/f"), r.join("z/h")).unwrap();
    let f = alloc(&r.join("a/f"));

    // The file root's path, <r>/a/f, is the smallest.
    let res = run(&[&r.join("a/f"), &r.join("b"), &r.join("z")], &opts());
    let tree = &res.tree;
    let froot = tree.find(&r.join("a/f")).unwrap();
    let n = tree.node(froot);
    assert!(!n.is_dir);
    assert_eq!(tree.name(froot), r.join("a/f").as_os_str());
    assert_eq!(n.direct_allocated, f);
    assert_eq!(n.direct_apparent, 48 << 10);
    assert_eq!(n.total.files, 1);
    assert_eq!(n.total.hardlinks_deduped, 2);
    // The other links are under other roots: nothing frees it alone.
    assert_eq!(n.shared, f);
    assert_eq!(n.freeable(), 0);
    for d in ["b", "z"] {
        let n = tree.node(tree.find(&r.join(d)).unwrap());
        assert_eq!(n.total.files, 0, "{d}");
        assert_eq!(n.direct_allocated, 0, "{d}");
        assert_eq!(n.shared, 0, "{d}");
    }
    assert_eq!(res.totals().files, 1);
    assert_eq!(res.totals().hardlinks_deduped, 2);
    // Every root that reached the inode counts it on its device.
    let dev = fs::metadata(&r).unwrap().dev();
    for root in &res.roots {
        assert_eq!(root.per_dev[&dev].files, 1, "{}", root.path.display());
    }

    // A directory link sorts before the file root: <r>/b/g < <r>/z/h.
    let res = run(&[&r.join("z/h"), &r.join("b")], &opts());
    let tree = &res.tree;
    let b = tree.node(tree.find(&r.join("b")).unwrap());
    assert_eq!(b.direct_allocated, f);
    assert_eq!(b.total.files, 1);
    assert_eq!(b.total.hardlinks_deduped, 1);
    // a/f was not scanned.
    assert_eq!(b.shared, f);
    let h = tree.node(tree.find(&r.join("z/h")).unwrap());
    assert_eq!(h.total.allocated, 0);
    assert_eq!(h.direct_allocated, 0);
    assert_eq!(h.direct_apparent, 0);

    // On its own, with links outside the scan.
    let res = run(&[&r.join("z/h")], &opts());
    let n = res.tree.node(res.tree.roots()[0]);
    assert_eq!(n.direct_allocated, f);
    assert_eq!(n.direct_apparent, apparent(&r.join("z/h")));
    assert_eq!(n.total.hardlinks_deduped, 0);
    assert_eq!(n.shared, f);
    assert_eq!(res.roots[0].totals, n.total.totals());
}

#[test]
fn direct_bytes_are_the_entries_beside_the_subdirectories() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    fs::create_dir_all(r.join("s/t")).unwrap();
    write_file(&r.join("one"), 5000);
    write_file(&r.join("s/two"), 70 << 10);
    symlink("one", r.join("ln")).unwrap();
    let res = run(&[&r], &opts());
    let tree = &res.tree;
    let root = tree.node(tree.roots()[0]);
    assert_eq!(
        root.direct_allocated,
        alloc(&r.join("one")) + alloc(&r.join("ln"))
    );
    assert_eq!(root.direct_apparent, 5000 + apparent(&r.join("ln")));
    assert!(root.has_direct_files);
    let tn = tree.node(tree.find(&r.join("s/t")).unwrap());
    assert_eq!(tn.direct_allocated, 0);
    assert!(!tn.has_direct_files);
    assert_eq!(res.roots[0].totals, root.total.totals());
}

/// Peak resident set size of this process, in KiB.
fn peak_rss_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        })
        .unwrap_or(0)
}

#[test]
#[ignore = "memory/time benchmark; run by hand"]
fn bench_large_hardlinked_tree() {
    // A pnpm-like layout: a store and a project tree with one directory
    // per package version on each side, the file inside hardlinked. Run
    // with `cargo test --release -p dwhy-core --test scan -- --ignored
    // --nocapture bench_large_hardlinked_tree`; BENCH_PACKAGES and
    // BENCH_VERSIONS set the size.
    let get = |k: &str, d: usize| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (pkgs, versions) = (get("BENCH_PACKAGES", 200), get("BENCH_VERSIONS", 250));
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let made = std::time::Instant::now();
    for p in 0..pkgs {
        for v in 0..versions {
            let store = r.join(format!("store/pkg-{p:04}/v{v:04}"));
            let proj = r.join(format!("proj/nm-{p:04}/dep-{v:04}"));
            fs::create_dir_all(&store).unwrap();
            fs::create_dir_all(&proj).unwrap();
            fs::write(store.join("index.js"), [b'x'; 100]).unwrap();
            fs::hard_link(store.join("index.js"), proj.join("index.js")).unwrap();
        }
    }
    let made = made.elapsed();
    let before = peak_rss_kib();
    let start = std::time::Instant::now();
    let res = run(
        &[&r],
        &ScanOptions {
            threads: 0,
            ..opts()
        },
    );
    let elapsed = start.elapsed();
    let tot = res.totals();
    assert_eq!(tot.hardlinks_deduped, (pkgs * versions) as u64);
    eprintln!(
        "bench: {} dirs, {} linked inodes (built in {made:.2?}): scan {elapsed:.3?}, \
         peak RSS {} KiB (before scan {before} KiB), {} nodes x {} B",
        tot.dirs,
        tot.files,
        peak_rss_kib(),
        res.tree.len(),
        std::mem::size_of::<dwhy_core::tree::TreeNode>(),
    );
}

#[test]
fn hardlinks_across_roots_are_counted_once() {
    let t = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(t.path()).unwrap();
    let (a, b) = (root.join("a"), root.join("b"));
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    write_file(&a.join("f"), 64 << 10);
    fs::hard_link(a.join("f"), b.join("f")).unwrap();
    let res = run(&[&a, &b], &opts());
    assert_eq!(res.totals().files, 1);
    assert_eq!(res.totals().hardlinks_deduped, 1);
    // Removing either root alone leaves the other link.
    let ra = res.tree.find(&a).unwrap();
    assert_eq!(res.tree.node(ra).shared, alloc(&a.join("f")));
}

#[test]
fn hardlinks_kept_alive_elsewhere_are_not_freeable() {
    let t = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    for d in [".cache/uv", "code/app/.venv", "target/deps", "x"] {
        fs::create_dir_all(r.join(d)).unwrap();
    }
    // A cache file also linked into a project venv: removing the cache keeps it.
    write_file(&r.join(".cache/uv/blob"), 1 << 20);
    fs::hard_link(r.join(".cache/uv/blob"), r.join("code/app/.venv/blob")).unwrap();
    write_file(&r.join(".cache/uv/own"), 256 << 10);
    // Links that all live inside one directory: removing it frees the file.
    write_file(&r.join("target/a"), 512 << 10);
    fs::hard_link(r.join("target/a"), r.join("target/deps/a")).unwrap();
    // A link outside the scanned root: nothing scanned frees it.
    write_file(&outside.path().join("f"), 128 << 10);
    fs::hard_link(outside.path().join("f"), r.join("x/f")).unwrap();

    let res = run(&[&r], &opts());
    let node = |p: &str| res.tree.node(res.tree.find(&r.join(p)).unwrap());
    let blob = alloc(&r.join(".cache/uv/blob"));
    let uv = node(".cache/uv");
    assert_eq!(uv.shared, blob);
    assert_eq!(
        uv.freeable(),
        alloc(&r.join(".cache/uv")) + alloc(&r.join(".cache/uv/own"))
    );
    assert_eq!(node(".cache").shared, blob);
    let target = node("target");
    assert_eq!(target.shared, 0);
    assert_eq!(
        target.freeable(),
        alloc(&r.join("target")) + alloc(&r.join("target/deps")) + alloc(&r.join("target/a"))
    );
    let f = alloc(&r.join("x/f"));
    assert_eq!(node("x").shared, f);
    assert_eq!(node("x").freeable(), alloc(&r.join("x")));
    assert_eq!(
        node("").shared,
        f,
        "only the outside link is shared at the root"
    );
}

#[test]
fn symlinks_are_never_followed() {
    let t = tempfile::tempdir().unwrap();
    let t = fs::canonicalize(t.path()).unwrap();
    let outside = t.join("outside");
    let root = t.join("root");
    fs::create_dir_all(outside.join("deep")).unwrap();
    write_file(&outside.join("deep/huge"), 4 << 20);
    fs::create_dir(&root).unwrap();
    symlink(&outside, root.join("to_dir")).unwrap();
    symlink(outside.join("deep/huge"), root.join("to_file")).unwrap();
    symlink("nowhere", root.join("dangling")).unwrap();
    symlink("loop", root.join("loop")).unwrap();
    symlink(".", root.join("self")).unwrap();

    let res = run(&[&root], &opts());
    let tot = res.totals();
    assert_eq!(tot.symlinks, 5);
    assert_eq!(tot.files, 0);
    assert_eq!(tot.dirs, 1);
    assert!(tot.allocated < 1 << 20, "target data was counted: {tot:?}");
    let link_bytes: u64 = ["to_dir", "to_file", "dangling", "loop", "self"]
        .iter()
        .map(|n| fs::symlink_metadata(root.join(n)).unwrap().size())
        .sum();
    assert_eq!(tot.apparent, link_bytes);
    assert_eq!(res.error_count, 0);
    assert!(res.dirs.iter().all(|d| d.path == root));

    // A root that is itself a symlink is counted as the link, not its target.
    let res = run(&[&root.join("to_dir")], &opts());
    assert_eq!(res.totals().symlinks, 1);
    assert_eq!(res.totals().files, 0);
    assert_eq!(res.roots[0].path, root.join("to_dir"));
}

#[test]
fn unreadable_directories_are_recorded() {
    if running_as_root() {
        eprintln!("skipped: root can read everything");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let r = r.as_path();
    let locked = r.join("locked");
    let noexec = r.join("noexec");
    fs::create_dir_all(locked.join("inner")).unwrap();
    write_file(&locked.join("inner/secret"), 256 << 10);
    fs::create_dir(&noexec).unwrap();
    for n in ["x", "y", "z"] {
        write_file(&noexec.join(n), 10);
    }
    write_file(&r.join("visible"), 1000);
    let locked_alloc = alloc(&locked);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _g1 = Chmod(locked.clone(), 0o755);
    fs::set_permissions(&noexec, fs::Permissions::from_mode(0o600)).unwrap();
    let _g2 = Chmod(noexec.clone(), 0o755);

    let res = run(&[r], &opts());
    assert_eq!(res.unreadable.len(), 2, "{:?}", res.unreadable);
    let l = res.unreadable.iter().find(|u| u.path == locked).unwrap();
    assert_eq!(l.reason, UnreadableReason::PermissionDenied);
    assert_eq!(l.known_bytes, locked_alloc);
    assert_eq!(l.owner_uid, rustix::process::geteuid().as_raw());
    let n = res.unreadable.iter().find(|u| u.path == noexec).unwrap();
    assert_eq!(n.reason, UnreadableReason::EntriesDenied);
    assert_eq!(n.entries_unknown, 3);
    // Visible data is still counted; the locked contents are not.
    let tot = res.totals();
    assert_eq!(tot.files, 1);
    assert_eq!(tot.apparent, 1000);
    // Permission problems are not "errors".
    assert_eq!(res.error_count, 0);
}

#[test]
fn nested_roots_are_not_double_counted() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    fs::create_dir(r.join("sub")).unwrap();
    write_file(&r.join("sub/f"), 8192);
    let roots =
        scan::prepare_roots(&[r.join("sub"), r.to_path_buf(), r.join("sub/.")], true).unwrap();
    assert_eq!(roots, vec![fs::canonicalize(r).unwrap()]);
    assert!(scan::prepare_roots(&[r.join("missing")], true).is_err());
}

/// Mounts stacked directly on `/dev` in this mount namespace.
fn dev_child_mounts() -> Vec<(PathBuf, String)> {
    let t = MountTable::read().unwrap();
    let Some(dev) = t.at(Path::new("/dev")) else {
        return Vec::new();
    };
    t.children_of(dev)
        .filter(|m| m.mount_point.parent() == Some(Path::new("/dev")))
        .map(|m| (m.mount_point.clone(), m.fstype.clone()))
        .collect()
}

#[test]
fn one_filesystem_skips_mount_points() {
    let kids = dev_child_mounts();
    if kids.is_empty() {
        eprintln!("skipped: no mounts directly below /dev here");
        return;
    }
    let res = run(&[Path::new("/dev")], &opts());
    for (mp, fstype) in &kids {
        let s = res
            .skipped_mounts
            .iter()
            .find(|s| &s.path == mp)
            .unwrap_or_else(|| {
                panic!(
                    "{} ({fstype}) not skipped: {:?}",
                    mp.display(),
                    res.skipped_mounts
                )
            });
        let want = if dwhy_core::mounts::is_virtual_fstype(fstype) {
            SkipReason::Virtual
        } else {
            SkipReason::OtherFilesystem
        };
        assert_eq!(s.reason, want, "{}", mp.display());
        assert!(
            res.dirs.iter().all(|d| !d.path.starts_with(mp)),
            "walked into {}",
            mp.display()
        );
    }
    // Only /dev's own filesystem was counted.
    let dev = fs::symlink_metadata("/dev").unwrap().dev();
    assert_eq!(res.per_dev.keys().copied().collect::<Vec<_>>(), vec![dev]);
}

#[test]
fn crossing_filesystems_still_skips_virtual_ones() {
    let kids = dev_child_mounts();
    if kids.is_empty() {
        eprintln!("skipped: no mounts directly below /dev here");
        return;
    }
    let o = ScanOptions {
        one_filesystem: false,
        ..opts()
    };
    let res = run(&[Path::new("/dev")], &o);
    for (mp, fstype) in &kids {
        let skipped = res.skipped_mounts.iter().find(|s| &s.path == mp);
        if dwhy_core::mounts::is_virtual_fstype(fstype) {
            assert_eq!(
                skipped.map(|s| s.reason),
                Some(SkipReason::Virtual),
                "{}",
                mp.display()
            );
        } else {
            assert!(skipped.is_none(), "{} should be entered", mp.display());
        }
    }
}

fn env(root: bool) -> ReportEnv {
    ReportEnv {
        host: "testhost".into(),
        uid: if root { 0 } else { 1000 },
        root,
        generated_at: "2026-11-15T00:00:00Z".into(),
        users: Vec::new(),
        deleted_open: DeletedOpenScan::default(),
        exe: "/usr/local/bin/dwhy".into(),
        docker_access: false,
    }
}

/// A fake mount table in which `root` is a filesystem's mount point.
fn table_with_mount_at(root: &Path) -> MountTable {
    let (ma, mi) = dev_of(root);
    MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw shared:1 - ext4 /dev/fake rw\n",
        root.display()
    ))
}

#[test]
fn unaccounted_is_df_used_minus_scanned_when_root_is_the_mount() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    write_file(&r.join("f"), 100 << 10);
    let mounts = table_with_mount_at(&r);
    let res = scan_with(std::slice::from_ref(&r), &mounts, true);
    let scanned = res.totals().allocated;
    let gib = 1u64 << 30;
    let stats = |_: &Path| {
        Some(FsStats {
            size: 10 * gib,
            used: scanned + 5 * gib,
            avail: 4 * gib,
        })
    };

    let mut caller = env(false);
    caller.exe = "/opt/Sean's tools/dwhy".into();
    let rep = account::build_scan_report(&res, &mounts, &caller, &stats);
    assert_eq!(rep.fs.len(), 1);
    let f = &rep.fs[0];
    assert!(f.full_coverage);
    assert_eq!(f.scanned, scanned);
    assert_eq!(f.unaccounted, Some(5 * gib));
    assert!(f.unaccounted_large);
    let rerun = f.rerun.as_deref().unwrap();
    assert!(
        rerun.starts_with(r"sudo '/opt/Sean'\''s tools/dwhy' scan "),
        "{rerun}"
    );
    assert!(rerun.contains(r.file_name().unwrap().to_str().unwrap()));

    // As root there is nothing to rerun with.
    let rep = account::build_scan_report(&res, &mounts, &env(true), &stats);
    assert_eq!(rep.fs[0].rerun, None);

    // A small gap is reported but not flagged.
    let small = |_: &Path| {
        Some(FsStats {
            size: 10 * gib,
            used: scanned + (100 << 20),
            avail: 4 * gib,
        })
    };
    let rep = account::build_scan_report(&res, &mounts, &env(false), &small);
    assert_eq!(rep.fs[0].unaccounted, Some(100 << 20));
    assert!(!rep.fs[0].unaccounted_large);
    assert_eq!(rep.fs[0].rerun, None);
}

#[test]
fn unaccounted_is_absent_for_a_subtree() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    fs::create_dir(r.join("sub")).unwrap();
    let mounts = table_with_mount_at(&r);
    let res = scan_with(&[r.join("sub")], &mounts, true);
    let stats = |_: &Path| {
        Some(FsStats {
            size: 100 << 30,
            used: 50 << 30,
            avail: 50 << 30,
        })
    };
    let rep = account::build_scan_report(&res, &mounts, &env(false), &stats);
    assert!(!rep.fs[0].full_coverage);
    assert_eq!(rep.fs[0].unaccounted, None);
    assert!(rep.fs[0].hints.is_empty());
    assert_eq!(rep.fs[0].rerun, None);
}

#[test]
fn unreadable_dirs_become_hints() {
    if running_as_root() {
        eprintln!("skipped: root can read everything");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let locked = r.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _g = Chmod(locked.clone(), 0o755);
    let mounts = table_with_mount_at(&r);
    let res = scan_with(std::slice::from_ref(&r), &mounts, true);
    let stats = |_: &Path| {
        Some(FsStats {
            size: 10 << 30,
            used: 8 << 30,
            avail: 2 << 30,
        })
    };
    // In the user's own home.
    let mut caller = env(false);
    caller.users = vec![dwhy_core::system::User {
        name: "me".into(),
        uid: caller.uid,
        home: r.clone(),
    }];
    let rep = account::build_scan_report(&res, &mounts, &caller, &stats);
    // The command and nothing else, to be run as it is.
    assert_eq!(
        rep.fs[0].rerun,
        Some(format!("sudo /usr/local/bin/dwhy scan {}", r.display()))
    );
    let h = &rep.fs[0].hints;
    assert_eq!(h.len(), 1, "{h:?}");
    assert_eq!(h[0].kind, HintKind::Unreadable);
    assert_eq!(h[0].path.as_deref(), Some(locked.to_str().unwrap()));
    assert_eq!(rep.scan.unreadable.count, 1);
}

/// The `major:minor` of the device holding `p`.
fn dev_of(p: &Path) -> (u32, u32) {
    let dev = fs::metadata(p).unwrap().dev();
    (
        dwhy_core::fsutil::dev_major(dev),
        dwhy_core::fsutil::dev_minor(dev),
    )
}

fn stats_used(used: u64) -> impl Fn(&Path) -> Option<FsStats> {
    move |_: &Path| {
        Some(FsStats {
            size: 100 << 30,
            used,
            avail: 1 << 30,
        })
    }
}

fn scan_with(roots: &[PathBuf], mounts: &MountTable, one_filesystem: bool) -> ScanResult {
    let o = ScanOptions {
        one_filesystem,
        ..opts()
    };
    scan::scan(roots, &o, mounts, &Progress::default()).unwrap()
}

#[test]
fn same_device_file_bind_is_skipped_in_both_modes() {
    let t = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(t.path()).unwrap();
    let bind = root.join("alias");
    // A bind alias does not raise st_nlink. Use two single-link files.
    write_file(&bind, 4096);
    write_file(&root.join("original"), 4096);
    let (ma, mi) = dev_of(&root);
    let mounts = MountTable::parse(&format!(
        "2 1 {ma}:{mi} /original {} rw - ext4 /dev/fake rw\n",
        bind.display()
    ));
    for one_filesystem in [true, false] {
        let res = scan_with(std::slice::from_ref(&root), &mounts, one_filesystem);
        assert_eq!(res.totals().files, 1);
        assert_eq!(res.totals().apparent, 4096);
        assert_eq!(res.skipped_mounts.len(), 1);
        assert_eq!(res.skipped_mounts[0].path, bind);
        assert_eq!(res.skipped_mounts[0].reason, SkipReason::BindMount);
    }
}

#[test]
fn subdirectory_bind_mount_is_not_full_coverage() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    write_file(&r.join("f"), 64 << 10);
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} /sub {} rw shared:1 - ext4 /dev/fake rw\n",
        r.display()
    ));
    let res = scan_with(std::slice::from_ref(&r), &mounts, true);
    let rep = account::build_scan_report(&res, &mounts, &env(false), &stats_used(50 << 30));
    assert_eq!(rep.fs.len(), 1);
    let f = &rep.fs[0];
    assert!(!f.full_coverage);
    assert_eq!(f.unaccounted, None);
    assert!(f.hints.is_empty());
    assert_eq!(f.rerun, None);
}

#[test]
fn bind_mount_and_whole_filesystem_report_the_whole_mount() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let (whole, bind) = (r.join("whole"), r.join("bind"));
    fs::create_dir_all(whole.join("sub")).unwrap();
    fs::create_dir(&bind).unwrap();
    write_file(&whole.join("f"), 64 << 10);
    // What the bind mount shows is also under whole/sub: stand-ins for
    // the same blocks, and one hardlinked inode seen through both.
    write_file(&whole.join("sub/g"), 32 << 10);
    write_file(&bind.join("g"), 32 << 10);
    write_file(&whole.join("sub/h"), 16 << 10);
    fs::hard_link(whole.join("sub/h"), bind.join("h")).unwrap();
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw - ext4 /dev/fake rw\n2 1 {ma}:{mi} /sub {} rw - ext4 /dev/fake rw\n",
        whole.display(),
        bind.display()
    ));
    // The bind mount first, so the whole-filesystem root has to upgrade it.
    let res = scan_with(&[bind.clone(), whole.clone()], &mounts, true);
    // `df` counts each block once, and the whole-filesystem walk reached
    // every one, including the inode the tree attributes to bind/h.
    let scanned: u64 = ["", "f", "sub", "sub/g", "sub/h"]
        .iter()
        .map(|p| alloc(&whole.join(p)))
        .sum();
    assert!(res.totals().allocated > scanned);
    let gib = 1u64 << 30;
    let rep =
        account::build_scan_report(&res, &mounts, &env(false), &stats_used(scanned + 5 * gib));
    assert_eq!(rep.fs.len(), 1, "{:?}", rep.fs);
    let f = &rep.fs[0];
    assert_eq!(f.mount, whole.to_str().unwrap());
    assert!(f.full_coverage);
    assert_eq!(f.scanned, scanned);
    assert_eq!(f.unaccounted, Some(5 * gib));
    let rerun = f.rerun.as_deref().unwrap();
    assert!(rerun.ends_with(whole.to_str().unwrap()), "{rerun}");
}

#[test]
fn crossed_subdirectory_bind_mount_is_not_full_coverage() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let c = r.join("c");
    fs::create_dir(&c).unwrap();
    let (ma, mi) = dev_of(&r);
    for (bind_root, want_full) in [("/sub", false), ("/", true)] {
        let mounts = MountTable::parse(&format!(
            "1 0 {ma}:{mi} / {} rw - ext4 /dev/fake rw\n2 1 0:99 {bind_root} {} rw - ext4 /dev/other rw\n",
            r.display(),
            c.display()
        ));
        let mut res = scan_with(std::slice::from_ref(&r), &mounts, false);
        // Pretend `c` is the other device's mount point, entered while
        // crossing filesystems.
        let other = dwhy_core::fsutil::makedev(0, 99);
        res.per_dev.insert(
            other,
            Totals {
                allocated: 1 << 20,
                ..Totals::default()
            },
        );
        res.dev_mounts.insert(other, 2);
        res.entered_mounts.insert(2);
        let rep = account::build_scan_report(&res, &mounts, &env(false), &stats_used(10 << 30));
        assert_eq!(rep.fs.len(), 2, "{:?}", rep.fs);
        assert!(rep.fs[0].full_coverage);
        let f = &rep.fs[1];
        assert_eq!(f.mount, c.to_str().unwrap());
        assert_eq!(f.scanned, 1 << 20);
        assert_eq!(f.full_coverage, want_full, "{bind_root}");
        assert_eq!(f.unaccounted.is_some(), want_full, "{bind_root}");
    }
}

#[track_caller]
fn assert_full_coverage(res: &ScanResult, mounts: &MountTable, scanned: u64) {
    let gib = 1u64 << 30;
    let rep = account::build_scan_report(res, mounts, &env(false), &stats_used(scanned + 5 * gib));
    assert_eq!(rep.fs.len(), 1, "{:?}", rep.fs);
    let f = &rep.fs[0];
    assert!(f.full_coverage);
    assert_eq!(f.scanned, scanned);
    assert_eq!(f.unaccounted, Some(5 * gib));
}

#[test]
fn apfs_data_root_adds_files_outside_firmlinks_once() {
    // The walker already leaves firmlinked directories out of the Data
    // walk. Model the remaining two disjoint trees with one shared inode.
    let (_temp, root) = common::base();
    let system = root.join("system");
    let data = root.join("data");
    fs::create_dir(&system).unwrap();
    fs::create_dir(&data).unwrap();
    write_file(&system.join("f"), 64 << 10);
    fs::hard_link(system.join("f"), data.join("link")).unwrap();
    write_file(&data.join("other"), 32 << 10);
    let (ma, mi) = dev_of(&root);
    let mut mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / / ro - apfs /dev/disk3s1s1 ro\n\
         2 1 {ma}:{mi} / /System/Volumes/Data rw - apfs /dev/disk3s5 rw\n",
    ));
    mounts.firmlinks.push("/Users".into());
    let mut res = scan_with(&[system, data], &mounts, true);
    res.roots[0].path = "/".into();
    res.roots[1].path = "/System/Volumes/Data".into();
    assert_full_coverage(&res, &mounts, res.totals().allocated);
}

#[test]
fn root_hidden_from_the_whole_filesystem_root_is_counted_too() {
    // btrfs top level at `r`, its subvolume `home` mounted over its own
    // location at r/home: the walk of `r` stops at that mount point, so
    // only the r/home root sees what is there, and `df` counts it once.
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let home = r.join("home");
    fs::create_dir(&home).unwrap();
    write_file(&r.join("f"), 64 << 10);
    write_file(&home.join("g"), 32 << 10);
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw - btrfs /dev/fake rw,subvol=/\n2 1 {ma}:{mi} /home {} rw - btrfs /dev/fake rw,subvol=/home\n",
        r.display(),
        home.display()
    ));
    let res = scan_with(&[r.clone(), home.clone()], &mounts, true);
    let scanned: u64 = ["", "f", "home", "home/g"]
        .iter()
        .map(|p| alloc(&r.join(p)))
        .sum();
    assert_full_coverage(&res, &mounts, scanned);
}

#[test]
fn roots_showing_the_same_hidden_part_are_counted_once() {
    // As above, with subvolume `home` mounted again at r/h and its
    // subdirectory x bind-mounted at r/x (copies stand in for the same
    // blocks): all three show what the walk of `r` could not reach, and
    // `df` counts it once.
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let (home, again, sub) = (r.join("home"), r.join("h"), r.join("x"));
    for d in [home.join("x"), again.join("x"), sub.clone()] {
        fs::create_dir_all(d).unwrap();
    }
    write_file(&r.join("f"), 64 << 10);
    for d in [&home, &again] {
        write_file(&d.join("g"), 32 << 10);
        write_file(&d.join("x/k"), 16 << 10);
    }
    write_file(&sub.join("k"), 16 << 10);
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw - btrfs /dev/fake rw,subvol=/\n\
         2 1 {ma}:{mi} /home {} rw - btrfs /dev/fake rw,subvol=/home\n\
         3 1 {ma}:{mi} /home {} rw - btrfs /dev/fake rw,subvol=/home\n\
         4 1 {ma}:{mi} /home/x {} rw - btrfs /dev/fake rw,subvol=/home\n",
        r.display(),
        home.display(),
        again.display(),
        sub.display()
    ));
    let res = scan_with(&[r.clone(), home.clone(), again, sub], &mounts, true);
    let scanned: u64 = ["", "f", "home", "home/g", "home/x", "home/x/k"]
        .iter()
        .map(|p| alloc(&r.join(p)))
        .sum();
    assert_full_coverage(&res, &mounts, scanned);
}

#[test]
fn root_hidden_inside_another_hidden_root_is_counted_too() {
    // btrfs top level at `r`, subvolume `home` mounted at r/home and its
    // nested subvolume `home/x` mounted at r/home/x: the walk of `r` stops
    // at r/home and the walk of r/home at r/home/x, so each part is seen by
    // one root only, and `df` counts each once.
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let (home, x) = (r.join("home"), r.join("home/x"));
    fs::create_dir_all(&x).unwrap();
    write_file(&r.join("f"), 64 << 10);
    write_file(&home.join("g"), 32 << 10);
    write_file(&x.join("k"), 16 << 10);
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw - btrfs /dev/fake rw,subvol=/\n\
         2 1 {ma}:{mi} /home {} rw - btrfs /dev/fake rw,subvol=/home\n\
         3 2 {ma}:{mi} /home/x {} rw - btrfs /dev/fake rw,subvol=/home/x\n",
        r.display(),
        home.display(),
        x.display()
    ));
    let res = scan_with(&[r.clone(), home.clone(), x.clone()], &mounts, true);
    let scanned: u64 = ["", "f", "home", "home/g", "home/x", "home/x/k"]
        .iter()
        .map(|p| alloc(&r.join(p)))
        .sum();
    assert_full_coverage(&res, &mounts, scanned);
}

#[test]
fn root_the_whole_filesystem_root_reaches_elsewhere_is_not_counted_twice() {
    // The same, but the subvolume lives at /@home and is mounted at
    // r/home: the walk of `r` reaches it at r/@home (here a copy stands in
    // for the same blocks), so the r/home root adds nothing new.
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let (home, at) = (r.join("home"), r.join("@home"));
    fs::create_dir(&home).unwrap();
    fs::create_dir(&at).unwrap();
    write_file(&r.join("f"), 64 << 10);
    write_file(&home.join("g"), 32 << 10);
    write_file(&at.join("g"), 32 << 10);
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} / {} rw - btrfs /dev/fake rw,subvol=/\n2 1 {ma}:{mi} /@home {} rw - btrfs /dev/fake rw,subvol=/@home\n",
        r.display(),
        home.display()
    ));
    let res = scan_with(&[r.clone(), home.clone()], &mounts, true);
    let scanned: u64 = ["", "f", "@home", "@home/g"]
        .iter()
        .map(|p| alloc(&r.join(p)))
        .sum();
    assert_full_coverage(&res, &mounts, scanned);
}

#[test]
fn entered_whole_mount_is_not_full_coverage_when_reached_another_way_too() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    write_file(&r.join("f"), 64 << 10);
    let top = r.join("top");
    // The root is a subvolume or subdirectory of filesystem 0:27, whose
    // whole mount at `top` the walk then enters: `df` counts the root's
    // blocks once, but both walks reached them.
    for (fstype, root_dir) in [("btrfs", "/@"), ("ext4", "/x")] {
        let mounts = MountTable::parse(&format!(
            "1 0 0:27 {root_dir} {} rw - {fstype} /dev/fake rw\n2 1 0:27 / {} rw - {fstype} /dev/fake rw\n",
            r.display(),
            top.display()
        ));
        let mut res = scan_with(std::slice::from_ref(&r), &mounts, false);
        let other = dwhy_core::fsutil::makedev(0, 28);
        res.per_dev.insert(
            other,
            Totals {
                allocated: 1 << 20,
                ..Totals::default()
            },
        );
        res.dev_mounts.insert(other, 2);
        res.entered_mounts.insert(2);
        let rep = account::build_scan_report(&res, &mounts, &env(false), &stats_used(10 << 30));
        assert_eq!(rep.fs.len(), 1, "{:?}", rep.fs);
        let f = &rep.fs[0];
        assert!(!f.full_coverage, "{fstype}");
        assert_eq!(f.unaccounted, None, "{fstype}");
        assert!(f.hints.is_empty(), "{fstype}");
    }
}

#[test]
fn btrfs_subvolume_mounted_as_root_is_not_full_coverage() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    let (ma, mi) = dev_of(&r);
    let mounts = MountTable::parse(&format!(
        "1 0 {ma}:{mi} /@ {} rw - btrfs /dev/fake rw,subvol=/@\n",
        r.display()
    ));
    let res = scan_with(std::slice::from_ref(&r), &mounts, true);
    let rep = account::build_scan_report(&res, &mounts, &env(false), &stats_used(50 << 30));
    assert_eq!(rep.fs.len(), 1);
    assert!(!rep.fs[0].full_coverage);
    assert_eq!(rep.fs[0].unaccounted, None);
    assert!(rep.fs[0].hints.is_empty());
}

#[test]
fn btrfs_subvolume_devices_are_one_filesystem() {
    let t = tempfile::tempdir().unwrap();
    let r = fs::canonicalize(t.path()).unwrap();
    // The mount table names the filesystem 0:27; its top-level subvolume
    // is 0:28 and a nested subvolume 0:31, as btrfs reports in st_dev.
    let mounts = MountTable::parse(&format!(
        "1 0 0:27 / {} rw - btrfs /dev/fake rw,subvol=/\n",
        r.display()
    ));
    let mut res = scan_with(std::slice::from_ref(&r), &mounts, true);
    let (top, nested, elsewhere) = (
        dwhy_core::fsutil::makedev(0, 28),
        dwhy_core::fsutil::makedev(0, 31),
        dwhy_core::fsutil::makedev(0, 77),
    );
    let mb = |n: u64| Totals {
        allocated: n << 20,
        ..Totals::default()
    };
    res.roots[0].dev = top;
    res.per_dev = [(top, mb(3)), (nested, mb(5))].into_iter().collect();
    res.roots[0].per_dev = res.per_dev.clone();
    res.dev_mounts = [(top, 1), (nested, 1)].into_iter().collect();
    let unreadable = |p: PathBuf, dev| UnreadableRecord {
        path: p,
        dev,
        reason: UnreadableReason::PermissionDenied,
        entries_unknown: 0,
        known_bytes: 4096,
        owner_uid: 0,
    };
    res.unreadable = vec![
        unreadable(r.join("a"), top),
        unreadable(r.join("sub/b"), nested),
    ];
    let mut e = env(false);
    e.deleted_open.processes_unreadable = 4;
    for (dev, files, bytes) in [(top, 1, 1000), (nested, 2, 2000), (elsewhere, 7, 7000)] {
        e.deleted_open.per_dev.insert(
            dev,
            DeletedOpen {
                files,
                bytes,
                processes_unreadable: 0,
            },
        );
    }
    let used = 2u64 << 30;
    let rep = account::build_scan_report(&res, &mounts, &e, &stats_used(used));
    assert_eq!(rep.fs.len(), 1, "{:?}", rep.fs);
    let f = &rep.fs[0];
    assert_eq!(f.mount, r.to_str().unwrap());
    assert!(f.full_coverage);
    assert_eq!(f.scanned, 8 << 20);
    assert_eq!(f.unaccounted, Some(used - (8 << 20)));
    assert_eq!(
        f.deleted_open,
        DeletedOpen {
            files: 3,
            bytes: 3000,
            processes_unreadable: 4,
        }
    );
    let unread: u64 = f
        .hints
        .iter()
        .filter(|h| h.kind == HintKind::Unreadable)
        .map(|h| h.unreadable_dirs)
        .sum();
    assert_eq!(unread, 2, "{:?}", f.hints);
    assert!(f.hints.iter().any(|h| h.kind == HintKind::DeletedOpen));
}
