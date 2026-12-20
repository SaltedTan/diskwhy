//! Growth: comparing two snapshots (`dwhy diff`), growth over a window
//! (`dwhy watch`) and growth on findings. Snapshots are built by hand (Docker
//! figures from fixed `/system/df` bodies); no scan or daemon is involved.

use std::collections::HashMap;

use dwhy_core::growth::{self, per_day};
use dwhy_core::report::{
    Action, ActionKind, Change, ChangeKind, DockerUsage, Finding, Rate, Recovery, SCHEMA, Snapshot,
    SnapshotContainer, SnapshotDir, SnapshotDocker, SnapshotFinding, SnapshotFs, SnapshotImage,
    SnapshotScan, SnapshotVolume, Tier, Tool, UsageLine,
};
use dwhy_core::{docker, explain, snapshot};

const M: u64 = 1 << 20;
const G: u64 = 1 << 30;
const TWO_DAYS: i64 = 2 * 86_400;

fn snap(created_at: &str, roots: &[&str], detectors: &[&str]) -> Snapshot {
    Snapshot {
        schema: SCHEMA.into(),
        tool: Tool::current(),
        host: "testhost".into(),
        uid: 1000,
        created_at: created_at.into(),
        scan: SnapshotScan {
            roots: roots.iter().map(|r| r.to_string()).collect(),
            one_filesystem: true,
            min_dir_bytes: 100 * M,
            totals: Default::default(),
            detectors: detectors.iter().map(|d| d.to_string()).collect(),
            skipped_mounts: Vec::new(),
        },
        dirs: Vec::new(),
        fs: Vec::new(),
        docker: None,
        findings: Vec::new(),
    }
}

fn dirs(list: &[(&str, u64)]) -> Vec<SnapshotDir> {
    list.iter()
        .map(|&(path, allocated)| SnapshotDir {
            path: path.into(),
            allocated,
            apparent: allocated,
            files: 1,
        })
        .collect()
}

fn fs_used(used: u64) -> Vec<SnapshotFs> {
    vec![SnapshotFs {
        mount: "/".into(),
        fstype: "ext4".into(),
        size: 100 * G,
        used,
        avail: 100 * G - used,
        scanned: used,
    }]
}

fn sfinding(id: &str, detector: &str, path: &str, bytes: u64) -> SnapshotFinding {
    SnapshotFinding {
        id: id.into(),
        detector: detector.into(),
        path: path.into(),
        bytes,
        tier: Tier::Rebuildable,
    }
}

fn docker(
    images: &[(&str, &[&str], u64)],
    containers: &[(&str, &str, Option<u64>)],
    volumes: &[(&str, Option<u64>)],
    build_cache: u64,
) -> SnapshotDocker {
    let line = |bytes| UsageLine {
        count: 1,
        active: 0,
        bytes,
    };
    SnapshotDocker {
        usage: DockerUsage {
            root_dir: "/var/lib/docker".into(),
            containerd_image_store: false,
            images: line(0),
            containers: line(0),
            volumes: line(0),
            build_cache: line(build_cache),
            total: 0,
        },
        images: images
            .iter()
            .map(|&(id, tags, bytes)| SnapshotImage {
                id: id.into(),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                bytes,
            })
            .collect(),
        containers: containers
            .iter()
            .map(|&(id, name, bytes)| SnapshotContainer {
                id: id.into(),
                name: name.into(),
                image: "img".into(),
                state: "running".into(),
                bytes,
            })
            .collect(),
        volumes: volumes
            .iter()
            .map(|&(name, bytes)| SnapshotVolume {
                name: name.into(),
                bytes,
                created_at: None,
            })
            .collect(),
    }
}

/// (name, before, after, change, at_least) of one change.
type Row<'a> = (&'a str, Option<u64>, Option<u64>, i64, bool);

/// Each change as a [`Row`], in order.
fn rows(v: &[Change]) -> Vec<Row<'_>> {
    v.iter()
        .map(|c| (c.name.as_str(), c.before, c.after, c.change, c.at_least))
        .collect()
}

fn no_tree(_: &str) -> Option<u64> {
    None
}

#[test]
fn diff_ranks_changes_by_rate_and_attributes_dirs_to_the_deepest() {
    let mut old = snap(
        "2026-11-14T00:00:00Z",
        &["/h"],
        &["cargo-target", "docker-volume", "user-cache"],
    );
    old.dirs = dirs(&[
        ("/h", 1000 * M),
        ("/h/a", 500 * M),
        ("/h/a/pg", 400 * M),
        ("/h/b", 300 * M),
        ("/h/gone", 200 * M),
        ("/h/shrink", 150 * M),
    ]);
    old.fs = fs_used(10 * G);
    old.docker = Some(docker(
        &[
            ("sha256:aaaa", &["pg:16"], 400 * M),
            ("sha256:bbbb", &["old:1"], 100 * M),
        ],
        &[("c1", "db", Some(4096)), ("c2", "unsized", None)],
        &[("pgdata", Some(G)), ("blind", None)],
        500 * M,
    ));
    old.findings = vec![
        sfinding("f_target", "cargo-target", "/h/a/target", 300 * M),
        sfinding("f_vol", "docker-volume", "docker://volume/pgdata", G),
        sfinding("f_cache", "user-cache", "/h/.cache", 200 * M),
        sfinding("f_oldtarget", "cargo-target", "/h/old/target", 100 * M),
    ];

    let mut new = snap(
        "2026-11-16T00:00:00Z",
        &["/h"],
        &["cargo-target", "docker-volume", "go-build"],
    );
    // /h/shrink fell below the threshold and is not recorded; /h/gone is gone.
    new.dirs = dirs(&[
        ("/h", 1360 * M),
        ("/h/a", 900 * M),
        ("/h/a/pg", 800 * M),
        ("/h/b", 310 * M),
        ("/h/new", 250 * M),
    ]);
    new.fs = fs_used(10 * G + 512 * M);
    new.docker = Some(docker(
        &[
            ("sha256:aaaa", &["pg:16"], 400 * M),
            ("sha256:cccc0123456789abcdef", &[], 200 * M),
        ],
        &[("c1", "db", Some(60 * M)), ("c2", "unsized", Some(90 * M))],
        &[
            ("pgdata", Some(3 * G)),
            ("blind", Some(70 * M)),
            ("small", Some(20 * M)),
        ],
        500 * M,
    ));
    new.findings = vec![
        sfinding("f_target", "cargo-target", "/h/a/target", 500 * M),
        sfinding("f_vol", "docker-volume", "docker://volume/pgdata", 3 * G),
        sfinding("f_newtarget", "cargo-target", "/h/new/target", 120 * M),
        sfinding("f_go", "go-build", "/h/.cache/go-build", 900 * M),
    ];
    let now: HashMap<&str, u64> = [("/h/shrink", 50 * M)].into();
    let size_now = |p: &str| now.get(p).copied();

    let d = growth::diff(
        &old,
        Some("old-id".into()),
        "/s/old-id.json.gz".into(),
        &new,
        &size_now,
        50 * M,
    );
    assert_eq!(d.schema, SCHEMA);
    assert_eq!(d.elapsed_secs, TWO_DAYS);
    assert_eq!(d.since.id.as_deref(), Some("old-id"));
    assert_eq!(d.since.created_at, "2026-11-14T00:00:00Z");
    assert_eq!(d.since.min_dir_bytes, 100 * M);
    assert_eq!(d.generated_at, "2026-11-16T00:00:00Z");

    assert_eq!(
        rows(&d.fs),
        [(
            "/",
            Some(10 * G),
            Some(10 * G + 512 * M),
            512 * M as i64,
            false
        )]
    );
    assert_eq!(d.fs[0].kind, ChangeKind::Fs);
    assert_eq!(d.fs[0].bytes_per_day, 256 * M as i64);

    // /h and /h/a are left out: /h/a/pg holds most of their growth.
    // /h/b changed by less than --min-change. /h/new was under the
    // snapshot's 100M threshold, so its growth is a lower bound.
    assert_eq!(
        rows(&d.dirs),
        [
            (
                "/h/a/pg",
                Some(400 * M),
                Some(800 * M),
                400 * M as i64,
                false
            ),
            ("/h/new", None, Some(250 * M), 150 * M as i64, true),
            (
                "/h/shrink",
                Some(150 * M),
                Some(50 * M),
                -(100 * M as i64),
                false
            ),
            ("/h/gone", Some(200 * M), None, -(200 * M as i64), false),
        ]
    );
    assert!(d.dirs.iter().all(|c| c.kind == ChangeKind::Dir));
    assert_eq!(d.dirs[0].bytes_per_day, 200 * M as i64);
    for c in d
        .dirs
        .iter()
        .chain(&d.docker)
        .chain(&d.findings)
        .chain(&d.fs)
    {
        assert_eq!(c.bytes_per_day, per_day(c.change, TWO_DAYS), "{}", c.name);
    }

    // The unchanged image and build cache, the small volume, and objects
    // whose size was not computed on one side are left out.
    assert!(d.docker_compared);
    assert_eq!(
        rows(&d.docker),
        [
            ("pgdata", Some(G), Some(3 * G), 2 * G as i64, false),
            ("cccc01234567", None, Some(200 * M), 200 * M as i64, false),
            (
                "db",
                Some(4096),
                Some(60 * M),
                (60 * M - 4096) as i64,
                false
            ),
            ("old:1", Some(100 * M), None, -(100 * M as i64), false),
        ]
    );
    let kinds: Vec<ChangeKind> = d.docker.iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        [
            ChangeKind::Volume,
            ChangeKind::Image,
            ChangeKind::Container,
            ChangeKind::Image
        ]
    );
    assert_eq!(
        d.docker[1].id.as_deref(),
        Some("sha256:cccc0123456789abcdef")
    );
    assert_eq!(d.docker[2].id.as_deref(), Some("c1"));
    assert_eq!(d.docker[0].id, None);

    // user-cache did not run now and go-build did not run then: their
    // findings are not compared.
    assert_eq!(
        rows(&d.findings),
        [
            (
                "docker://volume/pgdata",
                Some(G),
                Some(3 * G),
                2 * G as i64,
                false
            ),
            (
                "/h/a/target",
                Some(300 * M),
                Some(500 * M),
                200 * M as i64,
                false
            ),
            ("/h/new/target", None, Some(120 * M), 120 * M as i64, false),
            (
                "/h/old/target",
                Some(100 * M),
                None,
                -(100 * M as i64),
                false
            ),
        ]
    );
    assert_eq!(d.findings[1].id.as_deref(), Some("f_target"));
    assert_eq!(d.findings[1].detector.as_deref(), Some("cargo-target"));
    assert_eq!(
        d.notes,
        [
            "findings not compared (detector ran on one side only): go-build, user-cache",
            THRESHOLD_NOTE
        ]
    );
}

#[test]
fn only_paths_inside_both_scans_are_compared() {
    let mut old = snap("2026-11-15T00:00:00Z", &["/h"], &["cargo-target"]);
    old.dirs = dirs(&[("/h", 1000 * M), ("/h/a", 500 * M), ("/h/b", 300 * M)]);
    old.findings = vec![
        sfinding("f_a", "cargo-target", "/h/a/target", 200 * M),
        sfinding("f_b", "cargo-target", "/h/b/target", 200 * M),
    ];
    let mut new = snap("2026-11-16T00:00:00Z", &["/h/a", "/srv"], &["cargo-target"]);
    new.dirs = dirs(&[("/h/a", 700 * M), ("/srv", 400 * M)]);
    new.findings = vec![sfinding("f_a", "cargo-target", "/h/a/target", 300 * M)];

    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(
        rows(&d.dirs),
        [("/h/a", Some(500 * M), Some(700 * M), 200 * M as i64, false)]
    );
    assert_eq!(
        rows(&d.findings),
        [(
            "/h/a/target",
            Some(200 * M),
            Some(300 * M),
            100 * M as i64,
            false
        )]
    );
    assert_eq!(d.since.roots, ["/h"]);
    assert_eq!(d.roots, ["/h/a", "/srv"]);
}

const HOME_NOTE: &str = "not compared, because one side did not enter these mount points: /home";

/// What `diff` says about the directories `snap` leaves out (100M).
const THRESHOLD_NOTE: &str =
    "directories under 100.0M are not recorded in snapshots and are not compared";

#[test]
fn diff_notes_the_snapshot_directory_threshold_last() {
    let mut old = snap("2026-11-15T00:00:00Z", &["/h"], &[]);
    let mut new = snap("2026-11-16T00:00:00Z", &["/h"], &[]);
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 0);
    assert_eq!(d.notes.last().map(String::as_str), Some(THRESHOLD_NOTE));
    assert_eq!(d.notes.iter().filter(|n| **n == THRESHOLD_NOTE).count(), 1);

    // The larger threshold of the two sides is the one named.
    old.scan.min_dir_bytes = 0;
    new.scan.min_dir_bytes = 2 * M;
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 0);
    assert_eq!(
        d.notes.last().map(String::as_str),
        Some("directories under 2.0M are not recorded in snapshots and are not compared")
    );

    // Snapshots that record every directory say nothing about it.
    new.scan.min_dir_bytes = 0;
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 0);
    assert!(
        !d.notes.iter().any(|n| n.starts_with("directories under")),
        "{:?}",
        d.notes
    );
}

/// The notes about mount points (Docker and threshold notes left out).
fn mount_notes(d: &dwhy_core::report::DiffReport) -> Vec<&str> {
    d.notes
        .iter()
        .map(String::as_str)
        .filter(|n| !n.starts_with("Docker") && *n != THRESHOLD_NOTE)
        .collect()
}

fn skipping(mut s: Snapshot, mounts: &[&str]) -> Snapshot {
    s.scan.skipped_mounts = mounts.iter().map(|m| m.to_string()).collect();
    s
}

#[test]
fn a_mount_the_snapshot_did_not_enter_is_not_reported_as_new() {
    // `dwhy scan / --snapshot` with -x never enters /home, its own
    // filesystem; `dwhy diff ~ --since <that id>` then rescans ~.
    let mut old = skipping(
        snap("2026-11-15T00:00:00Z", &["/"], &["cargo-target"]),
        &["/home", "/proc"],
    );
    old.dirs = dirs(&[("/", 50 * G), ("/usr", 10 * G)]);
    let mut new = snap("2026-11-16T00:00:00Z", &["/home/u"], &["cargo-target"]);
    new.dirs = dirs(&[("/home/u", 5 * G), ("/home/u/.cache", 2 * G)]);
    new.findings = vec![sfinding("f_t", "cargo-target", "/home/u/p/target", G)];

    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(rows(&d.dirs), []);
    assert_eq!(rows(&d.findings), []);
    assert_eq!(mount_notes(&d), [HOME_NOTE]);
}

#[test]
fn a_mount_the_rescan_did_not_enter_is_not_reported_as_gone() {
    // A snapshot of ~, then `dwhy diff / --since <id>` with -x: the
    // rescan stops at /home and finds nothing below it.
    let mut old = snap("2026-11-15T00:00:00Z", &["/home/u"], &["cargo-target"]);
    old.dirs = dirs(&[("/home/u", 5 * G), ("/home/u/.cache", 2 * G)]);
    old.findings = vec![sfinding("f_t", "cargo-target", "/home/u/p/target", G)];
    let mut new = skipping(
        snap("2026-11-16T00:00:00Z", &["/"], &["cargo-target"]),
        &["/home"],
    );
    new.dirs = dirs(&[("/", 50 * G)]);

    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(rows(&d.dirs), []);
    assert_eq!(rows(&d.findings), []);
    assert_eq!(mount_notes(&d), [HOME_NOTE]);
}

#[test]
fn a_mount_entered_on_one_side_only_leaves_out_the_dirs_above_it() {
    // Same roots, but the snapshot was -x and the rescan crossed into
    // /home. Both left out /proc, which changes nothing.
    let mut old = skipping(
        snap("2026-11-15T00:00:00Z", &["/"], &["cargo-target"]),
        &["/home", "/proc"],
    );
    old.dirs = dirs(&[("/", 50 * G), ("/usr", 10 * G)]);
    old.findings = vec![sfinding("f_u", "cargo-target", "/usr/src/x/target", G)];
    let mut new = skipping(
        snap("2026-11-16T00:00:00Z", &["/"], &["cargo-target"]),
        &["/proc"],
    );
    new.scan.one_filesystem = false;
    new.dirs = dirs(&[("/", 82 * G), ("/usr", 12 * G), ("/home", 30 * G)]);
    new.findings = vec![
        sfinding("f_u", "cargo-target", "/usr/src/x/target", 2 * G),
        sfinding("f_t", "cargo-target", "/home/u/p/target", G),
    ];

    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(
        rows(&d.dirs),
        [("/usr", Some(10 * G), Some(12 * G), 2 * G as i64, false)]
    );
    assert_eq!(
        rows(&d.findings),
        [("/usr/src/x/target", Some(G), Some(2 * G), G as i64, false)]
    );
    assert_eq!(mount_notes(&d), [HOME_NOTE]);

    // With the same mounts skipped on both sides, / is compared.
    let mut new = skipping(new, &["/home", "/proc"]);
    new.scan.one_filesystem = true;
    new.findings.pop();
    new.dirs = dirs(&[("/", 54 * G), ("/usr", 12 * G)]);
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(
        rows(&d.dirs),
        [
            ("/", Some(50 * G), Some(54 * G), 4 * G as i64, false),
            ("/usr", Some(10 * G), Some(12 * G), 2 * G as i64, false)
        ]
    );
    assert_eq!(mount_notes(&d), [] as [&str; 0]);
}

#[test]
fn with_the_same_x_a_mount_skipped_on_one_side_leaves_the_dirs_above_it_compared() {
    // Both -x on /. A snap refresh mounted /snap/x/1 between the scans, and
    // the snapshot was saved before skipped mounts were recorded: neither
    // side's totals include what any of those mounts hold.
    let mut old = snap("2026-11-15T00:00:00Z", &["/"], &["cargo-target"]);
    old.dirs = dirs(&[("/", 50 * G), ("/snap", 4 * G), ("/usr", 10 * G)]);
    let mut new = skipping(
        snap("2026-11-16T00:00:00Z", &["/"], &["cargo-target"]),
        &["/home", "/proc", "/snap/x/1"],
    );
    new.dirs = dirs(&[("/", 56 * G), ("/snap", 7 * G), ("/usr", 13 * G)]);

    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(
        rows(&d.dirs),
        [
            ("/", Some(50 * G), Some(56 * G), 6 * G as i64, false),
            ("/snap", Some(4 * G), Some(7 * G), 3 * G as i64, false),
            ("/usr", Some(10 * G), Some(13 * G), 3 * G as i64, false)
        ]
    );
    assert_eq!(mount_notes(&d), [] as [&str; 0]);
}

#[test]
fn a_root_inside_a_skipped_mount_is_walked() {
    // Roots / and /home with -x: the walk of / skips /home, which is
    // walked as a root of its own.
    let mut old = skipping(
        snap("2026-11-15T00:00:00Z", &["/", "/home"], &["cargo-target"]),
        &["/home"],
    );
    old.dirs = dirs(&[("/home/u", 5 * G)]);
    let mut new = old.clone();
    new.created_at = "2026-11-16T00:00:00Z".into();
    new.dirs = dirs(&[("/home/u", 6 * G)]);
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 10 * M);
    assert_eq!(
        rows(&d.dirs),
        [("/home/u", Some(5 * G), Some(6 * G), G as i64, false)]
    );
    assert_eq!(mount_notes(&d), [] as [&str; 0]);
}

#[test]
fn docker_is_compared_only_when_both_sides_have_it() {
    let old = snap("2026-11-15T00:00:00Z", &["/h"], &[]);
    let mut new = snap("2026-11-16T00:00:00Z", &["/h"], &[]);
    new.docker = Some(docker(&[("sha256:aa", &["x:1"], G)], &[], &[], 0));
    let d = growth::diff(&old, None, "f".into(), &new, &no_tree, 0);
    assert!(!d.docker_compared);
    assert!(d.docker.is_empty());
    assert_eq!(
        d.notes,
        [
            "Docker not compared: the snapshot has no Docker figures",
            THRESHOLD_NOTE
        ]
    );
    let d = growth::diff(&new, None, "f".into(), &old, &no_tree, 0);
    assert!(!d.docker_compared);
    assert!(d.notes[0].starts_with("Docker not compared: no Docker figures now"));
}

fn finding(id: &str, bytes: u64) -> Finding {
    Finding {
        snap_type: None,
        file_identity: None,
        id: id.into(),
        detector: "cargo-target".into(),
        probe: None,
        evidence: None,
        path: format!("/h/{id}"),
        bytes,
        nested_bytes: None,
        last_modified: None,
        growth: None,
        tier: Tier::Rebuildable,
        reason: "r".into(),
        guards: Vec::new(),
        action: Action {
            kind: ActionKind::RemovePath,
            text: "t".into(),
            argv: None,
        },
        recovery: Recovery {
            cost: "c".into(),
            how: None,
        },
    }
}

#[test]
fn findings_get_growth_from_an_older_snapshot_by_id() {
    let mut old = snap("2026-11-15T12:00:00Z", &["/h"], &["cargo-target"]);
    old.findings = vec![
        sfinding("f_grew", "cargo-target", "/h/f_grew", 100 * M),
        sfinding("f_shrank", "cargo-target", "/h/f_shrank", 300 * M),
    ];
    let mut findings = vec![
        finding("f_grew", 400 * M),
        finding("f_shrank", 200 * M),
        finding("f_new", 50 * M),
    ];
    growth::fill_growth(&mut findings, &old, "2026-11-16T00:00:00Z");
    let g: Vec<Option<(i64, &str)>> = findings
        .iter()
        .map(|f| {
            f.growth
                .as_ref()
                .map(|g| (g.bytes_per_day, g.since.as_str()))
        })
        .collect();
    assert_eq!(
        g,
        [
            Some((600 * M as i64, "2026-11-15T12:00:00Z")),
            Some((-(200 * M as i64), "2026-11-15T12:00:00Z")),
            None,
        ]
    );

    // A snapshot that is not older gives no rate.
    let mut findings = vec![finding("f_grew", 400 * M)];
    growth::fill_growth(&mut findings, &old, "2026-11-15T12:00:00Z");
    assert_eq!(findings[0].growth, None);
}

#[test]
fn lossy_finding_ids_are_omitted_when_ambiguous_on_either_side() {
    let alias = "f_alias";
    let exact = "f_exact";
    let exact_path = "/h/app/target";
    let lossy_path = "/h/app�/target";
    let before = "2026-11-14T00:00:00Z";
    let after = "2026-11-15T00:00:00Z";
    for (old_count, new_count, old_path, new_path) in [
        (2, 2, exact_path, exact_path),
        (1, 2, exact_path, exact_path),
        (2, 1, exact_path, exact_path),
        (2, 0, exact_path, exact_path),
        (0, 2, exact_path, exact_path),
        (1, 1, lossy_path, lossy_path),
        (1, 1, lossy_path, exact_path),
        (1, 1, exact_path, lossy_path),
        (1, 0, lossy_path, lossy_path),
        (0, 1, lossy_path, lossy_path),
    ] {
        let mut old = snap(before, &["/h"], &["cargo-target"]);
        let mut new = snap(after, &["/h"], &["cargo-target"]);
        for (snapshot, count, path, size) in [
            (&mut old, old_count, old_path, 20),
            (&mut new, new_count, new_path, 30),
        ] {
            snapshot
                .findings
                .push(sfinding(exact, "cargo-target", "/h/f_exact", size * M));
            for n in 0..count {
                snapshot
                    .findings
                    .push(sfinding(alias, "cargo-target", path, (size + 20 * n) * M));
            }
        }
        let d = growth::diff(&old, None, "old.json".into(), &new, &no_tree, 1);
        assert_eq!(
            rows(&d.findings),
            [(
                "/h/f_exact",
                Some(20 * M),
                Some(30 * M),
                10 * M as i64,
                false
            )]
        );

        let mut findings: Vec<_> = new
            .findings
            .iter()
            .map(|f| Finding {
                path: f.path.clone(),
                ..finding(&f.id, f.bytes)
            })
            .collect();
        assert!(growth::fill_growth(&mut findings, &old, after));
        assert_eq!(
            findings[0].growth.as_ref().unwrap().bytes_per_day,
            10 * M as i64
        );
        assert!(findings[1..].iter().all(|f| f.growth.is_none()));
        if old_count == 1 && new_count == 1 {
            assert_eq!(
                explain::fill_growth(&mut findings[1], Some(&old), after, None, None),
                None
            );
            assert!(findings[1].growth.is_none());
        }
    }
}

#[test]
fn lossy_directory_paths_are_omitted_from_diff_and_watch() {
    let old = sample(
        "2026-11-14T00:00:00Z",
        &[
            ("/h/exact", 200 * M),
            ("/h/app�", 200 * M),
            ("/h/old�", 200 * M),
        ],
        10 * G,
    );
    let new = sample(
        "2026-11-15T00:00:00Z",
        &[
            ("/h/exact", 210 * M),
            ("/h/app�", 250 * M),
            ("/h/new�", 200 * M),
        ],
        10 * G,
    );
    let diff = growth::diff(
        &old,
        None,
        "old.json".into(),
        &new,
        &|path| panic!("unexpected directory lookup for {path}"),
        1,
    );
    assert_eq!(
        rows(&diff.dirs),
        [(
            "/h/exact",
            Some(200 * M),
            Some(210 * M),
            10 * M as i64,
            false
        )]
    );
    let watch = growth::watch(&old, &new, 60, 60_000, 1, [&[], &[]]);
    assert_eq!(
        rate_rows(&watch.dirs),
        [(
            ChangeKind::Dir,
            "/h/exact",
            Some(200 * M),
            Some(210 * M),
            10 * M as i64,
            10 * M as i64
        )]
    );
}

/// A `watch` end: every directory recorded (no threshold).
fn sample(created_at: &str, list: &[(&str, u64)], used: u64) -> Snapshot {
    let mut s = snap(created_at, &["/h"], &[]);
    s.scan.min_dir_bytes = 0;
    s.dirs = dirs(list);
    s.fs = fs_used(used);
    s
}

/// (kind, name, before, after, change, bytes_per_minute) of one rate.
type RateRow<'a> = (ChangeKind, &'a str, Option<u64>, Option<u64>, i64, i64);

fn rate_rows(v: &[Rate]) -> Vec<RateRow<'_>> {
    v.iter()
        .map(|r| {
            (
                r.kind,
                r.name.as_str(),
                r.before,
                r.after,
                r.change,
                r.bytes_per_minute,
            )
        })
        .collect()
}

#[test]
fn watch_rates_growth_per_minute_at_the_deepest_dir() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[
            ("/h", 10 * M),
            ("/h/a", 4 * M),
            ("/h/a/logs", M),
            ("/h/b", 6 * M),
            ("/h/b/small", M / 2),
            ("/h/gone", 2 * M),
        ],
        50 * G,
    );
    let end = sample(
        "2026-11-18T02:00:31Z",
        &[
            ("/h", 23 * M + M / 4),
            ("/h/a", 16 * M),
            ("/h/a/logs", 13 * M),
            ("/h/b", 6 * M + M / 4),
            ("/h/b/small", M / 2 + M / 4),
            ("/h/new", 3 * M),
        ],
        50 * G + 13 * M,
    );
    // 30 s from the start of one walk to the start of the next: rates
    // per minute are twice the change.
    let r = growth::watch(&start, &end, 30, 30_000, M, [&[], &[]]);
    assert_eq!(r.started_at, "2026-11-18T02:00:00Z");
    assert_eq!(r.generated_at, "2026-11-18T02:00:31Z");
    assert_eq!((r.for_secs, r.elapsed_ms, r.min_change), (30, 30_000, M));
    assert_eq!(
        rate_rows(&r.fs),
        [(
            ChangeKind::Fs,
            "/",
            Some(50 * G),
            Some(50 * G + 13 * M),
            13 * M as i64,
            26 * M as i64
        )]
    );
    // logs holds most of /h/a's and so of /h's growth: only it is listed.
    // A new directory is new, not "at least" (every directory was
    // recorded); changes under 1M (/h/b) are left out.
    assert_eq!(
        rate_rows(&r.dirs),
        [
            (
                ChangeKind::Dir,
                "/h/a/logs",
                Some(M),
                Some(13 * M),
                12 * M as i64,
                24 * M as i64
            ),
            (
                ChangeKind::Dir,
                "/h/new",
                None,
                Some(3 * M),
                3 * M as i64,
                6 * M as i64
            ),
            (
                ChangeKind::Dir,
                "/h/gone",
                Some(2 * M),
                None,
                -2 * M as i64,
                -4 * M as i64
            ),
        ]
    );
    assert!(!r.docker_compared && r.docker.is_empty());
    // Docker's absence is the caller's to explain.
    assert!(r.notes.is_empty(), "{:?}", r.notes);
}

#[test]
fn watch_omits_directories_when_either_sample_has_unknown_contents() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[
            ("/h", 20 * M),
            ("/h/data", 8 * M),
            ("/h/data/logs", 8 * M),
            ("/h/data/logs/entry", 8 * M),
            ("/h/data/logs/entry/deep", 6 * M),
            ("/h/databases", 8 * M),
            ("/h/quiet", 4 * M),
        ],
        50 * G,
    );
    let end = sample(
        "2026-11-18T02:01:00Z",
        &[
            ("/h", 17 * M),
            ("/h/databases", 10 * M),
            ("/h/quiet", 7 * M),
        ],
        50 * G + M,
    );
    for failed in ["/h/data", "/h/data/logs", "/h/data/logs/entry"] {
        let unreadable = vec![failed.to_string(), failed.to_string()];
        for (before, after, coverage, sign) in [
            (&start, &end, [&[][..], unreadable.as_slice()], 1),
            (&end, &start, [unreadable.as_slice(), &[][..]], -1),
        ] {
            let r = growth::watch(before, after, 60, 60_000, M, coverage);
            let changes: HashMap<&str, i64> =
                r.dirs.iter().map(|d| (d.name.as_str(), d.change)).collect();
            assert_eq!(
                changes,
                HashMap::from([
                    ("/h/quiet", sign * 3 * M as i64),
                    ("/h/databases", sign * 2 * M as i64),
                ]),
                "{failed}"
            );
            assert_eq!(r.fs[0].change, sign * M as i64);
            assert_eq!(
                r.notes,
                [format!(
                    "not compared, because a sample could not read these paths: {failed}"
                )]
            );
        }
    }
}

#[test]
fn watch_handles_twenty_thousand_unreadable_or_mounted_siblings_quickly() {
    let paths: Vec<String> = (0..20_000).map(|i| format!("/h/blocked-{i:05}")).collect();
    let mut start = sample(
        "2026-11-18T02:00:00Z",
        &[("/h", 20_001 * M), ("/h/quiet", M)],
        50 * G,
    );
    start.dirs.extend(dirs(
        &paths
            .iter()
            .map(|path| (path.as_str(), M))
            .collect::<Vec<_>>(),
    ));
    let mut end = sample(
        "2026-11-18T02:01:00Z",
        &[("/h", 4 * M), ("/h/quiet", 4 * M)],
        50 * G,
    );
    end.dirs.extend(dirs(
        &paths
            .iter()
            .map(|path| (path.as_str(), 0))
            .collect::<Vec<_>>(),
    ));
    let names = paths.join(", ");
    for mounted in [false, true] {
        let unreadable = if mounted {
            end.scan.skipped_mounts = paths.clone();
            &[][..]
        } else {
            paths.as_slice()
        };
        let started = std::time::Instant::now();
        let r = growth::watch(&start, &end, 60, 60_000, M, [&[], unreadable]);
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(1), "{elapsed:?}");
        assert_eq!(
            rate_rows(&r.dirs),
            [(
                ChangeKind::Dir,
                "/h/quiet",
                Some(M),
                Some(4 * M),
                3 * M as i64,
                3 * M as i64,
            )]
        );
        let notes = if mounted {
            vec![
                format!("not compared, because one side did not enter these mount points: {names}"),
                format!("not compared, because a mount changed during the window: {names}"),
            ]
        } else {
            vec![format!(
                "not compared, because a sample could not read these paths: {names}"
            )]
        };
        assert_eq!(r.notes, notes);
    }
}

#[test]
fn watch_compares_ancestors_when_both_samples_failed_at_the_same_path() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[
            ("/h", 10 * M),
            ("/h/data", 10 * M),
            ("/h/data/logs", M),
            ("/h/data/logs/deep", M),
        ],
        50 * G,
    );
    let end = sample(
        "2026-11-18T02:01:00Z",
        &[("/h", 14 * M), ("/h/data", 14 * M), ("/h/data/logs", 0)],
        50 * G,
    );
    let unreadable = vec!["/h/data/logs".to_string()];
    let r = growth::watch(&start, &end, 60, 60_000, M, [&unreadable, &unreadable]);
    assert_eq!(
        rate_rows(&r.dirs),
        [(
            ChangeKind::Dir,
            "/h/data",
            Some(10 * M),
            Some(14 * M),
            4 * M as i64,
            4 * M as i64,
        )]
    );
    assert_eq!(
        r.notes,
        ["not compared, because a sample could not read these paths: /h/data/logs"]
    );
}

#[test]
fn watch_omits_ancestors_of_entries_that_could_not_be_statted() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[("/h", 10 * M), ("/h/data", 10 * M)],
        50 * G,
    );
    let end = sample(
        "2026-11-18T02:01:00Z",
        &[("/h", 4 * M), ("/h/data", 4 * M)],
        50 * G,
    );
    let unreadable = vec!["/h/data/file".to_string()];
    for coverage in [
        [&[][..], unreadable.as_slice()],
        [unreadable.as_slice(), &[][..]],
    ] {
        let r = growth::watch(&start, &end, 60, 60_000, M, coverage);
        assert!(r.dirs.is_empty(), "{:?}", r.dirs);
        assert_eq!(
            r.notes,
            ["not compared, because a sample could not read these paths: /h/data/file"]
        );
    }
    let r = growth::watch(&start, &end, 60, 60_000, M, [&unreadable, &unreadable]);
    assert_eq!(r.dirs.len(), 1);
    assert_eq!(r.dirs[0].name, "/h/data");
    assert_eq!(r.dirs[0].change, -6 * M as i64);
    assert!(r.notes.is_empty());
}

#[test]
fn watch_omits_directory_rates_when_coverage_can_move_hardlink_attribution() {
    let mut start = sample(
        "2026-11-18T02:00:00Z",
        &[
            ("/h", 10 * M),
            ("/h/a", 6 * M),
            ("/h/b", 0),
            ("/h/quiet", 4 * M),
        ],
        50 * G,
    );
    let mut end = sample(
        "2026-11-18T02:01:00Z",
        &[
            ("/h", 14 * M),
            ("/h/a", 0),
            ("/h/b", 6 * M),
            ("/h/quiet", 8 * M),
        ],
        50 * G + M,
    );
    start.docker = Some(docker(&[], &[], &[], M));
    end.docker = Some(docker(&[], &[], &[], 3 * M));
    let unreadable = vec!["/h/a".to_string()];

    for b_existed in [true, false] {
        let mut start = start.clone();
        if !b_existed {
            start.dirs.retain(|d| d.path != "/h/b");
        }
        for deduped_at_start in [true, false] {
            let mut end = end.clone();
            start.scan.totals.hardlinks_deduped = u64::from(deduped_at_start);
            end.scan.totals.hardlinks_deduped = u64::from(!deduped_at_start);
            for skipped_mount in [false, true] {
                let mut end = end.clone();
                let (paths, coverage_note) = if skipped_mount {
                    end.scan.skipped_mounts = unreadable.clone();
                    (
                        &[][..],
                        "not compared, because one side did not enter these mount points: /h/a",
                    )
                } else {
                    (
                        unreadable.as_slice(),
                        "not compared, because a sample could not read these paths: /h/a",
                    )
                };
                for (before, after, coverage, sign) in [
                    (&start, &end, [&[][..], paths], 1),
                    (&end, &start, [paths, &[][..]], -1),
                ] {
                    let r = growth::watch(before, after, 60, 60_000, M, coverage);
                    assert!(r.dirs.is_empty(), "{:?}", r.dirs);
                    assert_eq!(r.fs.len(), 1);
                    assert_eq!(r.fs[0].change, sign * M as i64);
                    assert!(r.docker_compared);
                    assert_eq!(r.docker.len(), 1);
                    assert_eq!(r.docker[0].kind, ChangeKind::BuildCache);
                    assert_eq!(r.docker[0].change, sign * 2 * M as i64);
                    let mut notes = vec![coverage_note];
                    if skipped_mount {
                        notes.push("not compared, because a mount changed during the window: /h/a");
                    }
                    notes.push("directories not compared: coverage changed during the window, and files with several hard links may be counted in different places");
                    assert_eq!(r.notes, notes);
                }
            }
        }
    }
}

#[test]
fn watch_omits_mount_ancestors_and_keeps_unaffected_directory_rates() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[("/h", 10 * M), ("/h/a", 6 * M), ("/h/b", 4 * M)],
        50 * G,
    );
    let end = skipping(
        sample(
            "2026-11-18T02:01:00Z",
            &[("/h", 8 * M), ("/h/b", 8 * M)],
            50 * G,
        ),
        &["/h/a"],
    );
    for (before, after, sign) in [(&start, &end, 1), (&end, &start, -1)] {
        let r = growth::watch(before, after, 60, 60_000, M, [&[], &[]]);
        let changes: HashMap<&str, i64> =
            r.dirs.iter().map(|d| (d.name.as_str(), d.change)).collect();
        assert_eq!(changes, HashMap::from([("/h/b", sign * 4 * M as i64)]));
        assert_eq!(
            r.notes,
            [
                "not compared, because one side did not enter these mount points: /h/a",
                "not compared, because a mount changed during the window: /h/a",
            ]
        );
    }
}

#[test]
fn watch_omits_ancestors_of_mounts_appearing_during_the_window() {
    let start = sample(
        "2026-11-18T02:00:00Z",
        &[("/h", 6 * M), ("/h/a", 6 * M)],
        50 * G,
    );
    let end = skipping(
        sample(
            "2026-11-18T02:01:00Z",
            &[("/h", 3 * M), ("/h/new", 3 * M)],
            50 * G,
        ),
        &["/h/a", "/h/new/volume"],
    );
    let r = growth::watch(&start, &end, 60, 60_000, M, [&[], &[]]);
    assert!(r.dirs.is_empty(), "{:?}", r.dirs);
    assert_eq!(
        r.notes,
        [
            "not compared, because one side did not enter these mount points: /h/a",
            "not compared, because a mount changed during the window: /h/a, /h/new/volume",
        ]
    );
}

#[test]
fn watch_omits_ancestors_of_mounts_disappearing_during_the_window() {
    let start = skipping(
        sample("2026-11-18T02:00:00Z", &[("/h", 0), ("/h/a", 0)], 50 * G),
        &["/h/a/volume"],
    );
    let end = sample(
        "2026-11-18T02:01:00Z",
        &[("/h", 6 * M), ("/h/a", 6 * M), ("/h/a/volume", 6 * M)],
        50 * G,
    );
    let r = growth::watch(&start, &end, 60, 60_000, M, [&[], &[]]);
    assert!(r.dirs.is_empty(), "{:?}", r.dirs);
    assert_eq!(
        r.notes,
        [
            "not compared, because one side did not enter these mount points: /h/a/volume",
            "not compared, because a mount changed during the window: /h/a/volume",
        ]
    );
}

#[test]
fn watch_does_not_note_mount_changes_outside_compared_ancestors() {
    let start = skipping(
        sample(
            "2026-11-18T02:00:00Z",
            &[("/h", 4 * M), ("/h/b", 4 * M)],
            50 * G,
        ),
        &["/h/a"],
    );
    let mut end = sample("2026-11-18T02:01:00Z", &[("/h/b", 6 * M)], 50 * G);
    end.scan.roots = vec!["/h/b".into()];
    let r = growth::watch(&start, &end, 60, 60_000, M, [&[], &[]]);
    assert_eq!(r.dirs.len(), 1);
    assert_eq!(r.dirs[0].name, "/h/b");
    assert_eq!(r.dirs[0].change, 2 * M as i64);
    assert!(r.notes.is_empty(), "{:?}", r.notes);
}

#[test]
fn watch_keeps_directory_rates_with_hardlinks_when_coverage_matches() {
    let mut start = sample(
        "2026-11-18T02:00:00Z",
        &[("/h", 6 * M), ("/h/a", M), ("/h/b", 5 * M)],
        50 * G,
    );
    let mut end = sample(
        "2026-11-18T02:01:00Z",
        &[("/h", 9 * M), ("/h/a", M), ("/h/b", 8 * M)],
        50 * G,
    );
    start.scan.totals.hardlinks_deduped = 1;
    end.scan.totals.hardlinks_deduped = 2;
    start.scan.skipped_mounts = vec!["/h/skip".into(), "/h/other".into()];
    end.scan.skipped_mounts = vec!["/h/other".into(), "/h/skip".into(), "/h/skip".into()];
    let unreadable = ["/h/a".to_string()];
    for coverage in [[&[][..], &[][..]], [&unreadable[..], &unreadable[..]]] {
        let r = growth::watch(&start, &end, 60, 60_000, M, coverage);
        assert_eq!(
            rate_rows(&r.dirs),
            [(
                ChangeKind::Dir,
                "/h/b",
                Some(5 * M),
                Some(8 * M),
                3 * M as i64,
                3 * M as i64,
            )]
        );
        assert_eq!(
            r.notes.len(),
            usize::from(!coverage[0].is_empty()),
            "{:?}",
            r.notes
        );
    }
}

/// Docker's figures parsed from a `GET /system/df` body.
fn docker_from(body: &serde_json::Value) -> SnapshotDocker {
    let df = docker::parse_system_df(body.to_string().as_bytes()).unwrap();
    snapshot::docker_part(&docker::Snapshot {
        df,
        info: Default::default(),
    })
}

#[test]
fn watch_compares_docker_from_two_system_df_bodies() {
    let first: serde_json::Value =
        serde_json::from_str(include_str!("data/docker-system-df.json")).unwrap();
    let mut second = first.clone();
    // A minute later: app-1 wrote 40M into its layer, orphan_pg grew 64M, a
    // volume appeared, old-job was removed, and build cache grew 20M.
    let containers = second["Containers"].as_array_mut().unwrap();
    containers.retain(|c| c["Names"][0] != "/old-job");
    for c in containers.iter_mut() {
        if c["Names"][0] == "/app-1" {
            c["SizeRw"] = (2_900_000 + 40 * M).into();
        }
    }
    let volumes = second["Volumes"].as_array_mut().unwrap();
    for v in volumes.iter_mut() {
        if v["Name"] == "orphan_pg" {
            v["UsageData"]["Size"] = (300 * M + 64 * M).into();
        }
    }
    let mut fresh = volumes[0].clone();
    fresh["Name"] = "fresh".into();
    fresh["UsageData"]["Size"] = (8 * M).into();
    volumes.push(fresh);
    let cache = second["BuildCache"].as_array_mut().unwrap();
    let mut layer = cache[0].clone();
    layer["ID"] = "watch-new-layer".into();
    layer["Size"] = (20 * M).into();
    layer["InUse"] = false.into();
    layer["Shared"] = false.into();
    cache.push(layer);

    let mut start = sample("2026-11-18T02:00:00Z", &[("/h", M)], 50 * G);
    let mut end = sample("2026-11-18T02:01:00Z", &[("/h", M)], 50 * G);
    start.docker = Some(docker_from(&first));
    end.docker = Some(docker_from(&second));
    let r = growth::watch(&start, &end, 60, 60_000, M, [&[], &[]]);
    assert!(r.docker_compared);
    let rows: Vec<(ChangeKind, &str, i64, i64)> = r
        .docker
        .iter()
        .map(|d| (d.kind, d.name.as_str(), d.change, d.bytes_per_minute))
        .collect();
    // Unchanged images, the volume whose size the daemon did not compute,
    // and changes under 1M are left out.
    assert_eq!(
        rows,
        [
            (
                ChangeKind::Volume,
                "orphan_pg",
                64 * M as i64,
                64 * M as i64
            ),
            (ChangeKind::Container, "app-1", 40 * M as i64, 40 * M as i64),
            (
                ChangeKind::BuildCache,
                "build cache",
                20 * M as i64,
                20 * M as i64
            ),
            (ChangeKind::Volume, "fresh", 8 * M as i64, 8 * M as i64),
            (ChangeKind::Container, "old-job", -500_000_000, -500_000_000),
        ]
    );
    let app = &r.docker[1];
    assert_eq!(app.id.as_deref(), Some(containers_id(&first, "/app-1")));
    assert_eq!(r.docker[0].id, None, "volumes are named, not id'd");
}

fn containers_id<'a>(df: &'a serde_json::Value, name: &str) -> &'a str {
    df["Containers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["Names"][0] == name)
        .and_then(|c| c["Id"].as_str())
        .unwrap()
}
