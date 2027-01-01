//! Fixtures for system detectors and permission checks.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dwhy_core::apply::{self, Audit, Env};
use dwhy_core::detect::{self, DetectContext, Detector};
use dwhy_core::guard::Processes;
use dwhy_core::mounts::MountTable;
use dwhy_core::plan::{self, Selection};
use dwhy_core::report::{
    ActionKind, DetectorAvailability, Finding, FindingsSummary, Plan, PlanScan, Tier, ToolStatus,
};
use dwhy_core::tree::ScanTree;

use super::{base, file};

pub const DAY: u64 = 86_400;

pub fn tool(name: &str, path: Option<&str>, off_path: Option<&str>) -> ToolStatus {
    ToolStatus {
        name: name.into(),
        path: path.map(String::from),
        off_path: off_path.map(String::from),
        enables: vec![],
    }
}

pub fn ctx(root: bool, tools: Vec<ToolStatus>) -> DetectContext {
    DetectContext {
        uid: if root { 0 } else { 1000 },
        root,
        tools,
        ..super::ctx()
    }
}

#[track_caller]
pub fn assert_requires_root_and_tool(
    tree: &ScanTree,
    built: &[Box<dyn Detector>],
    name: &str,
    tool_name: &str,
    count: usize,
) {
    let path = format!("/usr/bin/{tool_name}");
    let tools = || vec![tool(tool_name, Some(&path), None)];
    let run = |cx: &DetectContext| {
        let (found, runs) = detect::run_with(tree, cx, built, None);
        let r = runs.into_iter().find(|r| r.name == name).unwrap();
        (found.len(), r)
    };

    for (cx, reason) in [
        (ctx(false, tools()), "root"),
        (ctx(true, vec![]), tool_name),
    ] {
        let (n, r) = run(&cx);
        assert_eq!(
            (n, r.ran, r.status),
            (0, false, DetectorAvailability::Unavailable)
        );
        assert!(r.detail.contains(reason), "{}", r.detail);
    }

    let (n, r) = run(&ctx(true, tools()));
    assert_eq!(
        (n, r.ran, r.status),
        (count, true, DetectorAvailability::Available)
    );
    assert_eq!(r.findings, count as u64);
}

/// A plan of `found` up to the `review` tier.
pub fn review_plan(found: Vec<Finding>, tree: &ScanTree, cx: &DetectContext) -> Plan {
    plan::build(
        found,
        &Selection {
            tier: Some(Tier::Review),
            ..Default::default()
        },
        tree,
        cx,
        &Processes::default(),
        "host".into(),
        PlanScan {
            roots: vec![],
            one_filesystem: true,
            detectors: None,
        },
    )
    .unwrap()
}

/// `found` is advice with nothing to run, which plans leave out, `--select`
/// refuses and reclaimable totals do not count.
#[track_caller]
pub fn assert_advice_only(found: &[Finding], tree: &ScanTree, cx: &DetectContext) {
    assert!(!found.is_empty());
    for f in found {
        assert_eq!(f.tier, Tier::Review, "{f:?}");
        assert_eq!(f.action.kind, ActionKind::Advice, "{f:?}");
        assert_eq!(f.action.argv, None, "{f:?}");
        let by_id = Selection {
            select: vec![f.id.clone()],
            ..Default::default()
        };
        let err = plan::select(found.to_vec(), &by_id).unwrap_err();
        assert!(err.contains("only advice"), "{err}");
    }
    let summary = FindingsSummary::from_findings(found);
    assert_eq!(summary.reclaimable_bytes, 0);
    assert_eq!(summary.by_tier.review.advice_count as usize, found.len());
    assert!(review_plan(found.to_vec(), tree, cx).items.is_empty());
}

/// Writes `bytes` of data to `p`, last modified `days_ago` days ago.
pub fn write(p: &Path, bytes: usize, days_ago: u64) {
    file(p, bytes);
    touch(p, days_ago);
}

/// Sets the mtime of `p` (and every link to it) `days_ago` days back.
pub fn touch(p: &Path, days_ago: u64) {
    let t = SystemTime::now() - Duration::from_secs(days_ago * DAY);
    fs::File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(t)
        .unwrap();
}

pub fn allocated(p: &Path) -> u64 {
    fs::symlink_metadata(p).unwrap().blocks() * 512
}

pub fn mtime(p: &Path) -> i64 {
    fs::symlink_metadata(p).unwrap().mtime()
}

pub fn running_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Restores a directory's mode when dropped.
pub struct Chmod(pub PathBuf, pub u32);

impl Drop for Chmod {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

/// Logs the fake tool's arguments to `out`. Returns `None` on noexec mounts.
pub fn fake_tool(name: &str, dir: &Path, out: &Path) -> Option<PathBuf> {
    let script = dir.join(name);
    fs::write(
        &script,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", out.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    // Another test thread may still hold the script open across a fork.
    for _ in 0..50 {
        match std::process::Command::new(&script).arg("warm-up").status() {
            Ok(_) => return Some(script),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
            Err(e) => panic!("{e}"),
        }
    }
    panic!("the fake {name} never stopped being busy");
}

pub fn execute(plan: &Plan, checks: &mut [apply::Check]) {
    let (_s, state) = base();
    let mut audit = Audit::open(&state.join("audit.jsonl")).unwrap();
    let env = Env {
        host: "host".into(),
        uid: 0,
        now: || "2026-11-24T00:00:00Z".to_string(),
        invocation: None,
    };
    let errors = apply::execute(
        plan,
        checks,
        &mut audit,
        &MountTable::default(),
        &env,
        &mut |_| {},
    );
    assert!(errors.is_empty(), "{errors:?}");
}
