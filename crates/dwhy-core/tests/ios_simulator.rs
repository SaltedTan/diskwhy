//! `ios-simulator` on temp-dir fixtures: a fake home and system root, and
//! simctl answers in the shape Xcode 27's `xcrun simctl list devices -j` and
//! `xcrun simctl runtime list -j` print (trimmed to the fields diskwhy
//! reads), never the machine's `xcrun`.

pub mod common;

use common::system::{self, allocated, tool};
use common::{base, file, scan_tree};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use dwhy_core::apply::{self, Policy};
use dwhy_core::detect::{self, DetectContext, Detector, finding_id};
use dwhy_core::detectors::{IosSimulator, SimulatorMinimums};
use dwhy_core::guard::{Proc, Processes};
use dwhy_core::report::{ActionKind, ApplyOutcome, DetectorAvailability, Finding, Tier};
use serde_json::{Value, json};

const MIB: usize = 1 << 20;
const U1: &str = "999AAF3C-0298-4228-9344-4C8017CFAC7A";
const U2: &str = "1D6066A7-4761-41C6-8F71-8F062E76EC7E";
const U3: &str = "A63AD519-9477-4AD5-8D10-61592D753DB8";
const R1: &str = "64EA6AE5-77FD-4353-8172-5E386361EB2B";
const R2: &str = "42DCC318-9420-47DE-A277-1C6DD9FC170E";
const IOS17: &str = "com.apple.CoreSimulator.SimRuntime.iOS-17-5";
const IOS27: &str = "com.apple.CoreSimulator.SimRuntime.iOS-27-0";

/// Thresholds small enough for fixtures.
const MIN: SimulatorMinimums = SimulatorMinimums {
    unavailable: 1 << 20,
    shutdown: 2 << 20,
    runtime: 2 << 20,
};

fn home(b: &Path) -> PathBuf {
    b.join("home")
}

fn devices_dir(b: &Path) -> PathBuf {
    home(b).join("Library/Developer/CoreSimulator/Devices")
}

fn images(b: &Path) -> PathBuf {
    b.join("Library/Developer/CoreSimulator/Images")
}

fn asset(b: &Path) -> PathBuf {
    b.join("System/Library/AssetsV2/com_apple_MobileAsset_iOSSimulatorRuntime/3e80.asset/AssetData")
}

fn ctx(b: &Path) -> DetectContext {
    DetectContext {
        home: Some(home(b)),
        ..system::ctx(false, vec![tool("xcrun", Some("/usr/bin/xcrun"), None)])
    }
}

/// A device as simctl lists it, with `bytes` of data on disk.
fn device(b: &Path, udid: &str, state: &str, available: bool, bytes: usize) -> Value {
    file(&devices_dir(b).join(udid).join("data/blob"), bytes);
    json!({
        "udid": udid,
        "name": "iPhone 15 Pro",
        "state": state,
        "isAvailable": available,
        "dataPath": devices_dir(b).join(udid).join("data"),
    })
}

fn device_list(by_runtime: &[(&str, Vec<Value>)]) -> Result<Vec<u8>, String> {
    let map: serde_json::Map<String, Value> = by_runtime
        .iter()
        .map(|(r, ds)| (r.to_string(), json!(ds)))
        .collect();
    Ok(json!({ "devices": map }).to_string().into_bytes())
}

fn runtime(id: &str, path: &Path) -> Value {
    json!({
        "identifier": id,
        "build": "21F79",
        "deletable": true,
        "state": "Ready",
        "path": path,
        "runtimeIdentifier": IOS17,
    })
}

fn runtime_list(runtimes: &[Value]) -> Result<Vec<u8>, String> {
    let map: serde_json::Map<String, Value> = runtimes
        .iter()
        .enumerate()
        .map(|(i, r)| (format!("key-{i}"), r.clone()))
        .collect();
    Ok(Value::Object(map).to_string().into_bytes())
}

fn detector(
    b: &Path,
    devices: Result<Vec<u8>, String>,
    runtimes: Result<Vec<u8>, String>,
) -> IosSimulator {
    IosSimulator::with_responses(b.to_path_buf(), devices, runtimes).with_minimums(MIN)
}

fn detect_devices(b: &Path, by_runtime: &[(&str, Vec<Value>)]) -> Vec<Finding> {
    detector(b, device_list(by_runtime), Err("not asked".into()))
        .detect(&scan_tree(b), &ctx(b))
        .unwrap()
}

fn detect_runtimes(b: &Path, devices: &[(&str, Vec<Value>)], runtimes: &[Value]) -> Vec<Finding> {
    detector(b, device_list(devices), runtime_list(runtimes))
        .detect(&scan_tree(b), &ctx(b))
        .unwrap()
}

#[test]
fn default_thresholds() {
    assert_eq!(
        SimulatorMinimums::default(),
        SimulatorMinimums {
            unavailable: 1 << 20,
            shutdown: 256 << 20,
            runtime: 100 << 20,
        }
    );
}

#[test]
fn an_unavailable_device_is_deleted_by_its_own_udid() {
    let (_t, b) = base();
    let d = device(&b, U1, "Shutdown", false, MIB);
    let found = detect_devices(&b, &[(IOS17, vec![d])]);
    assert_eq!(found.len(), 1, "{found:#?}");
    let f = &found[0];
    let path = devices_dir(&b).join(U1).to_string_lossy().into_owned();
    assert_eq!(f.path, path);
    assert_eq!(f.id, finding_id("ios-simulator", &path));
    assert_eq!(f.tier, Tier::Review);
    assert!(f.bytes >= MIB as u64);
    assert_eq!(f.action.kind, ActionKind::Command);
    assert_eq!(
        f.action.argv.as_deref().unwrap(),
        ["xcrun", "simctl", "delete", U1]
    );
    for part in [
        "iPhone 15 Pro",
        "iOS 17.5",
        "unavailable",
        &dwhy_core::units::human(f.bytes),
    ] {
        assert!(f.reason.contains(part), "{part}: {}", f.reason);
    }
    assert!(f.recovery.cost.contains("permanently removes"));
}

#[test]
fn a_hardlink_out_of_a_device_is_noted_and_not_counted() {
    let (_t, b) = base();
    let d = device(&b, U1, "Shutdown", false, MIB);
    let shared = devices_dir(&b).join(U1).join("data/shared");
    file(&shared, MIB);
    fs::hard_link(&shared, b.join("outside")).unwrap();
    // Attributed to the smallest path, which is the one in `home`.
    let found = detect_devices(&b, &[(IOS17, vec![d])]);
    assert_eq!(found.len(), 1);
    assert!(found[0].bytes < 2 * MIB as u64);
    assert!(
        found[0].reason.contains("hardlinked elsewhere"),
        "{}",
        found[0].reason
    );
}

#[test]
fn a_large_shut_down_device_gets_advice_only() {
    let (_t, b) = base();
    let big = device(&b, U1, "Shutdown", true, 3 * MIB);
    let small = device(&b, U2, "Shutdown", true, MIB);
    let found = detect_devices(&b, &[(IOS27, vec![big, small])]);
    assert_eq!(found.len(), 1, "{found:#?}");
    let f = &found[0];
    assert!(f.path.ends_with(U1));
    assert!(
        f.reason.contains("iOS 27.0") && f.reason.contains("shut down"),
        "{}",
        f.reason
    );
    assert!(f.action.text.contains(&format!("xcrun simctl erase {U1}")));
    assert!(f.action.text.contains(&format!("xcrun simctl delete {U1}")));
    system::assert_advice_only(&found, &scan_tree(&b), &ctx(&b));
}

#[test]
fn running_devices_are_never_reported() {
    let (_t, b) = base();
    for state in [
        "Booted",
        "Booting",
        "Shutting Down",
        "Creating",
        "Hibernating",
        "",
    ] {
        for available in [true, false] {
            let d = device(&b, U1, state, available, 3 * MIB);
            assert!(
                detect_devices(&b, &[(IOS17, vec![d])]).is_empty(),
                "{state} {available}"
            );
        }
    }
}

#[test]
fn device_lookalikes_are_ignored() {
    let (_t, b) = base();
    // Too small.
    let small = device(&b, U1, "Shutdown", false, 1000);
    // Its data is in another device set.
    let mut elsewhere = device(&b, U2, "Shutdown", false, 3 * MIB);
    elsewhere["dataPath"] = json!(format!("/Volumes/x/Devices/{U2}/data"));
    // A symlink where the device should be.
    let mut linked = device(&b, U3, "Shutdown", false, 3 * MIB);
    fs::rename(devices_dir(&b).join(U3), b.join("moved")).unwrap();
    symlink(b.join("moved"), devices_dir(&b).join(U3)).unwrap();
    let list = [(IOS17, vec![small, elsewhere.clone(), linked.clone()])];
    assert!(detect_devices(&b, &list).is_empty());

    // The same for devices that are available.
    elsewhere["isAvailable"] = json!(true);
    linked["isAvailable"] = json!(true);
    assert!(detect_devices(&b, &[(IOS17, vec![elsewhere, linked])]).is_empty());

    // On disk, but not listed; and without a dataPath to confirm it.
    assert!(detect_devices(&b, &[]).is_empty());
    let mut unconfirmed = device(&b, U1, "Shutdown", false, 3 * MIB);
    unconfirmed.as_object_mut().unwrap().remove("dataPath");
    assert!(detect_devices(&b, &[(IOS17, vec![unconfirmed])]).is_empty());

    // Listed twice, once as booted.
    let down = device(&b, U1, "Shutdown", false, 3 * MIB);
    let up = device(&b, U1, "Booted", false, 3 * MIB);
    assert!(detect_devices(&b, &[(IOS17, vec![down]), (IOS27, vec![up])]).is_empty());
}

#[test]
fn identifiers_that_are_not_uuids_never_reach_a_command() {
    let (_t, b) = base();
    for bad in [
        "deadbeef",
        "12345678-1234-1234-1234-12345678901-",
        "-AAAAAAAA",
        "--set=AAAA",
        "unavailable",
        "all",
        "AAAA AAAA",
    ] {
        let d = device(&b, bad, "Shutdown", false, 3 * MIB);
        assert!(detect_devices(&b, &[(IOS17, vec![d])]).is_empty(), "{bad}");
        let d = device(&b, bad, "Shutdown", true, 3 * MIB);
        assert!(detect_devices(&b, &[(IOS17, vec![d])]).is_empty(), "{bad}");
    }
    let d = device(&b, "../../../../victim", "Shutdown", false, 3 * MIB);
    assert!(detect_devices(&b, &[(IOS17, vec![d])]).is_empty());

    let dmg = images(&b).join("x.dmg");
    file(&dmg, 3 * MIB);
    assert!(detect_runtimes(&b, &[], &[runtime("-rf", &dmg)]).is_empty());
}

#[test]
fn names_are_shown_without_control_characters() {
    let (_t, b) = base();
    let mut d = device(&b, U1, "Shutdown", false, MIB);
    d["name"] = json!("evil\u{1b}[31m\nname");
    let found = detect_devices(&b, &[("weird\u{7}runtime", vec![d])]);
    assert_eq!(found.len(), 1);
    let r = &found[0].reason;
    assert!(!r.contains(|c: char| c.is_control()), "{r:?}");
    assert!(
        r.contains("evil[31mname") && r.contains("weirdruntime"),
        "{r}"
    );
}

#[test]
fn a_deletable_runtime_image_file_gets_advice() {
    let (_t, b) = base();
    let dmg = images(&b).join(format!("{R1}.dmg"));
    file(&dmg, 3 * MIB);
    let d = device(&b, U1, "Shutdown", true, 1000);
    let found = detect_runtimes(&b, &[(IOS17, vec![d])], &[runtime(R1, &dmg)]);
    assert_eq!(found.len(), 1, "{found:#?}");
    let f = &found[0];
    assert_eq!(f.path, dmg.to_str().unwrap());
    assert_eq!(f.bytes, allocated(&dmg));
    assert!(f.file_identity.is_some());
    assert!(
        f.reason.contains("iOS 17.5 build 21F79")
            && f.reason.contains("One simulator needs it to boot"),
        "{}",
        f.reason
    );
    assert!(
        f.action
            .text
            .contains(&format!("xcrun simctl runtime delete {R1}"))
    );
    system::assert_advice_only(&found, &scan_tree(&b), &ctx(&b));
}

#[test]
fn a_runtime_in_an_asset_directory_is_measured_from_the_walk() {
    let (_t, b) = base();
    let dir = asset(&b);
    file(&dir.join("Restore/image.dmg"), 3 * MIB);
    let found = detect_runtimes(&b, &[], &[runtime(R2, &dir)]);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].path, dir.to_str().unwrap());
    assert!(found[0].file_identity.is_none());
    assert!(found[0].reason.contains("No simulator uses it"));
}

#[test]
fn runtimes_in_use_or_not_deletable_are_ignored() {
    let (_t, b) = base();
    let dmg = images(&b).join(format!("{R1}.dmg"));
    file(&dmg, 3 * MIB);
    let ok = runtime(R1, &dmg);
    let with = |key: &str, v: Value| {
        let mut r = ok.clone();
        r[key] = v;
        r
    };
    let booted = device(&b, U1, "Booted", true, 1000);
    assert!(
        detect_runtimes(
            &b,
            &[(IOS17, vec![booted.clone()])],
            std::slice::from_ref(&ok)
        )
        .is_empty()
    );
    // A booted device of another runtime does not matter.
    assert_eq!(
        detect_runtimes(&b, &[(IOS27, vec![booted])], std::slice::from_ref(&ok)).len(),
        1
    );
    for bad in [
        with("deletable", json!(false)),
        with("state", json!("Verifying")),
        with("runtimeIdentifier", Value::Null),
        with("path", Value::Null),
    ] {
        assert!(
            detect_runtimes(&b, &[], std::slice::from_ref(&bad)).is_empty(),
            "{bad}"
        );
    }
}

#[test]
fn runtime_path_lookalikes_are_ignored() {
    let (_t, b) = base();
    let dir = images(&b);
    let (real, link, small, hard) = (
        b.join("elsewhere/real.dmg"),
        dir.join("link.dmg"),
        dir.join("small.dmg"),
        dir.join("hard.dmg"),
    );
    file(&real, 3 * MIB);
    file(&small, 1000);
    file(&hard, 3 * MIB);
    fs::hard_link(&hard, b.join("hard-too")).unwrap();
    symlink(&real, &link).unwrap();
    for p in [
        // Outside where CoreSimulator keeps runtimes, directly or through `..`.
        real.clone(),
        dir.join("../../../../elsewhere/real.dmg"),
        dir.clone(),
        link,
        small,
        hard,
        dir.join("missing.dmg"),
        PathBuf::from("relative.dmg"),
    ] {
        assert!(
            detect_runtimes(&b, &[], &[runtime(R1, &p)]).is_empty(),
            "{}",
            p.display()
        );
    }
}

#[test]
fn ambiguous_devices_and_runtime_images_are_ignored() {
    let (_t, b) = base();
    let down = device(&b, U1, "Shutdown", false, MIB);
    let mut other = down.clone();
    other["state"] = json!("Booted");
    for id in [U1.to_lowercase(), U2.to_string()] {
        other["udid"] = json!(id);
        assert!(detect_devices(&b, &[(IOS17, vec![down.clone(), other.clone()])]).is_empty());
    }
    let mut named = device(&b, U2, "Booted", true, 1000);
    named["name"] = json!(U1);
    assert!(detect_devices(&b, &[(IOS17, vec![down.clone(), named])]).is_empty());
    let image = images(&b).join("x.dmg");
    file(&image, 3 * MIB);
    let ok = runtime(R1, &image);
    for second in [
        runtime(R2, &image),
        runtime(R2, &images(&b).join("X.dmg")),
        runtime(&R1.to_lowercase(), &images(&b).join("y.dmg")),
    ] {
        assert!(detect_runtimes(&b, &[], &[ok.clone(), second]).is_empty());
    }
    assert!(
        detect_runtimes(
            &b,
            &[("invalid runtime", vec![other.clone()])],
            std::slice::from_ref(&ok)
        )
        .is_empty()
    );
    other["state"] = json!("Unknown");
    assert!(detect_runtimes(&b, &[(IOS17, vec![other])], &[ok]).is_empty());
    let duplicate = format!(r#"{{"devices":{{"{IOS17}":[{down}],"{IOS17}":[]}}}}"#);
    let det = detector(
        &b,
        Ok(duplicate.into_bytes()),
        runtime_list(&[runtime(R1, &image)]),
    );
    assert!(det.detect(&scan_tree(&b), &ctx(&b)).is_err());
}

#[test]
fn data_path_must_be_a_directory_in_the_walk() {
    let (_t, b) = base();
    let d = device(&b, U1, "Shutdown", false, 2 * MIB);
    let dir = devices_dir(&b).join(U1);
    file(&dir.join("other"), 2 * MIB);
    fs::rename(dir.join("data"), b.join("elsewhere")).unwrap();
    symlink(b.join("elsewhere"), dir.join("data")).unwrap();
    assert!(detect_devices(&b, &[(IOS17, vec![d])]).is_empty());
}

#[test]
fn a_nested_asset_image_needs_the_original_directory_chain() {
    let (_t, b) = base();
    let image = asset(&b).join("Restore/image.dmg");
    file(&image, 3 * MIB);
    let tree = scan_tree(&b);
    let det = detector(&b, device_list(&[]), runtime_list(&[runtime(R1, &image)]));
    let (root, depth) = det.context_root(&image).unwrap();
    assert_eq!(
        image.strip_prefix(&root).unwrap().components().count(),
        depth
    );
    let found = det.detect(&tree, &ctx(&b)).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].bytes, allocated(&image));
    assert!(found[0].file_identity.is_some());
    fs::rename(asset(&b), b.join("moved")).unwrap();
    symlink(b.join("moved"), asset(&b)).unwrap();
    assert!(det.detect(&tree, &ctx(&b)).unwrap().is_empty());
}

#[test]
fn simctl_is_not_asked_without_simulator_directories() {
    let (_t, b) = base();
    file(&home(&b).join("project/src/main.rs"), 10);
    // Lookalikes: another user's devices, and the assets every Mac has.
    file(
        &b.join("other/Library/Developer/CoreSimulator/Devices/x/y"),
        10,
    );
    file(
        &b.join("System/Library/AssetsV2/com_apple_MobileAsset_Font7/a.asset/x"),
        10,
    );
    let failing = || Err("simctl was asked".to_string());
    let det = detector(&b, failing(), failing());
    assert_eq!(det.detect(&scan_tree(&b), &ctx(&b)).unwrap(), []);

    // With devices only, the runtimes are not listed.
    fs::create_dir_all(devices_dir(&b)).unwrap();
    let det = detector(&b, device_list(&[]), failing());
    let (found, error) = det.detect_with_coverage(&scan_tree(&b), &ctx(&b));
    assert!(found.is_empty() && error.is_none(), "{error:?}");
    let det = detector(&b, failing(), failing());
    assert_eq!(
        det.detect(&scan_tree(&b), &ctx(&b)).unwrap_err(),
        "simctl was asked"
    );
}

#[test]
fn failed_or_garbled_lists_fail_closed() {
    let (_t, b) = base();
    let d = device(&b, U1, "Shutdown", false, MIB);
    let dmg = images(&b).join(format!("{R1}.dmg"));
    file(&dmg, 3 * MIB);
    let good = device_list(&[(IOS17, vec![d])]);
    let runtimes = runtime_list(&[runtime(R1, &dmg)]);
    let tree = scan_tree(&b);

    // Without the devices nobody knows what is running: nothing at all.
    for bad in [
        Err("boom".to_string()),
        Ok(b"not json".to_vec()),
        Ok(b"{}".to_vec()),
        Ok(
            json!({"devices": {IOS17: [{"udid": U1, "state": "Shutdown"}]}})
                .to_string()
                .into_bytes(),
        ),
    ] {
        let det = detector(&b, bad.clone(), runtimes.clone());
        assert!(det.detect(&tree, &ctx(&b)).is_err(), "{bad:?}");
        assert!(det.detect_with_coverage(&tree, &ctx(&b)).0.is_empty());
    }

    // Without the runtimes the devices stand, with the gap reported.
    for bad in [Err("boom".to_string()), Ok(b"[]".to_vec())] {
        let det = detector(&b, good.clone(), bad.clone());
        let (found, error) = det.detect_with_coverage(&tree, &ctx(&b));
        assert_eq!(found.len(), 1, "{bad:?}");
        assert!(error.is_some(), "{bad:?}");
        // Nothing else to show: an error.
        let det = detector(&b, device_list(&[]), bad.clone());
        assert!(det.detect(&tree, &ctx(&b)).is_err(), "{bad:?}");
    }
}

#[test]
fn needs_xcrun_on_path() {
    let (_t, b) = base();
    let d = device(&b, U1, "Shutdown", false, MIB);
    let built: Vec<Box<dyn Detector>> = vec![Box::new(detector(
        &b,
        device_list(&[(IOS17, vec![d])]),
        Err("not asked".into()),
    ))];
    let run = |cx: &DetectContext| {
        let (found, runs) = detect::run_with(&scan_tree(&b), cx, &built, None);
        let r = runs
            .into_iter()
            .find(|r| r.name == "ios-simulator")
            .unwrap();
        (found.len(), r.status)
    };
    assert_eq!(run(&ctx(&b)), (1, DetectorAvailability::Available));
    let without = DetectContext {
        tools: vec![],
        ..ctx(&b)
    };
    assert_eq!(run(&without), (0, DetectorAvailability::Unavailable));
}

#[test]
fn the_live_lists_are_read_only_and_apply_deletes_one_device() {
    let (_t, b) = base();
    let (_bin, bin) = base();
    let out = bin.join("argv");
    let Some(script) = system::fake_tool("xcrun", &bin, &out) else {
        return;
    };
    let cx = DetectContext {
        tools: vec![tool("xcrun", None, Some(script.to_str().unwrap()))],
        ..ctx(&b)
    };
    let d = device(&b, U1, "Shutdown", false, MIB);
    // A repository in an app's data: the git guards stay out of it.
    fs::create_dir_all(devices_dir(&b).join(U1).join("data/repo/.git")).unwrap();
    let tree = scan_tree(&b);

    // The fake prints nothing, which is not a device list.
    let err = IosSimulator::from_system().detect(&tree, &cx).unwrap_err();
    assert!(err.starts_with("simctl list devices:"), "{err}");
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        "simctl\nlist\ndevices\n-j\n"
    );

    let listing = bin.join("xcrun.list");
    let status = std::process::Command::new("sh")
        .args(["-c", r#"printf '%s\n' 'if [ "$*" = "simctl list devices -j" ]; then cat "$0.list"; fi' >> "$1""#, "sh"])
        .arg(&script)
        .status()
        .unwrap();
    assert!(status.success());
    let down = device_list(&[(IOS17, vec![d.clone()])]).unwrap();
    fs::write(&listing, &down).unwrap();
    let det = IosSimulator::from_system();
    let found = det.detect(&tree, &cx).unwrap();
    let plan = system::review_plan(found.clone(), &tree, &cx);
    assert_eq!(plan.items.len(), 1, "{plan:#?}");
    let fingerprint = &plan.items[0].fingerprint;
    let node = tree.node(tree.find(&devices_dir(&b).join(U1)).unwrap());
    assert_eq!(fingerprint.dev, Some(node.dev));
    assert_eq!(fingerprint.inode, Some(node.ino));
    assert_eq!(fingerprint.newest_mtime, Some(node.newest_mtime));
    let guards = &plan.items[0].finding.guards;
    assert!(
        guards.iter().all(|g| !g.name.starts_with("git")),
        "{guards:?}"
    );
    assert!(guards.iter().any(|g| g.name == "in-use-open"), "{guards:?}");
    let policy = Policy {
        max_tier: Tier::Review,
        confirm: vec![found[0].id.clone()],
        ..Policy::default()
    };
    let evaluate =
        |fresh, procs: &Processes| apply::evaluate(&plan, fresh, &tree, &cx, procs, &policy);
    let busy = Processes {
        procs: vec![Proc {
            pid: 42,
            open: vec![devices_dir(&b).join(U1).join("data/blob")],
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        evaluate(found.clone(), &busy)[0].item.outcome,
        ApplyOutcome::Skipped
    );
    let mut checks = evaluate(found, &Processes::default());
    assert_eq!(
        checks[0].item.outcome,
        ApplyOutcome::WouldRemove,
        "{}",
        checks[0].item.detail
    );
    // A boot between evaluation and dispatch must cancel the command.
    let mut booted = d;
    booted["state"] = json!("Booted");
    fs::write(&listing, device_list(&[(IOS17, vec![booted])]).unwrap()).unwrap();
    let fresh = det.detect(&tree, &cx).unwrap();
    assert_eq!(
        evaluate(fresh, &Processes::default())[0].item.outcome,
        ApplyOutcome::Skipped
    );
    let mut paused = checks.clone();
    system::execute(&plan, &mut paused);
    assert_eq!(paused[0].item.outcome, ApplyOutcome::Skipped);
    assert!(!paused[0].dispatched);
    assert!(paused[0].item.detail.contains("simulator-state"));
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        "simctl\nlist\ndevices\n-j\n"
    );

    fs::write(&listing, down).unwrap();
    system::execute(&plan, &mut checks);
    assert_eq!(checks[0].item.outcome, ApplyOutcome::Removed);
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        format!("simctl\ndelete\n{U1}\n")
    );
}
