//! `vm-disk` on a temp-dir home.

pub mod common;

use common::system;
use common::{base, file, scan_tree};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use dwhy_core::detect::{DetectContext, Detector, finding_id};
use dwhy_core::detectors::{MIN_VM_DISK_BYTES, VmDisk};
use dwhy_core::report::Finding;

const MIB: usize = 1 << 20;
const MIN: u64 = 1 << 20;

fn ctx(home: &Path) -> DetectContext {
    DetectContext {
        home: Some(home.to_path_buf()),
        ..system::ctx(false, vec![])
    }
}

fn detect_env(scan: &Path, home: &Path, env: &[(&str, &Path)]) -> Vec<Finding> {
    VmDisk::with_env(env.iter().copied())
        .with_min_bytes(MIN)
        .detect(&scan_tree(scan), &ctx(home))
        .unwrap()
}

fn detect(home: &Path) -> Vec<Finding> {
    detect_env(home, home, &[])
}

fn paths(found: &[Finding]) -> Vec<&str> {
    found.iter().map(|f| f.path.as_str()).collect()
}

#[test]
fn android_devices_get_advice_on_every_platform() {
    let (_t, h) = base();
    let avd = h.join(".android/avd/Pixel_8_API_35.avd");
    file(&avd.join("userdata-qemu.img.qcow2"), 2 * MIB);
    fs::write(h.join(".android/avd/Pixel_8_API_35.ini"), "path=x").unwrap();
    let found = detect(&h);
    assert_eq!(found.len(), 1, "{found:#?}");
    let f = &found[0];
    let path = avd.to_str().unwrap();
    assert_eq!(f.path, path);
    assert_eq!(f.id, finding_id("vm-disk", path));
    assert!(f.bytes >= 2 * MIB as u64);
    assert!(f.reason.contains("Android Virtual Device Pixel_8_API_35 ("));
    for part in [
        "`avdmanager list avd`",
        "`avdmanager delete avd -n Pixel_8_API_35`",
        "Device Manager",
    ] {
        assert!(f.action.text.contains(part), "{}", f.action.text);
    }
    system::assert_advice_only(&found, &scan_tree(&h), &ctx(&h));
}

#[test]
fn android_lookalikes_are_ignored() {
    let (_t, h) = base();
    let avds = h.join(".android/avd");
    file(&avds.join("small.avd/userdata.img"), 1000);
    file(&avds.join("not-a-device/userdata.img"), 2 * MIB);
    file(&avds.join(".avd/userdata.img"), 2 * MIB);
    file(&avds.join("a-file.avd"), 2 * MIB);
    file(&avds.join("nested/deep.avd/userdata.img"), 2 * MIB);
    file(&h.join("elsewhere/x.avd/userdata.img"), 2 * MIB);
    symlink(h.join("elsewhere/x.avd"), avds.join("linked.avd")).unwrap();
    assert_eq!(paths(&detect(&h)), [""; 0]);
}

#[test]
fn android_avd_home_is_read_too_and_counted_once() {
    let (_t, b) = base();
    let h = b.join("users/me");
    let (default, custom) = (h.join(".android/avd"), b.join("big/avds"));
    file(&default.join("A.avd/img"), 2 * MIB);
    file(&custom.join("B.avd/img"), 2 * MIB);
    let (a, c) = (default.join("A.avd"), custom.join("B.avd"));
    let (a, c) = (a.to_str().unwrap(), c.to_str().unwrap());

    let found = detect_env(&b, &h, &[("ANDROID_AVD_HOME", &custom)]);
    assert_eq!(paths(&found), [c, a]);
    assert!(found[0].action.text.contains("delete avd -n B"));
    assert!(!found[1].action.text.contains("delete avd"));
    // The default directory by another name for it.
    for same in [default.clone(), default.join("."), h.join(".android//avd/")] {
        let found = detect_env(&b, &h, &[("ANDROID_AVD_HOME", &same)]);
        assert_eq!(paths(&found), [a], "{}", same.display());
    }
    // Relative, or an ancestor of the home.
    file(&b.join("users/C.avd/img"), 2 * MIB);
    for bad in [Path::new("big/avds"), &b.join("users"), Path::new("/")] {
        let found = detect_env(&b, &h, &[("ANDROID_AVD_HOME", bad)]);
        assert_eq!(paths(&found), [a], "{}", bad.display());
    }
}

#[test]
fn android_names_are_quoted_or_left_out_of_the_command() {
    let (_t, h) = base();
    let avds = h.join(".android/avd");
    let advice = |name: &str| {
        let dir = avds.join(format!("{name}.avd"));
        file(&dir.join("img"), 2 * MIB);
        let found = detect(&h);
        assert_eq!(found.len(), 1, "{name:?}");
        fs::remove_dir_all(&dir).unwrap();
        assert!(!found[0].reason.contains(|c: char| c.is_control()));
        found[0].action.text.clone()
    };
    assert!(advice("my phone; x").contains("-n 'my phone; x'`"));
    for odd in ["-rf", "a\nb", "a`b", "a\\b", "..", "a\u{202e}b"] {
        let text = advice(odd);
        assert!(!text.contains("delete avd"), "{text}");
        assert!(text.contains("Device Manager"), "{text}");
    }
}

#[test]
fn the_default_threshold_is_100_mib() {
    assert_eq!(MIN_VM_DISK_BYTES, 100 << 20);
    let (_t, h) = base();
    let avds = h.join(".android/avd");
    file(&avds.join("big.avd/img"), 100 * MIB);
    file(&avds.join("small.avd/img"), 99 * MIB);
    let found = VmDisk::with_env([("X", "y")])
        .detect(&scan_tree(&h), &ctx(&h))
        .unwrap();
    assert_eq!(paths(&found), [avds.join("big.avd").to_str().unwrap()]);
}

#[test]
fn no_home_means_no_findings() {
    let (_t, h) = base();
    file(&h.join(".android/avd/A.avd/img"), 2 * MIB);
    let found = VmDisk::from_system()
        .with_min_bytes(MIN)
        .detect(&scan_tree(&h), &system::ctx(false, vec![]))
        .unwrap();
    assert!(found.is_empty());
}

#[cfg(not(target_os = "macos"))]
#[test]
fn mac_disks_are_not_looked_for_elsewhere() {
    let (_t, h) = base();
    file(
        &h.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"),
        2 * MIB,
    );
    file(&h.join(".colima/_lima/_disks/colima/datadisk"), 2 * MIB);
    file(&h.join(".orbstack/data/data.img"), 2 * MIB);
    assert!(detect(&h).is_empty());
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use common::system::allocated;
    use std::path::PathBuf;

    fn docker_raw(h: &Path) -> PathBuf {
        h.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
    }

    #[test]
    fn docker_desktop_disks_are_measured_as_files() {
        let (_t, h) = base();
        let raw = docker_raw(&h);
        let qcow = raw.with_file_name("Docker.qcow2");
        file(&raw, 2 * MIB);
        file(&qcow, 2 * MIB);
        file(&raw.with_file_name("Docker.raw.bak"), 2 * MIB);
        // Sparse, as the real one is: the allocated size counts.
        fs::File::options()
            .write(true)
            .open(&raw)
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let found = detect(&h);
        assert_eq!(
            paths(&found),
            [qcow.to_str().unwrap(), raw.to_str().unwrap()]
        );
        let f = &found[1];
        assert_eq!(f.bytes, allocated(&raw));
        assert!(f.bytes < 1 << 30);
        assert!(f.file_identity.is_some());
        assert!(f.reason.starts_with("Docker Desktop's VM disk ("));
        assert!(!f.reason.contains("also set up here"), "{}", f.reason);
        system::assert_advice_only(&found, &scan_tree(&h), &ctx(&h));
    }

    #[test]
    fn docker_desktop_next_to_another_runtime_says_so() {
        let (_t, h) = base();
        file(&docker_raw(&h), 2 * MIB);
        let reason = |cx: &DetectContext| {
            let found = VmDisk::with_env([("X", "y")])
                .with_min_bytes(MIN)
                .detect(&scan_tree(&h), cx)
                .unwrap();
            assert_eq!(found.len(), 1, "{found:#?}");
            found[0].reason.clone()
        };
        // By the socket in use, with no state directory in the scan.
        for (socket, name) in [
            (".colima/default/docker.sock", "Colima"),
            (".orbstack/run/docker.sock", "OrbStack"),
        ] {
            let mut cx = ctx(&h);
            cx.docker_socket.path = h.join(socket).to_string_lossy().into_owned();
            let r = reason(&cx);
            assert!(r.contains(&format!(". {name} is also set up here")), "{r}");
        }
        // By their directories.
        file(&h.join(".colima/default/colima.yaml"), 10);
        let r = reason(&ctx(&h));
        assert!(r.contains(". Colima is also set up here"), "{r}");
        file(&h.join(".orbstack/config/docker.json"), 10);
        let r = reason(&ctx(&h));
        assert!(
            r.contains(". Colima and OrbStack are also set up here"),
            "{r}"
        );
    }

    #[test]
    fn colima_disks_are_reported_by_directory() {
        let (_t, h) = base();
        let disks = h.join(".colima/_lima/_disks");
        file(&disks.join("colima/datadisk"), 2 * MIB);
        file(&disks.join("colima-work/datadisk"), 2 * MIB);
        file(&disks.join("tiny/datadisk"), 1000);
        file(&disks.join("a-file"), 2 * MIB);
        file(&h.join("real/datadisk"), 2 * MIB);
        symlink(h.join("real"), disks.join("linked")).unwrap();
        let found = detect(&h);
        assert_eq!(
            paths(&found),
            [
                disks.join("colima").to_str().unwrap(),
                disks.join("colima-work").to_str().unwrap()
            ]
        );
        assert!(found[0].reason.starts_with("Colima VM disk colima ("));
        let text = &found[0].action.text;
        assert!(
            text.contains("inside the VM") && text.contains("compact") && text.contains("recreate"),
            "{text}"
        );
        system::assert_advice_only(&found, &scan_tree(&h), &ctx(&h));
    }

    #[test]
    fn orbstack_disk_is_measured_as_a_file() {
        let (_t, h) = base();
        let img = h.join(".orbstack/data/data.img");
        file(&img, 2 * MIB);
        let found = detect(&h);
        assert_eq!(paths(&found), [img.to_str().unwrap()]);
        assert_eq!(found[0].bytes, allocated(&img));
        assert!(found[0].file_identity.is_some());
        system::assert_advice_only(&found, &scan_tree(&h), &ctx(&h));
    }

    #[test]
    fn disk_file_lookalikes_are_ignored() {
        let (_t, h) = base();
        let raw = docker_raw(&h);
        let reset = || {
            fs::remove_dir_all(raw.parent().unwrap()).unwrap();
            fs::create_dir_all(raw.parent().unwrap()).unwrap();
        };
        let none = |what: &str| assert_eq!(paths(&detect(&h)), [""; 0], "{what}");
        file(&raw, 1000);
        none("too small");
        reset();
        file(&h.join("real.raw"), 2 * MIB);
        symlink(h.join("real.raw"), &raw).unwrap();
        none("a symlink");
        reset();
        file(&raw.join("inner"), 2 * MIB);
        none("a directory");
        reset();
        file(&raw, 2 * MIB);
        fs::hard_link(&raw, h.join("link.raw")).unwrap();
        none("another link keeps it allocated");
        fs::remove_file(h.join("link.raw")).unwrap();
        assert_eq!(detect(&h).len(), 1);

        // Its directory was replaced after the walk.
        let tree = scan_tree(&h);
        let dir = raw.parent().unwrap();
        fs::rename(dir, h.join("moved")).unwrap();
        file(&raw, 2 * MIB);
        let det = VmDisk::with_env([("X", "y")]).with_min_bytes(MIN);
        assert!(det.detect(&tree, &ctx(&h)).unwrap().is_empty());
        // Or by a symlink to what was there.
        fs::remove_dir_all(dir).unwrap();
        symlink(h.join("moved"), dir).unwrap();
        assert!(det.detect(&tree, &ctx(&h)).unwrap().is_empty());
    }

    #[test]
    fn explain_walks_from_the_directory_of_a_disk_file() {
        let home = Path::new("/Users/me");
        for p in [
            docker_raw(home),
            docker_raw(home).with_file_name("Docker.qcow2"),
            home.join(".orbstack/data/data.img"),
        ] {
            assert_eq!(
                VmDisk::context_root(&p, home),
                Some((p.parent().unwrap().to_path_buf(), 1))
            );
            assert_eq!(VmDisk::context_root(&p, Path::new("/Users/you")), None);
        }
        assert_eq!(
            VmDisk::context_root(&home.join("vms/Docker.raw"), home),
            None
        );
    }
}
