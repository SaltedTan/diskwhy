//! `vm-disk`: the disks of local virtual machines, advice only.
//!
//! On macOS: Docker Desktop's `Docker.raw` or `Docker.qcow2`, Colima's disks
//! and OrbStack's `data.img`. Everywhere: Android Virtual Devices. Each is
//! one opaque object holding a whole machine's data, so nothing here is ever
//! offered for removal: its own tool has to shrink or delete it.
//!
//! It reads the scan tree and `fstatat`s the single-file disks without
//! following symlinks. It runs no command.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::measured::{self, Measured, advice, plain_text};
use crate::detect::{Candidate, DetectContext, Detector, age, shell_quote};
use crate::tree::ScanTree;
use crate::units::human;

pub const NAME: &str = "vm-disk";

/// Smaller disks are not worth a finding.
pub const MIN_VM_DISK_BYTES: u64 = 100 << 20;

/// Whether the Mac-only runtimes are looked for.
const MACOS: bool = cfg!(target_os = "macos");

const DOCKER_DESKTOP: &str = "Library/Containers/com.docker.docker/Data/vms/0/data";
const DOCKER_DESKTOP_DISKS: [&str; 2] = ["Docker.raw", "Docker.qcow2"];
const COLIMA: &str = ".colima";
const COLIMA_DISKS: &str = ".colima/_lima/_disks";
const ORBSTACK: &str = ".orbstack";
const ORBSTACK_DISK: &str = ".orbstack/data/data.img";
const ANDROID_AVDS: &str = ".android/avd";

pub struct VmDisk {
    /// `$ANDROID_AVD_HOME`, when absolute.
    avd_home: Option<PathBuf>,
    min_bytes: u64,
}

impl VmDisk {
    /// Reads the process environment.
    pub fn from_system() -> VmDisk {
        VmDisk::with_env(std::env::vars_os())
    }

    /// Uses the given variables instead of the process environment.
    pub fn with_env<I, K, V>(vars: I) -> VmDisk
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        VmDisk {
            avd_home: vars
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .find(|(k, _)| k == "ANDROID_AVD_HOME")
                .map(|(_, v)| PathBuf::from(v))
                .filter(|p| p.is_absolute()),
            min_bytes: MIN_VM_DISK_BYTES,
        }
    }

    /// Reports disks of `min_bytes` or more instead of
    /// [`MIN_VM_DISK_BYTES`].
    pub fn with_min_bytes(self, min_bytes: u64) -> VmDisk {
        VmDisk { min_bytes, ..self }
    }

    /// The directory `dwhy explain` walks from for `path`, with how many
    /// levels below it the path lies, when `path` is a single-file disk in
    /// `home`. Disks that are directories need none: their parent is walked
    /// anyway.
    pub fn context_root(path: &Path, home: &Path) -> Option<(PathBuf, usize)> {
        (MACOS && file_disks(home).any(|p| p == path))
            .then(|| path.parent().map(|dir| (dir.to_path_buf(), 1)))
            .flatten()
    }

    fn mac_disks(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
        home: &Path,
        out: &mut Vec<Candidate>,
    ) {
        for name in DOCKER_DESKTOP_DISKS {
            let path = home.join(DOCKER_DESKTOP).join(name);
            if let Some(m) = measured::file(tree, &path, self.min_bytes) {
                out.push(docker_desktop(ctx, &other_runtimes(tree, ctx, home), m));
            }
        }
        if let Some(disks) = tree.find(&home.join(COLIMA_DISKS)) {
            for &id in tree.children(disks) {
                if let Some(m) = measured::directory(tree, id, self.min_bytes) {
                    let name = plain_text(&tree.name(id).to_string_lossy(), "(unnamed)");
                    out.push(colima(ctx, &name, m));
                }
            }
        }
        if let Some(m) = measured::file(tree, &home.join(ORBSTACK_DISK), self.min_bytes) {
            out.push(orbstack(ctx, m));
        }
    }

    fn android(&self, tree: &ScanTree, ctx: &DetectContext, home: &Path, out: &mut Vec<Candidate>) {
        let custom = self
            .avd_home
            .clone()
            .filter(|dir| super::user_cache::plausible(dir, home));
        let mut seen = HashSet::new();
        for dir in [Some(home.join(ANDROID_AVDS)), custom]
            .into_iter()
            .flatten()
        {
            let Some(avds) = tree.find(&dir).filter(|id| seen.insert(*id)) else {
                continue;
            };
            for &id in tree.children(avds) {
                let file_name = tree.name(id).to_string_lossy();
                let Some(name) = file_name.strip_suffix(".avd").filter(|n| !n.is_empty()) else {
                    continue;
                };
                if let Some(m) = measured::directory(tree, id, self.min_bytes) {
                    // With two AVD homes, the same name may select a
                    // different device in the active directory.
                    let active = self.avd_home.as_ref().is_none_or(|p| p == &dir);
                    out.push(android_device(ctx, name, active, m));
                }
            }
        }
    }
}

/// Where a virtual machine's disk is a single file.
fn file_disks(home: &Path) -> impl Iterator<Item = PathBuf> {
    let desktop = home.join(DOCKER_DESKTOP);
    DOCKER_DESKTOP_DISKS
        .into_iter()
        .map(move |name| desktop.join(name))
        .chain([home.join(ORBSTACK_DISK)])
}

/// The other local Docker runtimes there are signs of: a state directory in
/// the walk, or the Docker socket in use.
fn other_runtimes(tree: &ScanTree, ctx: &DetectContext, home: &Path) -> Vec<&'static str> {
    let socket = Path::new(&ctx.docker_socket.path);
    [(COLIMA, "Colima"), (ORBSTACK, "OrbStack")]
        .into_iter()
        .filter(|(dir, _)| {
            tree.find(&home.join(dir))
                .is_some_and(|id| tree.node(id).is_dir)
                || socket.components().any(|c| c.as_os_str() == *dir)
        })
        .map(|(_, name)| name)
        .collect()
}

fn docker_desktop(ctx: &DetectContext, others: &[&str], m: Measured) -> Candidate {
    let mut reason = format!(
        "Docker Desktop's VM disk ({}) stores images, containers, volumes and build cache. Last written {} ago",
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    if !others.is_empty() {
        let (names, verb) = (
            others.join(" and "),
            if others.len() == 1 { "is" } else { "are" },
        );
        reason.push_str(&format!(
            ". {names} {verb} also set up here. Check whether you still use Docker Desktop before clearing its data"
        ));
    }
    m.review(
        NAME,
        reason,
        advice(
            "leave the disk file in place. Run `docker --context desktop-linux system df` to check usage. Back up any data you need before using Troubleshoot > Clean / Purge data in Docker Desktop"
                .into(),
        ),
        "purging data permanently deletes Docker Desktop containers and volumes. You can pull or rebuild images"
            .into(),
    )
}

fn colima(ctx: &DetectContext, name: &str, m: Measured) -> Candidate {
    let reason = format!(
        "Colima VM disk {name} ({}). Last written {} ago",
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    m.review(
        NAME,
        reason,
        advice(
            "check the profile with `colima list`. Pruning frees space inside the VM. To reclaim space on the Mac, you may need to compact the disk or recreate the VM. Back up its data first"
                .into(),
        ),
        "deleting the disk permanently removes the VM's containers and volumes. You can pull or rebuild images"
            .into(),
    )
}

fn orbstack(ctx: &DetectContext, m: Measured) -> Candidate {
    let reason = format!(
        "OrbStack's VM disk ({}) stores images, containers, volumes and Linux machines. Last written {} ago",
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    m.review(
        NAME,
        reason,
        advice(
            "leave the disk file in place. In OrbStack, review unused images, containers, volumes and Linux machines. Back up any data you need before removing them"
                .into(),
        ),
        "removing a volume or machine permanently deletes its data. You can pull or rebuild images"
            .into(),
    )
}

fn android_device(ctx: &DetectContext, name: &str, active: bool, m: Measured) -> Candidate {
    let reason = format!(
        "Android Virtual Device {} ({}). Last written {} ago",
        plain_text(name, "(unnamed)"),
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    // A name that cannot be typed as shown, or that reads as an option, or
    // that stands in for bytes that are not UTF-8, gets no command.
    let typed = active
        && !name.starts_with('-')
        && !matches!(name, "." | "..")
        && !name.contains(['`', '\\'])
        && !crate::detect::is_lossy(name)
        && plain_text(name, "") == name;
    let delete = if typed {
        format!(
            "`avdmanager delete avd -n {}` or Android Studio's Device Manager",
            shell_quote(name)
        )
    } else {
        "Android Studio's Device Manager".into()
    };
    m.review(
        NAME,
        reason,
        advice(format!(
            "stop the emulator and verify the device name and path with `avdmanager list avd`. If both match and you no longer need it, remove it with {delete}"
        )),
        "deleting the device permanently removes its apps, files and snapshots. You can create a new device from the system image"
            .into(),
    )
}

impl Detector for VmDisk {
    fn name(&self) -> &'static str {
        NAME
    }

    fn detect_candidates(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
    ) -> Result<Vec<Candidate>, String> {
        let mut out = Vec::new();
        if let Some(home) = ctx.home.as_deref().filter(|h| h.is_absolute()) {
            if MACOS {
                self.mac_disks(tree, ctx, home, &mut out);
            }
            self.android(tree, ctx, home, &mut out);
        }
        out.sort_by(|a, b| a.path().cmp(b.path()));
        Ok(out)
    }
}
