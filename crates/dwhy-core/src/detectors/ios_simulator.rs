//! `ios-simulator`: simulator devices and runtime disk images, as
//! `xcrun simctl` lists them.
//!
//! It runs `xcrun simctl list devices -j`, and `xcrun simctl runtime list -j`
//! when the walk holds runtime images. Both only list. Neither runs unless
//! the walk holds the user's `CoreSimulator/Devices`, the system's
//! `CoreSimulator/Images`, or a simulator runtime in `AssetsV2` (every Mac
//! has that directory, most without a runtime in it), so other scans never
//! wait on them.
//!
//! Three kinds of finding, all `review`:
//!
//! - an unavailable device (`isAvailable: false`), deleted by its
//!   own UDID with `simctl delete`, never `delete unavailable`, which would
//!   also take devices the plan does not name;
//! - a large device that is shut down, advice only: it may hold app data;
//! - a runtime image simctl calls deletable, advice only.
//!
//! A device that is running, or on its way up or down, is never reported, nor
//! is the runtime it uses. Without a readable device list nothing is
//! reported, since what is running is unknown.
//!
//! What simctl prints is not trusted: a UDID or runtime identifier must look
//! like a UUID before it goes into a command, and a path must be where
//! CoreSimulator keeps such things and in the walk.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, MapAccess, Visitor};

use super::measured::{self, Measured, advice, plain_text};
use crate::cancel::{self, RunError};
use crate::detect::{Candidate, DetectContext, Detector, age};
use crate::report::{Finding, GuardResult, GuardStatus};
use crate::tree::{NodeId, ScanTree};
use crate::units::human;

pub const NAME: &str = "ios-simulator";

const DEVICES: &str = "Library/Developer/CoreSimulator/Devices";
const IMAGES: &str = "Library/Developer/CoreSimulator/Images";
const ASSETS: &str = "System/Library/AssetsV2";

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT: u64 = 4 << 20;

/// The least each kind of finding must free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatorMinimums {
    /// An unavailable device.
    pub unavailable: u64,
    /// A usable device that is shut down.
    pub shutdown: u64,
    /// A runtime disk image.
    pub runtime: u64,
}

impl Default for SimulatorMinimums {
    fn default() -> Self {
        SimulatorMinimums {
            unavailable: 1 << 20,
            shutdown: 256 << 20,
            runtime: 100 << 20,
        }
    }
}

pub struct IosSimulator {
    /// `/`, above the runtime image directories.
    root: PathBuf,
    simctl: Simctl,
    min: SimulatorMinimums,
}

enum Simctl {
    Live,
    /// Recorded output, for tests.
    Fixed {
        devices: Result<Vec<u8>, String>,
        runtimes: Result<Vec<u8>, String>,
    },
}

#[derive(Clone, Copy)]
enum List {
    Devices,
    Runtimes,
}

impl List {
    fn args(self) -> &'static [&'static str] {
        match self {
            List::Devices => &["simctl", "list", "devices", "-j"],
            List::Runtimes => &["simctl", "runtime", "list", "-j"],
        }
    }
}

#[derive(Deserialize)]
struct DeviceList {
    /// By runtime identifier.
    #[serde(deserialize_with = "unique_map")]
    devices: BTreeMap<String, Vec<Device>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Device {
    udid: String,
    #[serde(default)]
    name: String,
    state: String,
    is_available: bool,
    data_path: Option<PathBuf>,
}

// A duplicate key must not overwrite the only evidence of a booted device.
fn unique_map<'de, D, V>(d: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: de::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a simctl listing with unique keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            let mut seen = HashSet::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                if !seen.insert(key.to_ascii_lowercase()) {
                    return Err(de::Error::custom("duplicate simctl listing key"));
                }
                entries.insert(key, value);
            }
            Ok(entries)
        }
    }
    d.deserialize_map(Unique(std::marker::PhantomData))
}

#[derive(Deserialize)]
struct RuntimeList(#[serde(deserialize_with = "unique_map")] BTreeMap<String, Runtime>);

impl DeviceList {
    fn ambiguous_ids(&self) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut ambiguous = HashSet::new();
        for d in self.devices.values().flatten() {
            let id = d.udid.to_ascii_lowercase();
            if !seen.insert(id.clone()) {
                ambiguous.insert(id);
            }
            // simctl also accepts device names. Do not rely on how it
            // resolves a name that looks like a different device's UDID.
            if valid_id(&d.name) && !d.name.eq_ignore_ascii_case(&d.udid) {
                ambiguous.insert(d.name.to_ascii_lowercase());
            }
            // A different device claiming this one's data is ambiguous too.
            if let Some(path) = &d.data_path {
                let root = if path.ends_with("data") {
                    path.parent().unwrap_or(path)
                } else {
                    path
                };
                if let Some(other) = root.file_name().and_then(|n| n.to_str())
                    && valid_id(other)
                    && !other.eq_ignore_ascii_case(&d.udid)
                {
                    ambiguous.insert(other.to_ascii_lowercase());
                }
            }
        }
        ambiguous
    }
}

impl Device {
    fn matches(&self, dir: &Path) -> bool {
        self.state == "Shutdown"
            && valid_id(&self.udid)
            && self
                .data_path
                .as_deref()
                .is_some_and(|p| p == dir || p == dir.join("data"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Runtime {
    identifier: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    deletable: bool,
    path: Option<PathBuf>,
    runtime_identifier: Option<String>,
    #[serde(default)]
    build: String,
}

/// Require the full UUID. simctl also accepts names and abbreviated IDs.
fn valid_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn valid_runtime(s: &str) -> bool {
    s.strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
}

/// `iOS 17.5` for `com.apple.CoreSimulator.SimRuntime.iOS-17-5`.
fn runtime_name(identifier: &str) -> String {
    let short = identifier
        .strip_prefix("com.apple.CoreSimulator.SimRuntime.")
        .unwrap_or(identifier);
    let name = match short.split_once('-') {
        Some((os, version)) => format!("{os} {}", version.replace('-', ".")),
        None => short.to_string(),
    };
    plain_text(&name, "an unknown runtime")
}

/// Whether `name` in `AssetsV2` holds simulator runtimes, such as
/// `com_apple_MobileAsset_iOSSimulatorRuntime`.
fn is_runtime_asset(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.starts_with("com_apple_MobileAsset_") && n.ends_with("SimulatorRuntime"))
}

impl IosSimulator {
    pub fn from_system() -> IosSimulator {
        IosSimulator {
            root: PathBuf::from("/"),
            simctl: Simctl::Live,
            min: SimulatorMinimums::default(),
        }
    }

    /// Takes `devices` and `runtimes` as the output of
    /// `simctl list devices -j` and `simctl runtime list -j` instead of
    /// running them (an `Err` is a failed run), and looks for runtime images
    /// below `root` instead of `/`.
    pub fn with_responses(
        root: PathBuf,
        devices: Result<Vec<u8>, String>,
        runtimes: Result<Vec<u8>, String>,
    ) -> IosSimulator {
        IosSimulator {
            root,
            simctl: Simctl::Fixed { devices, runtimes },
            min: SimulatorMinimums::default(),
        }
    }

    /// Reports smaller things than [`SimulatorMinimums::default`] does.
    pub fn with_minimums(self, min: SimulatorMinimums) -> IosSimulator {
        IosSimulator { min, ..self }
    }

    /// Only direct image files and simulator AssetData trees are eligible.
    /// Return the exact depth so explain can also reach nested disk images.
    pub fn context_root(&self, path: &Path) -> Option<(PathBuf, usize)> {
        let images = self.root.join(IMAGES);
        let dmg = path.extension().is_some_and(|ext| ext == "dmg");
        if dmg && path.parent() == Some(&images) {
            return Some((images, 1));
        }
        let assets = self.root.join(ASSETS);
        let rel = path.strip_prefix(&assets).ok()?;
        let mut parts = rel.components();
        if !is_runtime_asset(parts.next()?.as_os_str())
            || Path::new(parts.next()?.as_os_str()).extension()? != "asset"
            || parts.next()?.as_os_str() != "AssetData"
            || parts
                .clone()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
            || (!dmg && parts.next().is_some())
        {
            return None;
        }
        let depth = rel.components().count();
        Some((assets, depth))
    }

    fn holds_runtimes(&self, tree: &ScanTree) -> bool {
        tree.find(&self.root.join(IMAGES))
            .is_some_and(|id| tree.node(id).is_dir)
            || tree.find(&self.root.join(ASSETS)).is_some_and(|id| {
                tree.children(id)
                    .iter()
                    .any(|c| is_runtime_asset(tree.name(*c)))
            })
    }

    fn list(&self, ctx: &DetectContext, which: List) -> Result<Vec<u8>, String> {
        match &self.simctl {
            Simctl::Live => run(ctx, which.args()),
            Simctl::Fixed { devices, runtimes } => match which {
                List::Devices => devices.clone(),
                List::Runtimes => runtimes.clone(),
            },
        }
    }

    fn devices(&self, ctx: &DetectContext) -> Result<DeviceList, String> {
        serde_json::from_slice(&self.list(ctx, List::Devices)?)
            .map_err(|e| format!("simctl list devices: {e}"))
    }

    fn runtimes(&self, ctx: &DetectContext) -> Result<Vec<Runtime>, String> {
        let RuntimeList(by_id) = serde_json::from_slice(&self.list(ctx, List::Runtimes)?)
            .map_err(|e| format!("simctl runtime list: {e}"))?;
        Ok(by_id.into_values().collect())
    }

    /// A device can boot or become available after the apply scan, while
    /// another plan item is running. Re-list immediately before deleting it.
    pub(crate) fn deletion_guard(ctx: &DetectContext, f: &Finding) -> GuardResult {
        let dir = Path::new(&f.path);
        let check = || -> Result<(), String> {
            let list = Self::from_system().devices(ctx)?;
            let ambiguous = list.ambiguous_ids();
            for d in list.devices.values().flatten() {
                if !d.is_available
                    && d.matches(dir)
                    && !ambiguous.contains(&d.udid.to_ascii_lowercase())
                    && ctx
                        .home
                        .as_ref()
                        .is_some_and(|h| h.join(DEVICES).join(&d.udid) == dir)
                    && f.action.argv.as_ref().and_then(|a| a.last()) == Some(&d.udid)
                {
                    let data = d.data_path.as_ref().expect("matched data path");
                    let st = crate::plan::stat_nofollow(data)
                        .map_err(|e| format!("cannot verify simulator data directory: {e}"))?;
                    let root = crate::plan::stat_nofollow(dir)
                        .map_err(|e| format!("cannot verify simulator directory: {e}"))?;
                    if rustix::fs::FileType::from_raw_mode(st.st_mode)
                        == rustix::fs::FileType::Directory
                        && st.st_dev == root.st_dev
                        && !crate::fsutil::is_dataless(&st)
                    {
                        return Ok(());
                    }
                }
            }
            Err("cannot confirm that this simulator is still unavailable, shut down and using the same data directory".into())
        };
        let (status, detail) = match check() {
            Ok(()) => (
                GuardStatus::Pass,
                "simctl confirms the simulator is unavailable and shut down".into(),
            ),
            Err(e) => (GuardStatus::Block, e),
        };
        GuardResult {
            name: "simulator-state".into(),
            status,
            detail,
        }
    }

    fn device_findings(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
        devices: NodeId,
        list: &DeviceList,
    ) -> Vec<Candidate> {
        let ambiguous = list.ambiguous_ids();
        let mut out = Vec::new();
        for (runtime, d) in list
            .devices
            .iter()
            .flat_map(|(r, ds)| ds.iter().map(move |d| (r, d)))
        {
            // One listed twice has no single state to go by.
            if !valid_id(&d.udid) || ambiguous.contains(&d.udid.to_ascii_lowercase()) {
                continue;
            }
            let Some(node) = tree.child_named(devices, &d.udid) else {
                continue;
            };
            let dir = tree.path(node);
            if !d.matches(&dir)
                || tree.node(node).dev != tree.node(devices).dev
                || (d.data_path.as_deref() != Some(&dir)
                    && !tree.child_named(node, "data").is_some_and(|data| {
                        tree.node(data).is_dir && tree.node(data).dev == tree.node(node).dev
                    }))
            {
                continue;
            }
            let found = if d.is_available {
                measured::directory(tree, node, self.min.shutdown)
                    .map(|m| shutdown_device(ctx, d, runtime, m))
            } else {
                measured::directory(tree, node, self.min.unavailable)
                    .map(|m| unavailable_device(ctx, d, runtime, m))
            };
            out.extend(found);
        }
        out
    }

    fn runtime_findings(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
        runtimes: &[Runtime],
        list: &DeviceList,
    ) -> Vec<Candidate> {
        // If a runtime key is malformed, its devices cannot be reliably
        // associated with the images simctl lists.
        if list.devices.keys().any(|key| !valid_runtime(key)) {
            return Vec::new();
        }
        let ambiguous = list.ambiguous_ids();
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        let mut duplicate_ids = HashSet::new();
        let mut duplicate_paths = HashSet::new();
        for r in runtimes {
            let id = r.identifier.to_ascii_lowercase();
            if !ids.insert(id.clone()) {
                duplicate_ids.insert(id);
            }
            if let Some(p) = &r.path {
                let key = PathBuf::from(p.as_os_str().to_ascii_lowercase());
                if !paths.insert(key.clone()) {
                    duplicate_paths.insert(key);
                }
            }
        }
        let mut out = Vec::new();
        for r in runtimes {
            let (Some(path), Some(runtime)) = (&r.path, &r.runtime_identifier) else {
                continue;
            };
            let users = list
                .devices
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(runtime))
                .map_or(&[][..], |(_, users)| users.as_slice());
            if !r.deletable
                || r.state != "Ready"
                || !valid_id(&r.identifier)
                || !valid_runtime(runtime)
                || duplicate_ids.contains(&r.identifier.to_ascii_lowercase())
                || duplicate_paths.contains(Path::new(&path.as_os_str().to_ascii_lowercase()))
                || users.iter().any(|d| {
                    d.state != "Shutdown"
                        || !valid_id(&d.udid)
                        || ambiguous.contains(&d.udid.to_ascii_lowercase())
                })
                || self.context_root(path).is_none()
            {
                continue;
            }
            let found = if path.ends_with("AssetData") {
                tree.find(path)
                    .and_then(|id| measured::directory(tree, id, self.min.runtime))
            } else {
                measured::file(tree, path, self.min.runtime)
            };
            out.extend(found.map(|m| runtime_image(ctx, r, runtime, users.len(), m)));
        }
        out
    }
}

fn unavailable_device(ctx: &DetectContext, d: &Device, runtime: &str, m: Measured) -> Candidate {
    let reason = format!(
        "{} simulator for {} ({}) is shut down and unavailable. Last written {} ago",
        plain_text(&d.name, "(unnamed)"),
        runtime_name(runtime),
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    let xcrun = ctx.tool_command("xcrun").unwrap_or_else(|| "xcrun".into());
    let action = super::command_action(vec![
        xcrun,
        "simctl".into(),
        "delete".into(),
        d.udid.clone(),
    ]);
    m.review(
        NAME,
        reason,
        action,
        "deleting this simulator permanently removes its apps, files and settings. Check whether you can restore the runtime first"
            .into(),
    )
}

fn shutdown_device(ctx: &DetectContext, d: &Device, runtime: &str, m: Measured) -> Candidate {
    let udid = &d.udid;
    let reason = format!(
        "{} simulator for {} ({}) is shut down. Last written {} ago",
        plain_text(&d.name, "(unnamed)"),
        runtime_name(runtime),
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    m.review(
        NAME,
        reason,
        advice(format!(
            "use `xcrun simctl erase {udid}` to reset the device or `xcrun simctl delete {udid}` to remove it"
        )),
        "both actions permanently remove the simulator's apps, files and settings"
            .into(),
    )
}

fn runtime_image(
    ctx: &DetectContext,
    r: &Runtime,
    runtime: &str,
    users: usize,
    m: Measured,
) -> Candidate {
    let name = runtime_name(runtime);
    let build = match plain_text(&r.build, "") {
        b if b.is_empty() => String::new(),
        b => format!(" build {b}"),
    };
    let users = match users {
        0 => "No simulator uses it".to_string(),
        1 => "One simulator needs it to boot".to_string(),
        n => format!("{n} simulators need it to boot"),
    };
    let reason = format!(
        "simctl lists the {name}{build} runtime ({}) as deletable. {users}. Last written {} ago",
        human(m.bytes),
        age(ctx.now, m.modified),
    );
    m.review(
        NAME,
        reason,
        advice(format!(
            "if you no longer test on {name}, run `xcrun simctl runtime delete {}`",
            r.identifier
        )),
        format!("to restore the {name} runtime, download it again in Xcode. Apple may no longer offer it"),
    )
}

/// The output of `xcrun <args>`.
fn run(ctx: &DetectContext, args: &[&str]) -> Result<Vec<u8>, String> {
    let xcrun = ctx.tool_command("xcrun").unwrap_or_else(|| "xcrun".into());
    let shown = format!("xcrun {}", args.join(" "));
    let out = cancel::output(
        Command::new(&xcrun).args(args).current_dir("/"),
        &ctx.cancel,
        Some(TIMEOUT),
        MAX_OUTPUT,
    )
    .map_err(|e| match e {
        RunError::Canceled => "canceled".to_string(),
        RunError::Spawn(e) | RunError::Wait(e) => format!("cannot run {xcrun}: {e}"),
        RunError::Timeout => format!("`{shown}` timed out"),
    })?;
    if out.stdout.len() as u64 >= MAX_OUTPUT {
        return Err(format!("`{shown}` reached the 4 MiB output limit"));
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let last = err.lines().rev().find(|l| !l.trim().is_empty());
        let detail = last
            .map(|line| format!(": {}", plain_text(line, "no details")))
            .unwrap_or_default();
        return Err(format!("`{shown}` failed ({}){detail}", out.status));
    }
    Ok(out.stdout)
}

impl Detector for IosSimulator {
    fn name(&self) -> &'static str {
        NAME
    }

    fn detect_candidates(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
    ) -> Result<Vec<Candidate>, String> {
        match self.detect_with_coverage(tree, ctx) {
            (found, Some(e)) if found.is_empty() => Err(e),
            (found, _) => Ok(found),
        }
    }

    /// Device findings stand when only the runtime list fails; the error
    /// says the runtimes were not checked.
    fn detect_with_coverage(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
    ) -> (Vec<Candidate>, Option<String>) {
        let devices = ctx
            .home
            .as_deref()
            .filter(|h| h.is_absolute())
            .and_then(|h| tree.find(&h.join(DEVICES)))
            .filter(|id| tree.node(*id).is_dir);
        let runtimes = self.holds_runtimes(tree);
        if devices.is_none() && !runtimes {
            return (Vec::new(), None);
        }
        let list = match self.devices(ctx) {
            Ok(list) => list,
            Err(e) => return (Vec::new(), Some(e)),
        };
        let mut out =
            devices.map_or_else(Vec::new, |id| self.device_findings(tree, ctx, id, &list));
        let mut error = None;
        if runtimes {
            match self.runtimes(ctx) {
                Ok(r) => out.extend(self.runtime_findings(tree, ctx, &r, &list)),
                Err(e) => error = Some(e),
            }
        }
        if ctx.cancel.is_canceled() {
            return (Vec::new(), Some("canceled".into()));
        }
        out.sort_by(|a, b| a.path().cmp(b.path()));
        (out, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_must_be_full_uuids() {
        assert!(valid_id("64EA6AE5-77FD-4353-8172-5E386361EB2B"));

        for bad in [
            "",
            "abc",
            "deadbeef",
            "64EA6AE5-77FD-4353-8172-5E386361EB2-",
            "-4EA6AE5-77FD",
            "--set=/tmp",
            "../../../etc",
            "unavailable",
            "64EA6AE5 77FD",
            "64EA6AE5-77FD\n",
            &"a".repeat(65),
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn runtimes_are_named_for_people() {
        let named = |s: &str| runtime_name(&format!("com.apple.CoreSimulator.SimRuntime.{s}"));
        assert_eq!(named("iOS-17-5"), "iOS 17.5");
        assert_eq!(named("watchOS-10-0"), "watchOS 10.0");
        assert_eq!(named("iOS"), "iOS");
        assert_eq!(named("iOS-17\u{1b}-5"), "iOS 17.5");
        assert_eq!(runtime_name(""), "an unknown runtime");
    }

    #[test]
    fn explain_walks_from_where_runtimes_are_kept() {
        let d = IosSimulator::from_system();
        let images = PathBuf::from("/Library/Developer/CoreSimulator/Images");
        assert_eq!(
            d.context_root(&images.join("64EA6AE5-77FD-4353-8172-5E386361EB2B.dmg")),
            Some((images.clone(), 1))
        );
        let assets = PathBuf::from("/System/Library/AssetsV2");
        assert_eq!(
            d.context_root(
                &assets.join("com_apple_MobileAsset_iOSSimulatorRuntime/ab.asset/AssetData")
            ),
            Some((assets.clone(), 3))
        );
        assert_eq!(
            d.context_root(&assets.join("com_apple_MobileAsset_Font7/ab.asset/AssetData")),
            None
        );
        assert_eq!(d.context_root(&assets), None);
        assert_eq!(d.context_root(&images), None);
        assert_eq!(d.context_root(Path::new("/srv/Images/x.dmg")), None);
    }
}
