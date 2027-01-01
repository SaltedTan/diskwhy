//! `dwhy doctor`: permissions, optional tools, and which detectors and probes they enable.
//!
//! Only looks things up; it runs no external commands.

use std::env;
use std::ffi::{CStr, OsStr, OsString};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::detect::{CATALOG, DetectContext, availability};
use crate::fsutil::{RawDir, is_dataless};
use crate::report::{
    self, DetectorAvailability, DetectorStatus, DockerSocket, DoctorReport, Tool, ToolStatus,
};
use crate::system;
use crate::units::human;

/// Optional external tools and what each one enables.
pub const TOOLS: &[(&str, &[&str])] = &[
    (
        "git",
        &["git-worktree", "guard:git-unpublished", "guard:git-dirty"],
    ),
    (
        "docker",
        &[
            "docker-image",
            "docker-build-cache",
            "docker-container",
            "docker-volume",
            "probe:postgres-wal (psql through `docker exec`)",
        ],
    ),
    ("cargo", &["cargo-target (removal via `cargo clean`)"]),
    ("go", &["user-cache: Go build/module caches (`go clean`)"]),
    (
        "uv",
        &[
            "user-cache: uv cache (`uv cache clean`)",
            "tool-versions: uv Pythons (`uv python uninstall`)",
        ],
    ),
    ("pip", &["user-cache: pip cache (`pip cache purge`)"]),
    ("npm", &["user-cache: npm cache (`npm cache clean`)"]),
    ("pnpm", &["user-cache: pnpm store (`pnpm store prune`)"]),
    (
        "yarn",
        &["user-cache: Yarn classic cache (`yarn cache clean`)"],
    ),
    (
        "rustup",
        &["tool-versions: Rust toolchains (`rustup toolchain uninstall`)"],
    ),
    (
        "pyenv",
        &["tool-versions: pyenv Pythons (`pyenv uninstall`)"],
    ),
    (
        "fnm",
        &["tool-versions: fnm Node versions (`fnm uninstall`)"],
    ),
    ("journalctl", &["journald (root only)"]),
    (
        "apt-get",
        &["apt-cache (root only)", "old-kernels (root only)"],
    ),
    ("snap", &["snap-revisions (root only)"]),
    ("dpkg-query", &["old-kernels (root only)"]),
    ("xcrun", &["ios-simulator (macOS)"]),
];

/// Resolves `name` on `path_var` the way a shell would (first executable hit).
pub fn find_on_path(name: &str, path_var: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    env::split_paths(path_var)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

fn is_executable(p: &Path) -> bool {
    p.is_file() && rustix::fs::access(p, rustix::fs::Access::EXEC_OK).is_ok()
}

/// Well-known install locations that are often missing from `$PATH` in
/// non-interactive shells (ssh commands, cron, agents).
fn off_path_candidates(name: &str) -> Vec<PathBuf> {
    let home = env::var_os("HOME").map(PathBuf::from);
    let mut v = Vec::new();
    match name {
        "cargo" | "rustup" => {
            if let Some(ch) = env::var_os("CARGO_HOME") {
                v.push(PathBuf::from(ch).join("bin").join(name));
            }
            if let Some(h) = &home {
                v.push(h.join(".cargo/bin").join(name));
            }
        }
        "go" => {
            v.push(PathBuf::from("/usr/local/go/bin/go"));
            if let Some(h) = &home {
                v.push(h.join(".local/go/bin/go"));
                v.push(h.join("go/bin/go"));
            }
        }
        "pyenv" => {
            if let Some(r) = env::var_os("PYENV_ROOT") {
                v.push(PathBuf::from(r).join("bin/pyenv"));
            }
            if let Some(h) = &home {
                v.push(h.join(".pyenv/bin/pyenv"));
            }
        }
        "fnm" => {
            if let Some(d) = env::var_os("FNM_DIR") {
                v.push(PathBuf::from(d).join("fnm"));
            }
            if let Some(h) = &home {
                v.push(h.join(".local/share/fnm/fnm"));
                v.push(h.join(".cargo/bin/fnm"));
            }
        }
        "uv" => {
            if let Some(h) = &home {
                v.push(h.join(".local/bin/uv"));
                v.push(h.join(".cargo/bin/uv"));
            }
        }
        "git" | "docker" | "journalctl" | "apt-get" | "snap" | "dpkg-query" => {
            v.push(PathBuf::from("/usr/bin").join(name));
            v.push(PathBuf::from("/bin").join(name));
        }
        "xcrun" => v.push(PathBuf::from("/usr/bin/xcrun")),
        _ => {}
    }
    #[cfg(target_os = "macos")]
    {
        v.push(PathBuf::from("/opt/homebrew/bin").join(name));
        v.push(PathBuf::from("/usr/local/bin").join(name));
    }
    v
}

/// Largest Docker CLI config or context metadata file read.
const MAX_DOCKER_CONFIG: u64 = 64 << 10;
/// Most Docker CLI context metadata files looked at.
const MAX_DOCKER_CONTEXTS: usize = 256;
const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// Where the Docker CLI is told to find its daemon.
#[derive(Default)]
struct DockerEnv {
    /// `$DOCKER_HOST`
    host: Option<OsString>,
    /// `$DOCKER_CONTEXT`
    context: Option<OsString>,
    /// `$DOCKER_CONFIG`
    config: Option<OsString>,
    home: Option<PathBuf>,
}

/// The daemon that [`DockerEnv`] names.
#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    /// None in particular: the one on this machine.
    Local,
    Unix(PathBuf),
    /// One that diskwhy cannot talk to, or cannot make out. Another daemon
    /// must not be looked at in its place.
    Unusable(String),
}

impl DockerEnv {
    fn from_system() -> DockerEnv {
        DockerEnv {
            host: env::var_os("DOCKER_HOST"),
            context: env::var_os("DOCKER_CONTEXT"),
            config: env::var_os("DOCKER_CONFIG"),
            home: env::var_os("HOME").map(PathBuf::from),
        }
    }

    /// Prefer `$DOCKER_HOST`, else the context in
    /// `$DOCKER_CONTEXT`, else the config file's `currentContext`. An empty
    /// variable counts as unset, and the context `default` is the local daemon.
    fn endpoint(&self) -> Endpoint {
        let set = |v: &Option<OsString>| v.clone().filter(|v| !v.is_empty());
        if let Some(host) = set(&self.host) {
            return unix_endpoint(&host);
        }
        let name = match set(&self.context) {
            Some(name) => match name.into_string() {
                Ok(name) => name,
                Err(_) => return Endpoint::Unusable("a non-UTF-8 DOCKER_CONTEXT".into()),
            },
            None => match self.current_context() {
                Ok(Some(name)) => name,
                Ok(None) => return Endpoint::Local,
                Err(e) => {
                    return Endpoint::Unusable(format!("Docker config.json ({e})"));
                }
            },
        };
        if name == "default" {
            return Endpoint::Local;
        }
        match self.context_host(&name) {
            Ok(host) => unix_endpoint(OsStr::new(&host)),
            Err(e) => Endpoint::Unusable(format!("Docker context {name:?} ({e})")),
        }
    }

    /// The directory of the CLI's config, `None` when there is none. It is
    /// the user's to place behind symlinks; nothing below it may be one.
    fn open_config_dir(&self) -> Result<Option<OwnedFd>, String> {
        let dir = match self.config.as_ref().filter(|d| !d.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => match self.home.as_ref().filter(|h| h.is_absolute()) {
                Some(home) => home.join(".docker"),
                None => return Ok(None),
            },
        };
        let dir = match std::fs::canonicalize(&dir) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        crate::mounts::open_nofollow(&dir, OFlags::RDONLY | OFlags::DIRECTORY)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    /// `currentContext` of the config file, if it sets one.
    fn current_context(&self) -> Result<Option<String>, String> {
        let Some(dir) = self.open_config_dir()? else {
            return Ok(None);
        };
        let Some(config) = read_json_in(&dir, c"config.json")? else {
            return Ok(None);
        };
        if !config.is_object() {
            return Err("expected a JSON object".into());
        }
        match config.get("currentContext") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(name)) => {
                Ok(Some(name.clone()).filter(|n| !n.is_empty()))
            }
            Some(_) => Err("currentContext is not a string".into()),
        }
    }

    /// The Docker endpoint of context `name`, from the `meta.json` in
    /// `contexts/meta/<digest of the name>` that has that name.
    fn context_host(&self, name: &str) -> Result<String, String> {
        let open = |dir: &OwnedFd, name: &CStr| {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = rustix::fs::openat(dir, name, flags, Mode::empty())?;
            // Listing an evicted iCloud directory would download it.
            if is_dataless(&rustix::fs::fstat(&fd)?) {
                return Err(Errno::IO);
            }
            Ok(fd)
        };
        let dir = self
            .open_config_dir()?
            .ok_or("Docker config directory not found")?;
        let meta_dir = open(&dir, c"contexts")
            .and_then(|dir| open(&dir, c"meta"))
            .map_err(|e| format!("cannot open contexts/meta: {e}"))?;
        let mut buf = vec![MaybeUninit::<u8>::uninit(); 8192];
        let mut entries = RawDir::new(&meta_dir, &mut buf);
        let mut seen = 0;
        while let Some(entry) = entries.next() {
            let entry = entry.map_err(|e| format!("cannot list contexts/meta: {e}"))?;
            if matches!(entry.file_name().to_bytes(), b"." | b"..") {
                continue;
            }
            seen += 1;
            if seen > MAX_DOCKER_CONTEXTS {
                return Err(format!(
                    "not among the first {MAX_DOCKER_CONTEXTS} contexts"
                ));
            }
            // Another context's metadata may be damaged.
            let Ok(dir) = open(&meta_dir, entry.file_name()) else {
                continue;
            };
            let Ok(Some(meta)) = read_json_in(&dir, c"meta.json") else {
                continue;
            };
            if meta.get("Name").and_then(|v| v.as_str()) == Some(name) {
                return meta
                    .pointer("/Endpoints/docker/Host")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .ok_or_else(|| "missing Docker endpoint".into());
            }
        }
        Err("missing or unreadable metadata".into())
    }
}

/// `unix://` with an absolute path, or an endpoint diskwhy cannot use.
fn unix_endpoint(host: &OsStr) -> Endpoint {
    host.to_str()
        .and_then(|h| h.strip_prefix("unix://"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map_or_else(
            || Endpoint::Unusable(host.to_string_lossy().into_owned()),
            Endpoint::Unix,
        )
}

/// The JSON file `name` in `dir`, not following a symlink; `None` when there
/// is no such file. A file larger than [`MAX_DOCKER_CONFIG`] is an error.
fn read_json_in(dir: &OwnedFd, name: &CStr) -> Result<Option<serde_json::Value>, String> {
    let usable = |st: &Stat| {
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            Err("not a regular file")
        } else if is_dataless(st) {
            Err("its contents are not on this disk")
        } else {
            Ok(())
        }
    };
    let st = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    usable(&st)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = rustix::fs::openat(dir, name, flags, Mode::empty()).map_err(|e| e.to_string())?;
    usable(&rustix::fs::fstat(&fd).map_err(|e| e.to_string())?)?;
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_DOCKER_CONFIG + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_DOCKER_CONFIG {
        return Err(format!("larger than {}", human(MAX_DOCKER_CONFIG)));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Whether `p` is a socket, or a symlink to one (as Docker Desktop makes
/// `/var/run/docker.sock`).
fn is_socket(p: &Path) -> bool {
    rustix::fs::stat(p).is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Socket)
}

fn accessible_socket(p: &Path) -> bool {
    is_socket(p)
        && rustix::fs::access(
            p,
            rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
        )
        .is_ok()
}

/// Only a refused connection establishes that a socket is stale. Local
/// errors (permissions, descriptor limits or an overlong path) do not.
#[cfg(target_os = "macos")]
fn listening_socket(p: &Path) -> Option<bool> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, connect, socket};
    let addr = SocketAddrUnix::new(p).ok()?;
    let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).ok()?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).ok()?;
    rustix::io::ioctl_fionbio(&fd, true).ok()?;
    loop {
        match connect(&fd, &addr) {
            Ok(()) | Err(Errno::INPROGRESS | Errno::AGAIN) => return Some(true),
            Err(Errno::INTR) => continue,
            Err(Errno::CONNREFUSED) => return Some(false),
            Err(_) => return None,
        }
    }
}

/// The socket of a daemon on this machine, from those that Docker Desktop,
/// Colima and OrbStack make, plus whether a daemon was listening on it
/// (`None` when the socket is absent or not accessible).
#[cfg(target_os = "macos")]
fn local_socket(home: Option<&Path>) -> (PathBuf, Option<bool>) {
    let mut candidates = vec![PathBuf::from(DEFAULT_DOCKER_SOCKET)];
    if let Some(h) = home.filter(|h| h.is_absolute() && h.to_str().is_some()) {
        candidates.push(h.join(".docker/run/docker.sock"));
        candidates.push(h.join(".colima/default/docker.sock"));
        candidates.push(h.join(".orbstack/run/docker.sock"));
    }
    pick_socket(&candidates).unwrap_or_else(|| (PathBuf::from(DEFAULT_DOCKER_SOCKET), None))
}

/// The first of `candidates` a daemon listens on, so that a stale Docker
/// Desktop socket does not hide a running Colima or OrbStack; else the first
/// accessible one, else the first there is.
#[cfg(target_os = "macos")]
fn pick_socket(candidates: &[PathBuf]) -> Option<(PathBuf, Option<bool>)> {
    let mut existing = None;
    let mut accessible = None;
    for p in candidates.iter().filter(|p| is_socket(p)) {
        existing.get_or_insert(p);
        if accessible_socket(p) {
            let listening = listening_socket(p);
            if listening == Some(true) {
                return Some((p.clone(), listening));
            }
            accessible.get_or_insert((p.clone(), listening));
        }
    }
    accessible.or_else(|| existing.map(|p| (p.clone(), None)))
}

#[cfg(not(target_os = "macos"))]
fn local_socket(_: Option<&Path>) -> (PathBuf, Option<bool>) {
    (PathBuf::from(DEFAULT_DOCKER_SOCKET), None)
}

/// The Docker socket diskwhy uses: `DOCKER_HOST`, else the active
/// context, else a daemon on this machine. When the first two name something
/// other than a Unix socket, or something that cannot be made out, there is
/// no usable socket, whatever daemon this machine runs.
pub fn docker_socket() -> DockerSocket {
    crate::fsutil::never_materialize();
    docker_socket_from(&DockerEnv::from_system())
}

impl DockerSocket {
    /// An unresolved context or unsupported endpoint has no socket path.
    pub fn missing_reason(&self) -> String {
        if Path::new(&self.path).is_absolute() {
            format!("no Docker socket at {}", self.path)
        } else {
            format!("no local Docker socket for {}", self.path)
        }
    }
}

fn docker_socket_from(env: &DockerEnv) -> DockerSocket {
    let (path, listening) = match env.endpoint() {
        // Explicit endpoints are only contacted on demand.
        Endpoint::Unix(path) => (path, None),
        Endpoint::Local => local_socket(env.home.as_deref()),
        Endpoint::Unusable(what) => {
            return DockerSocket {
                path: what,
                exists: false,
                accessible: false,
                listening: None,
            };
        }
    };
    socket_status(path, listening)
}

fn socket_status(path: PathBuf, listening: Option<bool>) -> DockerSocket {
    let exists = is_socket(&path);
    let accessible = exists && listening != Some(false) && accessible_socket(&path);
    DockerSocket {
        path: path.to_string_lossy().into_owned(),
        exists,
        accessible,
        listening: listening.filter(|_| exists),
    }
}

/// The optional tools in [`TOOLS`]: where each is on `$PATH`, or found off it.
pub fn resolve_tools() -> Vec<ToolStatus> {
    let path_var = env::var_os("PATH");
    TOOLS
        .iter()
        .map(|(name, enables)| {
            let on_path = find_on_path(name, path_var.as_deref());
            let off_path = if on_path.is_none() {
                off_path_candidates(name)
                    .into_iter()
                    .find(|p| is_executable(p))
            } else {
                None
            };
            ToolStatus {
                name: (*name).into(),
                path: on_path.map(|p| p.to_string_lossy().into_owned()),
                off_path: off_path.map(|p| p.to_string_lossy().into_owned()),
                enables: enables.iter().map(|s| (*s).into()).collect(),
            }
        })
        .collect()
}

pub fn doctor() -> DoctorReport {
    let ctx = DetectContext::from_system();
    let uid = system::uid();
    let euid = ctx.uid;
    let root = ctx.root;
    let docker_group = system::group("docker")
        .map(|(gid, _)| system::in_group(gid))
        .unwrap_or(false);
    let built: Vec<&str> = crate::detectors::registry()
        .iter()
        .map(|d| d.name())
        .collect();
    let detectors = CATALOG
        .iter()
        .map(|info| {
            let (status, detail) = availability(info, &ctx);
            let (status, detail) = if built.contains(&info.name) {
                (status, detail)
            } else {
                (
                    DetectorAvailability::NotImplemented,
                    format!("not implemented yet; when built: {detail}"),
                )
            };
            DetectorStatus {
                name: info.name.into(),
                milestone: info.milestone.into(),
                status,
                detail,
            }
        })
        .collect();

    let mut notes = Vec::new();
    if root {
        notes.push(
            "running as root: user cleanup targets and their contents must still belong to the effective uid (0)"
                .to_string(),
        );
    } else if cfg!(target_os = "linux") {
        notes.push(format!(
            "running as uid {euid}: directories you cannot read are reported as unaccounted space; `sudo dwhy scan /` measures them"
        ));
    }
    #[cfg(target_os = "macos")]
    {
        notes.push("macOS privacy controls can block scans even with sudo. Your terminal may need Full Disk Access".into());
        notes.push(
            "APFS clones can share blocks, so removing files may free less space than shown".into(),
        );
    }
    if docker_group && !root {
        notes.push(
            "you are in the docker group, which is root-equivalent; Docker findings default to the review tier"
                .to_string(),
        );
    }

    DoctorReport {
        schema: report::SCHEMA.into(),
        tool: Tool::current(),
        host: system::hostname(),
        uid,
        euid,
        root,
        docker_group,
        docker_socket: ctx.docker_socket.clone(),
        tools: ctx.tools.clone(),
        detectors,
        probes: crate::probes::statuses(&ctx),
        notes,
    }
}

/// Whether Docker can be queried without sudo (used for scan hints).
pub fn docker_access() -> bool {
    let s = docker_socket();
    s.accessible
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn path_lookup_respects_order_and_exec_bit() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let mk = |dir: &Path, mode: u32| {
            let p = dir.join("faketool");
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        mk(a.path(), 0o644); // not executable: skipped
        let want = mk(b.path(), 0o755);
        let path = env::join_paths([a.path(), b.path()]).unwrap();
        assert_eq!(find_on_path("faketool", Some(&path)), Some(want));
        assert_eq!(find_on_path("nosuchtool", Some(&path)), None);
        assert_eq!(find_on_path("faketool", None), None);
    }

    #[test]
    fn doctor_lists_every_tool_and_detector() {
        let d = doctor();
        assert_eq!(d.schema, report::SCHEMA);
        let names: Vec<_> = d.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "git",
                "docker",
                "cargo",
                "go",
                "uv",
                "pip",
                "npm",
                "pnpm",
                "yarn",
                "rustup",
                "pyenv",
                "fnm",
                "journalctl",
                "apt-get",
                "snap",
                "dpkg-query",
                "xcrun"
            ]
        );
        assert_eq!(d.detectors.len(), CATALOG.len());
        assert_eq!(d.root, d.euid == 0);
    }

    fn docker_config(home: &Path, current: Option<&str>, context: (&str, &str)) {
        let dir = home.join(".docker");
        std::fs::create_dir_all(dir.join("contexts/meta/abc123")).unwrap();
        if let Some(name) = current {
            std::fs::write(
                dir.join("config.json"),
                format!("{{\"currentContext\":\"{name}\"}}"),
            )
            .unwrap();
        }
        std::fs::write(
            dir.join("contexts/meta/abc123/meta.json"),
            format!(
                "{{\"Name\":\"{}\",\"Endpoints\":{{\"docker\":{{\"Host\":\"{}\"}}}}}}",
                context.0, context.1
            ),
        )
        .unwrap();
    }

    fn docker_env(home: &Path, host: &str, context: &str) -> DockerEnv {
        DockerEnv {
            host: Some(host.into()),
            context: Some(context.into()),
            config: None,
            home: Some(home.to_path_buf()),
        }
    }

    fn unusable(env: &DockerEnv) -> String {
        match env.endpoint() {
            Endpoint::Unusable(what) => {
                let socket = docker_socket_from(env);
                assert!(!socket.exists && !socket.accessible, "{socket:?}");
                assert_eq!(socket.path, what);
                what
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn docker_host_then_docker_context_then_the_current_context() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let unix = |p: &str| Endpoint::Unix(p.into());
        docker_config(home, Some("colima"), ("colima", "unix:///tmp/colima.sock"));
        let other = home.join(".docker/contexts/meta/def456");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(
            other.join("meta.json"),
            r#"{"Name":"other","Endpoints":{"docker":{"Host":"unix:///tmp/other.sock"}}}"#,
        )
        .unwrap();
        let endpoint = |host, context| docker_env(home, host, context).endpoint();
        assert_eq!(
            endpoint("unix:///tmp/env.sock", "other"),
            unix("/tmp/env.sock")
        );
        assert_eq!(endpoint("", "other"), unix("/tmp/other.sock"));
        assert_eq!(endpoint("", ""), unix("/tmp/colima.sock"));
        // `default` is the local daemon, whatever the config file says.
        assert_eq!(endpoint("", "default"), Endpoint::Local);
        // DOCKER_CONFIG overrides $HOME/.docker.
        let config = |config: PathBuf, home: &Path| DockerEnv {
            config: Some(config.into()),
            home: Some(home.into()),
            ..DockerEnv::default()
        };
        let nowhere = home.join("nowhere");
        let env = config(home.join(".docker"), &nowhere);
        assert_eq!(env.endpoint(), unix("/tmp/colima.sock"));
        assert_eq!(config(nowhere, home).endpoint(), Endpoint::Local);
        assert_eq!(DockerEnv::default().endpoint(), Endpoint::Local);
    }

    #[test]
    fn a_docker_host_that_is_not_a_local_socket_disables_docker() {
        use std::os::unix::ffi::OsStringExt;
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        docker_config(home, Some("colima"), ("colima", "unix:///tmp/colima.sock"));
        for host in [
            "tcp://127.0.0.1:2375",
            "ssh://me@build",
            "unix://relative/docker.sock",
            "unix://",
            "/var/run/docker.sock",
        ] {
            assert_eq!(unusable(&docker_env(home, host, "colima")), host);
        }
        let mut env = docker_env(home, "", "");
        env.host = Some(OsString::from_vec(b"unix:///tmp/\xff.sock".to_vec()));
        unusable(&env);
        env.host = None;
        env.context = Some(OsString::from_vec(b"\xff".to_vec()));
        docker_config(home, None, ("�", "unix:///tmp/other.sock"));
        unusable(&env);
    }

    #[test]
    fn a_context_that_is_unknown_or_remote_disables_docker() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        // Nothing configured at all.
        assert!(unusable(&docker_env(home, "", "gone")).contains("gone"));
        assert_eq!(docker_env(home, "", "").endpoint(), Endpoint::Local);
        docker_config(home, None, ("colima", "unix:///tmp/c.sock"));
        assert_eq!(docker_env(home, "", "").endpoint(), Endpoint::Local);
        docker_config(home, Some("default"), ("default", "unix:///tmp/d.sock"));
        assert_eq!(docker_env(home, "", "").endpoint(), Endpoint::Local);
        docker_config(home, Some("missing"), ("colima", "unix:///tmp/c.sock"));
        assert!(unusable(&docker_env(home, "", "")).contains("missing"));
        for host in ["tcp://10.0.0.1:2375", "ssh://build", "unix://c.sock"] {
            docker_config(home, Some("remote"), ("remote", host));
            assert_eq!(unusable(&docker_env(home, "", "")), host);
        }
    }

    #[test]
    fn docker_config_that_cannot_be_trusted_disables_docker() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let socket = "unix:///tmp/colima.sock";
        docker_config(home, Some("colima"), ("colima", socket));
        let config = home.join(".docker/config.json");
        let meta = home.join(".docker/contexts/meta/abc123");
        let endpoint = || docker_env(home, "", "").endpoint();

        // Valid JSON up to and past the limit.
        let padded = |len: usize| {
            let json = r#"{"currentContext":"colima"}"#;
            format!("{json}{}", " ".repeat(len - json.len()))
        };
        std::fs::write(&config, padded(MAX_DOCKER_CONFIG as usize)).unwrap();
        assert_eq!(endpoint(), Endpoint::Unix("/tmp/colima.sock".into()));
        std::fs::write(&config, padded(MAX_DOCKER_CONFIG as usize + 1)).unwrap();
        assert!(unusable(&docker_env(home, "", "")).contains("larger than"));

        for bad in ["not json", "[]", "null", r#"{"currentContext":7}"#] {
            std::fs::write(&config, bad).unwrap();
            unusable(&docker_env(home, "", ""));
        }

        // Symlinks are not followed, at the config file or a context.
        std::fs::write(home.join("elsewhere.json"), padded(100)).unwrap();
        std::fs::remove_file(&config).unwrap();
        symlink(home.join("elsewhere.json"), &config).unwrap();
        unusable(&docker_env(home, "", ""));
        std::fs::remove_file(&config).unwrap();
        std::fs::write(&config, padded(100)).unwrap();
        assert_eq!(endpoint(), Endpoint::Unix("/tmp/colima.sock".into()));
        std::fs::rename(&meta, home.join("moved")).unwrap();
        symlink(home.join("moved"), &meta).unwrap();
        unusable(&docker_env(home, "", ""));
        std::fs::remove_file(&meta).unwrap();
        std::fs::rename(home.join("moved"), &meta).unwrap();

        // An oversized meta.json is not read either.
        let mut body = std::fs::read(meta.join("meta.json")).unwrap();
        body.resize(MAX_DOCKER_CONFIG as usize + 1, b' ');
        std::fs::write(meta.join("meta.json"), body).unwrap();
        unusable(&docker_env(home, "", ""));
    }

    #[test]
    fn only_a_socket_counts_as_a_docker_socket() {
        let t = tempfile::tempdir().unwrap();
        let status = |p: &Path| {
            let s = docker_socket_from(&docker_env(
                t.path(),
                &format!("unix://{}", p.display()),
                "",
            ));
            assert_eq!(s.path, p.to_string_lossy());
            (s.exists, s.accessible)
        };
        let file = t.path().join("file.sock");
        std::fs::write(&file, "").unwrap();
        assert_eq!(status(&file), (false, false));
        assert_eq!(status(t.path()), (false, false));
        assert_eq!(status(&t.path().join("missing.sock")), (false, false));
        let sock = t.path().join("d.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(status(&sock), (true, true));
        let link = t.path().join("link.sock");
        std::os::unix::fs::symlink(&sock, &link).unwrap();
        assert_eq!(status(&link), (true, true));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_local_socket_with_a_listener_is_preferred() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};
        use std::os::unix::net::UnixListener;
        let t = tempfile::tempdir().unwrap();
        let p = |n: &str| t.path().join(n);
        std::fs::write(p("file"), "").unwrap();
        // Bind without `listen()` so a concurrent test thread forking between
        // `socket()` and `FD_CLOEXEC` cannot keep this stale socket listening.
        let stale_fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        rustix::io::fcntl_setfd(&stale_fd, rustix::io::FdFlags::CLOEXEC).unwrap();
        bind(&stale_fd, &SocketAddrUnix::new(p("stale")).unwrap()).unwrap();
        drop(stale_fd);
        let candidates = [p("missing"), p("file"), p("stale"), p("live")];
        assert_eq!(pick_socket(&candidates[..2]), None);
        assert_eq!(pick_socket(&candidates), Some((p("stale"), Some(false))));
        let _live = UnixListener::bind(p("live")).unwrap();
        assert!(
            listening_socket(&p("stale")) == Some(false),
            "stale socket should not be listening"
        );
        assert!(
            listening_socket(&p("live")) == Some(true),
            "live socket should be listening"
        );
        assert_eq!(pick_socket(&candidates), Some((p("live"), Some(true))));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_bound_socket_without_a_listener_is_not_accessible() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("stale.sock");
        // Bind without `listen()` so a concurrent test thread forking between
        // `socket()` and `FD_CLOEXEC` cannot keep this stale socket listening.
        let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).unwrap();
        bind(&fd, &SocketAddrUnix::new(&p).unwrap()).unwrap();
        drop(fd);
        let (path, listening) = pick_socket(std::slice::from_ref(&p)).unwrap();
        let stale = socket_status(path, listening);
        assert_eq!(
            (stale.exists, stale.accessible, stale.listening),
            (true, false, Some(false))
        );
    }

    #[test]
    fn explicit_unix_socket_is_not_connected_eagerly() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("explicit.sock");
        let listener = std::os::unix::net::UnixListener::bind(&p).unwrap();
        listener.set_nonblocking(true).unwrap();
        let host = format!("unix://{}", p.display());
        let s = docker_socket_from(&docker_env(t.path(), &host, ""));
        assert_eq!((s.exists, s.accessible, s.listening), (true, true, None));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "explicit DOCKER_HOST must not be connected during discovery"
        );
        let missing_host = format!("unix://{}", t.path().join("missing.sock").display());
        let missing = docker_socket_from(&docker_env(t.path(), &missing_host, ""));
        assert_eq!(
            (missing.exists, missing.accessible, missing.listening),
            (false, false, None)
        );
    }

    #[test]
    fn a_stopped_docker_socket_is_reported_as_not_listening() {
        let mut c = crate::detect::tests::ctx(&[("docker", Some("/usr/bin/docker"), None)]);
        c.docker_socket = DockerSocket {
            path: "/var/run/docker.sock".into(),
            exists: true,
            accessible: false,
            listening: Some(false),
        };
        for name in ["docker-image", "docker-logs"] {
            let info = CATALOG.iter().find(|d| d.name == name).unwrap();
            let (status, detail) = availability(info, &c);
            assert_eq!(status, DetectorAvailability::Unavailable, "{name}");
            assert_eq!(
                detail, "no Docker daemon is listening on /var/run/docker.sock",
                "{name}"
            );
        }
        // Without `listening`, an inaccessible socket keeps the old detail.
        c.docker_socket.listening = None;
        let info = CATALOG.iter().find(|d| d.name == "docker-image").unwrap();
        let (status, detail) = availability(info, &c);
        assert_eq!(status, DetectorAvailability::Unavailable);
        assert_eq!(detail, "cannot access Docker socket /var/run/docker.sock");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_off_path_finds_homebrew_candidates() {
        let v = off_path_candidates("git");
        assert!(v.contains(&PathBuf::from("/opt/homebrew/bin/git")));
        assert!(v.contains(&PathBuf::from("/usr/local/bin/git")));
    }
}
