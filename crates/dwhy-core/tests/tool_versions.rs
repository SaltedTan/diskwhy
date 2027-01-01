//! `tool-versions` on fake home directories.

pub mod common;

use common::{file, scan_tree_4 as scan_tree};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dwhy_core::apply::{self, Policy};
use dwhy_core::detect::{self, DetectContext, Detector, finding_id};
use dwhy_core::detectors::{ToolVersions, registry};
use dwhy_core::guard::Processes;
use dwhy_core::plan::{self, Selection};
use dwhy_core::report::{
    ActionKind, ApplyOutcome, DockerSocket, Finding, GuardStatus, Plan, PlanScan, Tier, ToolStatus,
};
use dwhy_core::tree::ScanTree;

const MB: usize = 1 << 20;

/// `tools`: (name, on PATH at) for each tool that is installed.
fn ctx(home: &Path, tools: &[(&str, &str)]) -> DetectContext {
    DetectContext {
        uid: 1000,
        root: false,
        home: Some(home.to_path_buf()),
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
        tools: tools
            .iter()
            .map(|(n, p)| ToolStatus {
                name: (*n).into(),
                path: Some((*p).into()),
                off_path: None,
                enables: vec![],
            })
            .collect(),
        docker_socket: DockerSocket {
            path: "/nonexistent".into(),
            exists: false,
            accessible: false,
            listening: None,
        },
        docker: dwhy_core::docker::Source::none(),
        cancel: Default::default(),
        scratch_paths: Vec::new(),
        scratch_stale_days: dwhy_core::detectors::SCRATCH_STALE_DAYS,
    }
}

fn detect_with(
    root: &Path,
    home: &Path,
    env: &[(&str, &str)],
    tools: &[(&str, &str)],
) -> Vec<Finding> {
    let d = ToolVersions::with_env(env.iter().map(|(k, v)| (k.to_string(), v.to_string())))
        .with_running_exes(Vec::new());
    run(&d, root, home, tools)
}

fn run(d: &ToolVersions, root: &Path, home: &Path, tools: &[(&str, &str)]) -> Vec<Finding> {
    let mut f = d
        .detect(&scan_tree(root), &ctx(home, tools))
        .expect("tool-versions never fails");
    f.sort_by(|a, b| a.path.cmp(&b.path));
    f
}

/// `home` scanned with `exes` as the running processes' executables.
fn detect_running(home: &Path, exes: &[PathBuf]) -> Vec<Finding> {
    let d = ToolVersions::with_env(Vec::<(String, String)>::new()).with_running_exes(exes.to_vec());
    run(&d, home, home, &[])
}

fn detect(home: &Path) -> Vec<Finding> {
    detect_with(home, home, &[], &[])
}

fn paths(f: &[Finding]) -> Vec<String> {
    let mut p: Vec<String> = f.iter().map(|f| f.path.clone()).collect();
    p.sort();
    p
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn text(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

/// An installed version: a directory holding 2 MiB.
fn install(dir: &Path) -> PathBuf {
    file(&dir.join("bin/tool"), 2 * MB);
    dir.to_path_buf()
}

/// A venv in `dir` whose interpreter is `home_bin`.
fn venv(dir: &Path, home_bin: &Path) {
    text(
        &dir.join("pyvenv.cfg"),
        &format!("home = {}\nversion_info = 3.12.15\n", home_bin.display()),
    );
}

const HOST: &str = "x86_64-unknown-linux-gnu";

fn rustup_home(home: &Path, default: &str, toolchains: &[&str]) -> PathBuf {
    let r = home.join(".rustup");
    text(
        &r.join("settings.toml"),
        &format!(
            "version = \"12\"\ndefault_toolchain = \"{default}\"\nprofile = \"minimal\"\n\n[overrides]\n"
        ),
    );
    for t in toolchains {
        install(&r.join("toolchains").join(t));
    }
    r
}

fn tc(name: &str) -> String {
    format!("{name}-{HOST}")
}

#[test]
fn rust_toolchains_default_pins_and_newest() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let names = [
        tc("stable"),
        tc("nightly"),
        tc("1.80.0"),
        tc("1.85.1"),
        tc("1.90.0"),
        tc("1.95.0"),
        tc("nightly-2025-01-01"),
        tc("nightly-2025-06-01"),
    ];
    let r = rustup_home(
        home,
        &tc("stable"),
        &names.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    // Pinned by a project (toml), a legacy file, and nothing else.
    text(
        &home.join("code/a/rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.85.1\" # pinned\ncomponents = [\"clippy\"]\n",
    );
    text(&home.join("code/b/rust-toolchain"), "1.90.0\n");

    let found = detect(home);
    let t = r.join("toolchains");
    assert_eq!(
        paths(&found),
        [
            s(&t.join(tc("1.80.0"))),
            s(&t.join(tc("nightly-2025-01-01")))
        ]
    );
    let f = &found[0];
    assert_eq!(f.detector, "tool-versions");
    assert_eq!(f.tier, Tier::Rebuildable);
    assert_eq!(f.id, finding_id("tool-versions", &f.path));
    // No rustup found: removal by path, recovery still names rustup.
    assert_eq!(f.action.kind, ActionKind::RemovePath);
    assert_eq!(f.action.text, format!("remove {}", f.path));
    assert_eq!(
        f.recovery.how.as_deref(),
        Some(format!("rustup toolchain install {}", tc("1.80.0")).as_str())
    );
    assert!(
        f.reason
            .starts_with(&format!("Rust toolchain {} (", tc("1.80.0"))),
        "{}",
        f.reason
    );
    assert!(
        f.reason
            .contains(&format!("not the default ({})", tc("stable"))),
        "{}",
        f.reason
    );
    assert!(
        !f.recovery.cost.contains("not scanned"),
        "{}",
        f.recovery.cost
    );
}

#[test]
fn rustup_command_overrides_and_rustup_home() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let r = home.join("rh");
    text(
        &r.join("settings.toml"),
        &format!(
            "default_toolchain = \"stable\"\n[overrides]\n\"/srv/proj\" = \"{}\"\n",
            tc("1.70.0")
        ),
    );
    for t in [tc("stable"), tc("1.70.0"), tc("1.75.0"), tc("1.79.0")] {
        install(&r.join("toolchains").join(t));
    }
    let found = detect_with(
        home,
        home,
        &[("RUSTUP_HOME", &s(&r))],
        &[("rustup", "/usr/bin/rustup")],
    );
    assert_eq!(paths(&found), [s(&r.join("toolchains").join(tc("1.75.0")))]);
    let f = &found[0];
    assert_eq!(f.action.kind, ActionKind::Command);
    let want = vec![
        "env".to_string(),
        format!("RUSTUP_HOME={}", r.display()),
        "rustup".into(),
        "toolchain".into(),
        "uninstall".into(),
        tc("1.75.0"),
    ];
    assert_eq!(f.action.argv.as_ref(), Some(&want));
    assert_eq!(
        f.action.text,
        format!(
            "env RUSTUP_HOME={} rustup toolchain uninstall {}",
            r.display(),
            tc("1.75.0")
        )
    );
}

#[test]
fn channel_pins_do_not_match_dated_toolchains() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let r = rustup_home(
        home,
        &tc("stable"),
        &[
            &tc("stable"),
            &tc("nightly-2025-01-01"),
            &tc("nightly-2025-02-01"),
        ],
    );
    text(
        &home.join("p/rust-toolchain.toml"),
        "[toolchain]\nchannel = \"nightly\"\n",
    );
    // `nightly` names the rolling nightly, not a dated one: the older dated
    // toolchain is still reported.
    assert_eq!(
        paths(&detect(home)),
        [s(&r.join("toolchains").join(tc("nightly-2025-01-01")))]
    );
    text(
        &home.join("q/rust-toolchain.toml"),
        "[toolchain]\nchannel = \"nightly-2025-01-01\"\n",
    );
    assert_eq!(paths(&detect(home)), Vec::<String>::new());
}

fn uv_root(home: &Path) -> PathBuf {
    home.join(".local/share/uv/python")
}

#[test]
fn uv_pythons_venvs_pins_and_shims() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = uv_root(home);
    let k = |v: &str| format!("cpython-{v}-linux-x86_64-gnu");
    for v in ["3.9.25", "3.10.4", "3.11.2", "3.11.9", "3.12.15", "3.13.1"] {
        install(&root.join(k(v)));
    }
    fs::create_dir_all(root.join(".temp")).unwrap();
    // Minor-version link, as recent uv makes; a venv made through it.
    symlink(
        root.join(k("3.12.15")),
        root.join("cpython-3.12-linux-x86_64-gnu"),
    )
    .unwrap();
    venv(
        &home.join("code/app/.venv"),
        &root.join("cpython-3.12-linux-x86_64-gnu/bin"),
    );
    // A project pinning 3.11: keeps the newest 3.11 only.
    text(&home.join("code/lib/.python-version"), "3.11\n");
    // uv's global pin.
    text(&home.join(".config/uv/.python-version"), "cpython@3.10.4\n");
    // The shim for 3.9 in ~/.local/bin.
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    symlink(
        root.join(k("3.9.25")).join("bin/python3.9"),
        home.join(".local/bin/python3.9"),
    )
    .unwrap();

    let found = detect_with(home, home, &[], &[("uv", "/usr/bin/uv")]);
    assert_eq!(
        paths(&found),
        [s(&root.join(k("3.11.2"))), s(&root.join(k("3.9.25")))]
    );
    let f = found
        .iter()
        .find(|f| f.path.ends_with(&k("3.9.25")))
        .unwrap();
    assert_eq!(f.action.kind, ActionKind::Command);
    assert_eq!(
        f.action.text,
        format!(
            "uv python uninstall --install-dir {} {}",
            root.display(),
            k("3.9.25")
        )
    );
    assert_eq!(
        f.recovery.how.as_deref(),
        Some(
            format!(
                "uv python install --install-dir {} {}",
                root.display(),
                k("3.9.25")
            )
            .as_str()
        )
    );
    assert!(
        f.recovery.cost.contains(&format!(
            "also removes {}",
            home.join(".local/bin/python3.9").display()
        )),
        "{}",
        f.recovery.cost
    );
    let g = found
        .iter()
        .find(|f| f.path.ends_with(&k("3.11.2")))
        .unwrap();
    assert!(
        !g.recovery.cost.contains("also removes"),
        "{}",
        g.recovery.cost
    );
}

#[test]
fn relative_uv_default_shim_protects_its_interpreter() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = uv_root(home);
    let old = "cpython-3.10.1-linux-x86_64-gnu";
    install(&root.join(old));
    install(&root.join("cpython-3.12.1-linux-x86_64-gnu"));
    file(&root.join(old).join("bin/python3"), 8);
    let bin = home.join(".local/bin");
    fs::create_dir_all(&bin).unwrap();
    assert_eq!(paths(&detect(home)), [s(&root.join(old))]);
    symlink(
        format!("../share/uv/python/{old}/bin/python3"),
        bin.join("python3"),
    )
    .unwrap();
    assert!(detect(home).is_empty());
}

#[test]
fn uv_default_shim_keeps_its_python() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = uv_root(home);
    let k = |v: &str| format!("cpython-{v}-linux-x86_64-gnu");
    for v in ["3.9.1", "3.10.1", "3.12.1"] {
        install(&root.join(k(v)));
    }
    symlink(
        root.join(k("3.10.1")),
        root.join("cpython-3.10-linux-x86_64-gnu"),
    )
    .unwrap();
    // `uv python install --default 3.10`: python3 runs 3.10 through the
    // minor-version link; python3.9 is only a versioned shim.
    let bin = home.join(".local/bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(
        root.join("cpython-3.10-linux-x86_64-gnu/bin/python3.10"),
        bin.join("python3"),
    )
    .unwrap();
    symlink(
        root.join(k("3.9.1")).join("bin/python3.9"),
        bin.join("python3.9"),
    )
    .unwrap();
    let found = detect(home);
    assert_eq!(paths(&found), [s(&root.join(k("3.9.1")))]);
    assert!(
        found[0]
            .recovery
            .cost
            .contains(&format!("also removes {}", bin.join("python3.9").display())),
        "{}",
        found[0].recovery.cost
    );
}

/// uv installs 3.13.1, 3.14.0 and free-threaded 3.13.2 and 3.14.0, with
/// one project pinning `pin`.
fn uv_variants(pin: &str) -> (Vec<String>, impl Fn(&str) -> String) {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let root = uv_root(&home);
    let k = move |v: &str| s(&root.join(format!("cpython-{v}-linux-x86_64-gnu")));
    for v in [
        "3.13.1",
        "3.14.0",
        "3.13.2+freethreaded",
        "3.14.0+freethreaded",
    ] {
        install(Path::new(&k(v)));
    }
    text(&home.join("code/p/.python-version"), &format!("{pin}\n"));
    (paths(&detect(&home)), k)
}

#[test]
fn uv_python_pins_match_only_their_variant() {
    // uv resolves `3.13` to the plain build, `3.13t` to the free-threaded one.
    let (found, k) = uv_variants("3.13");
    assert_eq!(found, [k("3.13.2+freethreaded")]);
    let (found, k) = uv_variants("3.13t");
    assert_eq!(found, [k("3.13.1")]);
}

#[test]
fn pyenv_python_pins_match_only_their_variant() {
    for (pin, reported) in [("3.13", "3.13.2t"), ("3.13t", "3.13.1")] {
        let home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(home.path()).unwrap();
        let home = home.as_path();
        let versions = home.join(".pyenv/versions");
        for v in ["3.13.1", "3.14.0", "3.13.2t", "3.14.0t"] {
            install(&versions.join(v));
        }
        text(&home.join("code/p/.python-version"), &format!("{pin}\n"));
        assert_eq!(paths(&detect(home)), [s(&versions.join(reported))], "{pin}");
    }
}

#[test]
fn pyenv_pypy_prefix_pin_keeps_the_matching_release() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let versions = home.join(".pyenv/versions");
    for v in ["pypy3.9-7.3.15", "pypy3.10-7.3.15", "3.12.1", "3.13-dev"] {
        install(&versions.join(v));
    }
    // pyenv resolves `pypy3.9` to the newest installed pypy3.9-*.
    text(&home.join("code/p/.python-version"), "pypy3.9\n3.12\n");
    assert_eq!(paths(&detect(home)), Vec::<String>::new());
}

#[test]
fn uv_key_pin_with_a_platform() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = uv_root(home);
    let k = |v: &str| root.join(format!("cpython-{v}-linux-x86_64-gnu"));
    for v in ["3.12.1", "3.12.4", "3.13.0"] {
        install(&k(v));
    }
    text(
        &home.join("code/p/.python-version"),
        "cpython-3.12-linux-x86_64-gnu\n",
    );
    assert_eq!(paths(&detect(home)), [s(&k("3.12.1"))]);
}

#[test]
fn uv_python_install_dir_from_env() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join("pythons");
    install(&root.join("cpython-3.10.1-linux-x86_64-gnu"));
    install(&root.join("cpython-3.12.1-linux-x86_64-gnu"));
    // Not uv's: the default location is ignored when the variable is set.
    install(&uv_root(home).join("cpython-3.8.1-linux-x86_64-gnu"));
    install(&uv_root(home).join("cpython-3.9.1-linux-x86_64-gnu"));
    let found = detect_with(home, home, &[("UV_PYTHON_INSTALL_DIR", &s(&root))], &[]);
    assert_eq!(
        paths(&found),
        [s(&root.join("cpython-3.10.1-linux-x86_64-gnu"))]
    );
    assert_eq!(found[0].action.kind, ActionKind::RemovePath);
}

#[test]
fn pyenv_versions() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".pyenv");
    for v in ["3.8.18", "3.10.13", "3.11.7", "3.12.1", "pypy3.10-7.3.15"] {
        install(&root.join("versions").join(v));
    }
    text(&root.join("version"), "3.10.13\n");
    // A pyenv-virtualenv env made from 3.11.7, inside its version dir.
    venv(
        &root.join("versions/3.11.7/envs/tools"),
        &root.join("versions/3.11.7/bin"),
    );
    let found = detect_with(home, home, &[], &[("pyenv", "/usr/bin/pyenv")]);
    assert_eq!(paths(&found), [s(&root.join("versions/3.8.18"))]);
    assert_eq!(found[0].action.text, "pyenv uninstall -f 3.8.18");
    assert_eq!(
        found[0].recovery.how.as_deref(),
        Some("pyenv install 3.8.18")
    );
}

#[test]
fn nvm_versions_and_aliases() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".nvm");
    let v = |n: &str| root.join("versions/node").join(n);
    for n in [
        "v16.20.2", "v18.19.0", "v18.20.4", "v20.10.0", "v20.18.0", "v22.11.0", "v23.1.0",
    ] {
        install(&v(n));
    }
    // default -> lts/* -> lts/iron -> v20.18.0
    text(&root.join("alias/default"), "lts/*\n");
    text(&root.join("alias/lts/*"), "lts/iron\n");
    text(&root.join("alias/lts/iron"), "v20.18.0\n");
    // A user alias for 18 keeps the newest 18.
    text(&root.join("alias/old"), "18\n");
    // A project pin on 22.
    text(&home.join("code/web/.nvmrc"), "v22.11.0 # pinned\n");

    let found = detect(home);
    assert_eq!(
        paths(&found),
        [s(&v("v16.20.2")), s(&v("v18.19.0")), s(&v("v20.10.0"))]
    );
    let f = &found[0];
    assert_eq!(f.action.kind, ActionKind::RemovePath);
    assert_eq!(f.recovery.how.as_deref(), Some("nvm install v16.20.2"));
    assert!(f.recovery.cost.contains("globally"), "{}", f.recovery.cost);
}

#[test]
fn nvm_with_an_unresolvable_default_reports_nothing() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".nvm");
    for n in ["v16.20.2", "v20.18.0"] {
        install(&root.join("versions/node").join(n));
    }
    text(&root.join("alias/default"), "lts/zzz\n");
    assert_eq!(paths(&detect(home)), Vec::<String>::new());
}

#[test]
fn nvm_project_lts_pin_without_an_alias_file_uses_the_codename() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".nvm");
    let v = |n: &str| root.join("versions/node").join(n);
    for n in ["v20.18.0", "v22.10.0", "v22.11.0", "v23.1.0"] {
        install(&v(n));
    }
    text(&root.join("alias/default"), "23\n");
    // jod is the 22.x LTS line; nvm has no alias/lts/jod file here.
    text(&home.join("code/web/.nvmrc"), "lts/jod\n");
    assert_eq!(paths(&detect(home)), [s(&v("v20.18.0")), s(&v("v22.10.0"))]);
}

#[test]
fn fnm_versions_and_aliases() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".local/share/fnm");
    let v = |n: &str| root.join("node-versions").join(n);
    for n in ["v18.20.4", "v20.18.0", "v21.7.3", "v22.11.0"] {
        install(&v(n).join("installation"));
    }
    fs::create_dir_all(root.join("aliases")).unwrap();
    symlink(
        v("v20.18.0").join("installation"),
        root.join("aliases/default"),
    )
    .unwrap();
    text(&home.join("code/x/.node-version"), "21\n");
    let found = detect_with(home, home, &[], &[("fnm", "/usr/bin/fnm")]);
    assert_eq!(paths(&found), [s(&v("v18.20.4"))]);
    assert_eq!(
        found[0].action.text,
        format!("env FNM_DIR={} fnm uninstall v18.20.4", s(&root))
    );
    assert_eq!(
        found[0].recovery.how,
        Some(format!("env FNM_DIR={} fnm install v18.20.4", s(&root)))
    );
}

#[cfg(target_os = "macos")]
#[test]
fn fnm_commands_name_the_root_they_were_found_in() {
    let (_t, home) = common::base();
    let native = home.join("Library/Application Support/fnm");
    let xdg = home.join(".local/share/fnm");
    let versions = ["v18.20.4", "v20.18.0", "v22.11.0"];
    for (root, default) in [(&native, "v18.20.4"), (&xdg, "v20.18.0")] {
        for v in versions {
            install(&root.join("node-versions").join(v).join("installation"));
        }
        fs::create_dir_all(root.join("aliases")).unwrap();
        symlink(
            root.join("node-versions")
                .join(default)
                .join("installation"),
            root.join("aliases/default"),
        )
        .unwrap();
    }
    let found = detect_with(&home, &home, &[], &[("fnm", "/usr/bin/fnm")]);
    // What is the default in one root is unused in the other.
    assert_eq!(found.len(), 2);
    for (root, unused) in [(&native, "v20.18.0"), (&xdg, "v18.20.4")] {
        let path = s(&root.join("node-versions").join(unused));
        let f = found.iter().find(|f| f.path == path).unwrap();
        let dir = format!("FNM_DIR={}", s(root));
        assert_eq!(
            f.action.argv.as_deref().unwrap(),
            ["env", &dir, "fnm", "uninstall", unused]
        );
        let how = f.recovery.how.as_deref().unwrap();
        assert!(how.starts_with("env FNM_DIR="), "{how}");
        assert!(how.contains(&s(root)), "{how}");
        assert!(how.ends_with(&format!("fnm install {unused}")), "{how}");
    }

    // The native and XDG locations can be the same directory.
    let data = s(native.parent().unwrap());
    let found = detect_with(&home, &home, &[("XDG_DATA_HOME", &data)], &[]);
    assert_eq!(paths(&found), [s(&native.join("node-versions/v20.18.0"))]);
}

fn fnm_home(home: &Path, versions: &[&str]) -> PathBuf {
    let root = home.join(".local/share/fnm");
    for n in versions {
        install(&root.join("node-versions").join(n).join("installation"));
    }
    root.join("node-versions")
}

#[test]
fn fnm_lts_codename_pin() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let v = fnm_home(home, &["v18.20.4", "v20.17.0", "v20.18.0", "v23.1.0"]);
    // iron is the 20.x LTS line (nodejs.org release schedule).
    text(&home.join("code/x/.nvmrc"), "lts/Iron\n");
    assert_eq!(
        paths(&detect(home)),
        [s(&v.join("v18.20.4")), s(&v.join("v20.17.0"))]
    );
}

#[test]
fn fnm_lts_star_pin_keeps_the_newest_even_major() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let v = fnm_home(home, &["v18.20.4", "v20.18.0", "v22.11.0", "v23.1.0"]);
    text(&home.join("code/x/.nvmrc"), "lts/*\n");
    assert_eq!(
        paths(&detect(home)),
        [s(&v.join("v18.20.4")), s(&v.join("v20.18.0"))]
    );
}

#[test]
fn fnm_with_an_unknown_lts_codename_reports_nothing() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    fnm_home(home, &["v18.20.4", "v20.18.0", "v23.1.0"]);
    text(&home.join("code/x/.nvmrc"), "lts/zzz\n");
    text(&home.join("code/y/.nvmrc"), "20\n");
    assert_eq!(paths(&detect(home)), Vec::<String>::new());
}

fn go_install(dir: &Path) {
    file(&dir.join("bin/go"), 2 * MB);
    text(
        &dir.join("VERSION"),
        &format!(
            "{}\ntime 2024-01-01T00:00:00Z\n",
            dir.file_name().unwrap().to_str().unwrap()
        ),
    );
}

#[test]
fn go_sdks() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let sdk = home.join("sdk");
    for n in ["go1.20.14", "go1.21.5", "go1.22.0", "go1.23.4"] {
        go_install(&sdk.join(n));
    }
    install(&sdk.join("android"));
    let go = s(&sdk.join("go1.21.5/bin/go"));
    let found = detect_with(home, home, &[], &[("go", &go)]);
    assert_eq!(
        paths(&found),
        [s(&sdk.join("go1.20.14")), s(&sdk.join("go1.22.0"))]
    );
    assert_eq!(found[0].action.kind, ActionKind::RemovePath);
    assert_eq!(
        found[0].recovery.how.as_deref(),
        Some("go install golang.org/dl/go1.20.14@latest && go1.20.14 download")
    );
}

#[test]
fn go_sdk_detection_ignores_lookalikes_before_choosing_the_newest() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let sdk = home.join("sdk");
    for name in [
        "go1.20",
        "go1.21.1",
        "go1.20 archive",
        "go1.21 archive",
        "go1.22rc1",
        "go1.22rc2",
        "go1.23rc1",
    ] {
        go_install(&sdk.join(name));
    }
    // Neither an exact release name nor a higher version makes a directory an SDK.
    install(&sdk.join("go1.19.1"));
    install(&sdk.join("go1.26.1"));
    go_install(&sdk.join("go1.18"));
    text(&sdk.join("go1.18/VERSION"), "go1.17\n");
    file(&sdk.join("go1.17/my.data"), 2 * MB);
    text(&sdk.join("go1.17/VERSION"), "go1.17\n");
    symlink(sdk.join("go1.20/bin"), sdk.join("go1.17/bin")).unwrap();
    assert_eq!(
        paths(&detect(&home)),
        [s(&sdk.join("go1.20")), s(&sdk.join("go1.22rc1"))]
    );
}

#[test]
fn go_on_path_through_a_symlink_keeps_its_sdk() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let sdk = home.join("sdk");
    for n in ["go1.20.14", "go1.21.5", "go1.22.0"] {
        go_install(&sdk.join(n));
    }
    fs::create_dir_all(home.join("bin")).unwrap();
    symlink(sdk.join("go1.21.5/bin/go"), home.join("bin/go")).unwrap();
    let found = detect_with(home, home, &[], &[("go", &s(&home.join("bin/go")))]);
    assert_eq!(paths(&found), [s(&sdk.join("go1.20.14"))]);
}

const C1: &str = "1111111111111111111111111111111111111111";
const C2: &str = "2222222222222222222222222222222222222222";
const C3: &str = "3333333333333333333333333333333333333333";

#[test]
fn vscode_servers_and_clis() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".vscode-server");
    let servers = root.join("cli/servers");
    for c in [C1, C2, C3] {
        install(&servers.join(format!("Stable-{c}")));
        file(&root.join(format!("code-{c}")), 2 * MB);
    }
    install(&servers.join("not-a-server"));
    // C2 is the most recently used, although C3 is newer on disk.
    text(
        &servers.join("lru.json"),
        &format!("[\"Stable-{C2}\",\"Stable-{C3}\",\"Stable-{C1}\"]"),
    );
    let found = detect(home);
    assert_eq!(
        paths(&found),
        [
            s(&servers.join(format!("Stable-{C1}"))),
            s(&servers.join(format!("Stable-{C3}"))),
            s(&root.join(format!("code-{C1}"))),
            s(&root.join(format!("code-{C3}"))),
        ]
    );
    for f in &found {
        assert_eq!(f.action.kind, ActionKind::RemovePath);
        assert!(f.recovery.how.is_none());
        assert!(f.reason.contains(C2), "{}", f.reason);
        assert!(f.bytes >= 2 * MB as u64, "{}", f.bytes);
    }
}

#[test]
fn vscode_without_lru_keeps_the_newest() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let root = home.join(".vscode-server");
    let old = install(&root.join(format!("bin/{C1}")));
    install(&root.join(format!("bin/{C2}")));
    let t = SystemTime::now() - Duration::from_secs(30 * 86_400);
    for p in [old.join("bin/tool"), old.join("bin"), old.clone()] {
        fs::File::open(&p).unwrap().set_modified(t).unwrap();
    }
    assert_eq!(paths(&detect(home)), [s(&old)]);
}

#[test]
fn notes_unscanned_home_and_skips_small_versions() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let r = rustup_home(
        home,
        &tc("stable"),
        &[&tc("stable"), &tc("1.80.0"), &tc("1.81.0")],
    );
    // Too small to report.
    fs::create_dir_all(r.join("toolchains").join(tc("1.70.0"))).unwrap();
    // The pin is in a project outside the scan: not seen.
    text(
        &home.join("code/a/rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.80.0\"\n",
    );
    let found = detect_with(&r, home, &[], &[]);
    assert_eq!(paths(&found), [s(&r.join("toolchains").join(tc("1.80.0")))]);
    assert!(
        found[0]
            .recovery
            .cost
            .contains("home directory was not scanned"),
        "{}",
        found[0].recovery.cost
    );
}

#[test]
fn shell_quotes_paths() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap().join("it's home");
    let sdk = home.join("sdk");
    go_install(&sdk.join("go1.20.1"));
    go_install(&sdk.join("go1.21.1"));
    let found = detect(&home);
    assert_eq!(paths(&found), [s(&sdk.join("go1.20.1"))]);
    assert_eq!(
        found[0].action.text,
        format!(
            "remove '{}'",
            s(&sdk.join("go1.20.1")).replace('\'', r"'\''")
        )
    );
}

#[test]
fn run_with_via_the_registry() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let sdk = home.join("sdk");
    go_install(&sdk.join("go1.20.1"));
    go_install(&sdk.join("go1.21.1"));
    let tree = scan_tree(home);
    let only = vec!["tool-versions".to_string()];
    let (_, runs) = detect::run_with(&tree, &ctx(home, &[]), &registry(), Some(&only));
    let run = runs.iter().find(|r| r.name == "tool-versions").unwrap();
    assert!(run.ran);
    assert!(run.error.is_none());
}

#[test]
fn claude_code_versions_keep_current_and_newest() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let dir = home.join(".local/share/claude/versions");
    for v in ["2.1.9", "2.1.10", "2.1.11", "2.1.12"] {
        file(&dir.join(v), 2 * MB);
    }
    // The launcher runs 2.1.10, not the newest.
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    symlink(dir.join("2.1.10"), home.join(".local/bin/claude")).unwrap();
    // A symlink and a non-version name are not versions.
    symlink(dir.join("2.1.12"), dir.join("2.1.8")).unwrap();
    file(&dir.join("notes"), 2 * MB);

    let found = detect(home);
    assert_eq!(
        paths(&found),
        [s(&dir.join("2.1.11")), s(&dir.join("2.1.9"))]
    );
    let f = &found[0];
    assert_eq!(f.tier, Tier::Rebuildable);
    assert_eq!(f.action.kind, ActionKind::RemovePath);
    assert_eq!(f.action.text, format!("remove {}", f.path));
    assert!(f.recovery.how.is_none());
    assert!(f.bytes >= 2 * MB as u64, "{}", f.bytes);
    assert!(
        f.reason.starts_with("Claude Code version 2.1.11 ("),
        "{}",
        f.reason
    );
    assert!(
        f.recovery.cost.contains("rolling back"),
        "{}",
        f.recovery.cost
    );
}

fn build_plan(
    home: &Path,
    ctx: &DetectContext,
    procs: &Processes,
    findings: Vec<Finding>,
    tree: &ScanTree,
) -> Plan {
    plan::build(
        findings,
        &Selection {
            tier: Some(Tier::Rebuildable),
            select: vec![],
            free: None,
        },
        tree,
        ctx,
        procs,
        "host".into(),
        PlanScan {
            roots: vec![s(home)],
            one_filesystem: true,
            detectors: Some(vec!["tool-versions".into()]),
        },
    )
    .unwrap()
}

#[test]
fn old_claude_and_vscode_files_use_their_measured_identity_for_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let claude = home.join(".local/share/claude/versions");
    let vscode = home.join(".vscode-server");
    let old = [claude.join("2.1.9"), vscode.join(format!("code-{C1}"))];
    for kept in [claude.join("2.1.10"), vscode.join(format!("code-{C2}"))] {
        file(&kept, 2 * MB);
    }
    let mtime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let measured = old.each_ref().map(|path| {
        file(path, 2 * MB);
        fs::File::open(path).unwrap().set_modified(mtime).unwrap();
        fs::symlink_metadata(path).unwrap()
    });
    let ctx = ctx(&home, &[]);
    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(
        ToolVersions::with_env(Vec::<(String, String)>::new()).with_running_exes(Vec::new()),
    )];
    let detect = |tree| detect::run_with(tree, &ctx, &detectors, Some(&["tool-versions".into()])).0;
    let tree = scan_tree(&home);
    assert!(old.iter().all(|path| tree.find(path).is_none()));
    let findings = detect(&tree);
    assert_eq!(paths(&findings), old.each_ref().map(|p| s(p)));
    let procs = Processes::default();
    let build = || build_plan(&home, &ctx, &procs, findings.clone(), &tree);
    let plan = build();
    assert!(plan.blocked.is_empty());
    assert_eq!(plan.items.len(), old.len());
    for (path, md) in old.iter().zip(&measured) {
        let item = plan
            .items
            .iter()
            .find(|i| i.finding.path == s(path))
            .unwrap();
        assert_eq!(item.finding.action.kind, ActionKind::RemovePath);
        assert_eq!(item.finding.bytes, md.blocks() * 512);
        assert_eq!(item.fingerprint.dev, Some(md.dev()));
        assert_eq!(item.fingerprint.inode, Some(md.ino()));
        assert_eq!(item.fingerprint.newest_mtime, Some(md.mtime()));
    }
    let saved = plan::parse(&plan::to_json(&plan).unwrap()).unwrap();
    assert_eq!(saved, plan);
    let fresh = scan_tree(&home);
    let checks = apply::evaluate(
        &saved,
        detect(&fresh),
        &fresh,
        &ctx,
        &procs,
        &Policy {
            max_tier: Tier::Rebuildable,
            ..Policy::default()
        },
    );
    assert_eq!(checks.len(), old.len());
    assert!(checks.iter().all(apply::Check::ready), "{checks:?}");

    for (path, md) in old.iter().zip(&measured) {
        fs::rename(path, path.with_extension("old")).unwrap();
        file(path, 2 * MB);
        fs::File::open(path).unwrap().set_modified(mtime).unwrap();
        let replacement = fs::symlink_metadata(path).unwrap();
        assert_eq!(replacement.blocks(), md.blocks());
        assert_eq!(replacement.modified().unwrap(), md.modified().unwrap());
        assert_ne!(replacement.ino(), md.ino());
    }
    let changed = build();
    assert!(changed.items.is_empty());
    assert_eq!(paths(&changed.blocked), old.each_ref().map(|p| s(p)));
    for f in &changed.blocked {
        assert!(f.guards.iter().any(|g| {
            g.name == "changed-since-scan"
                && g.status == GuardStatus::Block
                && g.detail.contains("was replaced")
        }));
    }
}

#[test]
fn codex_releases_follow_the_current_link_and_codex_home() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let ch = home.join("codex-home");
    let sa = ch.join("packages/standalone");
    let rel = |v: &str| {
        sa.join("releases")
            .join(format!("{v}-x86_64-unknown-linux-musl"))
    };
    for v in ["0.160.0", "0.167.2", "0.169.0"] {
        install(&rel(v));
    }
    symlink(rel("0.160.0"), sa.join("current")).unwrap();
    // Not Codex's when $CODEX_HOME points elsewhere.
    install(&home.join(".codex/packages/standalone/releases/0.1.0-x86_64-unknown-linux-musl"));
    install(&home.join(".codex/packages/standalone/releases/0.2.0-x86_64-unknown-linux-musl"));
    let found = detect_with(home, home, &[("CODEX_HOME", &s(&ch))], &[]);
    assert_eq!(paths(&found), [s(&rel("0.167.2"))]);
    assert!(
        found[0].reason.starts_with("Codex version 0.167.2-"),
        "{}",
        found[0].reason
    );
}

#[test]
fn t3_runtime_versions_compare_numerically() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let rt = home.join(".t3/runtime");
    let v = |n: &str| rt.join("versions").join(n);
    // 0.1.10 is newer than 0.1.9 even though it sorts first as text.
    for n in [
        "0.1.3-nightly.20261025.3682",
        "0.1.9-nightly.20261110.4500",
        "0.1.10-nightly.20261115.4749",
    ] {
        install(&v(n));
    }
    text(
        &rt.join("service-state.json"),
        "{\"protocol\":3,\"activeVersion\":\"0.1.3-nightly.20261025.3682\"}",
    );
    assert_eq!(paths(&detect(home)), [s(&v("0.1.9-nightly.20261110.4500"))]);
}

/// Three T3 runtime versions; `activeVersion` names one no longer installed.
fn t3_versions(home: &Path) -> impl Fn(&str) -> PathBuf {
    let rt = home.join(".t3/runtime");
    for n in ["0.1.8-nightly.1", "0.1.9-nightly.2", "0.1.10-nightly.3"] {
        install(&rt.join("versions").join(n));
    }
    text(
        &rt.join("service-state.json"),
        "{\"activeVersion\":\"0.1.3-nightly.0\"}",
    );
    move |n: &str| rt.join("versions").join(n)
}

#[test]
fn t3_version_a_process_runs_is_kept() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let v = t3_versions(home);
    assert_eq!(
        paths(&detect_running(home, &[])),
        [s(&v("0.1.8-nightly.1")), s(&v("0.1.9-nightly.2"))]
    );
    // The service runs 0.1.8 though it is neither active nor the newest.
    let found = detect_running(home, &[v("0.1.8-nightly.1").join("t3")]);
    assert_eq!(paths(&found), [s(&v("0.1.9-nightly.2"))]);
    assert!(
        found[0].reason.contains("not run by any process"),
        "{}",
        found[0].reason
    );
}

#[test]
fn codex_release_a_process_runs_is_kept() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let sa = home.join(".codex/packages/standalone");
    let rel = |v: &str| {
        sa.join("releases")
            .join(format!("{v}-x86_64-unknown-linux-musl"))
    };
    for v in ["0.160.0", "0.167.2", "0.169.0"] {
        install(&rel(v));
    }
    symlink(rel("0.169.0"), sa.join("current")).unwrap();
    let found = detect_running(home, &[rel("0.160.0").join("bin/codex")]);
    assert_eq!(paths(&found), [s(&rel("0.167.2"))]);
}

#[test]
fn claude_code_version_a_process_runs_is_kept() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let dir = home.join(".local/share/claude/versions");
    for v in ["2.1.1", "2.1.10", "2.1.11", "2.1.12"] {
        file(&dir.join(v), 2 * MB);
    }
    // A process still runs 2.1.10 after the update; 2.1.1 is not 2.1.10.
    let found = detect_running(home, &[dir.join("2.1.10")]);
    assert_eq!(
        paths(&found),
        [s(&dir.join("2.1.1")), s(&dir.join("2.1.11"))]
    );
}

#[test]
fn a_process_in_another_version_keeps_only_that_one() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let v = t3_versions(home);
    let found = detect_running(
        home,
        &[
            v("0.1.9-nightly.2").join("node_modules/.bin/helper"),
            v("0.1.8-nightly.1-old").join("t3"),
            home.join(".t3/runtime/versions"),
            PathBuf::from("/usr/bin/t3"),
        ],
    );
    assert_eq!(paths(&found), [s(&v("0.1.8-nightly.1"))]);
}

#[test]
fn reads_running_processes_from_proc() {
    let home = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(home.path()).unwrap();
    let home = home.as_path();
    let v = t3_versions(home);
    // Named sleep: a multi-call coreutils picks the command by name.
    let exe = v("0.1.8-nightly.1").join("sleep");
    fs::copy("/bin/sleep", &exe).unwrap();
    let mut child = None;
    for _ in 0..50 {
        match std::process::Command::new(&exe).arg("60").spawn() {
            Ok(c) => {
                child = Some(c);
                break;
            }
            // Another test thread may still hold the copy open across a fork.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            // A temp dir mounted noexec: nothing can run from it.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("{e}"),
        }
    }
    let mut child = child.expect("the copied executable never stopped being busy");
    let d = ToolVersions::with_env(Vec::<(String, String)>::new());
    let found = run(&d, home, home, &[]);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(paths(&found), [s(&v("0.1.9-nightly.2"))]);
}

#[test]
fn a_vscode_cli_that_was_a_directory_when_walked_is_never_planned_as_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let vscode = home.join(".vscode-server");
    let old = vscode.join(format!("code-{C1}"));
    file(&vscode.join(format!("code-{C2}")), 2 * MB);
    let mtime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let ctx = ctx(&home, &[]);
    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(
        ToolVersions::with_env(Vec::<(String, String)>::new()).with_running_exes(Vec::new()),
    )];
    let detect = |tree| detect::run_with(tree, &ctx, &detectors, Some(&["tool-versions".into()])).0;
    let procs = Processes::default();
    let build = |findings, tree: &ScanTree| build_plan(&home, &ctx, &procs, findings, tree);
    // A plan made while it is a regular file.
    file(&old, 2 * MB);
    fs::File::open(&old).unwrap().set_modified(mtime).unwrap();
    let tree = scan_tree(&home);
    let plan = build(detect(&tree), &tree);
    assert_eq!(plan.items.len(), 1, "{:?}", plan.blocked);

    // The walk sees a directory there; by detection it is a regular file
    // again, with the same size and mtime but another inode. Each replaced
    // one is renamed, not removed, so its inode cannot be reused.
    fs::rename(&old, old.with_extension("planned")).unwrap();
    file(&old.join("blob"), 2 * MB);
    let walked = scan_tree(&home);
    assert!(walked.node(walked.find(&old).unwrap()).is_dir);
    fs::rename(&old, old.with_extension("dir")).unwrap();
    file(&old, 2 * MB);
    fs::File::open(&old).unwrap().set_modified(mtime).unwrap();
    let found = detect(&walked);
    let cli = found.iter().find(|f| f.path == s(&old)).unwrap();
    assert!(cli.file_identity.is_some());

    let conflict = format!(
        "{} changed between the walk and detection (device/inode differ)",
        old.display()
    );
    let replanned = build(found.clone(), &walked);
    assert!(replanned.items.is_empty(), "{:?}", replanned.items);
    assert_eq!(replanned.blocked.len(), 1);
    assert!(
        replanned.blocked[0]
            .guards
            .iter()
            .any(|g| g.name == "changed-since-scan"
                && g.status == GuardStatus::Block
                && g.detail == conflict),
        "{:?}",
        replanned.blocked[0].guards
    );
    let fp = plan::fingerprint(cli, &walked, &ctx);
    assert_eq!((fp.dev, fp.inode, fp.newest_mtime), (None, None, None));

    let checks = apply::evaluate(
        &plan,
        found,
        &walked,
        &ctx,
        &procs,
        &Policy {
            max_tier: Tier::Rebuildable,
            ..Policy::default()
        },
    );
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].item.outcome, ApplyOutcome::Skipped);
    assert_eq!(
        checks[0].item.detail,
        format!("changed since the scan: {conflict}")
    );
}

/// What `dwhy explain` relies on: every version a scan of the home reports
/// is also reported by a walk of only the context root holding it, which
/// is within that root's reach.
#[test]
fn context_roots_hold_every_reported_version() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let home = home.as_path();
    rustup_home(
        home,
        &tc("stable"),
        &[&tc("stable"), &tc("1.80.0"), &tc("1.81.0")],
    );
    let uv = uv_root(home);
    for v in ["3.11.2", "3.12.15"] {
        install(&uv.join(format!("cpython-{v}-linux-x86_64-gnu")));
    }
    for v in ["3.11.7", "3.12.1"] {
        install(&home.join(".pyenv/versions").join(v));
    }
    for n in ["v20.10.0", "v22.11.0"] {
        install(&home.join(".nvm/versions/node").join(n));
        install(
            &home
                .join(".local/share/fnm/node-versions")
                .join(n)
                .join("installation"),
        );
    }
    go_install(&home.join("sdk/go1.20.1"));
    go_install(&home.join("sdk/go1.21.1"));
    let vscode = home.join(".vscode-server");
    for c in [C1, C2] {
        install(&vscode.join(format!("cli/servers/Stable-{c}")));
        install(&vscode.join(format!("bin/{c}")));
        file(&vscode.join(format!("code-{c}")), 2 * MB);
    }
    text(
        &vscode.join("cli/servers/lru.json"),
        &format!("[\"Stable-{C2}\"]"),
    );
    let old = SystemTime::now() - Duration::from_secs(30 * 86_400);
    let legacy = vscode.join(format!("bin/{C1}"));
    for p in [legacy.join("bin/tool"), legacy.join("bin"), legacy.clone()] {
        fs::File::open(&p).unwrap().set_modified(old).unwrap();
    }
    for v in ["2.1.9", "2.1.10"] {
        file(&home.join(".local/share/claude/versions").join(v), 2 * MB);
    }
    for v in ["0.160.0", "0.169.0"] {
        install(
            &home
                .join(".codex/packages/standalone/releases")
                .join(format!("{v}-x86_64-unknown-linux-musl")),
        );
    }
    for n in ["0.1.9-nightly.1", "0.1.10-nightly.2"] {
        install(&home.join(".t3/runtime/versions").join(n));
    }

    let d = ToolVersions::with_env(Vec::<(String, String)>::new()).with_running_exes(Vec::new());
    let found = run(&d, home, home, &[]);
    let kinds = [
        ".rustup/",
        ".local/share/uv/",
        ".pyenv/",
        ".nvm/",
        ".local/share/fnm/",
        "sdk/",
        "cli/servers/",
        ".vscode-server/bin/",
        ".vscode-server/code-",
        ".local/share/claude/",
        ".codex/",
        ".t3/",
    ];
    for k in kinds {
        assert!(
            found.iter().any(|f| f.path.contains(k)),
            "nothing found for {k}: {:?}",
            paths(&found)
        );
    }
    let roots = d.context_roots(&ctx(home, &[]));
    for f in &found {
        let path = Path::new(&f.path);
        let (root, _) = roots
            .iter()
            .filter(|(r, reach)| {
                path.strip_prefix(r)
                    .is_ok_and(|rest| rest.components().count() <= *reach)
            })
            .max_by_key(|(r, _)| r.components().count())
            .unwrap_or_else(|| panic!("no context root holds {}", f.path));
        let again = run(&d, root, home, &[]);
        assert!(
            again.iter().any(|g| g.id == f.id),
            "{} not found from {}",
            f.path,
            root.display()
        );
    }
}
