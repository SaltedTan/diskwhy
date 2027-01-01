//! `user-cache` on a temp-dir home.

pub mod common;

use common::{age_tree, file as write, now, scan_tree_4 as scan_tree};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use dwhy_core::detect::{DetectContext, Detector};
use dwhy_core::detectors::UserCache;
use dwhy_core::report::{ActionKind, DockerSocket, Finding, GuardStatus, Tier, ToolStatus};

const MB: usize = 1 << 20;

/// `tools`: names installed on PATH.
fn ctx(home: &Path, tools: &[&str]) -> DetectContext {
    DetectContext {
        uid: 1000,
        root: false,
        home: Some(home.to_path_buf()),
        now: now(),
        tools: ALL_TOOLS
            .iter()
            .map(|n| ToolStatus {
                name: (*n).into(),
                path: tools.contains(n).then(|| format!("/usr/bin/{n}")),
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

fn detect(home: &Path, env: &[(&str, String)], tools: &[&str]) -> HashMap<PathBuf, Finding> {
    let tree = scan_tree(home);
    UserCache::with_env(env.iter().map(|(k, v)| (k.to_string(), v.clone())))
        .detect(&tree, &ctx(home, tools))
        .unwrap()
        .into_iter()
        .map(|f| (PathBuf::from(&f.path), f))
        .collect()
}

fn argv(f: &Finding) -> Vec<&str> {
    f.action
        .argv
        .as_ref()
        .unwrap()
        .iter()
        .map(String::as_str)
        .collect()
}

const ALL_TOOLS: &[&str] = &["uv", "pip", "npm", "pnpm", "yarn", "go", "brew"];

/// `f` is for a location `var` set: diskwhy never removes it.
fn assert_custom(f: &Finding, var: &str) {
    assert_eq!(f.tier, Tier::Review, "{var}: {f:?}");
    assert_eq!(f.action.kind, ActionKind::Advice, "{var}: {f:?}");
    assert_eq!(f.action.argv, None, "{var}");
    assert!(f.action.text.contains("unrelated files"), "{var}: {f:?}");
    assert!(f.reason.contains(var), "{var}: {}", f.reason);
    assert!(f.reason.contains("may hold more"), "{var}: {}", f.reason);
    assert!(f.recovery.cost.contains("unrelated files"), "{var}: {f:?}");
}

/// A home with a typical set of caches, all last written 3 days ago.
fn home_with_caches() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    write(&h.join(".cache/uv/archive-v0/x/lib.so"), 3 * MB);
    write(&h.join(".cache/pip/http-v2/a/b"), 2 * MB);
    write(&h.join(".npm/_cacache/content-v2/sha512/aa"), 2 * MB);
    write(
        &h.join(".npm/_npx/15c61037b1978c83/node_modules/x/index.js"),
        2 * MB,
    );
    write(&h.join(".npm/_logs/debug.log"), 2 * MB);
    write(&h.join(".cache/go-build/00/abc-d"), 2 * MB);
    write(&h.join("go/pkg/mod/github.com/x/y@v1/y.go"), 2 * MB);
    write(&h.join(".cargo/registry/cache/index/serde.crate"), 2 * MB);
    write(&h.join(".cache/ms-playwright/chromium-1200/chrome"), 2 * MB);
    write(
        &h.join(".cache/huggingface/hub/models--a--b/blobs/x"),
        2 * MB,
    );
    write(&h.join(".cache/huggingface/token"), 40);
    // Lookalikes: not a known cache; a known name that is too small.
    write(&h.join(".cache/some-app/blob"), 5 * MB);
    write(&h.join(".cache/yarn/v6/tiny"), 1000);
    age_tree(&h, 3);
    (d, h)
}

#[test]
fn finds_known_caches_and_ignores_lookalikes() {
    let (_d, h) = home_with_caches();
    let h = h.as_path();
    let found = detect(h, &[], &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|p| p.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            ".cache/go-build",
            ".cache/huggingface/hub",
            ".cache/ms-playwright",
            ".cache/pip",
            ".cache/uv",
            ".cargo/registry",
            ".npm/_cacache",
            ".npm/_npx",
            "go/pkg/mod",
        ]
    );

    let uv = &found[&h.join(".cache/uv")];
    assert_eq!(uv.detector, "user-cache");
    assert_eq!(uv.tier, Tier::Regenerable);
    assert!(uv.bytes >= 3 * MB as u64);
    assert!(uv.reason.starts_with("uv cache ("), "{}", uv.reason);
    assert!(uv.guards.is_empty());
    assert!(uv.last_modified.is_some());

    // Hugging Face is review, and only hub/ is offered: the token next to it stays.
    let hf = &found[&h.join(".cache/huggingface/hub")];
    assert_eq!(hf.tier, Tier::Review);
    assert_eq!(found[&h.join(".npm/_npx")].tier, Tier::Review);
}

#[test]
fn tool_native_commands_are_pinned_to_the_measured_directory() {
    let (_d, h) = home_with_caches();
    let h = h.as_path();
    let found = detect(h, &[], &["uv", "pip", "npm", "go"]);
    let s = |p: &str| h.join(p).display().to_string();

    let uv = &found[&h.join(".cache/uv")];
    assert_eq!(uv.action.kind, ActionKind::Command);
    assert_eq!(
        argv(uv),
        ["uv", "cache", "clean", "--cache-dir", &s(".cache/uv")]
    );
    assert_eq!(
        argv(&found[&h.join(".cache/pip")]),
        ["pip", "--cache-dir", &s(".cache/pip"), "cache", "purge"]
    );
    // npm takes the cache root, not the _cacache inside it.
    assert_eq!(
        argv(&found[&h.join(".npm/_cacache")]),
        ["npm", "cache", "clean", "--force", "--cache", &s(".npm")]
    );
    let gocache = format!("GOCACHE={}", s(".cache/go-build"));
    assert_eq!(
        argv(&found[&h.join(".cache/go-build")]),
        ["env", gocache.as_str(), "go", "clean", "-cache"]
    );
    let modcache = format!("GOMODCACHE={}", s("go/pkg/mod"));
    assert_eq!(
        argv(&found[&h.join("go/pkg/mod")]),
        ["env", modcache.as_str(), "go", "clean", "-modcache"]
    );
    // No tool-native command: path removal limited to the cache root.
    let cargo = &found[&h.join(".cargo/registry")];
    assert_eq!(cargo.action.kind, ActionKind::RemovePath);
    assert!(cargo.action.argv.is_none());
    assert_eq!(
        cargo.action.text,
        format!("remove {}", s(".cargo/registry"))
    );
}

#[test]
fn falls_back_to_path_removal_without_the_tool() {
    let (_d, h) = home_with_caches();
    let h = h.as_path();
    let found = detect(h, &[], &[]);
    let uv = &found[&h.join(".cache/uv")];
    assert_eq!(uv.action.kind, ActionKind::RemovePath);
    assert!(uv.action.argv.is_none());
    assert_eq!(
        uv.action.text,
        format!("remove {} (uv not found)", h.join(".cache/uv").display())
    );
}

#[test]
fn recently_written_caches_are_blocked_not_offered() {
    let (_d, h) = home_with_caches();
    let h = h.as_path();
    // uv ran a minute ago.
    write(&h.join(".cache/uv/archive-v0/new/file"), 10);
    let found = detect(h, &[], &["uv"]);
    let uv = &found[&h.join(".cache/uv")];
    assert_eq!(uv.tier, Tier::Blocked);
    assert_eq!(uv.guards.len(), 1);
    assert_eq!(uv.guards[0].name, "recent-write");
    assert_eq!(uv.guards[0].status, GuardStatus::Block);
    assert!(uv.reason.contains("not offered yet"), "{}", uv.reason);
    // The others were last written 3 days ago.
    assert_eq!(found[&h.join(".cache/pip")].tier, Tier::Regenerable);
    assert!(found[&h.join(".cache/pip")].guards.is_empty());
}

#[test]
fn environment_overrides_move_the_caches() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join("xdg/uv/blob"), 2 * MB);
    write(&h.join("custom-gocache/aa/b"), 2 * MB);
    write(&h.join("gopath1/pkg/mod/m/x.go"), 2 * MB);
    write(&h.join("hf/hub/models--a--b/blobs/x"), 2 * MB);
    write(&h.join("npmcache/_cacache/x"), 2 * MB);
    // The defaults exist too, but the variables point elsewhere.
    write(&h.join(".cache/uv/blob"), 2 * MB);
    age_tree(h, 3);
    let p = |s: &str| h.join(s).display().to_string();
    let env = [
        ("XDG_CACHE_HOME", p("xdg")),
        ("GOCACHE", p("custom-gocache")),
        ("GOPATH", format!("{}:{}", p("gopath1"), p("gopath2"))),
        ("HF_HOME", p("hf")),
        ("npm_config_cache", p("npmcache")),
    ];
    let found = detect(h, &env, &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|k| k.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "custom-gocache",
            "gopath1/pkg/mod",
            "hf/hub",
            "npmcache/_cacache",
            "xdg/uv"
        ]
    );
    for tools in [&[], ALL_TOOLS] {
        let found = detect(h, &env, tools);
        assert_eq!(found.len(), 5);
        for (rel, var) in [
            ("custom-gocache", "GOCACHE"),
            ("gopath1/pkg/mod", "GOPATH"),
            ("hf/hub", "HF_HOME"),
            ("npmcache/_cacache", "npm_config_cache"),
            ("xdg/uv", "XDG_CACHE_HOME"),
        ] {
            assert_custom(&found[&h.join(rel)], var);
        }
    }
}

#[test]
fn every_overridden_cache_is_advice_only() {
    // The variable, and the caches below the directory it names.
    let cases: &[(&str, &[&str])] = &[
        (
            "XDG_CACHE_HOME",
            &[
                "pip",
                "uv",
                "yarn",
                "go-build",
                "ms-playwright",
                "huggingface/hub",
                "huggingface/xet",
            ],
        ),
        ("XDG_DATA_HOME", &["pnpm/store"]),
        ("PIP_CACHE_DIR", &[""]),
        ("UV_CACHE_DIR", &[""]),
        ("YARN_CACHE_FOLDER", &[""]),
        ("GOCACHE", &[""]),
        ("GOMODCACHE", &[""]),
        ("GOPATH", &["pkg/mod"]),
        ("CARGO_HOME", &["registry", "git"]),
        ("PLAYWRIGHT_BROWSERS_PATH", &[""]),
        ("npm_config_cache", &["_cacache", "_npx"]),
        ("NPM_CONFIG_CACHE", &["_cacache", "_npx"]),
        ("HF_HOME", &["hub", "xet"]),
        ("HF_HUB_CACHE", &[""]),
        ("HUGGINGFACE_HUB_CACHE", &[""]),
        ("HF_XET_CACHE", &[""]),
        ("BUN_INSTALL_CACHE_DIR", &[""]),
        ("GRADLE_USER_HOME", &["caches"]),
        #[cfg(target_os = "macos")]
        ("HOMEBREW_CACHE", &[""]),
    ];
    for (var, rels) in cases {
        let (_t, h) = common::base();
        let documents = h.join("Documents");
        write(&documents.join("thesis.pages"), 2 * MB);
        // `join("")` would add a trailing slash.
        let dirs: Vec<PathBuf> = rels
            .iter()
            .map(|r| documents.join(r).components().collect())
            .collect();
        for dir in &dirs {
            write(&dir.join("blob"), 2 * MB);
        }
        age_tree(&h, 300);
        let env = [(*var, documents.display().to_string())];
        for tools in [&[], ALL_TOOLS] {
            let found = detect(&h, &env, tools);
            assert_eq!(found.len(), dirs.len(), "{var}: {:?}", found.keys());
            for dir in &dirs {
                assert_custom(&found[dir], var);
            }
        }
        // A recent write blocks it, and still leaves only advice.
        write(&dirs[0].join("new"), 10);
        let f = &detect(&h, &env, ALL_TOOLS)[&dirs[0]];
        assert_eq!(f.tier, Tier::Blocked, "{var}");
        assert_eq!(f.action.kind, ActionKind::Advice, "{var}");
    }
}

#[test]
fn custom_cache_advice_names_the_tool_command_when_installed() {
    let (_t, h) = common::base();
    let custom = h.join("custom-uv");
    write(&custom.join("blob"), 2 * MB);
    age_tree(&h, 3);
    let env = [("UV_CACHE_DIR", custom.display().to_string())];
    let command = format!("`uv cache clean --cache-dir {}`", custom.display());
    let text = |tools| detect(&h, &env, tools)[&custom].action.text.clone();
    assert!(text(&["uv"]).contains(&command), "{}", text(&["uv"]));
    assert!(!text(&[]).contains("cache clean"), "{}", text(&[]));

    write(&custom.join("new"), 10);
    assert!(!text(&["uv"]).contains("cache clean"));
}

#[test]
fn overrides_naming_a_default_location_keep_its_tier_and_action() {
    let (_d, h) = home_with_caches();
    write(&h.join(".local/share/pnpm/store/v3/a"), 2 * MB);
    write(&h.join(".cargo/git/db/x"), 2 * MB);
    write(&h.join(".bun/install/cache/x"), 2 * MB);
    write(&h.join(".gradle/caches/x"), 2 * MB);
    age_tree(&h, 3);
    let p = |rel: &str| format!("{}/{rel}", h.display());
    let env = [
        ("XDG_CACHE_HOME", p(".cache/")),
        ("XDG_DATA_HOME", p(".local/./share")),
        ("PIP_CACHE_DIR", p(".cache/./pip")),
        ("UV_CACHE_DIR", p("other/../.cache/uv/")),
        ("GOCACHE", p(".cache//go-build")),
        ("GOPATH", p("x/../go")),
        ("CARGO_HOME", p(".cargo/.")),
        ("PLAYWRIGHT_BROWSERS_PATH", p(".cache/x/../ms-playwright")),
        ("npm_config_cache", p("./.npm")),
        ("HF_HOME", p(".cache/./huggingface")),
        ("HF_HUB_CACHE", p(".cache/huggingface/./hub")),
        ("BUN_INSTALL_CACHE_DIR", p(".bun/./install/cache")),
        ("GRADLE_USER_HOME", p(".gradle/../.gradle")),
    ];
    for tools in [&[], ALL_TOOLS] {
        let with_env = detect(&h, &env, tools);
        let without = detect(&h, &[], tools);
        assert_eq!(with_env.len(), 13, "{:?}", with_env.keys());
        assert_eq!(without.len(), 13, "{:?}", without.keys());
        for (path, f) in &with_env {
            let d = &without[path];
            assert_eq!(f.id, d.id, "{path:?}");
            assert_eq!(f.path, d.path, "{path:?}");
            assert_eq!(f.tier, d.tier, "{path:?}");
            assert_eq!(f.reason, d.reason, "{path:?}");
            assert_eq!(f.action.kind, d.action.kind, "{path:?}");
            assert_eq!(f.action.argv, d.action.argv, "{path:?}");
            assert_ne!(f.action.kind, ActionKind::Advice, "{path:?}");
        }
    }
    let pip = &detect(&h, &env, &["pip"])[&h.join(".cache/pip")];
    assert_eq!(pip.tier, Tier::Regenerable);
    assert_eq!(pip.action.kind, ActionKind::Command);
}

#[test]
fn a_default_cache_overlapping_an_override_is_never_removed() {
    // The override, relative to the home, against the default ~/.cache/uv.
    for rel in [".cache", ".cache/uv", ".cache/uv/archive-v0"] {
        let (_d, h) = home_with_caches();
        let custom = h.join(rel);
        for var in ["PIP_CACHE_DIR", "GOMODCACHE", "HF_XET_CACHE"] {
            // ~/.cache holds the HF home, so HF_XET_CACHE ignores it.
            if (var, rel) == ("HF_XET_CACHE", ".cache") {
                continue;
            }
            let env = [(var, custom.display().to_string())];
            let found = detect(&h, &env, ALL_TOOLS);
            assert_custom(&found[&custom], var);
            for (path, f) in &found {
                assert!(
                    f.action.kind == ActionKind::Advice
                        || !(path.starts_with(&custom) || custom.starts_with(path)),
                    "{var}={rel}: {f:?}"
                );
            }
            // Caches elsewhere are still offered.
            assert_eq!(
                found[&h.join(".cargo/registry")].action.kind,
                ActionKind::RemovePath
            );
        }
    }

    // A base directory inside a default cache: nothing is there yet, or what
    // is there is too small to report, and the default is still left alone.
    let (_d, h) = home_with_caches();
    let env = [(
        "XDG_CACHE_HOME",
        h.join(".cargo/registry/cache").display().to_string(),
    )];
    let found = detect(&h, &env, ALL_TOOLS);
    assert!(!found.contains_key(&h.join(".cargo/registry")));

    // Two variables naming the same directory of the user's.
    let documents = h.join("Documents");
    write(&documents.join("thesis.pages"), 2 * MB);
    age_tree(&h, 3);
    let docs = documents.display().to_string();
    let env = [
        ("PIP_CACHE_DIR", docs.clone()),
        ("UV_CACHE_DIR", docs.clone()),
        ("GOCACHE", docs),
    ];
    let found = detect(&h, &env, ALL_TOOLS);
    assert_eq!(found[&documents].action.kind, ActionKind::Advice);
}

#[test]
fn custom_advice_does_not_suggest_clearing_protected_files() {
    let (_t, h) = common::base();
    let custom = h.join("custom");
    write(&custom.join("token"), 40);
    write(&custom.join("init.d/setup.gradle"), 2 * MB);
    age_tree(&h, 3);
    for (var, path) in [
        ("HF_HOME", custom.clone()),
        ("GRADLE_USER_HOME", custom.clone()),
        ("GOCACHE", custom.join("init.d")),
    ] {
        let env = [
            ("UV_CACHE_DIR", format!("{}//nested/../", custom.display())),
            (var, path.display().to_string()),
        ];
        let found = detect(&h, &env, ALL_TOOLS);
        let uv = &found[&custom];
        assert_custom(uv, "UV_CACHE_DIR");
        assert!(!uv.action.text.contains("uv cache clean"), "{var}: {uv:?}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_cache_aliases_cannot_bypass_overlap_protection() {
    let (_d, h) = home_with_caches();
    let uv = h.join(".cache/uv");
    let native = h.join("Library/Caches/pip");
    write(&native.join("blob"), 2 * MB);
    age_tree(&h, 3);
    // Compare conservatively even on case-sensitive test volumes. An alias
    // need not have its own entry in the walk to protect a default.
    for tools in [&[], ALL_TOOLS] {
        let env = [
            (
                "GOCACHE",
                format!("/System/Volumes/Data{}/archive-v0/", uv.display()),
            ),
            (
                "HF_HOME",
                h.join("library/CACHES/Pip").display().to_string(),
            ),
            ("HF_HUB_CACHE", h.join("hub").display().to_string()),
            ("HF_XET_CACHE", h.join("xet").display().to_string()),
        ];
        let found = detect(&h, &env, tools);
        assert!(!found.contains_key(&uv));
        assert!(!found.contains_key(&native));
        assert!(found.contains_key(&h.join(".cache/pip")));
    }
}

#[test]
fn the_hugging_face_token_is_protected_inside_another_cache() {
    let (_d, h) = home_with_caches();
    let uv = h.join(".cache/uv");
    write(&uv.join("token"), 40);
    age_tree(&h, 3);
    // Both caches are elsewhere, so only the token is in uv's cache.
    let env = [
        ("HF_HOME", uv.display().to_string()),
        ("HF_HUB_CACHE", h.join("hub").display().to_string()),
        ("HF_XET_CACHE", h.join("xet").display().to_string()),
    ];
    assert!(!detect(&h, &env, ALL_TOOLS).contains_key(&uv));
    assert!(detect(&h, &env[1..], ALL_TOOLS).contains_key(&uv));
}

#[test]
fn implausible_or_relative_overrides_are_ignored() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join("projects/big/file"), 5 * MB);
    write(&h.join(".cache/uv/blob"), 2 * MB);
    age_tree(h, 3);
    let env = [
        // Never offer the home itself, an ancestor of it, or `/`.
        ("PIP_CACHE_DIR", h.display().to_string()),
        ("GOCACHE", h.parent().unwrap().display().to_string()),
        ("YARN_CACHE_FOLDER", "/".into()),
        // Relative values are not used; uv falls back to its default.
        ("UV_CACHE_DIR", "relative/uv".into()),
    ];
    let found = detect(h, &env, &[]);
    let paths: Vec<&PathBuf> = found.keys().collect();
    assert_eq!(paths, [&h.join(".cache/uv")]);
}

#[test]
fn symlinked_caches_and_caches_outside_the_scan_are_skipped() {
    let d = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let elsewhere = fs::canonicalize(elsewhere.path()).unwrap();
    write(&elsewhere.join("uv/blob"), 3 * MB);
    fs::create_dir_all(h.join(".cache")).unwrap();
    symlink(elsewhere.join("uv"), h.join(".cache/uv")).unwrap();
    // GOCACHE points outside the scanned tree.
    write(&elsewhere.join("gocache/x"), 3 * MB);
    age_tree(&h, 3);
    age_tree(&elsewhere, 3);
    let env = [("GOCACHE", elsewhere.join("gocache").display().to_string())];
    assert!(detect(&h, &env, &["uv", "go"]).is_empty());
}

#[test]
fn no_home_means_no_findings() {
    let (_d, h) = home_with_caches();
    let tree = scan_tree(&h);
    let mut c = ctx(&h, &[]);
    c.home = None;
    assert!(
        UserCache::with_env(Vec::<(String, String)>::new())
            .detect(&tree, &c)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn non_utf8_variables_are_skipped() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join("custom-gocache/aa/b"), 2 * MB);
    write(&h.join(".cache/uv/blob"), 2 * MB);
    age_tree(h, 3);
    let bad = OsString::from_vec(vec![0xff, 0xfe]);
    let mut uv_cache = h.join("bad-uv").into_os_string().into_vec();
    uv_cache.push(0xff);
    let env: Vec<(OsString, OsString)> = vec![
        ("FOO".into(), bad.clone()),
        (bad, "x".into()),
        ("UV_CACHE_DIR".into(), OsString::from_vec(uv_cache)),
        ("GOCACHE".into(), h.join("custom-gocache").into_os_string()),
    ];
    let tree = scan_tree(h);
    let mut paths: Vec<PathBuf> = UserCache::with_env(env)
        .detect(&tree, &ctx(h, &[]))
        .unwrap()
        .into_iter()
        .map(|f| PathBuf::from(f.path))
        .collect();
    paths.sort();
    assert_eq!(paths, [h.join(".cache/uv"), h.join("custom-gocache")]);
}

#[test]
fn bytes_hardlinked_into_projects_are_not_counted() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join(".cache/uv/archive-v0/x/lib.so"), 3 * MB);
    write(&h.join(".cache/uv/wheels-v5/w"), 2 * MB);
    fs::create_dir_all(h.join("code/app/.venv/lib")).unwrap();
    fs::hard_link(
        h.join(".cache/uv/archive-v0/x/lib.so"),
        h.join("code/app/.venv/lib/lib.so"),
    )
    .unwrap();
    // Everything in pip's cache is also used by the venv: nothing to free.
    write(&h.join(".cache/pip/http-v2/a"), 3 * MB);
    fs::hard_link(h.join(".cache/pip/http-v2/a"), h.join("code/app/.venv/a")).unwrap();
    age_tree(h, 3);
    let found = detect(h, &[], &[]);
    let paths: Vec<&PathBuf> = found.keys().collect();
    assert_eq!(paths, [&h.join(".cache/uv")]);
    let uv = &found[&h.join(".cache/uv")];
    assert!(
        (2 * MB as u64..3 * MB as u64).contains(&uv.bytes),
        "{}",
        uv.bytes
    );
    assert!(uv.reason.contains("hardlinked elsewhere"), "{}", uv.reason);
}

#[test]
fn hugging_face_overrides_never_cover_the_token() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(
        &h.join(".cache/huggingface/hub/models--a--b/blobs/x"),
        2 * MB,
    );
    write(&h.join(".cache/huggingface/token"), 40);
    write(&h.join(".cache/pip-other/big"), 2 * MB);
    age_tree(h, 3);
    let hf_home = h.join(".cache/huggingface");
    let env = [
        ("HF_HUB_CACHE", hf_home.display().to_string()),
        ("HF_XET_CACHE", h.join(".cache").display().to_string()),
    ];
    let found = detect(h, &env, &[]);
    let paths: Vec<&PathBuf> = found.keys().collect();
    assert_eq!(paths, [&hf_home.join("hub")]);
}

#[test]
fn finds_bun_and_gradle_caches_without_touching_gradle_config() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join(".bun/install/cache/pkg/blob"), 2 * MB);
    write(&h.join(".gradle/caches/modules-2/files-2.1/a"), 2 * MB);
    write(&h.join(".gradle/gradle.properties"), 2 * MB);
    write(&h.join(".gradle/init.d/setup.gradle"), 2 * MB);
    age_tree(h, 3);
    let found = detect(h, &[], &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|p| p.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, [".bun/install/cache", ".gradle/caches"]);

    let bun = &found[&h.join(".bun/install/cache")];
    assert_eq!(bun.tier, Tier::Regenerable);
    assert_eq!(bun.action.kind, ActionKind::RemovePath);
    assert_eq!(
        bun.recovery.cost,
        "Bun downloads packages again on the next install"
    );
    assert!(
        bun.reason.starts_with("Bun package cache ("),
        "{}",
        bun.reason
    );

    let gradle = &found[&h.join(".gradle/caches")];
    assert_eq!(gradle.tier, Tier::Regenerable);
    assert_eq!(gradle.action.kind, ActionKind::RemovePath);
    assert_eq!(
        gradle.recovery.cost,
        "Gradle downloads dependencies and rebuilds caches on the next build"
    );
    assert!(
        gradle.bytes < 3 * MB as u64,
        "gradle.properties and init.d are outside the finding: {}",
        gradle.bytes
    );
    assert!(!found.contains_key(&h.join(".gradle")));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_detects_cocoapods_and_swiftpm_caches() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join("Library/Caches/CocoaPods/Pods/x"), 2 * MB);
    write(
        &h.join("Library/Caches/org.swift.swiftpm/repositories/x"),
        2 * MB,
    );
    age_tree(h, 3);
    let found = detect(h, &[], &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|p| p.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "Library/Caches/CocoaPods",
            "Library/Caches/org.swift.swiftpm"
        ]
    );
    for rel in [
        "Library/Caches/CocoaPods",
        "Library/Caches/org.swift.swiftpm",
    ] {
        let f = &found[&h.join(rel)];
        assert_eq!(f.tier, Tier::Regenerable, "{rel}");
        assert_eq!(f.action.kind, ActionKind::RemovePath, "{rel}");
        assert!(f.guards.is_empty(), "{rel}");
    }
    assert_eq!(
        found[&h.join("Library/Caches/CocoaPods")].recovery.cost,
        "CocoaPods downloads missing pods the next time you run `pod install`"
    );
    assert_eq!(
        found[&h.join("Library/Caches/org.swift.swiftpm")]
            .recovery
            .cost,
        "Swift Package Manager fetches missing packages on the next build"
    );
}

#[test]
fn overlapping_cache_locations_cannot_bypass_advice_or_remove_gradle_config() {
    let (_t, h) = common::base();
    let bun = h.join(".bun/install/cache");
    let gradle = h.join(".gradle");
    write(&bun.join("caches/packages"), 2 * MB);
    write(&bun.join("gradle.properties"), 1024);
    write(&gradle.join("caches/files"), 2 * MB);
    write(&gradle.join("init.d/setup.gradle"), 2 * MB);
    age_tree(&h, 3);
    let env = [
        ("GRADLE_USER_HOME", bun.display().to_string()),
        ("PIP_CACHE_DIR", gradle.display().to_string()),
        ("UV_CACHE_DIR", gradle.join("init.d").display().to_string()),
    ];
    let found = detect(&h, &env, &[]);
    assert_eq!(found.len(), 3, "{found:?}");
    assert_custom(&found[&bun.join("caches")], "GRADLE_USER_HOME");
    assert_custom(&found[&gradle], "PIP_CACHE_DIR");
    assert_custom(&found[&gradle.join("init.d")], "UV_CACHE_DIR");

    let env = [
        (
            "BUN_INSTALL_CACHE_DIR",
            gradle.join("caches").display().to_string(),
        ),
        (
            "PIP_CACHE_DIR",
            gradle.join("caches/nested").display().to_string(),
        ),
    ];
    write(&gradle.join("caches/nested/files"), 2 * MB);
    age_tree(&h, 3);
    let found = detect(&h, &env, &["pip"]);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_custom(&found[&gradle.join("caches")], "BUN_INSTALL_CACHE_DIR");
    assert_custom(&found[&gradle.join("caches/nested")], "PIP_CACHE_DIR");
}

#[test]
fn bun_and_gradle_overrides_are_advice_only() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    let documents = h.join("Documents");
    write(&documents.join("thesis.pages"), 2 * MB);
    let custom = h.join("custom-gradle");
    write(&custom.join("caches/modules-2/a"), 2 * MB);
    age_tree(h, 300);
    let env = [
        ("BUN_INSTALL_CACHE_DIR", documents.display().to_string()),
        ("GRADLE_USER_HOME", custom.display().to_string()),
    ];
    let found = detect(h, &env, &["brew", "pip"]);
    assert_eq!(found.len(), 2, "{:?}", found.keys().collect::<Vec<_>>());
    for path in [&documents, &custom.join("caches")] {
        let f = &found[path];
        assert_eq!(f.tier, Tier::Review, "{path:?}");
        assert_eq!(f.action.kind, ActionKind::Advice, "{path:?}");
        assert_eq!(f.action.argv, None);
        assert!(f.reason.contains("may hold more"), "{}", f.reason);
    }

    // Another cache variable must not turn the same advice into removal.
    let env = [
        env[0].clone(),
        env[1].clone(),
        ("PIP_CACHE_DIR", documents.display().to_string()),
    ];
    let found = detect(h, &env, &["pip"]);
    assert_eq!(found[&documents].action.kind, ActionKind::Advice);
    let env = [
        env[0].clone(),
        env[1].clone(),
        ("PIP_CACHE_DIR", custom.join("caches").display().to_string()),
    ];
    let found = detect(h, &env, &["pip"]);
    assert_eq!(
        found[&custom.join("caches")].action.kind,
        ActionKind::Advice
    );

    // Pointing the variables at their defaults still yields path removal.
    let d2 = tempfile::tempdir().unwrap();
    let h2 = fs::canonicalize(d2.path()).unwrap();
    let h2 = h2.as_path();
    write(&h2.join(".bun/install/cache/pkg/blob"), 2 * MB);
    write(&h2.join(".gradle/caches/modules-2/a"), 2 * MB);
    age_tree(h2, 3);
    let env = [
        (
            "BUN_INSTALL_CACHE_DIR",
            h2.join(".bun/install/cache").display().to_string(),
        ),
        ("GRADLE_USER_HOME", h2.join(".gradle").display().to_string()),
    ];
    let found = detect(h2, &env, &[]);
    assert_eq!(found.len(), 2, "{:?}", found.keys().collect::<Vec<_>>());
    for rel in [".bun/install/cache", ".gradle/caches"] {
        let f = &found[&h2.join(rel)];
        assert_eq!(f.tier, Tier::Regenerable, "{rel}");
        assert_eq!(f.action.kind, ActionKind::RemovePath, "{rel}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_native_caches_are_detected_with_tiers_and_recent_write_gating() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join("Library/Caches/pip/http-v2/a/b"), 2 * MB);
    write(&h.join("Library/Caches/go-build/00/abc-d"), 2 * MB);
    write(&h.join("Library/pnpm/store/v3/index/aa"), 2 * MB);
    write(&h.join("Library/Caches/Homebrew/downloads/bottle"), 2 * MB);
    write(
        &h.join("Library/Developer/Xcode/DerivedData/App-abc/Build"),
        2 * MB,
    );
    write(
        &h.join("Library/Developer/CoreSimulator/Caches/dyld/abc"),
        2 * MB,
    );
    age_tree(h, 3);

    let found = detect(h, &[], &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|p| p.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "Library/Caches/Homebrew",
            "Library/Caches/go-build",
            "Library/Caches/pip",
            "Library/Developer/CoreSimulator/Caches",
            "Library/Developer/Xcode/DerivedData",
            "Library/pnpm/store",
        ]
    );
    // May hold edited package checkouts and test results.
    let derived = &found[&h.join("Library/Developer/Xcode/DerivedData")];
    assert_eq!(derived.tier, Tier::Review);
    assert_eq!(derived.action.kind, ActionKind::Advice);
    assert_eq!(derived.action.argv, None);
    assert!(
        derived.action.text.contains("SourcePackages/checkouts"),
        "{}",
        derived.action.text
    );
    assert!(
        derived.recovery.cost.contains("gone for good"),
        "{}",
        derived.recovery.cost
    );
    for rel in [
        "Library/Caches/pip",
        "Library/Caches/go-build",
        "Library/pnpm/store",
        "Library/Caches/Homebrew",
        "Library/Developer/CoreSimulator/Caches",
    ] {
        let f = &found[&h.join(rel)];
        assert_eq!(f.tier, Tier::Regenerable, "{rel}");
        assert_eq!(f.action.kind, ActionKind::RemovePath, "{rel}");
        assert!(f.guards.is_empty(), "{rel}");
    }
    assert!(
        found[&h.join("Library/Caches/Homebrew")]
            .recovery
            .cost
            .contains("bottles and sources")
    );
    assert!(
        found[&h.join("Library/Developer/CoreSimulator/Caches")]
            .recovery
            .cost
            .contains("simulator caches")
    );

    // A recent write blocks only that cache.
    write(&h.join("Library/Caches/pip/http-v2/new"), 10);
    let found = detect(h, &[], &[]);
    let pip = &found[&h.join("Library/Caches/pip")];
    assert_eq!(pip.tier, Tier::Blocked);
    assert_eq!(pip.guards.len(), 1);
    assert_eq!(pip.guards[0].name, "recent-write");
    assert_eq!(pip.guards[0].status, GuardStatus::Block);
    assert_eq!(
        found[&h.join("Library/Caches/go-build")].tier,
        Tier::Regenerable
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_native_and_xdg_cache_locations_both_work() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    write(&h.join(".cache/pip/x"), 2 * MB);
    write(&h.join("Library/Caches/pip/y"), 2 * MB);
    write(&h.join(".local/share/pnpm/store/x"), 2 * MB);
    write(&h.join("Library/pnpm/store/y"), 2 * MB);
    age_tree(h, 3);
    let found = detect(h, &[], &[]);
    let mut paths: Vec<String> = found
        .keys()
        .map(|p| p.strip_prefix(h).unwrap().display().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "Library/Caches/pip",
            "Library/pnpm/store",
            ".cache/pip",
            ".local/share/pnpm/store",
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()
    );

    // Explicit overrides move the cache and suppress the macOS fallback.
    let d2 = tempfile::tempdir().unwrap();
    let h2 = fs::canonicalize(d2.path()).unwrap();
    let h2 = h2.as_path();
    write(&h2.join("custom-pip/blob"), 2 * MB);
    write(&h2.join("Library/Caches/pip/blob"), 2 * MB);
    age_tree(h2, 3);
    let env = [("PIP_CACHE_DIR", h2.join("custom-pip").display().to_string())];
    let found = detect(h2, &env, &[]);
    let paths: Vec<&PathBuf> = found.keys().collect();
    assert_eq!(paths, [&h2.join("custom-pip")]);
    assert_custom(&found[&h2.join("custom-pip")], "PIP_CACHE_DIR");

    // Naming the native location is not an override.
    let native = h2.join("Library/Caches/pip");
    for var in ["PIP_CACHE_DIR", "XDG_CACHE_HOME"] {
        let value = match var {
            "PIP_CACHE_DIR" => format!("{}/../pip", native.display()),
            _ => h2.join("Library/Caches").display().to_string(),
        };
        let found = detect(h2, &[(var, value)], &["pip"]);
        assert_eq!(found.len(), 1, "{var}");
        assert_eq!(found[&native].tier, Tier::Regenerable, "{var}");
        assert_eq!(found[&native].action.kind, ActionKind::Command, "{var}");
    }

    // The XDG variables leave the native location in use.
    write(&h2.join("xdg/pip/blob"), 2 * MB);
    age_tree(h2, 3);
    let env = [("XDG_CACHE_HOME", h2.join("xdg").display().to_string())];
    let found = detect(h2, &env, &[]);
    assert_eq!(found.len(), 2);
    assert_custom(&found[&h2.join("xdg/pip")], "XDG_CACHE_HOME");
    assert_eq!(found[&native].action.kind, ActionKind::RemovePath);

    // HOMEBREW_CACHE overrides the Homebrew cache location, and only its
    // default location is ever removed.
    let d3 = tempfile::tempdir().unwrap();
    let h3 = fs::canonicalize(d3.path()).unwrap();
    let h3 = h3.as_path();
    write(&h3.join("brew-cache/bottle"), 2 * MB);
    write(&h3.join("Library/Caches/Homebrew/bottle"), 2 * MB);
    age_tree(h3, 3);
    let env = [(
        "HOMEBREW_CACHE",
        h3.join("brew-cache").display().to_string(),
    )];
    let found = detect(h3, &env, &[]);
    let paths: Vec<&PathBuf> = found.keys().collect();
    assert_eq!(paths, [&h3.join("brew-cache")]);
    let native = h3.join("Library/Caches/Homebrew");
    let env = [("HOMEBREW_CACHE", format!("{}/", native.display()))];
    let found = detect(h3, &env, &[]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[&native].action.kind, ActionKind::RemovePath);
}

#[cfg(target_os = "macos")]
#[test]
fn a_homebrew_cache_override_is_never_offered_for_removal() {
    let d = tempfile::tempdir().unwrap();
    let h = fs::canonicalize(d.path()).unwrap();
    let h = h.as_path();
    let documents = h.join("Documents");
    write(&documents.join("thesis.pages"), 2 * MB);
    write(&documents.join("repo/.git/HEAD"), 10);
    age_tree(h, 300);
    let env = [("HOMEBREW_CACHE", documents.display().to_string())];
    let found = detect(h, &env, &["brew"]);
    assert_eq!(found.len(), 1);
    let f = &found[&documents];
    assert_eq!(f.tier, Tier::Review);
    assert_eq!(f.action.kind, ActionKind::Advice);
    assert_eq!(f.action.argv, None);
    assert!(f.action.text.contains("brew cleanup --prune=all"));
    assert!(f.reason.contains("may hold more"), "{}", f.reason);

    // A second cache variable must not turn the same advice into removal.
    let env = [
        env[0].clone(),
        ("PIP_CACHE_DIR", documents.display().to_string()),
    ];
    let found = detect(h, &env, &["pip"]);
    assert_eq!(found[&documents].action.kind, ActionKind::Advice);
}
