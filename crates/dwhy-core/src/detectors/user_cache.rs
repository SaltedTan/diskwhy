//! `user-cache`: well-known per-user caches (pip, uv, npm, pnpm, yarn, Go,
//! Cargo, Playwright, Hugging Face).
//!
//! Only built-in defaults can be removed. Use the tool's cleanup command
//! pinned to the measured directory when available, else remove that path.
//! A custom location can hold unrelated files, so it gets advice only,
//! as does Xcode DerivedData. Other cache entries must leave them alone.
//!
//! Age gate: a cache written in the last [`RECENT_HOURS`] hours is still
//! reported, but in the `blocked` tier with a `recent-write` guard, because
//! a running tool may be using it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::detect::{Candidate, DetectContext, Detector, age, finding_id, rfc3339, shell_quote};
use crate::guard::normalize;
use crate::report::{Action, ActionKind, Finding, GuardResult, GuardStatus, Recovery, Tier};
use crate::tree::ScanTree;
use crate::units::human;

/// Caches smaller than this are not worth a finding.
const MIN_BYTES: u64 = 1 << 20;
/// A cache written more recently than this is not offered for removal.
pub const RECENT_HOURS: i64 = 24;

/// Where a cache lives: the variables its tool reads, then its built-in
/// default below the home directory.
enum Locate {
    /// `~/<rel>`, whatever the environment says.
    Home(&'static str),
    /// `$VAR`, else `~/<rel>`.
    Env(&'static str, &'static str),
    /// `<base>/<rel>`, where the base is the first variable set, else
    /// `~/<default base>`.
    EnvBase(&'static [&'static str], &'static str, &'static str),
    /// `$VAR`, else `<XDG_CACHE_HOME>/<rel>`.
    XdgCache(&'static str, &'static str),
    /// `$GOMODCACHE`, else the first `$GOPATH` entry (default `~/go`) + `pkg/mod`.
    GoModCache,
    /// `$HF_HOME` (default `<XDG_CACHE_HOME>/huggingface`) joined with
    /// `<rel>`, unless one of the variables names the directory itself. A
    /// variable naming the HF home or one of its ancestors (which hold the
    /// login token) is ignored.
    HuggingFace(&'static [&'static str], &'static str),
}

/// A directory a cache may be in.
struct Place {
    dir: PathBuf,
    /// The variable that moved the cache here, unless this is one of its
    /// built-in default locations.
    custom: Option<&'static str>,
}

/// How the tool removes the cache, given the tool command and the directory.
enum Clean {
    /// No tool-native command: path removal only.
    None,
    /// `<tool> <args…>` with `{}` replaced by the directory.
    Args(&'static str, &'static [&'static str]),
    /// `env VAR=<dir> <tool> <args…>`.
    Env(&'static str, &'static str, &'static [&'static str]),
    /// npm takes the cache root, the parent of the reported `_cacache`.
    NpmParent,
    /// Nothing diskwhy should remove by itself, even in its default
    /// location: what to do instead. Only macOS has such a cache.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Advice(&'static str),
}

struct Cache {
    what: &'static str,
    tier: Tier,
    locate: Locate,
    clean: Clean,
    cost: &'static str,
    how: Option<&'static str>,
}

const NPM_CACHE_VARS: &[&str] = &["npm_config_cache", "NPM_CONFIG_CACHE"];

const CACHES: &[Cache] = &[
    Cache {
        what: "Bun package cache",
        tier: Tier::Regenerable,
        locate: Locate::Env("BUN_INSTALL_CACHE_DIR", ".bun/install/cache"),
        clean: Clean::None,
        cost: "Bun downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "Gradle dependency caches",
        tier: Tier::Regenerable,
        locate: Locate::EnvBase(&["GRADLE_USER_HOME"], ".gradle", "caches"),
        clean: Clean::None,
        cost: "Gradle downloads dependencies and rebuilds caches on the next build",
        how: None,
    },
    Cache {
        what: "pip download and wheel cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache("PIP_CACHE_DIR", "pip"),
        clean: Clean::Args("pip", &["--cache-dir", "{}", "cache", "purge"]),
        cost: "pip downloads and builds packages again on the next install",
        how: None,
    },
    Cache {
        what: "uv cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache("UV_CACHE_DIR", "uv"),
        clean: Clean::Args("uv", &["cache", "clean", "--cache-dir", "{}"]),
        cost: "uv downloads and builds packages again on the next sync",
        how: None,
    },
    Cache {
        what: "npm package cache",
        tier: Tier::Regenerable,
        locate: Locate::EnvBase(NPM_CACHE_VARS, ".npm", "_cacache"),
        clean: Clean::NpmParent,
        cost: "npm downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "packages installed by npx (running tools may still need them)",
        tier: Tier::Review,
        locate: Locate::EnvBase(NPM_CACHE_VARS, ".npm", "_npx"),
        clean: Clean::None,
        cost: "stop running npx tools first. npx downloads each tool again on its next run",
        how: None,
    },
    Cache {
        what: "pnpm package store (prune removes only unreferenced packages)",
        tier: Tier::Regenerable,
        locate: Locate::EnvBase(&["XDG_DATA_HOME"], ".local/share", "pnpm/store"),
        clean: Clean::Args("pnpm", &["store", "prune", "--store-dir", "{}"]),
        cost: "pnpm downloads pruned packages again when a project needs them",
        how: None,
    },
    Cache {
        what: "Yarn Classic cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache("YARN_CACHE_FOLDER", "yarn"),
        clean: Clean::Env("YARN_CACHE_FOLDER", "yarn", &["cache", "clean"]),
        cost: "Yarn downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "Yarn Berry global cache",
        tier: Tier::Regenerable,
        locate: Locate::Home(".yarn/berry/cache"),
        clean: Clean::None,
        cost: "Yarn downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "Go build cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache("GOCACHE", "go-build"),
        clean: Clean::Env("GOCACHE", "go", &["clean", "-cache"]),
        cost: "Go recompiles packages on the next build or test",
        how: None,
    },
    Cache {
        what: "Go module cache",
        tier: Tier::Regenerable,
        locate: Locate::GoModCache,
        clean: Clean::Env("GOMODCACHE", "go", &["clean", "-modcache"]),
        cost: "Go downloads missing modules on the next build",
        how: Some("go mod download"),
    },
    Cache {
        what: "Cargo registry (downloaded crates, sources and index)",
        tier: Tier::Regenerable,
        locate: Locate::EnvBase(&["CARGO_HOME"], ".cargo", "registry"),
        clean: Clean::None,
        cost: "Cargo downloads crates again on the next build",
        how: Some("cargo fetch"),
    },
    Cache {
        what: "Cargo Git dependency checkouts",
        tier: Tier::Regenerable,
        locate: Locate::EnvBase(&["CARGO_HOME"], ".cargo", "git"),
        clean: Clean::None,
        cost: "Cargo clones Git dependencies again on the next build",
        how: Some("cargo fetch"),
    },
    Cache {
        what: "Playwright browser downloads",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache("PLAYWRIGHT_BROWSERS_PATH", "ms-playwright"),
        clean: Clean::None,
        cost: "Playwright downloads its browsers again",
        how: Some("npx playwright install"),
    },
    Cache {
        what: "Hugging Face model cache",
        tier: Tier::Review,
        locate: Locate::HuggingFace(&["HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"], "hub"),
        clean: Clean::None,
        cost: "downloading large models again can take a long time",
        how: None,
    },
    Cache {
        what: "Hugging Face Xet chunk cache",
        tier: Tier::Review,
        locate: Locate::HuggingFace(&["HF_XET_CACHE"], "xet"),
        clean: Clean::None,
        cost: "Hugging Face downloads missing chunks again",
        how: None,
    },
];

/// macOS-native caches and tool defaults that do not live under XDG paths.
#[cfg(target_os = "macos")]
const MACOS_CACHES: &[Cache] = &[
    Cache {
        what: "Homebrew download cache",
        tier: Tier::Regenerable,
        locate: Locate::Env("HOMEBREW_CACHE", "Library/Caches/Homebrew"),
        clean: Clean::None,
        cost: "Homebrew downloads bottles and sources again on the next install",
        how: None,
    },
    Cache {
        what: "Xcode DerivedData with build products, indexes and possible local changes in Swift package checkouts",
        tier: Tier::Review,
        locate: Locate::Home("Library/Developer/Xcode/DerivedData"),
        clean: Clean::Advice(
            "quit Xcode. Check SourcePackages/checkouts for local edits and Logs for test results before removing a project's DerivedData folder",
        ),
        cost: "Xcode rebuilds and reindexes the project. Local edits, test results and logs without a backup are gone for good",
        how: None,
    },
    Cache {
        what: "CoreSimulator caches",
        tier: Tier::Regenerable,
        locate: Locate::Home("Library/Developer/CoreSimulator/Caches"),
        clean: Clean::None,
        cost: "Xcode recreates simulator caches as needed",
        how: None,
    },
    Cache {
        what: "CocoaPods cache",
        tier: Tier::Regenerable,
        locate: Locate::Home("Library/Caches/CocoaPods"),
        clean: Clean::None,
        cost: "CocoaPods downloads missing pods the next time you run `pod install`",
        how: None,
    },
    Cache {
        what: "Swift Package Manager cache",
        tier: Tier::Regenerable,
        locate: Locate::Home("Library/Caches/org.swift.swiftpm"),
        clean: Clean::None,
        cost: "Swift Package Manager fetches missing packages on the next build",
        how: None,
    },
];

#[cfg(not(target_os = "macos"))]
const MACOS_CACHES: &[Cache] = &[];

/// `user-cache`. Holds the environment it resolves cache locations from;
/// the default is an empty one, which leaves every cache at its built-in
/// default location.
#[derive(Default)]
pub struct UserCache {
    env: HashMap<String, String>,
}

impl UserCache {
    /// Reads the process environment.
    pub fn from_system() -> UserCache {
        UserCache::with_env(std::env::vars_os())
    }

    /// Uses the given variables instead of the process environment.
    /// Pairs whose name or value is not UTF-8 are skipped.
    pub fn with_env<I, K, V>(vars: I) -> UserCache
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        UserCache {
            env: vars
                .into_iter()
                .filter_map(|(k, v)| {
                    Some((k.into().into_string().ok()?, v.into().into_string().ok()?))
                })
                .collect(),
        }
    }

    /// The absolute path in `$name`, normalized so that spelling a default
    /// location differently does not make it a custom one; relative or empty
    /// values are ignored.
    fn var(&self, name: &str) -> Option<PathBuf> {
        let p = Path::new(self.env.get(name)?);
        p.is_absolute().then(|| normalize(p))
    }

    /// The first of the variables that holds a usable path, and its name.
    fn first_var(&self, names: &[&'static str]) -> Option<(PathBuf, &'static str)> {
        names.iter().find_map(|n| Some((self.var(n)?, *n)))
    }

    /// The path the variables name, else `~/<rel>`; with the variable used.
    fn var_or_home(
        &self,
        names: &[&'static str],
        home: &Path,
        rel: &str,
    ) -> (PathBuf, Option<&'static str>) {
        match self.first_var(names) {
            Some((p, var)) => (p, Some(var)),
            None => (home.join(rel), None),
        }
    }

    fn hf_home(&self, home: &Path) -> (PathBuf, Option<&'static str>) {
        match self.var("HF_HOME") {
            Some(p) => (p, Some("HF_HOME")),
            None => {
                let (base, var) = self.var_or_home(&["XDG_CACHE_HOME"], home, ".cache");
                (base.join("huggingface"), var)
            }
        }
    }

    /// Where the tool keeps the cache, and the variable that says so.
    fn locate(&self, how: &Locate, home: &Path) -> (PathBuf, Option<&'static str>) {
        let (base, var, rel) = match how {
            Locate::Home(rel) => return (home.join(rel), None),
            Locate::Env(var, rel) => return self.var_or_home(&[*var], home, rel),
            Locate::EnvBase(vars, default, rel) => {
                let (base, var) = self.var_or_home(vars, home, default);
                (base, var, *rel)
            }
            Locate::XdgCache(var, rel) => {
                if let Some(p) = self.var(var) {
                    return (p, Some(*var));
                }
                let (base, var) = self.var_or_home(&["XDG_CACHE_HOME"], home, ".cache");
                (base, var, *rel)
            }
            Locate::GoModCache => {
                if let Some(p) = self.var("GOMODCACHE") {
                    return (p, Some("GOMODCACHE"));
                }
                let gopath = self
                    .env
                    .get("GOPATH")
                    .and_then(|v| std::env::split_paths(v).next())
                    .filter(|p| p.is_absolute());
                match gopath {
                    Some(p) => (normalize(&p), Some("GOPATH"), "pkg/mod"),
                    None => (home.join("go"), None, "pkg/mod"),
                }
            }
            Locate::HuggingFace(vars, rel) => {
                let (hf_home, home_var) = self.hf_home(home);
                match self.first_var(vars) {
                    Some((p, var)) if !hf_home.starts_with(&p) => return (p, Some(var)),
                    _ => (hf_home, home_var, *rel),
                }
            }
        };
        (base.join(rel), var)
    }

    /// Every directory to check for a cache: where the tool keeps it and,
    /// unless the tool's own variable says where that is, the macOS default.
    fn places(&self, how: &Locate, home: &Path) -> Vec<Place> {
        let (dir, var) = self.locate(how, home);
        let (default, _) = UserCache::default().locate(how, home);
        let native = mac_native(how).map(|rel| home.join(rel));
        let custom = var.filter(|_| dir != default && native.as_ref() != Some(&dir));
        let mut out = vec![Place { dir, custom }];
        // macOS tools may ignore the XDG variables, so those do not rule
        // out the native location.
        if var.is_none_or(|v| v.starts_with("XDG_")) {
            out.extend(native.map(|dir| Place { dir, custom: None }));
        }
        out
    }
}

/// The macOS default, below the home directory, of a cache whose XDG default
/// is used there too. `None` on other systems.
fn mac_native(how: &Locate) -> Option<&'static str> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    match how {
        Locate::XdgCache("PIP_CACHE_DIR", _) => Some("Library/Caches/pip"),
        Locate::XdgCache("YARN_CACHE_FOLDER", _) => Some("Library/Caches/Yarn"),
        Locate::XdgCache("GOCACHE", _) => Some("Library/Caches/go-build"),
        Locate::XdgCache("PLAYWRIGHT_BROWSERS_PATH", _) => Some("Library/Caches/ms-playwright"),
        Locate::EnvBase(["XDG_DATA_HOME"], _, "pnpm/store") => Some("Library/pnpm/store"),
        _ => None,
    }
}

/// A cache directory must be a real subdirectory: never `/`, never `$HOME`
/// or one of its ancestors, whatever an environment variable says.
pub(super) fn plausible(dir: &Path, home: &Path) -> bool {
    dir.components().count() >= 3 && !home.starts_with(dir)
}

/// Used only to veto cleanup. On macOS a case change or the Data volume
/// prefix can name the same directory even when the walk saw just one
/// spelling. Never use these aliases to *authorize* a removal.
fn protection_path(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        let folded = PathBuf::from(path.to_string_lossy().to_lowercase());
        if let Ok(rest) = folded.strip_prefix("/system/volumes/data") {
            return Path::new("/").join(rest);
        }
        folded
    } else {
        path.to_owned()
    }
}

/// The tool's own command for clearing `dir`, when it has one and is
/// installed.
fn clean_argv(cache: &Cache, dir: &Path, ctx: &DetectContext) -> Option<Vec<String>> {
    let dir_s = dir.to_string_lossy();
    match &cache.clean {
        Clean::None | Clean::Advice(_) => None,
        Clean::Args(tool, args) => ctx.tool_command(tool).map(|t| {
            std::iter::once(t)
                .chain(args.iter().map(|a| {
                    if *a == "{}" {
                        dir_s.to_string()
                    } else {
                        a.to_string()
                    }
                }))
                .collect()
        }),
        Clean::Env(var, tool, args) => ctx.tool_command(tool).map(|t| {
            ["env".to_string(), format!("{var}={dir_s}"), t]
                .into_iter()
                .chain(args.iter().map(|a| a.to_string()))
                .collect()
        }),
        Clean::NpmParent => ctx.tool_command("npm").map(|t| {
            let root = dir.parent().unwrap_or(dir).to_string_lossy().into_owned();
            vec![
                t,
                "cache".into(),
                "clean".into(),
                "--force".into(),
                "--cache".into(),
                root,
            ]
        }),
    }
}

fn advice(text: String) -> Action {
    Action {
        kind: ActionKind::Advice,
        text,
        argv: None,
    }
}

/// Only show a tool command after checking for other protected paths.
fn custom_advice(var: &str, dir: &Path, command: Option<Vec<String>>) -> Action {
    advice(match var {
        "HOMEBREW_CACHE" => "check HOMEBREW_CACHE for unrelated files. Preview cleanup with `brew cleanup --prune=all --dry-run`. Homebrew may also remove old versions outside this directory".into(),
        "GRADLE_USER_HOME" => "check the caches directory for unrelated files. Keep gradle.properties and init.d in GRADLE_USER_HOME".into(),
        _ => {
            let mut text = format!(
                "check {} for unrelated files",
                shell_quote(&dir.to_string_lossy())
            );
            if let Some(argv) = command {
                text.push_str(&format!(
                    ". If it contains only cache files, run `{}`",
                    super::command_action(argv).text
                ));
            }
            text
        }
    })
}

/// The action for a cache in a built-in default location.
fn default_action(cache: &Cache, dir: &Path, ctx: &DetectContext) -> Action {
    if let Some(argv) = clean_argv(cache, dir, ctx) {
        return super::command_action(argv);
    }
    let why = match &cache.clean {
        Clean::Advice(text) => return advice((*text).into()),
        Clean::None => String::new(),
        Clean::Args(t, _) | Clean::Env(_, t, _) => format!(" ({t} not found)"),
        Clean::NpmParent => " (npm not found)".into(),
    };
    Action {
        kind: ActionKind::RemovePath,
        text: format!("remove {}{why}", shell_quote(&dir.to_string_lossy())),
        argv: None,
    }
}

impl Detector for UserCache {
    fn name(&self) -> &'static str {
        "user-cache"
    }

    fn detect_candidates(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
    ) -> Result<Vec<Candidate>, String> {
        let Some(home) = ctx.home.as_deref().filter(|h| h.is_absolute()) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut seen: Vec<PathBuf> = Vec::new();
        let places: Vec<(&Cache, Place)> = MACOS_CACHES
            .iter()
            .chain(CACHES)
            .flat_map(|c| {
                self.places(&c.locate, home)
                    .into_iter()
                    .map(move |p| (c, p))
            })
            .filter(|(_, p)| plausible(&p.dir, home))
            .collect();
        let advice_only =
            |c: &Cache, p: &Place| p.custom.is_some() || matches!(c.clean, Clean::Advice(_));
        // An override can overlap a default or another override in either
        // direction. Protect advice-only paths before applying size limits
        // or deduplicating, regardless of the order of the cache table.
        let mut protected: Vec<_> = places
            .iter()
            .enumerate()
            .filter(|(_, (c, p))| advice_only(c, p))
            .map(|(i, (_, p))| (Some(i), protection_path(&p.dir)))
            .collect();
        for gradle in [Some(home.join(".gradle")), self.var("GRADLE_USER_HOME")]
            .into_iter()
            .flatten()
        {
            for name in ["gradle.properties", "init.d"] {
                protected.push((None, protection_path(&gradle.join(name))));
            }
        }
        protected.push((None, protection_path(&self.hf_home(home).0.join("token"))));
        for (i, (cache, place)) in places.into_iter().enumerate() {
            let key = protection_path(&place.dir);
            // Ignore the entry's own protection when deciding whether to
            // show a manual cleanup command in its advice.
            let overlaps = protected
                .iter()
                .any(|(owner, p)| *owner != Some(i) && (key.starts_with(p) || p.starts_with(&key)));
            if seen.contains(&place.dir) || (overlaps && !advice_only(cache, &place)) {
                continue;
            }
            let Place { dir, custom } = place;
            let Some(id) = tree.find(&dir) else {
                continue;
            };
            let n = tree.node(id);
            let bytes = n.freeable();
            if !n.is_dir || bytes < MIN_BYTES {
                continue;
            }
            seen.push(dir.clone());
            let path = dir.to_string_lossy().into_owned();
            let recent = ctx.now - n.newest_mtime < RECENT_HOURS * 3600;
            let mut guards = Vec::new();
            let mut reason = format!("{} ({}", cache.what, human(bytes));
            super::note_hardlinks(&mut reason, n.shared);
            reason.push_str(&format!(
                "). Last written {} ago",
                age(ctx.now, n.newest_mtime)
            ));
            if let Some(var) = custom {
                reason.push_str(&format!(
                    ". The directory set by {var} may hold more than cache files"
                ));
            }
            if recent {
                if custom.is_none() && !matches!(cache.clean, Clean::Advice(_)) {
                    reason.push_str(&format!(
                        ". Cleanup is not offered yet (wait {RECENT_HOURS} hours after the last write)"
                    ));
                }
                guards.push(GuardResult {
                    name: "recent-write".into(),
                    status: GuardStatus::Block,
                    detail: format!(
                        "last written {} ago. A tool may still be using it",
                        age(ctx.now, n.newest_mtime)
                    ),
                });
            }
            let finding = Finding {
                snap_type: None,
                file_identity: None,
                id: finding_id(self.name(), &path),
                detector: self.name().into(),
                probe: None,
                evidence: None,
                bytes,
                nested_bytes: None,
                last_modified: Some(rfc3339(n.newest_mtime)),
                growth: None,
                tier: match custom {
                    _ if recent => Tier::Blocked,
                    Some(_) => Tier::Review,
                    None => cache.tier,
                },
                reason,
                guards,
                action: match custom {
                    Some(var) => {
                        let command = if recent || overlaps {
                            None
                        } else {
                            clean_argv(cache, &dir, ctx)
                        };
                        custom_advice(var, &dir, command)
                    }
                    None => default_action(cache, &dir, ctx),
                },
                recovery: Recovery {
                    cost: match custom {
                        Some(_) => {
                            format!(
                                "{}. Rebuilding the cache won't restore unrelated files",
                                cache.cost
                            )
                        }
                        None => cache.cost.into(),
                    },
                    how: cache.how.map(String::from),
                },
                path,
            };
            out.push(Candidate::new(dir, finding));
        }
        Ok(out)
    }
}
