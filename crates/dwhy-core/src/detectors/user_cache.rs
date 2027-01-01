//! `user-cache`: well-known per-user caches (pip, uv, npm, pnpm, yarn, Go,
//! Cargo, Playwright, Hugging Face).
//!
//! Each cache is located the way its tool locates it by default (its
//! environment variable, then the XDG default) and sized from the scan tree,
//! so a cache outside the scanned paths yields nothing. When the tool is
//! installed, the action is its own clean command, pinned to the measured
//! directory (`--cache-dir`, `GOCACHE=…`) so it acts on exactly what was
//! reported, wherever it is run from. Otherwise the action is a path removal
//! limited to the cache directory. A directory that may hold more than a
//! cache (a `HOMEBREW_CACHE` of the user's own, Xcode's DerivedData) only
//! gets advice.
//!
//! Age gate: a cache written in the last [`RECENT_HOURS`] hours is still
//! reported, but in the `blocked` tier with a `recent-write` guard, because
//! a running tool may be using it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::detect::{Candidate, DetectContext, Detector, age, finding_id, rfc3339, shell_quote};
use crate::report::{Action, ActionKind, Finding, GuardResult, GuardStatus, Recovery, Tier};
use crate::tree::ScanTree;
use crate::units::human;

/// Caches smaller than this are not worth a finding.
const MIN_BYTES: u64 = 1 << 20;
/// A cache written more recently than this is not offered for removal.
pub const RECENT_HOURS: i64 = 24;

/// Where a cache lives, relative to the directories its tool uses.
enum Locate {
    /// `$VAR` if set, else `<XDG_CACHE_HOME>/<rel>`.
    XdgCache(&'static [&'static str], &'static str),
    /// `<XDG_DATA_HOME>/<rel>`.
    XdgData(&'static str),
    /// `~/<rel>`.
    Home(&'static str),
    /// `~/<rel>`, unless `$VAR` names another directory.
    HomeUnless(&'static str, &'static str),
    /// `$VAR`, when it names another directory than `~/<rel>`.
    EnvUnlessHome(&'static str, &'static str),
    /// `~/<rel>`, unless `$VAR` names another directory; the cache is then
    /// `<value>/<suffix>`.
    HomeUnlessJoin(&'static str, &'static str, &'static str),
    /// `$VAR/<suffix>`, when it differs from `~/<rel>`.
    EnvJoinUnlessHome(&'static str, &'static str, &'static str),
    /// npm's cache (`$npm_config_cache`, else `~/.npm`) joined with `<rel>`.
    Npm(&'static str),
    /// `$GOMODCACHE`, else the first `$GOPATH` entry (default `~/go`) + `pkg/mod`.
    GoModCache,
    /// `$CARGO_HOME` (default `~/.cargo`) joined with `<rel>`.
    Cargo(&'static str),
    /// `$HF_HOME` (default `<XDG_CACHE_HOME>/huggingface`) joined with
    /// `<rel>`, unless one of the variables names the directory itself. A
    /// variable naming the HF home or one of its ancestors (which hold the
    /// login token) is ignored.
    HuggingFace(&'static [&'static str], &'static str),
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
    /// Nothing diskwhy should remove by itself: what to do instead.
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

const CACHES: &[Cache] = &[
    Cache {
        what: "Bun package cache",
        tier: Tier::Regenerable,
        locate: Locate::HomeUnless("BUN_INSTALL_CACHE_DIR", ".bun/install/cache"),
        clean: Clean::None,
        cost: "Bun downloads packages again on the next install",
        how: None,
    },
    // The variable can name any directory, and nothing in one tells a Bun
    // cache from someone's files.
    Cache {
        what: "custom Bun cache (BUN_INSTALL_CACHE_DIR) that may hold more than downloaded packages",
        tier: Tier::Review,
        locate: Locate::EnvUnlessHome("BUN_INSTALL_CACHE_DIR", ".bun/install/cache"),
        clean: Clean::Advice(
            "check BUN_INSTALL_CACHE_DIR for unrelated files before clearing the cache",
        ),
        cost: "Bun downloads packages again. It cannot restore unrelated files",
        how: None,
    },
    Cache {
        what: "Gradle dependency caches",
        tier: Tier::Regenerable,
        locate: Locate::HomeUnlessJoin("GRADLE_USER_HOME", "caches", ".gradle/caches"),
        clean: Clean::None,
        cost: "Gradle downloads dependencies and rebuilds caches on the next build",
        how: None,
    },
    // The variable can name any directory, and nothing in one tells a Gradle
    // cache from someone's files.
    Cache {
        what: "custom Gradle cache (GRADLE_USER_HOME/caches) that may hold more than downloaded dependencies",
        tier: Tier::Review,
        locate: Locate::EnvJoinUnlessHome("GRADLE_USER_HOME", "caches", ".gradle/caches"),
        clean: Clean::Advice(
            "inspect the caches directory first. Keep gradle.properties and init.d in GRADLE_USER_HOME",
        ),
        cost: "Gradle downloads dependencies and rebuilds caches on the next build. It cannot restore unrelated files",
        how: None,
    },
    Cache {
        what: "pip download and wheel cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache(&["PIP_CACHE_DIR"], "pip"),
        clean: Clean::Args("pip", &["--cache-dir", "{}", "cache", "purge"]),
        cost: "pip downloads and builds packages again on the next install",
        how: None,
    },
    Cache {
        what: "uv cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache(&["UV_CACHE_DIR"], "uv"),
        clean: Clean::Args("uv", &["cache", "clean", "--cache-dir", "{}"]),
        cost: "uv downloads and builds packages again on the next sync",
        how: None,
    },
    Cache {
        what: "npm package cache",
        tier: Tier::Regenerable,
        locate: Locate::Npm("_cacache"),
        clean: Clean::NpmParent,
        cost: "npm downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "packages installed by npx (running npx tools, such as MCP servers, load code from here)",
        tier: Tier::Review,
        locate: Locate::Npm("_npx"),
        clean: Clean::None,
        cost: "the next npx run of each tool downloads it again; stop running npx tools first",
        how: None,
    },
    Cache {
        what: "pnpm content-addressable store (prune removes only packages no project references)",
        tier: Tier::Regenerable,
        locate: Locate::XdgData("pnpm/store"),
        clean: Clean::Args("pnpm", &["store", "prune", "--store-dir", "{}"]),
        cost: "pnpm downloads pruned packages again when a project needs them",
        how: None,
    },
    Cache {
        what: "Yarn (classic) cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache(&["YARN_CACHE_FOLDER"], "yarn"),
        clean: Clean::Env("YARN_CACHE_FOLDER", "yarn", &["cache", "clean"]),
        cost: "yarn downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "Yarn (berry) global cache",
        tier: Tier::Regenerable,
        locate: Locate::Home(".yarn/berry/cache"),
        clean: Clean::None,
        cost: "yarn downloads packages again on the next install",
        how: None,
    },
    Cache {
        what: "Go build cache",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache(&["GOCACHE"], "go-build"),
        clean: Clean::Env("GOCACHE", "go", &["clean", "-cache"]),
        cost: "the next go build or test recompiles packages",
        how: None,
    },
    Cache {
        what: "Go module cache",
        tier: Tier::Regenerable,
        locate: Locate::GoModCache,
        clean: Clean::Env("GOMODCACHE", "go", &["clean", "-modcache"]),
        cost: "go downloads modules again (its files are read-only, so prefer `go clean -modcache` to rm)",
        how: Some("go mod download"),
    },
    Cache {
        what: "Cargo registry (downloaded crates, sources and index)",
        tier: Tier::Regenerable,
        locate: Locate::Cargo("registry"),
        clean: Clean::None,
        cost: "cargo downloads crates again on the next build",
        how: Some("cargo fetch"),
    },
    Cache {
        what: "Cargo git dependency checkouts",
        tier: Tier::Regenerable,
        locate: Locate::Cargo("git"),
        clean: Clean::None,
        cost: "cargo clones git dependencies again on the next build",
        how: Some("cargo fetch"),
    },
    Cache {
        what: "Playwright browser downloads",
        tier: Tier::Regenerable,
        locate: Locate::XdgCache(&["PLAYWRIGHT_BROWSERS_PATH"], "ms-playwright"),
        clean: Clean::None,
        cost: "Playwright downloads its browsers again",
        how: Some("npx playwright install"),
    },
    Cache {
        what: "Hugging Face model cache",
        tier: Tier::Review,
        locate: Locate::HuggingFace(&["HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"], "hub"),
        clean: Clean::None,
        cost: "models download again, which can be slow and large",
        how: None,
    },
    Cache {
        what: "Hugging Face Xet chunk cache",
        tier: Tier::Review,
        locate: Locate::HuggingFace(&["HF_XET_CACHE"], "xet"),
        clean: Clean::None,
        cost: "model downloads fetch their chunks again",
        how: None,
    },
];

/// Homebrew's own choice of cache directory, below the home directory.
#[cfg(target_os = "macos")]
const HOMEBREW_CACHE: &str = "Library/Caches/Homebrew";

/// macOS-native caches and tool defaults that do not live under XDG paths.
#[cfg(target_os = "macos")]
const MACOS_CACHES: &[Cache] = &[
    Cache {
        what: "Homebrew download cache",
        tier: Tier::Regenerable,
        locate: Locate::HomeUnless("HOMEBREW_CACHE", HOMEBREW_CACHE),
        clean: Clean::None,
        cost: "Homebrew downloads bottles and sources again on the next install",
        how: None,
    },
    // The variable can name any directory, and nothing in one tells a
    // Homebrew cache from someone's files.
    Cache {
        what: "custom HOMEBREW_CACHE directory that may hold more than Homebrew downloads",
        tier: Tier::Review,
        locate: Locate::EnvUnlessHome("HOMEBREW_CACHE", HOMEBREW_CACHE),
        clean: Clean::Advice(
            "run `brew cleanup --prune=all --dry-run` to preview what Homebrew would remove, including old package versions outside this directory",
        ),
        cost: "Homebrew can download packages again. It cannot restore unrelated files",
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

/// `user-cache`. Holds the environment it resolves cache locations from.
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

    /// An absolute path from `$name`; relative or empty values are ignored.
    fn var(&self, name: &str) -> Option<PathBuf> {
        let v = self.env.get(name)?;
        let p = Path::new(v);
        p.is_absolute().then(|| p.to_path_buf())
    }

    fn first_var(&self, names: &[&str]) -> Option<PathBuf> {
        names.iter().find_map(|n| self.var(n))
    }

    fn xdg_cache(&self, home: &Path) -> PathBuf {
        self.var("XDG_CACHE_HOME")
            .unwrap_or_else(|| home.join(".cache"))
    }

    /// macOS native location for a cache whose XDG default is also checked,
    /// when no explicit environment override is set.
    #[cfg(target_os = "macos")]
    fn mac_alt(&self, how: &Locate, home: &Path) -> Option<PathBuf> {
        let rel = match how {
            Locate::XdgCache(vars, rel) => {
                if vars.iter().any(|v| self.var(v).is_some()) {
                    return None;
                }
                match *rel {
                    "pip" => "Library/Caches/pip",
                    "yarn" => "Library/Caches/Yarn",
                    "go-build" => "Library/Caches/go-build",
                    "ms-playwright" => "Library/Caches/ms-playwright",
                    _ => return None,
                }
            }
            Locate::XdgData("pnpm/store") => "Library/pnpm/store",
            _ => return None,
        };
        Some(home.join(rel))
    }

    /// `None` when the tool does not use that location.
    fn locate(&self, how: &Locate, home: &Path) -> Option<PathBuf> {
        Some(match how {
            Locate::XdgCache(vars, rel) => self
                .first_var(vars)
                .unwrap_or_else(|| self.xdg_cache(home).join(rel)),
            Locate::XdgData(rel) => self
                .var("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share"))
                .join(rel),
            Locate::Home(rel) => home.join(rel),
            Locate::HomeUnless(var, rel) => {
                let dir = home.join(rel);
                return self.var(var).is_none_or(|p| p == dir).then_some(dir);
            }
            Locate::EnvUnlessHome(var, rel) => {
                return self.var(var).filter(|p| *p != home.join(rel));
            }
            Locate::HomeUnlessJoin(var, suffix, rel) => {
                let dir = home.join(rel);
                return self
                    .var(var)
                    .is_none_or(|p| p.join(suffix) == dir)
                    .then_some(dir);
            }
            Locate::EnvJoinUnlessHome(var, suffix, rel) => {
                return self
                    .var(var)
                    .map(|p| p.join(suffix))
                    .filter(|p| *p != home.join(rel));
            }
            Locate::Npm(rel) => self
                .first_var(&["npm_config_cache", "NPM_CONFIG_CACHE"])
                .unwrap_or_else(|| home.join(".npm"))
                .join(rel),
            Locate::GoModCache => match self.var("GOMODCACHE") {
                Some(p) => p,
                None => {
                    let gopath = self
                        .env
                        .get("GOPATH")
                        .and_then(|v| std::env::split_paths(v).next())
                        .filter(|p| p.is_absolute())
                        .unwrap_or_else(|| home.join("go"));
                    gopath.join("pkg/mod")
                }
            },
            Locate::Cargo(rel) => self
                .var("CARGO_HOME")
                .unwrap_or_else(|| home.join(".cargo"))
                .join(rel),
            Locate::HuggingFace(vars, rel) => {
                let hf_home = self
                    .var("HF_HOME")
                    .unwrap_or_else(|| self.xdg_cache(home).join("huggingface"));
                self.first_var(vars)
                    .filter(|p| !hf_home.starts_with(p))
                    .unwrap_or_else(|| hf_home.join(rel))
            }
        })
    }
}

/// A cache directory must be a real subdirectory: never `/`, never `$HOME`
/// or one of its ancestors, whatever an environment variable says.
pub(super) fn plausible(dir: &Path, home: &Path) -> bool {
    dir.components().count() >= 3 && !home.starts_with(dir)
}

fn action(cache: &Cache, dir: &Path, ctx: &DetectContext) -> Action {
    let dir_s = dir.to_string_lossy().into_owned();
    let argv: Option<Vec<String>> = match &cache.clean {
        Clean::None => None,
        Clean::Advice(text) => {
            return Action {
                kind: ActionKind::Advice,
                text: (*text).into(),
                argv: None,
            };
        }
        Clean::Args(tool, args) => ctx.tool_command(tool).map(|t| {
            std::iter::once(t)
                .chain(args.iter().map(|a| {
                    if *a == "{}" {
                        dir_s.clone()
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
    };
    match argv {
        Some(argv) => super::command_action(argv),
        None => {
            let why = match &cache.clean {
                Clean::None | Clean::Advice(_) => String::new(),
                Clean::Args(t, _) | Clean::Env(_, t, _) => format!(" ({t} not found)"),
                Clean::NpmParent => " (npm not found)".into(),
            };
            Action {
                kind: ActionKind::RemovePath,
                text: format!("remove {}{why}", shell_quote(&dir_s)),
                argv: None,
            }
        }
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
        // An override can overlap a default or another override in either
        // direction. Protect advice-only paths before applying size limits
        // or deduplicating, regardless of the order of the cache table.
        let caches = MACOS_CACHES.iter().chain(CACHES);
        let mut protected: Vec<_> = caches
            .clone()
            .filter(|c| matches!(c.clean, Clean::Advice(_)))
            .filter_map(|c| self.locate(&c.locate, home))
            .filter(|dir| plausible(dir, home))
            .collect();
        for gradle in [Some(home.join(".gradle")), self.var("GRADLE_USER_HOME")]
            .into_iter()
            .flatten()
        {
            protected.extend([gradle.join("gradle.properties"), gradle.join("init.d")]);
        }
        for cache in caches {
            let primary = self.locate(&cache.locate, home);
            #[cfg(target_os = "macos")]
            let alt = self.mac_alt(&cache.locate, home);
            #[cfg(not(target_os = "macos"))]
            let alt: Option<PathBuf> = None;
            for dir in primary.into_iter().chain(alt) {
                if !plausible(&dir, home)
                    || seen.contains(&dir)
                    || (!matches!(cache.clean, Clean::Advice(_))
                        && protected
                            .iter()
                            .any(|p| dir.starts_with(p) || p.starts_with(&dir)))
                {
                    continue;
                }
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
                if n.shared > 0 {
                    reason.push_str(&format!(
                        "; {} more is hardlinked elsewhere, e.g. into virtualenvs, and is not freed",
                        human(n.shared)
                    ));
                }
                reason.push_str(&format!(
                    "); last written {} ago",
                    age(ctx.now, n.newest_mtime)
                ));
                if recent {
                    reason.push_str(&format!(
                        "; written in the last {RECENT_HOURS} hours, so not offered yet"
                    ));
                    guards.push(GuardResult {
                        name: "recent-write".into(),
                        status: GuardStatus::Block,
                        detail: format!(
                            "last written {} ago (gate: {RECENT_HOURS} hours); a running tool may be using it",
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
                    tier: if recent { Tier::Blocked } else { cache.tier },
                    reason,
                    guards,
                    action: action(cache, &dir, ctx),
                    recovery: Recovery {
                        cost: cache.cost.into(),
                        how: cache.how.map(String::from),
                    },
                    path,
                };
                out.push(Candidate::new(dir, finding));
            }
        }
        Ok(out)
    }
}
