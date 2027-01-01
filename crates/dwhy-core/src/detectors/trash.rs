//! `trash`: desktop trash directories (the freedesktop.org Trash spec).
//!
//! Looks at the user's trash directories that are inside the scan:
//!
//! - the home trash, `$XDG_DATA_HOME/Trash` (default `~/.local/share/Trash`)
//! - at the root of each mount, `.Trash-<uid>`, and `.Trash/<uid>` when
//!   `.Trash` is a real directory with the sticky bit set (the spec says to
//!   ignore it otherwise)
//! - on macOS, also `~/.Trash` and `<mount>/.Trashes/<uid>` on non-virtual
//!   mounts other than `/` and `/System/Volumes/Data`. macOS does not record
//!   there when something was trashed (a folder named `info` is just a
//!   trashed folder), so the newest modification in it, the Trash folder's
//!   own included, stands in for that. They carry Finder's `deny delete`
//!   ACL, so the finding is advice to empty the Trash in Finder.
//!
//! Each trash directory is one finding. The action removes the whole
//! directory, so `files/` and `info/` go together; the spec has file
//! managers create it again when something is next trashed. The age comes
//! from the `DeletionDate` of each `info/*.trashinfo` (read as UTC, since
//! the spec stores local time without a zone; an error of hours does not
//! matter for a gate of days), falling back to the `.trashinfo` file's own
//! mtime when the date is missing or unreadable. When anything was trashed
//! within [`TRASH_RECENT_DAYS`] days, the finding is `blocked` with a
//! `recent-delete` guard: it may still be wanted back. Otherwise it is
//! `review`, since someone may still want something back. Only the
//! scanning user's own trash directories are looked at.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::detect::{Candidate, DetectContext, Detector, age, finding_id, rfc3339, shell_quote};
use crate::mounts::MountTable;
use crate::report::{Action, ActionKind, Finding, GuardResult, GuardStatus, Recovery, Tier};
use crate::tree::ScanTree;
use crate::units::human;

use super::read_head;

/// Anything trashed more recently than this blocks the trash's finding.
pub const TRASH_RECENT_DAYS: i64 = 7;

/// Trash directories smaller than this are not worth a finding.
const MIN_BYTES: u64 = 1 << 20;

/// Largest `.trashinfo` read.
const MAX_INFO: usize = 16 << 10;

/// `trash`. Holds the environment and, for tests, the mount roots.
pub struct Trash {
    xdg_data_home: Option<PathBuf>,
    mount_roots: Option<Vec<PathBuf>>,
}

impl Trash {
    /// Reads the process environment; mount roots come from
    /// `/proc/self/mountinfo` when the detector runs.
    pub fn from_system() -> Trash {
        Trash::with_env(std::env::vars_os())
    }

    /// Uses the given variables instead of the process environment.
    pub fn with_env<I, K, V>(vars: I) -> Trash
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        let xdg_data_home = vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .find(|(k, _)| k == "XDG_DATA_HOME")
            .map(|(_, v)| PathBuf::from(v))
            .filter(|p| p.is_absolute());
        Trash {
            xdg_data_home,
            mount_roots: None,
        }
    }

    /// Uses these directories as the mount roots instead of the mount table.
    pub fn with_mount_roots(mut self, roots: Vec<PathBuf>) -> Trash {
        self.mount_roots = Some(roots);
        self
    }

    /// Every trash directory of user `uid`, whether or not it exists, with
    /// whether it is a macOS native Trash folder. Mount roots are only
    /// looked at where the scan went.
    fn candidates(&self, tree: &ScanTree, ctx: &DetectContext) -> BTreeMap<PathBuf, bool> {
        let mut out = BTreeMap::new();
        if let Some(d) = self
            .xdg_data_home
            .clone()
            .or_else(|| ctx.home.as_ref().map(|h| h.join(".local/share")))
        {
            out.insert(d.join("Trash"), false);
        }
        #[cfg(target_os = "macos")]
        if let Some(home) = &ctx.home {
            out.insert(home.join(".Trash"), true);
        }
        let roots = match &self.mount_roots {
            Some(r) => r.clone(),
            None => MountTable::read()
                .map(|t| {
                    t.mounts
                        .into_iter()
                        .filter(|m| !m.is_virtual())
                        .map(|m| m.mount_point)
                        .collect()
                })
                .unwrap_or_default(),
        };
        for root in roots {
            out.insert(root.join(format!(".Trash-{}", ctx.uid)), false);
            let shared = root.join(".Trash");
            if is_dir(tree, &shared)
                && std::fs::symlink_metadata(&shared)
                    .is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o1000 != 0)
            {
                out.insert(shared.join(ctx.uid.to_string()), false);
            }
            #[cfg(target_os = "macos")]
            if root != Path::new("/") && root != Path::new("/System/Volumes/Data") {
                out.entry(root.join(".Trashes").join(ctx.uid.to_string()))
                    .or_insert(true);
            }
        }
        out
    }
}

impl Detector for Trash {
    fn name(&self) -> &'static str {
        "trash"
    }

    fn detect_candidates(
        &self,
        tree: &ScanTree,
        ctx: &DetectContext,
    ) -> Result<Vec<Candidate>, String> {
        let mut out = Vec::new();
        for (dir, native) in self.candidates(tree, ctx) {
            let Some(id) = tree.find(&dir) else {
                continue;
            };
            let n = tree.node(id);
            if !n.is_dir {
                continue;
            }
            let bytes = n.freeable();
            if bytes < MIN_BYTES {
                continue;
            }
            let info = dir.join("info");
            let dates = if !native && is_dir(tree, &info) {
                deletion_dates(&info)
            } else {
                Vec::new()
            };
            let path_s = dir.to_string_lossy().into_owned();

            let mut reason = format!("Trash {} ({}", dir.display(), human(bytes));
            super::note_hardlinks(&mut reason, n.shared);
            reason.push(')');
            let (oldest, newest) = (dates.iter().min(), dates.iter().max());
            let newest = match (oldest, newest) {
                (Some(&o), Some(&nw)) => {
                    reason.push_str(&format!(
                        ": {} item{}, trashed between {} and {} ago",
                        dates.len(),
                        if dates.len() == 1 { "" } else { "s" },
                        age(ctx.now, o),
                        age(ctx.now, nw)
                    ));
                    Some(nw)
                }
                _ if native => {
                    let elapsed = age(ctx.now, n.newest_mtime);
                    let approx = if ctx.now - n.newest_mtime < 3600 {
                        ""
                    } else {
                        "about "
                    };
                    reason.push_str(&format!(
                        ", last changed {approx}{elapsed} ago (estimated from modification times). The scan does not record when files went into the Trash"
                    ));
                    Some(n.newest_mtime)
                }
                _ => {
                    reason.push_str(": no trash records in info/");
                    None
                }
            };

            let mut tier = Tier::Review;
            let mut guards = Vec::new();
            if let Some(nw) = newest
                && ctx.now - nw < TRASH_RECENT_DAYS * 86_400
            {
                tier = Tier::Blocked;
                let (what, last) = if native {
                    ("Trash changed", "last modified")
                } else {
                    ("something was trashed", "last item trashed")
                };
                reason.push_str(&format!(
                    "; {what} in the last {TRASH_RECENT_DAYS} days, so not offered yet"
                ));
                guards.push(GuardResult {
                    name: "recent-delete".into(),
                    status: GuardStatus::Block,
                    detail: format!(
                        "{last} {} ago (gate: {TRASH_RECENT_DAYS} days); it may still be wanted back",
                        age(ctx.now, nw)
                    ),
                });
            }

            let (action, recovery) = if native {
                (
                    Action {
                        kind: ActionKind::Advice,
                        text: format!(
                            "review {} first. Emptying the Trash in Finder clears your Trash on every mounted volume",
                            shell_quote(&path_s)
                        ),
                        argv: None,
                    },
                    Recovery {
                        cost: "emptied files are gone for good. Restore anything you want to keep before emptying the Trash".into(),
                        how: None,
                    },
                )
            } else {
                (
                    Action {
                        kind: ActionKind::RemovePath,
                        text: format!("remove {}", shell_quote(&path_s)),
                        argv: None,
                    },
                    Recovery {
                        cost: "none: emptied items are gone for good; restore anything you want first (`gio trash --list` shows what is there)".into(),
                        how: None,
                    },
                )
            };
            let finding = Finding {
                snap_type: None,
                file_identity: None,
                id: finding_id(self.name(), &path_s),
                detector: self.name().into(),
                probe: None,
                evidence: None,
                bytes,
                nested_bytes: None,
                last_modified: Some(rfc3339(newest.unwrap_or(n.newest_mtime))),
                growth: None,
                tier,
                reason,
                guards,
                action,
                recovery,
                path: path_s,
            };
            out.push(Candidate::new(dir, finding));
        }
        Ok(out)
    }
}

/// Whether `path` is a directory in the scan (a symlink never is).
fn is_dir(tree: &ScanTree, path: &Path) -> bool {
    tree.find(path).is_some_and(|id| tree.node(id).is_dir)
}

/// Deletion times (seconds since the epoch) of the `.trashinfo` records in
/// `info`.
fn deletion_dates(info: &Path) -> Vec<i64> {
    let Ok(rd) = crate::fsutil::read_dir(info) else {
        return Vec::new();
    };
    let format = time::format_description::parse_borrowed::<2>(
        "[year]-[month]-[day]T[hour]:[minute]:[second]",
    )
    .expect("valid freedesktop trash date format");
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "trashinfo") {
            continue;
        }
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.is_file() {
            continue;
        }
        let date = read_head(&p, MAX_INFO + 1)
            .filter(|b| b.len() <= MAX_INFO)
            .and_then(|b| {
                let text = String::from_utf8_lossy(&b);
                let date = text.lines().find_map(|l| l.strip_prefix("DeletionDate="))?;
                if date.len() != "YYYY-MM-DDThh:mm:ss".len() {
                    return None;
                }
                time::PrimitiveDateTime::parse(date, &format).ok()
            })
            .map(|d| d.assume_utc().unix_timestamp());
        out.push(date.unwrap_or(md.mtime()));
    }
    out
}
