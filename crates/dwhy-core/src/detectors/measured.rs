//! What `ios-simulator` and `vm-disk` share: sizing a directory or a single
//! file the walk holds, a `review` finding on it, and showing untrusted names.

use std::path::{Path, PathBuf};

use rustix::fs::AtFlags;

use super::dir::{DIR_FLAGS, is_regular};
use crate::detect::{Candidate, finding_id, rfc3339};
use crate::fsutil::{is_dataless, never_materialize, stat_dev};
use crate::report::{Action, ActionKind, FileIdentity, Finding, Recovery, Tier};
use crate::scan::{mtime, nlink};
use crate::tree::{NodeId, ScanTree};

/// A directory or file the walk holds, with what removing it would free.
pub(super) struct Measured {
    pub path: PathBuf,
    pub bytes: u64,
    /// Bytes that links elsewhere keep allocated.
    pub shared: u64,
    pub modified: i64,
    /// For a file: the walk has nodes for directories only.
    identity: Option<FileIdentity>,
}

/// The directory at `id`, when it would free at least `min` bytes.
pub(super) fn directory(tree: &ScanTree, id: NodeId, min: u64) -> Option<Measured> {
    let n = tree.node(id);
    (n.is_dir && n.freeable() >= min).then(|| Measured {
        path: tree.path(id),
        bytes: n.freeable(),
        shared: n.shared,
        modified: n.newest_mtime,
        identity: None,
    })
}

/// The file at `path`, when it has at least `min` bytes allocated: a regular
/// file with one link and its contents on this disk, not reached through a
/// symlink, on the filesystem of its directory, which must be the one the
/// walk measured.
pub(super) fn file(tree: &ScanTree, path: &Path, min: u64) -> Option<Measured> {
    let dir = tree.find(path.parent()?)?;
    let n = tree.node(dir);
    if !n.is_dir {
        return None;
    }
    never_materialize();
    let dir_path = tree.path(dir);
    let fd = crate::mounts::open_nofollow(&dir_path, DIR_FLAGS).ok()?;
    let dst = rustix::fs::fstat(&fd).ok()?;
    if is_dataless(&dst) || (stat_dev(&dst), dst.st_ino) != (n.dev, n.ino) {
        return None;
    }
    let name = path.file_name()?;
    let st = rustix::fs::statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let bytes = st.st_blocks.max(0) as u64 * 512;
    (is_regular(&st)
        && stat_dev(&st) == n.dev
        && nlink(&st) == 1
        && !is_dataless(&st)
        && bytes >= min)
        .then(|| Measured {
            path: dir_path.join(name),
            bytes,
            shared: 0,
            modified: mtime(&st),
            identity: Some(FileIdentity {
                dev: stat_dev(&st),
                ino: st.st_ino,
                mtime: mtime(&st),
            }),
        })
}

impl Measured {
    /// A `review` finding on it. `cost` says what removing it loses.
    pub(super) fn review(
        self,
        detector: &str,
        mut reason: String,
        action: Action,
        cost: String,
    ) -> Candidate {
        super::note_hardlinks(&mut reason, self.shared);
        let path = self.path.to_string_lossy().into_owned();
        let finding = Finding {
            snap_type: None,
            file_identity: self.identity,
            id: finding_id(detector, &path),
            detector: detector.into(),
            probe: None,
            evidence: None,
            bytes: self.bytes,
            nested_bytes: None,
            last_modified: Some(rfc3339(self.modified)),
            growth: None,
            tier: Tier::Review,
            reason,
            guards: Vec::new(),
            action,
            recovery: Recovery { cost, how: None },
            path,
        };
        Candidate::new(self.path, finding)
    }
}

pub(super) fn advice(text: String) -> Action {
    Action {
        kind: ActionKind::Advice,
        text,
        argv: None,
    }
}

/// `s` for showing in a reason: without control, zero-width and
/// text-direction characters, at most 64 characters, `fallback` when nothing
/// is left.
pub(super) fn plain_text(s: &str, fallback: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    };
    let shown: String = s.chars().filter(|c| !hidden(*c)).take(64).collect();
    match shown.trim() {
        "" => fallback.into(),
        t => t.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_shown_hold_no_hidden_characters() {
        assert_eq!(plain_text("iPad Pro (M4)", "?"), "iPad Pro (M4)");
        assert_eq!(plain_text("a\u{1b}[31m\nb\u{202e}c", "?"), "a[31mbc");
        assert_eq!(plain_text(" \n\u{200b}", "unnamed"), "unnamed");
        assert_eq!(plain_text(&"é".repeat(100), "?").chars().count(), 64);
    }
}
