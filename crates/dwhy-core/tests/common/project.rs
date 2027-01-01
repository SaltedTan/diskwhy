use std::path::Path;

use dwhy_core::mounts::MountTable;
use dwhy_core::scan::{self, Progress, ScanOptions};
use dwhy_core::tree::ScanTree;

use super::now;

/// `YYYY-MM-DDThh:mm:ss` for `days` days ago, in UTC.
pub fn trash_date(days: u64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(now() - (days * 86_400) as i64).unwrap();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// A scan of `outer` and `outer/child` as two roots, as when `child` is
/// another filesystem in a one-filesystem scan: the mount table names
/// `child` as a mount point, so the outer walk does not enter it.
pub fn tree_with_mounted_child(outer: &Path) -> ScanTree {
    let child = outer.join("child");
    let mounts = MountTable {
        mounts: vec![dwhy_core::mounts::Mount {
            id: 1,
            parent: 0,
            major: 0,
            minor: 0,
            root: "/".into(),
            mount_point: child.clone(),
            fstype: "ext4".into(),
            source: "/dev/fixture".into(),
            ignore_ownership: false,
        }],
        ..MountTable::default()
    };
    let opts = ScanOptions {
        min_dir_bytes: 0,
        threads: 2,
        ..ScanOptions::default()
    };
    let result = scan::scan(
        &[outer.to_path_buf(), child.clone()],
        &opts,
        &mounts,
        &Progress::default(),
    )
    .unwrap();
    assert_eq!(result.skipped_mounts.len(), 1, "the outer walk skips child");
    let tree = result.tree;
    assert_eq!(tree.roots().len(), 2);
    let child_node = tree.find(&child).unwrap();
    assert_eq!(tree.parent(child_node), None, "child is its own root");
    tree
}
