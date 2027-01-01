//! Also used by the CLI and TUI suites, through `#[path]`.

use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Whether the filesystem holding `dir` accepts names that are not valid
/// UTF-8 (APFS refuses them with EILSEQ).
pub fn supports_non_utf8(dir: &Path) -> bool {
    let probe = dir.join(OsStr::from_bytes(b"\xff"));
    match fs::File::create(&probe) {
        Ok(f) => {
            drop(f);
            fs::remove_file(&probe).unwrap();
            true
        }
        Err(e)
            if e.kind() == ErrorKind::InvalidInput
                || e.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) =>
        {
            eprintln!("skipped: the filesystem refuses names that are not valid UTF-8: {e}");
            false
        }
        Err(e) => panic!("could not probe non-UTF-8 names in {}: {e}", dir.display()),
    }
}
