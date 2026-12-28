use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use dwhy_core::detect::DetectContext;
use dwhy_core::report::ToolStatus;

pub fn ctx() -> DetectContext {
    DetectContext {
        tools: vec![ToolStatus {
            name: "git".into(),
            path: Some("/usr/bin/git".into()),
            off_path: None,
            enables: vec![],
        }],
        ..super::ctx()
    }
}

pub fn command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "commit.gpgsign=false",
        "-c",
        "init.defaultBranch=main",
    ])
    .current_dir(dir)
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_AUTHOR_NAME", "t")
    .env("GIT_AUTHOR_EMAIL", "t@example.com")
    .env("GIT_COMMITTER_NAME", "t")
    .env("GIT_COMMITTER_EMAIL", "t@example.com")
    .env_remove("GIT_DIR")
    .env_remove("GIT_WORK_TREE")
    .env_remove("GIT_INDEX_FILE");
    cmd
}

pub fn isolated_command(dir: &Path) -> Command {
    let mut cmd = command(dir);
    cmd.env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    cmd
}

/// Runs git in `dir` with no user or system config, ignoring any repository
/// the caller's environment points at.
pub fn git<S: AsRef<OsStr> + std::fmt::Debug>(dir: &Path, args: &[S]) {
    let st = isolated_command(dir).args(args).status().unwrap();
    assert!(st.success(), "git {args:?}");
}
