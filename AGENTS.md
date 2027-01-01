# AGENTS.md

Working rules for coding agents in this repo. Humans: start at [README.md](README.md).

## What this is

`diskwhy` (binary `dwhy`) answers "why is my disk filling up, and what is safe to remove?" on Linux dev boxes. [docs/DESIGN.md](docs/DESIGN.md) is the spec: decisions, concepts, CLI, JSON contract, safety rules, milestones. Read it before starting a milestone or changing behaviour. Don't change a recorded decision on your own; raise it with the user or in an issue. [docs/COMMERCIAL.md](docs/COMMERCIAL.md) records the licence rationale and commercial notes.

- **Licence:** dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
- **Progress:** MVP milestones M0–M5 (`v0.1.0`), agent ergonomics / MCP (`v0.2.0`), and system detectors and Docker log advice (`v0.3.0`) are complete. Work is tracked as GitHub issues.

## Layout

```
crates/dwhy-core   engine: scan (walker), tree (the ScanTree detectors read: per-dir totals,
                   markers, newest mtime), mounts (mountinfo or getfsstat, statvfs), account (unaccounted + hints),
                   detect (Detector trait, CATALOG shared with doctor, finding IDs, nesting rule),
                   detectors/ (one file per detector), probes/ (one file per probe; run by scan
                   after the detectors: postgres-wal reads the Engine API and runs read-only psql
                   through docker exec), docker (read-only Engine API client:
                   GETs over the unix socket; docker-logs uses it too, and snap-revisions uses its GET for snapd's API), guard (pre-removal checks:
                   processes, git, container mounts, old-kernels' apt removal simulation),
                   plan (selection, fingerprints, expiry), apply (re-detect, tier policy, run
                   ready items, audit log), remove (path removal: no symlinks, one filesystem),
                   gitcmd (how diskwhy runs git), cancel (per-session Cancel token and PID-tracked child runner),
                   doctor, system, units,
                   fsutil (what differs between Linux and macOS below the walker: st_dev as u64, makedev,
                   search-only opens, directory listing, dataless files), macos (macOS only, and the only
                   place for its FFI: getfsstat and firmlinks, libproc, getpwent, per-volume usage),
                   report (diskwhy/v1 serde types: scan, plan, apply report, audit record, snapshot),
                   snapshot (scan --snapshot: build, save gzip JSON under the state dir, list, prune, load),
                   growth (diff: compare snapshots; watch: rates over a short window;
                   deepest-dir attribution; growth on findings)
                   explain (dwhy explain: id vs path, id → path through the snapshots, picking the finding at a path),
                   ops (the commands' orchestration the CLI and MCP server share, behind a Frontend for
                   progress, status and warnings)
crates/dwhy-cli    clap front end, text rendering (human.rs), exit codes; binary `dwhy`
crates/dwhy-mcp    rmcp stdio MCP server (binary `dwhy-mcp`): six tools over dwhy-core::ops returning
                   diskwhy/v1 JSON; apply's ceiling is a launch flag (--max-tier, --read-only), never a
                   tool argument; stdout is only the protocol. The only crate with tokio/rmcp.
crates/dwhy-tui    ratatui + crossterm TUI (`dwhy`, `dwhy tui`): app state machine driven by key events; scan, plan build and apply on worker threads; tree, findings, plan preview and apply; calls dwhy-core directly
```

Don't create empty crates for later milestones; add them when that work starts. Keep `dwhy-cli` free of async runtimes: MCP work belongs in `dwhy-mcp`.

## Commands

cargo is in `~/.cargo/bin`, which non-interactive shells may not have on PATH. Use `~/.cargo/bin/cargo` or prepend it to PATH.

```
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --release --target x86_64-unknown-linux-musl -p dwhy-cli -p dwhy-mcp    # static x86_64 binaries, as in CI
cargo build --locked --release --target aarch64-unknown-linux-musl -p dwhy-cli -p dwhy-mcp   # static aarch64 binaries, as in CI
```

CI (`.github/workflows/ci.yml`) runs these checks, plus crate packaging (`.github/scripts/check.sh`) and static binary checks (`.github/scripts/check-musl.sh`). All of the commands above must pass before you push.

## Safety rules (non-negotiable)

- Scans are read-only. The walker opens directories with `O_NOFOLLOW` and stats entries with `fstatat(AT_SYMLINK_NOFOLLOW)`. Keep it that way: never follow symlinks, and never cross a filesystem boundary unless `--cross-filesystems` asks for it. A scan writes nothing except diskwhy's own state (DESIGN.md). In M0 that means nothing at all; from M3 on, snapshots go under `~/.local/state/diskwhy/`.
- Never delete or modify anything outside temp-dir test fixtures, and never run anything with `sudo`, even to "check" a number. When a figure needs root, report it as unmeasured.
- Removal code (M2+) must follow the DESIGN.md safety rules: tool-native commands or removal limited to the finding's root, guards re-run at apply time, and an audit log.
- Git commands that diskwhy runs must use `--no-optional-locks`.

## JSON contract (`diskwhy/v1`)

`crates/dwhy-core/src/report.rs` is the source of truth. Within v1 you may add optional fields and enum variants. Renaming or removing a field, or changing its meaning or unit, needs `diskwhy/v2`. Sizes are bytes. "Allocated" means `st_blocks * 512`. "Apparent" means `st_size` of non-directories (directories count 0, as in GNU du ≥ 9.2).

Insta snapshots in `crates/*/tests/snapshots/` pin the shape. When a snapshot changes, regenerate it with `INSTA_UPDATE=always cargo test` (`cargo-insta` is not installed). Read the `.snap` diff before committing; an unexpected diff is a contract break, not noise.

## Tests

- Use `tempfile` fixtures and assert behaviour through public APIs or the `dwhy` binary. Never assert on the text of source code.
- TUI tests render with ratatui's TestBackend and pin 80×24 screens with insta; no pty.
- Tests that rely on permissions (mode 000 dirs) skip themselves when running as root. Restore permissions in a `Drop` guard so temp dirs can be cleaned up.
- Docker detector tests use the fixed snapshot in `crates/dwhy-core/tests/data/docker-system-df.json`; never depend on the machine's daemon. CLI tests that check findings pass `--detectors cargo-target` so local Docker state and the machine's own caches can't leak into snapshots. `user-cache` tests build a fake home and pass the environment through `UserCache::with_env`. `snap-revisions` tests take snapd's revision list from `crates/dwhy-core/tests/data/snapd-snaps-all.json` through `SnapRevisions::with_listing`; never from the machine's snapd. `docker-logs` tests build a docker root in a temp dir and answer the Engine API through `DockerLogs::with_responses`; never the machine's daemon. `old-kernels` tests build a system root in a temp dir, pass it and the running release through `OldKernels::with_root`, and fake `dpkg-query` and `apt-get` with scripts (given as off-PATH tools) that answer from files the test writes; never the machine's dpkg or apt.
- For `ios-simulator`, pass recorded JSON and a temporary system root to `IosSimulator::with_responses`. Use a fixture script for tests that invoke `xcrun`. Never run the host's `xcrun` in a test. For `vm-disk`, build a temporary home and pass the environment to `VmDisk::with_env`.
- Mount tests read the real mount table (mounts under `/dev`) and skip when nothing is there. Don't mount anything.
- Directory sizes must be deterministic. A hardlinked inode is attributed to its lexicographically smallest path, and tests rely on that.
- Detectors only read: the `ScanTree`, small files opened with `O_NOFOLLOW`, read-only tool commands, and read-only Docker and snapd API GETs. Every detector gets fixture tests for what it must find and for lookalikes it must ignore. A finding's `id` comes from `detect::finding_id` and must stay stable. Filesystem detectors report `TreeNode::freeable()` as `bytes` (allocated minus bytes kept alive by hardlinks outside the directory), never raw `total.allocated`.

## Checking against du/df

When changing the walker or accounting, compare against the real tools on this machine (as your normal user, no sudo):

```
du -sxB1 /                 # vs scan.totals.allocated of `dwhy scan / --json`
du -sxB1 --apparent-size / # vs scan.totals.apparent
df -B1 --output=used /     # vs fs[0].used; fs[0].unaccounted should equal used minus scanned
```

Expect differences of a few hundred KiB from files changing between runs. A bigger gap is a bug.
On btrfs, `-x` also enters unmounted writable nested subvolumes (skipping snapshot and read-only ones), whereas `du -x` stops at every `st_dev` change, so `dwhy` counts more there.

## Workflow

- Branch off `main`, one topic per branch, and open a PR against `main` in `SaltedTan/diskwhy`.
- Validate changes through no-mistakes (`/no-mistakes` skill, `no-mistakes axi run --intent "…"`), which reviews, tests, lints, pushes, opens the PR and watches CI. Repo settings are in `.no-mistakes.yaml`.
- No AI attribution in commits or PRs: no `Co-Authored-By` trailers, no "Generated with" lines, no session links.
- On pc-ubuntu, wrap any job expected to take over ~10 minutes in `notify run --name <name> -- <command>`.
