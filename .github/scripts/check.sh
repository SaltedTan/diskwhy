#!/usr/bin/env bash
set -euo pipefail

echo 'Checking formatting'
cargo fmt --all --check
echo 'Running Clippy'
cargo clippy --locked --all-targets --all-features -- -D warnings
echo 'Running tests'
# The unprivileged runner exercises unreadable-directory tests.
cargo test --locked --all-features
echo 'Checking crate packaging metadata'
# Resolve unpublished workspace crates without patching .cargo/config.toml.
cargo package --workspace --no-verify --locked \
  --config 'patch.crates-io.dwhy-core.path="crates/dwhy-core"' \
  --config 'patch.crates-io.dwhy-tui.path="crates/dwhy-tui"'
