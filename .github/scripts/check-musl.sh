#!/usr/bin/env bash
set -euo pipefail

bin="target/$TARGET/release/dwhy"
mcp_bin="target/$TARGET/release/dwhy-mcp"
for binary in "$bin" "$mcp_bin"; do
  info=$(file "$binary")
  echo "$info"
  grep -Fq "$FILE_ARCH" <<< "$info"
  # aarch64-musl is statically linked and x86_64-musl uses static PIE.
  grep -Eq 'static(-pie)? linked|statically linked' <<< "$info"
done

run=()
if [[ "$QEMU" == true ]]; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends qemu-user
  run=(qemu-aarch64)
fi
export DOCKER_HOST=unix:///nonexistent
"${run[@]}" "$bin" --version
"${run[@]}" "$bin" doctor
"${run[@]}" "$bin" scan . --json -q --detectors cargo-target > /dev/null
"${run[@]}" "$mcp_bin" --version
"${run[@]}" "$mcp_bin" --help > /dev/null
