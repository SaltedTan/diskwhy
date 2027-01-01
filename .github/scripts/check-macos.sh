#!/usr/bin/env bash
set -euo pipefail

bin="target/$TARGET/release/dwhy"
mcp_bin="target/$TARGET/release/dwhy-mcp"
for binary in "$bin" "$mcp_bin"; do
  # The target directory itself can contain the expected architecture.
  info=$(file -b "$binary")
  echo "$binary: $info"
  if ! grep -Eq "^Mach-O 64-bit executable ${FILE_ARCH}([[:space:]]|$)" <<< "$info"; then
    echo "Expected a Mach-O executable for $FILE_ARCH" >&2
    exit 1
  fi

  # Capture the exit status before parsing. A process substitution would
  # hide a failed otool invocation from errexit and pipefail.
  links=$(otool -L "$binary")
  if [[ "$links" != "$binary:"$'\n'* ]]; then
    echo "Missing otool header or dependencies for $binary" >&2
    exit 1
  fi
  while read -r line; do
    lib=${line% (compatibility version *}
    case "$lib" in
      */../*|*/..) ;;
      /usr/lib/*|/System/Library/*) continue ;;
    esac
    echo "Unexpected linked library in $binary: $line" >&2
    exit 1
  done <<< "${links#*$'\n'}"
done

if [[ "${RUN_BINARIES:-false}" == true ]]; then
  export DOCKER_HOST=unix:///nonexistent
  "$bin" --version
  "$bin" doctor
  "$bin" scan . --json -q --detectors cargo-target > /dev/null
  "$mcp_bin" --version
  "$mcp_bin" --help > /dev/null
fi
