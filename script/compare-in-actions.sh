#!/bin/bash
set -euo pipefail

if [[ "$(uname -s)" != Darwin ]]; then
  echo "BundleDelta needs a macOS runner." >&2
  exit 2
fi
if [[ "$FAIL_ON_CHANGE" != true && "$FAIL_ON_CHANGE" != false ]]; then
  echo "fail-on-change must be true or false." >&2
  exit 2
fi

# A unique build directory also works when the action is called more than once.
build_dir="$(mktemp -d "${RUNNER_TEMP:?}/bundledelta.XXXXXX")"
trap 'rm -rf "$build_dir"' EXIT
swift build --package-path "$GITHUB_ACTION_PATH" --scratch-path "$build_dir" -c release
bin_dir="$(swift build --package-path "$GITHUB_ACTION_PATH" --scratch-path "$build_dir" -c release --show-bin-path)"
if [[ "$FAIL_ON_CHANGE" == true ]]; then
  "$bin_dir/bundledelta" --fail-on-change -- "$BASELINE_APP" "$CANDIDATE_APP"
else
  "$bin_dir/bundledelta" -- "$BASELINE_APP" "$CANDIDATE_APP"
fi
