#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
swift build --package-path "$root"
bin_dir="$(swift build --package-path "$root" --show-bin-path)"
if [[ $# -gt 0 ]]; then
  exec "$bin_dir/bundledelta" "$@"
fi
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
"$root/scripts/make-demo.sh" "$scratch/demo"
"$bin_dir/bundledelta" "$scratch/demo/baseline/VoiceNote.app" "$scratch/demo/candidate/VoiceNote.app"
