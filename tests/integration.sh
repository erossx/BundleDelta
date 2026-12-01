#!/bin/bash
# macOS end-to-end tests using actual Mach-O files and ad-hoc signatures.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s PATH_TO_BUNDLEDELTA\n' "$0" >&2
  exit 2
fi
binary=$1
[[ -x "$binary" ]] || { printf 'CLI is not executable: %s\n' "$binary" >&2; exit 2; }
binary=$(cd "$(dirname "$binary")" && pwd -P)/$(basename "$binary")
root=$(cd "$(dirname "$0")/.." && pwd -P)
command -v python3 >/dev/null || { printf 'Tests require python3.\n' >&2; exit 2; }
scratch=$(mktemp -d "${TMPDIR:-/tmp}/bundledelta-integration.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

expect_status() {
  local expected=$1
  shift
  local actual=0
  "$@" > "$scratch/stdout" 2> "$scratch/stderr" || actual=$?
  if [[ "$actual" != "$expected" ]]; then
    printf 'FAIL: expected exit %s, got %s: ' "$expected" "$actual" >&2
    printf '%q ' "$@" >&2
    printf '\n' >&2
    cat "$scratch/stdout" "$scratch/stderr" >&2
    exit 1
  fi
}

"$root/scripts/make-demo.sh" "$scratch/demo fixtures" > "$scratch/fixture.log" 2>&1 || {
  cat "$scratch/fixture.log" >&2
  exit 1
}
baseline="$scratch/demo fixtures/baseline/VoiceNote.app"
candidate="$scratch/demo fixtures/candidate/VoiceNote.app"

# A second invocation must refuse to overwrite the existing fixture tree.
expect_status 2 "$root/scripts/make-demo.sh" "$scratch/demo fixtures"
codesign --verify --strict "$baseline"
codesign --verify --strict "$candidate"

mkdir "$scratch/identical"
ditto "$baseline" "$scratch/identical/VoiceNote.app"
identical="$scratch/identical/VoiceNote.app"
expect_status 0 "$binary" --json "$baseline" "$identical"
python3 - "$scratch/stdout" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report['schemaVersion'] == 1, report
assert report['changes'] == [], report
PY
expect_status 0 "$binary" --fail-on-change "$baseline" "$identical"
expect_status 0 "$binary" "$baseline" "$candidate"
[[ -s "$scratch/stdout" ]] || { printf 'FAIL: text report is empty\n' >&2; exit 1; }
expect_status 1 "$binary" --json --fail-on-change "$baseline" "$candidate"
python3 - "$scratch/stdout" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report['schemaVersion'] == 1, report
changes = report['changes']
assert len(changes) == 2, report
for change in changes:
    assert isinstance(change['path'], str), change
    assert isinstance(change['field'], str), change
    assert change['kind'] in ('added', 'removed', 'changed'), change
    for key in ('before', 'after'):
        assert key not in change or isinstance(change[key], str), change
mic = [c for c in changes if c['field'] == 'entitlement.com.apple.security.device.audio-input']
assert len(mic) == 1 and mic[0]['kind'] == 'removed', mic
assert 'before' in mic[0] and 'after' not in mic[0], mic
helper = [c for c in changes if c['path'] == 'Contents/Helpers/Transcriber'
          and c['field'] == 'signature.identifier']
assert len(helper) == 1 and helper[0]['kind'] == 'changed', helper
assert helper[0]['before'] == 'org.bundledelta.demo.transcriber', helper
assert helper[0]['after'] == 'org.bundledelta.demo.transcriber-v2', helper
PY
cp "$scratch/stdout" "$scratch/expected-report.json"
expect_status 0 "$binary" --json "$baseline" "$candidate"
# Repeating the same inspection must preserve byte-for-byte JSON, including
# stable ordering; --fail-on-change changes the status, not the report.
cmp "$scratch/expected-report.json" "$scratch/stdout"

# Usage text is independent from entitlements. Re-sign after editing the plist
# so each report contains only the intended privacy description change.
for kind in changed removed; do
  mkdir "$scratch/privacy-$kind"
  privacy_app="$scratch/privacy-$kind/VoiceNote.app"
  ditto "$baseline" "$privacy_app"
  python3 - "$privacy_app/Contents/Info.plist" "$kind" <<'PY'
import plistlib, sys
path, kind = sys.argv[1:]
with open(path, 'rb') as source:
    info = plistlib.load(source)
if kind == 'changed':
    info['NSMicrophoneUsageDescription'] = 'Record a voice note when you choose Record.'
else:
    del info['NSMicrophoneUsageDescription']
with open(path, 'wb') as target:
    plistlib.dump(info, target)
PY
  codesign --force --sign - --timestamp=none --preserve-metadata=identifier,entitlements "$privacy_app" 2> "$scratch/resign.log"
  codesign --verify --strict "$privacy_app"
  expect_status 1 "$binary" --json --fail-on-change "$baseline" "$privacy_app"
  python3 - "$scratch/stdout" "$kind" <<'PY'
import json, sys
changes = json.load(open(sys.argv[1]))['changes']
assert len(changes) == 1, changes
change = changes[0]
assert change['path'] == '.', change
assert change['field'] == 'privacy.NSMicrophoneUsageDescription', change
assert change['kind'] == sys.argv[2], change
assert change['before'] == 'Demo fixture for comparing microphone entitlements.', change
if sys.argv[2] == 'changed':
    assert change['after'] == 'Record a voice note when you choose Record.', change
else:
    assert 'after' not in change, change
PY
done

# Only the Korean translation changes; the main plist remains byte-identical.
for version in baseline candidate; do
  mkdir "$scratch/localized-$version"
  localized_app="$scratch/localized-$version/VoiceNote.app"
  ditto "$baseline" "$localized_app"
  mkdir -p "$localized_app/Contents/Resources/ko.lproj"
  python3 - "$localized_app/Contents/Resources/ko.lproj/InfoPlist.strings" "$version" <<'PY'
import plistlib, sys
text = '음성 메모를 녹음합니다.' if sys.argv[2] == 'baseline' else '녹음 버튼을 누르면 음성 메모를 녹음합니다.'
with open(sys.argv[1], 'wb') as target:
    plistlib.dump({'NSMicrophoneUsageDescription': text}, target, fmt=plistlib.FMT_BINARY)
PY
  codesign --force --sign - --timestamp=none --preserve-metadata=identifier,entitlements "$localized_app" 2> "$scratch/resign.log"
  codesign --verify --strict "$localized_app"
done
cmp "$scratch/localized-baseline/VoiceNote.app/Contents/Info.plist" "$scratch/localized-candidate/VoiceNote.app/Contents/Info.plist"
expect_status 1 "$binary" --json --fail-on-change "$scratch/localized-baseline/VoiceNote.app" "$scratch/localized-candidate/VoiceNote.app"
python3 - "$scratch/stdout" <<'PY'
import json, sys
changes = json.load(open(sys.argv[1]))['changes']
assert changes == [{'path': '.', 'field': 'privacy.localized.ko.NSMicrophoneUsageDescription',
                    'kind': 'changed', 'before': '음성 메모를 녹음합니다.',
                    'after': '녹음 버튼을 누르면 음성 메모를 녹음합니다.'}], changes
PY

# Preserve the host slice byte-for-byte while removing an entitlement only
# from the other architecture. Native-only signature inspection would miss it.
host_arch=$(uname -m)
case "$host_arch" in
  arm64) other_arch=x86_64 ;;
  x86_64) other_arch=arm64 ;;
  *) printf 'Unsupported test host architecture: %s\n' "$host_arch" >&2; exit 1 ;;
esac
mkdir "$scratch/universal-build"
printf 'int main(void) { return 0; }\n' > "$scratch/universal-build/main.c"
for arch in "$host_arch" "$other_arch"; do
  xcrun clang -arch "$arch" -mmacosx-version-min=11.0 -Os "$scratch/universal-build/main.c" -o "$scratch/universal-build/$arch"
done
python3 - "$scratch/universal-build" <<'PY'
import pathlib, plistlib, sys
root = pathlib.Path(sys.argv[1])
for name, entitlements in [('empty', {}), ('mic', {'com.apple.security.device.audio-input': True})]:
    with (root / (name + '.plist')).open('wb') as target:
        plistlib.dump(entitlements, target)
PY
codesign --force --sign - --timestamp=none --identifier org.bundledelta.demo.universal \
  --entitlements "$scratch/universal-build/empty.plist" "$scratch/universal-build/$host_arch" 2> "$scratch/resign.log"
for version in baseline candidate; do
  mkdir "$scratch/universal-$version"
  universal_app="$scratch/universal-$version/VoiceNote.app"
  ditto "$baseline" "$universal_app"
  cp "$scratch/universal-build/$other_arch" "$scratch/universal-build/other-$version"
  entitlement_file=empty
  [[ "$version" != baseline ]] || entitlement_file=mic
  codesign --force --sign - --timestamp=none --identifier org.bundledelta.demo.universal \
    --entitlements "$scratch/universal-build/$entitlement_file.plist" "$scratch/universal-build/other-$version" 2> "$scratch/resign.log"
  xcrun lipo -create "$scratch/universal-build/$host_arch" "$scratch/universal-build/other-$version" \
    -output "$universal_app/Contents/Helpers/Transcriber"
  codesign --verify --strict --all-architectures "$universal_app/Contents/Helpers/Transcriber"
  codesign --force --sign - --timestamp=none --preserve-metadata=identifier,entitlements "$universal_app" 2> "$scratch/resign.log"
  codesign --verify --strict --deep --all-architectures "$universal_app"
  xcrun lipo "$universal_app/Contents/Helpers/Transcriber" -thin "$host_arch" -output "$scratch/universal-build/host-$version"
done
cmp "$scratch/universal-build/host-baseline" "$scratch/universal-build/host-candidate"
expect_status 1 "$binary" --json --fail-on-change "$scratch/universal-baseline/VoiceNote.app" "$scratch/universal-candidate/VoiceNote.app"
python3 - "$scratch/stdout" "$other_arch" <<'PY'
import json, sys
changes = json.load(open(sys.argv[1]))['changes']
assert changes == [{'path': 'Contents/Helpers/Transcriber',
                    'field': f'slice.{sys.argv[2]}.entitlement.com.apple.security.device.audio-input',
                    'kind': 'removed', 'before': 'true'}], changes
PY

# Removing a helper and signing the enclosing app again isolates inventory
# changes from a broken resource seal. Swapping arguments checks additions.
mkdir "$scratch/removed"
ditto "$baseline" "$scratch/removed/VoiceNote.app"
removed="$scratch/removed/VoiceNote.app"
rm -- "$removed/Contents/Helpers/Transcriber"
codesign --force --sign - --timestamp=none --preserve-metadata=identifier,entitlements "$removed" 2> "$scratch/resign.log"
codesign --verify --strict "$removed"
for kind in removed added; do
  if [[ "$kind" == removed ]]; then
    expect_status 1 "$binary" --json --fail-on-change "$baseline" "$removed"
  else
    expect_status 1 "$binary" --json --fail-on-change "$removed" "$baseline"
  fi
  python3 - "$scratch/stdout" "$kind" <<'PY'
import json, sys
changes = json.load(open(sys.argv[1]))['changes']
assert any(c['path'] == 'Contents/Helpers/Transcriber'
           and c['field'] == 'component' and c['kind'] == sys.argv[2]
           for c in changes), changes
PY
done

# Known signature failures are reportable state changes, not unreadable-input
# errors. Info.plist whitespace preserves plist values but breaks its seal.
for state in unsigned invalid; do
  mkdir "$scratch/$state"
  altered="$scratch/$state/VoiceNote.app"
  ditto "$baseline" "$altered"
  if [[ "$state" == unsigned ]]; then
    codesign --remove-signature "$altered"
  else
    printf '\n' >> "$altered/Contents/Info.plist"
  fi
  expect_status 1 "$binary" --json --fail-on-change "$baseline" "$altered"
  python3 - "$scratch/stdout" "$state" <<'PY'
import json, sys
changes = json.load(open(sys.argv[1]))['changes']
assert any(c['field'] == 'signature.state' and c['kind'] == 'changed'
           and c.get('before') == 'ad-hoc' and c.get('after') == sys.argv[2]
           for c in changes), changes
PY
done

expect_status 2 "$binary"
expect_status 2 "$binary" --unknown-option "$baseline" "$candidate"
expect_status 2 "$binary" "$scratch/missing.app" "$candidate"
printf 'not an application\n' > "$scratch/plain-file.app"
expect_status 2 "$binary" "$scratch/plain-file.app" "$candidate"
mkdir "$scratch/empty.app"
expect_status 2 "$binary" "$scratch/empty.app" "$candidate"
printf 'PASS: signed fixtures, unchanged and changed reports, privacy/localization, non-host universal slice, nested identity, component inventory, unsigned/tampered code, deterministic JSON, exit codes, invalid inputs.\n'
