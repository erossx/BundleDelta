#!/bin/bash
# Make real, locally signed fixtures. Neither executable is ever launched.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s NEW_DIRECTORY\n' "$0" >&2
  exit 2
fi
if [[ "$(uname -s)" != Darwin ]]; then
  printf 'This demo requires macOS and the Xcode Command Line Tools.\n' >&2
  exit 2
fi
for command in xcrun codesign; do
  command -v "$command" >/dev/null || { printf 'Missing required command: %s\n' "$command" >&2; exit 2; }
done
xcrun --find clang >/dev/null

# Deliberately refuse existing directories, files, and symlinks. Never clobber
# a user's earlier fixtures. The destination's parent must already exist.
destination=$1
if [[ -e "$destination" || -L "$destination" ]]; then
  printf 'Destination already exists; choose a new directory: %s\n' "$destination" >&2
  exit 2
fi
mkdir -- "$destination"
destination=$(cd "$destination" && pwd -P)
build="$destination/.fixture-build"
mkdir "$build"
trap 'rm -rf -- "$build"' EXIT

cat > "$build/main.c" <<'EOF'
int main(void) { return 0; }
EOF
xcrun clang -Os "$build/main.c" -o "$build/VoiceNote"

cat > "$build/baseline-entitlements.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.device.audio-input</key><true/>
</dict></plist>
EOF
cat > "$build/candidate-entitlements.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>
EOF

for version in baseline candidate; do
  app="$destination/$version/VoiceNote.app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers"
  cp "$build/VoiceNote" "$app/Contents/MacOS/VoiceNote"
  cp "$build/VoiceNote" "$app/Contents/Helpers/Transcriber"
  cat > "$app/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>org.bundledelta.demo.voicenote</string>
  <key>CFBundleExecutable</key><string>VoiceNote</string>
  <key>CFBundleName</key><string>VoiceNote</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>NSMicrophoneUsageDescription</key><string>Demo fixture for comparing microphone entitlements.</string>
</dict></plist>
EOF
  helper_identifier=org.bundledelta.demo.transcriber
  if [[ "$version" == candidate ]]; then
    helper_identifier=org.bundledelta.demo.transcriber-v2
  fi
  codesign --force --sign - --timestamp=none \
    --identifier "$helper_identifier" "$app/Contents/Helpers/Transcriber"
  codesign --force --sign - --timestamp=none \
    --identifier org.bundledelta.demo.voicenote \
    --entitlements "$build/$version-entitlements.plist" "$app"
  codesign --verify --strict "$app/Contents/Helpers/Transcriber"
  codesign --verify --strict "$app"
done

printf '\nCreated signed demo fixtures (no app was launched):\n'
printf '  %s/baseline/VoiceNote.app\n  %s/candidate/VoiceNote.app\n' "$destination" "$destination"
printf 'Expected changes: microphone entitlement removed; helper signing identifier changed.\n'
