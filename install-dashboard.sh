#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
name="AI Privacy Watch"
destination="$HOME/Applications/$name.app"
mkdir -p "$HOME/Applications"
work=$(mktemp -d "$TMPDIR/ai-watch.XXXXXX")
app="$work/$name.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
sources=(Dashboard.swift Providers.swift Rules.swift Remediation.swift Updates.swift MenuBar.swift)
if [[ "${1:-}" == package ]]; then
  sources+=(-D BUNDLED FirstLaunch.swift)
  ditto "$2/WatchScanner" "$app/Contents/Resources/WatchScanner"
  ditto "$2/Notices" "$app/Contents/Resources/Notices"
fi
swiftc -target "$(uname -m)-apple-macosx14.0" -parse-as-library -O "${sources[@]}" -o "$app/Contents/MacOS/PrivacyWatch"
mkdir "$work/AppIcon.iconset"
swift Icon.swift "$work/AppIcon.iconset"
iconutil -c icns "$work/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.ai-privacy-watch.dashboard</string>
<key>CFBundleName</key><string>AI Privacy Watch</string>
<key>CFBundleExecutable</key><string>PrivacyWatch</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleShortVersionString</key><string>1.5.0</string>
<key>CFBundleVersion</key><string>8</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
if [[ "${1:-}" == package ]]; then
  codesign --verify --deep --strict "$app"
  ditto -c -k --keepParent --norsrc "$app" "$2/AI-Privacy-Watch-Apple-Silicon.zip"
  exit
fi
if [[ -e "$destination" ]]; then
  [[ "$(plutil -extract CFBundleIdentifier raw "$destination/Contents/Info.plist")" == local.ai-privacy-watch.dashboard ]]
  mv "$destination" "$work/previous.app"
fi
if ! mv "$app" "$destination"; then
  if [[ -d "$work/previous.app" ]]; then mv "$work/previous.app" "$destination"; fi
  exit 1
fi
echo "Installed $destination"
