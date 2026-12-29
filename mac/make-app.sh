#!/bin/sh
# Makes "Harms Network Scanner.app" from the finished program, so that a double-click opens only the
# window and the Dock shows the logo. Uses tools that come with macOS. Run it after cargo build --release.
set -eu
cd "$(dirname "$0")/.."
program=${1:-target/release/harms-network-scanner}
app="target/Harms Network Scanner.app"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$program" "$app/Contents/MacOS/harms-network-scanner"
cp LICENSE "$app/Contents/Resources/"

drafts=$(mktemp -d)
trap 'rm -rf "$drafts"' EXIT
icons="$drafts/logo.iconset"
mkdir "$icons"
for size in 16 32 128 256; do
  sips -z $size $size logo/logo.png --out "$icons/icon_${size}x$size.png" > /dev/null
done
sips -z 32 32 logo/logo.png --out "$icons/icon_16x16@2x.png" > /dev/null
sips -z 64 64 logo/logo.png --out "$icons/icon_32x32@2x.png" > /dev/null
sips -z 256 256 logo/logo.png --out "$icons/icon_128x128@2x.png" > /dev/null
iconutil -c icns "$icons" -o "$app/Contents/Resources/logo.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Harm's Network Scanner</string>
  <key>CFBundleIdentifier</key><string>io.github.hgerding.harms-network-scanner</string>
  <key>CFBundleExecutable</key><string>harms-network-scanner</string>
  <key>CFBundleIconFile</key><string>logo</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>Looks for the devices on your network when you start a scan.</string>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" > /dev/null
# Signed only for this computer. Without a paid Apple account it cannot be more.
codesign --force --sign - "$app"
echo "$app"
# For others: a zip, and the checksum by which people can see that they got this very file. README.md says how.
cd "$(dirname "$app")"
zip="harms-network-scanner-$version-mac-$(uname -m).zip"
ditto -c -k --keepParent "$(basename "$app")" "$zip"
shasum -a 256 "$zip" > "$zip.sha256"
echo "$(pwd)/$zip"
echo "$(pwd)/$zip.sha256"
