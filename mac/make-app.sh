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
# For others: a zip and a disk image, and the checksum by which people can see that they got this very file. README.md says how.
case $(uname -m) in
  arm64) chip=apple ;;
  *) chip=intel ;;
esac
folder="$drafts/Harms Network Scanner"
mkdir "$folder"
ditto "$app" "$folder/$(basename "$app")"
cat > "$folder/READ ME FIRST.txt" <<TEXT
Harm's Network Scanner $version

1. Drag the app to your Applications folder and open it there.
2. macOS says that it cannot check the app, because it is not signed with a
   paid Apple account. Close that message with "Done", not "Move to Trash".
3. Open System Settings, Privacy & Security, and scroll down to Security. Press
   "Open Anyway" there, and once more in the message that follows.
   You do this only once.
4. When you start the first scan, macOS asks if the app may find devices on
   your local network. Allow it. Without that it finds nothing.

Do this only if you got the app from the official page:
https://github.com/hgerding/harms-network-scanner

Scan only networks you own or have written permission to test.

This is free software under the GNU Affero General Public License, version 3 or
later, without any warranty. The source code is on the page above.
TEXT
cd "$(dirname "$app")"
zip="harms-network-scanner-$version-mac-$chip.zip"
ditto -c -k --keepParent "$folder" "$zip"
shasum -a 256 "$zip" > "$zip.sha256"
echo "$(pwd)/$zip"
echo "$(pwd)/$zip.sha256"

# And a disk image, the usual way on a Mac: it opens like a folder, with Applications beside the app.
ln -s /Applications "$folder/Applications"
dmg="harms-network-scanner-$version-mac-$chip.dmg"
# macOS sometimes still looks into the new files, and then refuses for a moment.
for try in 1 2 3 4 5; do
  if hdiutil create -quiet -ov -volname "Harms Network Scanner" -srcfolder "$folder" -fs HFS+ -format UDZO "$dmg"; then
    break
  fi
  if [ "$try" = 5 ]; then echo "The disk image could not be made." >&2; exit 1; fi
  sleep 5
done
shasum -a 256 "$dmg" > "$dmg.sha256"
echo "$(pwd)/$dmg"
echo "$(pwd)/$dmg.sha256"
