#!/bin/sh
# Makes the installers for Linux from the folder that make-package.sh made, so run that one first: a .deb for
# Debian, Ubuntu and their relatives, and an .rpm for Fedora, Red Hat and theirs.
# Needs once: sudo apt install dpkg-dev rpm
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
target=$(cd "${CARGO_TARGET_DIR:-target}" && pwd)
files="$target/$name-linux"
if [ "$("$files/$name" --version | head -1)" != "$name $version" ]; then
  echo "Run linux/make-package.sh first." >&2
  exit 1
fi

work="$target/linux-installers"
root="$work/root"
rm -rf "$work"
# The places where Linux expects them: the command in /usr/bin, what belongs to it in a folder in /usr/lib.
umask 022
mkdir -p "$root/usr/bin" "$root/usr/lib/$name" "$root/usr/share/applications" "$root/usr/share/doc/$name" \
  "$root/usr/share/icons/hicolor/scalable/apps" "$root/usr/share/icons/hicolor/256x256/apps"
install -m 755 "$files/$name" "$files/$name-window" "$root/usr/lib/$name/"
install -m 644 "$files"/libxdo.so* "$root/usr/lib/$name/"
ln -s "../lib/$name/$name" "$root/usr/bin/$name"
install -m 644 linux/$name.desktop "$root/usr/share/applications/"
install -m 644 logo/logo.svg "$root/usr/share/icons/hicolor/scalable/apps/$name.svg"
install -m 644 logo/logo.png "$root/usr/share/icons/hicolor/256x256/apps/$name.png"
install -m 644 README.md GUIDE.md CRATES.md LICENSE "$files"/*-LICENSE.txt "$root/usr/share/doc/$name/"
cat > "$root/usr/share/doc/$name/copyright" <<TEXT
Harm's Network Scanner, https://github.com/hgerding/$name
Copyright (C) 2026 Harm Gerding
License: GNU Affero General Public License, version 3 or later. The full text is in LICENSE beside this file.
CRATES.md lists the licenses of the parts it is made of, and libxdo and OpenSSL have files of their own.
TEXT

# Somebody who copied the program there by hand would keep starting that old copy.
cat > "$work/after-install" <<'TEXT'
#!/bin/sh
if [ -e /usr/local/bin/harms-network-scanner ]; then
  echo "Note: there is also a copy in /usr/local/bin that was put there by hand. A terminal starts that one"
  echo "instead of the one just installed. To remove it: sudo rm /usr/local/bin/harms-network-scanner"
fi
exit 0
TEXT
chmod 755 "$work/after-install"

summary="Finds the devices and open ports on your network"
about="A network and port scanner with a window, a command line and a history that
shows what changed. Scan only networks you own or have permission to test."

# People look for "raspberry-pi", and few know that its processor is called aarch64.
case "$(uname -m)" in
  aarch64) computer=raspberry-pi-arm-64-bit ;;
  *) computer=$(uname -m) ;;
esac
package="$name-$version-linux-window-$computer"
# The program for the terminal needs almost nothing. What the window needs is only recommended: apt and dnf install
# that too unless somebody says no, which makes the same file right for a server without a screen.
# dpkg-shlibdeps looks up which packages have the libraries.
mkdir -p "$work/debian" "$root/DEBIAN"
printf 'Source: %s\n\nPackage: %s\nArchitecture: any\n' "$name" "$name" > "$work/debian/control"
libraries() {
  (cd "$work" && dpkg-shlibdeps -O --ignore-missing-info "root/usr/lib/$name/$1") | sed -n 's/^shlibs:Depends=//p'
}
needs=$(libraries "$name")
window=$(libraries "$name-window")
test -n "$needs" && test -n "$window"
cp "$work/after-install" "$root/DEBIAN/postinst"
cat > "$root/DEBIAN/control" <<TEXT
Package: $name
Version: $version
Architecture: $(dpkg --print-architecture)
Maintainer: Harm Gerding <53153317+hgerding@users.noreply.github.com>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: $needs
Recommends: $window
Section: net
Priority: optional
Homepage: https://github.com/hgerding/$name
Description: $summary
$(echo "$about" | sed 's/^/ /')
TEXT
(cd "$root" && find usr -type f -exec md5sum {} + > DEBIAN/md5sums)
# xz, because older Debian systems cannot read the newer zstd.
dpkg-deb --root-owner-group -Zxz --build "$root" "$target/$package.deb" > /dev/null

# rpmbuild finds the libraries of the program for the terminal by itself. WebKit brings along all others.
cat > "$work/$name.spec" <<TEXT
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global __requires_exclude_from ^/usr/lib/$name/($name-window|libxdo.*)\$
%global __provides_exclude_from ^/usr/lib/$name/
Name: $name
Version: $version
Release: 1
Summary: $summary
License: AGPL-3.0-or-later
URL: https://github.com/hgerding/$name
Vendor: Harm Gerding
Recommends: libwebkit2gtk-4.1.so.0()(64bit)
%description
$about
%install
cp -a "$root/usr" "%{buildroot}/"
%post
$(tail -n +2 "$work/after-install")
%files
/usr/bin/$name
/usr/lib/$name
/usr/share/applications/$name.desktop
/usr/share/icons/hicolor/scalable/apps/$name.svg
/usr/share/icons/hicolor/256x256/apps/$name.png
%doc /usr/share/doc/$name
TEXT
rpmbuild -bb --quiet --define "_topdir $work/rpm" --define "_binary_payload w9.gzdio" \
  --define "_buildhost localhost" "$work/$name.spec"
mv "$work"/rpm/RPMS/*/*.rpm "$target/$package.rpm"

# The checksum, by which people can see that they got this very file. README.md says how.
cd "$target"
for file in "$package.deb" "$package.rpm"; do
  sha256sum "$file" > "$file.sha256"
  echo "$target/$file"
  echo "$target/$file.sha256"
done
