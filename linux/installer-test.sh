#!/bin/sh
# Installs the .deb or .rpm beside this file, uses it and removes it. For an empty test system, as root.
set -eu
here=$(dirname "$0")
name=harms-network-scanner
# An old copy, put there by hand, about which the installer has to say something.
printf '#!/bin/sh\necho old\n' > /usr/local/bin/$name && chmod 755 /usr/local/bin/$name
if command -v apt-get > /dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # First as on a server, without what the window needs.
  apt-get install -y -qq --no-install-recommends "$here"/$name-*.deb > /dev/null 2>&1
  /usr/bin/$name --version
  if dpkg -s libwebkit2gtk-4.1-0 > /dev/null 2>&1; then echo "WebKit came along." >&2; exit 1; fi
  apt-get purge -y -qq $name > /dev/null 2>&1
  apt-get install -y "$here"/$name-*.deb > /tmp/said.txt 2>&1 || { tail -20 /tmp/said.txt; exit 1; }
  apt-get install -y -qq xvfb xdotool procps > /dev/null 2>&1
  remove="apt-get remove -y -qq $name"
else
  dnf install -y -q --setopt=install_weak_deps=False "$here"/$name-*.rpm > /dev/null 2>&1
  /usr/bin/$name --version
  if rpm -q webkit2gtk4.1 > /dev/null 2>&1; then echo "WebKit came along." >&2; exit 1; fi
  dnf remove -y -q $name > /dev/null 2>&1
  dnf install -y "$here"/$name-*.rpm > /tmp/said.txt 2>&1 || { tail -20 /tmp/said.txt; exit 1; }
  dnf install -y -q xorg-x11-server-Xvfb xdotool procps-ng > /dev/null 2>&1
  remove="dnf remove -y -q $name"
fi
grep "sudo rm /usr/local/bin/$name" /tmp/said.txt
rm /usr/local/bin/$name; hash -r
test "$(readlink -f "$(command -v $name)")" = /usr/lib/$name/$name
$name --version
$name --data-dir /tmp/d scan 127.0.0.1 -p 1 -q
grep '^Exec=/usr/bin/' /usr/share/applications/$name.desktop
test -f /usr/share/icons/hicolor/scalable/apps/$name.svg
Xvfb :7 -screen 0 1300x900x24 > /dev/null 2>&1 &
export DISPLAY=:7 WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
sleep 2
$name --data-dir /tmp/w > /tmp/window.txt 2>&1 &
found=
for second in $(seq 60); do
  if xdotool search --name "Harm.s Network Scanner" > /dev/null 2>&1; then found=yes; break; fi
  sleep 1
done
pkill -f $name-window || true
if [ -z "$found" ]; then cat /tmp/window.txt; echo "No window." >&2; exit 1; fi
echo "The window opened after $second seconds."
$remove > /dev/null 2>&1
for left in /usr/bin/$name /usr/lib/$name /usr/share/applications/$name.desktop /usr/share/doc/$name; do
  if [ -e "$left" ] || [ -L "$left" ]; then echo "$left is still there." >&2; exit 1; fi
done
echo "Removed completely."
