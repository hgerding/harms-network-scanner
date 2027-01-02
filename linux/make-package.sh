#!/bin/sh
# Makes the package for other Linux computers: the program for the terminal, which needs no WebKit, and
# beside it the program with the window. The first one starts the second, or says what is missing for it.
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-linux"

# In folders of their own, so that no compile undoes another. The names of your own folders are left out.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$(printf '\037')--remap-path-prefix=$PWD=$name$(printf '\037')-Clink-arg=-Wl,-rpath,\$ORIGIN"
export CARGO_ENCODED_RUSTFLAGS
# Systems also differ in OpenSSL, or lack it. The window contains code for it that it never uses, so it goes
# into the program where its static files are installed (libssl-dev has them). pkg-config alone never does that.
libraries=$(pkg-config --variable=libdir libssl)
if [ -e "$libraries/libssl.a" ]; then
  export OPENSSL_STATIC=1 OPENSSL_LIB_DIR="$libraries"
  OPENSSL_INCLUDE_DIR=$(pkg-config --variable=includedir libssl)
  export OPENSSL_INCLUDE_DIR
fi
cargo build --release --locked --target-dir "$target/window"
cargo build --release --locked --target-dir "$target/terminal" --no-default-features

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/window/release/$name" "$folder/$name-window"
cp "$target/terminal/release/$name" "$folder/$name"
# This small library has another version number on each Linux, so the program with the window brings its own.
libxdo=$(ldd "$folder/$name-window" | awk '/libxdo/ && $3 ~ /^\// { print $3 }')
if [ -z "$libxdo" ]; then
  echo "The library libxdo is missing here. Install it and run this again." >&2
  exit 1
fi
cp -L "$libxdo" "$folder/"
cp /usr/share/doc/libxdo[0-9]*/copyright "$folder/libxdo-LICENSE.txt" 2> /dev/null ||
  echo "Add the license of libxdo (part of xdotool) to $folder before you share it." >&2
if [ -n "${OPENSSL_STATIC:-}" ]; then
  cp /usr/share/doc/libssl-dev/copyright "$folder/openssl-LICENSE.txt" 2> /dev/null ||
    echo "Add the license of OpenSSL to $folder before you share it." >&2
fi
cp LICENSE README.md GUIDE.md logo/logo.svg "$folder/"
# The checksum, by which people can see that they got this very file. README.md says how.
cd "$target"
# Named so that lists show it beside the package with the command line only.
# People look for "raspberry-pi", and few know that its processor is called aarch64.
case "$(uname -m)" in
  aarch64) computer=raspberry-pi-arm-64-bit ;;
  *) computer=$(uname -m) ;;
esac
package="$name-$version-linux-window-$computer.tar.gz"
tar czf "$package" "$name-linux"
sha256sum "$package" > "$package.sha256"
echo "$target/$package"
echo "$target/$package.sha256"
