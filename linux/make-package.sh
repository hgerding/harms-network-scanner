#!/bin/sh
# Makes the package for other Linux computers: the program for the terminal, which needs no WebKit, and
# beside it the program with the window. The first one starts the second, or says what is missing for it.
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-linux"

# In folders of their own, so that no compile undoes another. The names of your own folders are left out.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$(printf '\037')--remap-path-prefix=$PWD=$name$(printf '\037')-Clink-arg=-Wl,-rpath,\$ORIGIN"
export CARGO_ENCODED_RUSTFLAGS
# Systems also differ in their version of OpenSSL. The window contains code for it that it never uses, so
# that goes into the program where the files for it are installed.
if [ -e "$(pkg-config --variable=libdir libssl)/libssl.a" ]; then
  export OPENSSL_STATIC=1
fi
cargo build --release --locked --target-dir "$target/window"
cargo build --release --locked --target-dir "$target/terminal" --no-default-features

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/window/release/$name" "$folder/$name-window"
cp "$target/terminal/release/$name" "$folder/$name"
# This small library has another version number on each Linux, so the program with the window brings its own.
cp -L "$(ldd "$folder/$name-window" | awk '/libxdo/ { print $3 }')" "$folder/"
cp /usr/share/doc/libxdo[0-9]*/copyright "$folder/libxdo-LICENSE.txt" 2> /dev/null ||
  echo "Add the license of libxdo (part of xdotool) to $folder before you share it." >&2
cp LICENSE README.md GUIDE.md logo/logo.svg "$folder/"
tar czf "$folder-$(uname -m).tar.gz" -C "$target" "$name-linux"
echo "$folder-$(uname -m).tar.gz"
