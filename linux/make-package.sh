#!/bin/sh
# Makes the package for other Linux computers: the program for the terminal, which needs no WebKit, and
# beside it the program with the window. The first one starts the second, or says what is missing for it.
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-linux"

# In folders of their own, so that no compile undoes another. The names of your own folders are left out.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$(printf '\037')--remap-path-prefix=$PWD=$name"
export CARGO_ENCODED_RUSTFLAGS
cargo build --release --locked --target-dir "$target/window"
cargo build --release --locked --target-dir "$target/terminal" --no-default-features

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/window/release/$name" "$folder/$name-window"
cp "$target/terminal/release/$name" "$folder/$name"
cp LICENSE README.md GUIDE.md logo/logo.svg "$folder/"
tar czf "$folder-$(uname -m).tar.gz" -C "$target" "$name-linux"
echo "$folder-$(uname -m).tar.gz"
