#!/bin/sh
# Makes the package for other Linux computers: the program for the terminal, which needs no WebKit, and
# beside it the program with the window. The first one starts the second, or says what is missing for it.
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-linux"

cargo build --release --locked
# In a folder of its own, so that neither compile undoes the other.
CARGO_TARGET_DIR="$target/terminal" cargo build --release --locked --no-default-features

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/release/$name" "$folder/$name-window"
cp "$target/terminal/release/$name" "$folder/$name"
cp LICENSE README.md GUIDE.md logo/logo.svg "$folder/"
tar czf "$folder-$(uname -m).tar.gz" -C "$target" "$name-linux"
echo "$folder-$(uname -m).tar.gz"
