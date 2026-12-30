#!/bin/sh
# Makes the package for FreeBSD and OPNsense: the program for the terminal, without the window.
# Run it on FreeBSD, on the oldest version that it should work on.
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-freebsd"

# The names of your own folders are left out.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$(printf '\037')--remap-path-prefix=$PWD=$name"
export CARGO_ENCODED_RUSTFLAGS
cargo build --release --locked --target-dir "$target/terminal" --no-default-features

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/terminal/release/$name" "$folder/"
cp LICENSE CRATES.md GUIDE.md "$folder/"
sed "s/@VERSION@/$version/g" freebsd/OPNSENSE.md > "$folder/README.md"
cd "$target"
package="$name-$version-freebsd-command-line-x86_64.tar.gz"
tar czf "$package" "$name-freebsd"
# The checksum, by which people can see that they got this very file. README.md says how.
sha256sum "$package" > "$package.sha256"
echo "$target/$package"
echo "$target/$package.sha256"
