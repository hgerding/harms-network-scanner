#!/bin/sh
# Makes the package with the command line only. The program holds all it needs, so it starts on every Linux
# with this kind of processor, old or new, also without a desktop.
# Needs once: sudo apt install musl-tools; rustup target add "$(uname -m)-unknown-linux-musl"
# With "arm-32-bit" behind it, it makes the program for every Raspberry Pi with a 32-bit system, also the first one.
# That needs once: pip install cargo-zigbuild ziglang; rustup target add arm-unknown-linux-musleabihf
set -eu
cd "$(dirname "$0")/.."
name=harms-network-scanner
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
processor=${1:-$(uname -m)}
case "$processor" in
  arm-32-bit) system=arm-unknown-linux-musleabihf build=zigbuild ;;
  "$(uname -m)") system="$processor-unknown-linux-musl" build=build ;;
  *) echo "Use it without anything behind it, or with arm-32-bit." >&2; exit 1 ;;
esac
target=${CARGO_TARGET_DIR:-target}
folder="$target/$name-linux-command-line"

# The names of your own folders are left out.
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$(printf '\037')--remap-path-prefix=$PWD=$name"
export CARGO_ENCODED_RUSTFLAGS
cargo "$build" --release --locked --target-dir "$target/command-line" --no-default-features --target "$system"

rm -rf "$folder"
mkdir -p "$folder"
cp "$target/command-line/$system/release/$name" "$folder/"
cp LICENSE CRATES.md README.md GUIDE.md "$folder/"
# The C library that is inside the program.
cp /usr/share/doc/musl/copyright "$folder/musl-LICENSE.txt" 2> /dev/null ||
  echo "Add the license of musl to $folder before you share it." >&2
cd "$target"
# People look for "raspberry-pi", and few know that its processor is called aarch64.
case "$processor" in
  aarch64) computer=raspberry-pi-arm-64-bit ;;
  arm-32-bit) computer=raspberry-pi-arm-32-bit ;;
  *) computer=$processor ;;
esac
package="$name-$version-linux-command-line-$computer.tar.gz"
tar czf "$package" "$name-linux-command-line"
# The checksum, by which people can see that they got this very file. README.md says how.
sha256sum "$package" > "$package.sha256"
echo "$target/$package"
echo "$target/$package.sha256"
