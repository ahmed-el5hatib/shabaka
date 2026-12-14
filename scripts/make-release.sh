#!/usr/bin/env bash
# Build the release tarball for x86_64 Linux (musl, statically linked) and its
# .sha256. Both files go on the GitHub release page.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
TARGET=x86_64-unknown-linux-musl
NAME="shabaka-$VERSION-x86_64-linux"
DIR="shabaka-$VERSION"

cargo build --release --target "$TARGET"
./scripts/make-install-txt.sh

rm -rf "dist/$DIR" "dist/$NAME.tar.gz" "dist/$NAME.tar.gz.sha256"
mkdir -p "dist/$DIR"
cp "target/$TARGET/release/shabaka" "dist/$DIR/shabaka"
cp README.md INSTALL.txt "dist/$DIR/"
tar -C dist -czf "dist/$NAME.tar.gz" "$DIR"
( cd dist && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )

echo
echo "dist/$NAME.tar.gz"
cat "dist/$NAME.tar.gz.sha256"
tar tzvf "dist/$NAME.tar.gz"
