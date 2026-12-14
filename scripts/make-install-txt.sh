#!/usr/bin/env bash
# Regenerate INSTALL.txt from the Install section of README.md.
# The tarball ships INSTALL.txt, so it is generated from the README rather than
# written twice: the two cannot drift.
set -euo pipefail
cd "$(dirname "$0")/.."

# the version comes from Cargo.toml, so this file cannot go stale with it
VERSION="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"

{
  echo "shabaka ${VERSION} - install, in the order a person needs it"
  echo "Generated from the Install section of README.md; edit that, not this."
  echo
  awk '/^## Install$/{f=1;next} /^## Flags$/{f=0} f' README.md \
    | sed -e 's/^```[a-z]*$//' \
          -e 's/^\*\*\(.*\)\*\*$/\1/' \
          -e 's/\*\*//g' \
          -e 's/^#### \(.*\)$/\1\n/' \
          -e 's/^### \(.*\)$/\1\n/' \
    | cat -s
} > INSTALL.txt

echo "wrote INSTALL.txt ($(wc -l < INSTALL.txt) lines)"
