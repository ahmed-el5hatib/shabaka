#!/usr/bin/env bash
# Regenerate INSTALL.txt from the Install section of README.md.
# The tarball ships INSTALL.txt, so it is generated from the README rather than
# written twice: the two cannot drift.
set -euo pipefail
cd "$(dirname "$0")/.."

{
  echo "shabaka 0.2.0 - install, in the order a person needs it"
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
