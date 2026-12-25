#!/bin/bash
# Run a command that builds with a CARGO_TARGET_DIR that is kept from one time to the next,
# although the source comes anew each time, as in a container. By the times of its files
# cargo would build too much, or worse, too little. So those that are as they were at the last
# successful build are made old, and all others new.
#
#   tools/cached.sh COMMAND...
set -euo pipefail
list=$CARGO_TARGET_DIR/sources
mkdir -p "$CARGO_TARGET_DIR"
find . \( -name .git -o -name target \) -prune -o -type f -print0 | sort -z | xargs -0 sha256sum >"$list.new"
find . \( -name .git -o -name target \) -prune -o -type f -print0 | xargs -0 touch
if [ -f "$list" ]; then
    comm -12 <(sort "$list") <(sort "$list.new") | cut -c67- | tr '\n' '\0' | xargs -0r touch -d @1000000000
fi
"$@"
# Not after a failure: some of it may have been built, and some not.
mv "$list.new" "$list"
