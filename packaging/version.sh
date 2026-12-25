#!/bin/sh
# The version of this program. The first three numbers are those of the FRR that has the
# same features. A fourth one counts our revisions of that: Cargo, which knows only three,
# has 10.7.1+2 for 10.7.1.2.
cd "$(dirname "$0")/.." || exit
sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | tr + .
