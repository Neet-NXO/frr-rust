#!/bin/sh
# The version of this program. The first three numbers are those of the FRR that has the
# same features. Our revisions of that are 10.7.1-1, 10.7.1-2 and so on, for which Cargo has
# 10.7.1+1: with a hyphen it would be a version before 10.7.1.
cd "$(dirname "$0")/.." || exit
sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | tr + -
