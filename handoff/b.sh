#!/bin/bash
# build all tests, stop at errors
cd "$(git rev-parse --show-toplevel)"; export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
cargo test --workspace --locked --no-run -j${N:-4} >target/b.log 2>&1 || { grep -E "^error" -A14 target/b.log | head -${H:-50}; exit 1; }
LIST=$PWD/target/progs tools/test.sh 2>&1| tail -1
