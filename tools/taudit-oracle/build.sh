#!/bin/sh
# Build the differential-test oracle from the pinned taudit checkout.
# Development only: the oracle is never packaged or required by PRISM.
#
# The pinned workspace cannot build as published because taudit-core depends on
# github.com/0ryant/axiom-doctrine-rs, which is not publicly reachable. Its only
# use is crates/taudit-core/src/axiom_conformance.rs (receipt signing), which
# the parser and permission rules do not touch, so this script copies the three
# needed crates to a scratch workspace and drops that module.
#
# Usage: tools/taudit-oracle/build.sh [TAUDIT_CHECKOUT] [WORK_DIR]
set -eu
PIN=bb7ae189ffdeb387f55f633ce67b6ef01e817c28
SRC=${1:-$HOME/reference/taudit}
WORK=${2:-${TMPDIR:-/tmp}/taudit-oracle}
HERE=$(cd "$(dirname "$0")" && pwd)

test "$(git -C "$SRC" rev-parse HEAD)" = "$PIN" || { echo "taudit checkout is not at $PIN" >&2; exit 1; }
rm -rf "$WORK" && mkdir -p "$WORK/crates" "$WORK/oracle/src" "$WORK/tests"
for crate in taudit-api taudit-core taudit-parse-gha; do cp -R "$SRC/crates/$crate" "$WORK/crates/"; done
cp -R "$SRC/tests/fixtures" "$WORK/tests/"
cp "$SRC/Cargo.lock" "$WORK/"
rm "$WORK/crates/taudit-core/src/axiom_conformance.rs"
sed -i.bak '/pub mod axiom_conformance;/d' "$WORK/crates/taudit-core/src/lib.rs"
sed -i.bak '/^axiom-/d' "$WORK/crates/taudit-core/Cargo.toml"
cp "$HERE/workspace.Cargo.toml" "$WORK/Cargo.toml"
cp "$HERE/oracle.Cargo.toml" "$WORK/oracle/Cargo.toml"
cp "$HERE/src/main.rs" "$WORK/oracle/src/main.rs"

cd "$WORK"
export CARGO_TARGET_DIR="$WORK/target"
cargo test --release -p taudit-parse-gha --lib
cargo test --release -p taudit-core --lib
cargo build --release -p oracle
echo "Oracle: $WORK/target/release/oracle"
echo "Run: PRISM_TAUDIT_ORACLE=$WORK/target/release/oracle python -m unittest tests.integration.test_reference_differential"
