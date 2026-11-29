#!/bin/bash
# The checks CI runs; run locally before deploying:  ./scripts/ci.sh
# deploy/deploy.sh runs it first; scripts/install-hooks.sh makes `git push` run it too.
set -euo pipefail
cd "$(dirname "$0")/.."
# cargo builds into the workspace's target/ at the repository's root (or $CARGO_TARGET_DIR);
# what this script makes goes to this crate's own target/
CARGO_OUT=$(cargo metadata --format-version 1 --no-deps | sed -E 's/.*"target_directory":"([^"]*)".*/\1/')

step() { printf '\n==> %s\n' "$*"; }

step "format"
cargo fmt --check
step "clippy"
cargo clippy --all-targets --quiet -- -D warnings
step "tests"
cargo test --quiet
step "dependency advisories (cargo audit)"
# the workspace's one Cargo.lock and its allow list (../.cargo/audit.toml), at the root
# Fails on known vulnerabilities, unsound code and yanked versions; unmaintained crates are
# only reported. Offline, the advisory database already on disk is used.
# VPSFORT_SKIP_AUDIT=1 skips this step (e.g. no cargo-audit on this machine).
if [ "${VPSFORT_SKIP_AUDIT:-}" = 1 ]; then
    echo "skipped (VPSFORT_SKIP_AUDIT=1)"
elif ! cargo audit --version > /dev/null 2>&1; then
    echo "cargo-audit is not installed:  cargo install cargo-audit --locked   (or VPSFORT_SKIP_AUDIT=1)" >&2
    exit 1
elif ! (cd .. && cargo audit --quiet --deny unsound --deny yanked) > /dev/null 2>&1; then
    # a finding or no network: the run against the copy on disk shows which
    if (cd .. && cargo audit --quiet --no-fetch --stale --deny unsound --deny yanked); then
        echo "note: advisory database not updated (offline?); checked against the copy on disk"
    else
        exit 1
    fi
fi
step "licenses, duplicate crates and sources (cargo deny)"
# Permissive licenses only, two versions of one crate reported, crates from crates.io only
# (../deny.toml). VPSFORT_SKIP_AUDIT=1 skips this step too.
if [ "${VPSFORT_SKIP_AUDIT:-}" = 1 ]; then
    echo "skipped (VPSFORT_SKIP_AUDIT=1)"
elif ! cargo deny --version > /dev/null 2>&1; then
    echo "cargo-deny is not installed:  cargo install cargo-deny --locked   (or VPSFORT_SKIP_AUDIT=1)" >&2
    exit 1
else
    cargo deny --config ../deny.toml check --hide-inclusion-graph licenses bans sources
fi
step "static Linux binary"
# TARGET=aarch64-unknown-linux-musl or armv7-unknown-linux-musleabihf builds for ARM instead
TARGET=${TARGET:-x86_64-unknown-linux-musl}
cargo build --release --quiet --target "$TARGET"
bin=$CARGO_OUT/$TARGET/release/vpsfort
ls -l "$bin"
step "bundled configs parse"
for c in deploy/*.toml; do
    # (not `&& echo`: a failure on the left of `&&` doesn't stop the script)
    cargo run --quiet -- --config "$c" print-config > /dev/null
    echo "ok  $c"
done
step "template variants (dnf, Alpine) up to date"
./scripts/template-variants.sh --check
echo ok
