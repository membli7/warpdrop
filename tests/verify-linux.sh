#!/usr/bin/env bash
# Run from a clean Linux copy of the tree. Capture output even after a failure.
set -euo pipefail
cd "$(dirname "$0")/.."
evidence="${1:-target/verification}"
mkdir -p "$evidence"
inputs() {
    find src tests Cargo.lock Cargo.toml -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
}
inputs > "$evidence/inputs.sha256"
{
    date -u
    echo "WARPDROP_TEST_MDNS=${WARPDROP_TEST_MDNS:-0}"
    uname -srmo
    cargo -V
    rustc -Vv
    node --version
    python3 --version
} > "$evidence/environment.txt"
failed=0
run() {
    local label=$1
    shift
    printf '\n$ %s\n' "$*"
    if "$@" >"$evidence/$label.log" 2>&1; then
        echo "PASS $label"
        tail -n 8 "$evidence/$label.log"
    else
        echo "FAIL $label"
        tail -n 45 "$evidence/$label.log"
        failed=1
        return 1
    fi
}
run format cargo fmt --all -- --check || :
run clippy cargo clippy --locked --all-targets -- -D warnings || :
run rust cargo test --locked --all-targets --no-fail-fast || :
run docs cargo test --locked --doc || :
run ui node --test tests/web-ui.test.mjs || :
if run release cargo build --locked --release; then
    sha256sum target/release/warpdrop > "$evidence/release.sha256"
    run smoke python3 -u tests/linux-smoke.py || :
fi
if cargo audit --version > "$evidence/audit-version.txt"; then
    cargo audit --json > "$evidence/audit.json" 2>"$evidence/audit.log" || failed=1
else
    failed=1
fi
inputs | diff - "$evidence/inputs.sha256" || failed=1
echo "Verification exit status $failed"
exit "$failed"
