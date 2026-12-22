#!/usr/bin/env bash
# Run from a clean Linux copy of the tree. Capture output even after a failure.
set -euo pipefail
cd "$(dirname "$0")/.."
evidence="${1:-target/verification}"
# Keep earlier logs and hashes separate, even on a failed rerun.
mkdir -p -- "$(dirname "$evidence")"
if ! mkdir -- "$evidence" 2>/dev/null; then
    evidence=$(mktemp -d -- "$evidence/run.XXXXXXXX")
fi
echo "Evidence: $evidence"
inputs() {
    find src tests Cargo.lock Cargo.toml -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
}
helpers() {
    find tools -type f \( -name '*.py' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.html' \) -print0 |
        LC_ALL=C sort -z | xargs -0 sha256sum
}
inputs > "$evidence/inputs.sha256"
helpers > "$evidence/helper-inputs.sha256"
failed=0
{
    date -u
    echo "WARPDROP_TEST_MDNS=${WARPDROP_TEST_MDNS:-0}"
    uname -srmo
    git rev-parse --verify HEAD 2>/dev/null || echo "No Git revision available"
    for tool in cargo rustc node python3; do
        if ! "$tool" --version; then
            echo "Missing or unusable tool: $tool"
            failed=1
        fi
    done
    if command -v rustc >/dev/null; then rustc -Vv || failed=1; fi
} > "$evidence/environment.txt" 2>&1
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
run ui node --test tests/web-ui.test.mjs || :
run gateway python3 -B tools/check-phone.py --gateway-only || :
if command -v cargo >/dev/null && command -v rustc >/dev/null; then
    run format cargo fmt --all -- --check || :
    run clippy cargo clippy --locked --all-targets -- -D warnings || :
    run rust cargo test --locked --all-targets --no-fail-fast || :
    run docs cargo test --locked --doc || :
    build_release() {
        cargo build --locked --release --bin warpdrop --target-dir target \
            --message-format=json-render-diagnostics > "$evidence/artifacts.jsonl"
    }
    if run release build_release; then
        # Check Cargo's reported executable before running either integration suite.
        if run artifact python3 - "$evidence/artifacts.jsonl" <<'PYTHON'
import json
import sys
from pathlib import Path

with open(sys.argv[1], encoding="utf-8") as log:
    paths = [Path(row["executable"]).resolve() for row in map(json.loads, log)
             if row.get("reason") == "compiler-artifact" and row.get("executable")
             and row["target"]["name"] == "warpdrop" and "bin" in row["target"]["kind"]]
expected = Path("target/release/warpdrop").resolve()
if paths != [expected] or not expected.is_file():
    sys.exit("Cargo did not report the expected Linux binary")
print(expected)
PYTHON
        then
            sha256sum target/release/warpdrop > "$evidence/release.sha256"
            run smoke python3 -B -u tests/linux-smoke.py || :
            run phone python3 -B tools/check-phone.py --binary target/release/warpdrop || :
            sha256sum -c "$evidence/release.sha256" || failed=1
        fi
    fi
    if cargo audit --version > "$evidence/audit-version.txt" 2>&1; then
        cargo audit --json > "$evidence/audit.json" 2>"$evidence/audit.log" || failed=1
    else
        echo "BLOCKED dependency audit: cargo-audit unavailable"
        failed=1
    fi
else
    echo "BLOCKED Rust checks, release, smoke, pinned HTTPS and audit: cargo and rustc required"
    failed=1
fi
inputs | diff - "$evidence/inputs.sha256" || failed=1
helpers | diff - "$evidence/helper-inputs.sha256" || failed=1
echo "Verification exit status $failed"
exit "$failed"
