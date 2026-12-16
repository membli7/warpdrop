# Warpdrop release checklist

## 1.0.0-rc.1 — status on 2026-12-16

Current source revision: `4461fac` on `review/receiver-consent`. Release remains gated. Source completion, historical verification and checks of the current revision are distinct.

## Current Windows verification

Toolchain: cargo 1.100.1 and rustc 1.100.1. Commands use the existing lockfile and offline dependency cache. No Windows security policy was changed.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `node --test tests/web-ui.test.mjs` | Five tests passed outside the sandbox; the initial sandbox run could not spawn the test process. |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | Blocked before application validation: Windows Application Control error 4551 for the zstd-sys build program, including outside the sandbox. |
| `cargo test --locked --offline --all-targets --no-fail-fast` | Blocked by Application Control error 4551 for the paste build program; no application tests ran. |
| `cargo test --locked --offline --doc` | Blocked by Application Control error 4551 for the paste build program; no documentation tests ran. |
| `cargo build --locked --offline --release` | Blocked by Application Control error 4551 for the parking_lot_core build program; no current release binary was produced. |
| `cargo audit --version` | Subcommand not installed; no fresh advisory scan. |

## Historical Linux verification

**Evidence qualification:** These are claims recorded in WORKLOG.md, not independently verified passes in this audit. No matching raw run logs or CI artifacts were found in the searched workspace evidence. See [VERIFICATION.md](VERIFICATION.md) for the source-based assessment.

WORKLOG.md entry 22 records verification against the exact source, tests, manifests and lockfile at `c2e9456`: release build passed, 18 Rust tests and five JavaScript tests passed, and two release processes transferred 3,145,984 byte-identical bytes over loopback. Unattended receipt without `--accept` was rejected, receiver output omitted the pairing code, and an existing destination was preserved.

That record reports zero vulnerability matches and four warnings across 226 packages using RustSec revision `e6a4960f4`. It also records strict Clippy failures on rustls deprecations. These historical results were not rerun on Linux during the current documentation update.

Later commits through `4461fac` change TLS provider initialization and builders, share the configured signature provider, and retain one documented ring-constructor deprecation expectation. The dependency manifest and lockfile are unchanged from `c2e9456`, but the earlier runtime and lint results do not validate these source changes.

## Remaining release gates

- [ ] Run strict Clippy, all-target Rust tests, documentation tests and the release build on an approved host against the current revision. Resolve compiler, lint and test failures.
- [ ] Run a fresh cargo-audit scan and review its warnings as well as any vulnerability matches.
- [ ] Verify native Windows and macOS behavior; repeat Linux checks for the current TLS implementation.
- [ ] Exercise real-terminal Y, N, Enter, Escape and timeout consent, unattended `--accept`, destination collision protection, cancellation and interrupted resume.
- [ ] Verify mDNS and CLI transfers between physical devices over a LAN.
- [ ] Confirm HTTPS certificate fingerprints, downloads, ZIP streaming, upload limits and session expiry with a phone. Standalone browser fixtures do not validate the Rust HTTPS server.
- [ ] Obtain independent PAKE review and reference vectors, address SECURITY.md findings, and validate signed executable distribution before stable release.

## Bundle and local handoff

`warpdrop-1.0.0-rc.1.bundle` verifies as a complete Git bundle with head `6366b57`. Its tracked source and documentation match the earlier repository snapshot `679f946`; that snapshot additionally tracks the bundle itself. The current branch contains subsequent improvements. The bundle is an older handoff artifact, not the current release source; do not replace current files with its contents.
