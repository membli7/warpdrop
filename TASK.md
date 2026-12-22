# Warpdrop release checklist

## 1.0.0-rc.1 — checklist updated 22 December 2026

## Archived Linux verification on WSL2

See [VERIFICATION.md](VERIFICATION.md) for the tested inputs, raw logs and remaining limitations. Linux here means x86-64 Ubuntu under WSL2. The earlier Windows failures below apply to the earlier source. No Windows security settings were changed.

- [x] Format, strict Clippy, locked all-target tests, documentation test command, browser script tests and release build.
- [x] Release processes for unattended acceptance, collision protection, byte limits, text transfer, SIGINT and resume.
- [x] Linux pseudoterminal consent using Y, N, Enter, Escape and the full 90-second timeout.
- [x] Same-host mDNS and HTTPS checks including certificate digest, token rejection, individual and ZIP downloads, uploads and shortened expiry.
- [x] Run cargo-audit and review warnings. See the dependency section of the verification record.

## Remaining release gates

- [ ] Re-run the complete Linux suite and dependency audit on the release candidate commit. Save its input hashes and logs separately from the 16 December archive.
- [ ] Test the matching candidate executable with `python3 -B tools/check-phone.py --binary target/release/warpdrop`. The gateway-only check uses synthetic storage and cannot satisfy this gate.
- [ ] Test native Windows and macOS on permitted hosts. Exercise permissions, hard links, locking support and terminal behavior.
- [ ] Use two physical machines on a LAN for discovery and transfers, including ambiguous senders and interruptions.
- [x] Confirm an Android round trip with synthetic bytes on the previous LAN test. The certificate warning was bypassed.
- [ ] Test trusted QR handling, certificate inspection, form downloads, ZIP, upload limits and default 15-minute expiry on a phone.
- [ ] Review the custom PAKE independently and obtain interoperable reference vectors. Resolve dependency maintenance and local filesystem risks in SECURITY.md.
- [ ] Verify packaging, signing and installation before stable release.

## Earlier Windows verification at 4461fac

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

## Bundle and local handoff

`warpdrop-1.0.0-rc.1.bundle` verifies as a complete Git bundle with head `6366b57`. Its tracked source and documentation match the earlier repository snapshot `679f946`; that snapshot additionally tracks the bundle itself. The current branch contains subsequent improvements. The bundle is an older handoff artifact, not the current release source; do not replace current files with its contents.
