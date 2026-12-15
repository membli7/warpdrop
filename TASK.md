# Warpdrop release checklist

## 1.0.0-rc.1 on 2026-12-16

The user approved continuing implementation and local commits despite blocked compilation. Keep all changes local. No sync or push. Source completion and verified behavior are tracked separately.

| Stage | Source present | Verification |
| --- | --- | --- |
| 1. Pairing and crypto | Yes | Seven tests passed in the earlier Step 1 build and passed on rerun of that same executable. |
| 2. Manifest, compression, storage, resume | Yes | Rust tests written. Compilation blocked. |
| 3. QUIC, discovery, channel binding, worker pool | Yes | Loopback, wrong-code and 50 MiB interruption tests written. Execution blocked. |
| 4. CLI, TUI, UTF-8 text and HTTPS | Yes | Three standalone JavaScript tests passed. Chrome displayed sample names, sizes, and links from a loopback fixture. Rust handlers and CLI tests blocked. |

## Verification record

- [x] Stable Rust installed and minimal MSVC linker probe passed.
- [x] cargo fetch --locked --offline succeeded. Checked SHA-256 for all 225 registry archives against Cargo.lock.
- [x] cargo fmt --all -- --check passed.
- [x] node tests/web-ui.test.mjs passed three tests. The separate process mode of node --test returned EPERM.
- [x] Developer security review recorded in SECURITY.md.
- [ ] cargo test --locked --offline --no-fail-fast and --all-targets. Windows Smart App Control blocked cpufeatures build_script_build.exe with OS error 4551.
- [ ] cargo clippy --locked --offline --all-targets -- -D warnings. Same dependency block.
- [ ] cargo build --release --locked --offline. Windows blocked proc-macro2 and parking_lot_core build programs.
- [ ] Run cargo audit against a current advisory database. The audit subcommand is absent.
- [ ] Run on approved development hosts for all three target systems. Resolve all compiler, test and lint failures before tagging a stable release.
- [ ] Independent PAKE review and reference vectors. Validate controller cancellation, resume, mDNS, wrong-code behavior and signed executable distribution on real hosts.
- [ ] Confirm certificate fingerprints and ZIP/upload behavior with a phone. Browser fixture checks do not exercise the Rust server.

## Local handoff

The checked-out repository's Git metadata is read-only to this session. The working files remain in place. A separate local Git snapshot can carry a commit based on 6f8a3e8 without modifying the protected index or contacting a remote. Inspect the bundle in a clean local clone before integrating it into a branch with uncommitted changes.
