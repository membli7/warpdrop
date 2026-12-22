# Linux verification for Warpdrop 1.0.0-rc.1

## Local checks for the current source

Run `node --test tests/web-ui.test.mjs` for the embedded browser script. The simulated browser checks include concurrent denial, retry after a busy response and reloads without a credential.

With Python 3.11+, cryptography and Node 22+, run `python3 -B tools/check-phone.py --gateway-only`. It runs the phone page in a simulated DOM against a loopback Python gateway with a temporary synthetic inbox. This covers browser encryption, counters, denial, single delivery and replay rejection. It skips Warpdrop HTTPS, native storage and physical devices.

For the full local integration check, run `cargo build --locked --release` on Linux, then `python3 -B tools/check-phone.py --binary target/release/warpdrop` in a clean test checkout. The full check requires that executable and verifies the local certificate fingerprint. Neither command opens a public tunnel. Record the tested commit, helper hashes, binary hash and separate logs for each mode.

## Archived phone encryption and decoy checks, 16 December 2026

The [archived WSL2 run](verification/linux-security-2026-12-16/run.log) passed 20 Rust and five JavaScript tests, formatting, strict Clippy, the documentation command (zero examples), release build and process checks. [Cargo audit](verification/linux-security-2026-12-16/audit.json) reported zero matches and warnings for 238 dependencies. [Release SHA-256](verification/linux-security-2026-12-16/release.sha256) supersedes the previous binary hashes.

The [local encrypted test](verification/linux-security-2026-12-16/phone.log) runs the actual phone script using Node Web Crypto and a minimal simulated DOM. It checks decoy counters, access denial, file contents, return encryption, tamper, reflection, plaintext and replay rejection, and one matching saved file through pinned Warpdrop HTTPS. The recorded counters are synthetic test events. No public tunnel was opened by these checks. Android and the encrypted public route remain unverified. The earlier public endpoint checks predate payload encryption.

Compare [Rust and test inputs](verification/linux-security-2026-12-16/inputs.sha256) and [helper inputs](verification/linux-security-2026-12-16/helper-inputs.sha256) using sha256sum -c from the project root.

## Downloads update

The [updated run](verification/linux-downloads-2026-12-16/run.log) supersedes the earlier release hash and inputs below. [New input hashes](verification/linux-downloads-2026-12-16/inputs.sha256), [release hash](verification/linux-downloads-2026-12-16/release.sha256), [smoke log](verification/linux-downloads-2026-12-16/smoke.log) and [audit](verification/linux-downloads-2026-12-16/audit.json) cover the Downloads/Warpdrop defaults, UTF-8 text uploads and loopback option. All 19 Rust and five JavaScript tests passed. The automated smoke test overrides the Downloads parent inside a temporary directory. A separate WSL check resolved /mnt/c/Users/ADMIN/Downloads/Warpdrop. The optional phone helper in tools is outside the automated Rust suite.

The earlier direct Android test returned 46 matching bytes after the browser warning was bypassed. It did not authenticate the server on Android. A Cloudflare phone test exercises a different internet route. It does not establish trusted direct LAN HTTPS.

## Earlier release run

On 16 December 2026 the suite ran in Ubuntu on WSL2, using the Linux filesystem and Rust 1.100.1. Windows Application Control remained unchanged. The [input hashes](verification/linux-2026-12-16/inputs.sha256) identify the exact Cargo files, source and tests. This matters because the branch advanced during the session. The historical test report for c2e9456 has no matching raw logs in this checkout. The new run stands on its own.

## Results

[Run transcript](verification/linux-2026-12-16/run.log) · [Toolchain](verification/linux-2026-12-16/environment.txt) · [Release SHA-256](verification/linux-2026-12-16/release.sha256)

| Check | Observed result |
| --- | --- |
| Formatting and [strict Clippy](verification/linux-2026-12-16/clippy.log) | Passed across all targets with warnings denied |
| [Rust suite](verification/linux-2026-12-16/rust.log) | 14 library, 2 CLI and 3 loopback tests passed. The 50 MiB test aborts a receiver task and checks actual chunk reuse on restart. |
| [Documentation tests](verification/linux-2026-12-16/docs.log) | Command succeeded with zero examples to run |
| [Browser script](verification/linux-2026-12-16/ui.log) | Five Node tests passed using mocked DOM and fetch |
| [Locked optimized build](verification/linux-2026-12-16/release.log) | Passed for x86_64-unknown-linux-gnu |
| [Release processes](verification/linux-2026-12-16/smoke.log) | Passed on the same WSL host with synthetic data |

The release checks compared 3,145,984 bytes, rejected unattended receipt without --accept, checked receiver output for code disclosure, preserved an existing destination, rejected an over-limit offer and transferred UTF-8 text. A separate SIGINT test resumed a 50,335,744-byte file, checked every byte and found no leftover checkpoint or staging paths. Linux pseudoterminals exercised Y, N, Enter, Escape and the full 90-second timeout. Same-host mDNS discovery succeeded.

A Python HTTPS client checked the displayed SHA-256 fingerprint against the presented certificate before sending credentials. It exercised authentication failures, file and ZIP downloads, upload bytes and inbox permissions, Ctrl+C and a two-second expiry. The router test separately checks the 32 MiB body limit and exhausts a one-unit test budget. Neither test simulates an actual phone browser or waits out a full default session.

## Discrepancies resolved

- The old description of a private upload folder relied on a random name. New Unix inboxes, staging and newly created output directories request 0700. Checkpoints and new partial files request 0600. An advisory lock serializes cooperating Unix receivers on the same output root. The suite checks permissions and exclusion. Final permissions follow the manifest.
- Browser streams previously stopped at a size limit without checking hashes. File and ZIP paths now verify BLAKE3 chunks before writing them and fail the HTTP body on producer errors. The router test mutates a source to different bytes of identical length and checks both paths. Earlier verified bytes may already have arrived.
- The QR link previously went to redirected stderr and populated request queries. Web mode now requires a terminal or explicit --allow-web-output. The public shell reads and clears a fragment, then uses Authorization for listing and upload and POST bodies for downloads. No cookie is set. This reduces exposure without guaranteeing browser history erasure.
- Web quotas never limited QUIC transfers. The new optional recv --max-bytes compares the full authenticated manifest size before output creation. It does not reserve disk space.
- The locked rustls 0.23.49 source marks ring::default_provider deprecated since 0.23.48. The reason matches the upstream annotation. The scoped expectation is still present and strict Clippy succeeds with it. This build has no post-quantum claim.
- The discovery_tag compatibility helper is covered by a test. The advertising path uses a random instance and version metadata and never calls that helper. The clip command transfers UTF-8 via arguments or stdin and stdout. It does not access an OS clipboard. SAS display does not enforce a second confirmation.

## Dependency review

[Before the dependency update](verification/linux-2026-12-16/audit-before.json), cargo-audit reported zero vulnerability matches and four warnings across 226 dependencies. [Reverse dependency paths](verification/linux-2026-12-16/warning-paths.txt) identified the causes.

| Warning | Resolution |
| --- | --- |
| RUSTSEC-2024-0436 for unmaintained paste | Ratatui 0.30.2 removes the old macro dependency |
| RUSTSEC-2025-0134 for unmaintained rustls-pemfile | axum-server 0.8.0 drops the dependency. Warpdrop uses DER and now propagates listener setup errors. |
| RUSTSEC-2026-0002 and RUSTSEC-2026-0253 for lru 0.12.5 | Ratatui now resolves lru 0.18.5, above both advisory patch thresholds. Crossterm is aligned at 0.29.0. |

[Final cargo-audit JSON](verification/linux-2026-12-16/audit.json) reports zero vulnerability matches and zero warnings across 238 dependencies, with no advisory ignores. RustSec revision e6a4960f4 matches the previously reported database snapshot. The new run verifies this specific lockfile. It cannot establish the absence of unknown defects.

## Reproduce

Run `WARPDROP_TEST_MDNS=1 bash tests/verify-linux.sh` in a Linux checkout with a C toolchain, stable Rust with Clippy and rustfmt, cargo-audit, Node 22+ and Python 3.11+ with cryptography. Use an isolated network with no other Warpdrop senders for the discovery check. The script prints its evidence path under target/verification and creates a fresh subdirectory if the path exists. It compares source and helper hashes before and after the run. The UI and synthetic gateway tests can run without Rust. Missing tools still cause a nonzero verification result. A successful release build must report the expected executable in Cargo metadata before the smoke and pinned HTTPS checks run. Both checks use that same binary. The smoke test binds HTTPS to loopback. Use an isolated host for QUIC and discovery. Compare the 16 December security archive with `sha256sum -c verification/linux-security-2026-12-16/inputs.sha256`. Differences are expected on later source revisions. The repository requests LF line endings for these inputs. The release hash refers to the Linux build path. The local executable has since been updated.

[Remaining release gates](TASK.md) include native platforms, a physical LAN and phone, independent protocol review and signed distribution. No power-loss, hostile-local-writer or production-readiness claim follows from these runs.
