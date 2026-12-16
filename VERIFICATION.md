# Source-based implementation audit

Date: 2026-12-16. Source revision: 4461fac. Markdown statements were treated as unverified claims. Evidence: direct inspection of all Rust modules, embedded browser JavaScript, Rust/JavaScript test implementations, tracked-file inventory, Git object comparisons, and commands observed in this conversation. This is an implementation and evidence audit, not a proof of security or correctness.

## What is implemented

| Area | Direct source evidence | What this establishes |
| --- | --- | --- |
| CLI | src/cli.rs; src/main.rs | inspect, send, recv, clip send/recv; direct address, stream count, compression and browser options are wired to implementation. |
| Pairing | src/crypto/mod.rs:110; src/transport/mod.rs:306 | Custom Ristretto exchange, TLS-exporter binding and role-separated confirmation; application transfer follows successful confirmation. Cryptographic safety is not established by reading this code. |
| QUIC transfer | src/transport/mod.rs:341 and :454 | File manifests, parallel stream workers, chunk acknowledgements and retries, and UTF-8 text transfer exist. |
| Discovery | src/transport/mod.rs:215 and :231 | Random mDNS names, protocol version metadata, IPv4 discovery and ambiguity error with direct-address fallback. discovery_tag exists but is unused by discovery. |
| Integrity/compression | src/chunker/mod.rs:217, :292 and :430 | BLAKE3 manifest/file/chunk hashes; opportunistic zstd compression; bounded decompression and chunk verification. |
| Resume/publication | src/chunker/mod.rs:345 and :481 | Disk bitmap/checkpoint, saved-chunk revalidation, final whole-file verification, hard-link publication and success cleanup. Fresh destination collision checks exist. |
| Receiver consent | src/transport/mod.rs:454; src/main.rs; src/tui/mod.rs:159 | Validated offer is presented before Receiver::open. CLI requires an interactive terminal unless --accept is supplied. Y accepts; other key presses or 90-second timeout decline. |
| Terminal display | src/tui/mod.rs:95 | Progress, speed, ETA, stream count and SAS display. Receiver gets no code string for display; sender does. |
| Browser server | src/web/mod.rs:35 and :227 | Self-signed HTTPS, token authorization, file list/download, streamed ZIP, upload inbox, two shared upload/ZIP slots, 32 MiB request limit, 512 MiB rounded upload budget, 15-minute lifetime. |
| Browser UI | src/web/index.html:26 | Plain-text names, named download links, upload feedback, disabled uploads until listing succeeds and after an upload 401. |

These are substantive implementations, not empty stubs. Their presence does not establish successful compilation or runtime behavior at this revision.

## What has actually been demonstrated in this conversation

- cargo fmt --all -- --check passed. This checks formatting, not compilation.
- Five standalone JavaScript tests passed. tests/web-ui.test.mjs uses node:vm, a small simulated Element class and a mocked fetch function. These passes establish the asserted script behavior only, not browser rendering, TLS, actual upload bodies or network transfers.
- git diff --check passed for the documentation update.
- Git bundle integrity verification and tree comparison succeeded. Its source matches the earlier 679f946 snapshot; current code has subsequent changes.
- Native Windows Clippy, all-target Rust tests, documentation tests and release build were attempted. Application Control blocked dependency build programs with OS error 4551. No current Rust test execution or successful release build was demonstrated.
- cargo-audit is unavailable on this host. No fresh advisory result was demonstrated.

## Tests present, without a current passing Rust run

There are 18 Rust test functions for Unix builds, 17 for Windows because the symlink-parent test is Unix-only:

- 7 crypto unit tests: matching/wrong codes, exporter mismatch, invalid/reflected points, code generation and discovery-tag compatibility.
- 5 chunker tests (4 on Windows): paths, nested round trip, corruption/resume, malformed layout/existing destination and Unix symlink parent.
- 3 loopback integration tests: text/wrong code, interrupted 50 MiB resume and authenticated consent with accept/decline/collision/wrong-code scenarios.
- 1 web router test: missing/bad token rejection, ZIP contents and upload-name handling. It calls the router in process, not an HTTPS listener.
- 1 CLI parsing test and 1 pairing-label test.

The resume integration test aborts a Tokio receiver task. It does not simulate a machine power loss. The consent integration test calls a callback; it does not press keys in a real terminal. No current test runner output confirms these Rust tests pass.

## Missing implementation or limitations visible in source

- No OS clipboard integration: clip reads an argument/stdin and writes stdout.
- No mandatory SAS comparison/confirmation step: SAS is displayed and transfer proceeds.
- No browser PAKE, trusted certificate provisioning, clean-URL session bootstrap or private credential-output opt-in. serve prints the bearer URL/QR to stderr; the page propagates location.search into requests and download links.
- Upload and staging directories use ordinary create_dir/create_dir_all and inherited permissions. Random names do not enforce owner-only access. No explicit private ACL or Unix 0700 setup was found.
- No directory-handle/no-follow traversal or active-transfer filesystem locking. Checks and later opens are separate, so concurrent local mutation is not fully prevented.
- No disk-space reservation or total-byte quota for CLI file receipt. Web upload quotas do not apply to QUIC receipt.
- Browser downloads and ZIP creation do not verify content hashes against the manifest. QUIC source reads do. Changing a shared file can therefore yield content different from the original browser manifest.
- No whole-directory atomic publication: files are published individually and directories are created earlier.
- No tracked CI workflow, installer, executable-signing configuration or release packaging pipeline was found in this repository.

Some omissions are intentional scope choices, not necessarily bugs; they must not be described as completed features.

## Claims not independently substantiated

WORKLOG.md says c2e9456 passed Linux builds, 18 Rust tests, a two-process transfer and a cargo-audit scan. No raw matching run logs, audit JSON or CI evidence were found among the tracked repository files or the searched non-build workspace files. Git history and test source confirm code exists, not that those runs occurred. Treat those Linux claims as historical reports, not independently verified passes. This audit neither proves nor disproves that they occurred.

The current dependency files match c2e9456 in Git. That does not prove a current clean advisory scan. Likewise, source comments and documentation do not establish an independent cryptographic review, phone test, multi-device LAN test, macOS validation or signed release.

## Work required to establish readiness

1. Compile the exact current revision on an approved host, run strict Clippy, all-target tests, documentation tests and release build; retain command output tied to the commit and toolchain.
2. Exercise the built CLI as separate processes, including consent, collisions, cancellation and restart/resume; compare bytes and inspect leftover state.
3. Verify actual terminal keys, real LAN discovery and transfers, and phone HTTPS downloads/uploads, certificate checking and expiry.
4. Run a current dependency audit and retain its complete results, including warnings.
5. Resolve the documented security design gaps appropriate to the intended use and obtain independent review of the custom authentication protocol.
