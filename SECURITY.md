# Security review of Warpdrop 1.0.0-rc.1

Review date 2026-12-16. Scope includes the source tree, dependency lockfile and local checks listed in TASK.md. This is a developer review. The complete program did not build in the current Windows environment. No independent cryptographic assessment, full dependency advisory scan, network penetration test or production sign-off was completed.

## Release blockers

1. **High, unverified authentication protocol.** The custom Ristretto construction derives role masks by hashing distinct labels to group points. Its SHA-256 transcript includes the ordered public messages, unmasked DH product and password scalar. HKDF uses the QUIC exporter as salt. HMAC confirmations use separate sender and receiver labels. Only successful confirmation permits application data. The TLS verifier checks signatures but delegates peer identity to this exchange. Any future path around that exchange would break authentication. Obtain independent review and interoperable test vectors before using sensitive data. This construction does not claim RFC 9382 wire compatibility.
2. **High, browser endpoint identity.** Anyone who obtains the URL can read and upload. An attacker presenting another certificate could obtain the token if the user accepts it without verifying the fingerprint. The browser mode has no PAKE. Use the CLI for confidential transfers. Token-bearing URLs can remain in browser history. No automatic public certificate trust is configured.
3. **High, unverified binary.** Windows Code Integrity blocked dependency programs. Repeat the complete test suite on approved Windows, Linux and macOS development hosts. Test actual filesystem permissions, multicast, interruptions and certificate display on a phone. Preserve host security settings.
4. **Medium, local filesystem races.** Component checks reject links and paths outside the root at inspection time. They cannot prevent all swaps by a concurrent local writer. Limit use to an exclusively controlled source and destination. Before supporting untrusted local writers use platform-specific directory handles and no-follow operations, and lock active transfers. Staged files and checkpoints are plaintext at rest.
5. **Medium, resource exhaustion.** A peer with the code can offer a large transfer. Frame, count and decompression limits restrict individual allocations but no disk-space reservation or complete peer quota is enforced. A first connection can consume the single-use invitation. Transfers can wait for an unresponsive peer. Do not expose the listener to the internet.

## Changes made during review

- Removed password-derived tags from mDNS advertisements. With 276 distinct words and nine digits only 685,584 codes are possible. Publishing four bytes of SHA-256 supplies a cheap offline guess check. The compatibility helper remains tested and unused in discovery. Direct addressing selects a sender when multiple advertisements are present.
- Bounded frames, upload bodies, concurrent upload/ZIP work, session upload budget and web lifetime. Browser text uses textContent. Responses disallow framing and external resources, suppress referrers and request no storage. Uploaded names cannot select paths or overwrite existing files.
- Rejected reflected PAKE shares, malformed encodings, reserved filenames, multiple roots, unexpected offsets, ambiguous names, oversized manifests and special permission bits. Source files are rehashed by chunk in QUIC mode. Keep shared files unchanged during browser transfers.
- Added a corruption test for checkpoint recovery and a 50 MiB interrupted loopback test that checks transmitted chunk counts on the second run.

## Supply chain

All 225 cached registry archive files matched the SHA-256 values in Cargo.lock. This verifies consistency with the lockfile only. The locked quinn-proto 0.11.19 is above the patched floor 0.11.14 for [RUSTSEC-2026-0037](https://rustsec.org/advisories/RUSTSEC-2026-0037.html). cargo-audit was unavailable. A current RustSec database scan and human dependency review remain required before release.

## Relevant source

- src/crypto/mod.rs and src/transport/mod.rs implement key agreement, connection authentication and wire limits.
- src/chunker/mod.rs implements filesystem handling, whole-file verification and checkpoint validation.
- src/web/mod.rs and src/web/index.html implement HTTPS bearer access, upload isolation and the browser UI.
