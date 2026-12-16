# Security review of Warpdrop 1.0.0-rc.1

This developer review covers the local changes tested in [VERIFICATION.md](VERIFICATION.md). Earlier WORKLOG entries describe other snapshots. No independent cryptographic assessment or production sign-off has been completed.

## Phone test and monitoring boundaries

The optional Cloudflare test gateway exposes only a generated sample. The OS random source supplies two independent 256-bit keys in the QR fragment. The page clears the fragment and sends a SHA-256 digest of the key material as its bearer credential. The local Warpdrop token stays on the computer. The gateway seals the download once. The page uses a fresh random 96-bit nonce on each return. Both directions authenticate distinct labels with 128-bit AES-GCM tags. Only one matching authenticated return can reach storage. The gateway limits concurrent handlers to eight and sets an eight-second socket timeout.

This protects file bytes from passive inspection at the proxy. The proxy can still observe request timing, sizes and the derived bearer token. A malicious or compromised web delivery path can replace JavaScript and capture keys. The desktop check of the public page cannot authenticate future responses on the phone. Keep this feature synthetic-only. Files saved to Downloads are plaintext. Ordinary direct LAN web sessions continue to use TLS and bearer access. Never bypass a certificate warning for sensitive data.

The existing web listeners recognize three decoy paths and count rejected requests. Reports contain session counts without request contents. Counts are sampled at powers of two. These alerts cannot detect traffic to other devices, establish malicious intent or prevent network flooding. No additional network listener is required for the decoys.

## Release blockers

1. **High, unverified authentication protocol.** The custom Ristretto construction derives role masks by hashing distinct labels to group points. Its SHA-256 transcript includes the ordered public messages, unmasked DH product and password scalar. HKDF uses the QUIC exporter as salt. HMAC confirmations use separate sender and receiver labels. Only successful confirmation permits application data. The TLS verifier checks signatures but delegates peer identity to this exchange. Any future path around that exchange would break authentication. Obtain independent review and interoperable test vectors before using sensitive data. This construction does not claim RFC 9382 wire compatibility.
2. **High, browser endpoint identity.** Anyone who obtains the URL can read and upload. An attacker presenting another certificate could obtain the token if the user accepts it without verifying the fingerprint. The browser mode has no PAKE. Use the CLI for confidential transfers. The initial fragment link can remain in scanner records, screenshots, extensions or history despite immediate replacement. A public HTML shell reads the fragment, so certificate verification must precede loading it. No session cookie is used. Direct LAN mode has no automatic public certificate trust. The optional synthetic phone test uses a temporary public HTTPS endpoint with Cloudflare as a trusted intermediary. Only the generated sample should cross that endpoint.
3. **High, platform coverage.** Windows Application Control blocked dependency programs. Repeat the complete test suite on approved Windows and macOS hosts. Test actual filesystem permissions, multicast, interruptions and certificate display on a phone. Preserve host security settings.
4. **Medium, local filesystem races.** Component checks reject links and paths outside the root at inspection time. They cannot prevent all swaps by a concurrent local writer. Limit use to an exclusively controlled source and destination. The advisory Unix directory lock only coordinates receivers using that same output root. It cannot prevent hostile local changes. New native Unix inboxes and staging directories request 0700 or stricter. WSL paths on Windows drives use Windows filesystem permissions. Existing output directories and Windows ACLs remain user-managed. Handle-relative no-follow traversal remains open. Staged files and checkpoints are plaintext at rest.
5. **Medium, resource exhaustion.** A peer with the code can offer a large transfer. Frame, count and decompression limits restrict individual allocations but CLI receipt is uncapped unless the operator sets `--max-bytes`. This logical size limit does not reserve space or count filesystem overhead. A first connection can consume the single-use invitation. Transfers can wait for an unresponsive peer. Do not expose the listener to the internet.

## Changes made during review

- Removed password-derived tags from mDNS advertisements. With 276 distinct words and nine digits only 685,584 codes are possible. Publishing four bytes of SHA-256 supplies a cheap offline guess check. The compatibility helper remains tested and unused in discovery. Direct addressing selects a sender when multiple advertisements are present.
- Bounded frames, upload bodies, concurrent uploads and download streams, session upload budget and web lifetime. Browser text uses textContent. The HTML shell and authorized responses disallow framing and external resources, suppress referrers and request no storage. Uploaded names cannot select paths or overwrite existing files.
- Rejected reflected PAKE shares, malformed encodings, reserved filenames, multiple roots, unexpected offsets, ambiguous names, oversized manifests and special permission bits. QUIC, HTTPS file and ZIP paths check each outgoing chunk against the manifest. A stream error may follow earlier verified bytes. Keep shared files unchanged.
- Added a corruption test for checkpoint recovery and a 50 MiB interrupted loopback test that checks transmitted chunk counts on the second run.

## Supply chain

See [current advisory evidence](VERIFICATION.md). The direct futures-util dependency reuses the previously locked version to propagate streaming errors. Ratatui 0.30.2 and axum-server 0.8.0 remove the old paste and rustls-pemfile dependencies and bring in lru 0.18.5. The historical audit applies only to the older lockfile.

The QUIC builders and signature verifier share the configured rustls provider. The locked rustls 0.23.49 source marks ring::default_provider deprecated since 0.23.48 for missing post-quantum algorithms. The single scoped expectation retains that constructor for compatibility. No provider migration or post-quantum protection is claimed.

## Relevant source

- src/crypto/mod.rs and src/transport/mod.rs implement key agreement, connection authentication and wire limits.
- src/chunker/mod.rs implements filesystem handling, whole-file verification and checkpoint validation.
- src/web/mod.rs and src/web/index.html implement HTTPS bearer access, upload isolation and the browser UI.
