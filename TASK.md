# Warpdrop implementation gates

Do not advance until the current step passes `cargo test`.

## Step 1: implemented, verification blocked

- [x] Rust 2021 library scaffold and embedded wordlist.
- [x] Code generation/validation and requested discovery tag.
- [x] Ristretto SPAKE2, EKM-salted HKDF, role-separated HMAC and SAS.
- [x] Tests: matching/wrong codes, tampered EKM, reflected confirmation,
      invalid/identity points, wordlist uniqueness and code validation.
- [x] Format and pass `cargo fmt --all -- --check`.
- [ ] Compile and pass `cargo test`.

On 2026-12-15, stable Rust and Cargo 1.100.1 were active for x86_64-pc-windows-msvc.
Cargo parsed the manifest. Offline dependency resolution failed on `anyhow`
and the session proxy refused access to index.crates.io on retry. A minimal
Rust executable also failed to link because `link.exe` was unavailable.
Install MSVC C++ build tools with the Windows SDK and run `cargo test`
with registry access. No unit tests have run yet.

## Step 2: pending Step 1 test gate

- [ ] Deterministic manifest/walker, permissions, empty files/directories.
- [ ] Portable traversal rejection and symlink containment.
- [ ] BLAKE3 chunk/file hashing, adaptive zstd and positioned writes.
- [ ] Durable atomic resume state and revalidation of existing disk chunks.
- [ ] Round-trip, traversal, corruption and resume tests pass.

## Step 3: pending Step 2 test gate

- [ ] Quinn TLS, ephemeral P-256 certificates and ring startup initialization.
- [ ] Stream 0 PAKE with EKM, authentication failure close and timeouts.
- [ ] Bounded framing, parallel workers, chunk ACK/retry, mDNS.
- [ ] 50 MB interrupted-transfer integration test with resume and final hashes.

## Step 4: pending Step 3 test gate

- [ ] CLI send/recv/clip, in-memory clipboard payloads.
- [ ] TUI metrics, terminal restoration and quiet/non-TTY fallback.
- [ ] HTTPS token authorization, QR, embedded UI, ZIP downloads and uploads.
- [ ] Handler tests, clippy with warnings denied, tests and release build.

## Security review required before release

The requested public hash of a short code is an offline dictionary oracle.
It does not hide the pairing code. Use an independent random discovery ID
communicated alongside the password, or change the password entropy design.

The custom PAKE requires independent review/reference vectors. The implemented
shared-secret derivation hashes the ordered public transcript, DH result and password scalar
before the requested EKM-salted HKDF. This protocol choice must be reviewed
and frozen for interoperability before transport implementation.

Self-signed browser HTTPS plus a bearer URL does not provide the CLI's
PAKE-authenticated trust model. Define certificate verification or authenticated
browser key exchange before claiming equivalent browser E2EE.

This is an unverified library foundation, not a working transfer application
or a production-ready binary.
