# Warpdrop 1.0.0-rc.1

**Evidence:** [VERIFICATION.md](VERIFICATION.md) distinguishes implementation from observed test results. Earlier Linux success reports in the Markdown have not been independently substantiated with run artifacts in this checkout.

Warpdrop is a Rust 2021 command-line tool for direct file, directory and UTF-8 text transfers on a local network. The source includes a terminal progress view and an optional phone browser mode. No relay or account is required.

**Release status**  Release candidate; not approved for production. The verification record for commit `c2e9456` reports a successful Linux release build, 18 Rust tests, five JavaScript tests and a byte-identical CLI loopback transfer. The current source (`4461fac`) includes later TLS-provider changes that still require full validation. Native Windows checks remain blocked by Application Control. See [TASK.md](TASK.md) for results by revision and the remaining gates, and [SECURITY.md](SECURITY.md) before transferring sensitive data.

## First transfer

Build with stable Rust, a native C/C++ compiler and the appropriate platform SDK. Run `cargo build --locked --release`. The executable goes in `target/release`. Run it from there or put it on PATH.

On the sending computer, inspect the source without starting a network listener, then offer it.

```sh
warpdrop inspect ./photos
warpdrop send ./photos
```

Share the freshly generated code privately. On the other computer, substitute the real code for the example below.

```sh
warpdrop recv 4-cobalt-anvil --out ./incoming
```

A folder called photos arrives under incoming. Use a private output directory and keep other applications from modifying it during transfer. Fresh transfers refuse existing destinations. A successful session ends after one recipient. Compare the SAS displayed on both terminals over a separate trusted channel. The SAS is informational and does not pause the transfer.

If multicast is unavailable or multiple senders appear, use the address displayed by the sender.

```sh
warpdrop send ./photos --port 4444 --streams 4 --chunk-size 1048576
warpdrop recv 4-cobalt-anvil --addr 192.168.1.10:4444 --out ./incoming
```

After pairing, the receiver shows the incoming file or folder name, byte count, and destination. Press Y to accept. Enter, N, Escape, or a 90-second timeout declines the offer before creating files. For an unattended file transfer, pass `--accept` to `warpdrop recv` to authorize that invocation. Existing destination files remain protected.

Use `--no-compress` to skip compression or `--quiet` for status lines on stderr. Piped input also selects plain output. Keep logs private because they can include pairing codes.

## Resume

Restart the sender with the same source, permissions and chunk size. Enter the new code on the receiver and keep the original output folder. The manifest fingerprint identifies the transfer independently of its temporary pairing code. A changed fingerprint starts a different transfer and may require an empty output folder.

The receiver keeps hidden state and staging files. It rechecks saved chunks, retries bad chunks up to three times and verifies each completed file before publishing it. The output filesystem must support hard links. Up to seven recently verified chunks can need retransmission after a crash. Publication is per file, so a failed transfer can leave some complete files visible.

## Text

```sh
warpdrop clip send "Meeting starts at nine"
warpdrop clip recv 4-cobalt-anvil
```

Without an argument, clip send reads stdin to EOF. The receiver writes the original UTF-8 bytes to stdout without an extra newline. The limit is 8 MiB. No operating-system clipboard API is called. Prefer stdin for secrets because shell history can retain arguments.

## Browser mode

```sh
warpdrop send ./photos --web
```

The HTTPS server replaces the QUIC offer for this command. Scan the QR privately. Verify the displayed certificate SHA-256 fingerprint before accessing the link. If verification is unavailable, use the CLI. The URL grants access to read and upload until Ctrl+C or the 15-minute expiry. Avoid forwarding it or storing it in shared logs.

The browser lists files individually and can download a folder as a streamed ZIP. Uploaded files go in a new randomly named inbox in the current directory with a random prefix and .upload suffix. No uploads are launched. Uploads are limited to 32 MiB each and a 512 MiB session budget rounded up per MiB. The web page has no external dependencies.

## Limits and checks

- IPv4 discovery uses random mDNS instance names. No password hash is advertised.
- Paths use UTF-8 and portable components. Symlinks, Windows reparse points, special files, device names and case collisions are rejected. Unix rwx bits or Windows read-only status are preserved where supported. Timestamps, ACLs and ownership are omitted.
- Default chunks are 1 MiB. The maximum is 16 MiB. Up to 32 streams are supported. A manifest may describe up to 100,000 entries and 250,000 chunks and must fit a 32 MiB frame.
- Run `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --no-fail-fast` and `cargo build --locked --release`.
- Run `node tests/web-ui.test.mjs` for the standalone UI tests. The optional `node tests/web-preview.mjs` preview binds to loopback for five minutes with sample metadata only. It does not test HTTPS or actual transfers.
