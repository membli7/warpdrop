# Warpdrop 1.0.0-rc.1

Warpdrop is a Rust 2021 command-line tool for direct file, directory and UTF-8 text transfers on a local network. The source includes a terminal progress view and an optional phone browser mode. No relay or account is required.

**Release candidate.** See [the Linux verification record](VERIFICATION.md) for tested inputs, logs and limitations. Native Windows compilation remains blocked by Application Control. Review [remaining checks](TASK.md) and [security limits](SECURITY.md) before sharing data.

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

A folder called photos arrives under incoming. Omit `--out` for Downloads/Warpdrop. Windows and Ubuntu WSL use the Windows Downloads known folder. Other systems default to ~/Downloads. Set WARPDROP_DOWNLOADS to an absolute Downloads parent to override discovery. Use a private output directory and keep other applications from modifying it during transfer. Fresh transfers refuse existing destinations. A successful session ends after one recipient. The short authentication string (SAS) is informational. The progress display can be brief and transfer does not wait for a comparison.

If multicast is unavailable or multiple senders appear, use the address displayed by the sender.

```sh
warpdrop send ./photos --port 4444 --streams 4 --chunk-size 1048576
warpdrop recv 4-cobalt-anvil --addr 192.168.1.10:4444 --out ./incoming
```

After pairing, the receiver shows the incoming file or folder name, byte count, and destination. Press Y to accept. Enter, N, Escape, or a 90-second timeout declines the offer before creating files. For an unattended file transfer, pass `--accept` to `warpdrop recv` to authorize that invocation. Use `--max-bytes 104857600` to reject offers over 100 MiB before creating output, including with `--accept`. The limit applies to the full manifest, including resumed files. It does not reserve space.

Use `--no-compress` to skip compression or `--quiet` for status lines on stderr. Piped input also selects plain output. Keep logs private because they can include pairing codes.

## Resume

Restart the sender with the same source, permissions and chunk size. Enter the new code on the receiver and keep the original output folder. The manifest fingerprint identifies the transfer independently of its temporary pairing code. A changed fingerprint starts a different transfer and may require an empty output folder.

The receiver keeps hidden state and staging files. On Unix it locks the output directory against another cooperating receiver. New directories start with owner-only access, and checkpoints and partial files start with mode 0600 or stricter. Published paths can inherit broader source permissions. It rechecks saved chunks, retries bad chunks up to three times and verifies each completed file before publishing it. The output filesystem must support hard links. Warpdrop checkpoints every eight chunks. After an interruption it resends unsaved or invalid chunks. Publication is per file, so a failed transfer can leave some complete files visible.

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

The HTTPS server replaces the QUIC offer for this command. Scan the QR privately. Verify the displayed certificate SHA-256 fingerprint before accessing the link. If verification is unavailable, use the CLI. The URL grants read and upload access until Ctrl+C or the 15-minute expiry. Use `--web-seconds 60` for a shorter session. By default, web mode requires a terminal on stderr. Only use `--allow-web-output` when redirecting stderr to a private destination.

The page removes the secret fragment from the address bar and holds it in memory. Scan again after reloading. Listings and uploads use a bearer header. Downloads use a POST form so the browser can stream the response without putting the token in the request URL. Keep the original link private. The sender verifies file chunks before streaming them. If a file changes, a partial download may remain. Discard failed downloads.

The browser lists files individually and can download a folder as a streamed ZIP. Browser uploads go into Downloads/Warpdrop with a random prefix to prevent collisions. UTF-8 files with a lowercase .txt extension keep that extension. Other uploads get a final .upload suffix. No uploads are launched. Uploads are limited to 32 MiB each and a 512 MiB session budget rounded up per MiB. The web page has no external dependencies.

## Android test on this Windows computer

Direct web mode still presents a self-signed LAN certificate. For the temporary Chrome test, run `node tools/phone-test.cjs --public-synthetic-test` in the project root and open the printed loopback page privately. This helper uses this machine's Ubuntu WSL, verified Linux executable, npm QR library and local cloudflared installation. It requires internet access. It binds Warpdrop to loopback and publishes a short-lived Cloudflare URL through a restricted gateway. The helper encrypts file bytes in both directions with AES-256-GCM inside HTTPS. Cloudflare can see metadata and the session authorization header and could modify the delivered web app. Do not use personal files. Keep the QR and browser link private.

The gateway shares only a generated Warpdrop-test.txt and accepts the same bytes back under a fixed filename. It closes after a match or session expiry. A successful return verifies the file in Windows Downloads/Warpdrop. No root certificates, firewall rules or browser exceptions are needed for this route.

For a local encrypted round trip without publishing a tunnel, run `python3 -B tools/check-phone.py --binary target/release/warpdrop` after the Linux release build in Ubuntu with Python cryptography and Node 22. It uses a temporary Downloads folder.

## Session protection

Both `send` and `recv` accept `--honeypot`, `--decoy-ports 8080,8443,2222`, `--max-bytes 10737418240` and `--audit-log ./warpdrop-audit.jsonl`. The values shown are defaults. HTTPS enables the honeypot automatically. Use `--honeypot=false` to disable the extra listeners and web traps. Loopback HTTPS keeps the decoys on loopback. Occupied ports are skipped.

One decoy hit or three failed credentials block the source IP for 30 minutes within this process. A valid web credential binds to the first client IP for repeat requests. A second IP presenting it trips the failsafe. Clients behind a shared gateway may look identical.

The byte cap covers the offered content and cumulative transfer data including retries, repeated downloads, ZIP overhead and uploads. A receiver creates a canary after consent and before staging. HTTPS monitors its upload inbox. Keep the canary untouched. On a security trip, Warpdrop stops the session, reports the cause and exits with code 42. Check the audit log and any read-only evidence under `.warpdrop-quarantine-*` before starting another session. Early manifest rejection can occur before any output exists.

## Limits and checks

- IPv4 discovery uses random mDNS instance names. No password hash is advertised.
- Paths use UTF-8 and portable components. The transfer tree rejects symlinks, Windows reparse points, special files, reserved device names and duplicate lowercase paths. Use trusted parent directories. Unix rwx bits or Windows read-only status are preserved where supported. Timestamps, ACLs and ownership are omitted.
- Default chunks are 1 MiB. The maximum is 16 MiB. Up to 32 streams are supported. A manifest may describe up to 100,000 entries and 250,000 chunks. Its encoded size must fit within the chunk size plus 64 KiB. If the manifest is too large, increase `--chunk-size` or split the transfer. Before decoding the manifest, the receiver limits its frame to 16 MiB plus 64 KiB.
- For the complete Linux run, install cargo-audit, Node 22+ and Python 3.11+ with cryptography alongside Rust and run `bash tests/verify-linux.sh`. It uses temporary synthetic data, opens local listeners and takes at least 90 seconds for the consent timeout. Set `WARPDROP_TEST_MDNS=1` to include same-host discovery. Results go to `target/verification`.
- Run `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --no-fail-fast` and `cargo build --locked --release`.
- Run `node tests/web-ui.test.mjs` for the standalone UI tests. The optional `node tests/web-preview.mjs` preview binds to loopback for five minutes with sample metadata only. It does not test HTTPS or actual transfers.
