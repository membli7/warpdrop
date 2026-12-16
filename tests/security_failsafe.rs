use anyhow::{ensure, Context, Result};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpSocket, TcpStream},
    process::Command,
    time::timeout,
};
use warpdrop::{
    chunker::Source,
    crypto::{Pake, Role},
    security::{verify_audit, FailsafeController},
    transport::{listen, protected_report, receive, report, send, Offer},
};
const CODE: &str = "4-cobalt-anvil";
async fn port() -> Result<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await?
        .local_addr()?
        .port())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tarpit_cap_does_not_starve_quic() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let log = tmp.path().join("log");
    let c = FailsafeController::new(1024, &log, true)?;
    let p = port().await?;
    assert_eq!(c.decoys(&[p], true).await?, [p]);
    let addr = SocketAddr::from(([127, 0, 0, 1], p));
    let mut sockets = Vec::new();
    let attacker = Ipv4Addr::new(127, 0, 0, 2);
    let mut started = None;
    let job = async {
        for _ in 0..70 {
            let socket = TcpSocket::new_v4()?;
            socket.bind((attacker, 0).into())?;
            sockets.push(socket.connect(addr).await?);
        }
        assert_eq!(sockets[0].read_u8().await?, b'H');
        assert_eq!(sockets.last_mut().unwrap().read(&mut [0; 1]).await?, 0);
        assert_eq!(c.active_tarpits(), 64);
        assert!(c.blocked(attacker.into()));
        let ep = listen(0)?;
        let peer = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
        let (tx, rx) = tokio::join!(
            send(
                &ep,
                CODE,
                Offer::Text("legitimate".into()),
                1,
                false,
                protected_report(c.clone())
            ),
            receive(peer, CODE, None, 1, report(), |_| unreachable!())
        );
        tx?;
        assert_eq!(rx?.as_deref(), Some("legitimate"));
        started = Some(tokio::time::Instant::now());
        Err::<(), _>(c.trip("shutdown test"))
    };
    let result = timeout(Duration::from_secs(15), c.supervise(job)).await?;
    assert!(result.is_err());
    assert_eq!(c.reason(), Some("shutdown test"));
    let deadline = started.unwrap() + Duration::from_millis(100);
    tokio::time::timeout_at(deadline, async {
        while c.active_tarpits() != 0 || TcpStream::connect(addr).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(tokio::time::Instant::now() <= deadline);
    verify_audit(&log)?;
    assert_eq!(fs::read_to_string(log)?.lines().count(), 72);
    Ok(())
}

async fn frame(tx: &mut quinn::SendStream, kind: u8, data: &[u8]) -> Result<()> {
    tx.write_all(&[kind]).await?;
    tx.write_all(&(data.len() as u32).to_be_bytes()).await?;
    tx.write_all(data).await?;
    Ok(())
}
async fn read(rx: &mut quinn::RecvStream, kind: u8) -> Result<Vec<u8>> {
    let mut header = [0; 5];
    rx.read_exact(&mut header).await?;
    ensure!(header[0] == kind);
    let mut bytes = vec![0; u32::from_be_bytes(header[1..].try_into()?) as usize];
    rx.read_exact(&mut bytes).await?;
    Ok(bytes)
}
fn find(dir: &Path, needle: &str) -> Result<PathBuf> {
    fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(needle))
        .context("missing evidence")
}

// Use a real exporter-bound handshake. The normal sender validates its source
// and therefore cannot produce a malformed manifest for these receiver tests.
async fn receiver_case(case: &str) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let out = tmp.path().join("out");
    let log = tmp.path().join("audit");
    let path = tmp.path().join("sample");
    fs::write(&path, b"fixture")?;
    let mut source = Source::build(path, 32).await?;
    if case == "unsafe rel_path" {
        Arc::make_mut(&mut source.manifest).files[0].rel_path = "../escape.txt".into();
    }
    let ep = listen(0)?;
    let addr = format!("127.0.0.1:{}", ep.local_addr()?.port());
    let decoy = port().await?;
    let child = Command::new(env!("CARGO_BIN_EXE_warpdrop"))
        .kill_on_drop(true)
        .args([
            "recv",
            CODE,
            "--quiet",
            "--accept",
            "--addr",
            &addr,
            "--honeypot",
            "--decoy-ports",
            &decoy.to_string(),
            "--max-bytes",
            if case == "--max-bytes" { "6" } else { "100" },
        ])
        .arg("--out")
        .arg(&out)
        .arg("--audit-log")
        .arg(&log)
        .stderr(Stdio::piped())
        .spawn()?;
    let conn = ep.accept().await.context("closed")?.await?;
    let (mut tx, mut rx) = conn.accept_bi().await?;
    let pake = Pake::start(Role::Sender, CODE)?;
    frame(&mut tx, 1, &pake.message()).await?;
    let mut ekm = [0; 32];
    conn.export_keying_material(&mut ekm, b"warpdrop-channel-bind", b"")
        .unwrap();
    let session = pake.finish(read(&mut rx, 1).await?.try_into().unwrap(), &ekm)?;
    frame(&mut tx, 2, &session.confirmation()).await?;
    session.verify(&read(&mut rx, 2).await?.try_into().unwrap())?;
    frame(&mut tx, 3, &serde_json::to_vec(&*source.manifest)?).await?;
    if case == "canary" || case == "HASH_MISMATCH" {
        read(&mut rx, 4).await?;
        assert!(find(&out, ".part")?.join("0").exists());
        if case == "canary" {
            fs::write(find(&out, ".warpdrop-canary-")?, "modified")?;
        } else {
            let (mut data, mut ack) = conn.open_bi().await?;
            for i in 0..6 {
                frame(&mut data, 16, &[0; 12]).await?;
                if i < 5 {
                    assert_eq!(read(&mut ack, 17).await?, [0, 0, 0, 0, 1]);
                }
            }
        }
    }
    let result = timeout(Duration::from_secs(3), child.wait_with_output()).await??;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(42), "{stderr}");
    assert!(stderr.contains(case), "{stderr}");
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, decoy))
        .await
        .is_err());
    verify_audit(&log)?;
    let events = fs::read_to_string(log)?;
    assert!(events.contains("FAILSAFE_TRIPPED") && events.contains(case));
    assert!(!tmp.path().join("escape.txt").exists());
    assert!(!out.join("sample").exists());
    if case == "canary" || case == "HASH_MISMATCH" {
        let quarantine = find(&out, ".warpdrop-quarantine-")?;
        assert_eq!(fs::read_dir(&out)?.count(), 1);
        assert!(find(&quarantine, ".part")?
            .join("0")
            .metadata()?
            .permissions()
            .readonly());
        assert!(find(&quarantine, ".state")?
            .metadata()?
            .permissions()
            .readonly());
    }
    Ok(())
}
#[tokio::test]
async fn authenticated_traversal_and_quota() -> Result<()> {
    for case in ["unsafe rel_path", "--max-bytes"] {
        timeout(Duration::from_secs(12), receiver_case(case)).await??;
    }
    Ok(())
}
#[tokio::test]
async fn canary_tamper_aborts_stalled_transfer() -> Result<()> {
    timeout(Duration::from_secs(12), receiver_case("canary")).await?
}
#[tokio::test]
async fn hash_mismatch_flood() -> Result<()> {
    timeout(Duration::from_secs(12), receiver_case("HASH_MISMATCH")).await?
}

#[derive(Debug)]
struct Pinned(String);
impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        if format!("{:x}", sha2::Sha256::digest(cert.as_ref())) != self.0 {
            return Err(rustls::Error::General("wrong certificate".into()));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[test]
fn https_honeypot_and_shared_tcp_blocklist() -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream as Client;
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir()?;
    let log = tmp.path().join("log");
    let sample = tmp.path().join("sample");
    fs::write(&sample, "private")?;
    let trap = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let mut server = Server(
        std::process::Command::new(env!("CARGO_BIN_EXE_warpdrop"))
            .arg("send")
            .arg(sample)
            .args([
                "--web",
                "--web-loopback",
                "--allow-web-output",
                "--web-seconds",
                "45",
                "--decoy-ports",
                &trap.port().to_string(),
                "--audit-log",
            ])
            .arg(&log)
            .env("WARPDROP_DOWNLOADS", tmp.path())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut lines = BufReader::new(server.0.stderr.take().unwrap()).lines();
    let url = lines
        .by_ref()
        .find_map(|l| l.ok()?.strip_prefix("https://").map(str::to_owned))
        .context("no link")?;
    let (addr, token) = url.split_once("/#").context("link format")?;
    let digest = lines.next().context("no fingerprint")??;
    let pin = digest
        .strip_prefix("Verify certificate SHA-256: ")
        .context("missing fingerprint")?;
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(warpdrop::transport::tls_provider()?)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(pin.into())))
            .with_no_client_auth(),
    );
    let get = |path: &str| -> Result<String> {
        let socket = Client::connect(addr)?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        let conn = rustls::ClientConnection::new(config.clone(), Ipv4Addr::LOCALHOST.into())?;
        let mut tls = rustls::StreamOwned::new(conn, socket);
        write!(tls,"GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n")?;
        let mut bytes = Vec::new();
        // The trap emits one HTTP chunk per byte. Read only the marker here.
        let mut body = String::new();
        let mut reader = BufReader::new(tls);
        loop {
            let n = reader.read_until(b'\n', &mut bytes)?;
            if n == 0 || bytes.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let headers = String::from_utf8(bytes)?;
        if path == "/.env" {
            for _ in 0.."CANARY_KEY_ID=".len() {
                let mut line = String::new();
                reader.read_line(&mut line)?;
                ensure!(line.trim() == "1", "expected a single tarpit byte");
                let mut chunk = [0; 3];
                reader.read_exact(&mut chunk)?;
                body.push(chunk[0] as char);
            }
            assert_eq!(body, "CANARY_KEY_ID=");
        }
        Ok(headers)
    };
    assert!(get("/.env")?.starts_with("HTTP/1.1 200"));
    assert!(get("/files")?.starts_with("HTTP/1.1 403"));
    let mut socket = Client::connect(trap)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut first = [0; 1];
    socket.read_exact(&mut first)?;
    assert_eq!(first, *b"H");
    verify_audit(&log)?;
    let events = fs::read_to_string(log)?;
    assert_eq!(events.matches("PROBE").count(), 2);
    assert_eq!(events.matches("BLOCK").count(), 1);
    assert!(!events.contains(token));
    Ok(())
}

#[tokio::test]
async fn spake_failures_block_before_next_handshake() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let log = tmp.path().join("log");
    let path = tmp.path().join("sample");
    fs::write(&path, "fixture")?;
    let offer = Offer::Files(Arc::new(Source::build(path, 32).await?));
    let ep = listen(0)?;
    let addr = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
    let c = FailsafeController::new(100, &log, false)?;
    let job = send(&ep, CODE, offer, 1, false, protected_report(c.clone()));
    let check = async {
        for _ in 0..3 {
            assert!(receive(
                addr,
                "5-cobalt-anvil",
                None,
                1,
                report(),
                |_| unreachable!()
            )
            .await
            .is_err());
        }
        while !c.blocked(Ipv4Addr::LOCALHOST.into()) {
            tokio::task::yield_now().await;
        }
        assert!(c.cleared());
        assert!(receive(addr, CODE, None, 1, report(), |_| unreachable!())
            .await
            .is_err());
        let events = fs::read_to_string(&log)?;
        assert_eq!(events.matches("AUTH_FAILURE").count(), 3);
        assert_eq!(events.matches("BLOCK").count(), 1);
        verify_audit(&log)
    };
    timeout(Duration::from_secs(10), async {
        tokio::select! {r=job=>{r?;anyhow::bail!("unexpected completion")},r=check=>r}
    })
    .await?
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_escape_trips_before_writing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("sample");
    let out = tmp.path().join("out");
    let outside = tmp.path().join("outside");
    fs::write(&path, "fixture")?;
    fs::create_dir(&out)?;
    std::os::unix::fs::symlink(&outside, out.join("sample"))?;
    let ep = listen(0)?;
    let c = FailsafeController::new(100, &tmp.path().join("audit"), false)?;
    let addr = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
    let offer = Offer::Files(Arc::new(Source::build(path, 32).await?));
    let (tx, rx) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            send(&ep, CODE, offer, 1, false, report()),
            c.supervise(receive(
                addr,
                CODE,
                Some(out.clone()),
                1,
                protected_report(c.clone()),
                |_| Ok(true)
            ))
        )
    })
    .await?;
    assert!(tx.is_err() && rx.is_err());
    assert!(c.reason().unwrap().contains("unsafe destination"));
    assert!(!outside.exists());
    assert!(out.join("sample").is_symlink());
    Ok(())
}
