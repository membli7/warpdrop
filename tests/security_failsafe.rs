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
        Ok(())
    };
    timeout(Duration::from_secs(15), c.supervise(job)).await??;
    timeout(Duration::from_millis(100), async {
        while c.active_tarpits() != 0 || TcpStream::connect(addr).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    verify_audit(&log)?;
    assert_eq!(fs::read_to_string(log)?.lines().count(), 71);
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
    frame(&mut tx, 3, &serde_json::to_vec(&source.manifest)?).await?;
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
