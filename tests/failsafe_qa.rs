use anyhow::{Context, Result};
use std::{fs, net::Ipv4Addr, path::Path, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use warpdrop::{
    chunker::Source,
    crypto::{Pake, Role},
    security::{verify_audit, FailsafeController},
    transport::{listen, protected_report, receive},
};

#[path = "common/wire.rs"]
mod wire;
use wire::{frame, read};

const CODE: &str = "4-cobalt-anvil";

#[derive(Clone, Copy, PartialEq)]
enum Trigger {
    Quota,
    Mismatch,
    Modify,
    Delete,
    HandshakeQuota,
}

fn check_readonly(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    assert!(
        meta.permissions().readonly(),
        "{} is writable",
        path.display()
    );
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            check_readonly(&entry?.path())?;
        }
        // Restore owner access only for cleanup of this temporary fixture.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

async fn exercise(trigger: Trigger) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let out = tmp.path().join("out");
    let log = tmp.path().join("warpdrop-audit.jsonl");
    let file = tmp.path().join("sample");
    fs::write(&file, b"abcdefgh")?;
    let manifest = Source::build(file, 4).await?.manifest;
    let stem = format!(".warpdrop-{}", manifest.transfer_id);
    let part = format!("{stem}.part/0");
    let state = format!("{stem}.state");
    let limit = if trigger == Trigger::Mismatch { 100 } else { 8 };
    let c = FailsafeController::new(limit, &log, true)?;
    let local = Ipv4Addr::LOCALHOST;
    let (addr, listener) = c.loopback_decoy(local.into()).await?;
    let ep = listen(0)?;
    let receiver = c.supervise(receive(
        (local, ep.local_addr()?.port()).into(),
        CODE,
        Some(out.clone()),
        1,
        protected_report(c.clone()),
        |_| Ok(true),
    ));
    let peer = async {
        let conn = ep.accept().await.context("listener closed")?.await?;
        let (mut tx, mut rx) = conn.accept_bi().await?;
        let pake = Pake::start(Role::Sender, CODE)?;
        frame(&mut tx, 1, &pake.message()).await?;
        let mut ekm = [0; 32];
        conn.export_keying_material(&mut ekm, b"warpdrop-channel-bind", b"")
            .unwrap();
        let session = pake.finish(read(&mut rx, 1).await?.try_into().unwrap(), &ekm)?;
        session.verify(&read(&mut rx, 2).await?.try_into().unwrap())?;
        assert!(!c.cleared());
        if trigger == Trigger::HandshakeQuota {
            // The receiver still holds its session key until our confirmation.
            // Check the trip itself, before supervise can run its cleanup.
            assert!(c.charge(limit + 1).is_err());
            assert!(c.cleared());
        } else {
            frame(&mut tx, 2, &session.confirmation()).await?;
            frame(&mut tx, 3, &serde_json::to_vec(&*manifest)?).await?;
            assert_eq!(read(&mut rx, 4).await?, [0]);
            let (mut data, mut ack) = conn.open_bi().await?;
            frame(&mut data, 16, b"\0\0\0\0\0abcd").await?;
            assert_eq!(read(&mut ack, 17).await?, [0; 5]);
            assert!(out.join(&part).is_file() && out.join(&state).is_file());
            assert!(c.reason().is_none());
            let canary = fs::read_dir(&out)?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .find(|path| {
                    path.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        name.starts_with(".warpdrop-canary-") && name.ends_with(".txt")
                    })
                })
                .context("missing canary")?;
            match trigger {
                Trigger::Modify => fs::write(canary, b"changed")?,
                Trigger::Delete => fs::remove_file(canary)?,
                Trigger::Quota | Trigger::Mismatch => {
                    // A retry counts against the byte budget. The first bad
                    // chunk brings usage to exactly eight bytes.
                    let tolerated = if trigger == Trigger::Quota { 1 } else { 5 };
                    for _ in 0..tolerated {
                        frame(&mut data, 16, b"\0\0\0\x01\0oops").await?;
                        assert_eq!(read(&mut ack, 17).await?, [0, 0, 0, 1, 1]);
                        assert!(c.reason().is_none());
                    }
                    frame(&mut data, 16, b"\0\0\0\x01\0oops").await?;
                }
                Trigger::HandshakeQuota => unreachable!(),
            }
            // No more data or explicit canary checks. Only the watchdog can
            // detect tampering while this stream is idle.
            let close = timeout(Duration::from_millis(1500), conn.closed()).await?;
            assert_security_close(close);
            return Ok::<_, anyhow::Error>(());
        }
        // Cancellation can drop the pending handshake before Quinn transmits
        // the endpoint close code. Require peer-visible closure and no manifest.
        let closed = timeout(Duration::from_millis(1500), rx.read(&mut [0; 1])).await?;
        assert!(matches!(
            closed,
            Err(quinn::ReadError::ConnectionLost(
                quinn::ConnectionError::ApplicationClosed(_)
            ))
        ));
        Ok(())
    };
    let (result, observed) = timeout(Duration::from_secs(8), async {
        tokio::join!(receiver, peer)
    })
    .await?;
    observed?;
    assert!(result.unwrap_err().to_string().contains("FAILSAFE_TRIPPED"));
    let reason = c.reason().context("no failsafe reason")?;
    assert!(
        reason.contains(match trigger {
            Trigger::Quota | Trigger::HandshakeQuota => "--max-bytes",
            Trigger::Mismatch => "six HASH_MISMATCH",
            Trigger::Modify | Trigger::Delete => "canary tamper",
        }),
        "{reason}"
    );
    assert!(c.cleared());
    assert!(c.charge(0).is_err());
    timeout(Duration::from_millis(500), listener).await??;
    // Windows may retry a refused connection long after the listener closed.
    let refused = timeout(Duration::from_secs(5), TcpStream::connect(addr)).await?;
    assert_eq!(
        refused.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    verify_audit(&log)?;
    let events = fs::read_to_string(log)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?;
    let mut trips = events
        .iter()
        .map(|row| &row["payload"])
        .filter(|p| p["event"] == "FAILSAFE_TRIPPED");
    assert_eq!(
        trips.next().context("missing trip event")?["detail"],
        reason
    );
    assert!(trips.next().is_none());
    if trigger != Trigger::HandshakeQuota {
        let mut entries = fs::read_dir(&out)?;
        let quarantine = entries.next().context("missing quarantine")??;
        assert!(entries.next().is_none());
        assert!(quarantine
            .file_name()
            .to_string_lossy()
            .starts_with(".warpdrop-quarantine-"));
        let dir = quarantine.path();
        assert!(dir.join(state).is_file());
        assert_eq!(fs::read(dir.join(part))?, b"abcd\0\0\0\0");
        check_readonly(&dir)?;
    }
    Ok(())
}

fn assert_security_close(close: quinn::ConnectionError) {
    let quinn::ConnectionError::ApplicationClosed(close) = close else {
        panic!("expected security shutdown, got {close:?}");
    };
    assert_eq!(close.error_code, 42u32.into());
    assert_eq!(&close.reason[..], b"security shutdown");
}

#[tokio::test]
async fn quota_during_handshake_clears_live_session() -> Result<()> {
    exercise(Trigger::HandshakeQuota).await
}

#[tokio::test]
async fn retry_over_max_bytes_quarantines_partial() -> Result<()> {
    exercise(Trigger::Quota).await
}

#[tokio::test]
async fn sixth_hash_mismatch_quarantines_partial() -> Result<()> {
    exercise(Trigger::Mismatch).await
}

#[tokio::test]
async fn modified_canary_stops_idle_transfer() -> Result<()> {
    exercise(Trigger::Modify).await
}

#[tokio::test]
async fn deleted_canary_stops_idle_transfer() -> Result<()> {
    exercise(Trigger::Delete).await
}
