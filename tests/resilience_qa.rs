use anyhow::{Context, Result};
use std::{fs, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpSocket},
    time::timeout,
};
use warpdrop::{
    chunker::Source,
    security::{verify_audit, FailsafeController},
    transport::{listen, protected_report, receive, report, send, Offer},
};

const CODE: &str = "4-cobalt-anvil";
const SIZE: usize = 20_000_000;
const CAP: usize = 64;
const CONNECTIONS: usize = 100;
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
// Decoy probes block their source IP. Keep the legitimate receiver on 127.0.0.1.
const PROBE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saturated_decoys_preserve_quic_and_audit_integrity() -> Result<()> {
    timeout(Duration::from_secs(60), transfer_under_load()).await?
}

async fn transfer_under_load() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let log = tmp.path().join("warpdrop-audit.jsonl");
    let file = tmp.path().join("payload.bin");
    let out = tmp.path().join("out");
    let mut bytes = vec![0; SIZE];
    blake3::Hasher::new()
        .update(b"warpdrop resilience fixture")
        .finalize_xof()
        .fill(&mut bytes);
    let expected = blake3::hash(&bytes);
    fs::write(&file, bytes)?;
    let source = Arc::new(Source::build(file, 256 << 10).await?);
    let controller = FailsafeController::new(SIZE as u64, &log, true)?;

    // Reserve distinct loopback ports for the two listeners sharing the cap.
    let a = TcpListener::bind((LOCAL, 0)).await?;
    let b = TcpListener::bind((LOCAL, 0)).await?;
    let ports = [a.local_addr()?.port(), b.local_addr()?.port()];
    drop((a, b));
    assert_eq!(controller.decoys(&ports, true).await?, ports);

    let job = async {
        let mut sockets = Vec::with_capacity(CONNECTIONS);
        for i in 0..CONNECTIONS {
            let socket = TcpSocket::new_v4()?;
            socket.bind((PROBE, 0).into())?;
            sockets.push(
                socket
                    .connect((LOCAL, ports[i % ports.len()]).into())
                    .await?,
            );
        }
        // Peek without consuming any response. The two accept loops may
        // interleave, so classify every connection rather than relying on order.
        let mut idle = 0;
        let mut rejected = 0;
        for socket in &sockets {
            let mut first = [0];
            match socket.peek(&mut first).await? {
                0 => rejected += 1,
                1 if first == *b"H" => idle += 1,
                _ => anyhow::bail!("unexpected decoy response"),
            }
        }
        assert_eq!((idle, rejected), (CAP, CONNECTIONS - CAP));
        assert_eq!(controller.active_tarpits(), CAP);
        assert!(controller.blocked(PROBE.into()));
        assert!(!controller.blocked(LOCAL.into()));

        let ep = listen(0)?;
        let peer = (LOCAL, ep.local_addr()?.port()).into();
        let ((), received) = tokio::try_join!(
            send(
                &ep,
                CODE,
                Offer::Files(source),
                4,
                false,
                protected_report(controller.clone())
            ),
            receive(peer, CODE, Some(out.clone()), 4, report(), |_| {
                assert_eq!(controller.active_tarpits(), CAP);
                Ok(true)
            })
        )?;
        assert!(received.is_none());
        assert_eq!(controller.active_tarpits(), CAP);
        drop(sockets);
        Ok(())
    };
    controller.supervise(job).await?;
    assert!(controller.reason().is_none());
    let copy = fs::read(out.join("payload.bin"))?;
    assert_eq!(copy.len(), SIZE);
    assert_eq!(blake3::hash(&copy), expected);
    check_audit(&log)
}

fn check_audit(log: &Path) -> Result<()> {
    verify_audit(log)?;
    let mut history = fs::read_to_string(log)?;
    // One PROBE per connection plus one BLOCK for the shared source IP.
    assert_eq!(history.lines().count(), CONNECTIONS + 1);
    let first = history.lines().next().context("empty audit")?;
    let offset = first.find("TCP ").context("missing first probe")?;
    // Keep the JSON and record length valid so only the digest is wrong.
    history.replace_range(offset..offset + 1, "U");
    fs::write(log, history)?;
    let error = verify_audit(log).unwrap_err();
    assert_eq!(error.to_string(), "invalid audit chain at 0");
    Ok(())
}
