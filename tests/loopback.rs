use anyhow::{ensure, Result};
use rand::RngCore;
use std::{fs, sync::Arc, time::Duration};
use tokio::time::timeout;
use warpdrop::{
    chunker::Source,
    transport::{listen, receive, report, send, Offer},
};
const CODE: &str = "4-cobalt-anvil";
fn init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .unwrap()
    });
}

#[tokio::test]
async fn clipboard_and_wrong_code() -> Result<()> {
    init();
    for code in [CODE, "5-cobalt-anvil"] {
        let ep = listen(0)?;
        let addr = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
        let (sent, received) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                send(
                    &ep,
                    CODE,
                    Offer::Text("hello \u{1F30D}".into()),
                    1,
                    false,
                    report()
                ),
                receive(addr, code, None, 1, report(), |_| panic!(
                    "clipboard must not prompt"
                ))
            )
        })
        .await?;
        if code == CODE {
            sent?;
            assert_eq!(received?.as_deref(), Some("hello \u{1F30D}"));
        } else {
            assert!(sent.is_err() && received.is_err());
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_50_mib_resumes() -> Result<()> {
    init();
    timeout(Duration::from_secs(180), resume_scenario()).await?
}
async fn resume_scenario() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let folder = tmp.path().join("bundle");
    let out = tmp.path().join("out");
    fs::create_dir_all(folder.join("sub"))?;
    let mut bytes = vec![b'a'; 25 << 20];
    fs::write(folder.join("text"), &bytes)?;
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    fs::write(folder.join("sub/random"), &bytes)?;
    let src = Arc::new(Source::build(folder, 1 << 20).await?);
    let state = out.join(format!(".warpdrop-{}.state", src.manifest.transfer_id));
    for first in [true, false] {
        let ep = listen(0)?;
        let addr = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
        let tx = report();
        let rx = report();
        let mut progress = rx.subscribe();
        let mut receiving =
            tokio::spawn(receive(addr, CODE, Some(out.clone()), 2, rx, |_| Ok(true)));
        let sent = send(&ep, CODE, Offer::Files(src.clone()), 4, true, tx.clone());
        let check = async {
            if first {
                loop {
                    tokio::select! {
                    done=&mut receiving=>{done??;anyhow::bail!("completed before interruption");}
                    event=progress.changed()=>{event?;if progress.borrow().bytes>=20<<20{break;}}
                    }
                }
                receiving.abort();
                assert!(receiving.await.unwrap_err().is_cancelled());
                ensure!(state.exists(), "no checkpoint");
            } else {
                receiving.await??;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (status, checked) = tokio::join!(sent, check);
        checked?;
        if first {
            assert!(status.is_err());
        } else {
            status?;
            let skipped = tx.borrow().skipped;
            assert_eq!(tx.borrow().sent_chunks + skipped, src.manifest.chunks.len());
            assert!(tx.borrow().sent_chunks < src.manifest.chunks.len());
            assert!(skipped > 0 && skipped < src.manifest.chunks.len());
            assert!(!state.exists());
        }
    }
    let copy = Source::build(out.join("bundle"), 1 << 20).await?;
    assert_eq!(copy.manifest, src.manifest);
    Ok::<_, anyhow::Error>(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_file_consent() -> Result<()> {
    init();
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("sample.txt");
    fs::write(&input, b"synthetic")?;
    let source = Arc::new(Source::build(input, 32).await?);
    for (scenario, accept) in [
        ("decline", false),
        ("accept", true),
        ("collision", true),
        ("wrong-code", true),
    ] {
        let out = tmp.path().join(scenario);
        let dst = out.join("sample.txt");
        if scenario == "collision" {
            fs::create_dir(&out)?;
            fs::write(&dst, b"original")?;
        }
        let ep = listen(0)?;
        let addr = ([127, 0, 0, 1], ep.local_addr()?.port()).into();
        let mut prompted = false;
        let code = if scenario == "wrong-code" {
            "5-cobalt-anvil"
        } else {
            CODE
        };
        let (sent, received) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                send(&ep, CODE, Offer::Files(source.clone()), 1, false, report()),
                receive(addr, code, Some(out.clone()), 1, report(), |offer| {
                    prompted = true;
                    assert_eq!(offer.name, "sample.txt");
                    assert!(!offer.directory);
                    assert_eq!(offer.total_bytes, 9);
                    assert_eq!(offer.destination, dst);
                    assert_eq!(out.exists(), scenario == "collision");
                    Ok(accept)
                })
            )
        })
        .await?;
        assert_eq!(prompted, scenario != "wrong-code");
        if scenario == "accept" {
            sent?;
            received?;
            assert_eq!(fs::read(&dst)?, b"synthetic");
        } else {
            assert!(sent.is_err() && received.is_err());
            if scenario == "collision" {
                assert_eq!(fs::read(&dst)?, b"original");
                assert_eq!(fs::read_dir(&out)?.count(), 1);
            } else {
                assert!(!out.exists());
            }
        }
    }
    Ok(())
}
