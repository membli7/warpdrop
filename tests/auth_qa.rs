use anyhow::{Context, Result};
use quinn::{ConnectionError, Endpoint, ReadError};
use std::{fs, sync::Arc, time::Duration};
use tokio::time::timeout;
use warpdrop::{
    chunker::Source,
    crypto::{Pake, Role},
    security::verify_audit,
    transport::{report, send, tls_provider, Offer},
};

#[path = "common/web.rs"]
mod web;

const CODE: &str = "4-cobalt-anvil";
const PAKE: u8 = 1;
const AUTH_CONFIRM: u8 = 2;

async fn read_proof(rx: &mut quinn::RecvStream, kind: u8) -> Result<[u8; 32]> {
    let mut header = [0; 5];
    rx.read_exact(&mut header).await?;
    assert_eq!(header, [kind, 0, 0, 0, 32]);
    let mut bytes = [0; 32];
    rx.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn write_proof(tx: &mut quinn::SendStream, kind: u8, bytes: &[u8; 32]) -> Result<()> {
    tx.write_all(&[kind, 0, 0, 0, 32]).await?;
    tx.write_all(bytes).await?;
    Ok(())
}

async fn rejected_handshake(code: &str, flip: Option<usize>) -> Result<()> {
    tls_provider()?;
    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("private.txt");
    fs::write(&file, "fixture")?;
    let offer = Offer::Files(Arc::new(Source::build(file, 32).await?));

    // Trust only this test's certificate. The real sender handles authentication.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    let config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )?;
    let local = ([127, 0, 0, 1], 0).into();
    let server = Endpoint::server(config, local)?;
    let mut client = Endpoint::client(local)?;
    client.set_default_client_config(quinn::ClientConfig::with_root_certificates(Arc::new(
        roots,
    ))?);
    let sender = send(&server, CODE, offer, 1, false, report());
    let peer = async {
        let conn = client.connect(server.local_addr()?, "localhost")?.await?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        let pake = Pake::start(Role::Receiver, code)?;
        write_proof(&mut tx, PAKE, &pake.message()).await?;
        let mut ekm = [0; 32];
        conn.export_keying_material(&mut ekm, b"warpdrop-channel-bind", b"")
            .unwrap();
        let session = pake.finish(read_proof(&mut rx, PAKE).await?, &ekm)?;
        let sender_proof = read_proof(&mut rx, AUTH_CONFIRM).await?;
        let mut proof = session.confirmation();
        if let Some(index) = flip {
            session.verify(&sender_proof)?;
            proof[index] ^= 1;
        } else {
            assert!(session.verify(&sender_proof).is_err());
        }
        write_proof(&mut tx, AUTH_CONFIRM, &proof).await?;
        // Even the first byte of a manifest would make this read succeed.
        let read = timeout(Duration::from_secs(2), rx.read(&mut [0; 1]))
            .await
            .context("sender did not close promptly after invalid confirmation")?;
        match read {
            Err(ReadError::ConnectionLost(ConnectionError::ApplicationClosed(close))) => {
                assert_eq!(close.error_code, 1u32.into());
                assert_eq!(&close.reason[..], b"authentication failed");
            }
            other => panic!("expected authentication close before any manifest, got {other:?}"),
        }
        Ok::<_, anyhow::Error>(())
    };
    let (sent, observed) =
        timeout(Duration::from_secs(8), async { tokio::join!(sender, peer) }).await?;
    observed?;
    assert!(sent
        .unwrap_err()
        .to_string()
        .contains("authentication failed"));
    Ok(())
}

#[tokio::test]
async fn mismatched_spake2_code_closes_before_manifest() -> Result<()> {
    rejected_handshake("5-cobalt-anvil", None).await
}

#[tokio::test]
async fn flipped_auth_confirm_closes_before_manifest() -> Result<()> {
    for index in [0, 15, 31] {
        rejected_handshake(CODE, Some(index)).await?;
    }
    Ok(())
}

#[test]
fn web_blocks_third_credential_failure() -> Result<()> {
    let (server, _) = web::Web::start()?;
    let status = |token| -> Result<u16> {
        let (headers, _) = server.get("/files", token, 0)?;
        if headers.starts_with("HTTP/1.1 403") {
            assert!(headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("content-length: 0")));
        }
        Ok(headers
            .split_whitespace()
            .nth(1)
            .context("missing status")?
            .parse()?)
    };
    let valid = Some(server.token.as_str());
    assert_eq!(status(valid)?, 200);
    for (i, token) in [None, Some("invalid"), Some("bad")].into_iter().enumerate() {
        assert_eq!(status(token)?, 401);
        let events = fs::read_to_string(&server.log)?;
        assert_eq!(events.matches("AUTH_FAILURE").count(), i + 1);
        assert_eq!(events.matches("BLOCK").count(), usize::from(i == 2));
    }
    assert_eq!(status(valid)?, 403);
    assert_eq!(status(None)?, 403);
    verify_audit(&server.log)?;
    let events = fs::read_to_string(&server.log)?;
    assert_eq!(events.matches("AUTH_FAILURE").count(), 3);
    assert!(events
        .lines()
        .any(|line| line.contains("BLOCK") && line.contains("127.0.0.1")));
    Ok(())
}

fn decoy(path: &str, prefix: &str) -> Result<()> {
    // Each trap blocks its peer immediately, so use independent CLI sessions.
    let (server, _) = web::Web::start()?;
    let (headers, body) = server.get(path, None, prefix.len() + 1)?;
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(body.starts_with(prefix));
    assert!(body.as_bytes()[prefix.len()].is_ascii_hexdigit());
    assert!(server
        .get("/files", Some(&server.token), 0)?
        .0
        .starts_with("HTTP/1.1 403"));
    Ok(())
}

#[test]
fn web_env_canary() -> Result<()> {
    decoy("/.env", "CANARY_KEY_ID=")
}

#[test]
fn web_admin_canary() -> Result<()> {
    decoy(
        "/admin",
        "<title>Sign in</title><form>Administrator login</form><!-- CANARY_KEY_ID=",
    )
}
