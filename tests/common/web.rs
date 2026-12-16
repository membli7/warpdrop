use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream as Client},
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};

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

struct Server(std::process::Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Web {
    _server: Server,
    _tmp: tempfile::TempDir,
    pub log: PathBuf,
    pub token: String,
    addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
}
impl Web {
    pub fn start() -> Result<(Self, SocketAddr)> {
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
                    "90",
                    "--decoy-ports",
                    &trap.port().to_string(),
                    "--audit-log",
                ])
                .arg(&log)
                .env("WARPDROP_DOWNLOADS", tmp.path())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        // Keep the pipe open for the rest of the CLI startup banner.
        let mut lines = BufReader::new(server.0.stderr.as_mut().context("missing stderr")?).lines();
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

        Ok((
            Self {
                _server: server,
                _tmp: tmp,
                log,
                token: token.into(),
                addr: addr.parse()?,
                config,
            },
            trap,
        ))
    }
    pub fn get(
        &self,
        path: &str,
        bearer: Option<&str>,
        marker_len: usize,
    ) -> Result<(String, String)> {
        let addr = self.addr;
        let socket = Client::connect(addr)?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        let conn = rustls::ClientConnection::new(self.config.clone(), Ipv4Addr::LOCALHOST.into())?;
        let mut tls = rustls::StreamOwned::new(conn, socket);

        write!(tls, "GET {path} HTTP/1.1\r\nHost: {addr}\r\n")?;
        if let Some(token) = bearer {
            write!(tls, "Authorization: Bearer {token}\r\n")?;
        }
        write!(tls, "Connection: close\r\n\r\n")?;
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

        for _ in 0..marker_len {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            ensure!(line.trim() == "1", "expected a single tarpit byte");
            let mut chunk = [0; 3];
            reader.read_exact(&mut chunk)?;
            body.push(chunk[0] as char);
        }

        Ok((headers, body))
    }
}
