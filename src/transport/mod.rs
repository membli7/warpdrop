use crate::{
    chunker::{Manifest, Receiver, Source, MAX_CHUNK},
    crypto::{validate_code, Pake, Role, EXPORTER_LABEL},
    security::{Controller, FailsafeController},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint, RecvStream, SendStream,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{watch, Mutex},
    task::JoinSet,
    time::timeout,
};

const ALPN: &[u8] = b"warpdrop/1";
const SERVICE: &str = "_warpdrop._udp.local.";
const FRAME_OVERHEAD: usize = 64 << 10;
// The first manifest carries the chunk size, so only the protocol ceiling
// is available until that frame has been decoded.
const MAX_FRAME: usize = MAX_CHUNK + FRAME_OVERHEAD;
const IO_TIMEOUT: Duration = Duration::from_secs(90);
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(600);
pub const MAX_CLIP: usize = 8 << 20;
const PAKE: u8 = 1;
const CONFIRM: u8 = 2;
const MANIFEST: u8 = 3;
const BITMAP: u8 = 4;
const DONE: u8 = 5;
const ERROR: u8 = 6;
const CLIP: u8 = 7;
const DATA: u8 = 16;
const ACK: u8 = 17;

#[derive(Clone, Default, Debug)]
pub struct Progress {
    pub state: &'static str,
    pub peer: String,
    pub sas: String,
    pub total: u64,
    pub bytes: u64,
    pub skipped: usize,
    pub sent_chunks: usize,
    pub streams: usize,
    pub file: String,
    pub file_size: u64,
    pub file_done: u64,
    file_bytes: Vec<u64>,
}
#[derive(Clone)]
pub struct Report {
    updates: watch::Sender<Progress>,
    security: Controller,
}
impl std::ops::Deref for Report {
    type Target = watch::Sender<Progress>;
    fn deref(&self) -> &Self::Target {
        &self.updates
    }
}
pub fn report() -> Report {
    protected_report(FailsafeController::ephemeral())
}
pub fn protected_report(security: Controller) -> Report {
    Report {
        security,
        updates: watch::channel(Progress {
            state: "Discovering",
            ..Default::default()
        })
        .0,
    }
}
impl Progress {
    fn record(&mut self, m: &Manifest, i: usize) {
        let c = &m.chunks[i];
        let f = &m.files[c.file];
        self.bytes += c.len as u64;
        self.file_bytes[c.file] += c.len as u64;
        self.file.clone_from(&f.rel_path);
        self.file_size = f.size;
        self.file_done = self.file_bytes[c.file];
    }
    fn start(&mut self, m: &Manifest, bits: &[u8]) {
        self.state = "Transferring";
        self.total = m.total_bytes;
        self.bytes = 0;
        self.skipped = 0;
        self.sent_chunks = 0;
        self.streams = 0;
        self.file_bytes = vec![0; m.files.len()];
        for i in 0..m.chunks.len() {
            if marked(bits, i) {
                self.record(m, i);
                self.skipped += 1;
            }
        }
    }
}
fn marked(bits: &[u8], i: usize) -> bool {
    bits[i / 8] & (1 << (i % 8)) != 0
}
struct Active(Report);
impl Active {
    fn new(p: &Report) -> Self {
        p.send_modify(|v| v.streams += 1);
        Self(p.clone())
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0
            .send_modify(|v| v.streams = v.streams.saturating_sub(1));
    }
}

fn transport(limit: usize) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_uni_streams(0u32.into())
        .max_concurrent_bidi_streams((limit as u32).into())
        .keep_alive_interval(Some(Duration::from_secs(5)));
    Arc::new(t)
}
pub fn tls_provider() -> Result<Arc<rustls::crypto::CryptoProvider>> {
    use rustls::crypto::CryptoProvider;
    if CryptoProvider::get_default().is_none() {
        // A concurrent caller may install the process default first.
        #[expect(
            deprecated,
            reason = "rustls deprecated ring::default_provider in 0.23.48 for lacking post-quantum algorithms; retain the existing TLS provider until a separately tested migration"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    CryptoProvider::get_default()
        .cloned()
        .context("TLS provider must be initialized before opening an endpoint")
}

pub fn listen(port: u16) -> Result<Endpoint> {
    ensure!(port == 0 || port > 1024, "invalid listen port");
    let cert = rcgen::generate_simple_self_signed(vec!["warpdrop.local".into()])?;
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(tls_provider()?)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.migration(false);
    server.transport_config(transport(1));
    Ok(Endpoint::server(
        server,
        (Ipv4Addr::UNSPECIFIED, port).into(),
    )?)
}

// Certificate identity is replaced by the exporter-bound PAKE. TLS signatures
// are still mandatory and no application metadata is sent before confirmation.
#[derive(Debug)]
struct Ephemeral(Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for Ephemeral {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            sig,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
fn client(streams: usize) -> Result<Endpoint> {
    ensure!((1..=32).contains(&streams), "streams must be 1..32");
    let provider = tls_provider()?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Ephemeral(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport(streams));
    let mut ep = Endpoint::client((Ipv4Addr::UNSPECIFIED, 0).into())?;
    ep.set_default_client_config(config);
    Ok(ep)
}

pub struct Advertisement(ServiceDaemon);
impl Drop for Advertisement {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}
pub fn advertise(port: u16) -> Result<Advertisement> {
    // Never publish a password verifier. A random name isolates concurrent offers.
    let id = format!("{:016x}", rand::random::<u64>());
    let info = ServiceInfo::new(
        SERVICE,
        &id,
        &format!("warpdrop-{id}.local."),
        "",
        port,
        &[("v", "1")][..],
    )?
    .enable_addr_auto();
    let daemon = Advertisement(ServiceDaemon::new()?);
    daemon.0.register(info)?;
    Ok(daemon)
}
pub async fn discover() -> Result<SocketAddr> {
    let daemon = Advertisement(ServiceDaemon::new()?);
    let events = daemon.0.browse(SERVICE)?;
    let mut peers = std::collections::HashMap::new();
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while let Ok(event) = tokio::time::timeout_at(deadline, events.recv_async()).await {
        if let ServiceEvent::ServiceResolved(info) = event? {
            if info.get_property_val_str("v") != Some("1") {
                continue;
            }
            if let Some(ip) = info
                .get_addresses_v4()
                .into_iter()
                .copied()
                .find(|ip| !ip.is_loopback())
            {
                if peers.is_empty() {
                    deadline = tokio::time::Instant::now() + Duration::from_millis(900);
                }
                peers.insert(
                    info.get_fullname().to_owned(),
                    SocketAddr::from((ip, info.get_port())),
                );
            }
        }
    }
    ensure!(
        peers.len() <= 1,
        "multiple senders found, specify --addr IP:PORT"
    );
    peers
        .into_values()
        .next()
        .context("no sender found, specify --addr IP:PORT")
}

// DATA carries a four-byte chunk index and a one-byte compression flag.
// Its caller supplies the chunk size. Control limits cover the entire payload.
fn decode_header(header: [u8; 5], kind: u8, limit: usize) -> Result<usize> {
    if header[0] == ERROR {
        bail!("peer reported a transfer error")
    }
    ensure!(header[0] == kind, "unexpected message {}", header[0]);
    let payload_len = u32::from_be_bytes(header[1..].try_into()?) as usize;
    ensure!(payload_len <= MAX_FRAME, "oversize frame");
    match kind {
        DATA => {
            ensure!((1..=MAX_CHUNK).contains(&limit), "invalid chunk size");
            ensure!(payload_len <= limit + FRAME_OVERHEAD, "oversize frame");
            // v1 sends compressed data only when smaller than the original.
            ensure!(payload_len >= 5, "short data frame");
            ensure!(payload_len <= limit + 5, "oversize frame");
        }
        MANIFEST | CLIP => ensure!(payload_len <= limit, "oversize frame"),
        PAKE | CONFIRM | ACK | BITMAP | DONE => {
            ensure!(payload_len == limit, "invalid frame length");
        }
        _ => bail!("unknown frame type"),
    }
    Ok(payload_len)
}

struct Wire(SendStream, RecvStream);
impl Wire {
    async fn send(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        timeout(IO_TIMEOUT, self.write_frame(kind, body))
            .await
            .context("frame write timed out")?
    }
    async fn write_frame(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        ensure!(body.len() <= MAX_FRAME, "oversize frame");
        let mut header = [kind; 5];
        header[1..].copy_from_slice(&u32::try_from(body.len())?.to_be_bytes());
        self.0.write_all(&header).await?;
        if !body.is_empty() {
            self.0.write_all(body).await?;
        }
        Ok(())
    }
    async fn recv(&mut self, kind: u8, limit: usize) -> Result<Vec<u8>> {
        let mut h = [0; 5];
        match self.1.read_exact(&mut h).await {
            Err(quinn::ReadExactError::FinishedEarly(0)) if kind == DATA => return Ok(vec![]),
            other => other?,
        };
        let n = decode_header(h, kind, limit)?;
        let mut data = Vec::new();
        data.try_reserve_exact(n)
            .context("frame allocation failed")?;
        data.resize(n, 0);
        if n > 0 {
            self.1.read_exact(&mut data).await?;
        }
        Ok(data)
    }
    async fn fixed<const N: usize>(&mut self, kind: u8) -> Result<[u8; N]> {
        self.recv(kind, N)
            .await?
            .try_into()
            .map_err(|_| anyhow!("invalid frame length"))
    }
}

// A caller can drop the future at any await, bypassing the error handler.
// Keep exclusive ownership of the controller's PAKE slots through cleanup.
struct Handshake<'a> {
    security: &'a FailsafeController,
    _slot: tokio::sync::MutexGuard<'a, ()>,
}

impl Drop for Handshake<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        let mut keys = self
            .security
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        keys.pake.zeroize();
        keys.session.zeroize();
    }
}

async fn authenticate(c: &Connection, role: Role, code: &str, p: &Report) -> Result<Wire> {
    let security = &p.security;
    let handshake = Handshake {
        security,
        _slot: security
            .handshake
            .try_lock()
            .context("authentication already in progress")?,
    };
    p.send_modify(|v| {
        v.peer = c.remote_address().to_string();
        v.state = "Handshaking";
    });
    let ip = c.remote_address().ip();
    ensure!(!security.blocked(ip), "blocked peer");
    let result = timeout(Duration::from_secs(15), async {
        let (tx, rx) = match role {
            Role::Sender => c.accept_bi().await?,
            Role::Receiver => c.open_bi().await?,
        };
        ensure!(tx.id().index() == 0, "unexpected control stream");
        let mut wire = Wire(tx, rx);
        ensure!(!security.blocked(ip), "blocked peer");
        let message = {
            let mut keys = security
                .secrets
                .lock()
                .map_err(|_| anyhow!("secret lock poisoned"))?;
            security.live()?;
            keys.pake.insert(Pake::start(role, code)?).message()
        };
        wire.send(PAKE, &message).await?;
        let peer = wire.fixed(PAKE).await?;
        ensure!(!security.blocked(ip), "blocked peer");
        let confirmation = {
            let mut keys = security
                .secrets
                .lock()
                .map_err(|_| anyhow!("secret lock poisoned"))?;
            security.live()?;
            let mut ekm = zeroize::Zeroizing::new([0; 32]);
            c.export_keying_material(&mut *ekm, EXPORTER_LABEL, b"")
                .map_err(|_| anyhow!("export failed"))?;
            let pake = keys.pake.take().context("cancelled")?;
            keys.session.insert(pake.finish(peer, &ekm)?).confirmation()
        };
        let confirmation = zeroize::Zeroizing::new(confirmation);
        wire.send(CONFIRM, &confirmation[..]).await?;
        let proof = zeroize::Zeroizing::new(wire.fixed(CONFIRM).await?);
        ensure!(!security.blocked(ip), "blocked peer");
        let sas = {
            let mut keys = security
                .secrets
                .lock()
                .map_err(|_| anyhow!("secret lock poisoned"))?;
            security.live()?;
            let session = keys.session.take().context("cancelled")?;
            session.verify(&proof)?;
            session.sas()
        };
        p.send_modify(|v| v.sas = sas);
        security.claim(ip)?;
        Ok::<_, anyhow::Error>(wire)
    })
    .await;
    drop(handshake);
    match result {
        Ok(Ok(w)) => Ok(w),
        _ => {
            security.incident(ip, false, "SPAKE2");
            c.close(1u32.into(), b"authentication failed");
            bail!("authentication failed: check code and peer")
        }
    }
}

pub enum Offer {
    Files(Arc<Source>),
    Text(String),
}
pub async fn send(
    ep: &Endpoint,
    code: &str,
    offer: Offer,
    streams: usize,
    compress: bool,
    p: Report,
) -> Result<()> {
    validate_code(code)?;
    ensure!((1..=32).contains(&streams), "streams must be 1..32");
    p.security.attach(ep)?;
    // Keep audited file offers available to other peers after a bad code.
    // Clipboard and single-attempt library callers keep their original contract.
    let retry = matches!(offer, Offer::Files(_)) && p.security.audited();
    let (conn, mut ctl) = loop {
        p.security.live()?;
        let incoming = ep.accept().await.context("endpoint closed")?;
        if p.security.blocked(incoming.remote_address().ip()) {
            incoming.refuse();
            continue;
        }
        let connection = timeout(
            Duration::from_secs(15),
            std::future::IntoFuture::into_future(incoming),
        )
        .await;
        let conn = match connection {
            Ok(Ok(conn)) => conn,
            _ if retry => continue,
            Ok(Err(e)) => return Err(e.into()),
            Err(e) => return Err(e.into()),
        };
        match authenticate(&conn, Role::Sender, code, &p).await {
            Ok(ctl) => break (conn, ctl),
            Err(_) if retry => {
                p.send_modify(|v| v.state = "Authentication failed, waiting for recipient")
            }
            Err(e) => return Err(e),
        }
    };
    match offer {
        Offer::Text(text) => {
            ensure!(text.len() <= MAX_CLIP, "clipboard too large");
            ctl.send(CLIP, text.as_bytes()).await?;
        }
        Offer::Files(src) => {
            let m = &src.manifest;
            p.security.manifest(m)?;
            m.validate()?;
            let json = serde_json::to_vec(&**m)?;
            ensure!(
                json.len() <= m.chunk_size + FRAME_OVERHEAD,
                "manifest too large, increase chunk size"
            );
            ctl.send(MANIFEST, &json).await?;
            let n = m.chunks.len().div_ceil(8);
            let bits = Arc::new(timeout(VERIFY_TIMEOUT, ctl.recv(BITMAP, n)).await??);
            ensure!(bits.len() == n, "invalid resume length");
            p.send_modify(|v| v.start(m, &bits));
            let next = Arc::new(AtomicUsize::new(0));
            let mut pool = JoinSet::new();
            for _ in 0..streams.min(m.chunks.len()) {
                let (src, next, bits, c, p) = (
                    src.clone(),
                    next.clone(),
                    bits.clone(),
                    conn.clone(),
                    p.clone(),
                );
                pool.spawn(async move {
                    let mut wire = None;
                    let mut active = None;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= src.manifest.chunks.len() {
                            break;
                        }
                        if marked(&bits, i) {
                            continue;
                        }
                        if wire.is_none() {
                            let (tx, rx) = timeout(IO_TIMEOUT, c.open_bi()).await??;
                            wire = Some(Wire(tx, rx));
                            active = Some(Active::new(&p));
                        }
                        let w = wire.as_mut().context("missing data stream")?;
                        let (flag, data) = src.read(i, compress).await?;
                        let id = (i as u32).to_be_bytes();
                        let mut body = Vec::with_capacity(5 + data.len());
                        body.extend(id);
                        body.push(flag as u8);
                        body.extend(data);
                        for attempt in 0..=3 {
                            p.security.charge(src.manifest.chunks[i].len as u64)?;
                            w.send(DATA, &body).await?;
                            let ack: [u8; 5] = timeout(IO_TIMEOUT, w.fixed(ACK)).await??;
                            ensure!(ack[..4] == id, "wrong chunk acknowledgment");
                            if ack[4] == 0 {
                                break;
                            }
                            if ack[4] == 1 {
                                p.security.mismatch()?;
                            }
                            ensure!(
                                ack[4] == 1 && attempt < 3,
                                "chunk {i} not verified after retries"
                            );
                        }
                        p.send_modify(|v| {
                            v.record(&src.manifest, i);
                            v.sent_chunks += 1;
                        });
                    }
                    if let Some(mut w) = wire {
                        w.0.finish()?;
                    }
                    drop(active);
                    Ok::<_, anyhow::Error>(())
                });
            }
            while let Some(done) = pool.join_next().await {
                done??;
            }
            p.send_modify(|v| v.state = "Verifying");
        }
    }
    ctl.send(DONE, &[]).await?;
    timeout(VERIFY_TIMEOUT, ctl.fixed::<0>(DONE)).await??;
    ctl.0.finish()?;
    conn.close(0u32.into(), b"complete");
    p.send_modify(|v| v.state = "Complete");
    Ok(())
}

pub struct IncomingFileOffer<'a> {
    pub name: &'a str,
    pub directory: bool,
    pub total_bytes: u64,
    pub destination: PathBuf,
}

pub async fn receive(
    addr: SocketAddr,
    code: &str,
    out: Option<PathBuf>,
    streams: usize,
    p: Report,
    confirm: impl FnOnce(IncomingFileOffer<'_>) -> Result<bool>,
) -> Result<Option<String>> {
    validate_code(code)?;
    ensure!(!p.security.blocked(addr.ip()), "blocked peer");
    let ep = client(streams)?;
    p.security.attach(&ep)?;
    let conn = timeout(Duration::from_secs(15), ep.connect(addr, "warpdrop.local")?).await??;
    let mut ctl = authenticate(&conn, Role::Receiver, code, &p).await?;
    let text = if let Some(out) = out {
        let payload = timeout(IO_TIMEOUT, ctl.recv(MANIFEST, MAX_FRAME)).await??;
        let m: Arc<Manifest> = Arc::new(serde_json::from_slice(&payload)?);
        ensure!(
            m.chunk_size <= MAX_CHUNK && payload.len() <= m.chunk_size + FRAME_OVERHEAD,
            "oversize manifest"
        );
        drop(payload);
        p.security.manifest(&m)?;
        m.validate()?;
        let root = m.files.first().context("empty manifest")?;
        let destination = std::path::absolute(&out)?.join(&root.rel_path);
        if !confirm(IncomingFileOffer {
            name: &root.rel_path,
            directory: root.directory,
            total_bytes: m.total_bytes,
            destination,
        })? {
            conn.close(0u32.into(), b"declined");
            bail!("transfer declined");
        }
        p.security.arm(&out)?;
        let receiver = Receiver::open_protected(out, m.clone(), p.security.clone()).await?;
        p.send_modify(|v| v.start(&m, receiver.bitmap()));
        ctl.send(BITMAP, receiver.bitmap()).await?;
        let rx = Arc::new(Mutex::new(receiver));
        let mut pool: JoinSet<Result<()>> = JoinSet::new();
        let result = receive_pool(&conn, &mut ctl, &mut pool, rx.clone(), m, &p, streams).await;
        if let Err(e) = result {
            pool.shutdown().await;
            p.security.live()?;
            rx.lock().await.checkpoint().await?;
            let _ = ctl.send(ERROR, b"transfer failed").await;
            return Err(e);
        }
        p.send_modify(|v| v.state = "Verifying");
        let receiver = Arc::try_unwrap(rx)
            .map_err(|_| anyhow!("workers still active"))?
            .into_inner();
        p.security.check_canary()?;
        receiver.finish().await?;
        None
    } else {
        let text = String::from_utf8(timeout(IO_TIMEOUT, ctl.recv(CLIP, MAX_CLIP)).await??)?;
        timeout(IO_TIMEOUT, ctl.fixed::<0>(DONE)).await??;
        Some(text)
    };
    ctl.send(DONE, &[]).await?;
    ctl.0.finish()?;
    let _ = timeout(Duration::from_secs(5), conn.closed()).await;
    p.send_modify(|v| v.state = "Complete");
    Ok(text)
}

// Opening streams, repeated chunks and partial headers must not extend a
// stalled transfer. Long transfers remain live while verified bytes advance.
async fn progress_deadline(mut progress: watch::Receiver<Progress>) -> Result<()> {
    let mut bytes = progress.borrow_and_update().bytes;
    loop {
        bytes = timeout(PROGRESS_TIMEOUT, progress.wait_for(|v| v.bytes > bytes))
            .await
            .context("sender idle")??
            .bytes;
    }
}

async fn receive_pool(
    conn: &Connection,
    ctl: &mut Wire,
    pool: &mut JoinSet<Result<()>>,
    rx: Arc<Mutex<Receiver>>,
    m: Arc<Manifest>,
    p: &Report,
    streams: usize,
) -> Result<()> {
    // Keep the control read pinned. Dropping a partial read on each incoming
    // stream would lose frame boundaries.
    let done = ctl.fixed::<0>(DONE);
    let idle = progress_deadline(p.subscribe());
    tokio::pin!(done, idle);
    loop {
        tokio::select! {
            result = &mut idle => return result,
            result = &mut done => {
                result?;
                ensure!(p.borrow().bytes == m.total_bytes, "premature transfer completion");
                break;
            }
            Some(job) = pool.join_next(), if !pool.is_empty() => {job??;}
            stream = conn.accept_bi(), if pool.len() < streams => {
                let (tx, input) = stream?;
                pool.spawn(receive_data(Wire(tx,input),rx.clone(),m.clone(),p.clone()));
            }
            _ = tokio::signal::ctrl_c() => bail!("cancelled, checkpointing received data"),
        }
    }
    timeout(IO_TIMEOUT, async {
        while let Some(job) = pool.join_next().await {
            job??;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("data streams did not finish")??;
    Ok(())
}

async fn receive_data(
    mut wire: Wire,
    rx: Arc<Mutex<Receiver>>,
    m: Arc<Manifest>,
    p: Report,
) -> Result<()> {
    let _active = Active::new(&p);
    loop {
        let data = timeout(IO_TIMEOUT, wire.recv(DATA, m.chunk_size)).await??;
        if data.is_empty() {
            wire.0.finish()?;
            break;
        }
        ensure!(data.len() >= 5 && data[4] <= 1, "invalid chunk frame");
        let mut ack = [0; 5];
        ack[..4].copy_from_slice(&data[..4]);
        let i = u32::from_be_bytes(data[..4].try_into()?) as usize;
        let mut target = rx.lock().await;
        let expected = m.chunks.get(i).context("invalid index")?.len;
        p.security.charge(expected.max(data.len() - 5) as u64)?;
        let prior = target.has(i);
        let ok = target.write(i, data[4] == 1, data[5..].to_vec()).await?;
        if !ok {
            p.security.mismatch()?;
        }
        if ok && !prior {
            p.send_modify(|v| v.record(&m, i));
        }
        drop(target);
        ack[4] = u8::from(!ok);
        wire.send(ACK, &ack).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "4-cobalt-anvil";

    #[tokio::test(start_paused = true)]
    async fn only_verified_progress_extends_idle_deadline() {
        let p = report();
        let idle = tokio::spawn(progress_deadline(p.subscribe()));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(100)).await;
        p.send_modify(|v| v.bytes = 1);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(100)).await;
        assert!(!idle.is_finished());
        drop(Active::new(&p));
        let error = timeout(Duration::from_secs(21), idle)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.to_string(), "sender idle");
    }

    #[test]
    fn reject_invalid_control_lengths_before_allocation() {
        for (kind, limit) in [
            (PAKE, 32),
            (CONFIRM, 32),
            (BITMAP, 8),
            (ACK, 5),
            (DONE, 0),
            (CLIP, MAX_CLIP),
            (MANIFEST, MAX_FRAME),
        ] {
            let decode = |n: usize| {
                let [a, b, c, d] = (n as u32).to_be_bytes();
                decode_header([kind, a, b, c, d], kind, limit)
            };
            assert_eq!(decode(limit).unwrap(), limit);
            assert!(decode(limit + 1).is_err());
            assert!(decode(u32::MAX as usize).is_err());
            if limit > 0 && !matches!(kind, CLIP | MANIFEST) {
                assert!(decode(limit - 1).is_err());
            }
        }
        assert!(decode_header([DATA, 0, 0, 0, 5], DATA, usize::MAX).is_err());
    }

    #[tokio::test]
    async fn truncated_data_is_not_clean_eof() -> Result<()> {
        let server = listen(0)?;
        let client = client(1)?;
        let addr = (Ipv4Addr::LOCALHOST, server.local_addr()?.port()).into();
        let connect = client.connect(addr, "warpdrop.local")?;
        let accept =
            async { Ok::<_, anyhow::Error>(server.accept().await.context("closed")?.await?) };
        let (sender, receiver) = timeout(Duration::from_secs(5), async {
            tokio::join!(connect, accept)
        })
        .await?;
        let (sender, receiver) = (sender?, receiver?);
        timeout(Duration::from_secs(5), async {
            for bytes in [&[DATA, 0, 0][..], &[DATA, 0, 0, 0, 6, 1, 2]] {
                let (mut tx, _rx) = sender.open_bi().await?;
                tx.write_all(bytes).await?;
                tx.finish()?;
                let (tx, rx) = receiver.accept_bi().await?;
                assert!(Wire(tx, rx).recv(DATA, 32).await.is_err());
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn cancelling_handshake_wipes_pending_secrets() -> Result<()> {
        for wait_for_confirmation in [false, true] {
            let server = listen(0)?;
            let addr = (Ipv4Addr::LOCALHOST, server.local_addr()?.port()).into();
            let p = report();
            let mut receiver =
                Box::pin(receive(addr, CODE, None, 1, p.clone(), |_| unreachable!()));
            let peer = async {
                let conn = server.accept().await.context("closed")?.await?;
                let (tx, rx) = conn.accept_bi().await?;
                let mut wire = Wire(tx, rx);
                wire.fixed::<32>(PAKE).await?;
                if wait_for_confirmation {
                    let pake = Pake::start(Role::Sender, CODE)?;
                    wire.send(PAKE, &pake.message()).await?;
                    wire.fixed::<32>(CONFIRM).await?;
                }
                Ok::<_, anyhow::Error>((conn, wire))
            };
            let _hold_peer = tokio::select! {
                result = &mut receiver => panic!("receiver finished early: {result:?}"),
                result = timeout(Duration::from_secs(5), peer) => result??,
            };
            assert!(!p.security.cleared());
            drop(receiver);
            assert!(p.security.cleared());
        }
        Ok(())
    }

    #[tokio::test]
    async fn wrong_exporter_and_premature_manifest_fail_before_consent() -> Result<()> {
        for premature in [false, true] {
            let tmp = tempfile::tempdir()?;
            let file = tmp.path().join("fixture");
            std::fs::write(&file, b"fixture")?;
            let source = Source::build(file, 16).await?;
            let manifest = serde_json::to_vec(&*source.manifest)?;
            let out = tmp.path().join("out");
            let server = listen(0)?;
            let addr = (Ipv4Addr::LOCALHOST, server.local_addr()?.port()).into();
            let p = report();
            let receiver = receive(addr, CODE, Some(out.clone()), 1, p.clone(), |_| {
                panic!("unauthenticated manifest reached consent")
            });
            let peer = async {
                let conn = server.accept().await.context("closed")?.await?;
                let (tx, rx) = conn.accept_bi().await?;
                let mut wire = Wire(tx, rx);
                let pake = Pake::start(Role::Sender, CODE)?;
                wire.send(PAKE, &pake.message()).await?;
                let mut ekm = [0; 32];
                conn.export_keying_material(&mut ekm, b"warpdrop-channel-bind", b"")
                    .unwrap();
                ekm[0] ^= 1;
                let session = pake.finish(wire.fixed(PAKE).await?, &ekm)?;
                assert!(session.verify(&wire.fixed(CONFIRM).await?).is_err());
                if !premature {
                    wire.send(CONFIRM, &session.confirmation()).await?;
                }
                wire.send(MANIFEST, &manifest).await?;
                conn.closed().await;
                Ok::<_, anyhow::Error>(())
            };
            let (result, sent) = timeout(Duration::from_secs(5), async {
                tokio::join!(receiver, peer)
            })
            .await?;
            sent?;
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("authentication failed"));
            assert!(p.security.cleared());
            assert!(p.borrow().sas.is_empty());
            assert!(!out.exists());
        }
        Ok(())
    }

    #[test]
    fn reject_oversize_data_before_payload_allocation() {
        for chunk_size in [1, 4096, crate::chunker::MAX_CHUNK] {
            let decode = |len: u32| {
                let [a, b, c, d] = len.to_be_bytes();
                decode_header([DATA, a, b, c, d], DATA, chunk_size)
            };
            let size = chunk_size as u32;
            assert!(decode(4).is_err());
            assert_eq!(decode(size + 5).unwrap(), chunk_size + 5);
            for len in [size + 6, size + 64 * 1024 + 1, u32::MAX] {
                assert_eq!(decode(len).unwrap_err().to_string(), "oversize frame");
            }
        }
    }
}
