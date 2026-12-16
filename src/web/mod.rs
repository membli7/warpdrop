use crate::chunker::{checked, private_dir, sanitize, Source};
use anyhow::{ensure, Context, Result};
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode as Status},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_server::tls_rustls::RustlsConfig;
use futures_util::{stream, StreamExt};
use qrcode::{Color, QrCode};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    io::{IsTerminal, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    path::PathBuf,
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncWriteExt, sync::Semaphore};
use tokio_util::io::{ReaderStream, SyncIoBridge};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

#[derive(Clone)]
struct Share {
    source: Arc<Source>,
    token: String,
    inbox: PathBuf,
    slots: Arc<Semaphore>,
    quota: Arc<Semaphore>,
}
// Session-local counters. Never record a request URL, credential or peer address.
#[derive(Default)]
struct Guard {
    probes: std::sync::atomic::AtomicUsize,
    denied: std::sync::atomic::AtomicUsize,
}
impl Guard {
    fn event(counter: &std::sync::atomic::AtomicUsize, label: &str) -> usize {
        let total = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if total.is_power_of_two() {
            eprintln!("Warpdrop security: {label} ({total} this session)");
        }
        total
    }
    fn denied(&self) -> Response {
        Self::event(&self.denied, "rejected credential");
        Status::UNAUTHORIZED.into_response()
    }
}
fn router(s: Share) -> Router {
    guarded_router(s, Arc::default())
}
fn guarded_router(s: Share, guard: Arc<Guard>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("index.html")) }))
        .route("/files", get(files))
        .route("/file/{index}", post(download))
        .route("/archive", post(archive))
        .route("/upload", post(upload))
        .fallback(|| async { Status::NOT_FOUND })
        .layer(DefaultBodyLimit::max(32 << 20))
        .layer(middleware::from_fn_with_state(
            (s.clone(), guard),
            authorize,
        ))
        .with_state(s)
}
async fn authorize(
    State((s, guard)): State<(Share, Arc<Guard>)>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(req.uri().path(), "/.env" | "/.git/config" | "/wp-login.php") {
        Guard::event(&guard.probes, "decoy path requested");
        return Status::NOT_FOUND.into_response();
    }
    // The public shell receives only a fragment. Native download forms keep
    // streaming in the browser without putting the credential in a URL.
    let path = req.uri().path();
    if path == "/archive" || path.starts_with("/file/") {
        if req.method() != axum::http::Method::POST {
            return guard.denied();
        }
        let Ok(permit) = s.slots.try_acquire() else {
            return Status::TOO_MANY_REQUESTS.into_response();
        };
        let (parts, body) = req.into_parts();
        let Ok(Ok(bytes)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            axum::body::to_bytes(body, 128),
        )
        .await
        else {
            return guard.denied();
        };
        if !bool::from(
            bytes
                .as_ref()
                .ct_eq(format!("token={}", s.token).as_bytes()),
        ) {
            return guard.denied();
        }
        drop(permit);
        return secure(next.run(Request::from_parts(parts, Body::empty())).await);
    }
    if path != "/" {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .map(HeaderValue::as_bytes)
            .unwrap_or_default();
        if !bool::from(provided.ct_eq(format!("Bearer {}", s.token).as_bytes())) {
            return guard.denied();
        }
    }
    let _slot = if path == "/upload" {
        let Ok(slot) = s.slots.try_acquire() else {
            return Status::TOO_MANY_REQUESTS.into_response();
        };
        Some(slot)
    } else {
        None
    };
    secure(next.run(req).await)
}
fn secure(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("content-security-policy",HeaderValue::from_static("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    res
}
async fn files(State(s): State<Share>) -> Json<serde_json::Value> {
    Json(serde_json::Value::Array(
        s.source
            .manifest
            .files
            .iter()
            .map(|f| serde_json::json!({"name":f.rel_path,"size":f.size,"dir":f.directory}))
            .collect(),
    ))
}
fn disposition(name: &str) -> HeaderValue {
    let escaped: String = name.bytes().map(|b| format!("%{b:02X}")).collect();
    format!("attachment; filename*=UTF-8''{escaped}")
        .parse()
        .expect("percent-encoded name")
}
async fn download(State(s): State<Share>, Path(index): Path<usize>) -> Result<Response, Status> {
    let entry = s
        .source
        .manifest
        .files
        .get(index)
        .filter(|f| !f.directory)
        .ok_or(Status::NOT_FOUND)?;
    let mut response = verified_stream(s.clone(), Some(index))?;
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        disposition(entry.rel_path.rsplit('/').next().unwrap_or("download")),
    );
    Ok(response)
}

fn copy_verified(source: &Source, index: usize, mut output: impl Write) -> Result<()> {
    let entry = &source.manifest.files[index];
    let mut file = std::fs::File::open(checked(&source.root, &entry.rel_path)?)?;
    ensure!(
        file.metadata()?.len() == entry.size,
        "source length changed"
    );
    let chunks = &source.manifest.chunks;
    let start = chunks.partition_point(|c| c.file < index);
    let mut buf = Vec::new();
    for c in chunks[start..].iter().take_while(|c| c.file == index) {
        buf.resize(c.len, 0);
        file.read_exact(&mut buf)?;
        ensure!(blake3::hash(&buf).as_bytes() == &c.hash, "source changed");
        output.write_all(&buf)?;
    }
    Ok(())
}
fn write_zip(source: &Source, stream: SyncIoBridge<tokio::io::DuplexStream>) -> Result<()> {
    let mut zip = ZipWriter::new_stream(stream);
    for (index, e) in source.manifest.files.iter().enumerate() {
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .unix_permissions(e.mode)
            .large_file(e.size >= u32::MAX as u64);
        if e.directory {
            zip.add_directory(format!("{}/", e.rel_path), options)?;
        } else {
            zip.start_file(e.rel_path.as_str(), options)?;
            copy_verified(source, index, &mut zip)?;
        }
    }
    zip.finish()?;
    Ok(())
}
fn verified_stream(s: Share, index: Option<usize>) -> Result<Response, Status> {
    let permit = s
        .slots
        .try_acquire_owned()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    let (reader, writer) = tokio::io::duplex(128 << 10);
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let output = SyncIoBridge::new(writer);
        match index {
            Some(i) => copy_verified(&s.source, i, output),
            None => write_zip(&s.source, output),
        }
    });
    // Propagate producer failures as broken HTTP bodies, never clean EOF.
    let end = stream::once(async move {
        worker
            .await
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        Ok::<_, std::io::Error>(Bytes::new())
    });
    Ok(Body::from_stream(ReaderStream::new(reader).chain(end)).into_response())
}
async fn archive(State(s): State<Share>) -> Result<Response, Status> {
    let mut res = verified_stream(s, None)?;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    res.headers_mut()
        .insert(header::CONTENT_DISPOSITION, disposition("warpdrop.zip"));
    Ok(res)
}
#[derive(serde::Deserialize)]
struct Upload {
    name: String,
}
async fn upload(State(s): State<Share>, Query(q): Query<Upload>, data: Bytes) -> Status {
    if q.name.contains('/') || sanitize(&q.name).is_err() || q.name.len() > 180 {
        return Status::BAD_REQUEST;
    }
    // Charge at least 1 MiB per item to bound tiny-file floods as well.
    let Ok(budget) = s
        .quota
        .try_acquire_many(data.len().div_ceil(1 << 20).max(1) as u32)
    else {
        return Status::PAYLOAD_TOO_LARGE;
    };
    // Keep human-readable text directly accessible. Quarantine all other types.
    let suffix = if q.name.ends_with(".txt") && std::str::from_utf8(&data).is_ok() {
        ""
    } else {
        ".upload"
    };
    let path = s
        .inbox
        .join(format!("{:016x}-{}{suffix}", OsRng.next_u64(), q.name));
    let Ok(mut f) = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    else {
        return Status::CONFLICT;
    };
    if f.write_all(&data).await.is_err() || f.sync_all().await.is_err() {
        drop(f);
        let _ = tokio::fs::remove_file(path).await;
        return Status::INTERNAL_SERVER_ERROR;
    }
    budget.forget();
    Status::CREATED
}
pub fn lan_ip() -> Result<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    sock.connect(("192.0.2.1", 9))?;
    match sock.local_addr()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Ok(ip),
        _ => anyhow::bail!("no LAN IPv4 address"),
    }
}
fn qr(url: &str) -> Result<String> {
    let code = QrCode::new(url.as_bytes()).map_err(|_| anyhow::anyhow!("QR encoding failed"))?;
    let size = code.width() + 8;
    let white = |x: usize, y: usize| {
        x < 4 || y < 4 || x >= size - 4 || y >= size - 4 || code[(x - 4, y - 4)] == Color::Light
    };
    let mut output = String::new();
    for y in (0..size).step_by(2) {
        for x in 0..size {
            output.push(match (white(x, y), white(x, y + 1)) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                _ => ' ',
            });
        }
        output.push('\n');
    }
    Ok(output)
}
pub async fn serve(src: Arc<Source>, port: u16) -> Result<()> {
    serve_with_options(src, port, false, 900).await
}

pub async fn serve_with_options(
    src: Arc<Source>,
    port: u16,
    allow_web_output: bool,
    seconds: u64,
) -> Result<()> {
    serve_bound(src, port, allow_web_output, seconds, false).await
}

pub async fn serve_bound(
    src: Arc<Source>,
    port: u16,
    allow_web_output: bool,
    seconds: u64,
    loopback: bool,
) -> Result<()> {
    ensure!(
        std::io::stderr().is_terminal() || allow_web_output,
        "web pairing needs a terminal or --allow-web-output for private redirected stderr"
    );
    ensure!((1..=900).contains(&seconds), "invalid web lifetime");
    let ip = if loopback {
        Ipv4Addr::LOCALHOST
    } else {
        lan_ip()?
    };
    let listener = TcpListener::bind((ip, port))?;
    listener.set_nonblocking(true)?;
    let cert = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
    let fingerprint = format!("{:x}", Sha256::digest(cert.cert.der().as_ref()));
    let tls = RustlsConfig::from_der(
        vec![cert.cert.der().to_vec()],
        cert.key_pair.serialize_der(),
    )
    .await?;
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let token = blake3::Hash::from_bytes(key).to_hex().to_string();
    let inbox = crate::downloads::destination()?;
    private_dir(&inbox, true).context("create Downloads/Warpdrop")?;
    let url = format!("https://{}/#{token}", listener.local_addr()?);
    eprintln!("{}\n{url}\nVerify certificate SHA-256: {fingerprint}\nAnyone with the URL can download and upload. Inbox: {}\nExpires in {seconds} seconds. Ctrl+C to stop.",qr(&url)?,inbox.display());
    let service = router(Share {
        source: src,
        token,
        inbox,
        slots: Arc::new(Semaphore::new(2)),
        quota: Arc::new(Semaphore::new(512)),
    });
    let server = axum_server::from_tcp_rustls(listener, tls)?.serve(service.into_make_service());
    tokio::select! {r=server=>r?,_=tokio::time::sleep(std::time::Duration::from_secs(seconds))=>{},_=tokio::signal::ctrl_c()=>{}}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tower::ServiceExt;
    #[tokio::test]
    async fn decoys_do_not_expose_files_or_lock_out_valid_clients() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("sample");
        std::fs::write(&source, "private")?;
        let guard = Arc::new(Guard::default());
        let app = guarded_router(
            Share {
                source: Arc::new(Source::build(source, 32).await?),
                inbox: tmp.path().to_owned(),
                token: "test".into(),
                slots: Arc::new(Semaphore::new(1)),
                quota: Arc::new(Semaphore::new(1)),
            },
            guard.clone(),
        );
        for path in ["/.env", "/.git/config", "/wp-login.php"] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty())?)
                .await?;
            assert_eq!(res.status(), Status::NOT_FOUND);
            assert!(axum::body::to_bytes(res.into_body(), 128).await?.is_empty());
        }
        assert_eq!(guard.probes.load(std::sync::atomic::Ordering::Relaxed), 3);
        for _ in 0..20 {
            let res = app
                .clone()
                .oneshot(Request::builder().uri("/files").body(Body::empty())?)
                .await?;
            assert!(res.status().is_client_error());
        }
        let req = Request::builder()
            .uri("/files")
            .header(header::AUTHORIZATION, "Bearer test")
            .body(Body::empty())?;
        assert_eq!(app.oneshot(req).await?.status(), Status::OK);
        Ok(())
    }

    #[tokio::test]
    async fn token_and_zip() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let folder = tmp.path().join("sample");
        std::fs::create_dir(&folder)?;
        std::fs::write(folder.join("hello.txt"), "hello")?;
        let src = Arc::new(Source::build(folder, 32).await?);
        let app = router(Share {
            source: src,
            inbox: tmp.path().to_owned(),
            token: "secret".into(),
            slots: Arc::new(Semaphore::new(1)),
            quota: Arc::new(Semaphore::new(1)),
        });
        for uri in ["/files?t=bad", "/file/1", "/archive", "/upload?name=bad"] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty())?)
                .await?;
            assert_eq!(res.status(), Status::UNAUTHORIZED);
        }
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/archive")
                    .body(Body::from("token=secret"))?,
            )
            .await?;
        assert_eq!(res.status(), Status::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 65536).await?;
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes))?;
        let mut content = String::new();
        zip.by_name("sample/hello.txt")?
            .read_to_string(&mut content)?;
        assert_eq!(content, "hello");
        for (name, status) in [
            ("..%2Fevil", Status::BAD_REQUEST),
            ("report.txt", Status::CREATED),
            ("next.txt", Status::PAYLOAD_TOO_LARGE),
        ] {
            let req = Request::builder()
                .method("POST")
                .header(header::AUTHORIZATION, "Bearer secret")
                .uri(format!("/upload?name={name}"))
                .body(Body::from("safe"))?;
            assert_eq!(app.clone().oneshot(req).await?.status(), status);
        }
        // Use a fresh budget so this specifically exercises the body limit.
        let app = router(Share {
            source: Arc::new(Source::build(tmp.path().join("sample"), 32).await?),
            inbox: tmp.path().to_owned(),
            token: "secret".into(),
            slots: Arc::new(Semaphore::new(1)),
            quota: Arc::new(Semaphore::new(512)),
        });
        let req = Request::builder()
            .method("POST")
            .uri("/upload?name=too-big")
            .header(header::AUTHORIZATION, "Bearer secret")
            .body(Body::from(vec![0; (32 << 20) + 1]))?;
        assert_eq!(
            app.clone().oneshot(req).await?.status(),
            Status::PAYLOAD_TOO_LARGE
        );
        std::fs::write(tmp.path().join("sample/hello.txt"), "other")?;
        for route in ["/file/1", "/archive"] {
            let req = Request::builder()
                .method("POST")
                .uri(route)
                .body(Body::from("token=secret"))?;
            let res = app.clone().oneshot(req).await?;
            assert_eq!(res.status(), Status::OK);
            assert!(axum::body::to_bytes(res.into_body(), 65536).await.is_err());
        }
        Ok(())
    }
}
