use crate::chunker::{checked, sanitize, Source};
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
use qrcode::{Color, QrCode};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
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
fn router(s: Share) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("index.html")) }))
        .route("/files", get(files))
        .route("/file/{index}", get(download))
        .route("/archive", get(archive))
        .route("/upload", post(upload))
        .fallback(|| async { Status::NOT_FOUND })
        .layer(DefaultBodyLimit::max(32 << 20))
        .layer(middleware::from_fn_with_state(s.clone(), authorize))
        .with_state(s)
}
async fn authorize(State(s): State<Share>, req: Request, next: Next) -> Response {
    let provided = req
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .find_map(|v| v.strip_prefix("t="))
        .unwrap_or_default();
    if !bool::from(provided.as_bytes().ct_eq(s.token.as_bytes())) {
        return Status::UNAUTHORIZED.into_response();
    }
    // Bound concurrent request bodies before Axum buffers their contents.
    let _slot = if req.method() == axum::http::Method::POST {
        let Ok(slot) = s.slots.try_acquire() else {
            return Status::TOO_MANY_REQUESTS.into_response();
        };
        Some(slot)
    } else {
        None
    };
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("content-security-policy",HeaderValue::from_static("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"));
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
    let name = entry.rel_path.clone();
    let root = s.source.root.clone();
    let path = tokio::task::spawn_blocking(move || checked(&root, &name))
        .await
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?
        .map_err(|_| Status::NOT_FOUND)?;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Status::NOT_FOUND)?;
    let mut response = Body::from_stream(ReaderStream::new(tokio::io::AsyncReadExt::take(
        file, entry.size,
    )))
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        disposition(entry.rel_path.rsplit('/').next().unwrap_or("download")),
    );
    Ok(response)
}

fn write_zip(source: &Source, stream: tokio::io::DuplexStream) -> Result<()> {
    let mut zip = ZipWriter::new_stream(SyncIoBridge::new(stream));
    for e in &source.manifest.files {
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .unix_permissions(e.mode)
            .large_file(e.size >= u32::MAX as u64);
        if e.directory {
            zip.add_directory(format!("{}/", e.rel_path), options)?;
        } else {
            let file = std::fs::File::open(checked(&source.root, &e.rel_path)?)?;
            zip.start_file(e.rel_path.as_str(), options)?;
            ensure!(
                std::io::copy(&mut file.take(e.size), &mut zip)? == e.size,
                "file changed"
            );
        }
    }
    zip.finish()?;
    Ok(())
}
async fn archive(State(s): State<Share>) -> Result<Response, Status> {
    let permit = s
        .slots
        .try_acquire_owned()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    let (reader, writer) = tokio::io::duplex(128 << 10);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Err(err) = write_zip(&s.source, writer) {
            eprintln!("ZIP stopped: {err}");
        }
    });
    let mut res = Body::from_stream(ReaderStream::new(reader)).into_response();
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
    // Never create a browser-supplied executable name or overwrite a local file.
    let path = s
        .inbox
        .join(format!("{:016x}-{}.upload", OsRng.next_u64(), q.name));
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
    let ip = lan_ip()?;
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
    let inbox = std::env::current_dir()?.join(format!("warpdrop-inbox-{:016x}", OsRng.next_u64()));
    tokio::fs::create_dir(&inbox)
        .await
        .context("create private upload folder")?;
    let url = format!("https://{}/?t={token}", listener.local_addr()?);
    eprintln!("{}\n{url}\nVerify certificate SHA-256: {fingerprint}\nAnyone with the URL can download and upload. Inbox: {}\nExpires in 15 minutes. Ctrl+C to stop.",qr(&url)?,inbox.display());
    let service = router(Share {
        source: src,
        token,
        inbox,
        slots: Arc::new(Semaphore::new(2)),
        quota: Arc::new(Semaphore::new(512)),
    });
    let server = axum_server::from_tcp_rustls(listener, tls).serve(service.into_make_service());
    tokio::select! {r=server=>r?,_=tokio::time::sleep(std::time::Duration::from_secs(900))=>{},_=tokio::signal::ctrl_c()=>{}}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tower::ServiceExt;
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
        for uri in [
            "/",
            "/files?t=bad",
            "/file/1",
            "/archive",
            "/upload?name=bad",
        ] {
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
                    .uri("/archive?t=secret")
                    .body(Body::empty())?,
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
        ] {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/upload?t=secret&name={name}"))
                .body(Body::from("safe"))?;
            assert_eq!(app.clone().oneshot(req).await?.status(), status);
        }
        Ok(())
    }
}
