mod cli;
mod tui;

use anyhow::{ensure, Result};
use clap::Parser;
use cli::{Cli, Clip, Command, Peer};
use std::{
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    sync::Arc,
};
use warpdrop::{
    chunker::Source,
    crypto::{generate_code, validate_code},
    transport::{self, Offer, MAX_CLIP},
    web,
};

#[tokio::main]
async fn main() -> Result<()> {
    transport::tls_provider()?;
    let args = Cli::parse();
    let quiet = args.quiet;
    match args.command {
        Command::Inspect { path, chunk_size } => {
            let src = Source::build(path, chunk_size).await?;
            let m = &src.manifest;
            let files = m.files.iter().filter(|f| !f.directory).count();
            println!("Transfer ID  {}\nFiles        {files}\nDirectories  {}\nBytes        {}\nChunks       {}",
                m.transfer_id, m.files.len() - files, m.total_bytes, m.chunks.len());
            Ok(())
        }
        Command::Send {
            path,
            port,
            streams,
            chunk_size,
            no_compress,
            web: browser,
            web_loopback,
            allow_web_output,
            web_seconds,
        } => {
            eprintln!("Hashing files...");
            let src = Arc::new(Source::build(path, chunk_size).await?);
            if browser {
                return web::serve_bound(
                    src,
                    port,
                    allow_web_output,
                    web_seconds.unwrap_or(900),
                    web_loopback,
                )
                .await;
            }
            offer(Offer::Files(src), port, streams, !no_compress, quiet).await
        }
        Command::Recv {
            peer,
            out,
            streams,
            accept,
            max_bytes,
        } => {
            get(
                peer,
                Some(match out {
                    Some(path) => path,
                    None => warpdrop::downloads::destination()?,
                }),
                streams,
                quiet,
                accept,
                max_bytes,
            )
            .await
        }
        Command::Clip {
            action: Clip::Send { text, port },
        } => {
            let text = match text {
                Some(s) => s,
                None => {
                    let mut s = String::new();
                    io::stdin()
                        .take(MAX_CLIP as u64 + 1)
                        .read_to_string(&mut s)?;
                    s
                }
            };
            ensure!(text.len() <= MAX_CLIP, "maximum text size is 8 MiB");
            offer(Offer::Text(text), port, 1, false, quiet).await
        }
        Command::Clip {
            action: Clip::Recv { peer },
        } => get(peer, None, 1, quiet, false, None).await,
    }
}
async fn offer(data: Offer, port: u16, streams: usize, compress: bool, quiet: bool) -> Result<()> {
    let ep = transport::listen(port)?;
    let port = ep.local_addr()?.port();
    let _ad = transport::advertise(port)
        .map_err(|err| eprintln!("Discovery unavailable ({err}). Use --addr."));
    let location = format!(
        "{}:{port}",
        web::lan_ip()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| "0.0.0.0".into())
    );
    let code = generate_code();
    let p = transport::report();
    p.send_modify(|v| v.state = "Waiting for recipient");
    let result = tui::show(
        quiet,
        Some(&code),
        &location,
        p.clone(),
        transport::send(&ep, &code, data, streams, compress, p),
    )
    .await;
    ep.close(0u32.into(), b"finished");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ep.wait_idle()).await;
    result
}
async fn get(
    peer: Peer,
    out: Option<PathBuf>,
    streams: usize,
    quiet: bool,
    accept: bool,
    max_bytes: Option<u64>,
) -> Result<()> {
    validate_code(&peer.code)?;
    let p = transport::report();
    if out.is_some() && !accept {
        ensure!(io::stdin().is_terminal() && io::stderr().is_terminal(),
            "file receipt needs an interactive terminal; pass --accept to authorize unattended receipt");
    }
    let text = tui::show(quiet, None, "receiver", p.clone(), async {
        let addr = match peer.addr {
            Some(a) => a,
            None => transport::discover().await?,
        };
        transport::receive(addr, &peer.code, out, streams, p, |offer| {
            if let Some(limit) = max_bytes {
                ensure!(
                    offer.total_bytes <= limit,
                    "offer exceeds --max-bytes {limit}"
                );
            }
            if accept {
                return Ok(true);
            }
            tokio::task::block_in_place(|| tui::confirm_file(offer))
        })
        .await
    })
    .await?;
    if let Some(s) = text {
        io::stdout().lock().write_all(s.as_bytes())?;
    }
    Ok(())
}
