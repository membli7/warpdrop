use clap::{Args, Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(version, about = "Transfer files and text over a local network")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    #[arg(long, global = true, help = "Show plain status lines on stderr")]
    pub quiet: bool,
}
#[derive(Subcommand)]
pub enum Command {
    /// Validate a source and print its content and metadata fingerprint offline
    Inspect {
        path: PathBuf,
        #[arg(long, default_value_t = 1048576)]
        chunk_size: usize,
    },
    /// Offer one file or directory
    Send {
        path: PathBuf,
        #[command(flatten)]
        security: Security,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long,default_value_t=4,value_parser=streams)]
        streams: usize,
        #[arg(long, default_value_t = 1048576)]
        chunk_size: usize,
        #[arg(long)]
        no_compress: bool,
        /// Serve an HTTPS link for 15 minutes instead of using QUIC
        #[arg(long)]
        web: bool,
        /// Bind HTTPS only to loopback for a local gateway
        #[arg(long, requires = "web")]
        web_loopback: bool,
        /// Allow the secret HTTPS link and QR on redirected stderr
        #[arg(long, requires = "web")]
        allow_web_output: bool,
        /// Shorten the HTTPS session lifetime (1 to 900 seconds)
        #[arg(long, requires = "web", value_parser = clap::value_parser!(u64).range(1..=900))]
        web_seconds: Option<u64>,
    },
    /// Receive a file or directory
    Recv {
        /// Explicitly accept an authenticated file offer without prompting
        #[arg(long)]
        accept: bool,
        #[command(flatten)]
        security: Security,
        #[command(flatten)]
        peer: Peer,
        /// Destination folder (default: Downloads/Warpdrop)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long,default_value_t=4,value_parser=streams)]
        streams: usize,
    },
    /// Transfer UTF-8 text without writing a file
    Clip {
        #[command(subcommand)]
        action: Clip,
    },
}
#[derive(Args)]
pub struct Security {
    /// Enable decoy listeners and web traps (default on for HTTPS)
    #[arg(long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    pub honeypot: Option<bool>,
    #[arg(long,value_delimiter=',',default_value="8080,8443,2222",value_parser=clap::value_parser!(u16).range(1025..))]
    pub decoy_ports: Vec<u16>,
    #[arg(long,default_value_t=warpdrop::security::DEFAULT_MAX)]
    pub max_bytes: u64,
    #[arg(long, default_value = "./warpdrop-audit.jsonl")]
    pub audit_log: PathBuf,
}
#[derive(Args)]
pub struct Peer {
    pub code: String,
    /// Skip discovery and dial the sender directly
    #[arg(long)]
    pub addr: Option<SocketAddr>,
}
#[derive(Subcommand)]
pub enum Clip {
    /// Read text from the argument or stdin
    Send {
        text: Option<String>,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Write the received text to stdout
    Recv {
        #[command(flatten)]
        peer: Peer,
    },
}
fn streams(s: &str) -> Result<usize, String> {
    s.parse::<usize>()
        .ok()
        .filter(|v| (1..=32).contains(v))
        .ok_or_else(|| "use 1 to 32 streams".to_owned())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arguments() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        for (args, expected) in [
            (vec!["warpdrop", "recv", "4-cobalt-anvil"], false),
            (vec!["warpdrop", "recv", "4-cobalt-anvil", "--accept"], true),
        ] {
            let Command::Recv { accept, .. } = Cli::try_parse_from(args).unwrap().command else {
                panic!("expected receiver");
            };
            assert_eq!(accept, expected);
        }
        assert!(
            Cli::try_parse_from(["warpdrop", "clip", "recv", "4-cobalt-anvil", "--accept"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["warpdrop", "send", "folder", "--streams", "0"]).is_err());
        assert!(
            Cli::try_parse_from(["warpdrop", "clip", "recv", "4-cobalt-anvil", "--quiet"]).is_ok()
        );
    }
}
