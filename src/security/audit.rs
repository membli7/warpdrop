use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Seek, Write},
    net::IpAddr,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    timestamp_ms: u128,
    session: String,
    event: String,
    ip: Option<IpAddr>,
    detail: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    prev_hash: String,
    payload: Payload,
    entry_hash: String,
}
fn digest(prev: &str, payload: &Payload) -> Result<String> {
    let mut h = blake3::Hasher::new();
    h.update(prev.as_bytes());
    h.update(&serde_json::to_vec(payload)?);
    Ok(h.finalize().to_hex().to_string())
}

#[derive(Default)]
struct Tail {
    offset: u64,
    hash: Option<String>,
}
impl Tail {
    fn previous(&self) -> &str {
        self.hash
            .as_deref()
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000")
    }
    fn scan(&mut self, file: &mut File) -> Result<()> {
        ensure!(file.metadata()?.len() >= self.offset, "audit truncated");
        file.seek(std::io::SeekFrom::Start(self.offset))?;
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        while reader.read_line(&mut line)? != 0 {
            let record: Record = serde_json::from_str(&line)?;
            ensure!(
                line.strip_suffix('\n') == Some(serde_json::to_string(&record)?.as_str())
                    && record.prev_hash == self.previous()
                    && record.entry_hash == digest(self.previous(), &record.payload)?,
                "invalid audit chain at {}",
                self.offset
            );
            self.offset += line.len() as u64;
            self.hash = Some(record.entry_hash);
            line.clear();
        }
        Ok(())
    }
}
pub fn verify_audit(path: &Path) -> Result<()> {
    let mut file = File::open(path)?;
    file.lock_shared()?;
    Tail::default().scan(&mut file)
}

pub(super) struct Audit {
    file: File,
    tail: Tail,
}
impl Audit {
    pub fn open(path: &Path) -> Result<Self> {
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(meta) = path.symlink_metadata() {
            crate::chunker::regular(&meta)?;
        }
        let mut file = opts.create(true).read(true).append(true).open(path)?;
        file.lock()?;
        let mut tail = Tail::default();
        tail.scan(&mut file)?;
        file.unlock()?;
        Ok(Self { file, tail })
    }
    pub(super) fn file_handle(&self) -> Result<File> {
        Ok(self.file.try_clone()?)
    }

    pub fn append(
        &mut self,
        session: &str,
        event: &str,
        ip: Option<IpAddr>,
        detail: &str,
    ) -> Result<()> {
        // Separate CLI processes may share the default audit path.
        self.file.lock()?;
        let result = self.write(Payload {
            timestamp_ms: super::now(),
            session: session.into(),
            event: event.into(),
            ip,
            detail: detail.into(),
        });
        self.file.unlock()?;
        result
    }
    fn write(&mut self, payload: Payload) -> Result<()> {
        self.tail.scan(&mut self.file)?;
        let prev_hash = self.tail.previous().to_owned();
        let entry_hash = digest(&prev_hash, &payload)?;
        let record = Record {
            prev_hash,
            payload,
            entry_hash,
        };
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        self.tail.offset += line.len() as u64;
        self.tail.hash = Some(record.entry_hash);
        Ok(())
    }
}
