//! Blocking filesystem operations run on Tokio's blocking pool. Use a private
//! destination directory with no concurrent local writers.
use crate::security::{Controller, FailsafeController};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::task::spawn_blocking;
mod guarded;

pub const MAX_CHUNK: usize = 16 << 20;
type Digest = [u8; 32];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub rel_path: String,
    pub size: u64,
    pub mode: u32,
    pub directory: bool,
    pub hash: Digest,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub file: usize,
    pub offset: u64,
    pub len: usize,
    pub hash: Digest,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub transfer_id: String,
    pub total_bytes: u64,
    pub chunk_size: usize,
    pub files: Vec<Entry>,
    pub chunks: Vec<Chunk>,
}

pub fn sanitize(name: &str) -> Result<()> {
    ensure!(
        name.len() <= 4096
            && name.split('/').count() <= 128
            && !name.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
            && !name.chars().any(char::is_control),
        "invalid path"
    );
    for part in name.split('/') {
        let base = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        ensure!(
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && part.len() <= 255
                && matches!(
                    Path::new(part).components().next(),
                    Some(Component::Normal(_))
                ),
            "unsafe component"
        );
        ensure!(
            !matches!(
                base.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            ) && !((base.starts_with("COM") || base.starts_with("LPT"))
                && base.chars().count() == 4
                && base.ends_with([
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '\u{b9}', '\u{b2}', '\u{b3}'
                ]))
                && !part.to_ascii_lowercase().starts_with(".warpdrop-"),
            "reserved path"
        );
    }
    Ok(())
}

pub(crate) fn regular(meta: &fs::Metadata) -> Result<()> {
    ensure!(
        !meta.is_symlink() && (meta.is_dir() || meta.is_file()),
        "symlink or special file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(meta.file_attributes() & 0x400 == 0, "reparse point");
    }
    Ok(())
}

pub(crate) fn checked(root: &Path, name: &str) -> Result<PathBuf> {
    sanitize(name)?;
    let mut path = root.to_owned();
    for part in name.split('/') {
        path.push(part);
        match path.symlink_metadata() {
            Ok(meta) => {
                regular(&meta)?;
                ensure!(path.canonicalize()?.starts_with(root), "path escaped root");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}

fn mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            0o555
        } else if meta.is_dir() {
            0o755
        } else {
            0o644
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("manifest exceeds 100000 entries")]
pub struct TooManyFiles;

fn walk(root: &Path, name: String, paths: &mut Vec<String>) -> Result<()> {
    sanitize(&name)?;
    let path = root.join(&name);
    let meta = path.symlink_metadata()?;
    regular(&meta)?;
    if meta.is_dir() {
        for item in fs::read_dir(path)? {
            let file = item?.file_name();
            walk(
                root,
                format!("{name}/{}", file.to_str().context("non UTF-8 name")?),
                paths,
            )?;
        }
    }
    ensure!(paths.len() < 100_000, TooManyFiles);
    paths.push(name);
    Ok(())
}

impl Manifest {
    fn id(&self) -> Result<String> {
        Ok(blake3::hash(&serde_json::to_vec(&(
            self.total_bytes,
            self.chunk_size,
            &self.files,
            &self.chunks,
        ))?)
        .to_hex()
        .to_string())
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_CHUNK).contains(&self.chunk_size)
                && !self.files.is_empty()
                && self.files.len() <= 100_000
                && self.chunks.len() <= 250_000,
            "invalid manifest dimensions"
        );
        let mut names = HashSet::new();
        let mut dirs = HashSet::new();
        let mut chunks = self.chunks.iter();
        let mut total = 0u64;
        for (i, file) in self.files.iter().enumerate() {
            let name = file.rel_path.as_str();
            sanitize(name)?;
            ensure!(
                names.insert(name.to_lowercase()) && file.mode <= 0o777,
                "duplicate name or invalid permissions"
            );
            if let Some((parent, _)) = name.rsplit_once('/') {
                ensure!(dirs.contains(parent), "missing parent");
            } else {
                ensure!(i == 0, "multiple transfer roots");
            }
            if file.directory {
                ensure!(file.size == 0 && file.hash == [0; 32], "invalid directory");
                dirs.insert(name);
            }
            total = total.checked_add(file.size).context("size overflow")?;
            let mut offset = 0;
            while offset < file.size {
                let c = chunks.next().context("missing chunk")?;
                ensure!(
                    c.file == i
                        && c.offset == offset
                        && c.len as u64 == (file.size - offset).min(self.chunk_size as u64),
                    "invalid chunk layout"
                );
                offset = offset
                    .checked_add(c.len as u64)
                    .context("chunk offset overflow")?;
            }
        }
        ensure!(
            chunks.next().is_none()
                && total == self.total_bytes
                && self.transfer_id == self.id()?,
            "manifest mismatch"
        );
        Ok(())
    }
}

pub struct Source {
    pub root: PathBuf,
    pub manifest: Arc<Manifest>,
}
impl Source {
    pub async fn build(path: PathBuf, chunk_size: usize) -> Result<Self> {
        Self::build_inner(path, chunk_size, None).await
    }

    /// Exclude the active audit file, including aliases, before hashing an offer.
    pub async fn build_for_send(
        path: PathBuf,
        chunk_size: usize,
        security: &FailsafeController,
    ) -> Result<Self> {
        Self::build_inner(path, chunk_size, security.audit_handle()?).await
    }

    async fn build_inner(path: PathBuf, chunk_size: usize, audit: Option<File>) -> Result<Self> {
        spawn_blocking(move || {
            ensure!((1..=MAX_CHUNK).contains(&chunk_size), "invalid chunk size");
            regular(&path.symlink_metadata()?)?;
            let path = path.canonicalize()?;
            let root = path
                .parent()
                .context("cannot send filesystem root")?
                .to_owned();
            let mut paths = vec![];
            walk(
                &root,
                path.file_name()
                    .and_then(|n| n.to_str())
                    .context("invalid name")?
                    .to_owned(),
                &mut paths,
            )?;
            paths.sort();
            let mut m = Manifest {
                transfer_id: String::new(),
                total_bytes: 0,
                chunk_size,
                files: vec![],
                chunks: vec![],
            };
            let mut buffer = vec![0; chunk_size];
            for rel_path in paths {
                let path = checked(&root, &rel_path)?;
                let meta = path.symlink_metadata()?;
                regular(&meta)?;
                let mut entry = Entry {
                    rel_path,
                    mode: mode(&meta),
                    directory: meta.is_dir(),
                    hash: [0; 32],
                    size: 0,
                };
                if !entry.directory {
                    let mut file = guarded::open(&path, false, false)?;
                    if let Some(log) = &audit {
                        ensure!(
                            !guarded::same_file(&file, log)?,
                            "active audit log in source, choose --audit-log outside the share"
                        );
                    }
                    let meta = file.metadata()?;
                    let mut h = blake3::Hasher::new();
                    while entry.size < meta.len() {
                        let len = (meta.len() - entry.size).min(chunk_size as u64) as usize;
                        let data = &mut buffer[..len];
                        file.read_exact(data)?;
                        h.update(data);
                        ensure!(
                            m.chunks.len() < 250_000,
                            "too many chunks, increase chunk size"
                        );
                        m.chunks.push(Chunk {
                            file: m.files.len(),
                            offset: entry.size,
                            len,
                            hash: *blake3::hash(data).as_bytes(),
                        });
                        entry.size = entry
                            .size
                            .checked_add(len as u64)
                            .context("file size overflow")?;
                    }
                    entry.hash = *h.finalize().as_bytes();
                    m.total_bytes = m
                        .total_bytes
                        .checked_add(entry.size)
                        .context("size overflow")?;
                }
                m.files.push(entry);
            }
            m.transfer_id = m.id()?;
            m.validate()?;
            Ok(Self {
                root,
                manifest: Arc::new(m),
            })
        })
        .await?
    }

    pub async fn read(&self, index: usize, compress: bool) -> Result<(bool, Vec<u8>)> {
        let m = self.manifest.clone();
        let root = self.root.clone();
        spawn_blocking(move || {
            let c = m.chunks.get(index).context("bad index")?;
            let path = checked(
                &root,
                &m.files.get(c.file).context("bad file index")?.rel_path,
            )?;
            let raw = read_at(&path, c)?;
            ensure!(valid(&raw, c), "source changed");
            if compress {
                let packed = zstd::bulk::compress(&raw, 3)?;
                if packed.len() < raw.len() {
                    return Ok((true, packed));
                }
            }
            Ok((false, raw))
        })
        .await?
    }
}

fn check_range(c: &Chunk, size: u64) -> Result<()> {
    ensure!((1..=MAX_CHUNK).contains(&c.len), "invalid chunk length");
    let end = c
        .offset
        .checked_add(c.len as u64)
        .context("chunk offset overflow")?;
    ensure!(end <= size && end <= i64::MAX as u64, "chunk outside file");
    Ok(())
}

fn read_at(path: &Path, c: &Chunk) -> Result<Vec<u8>> {
    let mut f = guarded::open(path, false, false)?;
    check_range(c, f.metadata()?.len())?;
    f.seek(SeekFrom::Start(c.offset))?;
    let mut data = vec![0; c.len];
    f.read_exact(&mut data)?;
    Ok(data)
}
fn valid(data: &[u8], c: &Chunk) -> bool {
    data.len() == c.len && blake3::hash(data).as_bytes() == &c.hash
}

// Check ancestors before creating anything, including the canary.
fn check_output_ancestors(out: &Path, security: &FailsafeController) -> Result<()> {
    let absolute = std::path::absolute(out)?;
    let ancestors: Vec<_> = absolute.ancestors().collect();
    for path in ancestors.into_iter().rev() {
        match path.symlink_metadata() {
            Ok(meta) => {
                regular(&meta).map_err(|e| security.trip(format!("unsafe destination: {e}")))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn output_root(out: &Path, security: &FailsafeController) -> Result<PathBuf> {
    check_output_ancestors(out, security)?;
    private_dir(out, true)?;
    let root = out.canonicalize()?;
    check_root(&root, security)?;
    Ok(root)
}

fn check_root(root: &Path, security: &FailsafeController) -> Result<()> {
    let meta = root.symlink_metadata()?;
    if regular(&meta).is_err() || !meta.is_dir() || root.canonicalize()? != root {
        return Err(security.trip("unsafe destination root"));
    }
    Ok(())
}

pub(crate) fn private_dir(path: &Path, recursive: bool) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(recursive).create(path)
}

#[cfg(windows)]
pub(crate) fn quarantine_file(path: &Path) -> Result<()> {
    let original = guarded::open(path, false, false)?;
    guarded::single_link(&original)?;
    let file = guarded::attributes(path, Some(&original))?;
    let mut permissions = file.metadata()?.permissions();
    permissions.set_readonly(true);
    file.set_permissions(permissions)?;
    Ok(())
}

pub(crate) fn private_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.write(true).create_new(true).open(path)
}

// Checkpoints store a 32-byte manifest digest and LSB-first bitmap.
pub struct Receiver {
    security: Controller,
    _lock: File,
    root: PathBuf,
    state: PathBuf,
    staging: PathBuf,
    manifest: Arc<Manifest>,
    bits: Vec<u8>,
    digest: Digest,
    dirty: usize,
    existing: HashSet<usize>,
}
fn marked(bits: &[u8], i: usize) -> bool {
    bits[i / 8] & (1 << (i % 8)) != 0
}

impl Receiver {
    pub fn bitmap(&self) -> &[u8] {
        &self.bits
    }
    pub fn has(&self, index: usize) -> bool {
        index < self.manifest.chunks.len() && marked(&self.bits, index)
    }
    pub async fn open(out: PathBuf, manifest: Arc<Manifest>) -> Result<Self> {
        Self::open_protected(out, manifest, FailsafeController::ephemeral()).await
    }
    pub(crate) async fn open_protected(
        out: PathBuf,
        manifest: Arc<Manifest>,
        security: Controller,
    ) -> Result<Self> {
        spawn_blocking(move || {
            let _guard = security.writing()?;
            security.manifest(&manifest)?;
            manifest.validate()?;
            let root = output_root(&out, &security)?;
            #[cfg(unix)]
            let lock = {
                let dir = guarded::directory(&root)?;
                dir.try_lock()
                    .context("cannot lock output directory for receipt")?;
                dir
            };
            #[cfg(windows)]
            let lock =
                guarded::lock_output(&root).context("cannot lock output directory for receipt")?;
            let state = root.join(format!(".warpdrop-{}.state", manifest.transfer_id));
            let staging = root.join(format!(".warpdrop-{}.part", manifest.transfer_id));
            let digest = *blake3::hash(&serde_json::to_vec(&*manifest)?).as_bytes();
            let mut bits = vec![0; manifest.chunks.len().div_ceil(8)];
            for path in [&state, &staging] {
                if let Ok(meta) = path.symlink_metadata() {
                    regular(&meta).map_err(|e| security.trip(e.to_string()))?;
                }
            }
            let resume = state.try_exists()?;
            // An existing directory can contain a symlink further down the manifest.
            // Check every path before reporting conflicts or modifying a checkpoint.
            let mut conflict = false;
            for e in &manifest.files {
                let dst = checked(&root, &e.rel_path).map_err(|err| {
                    security.trip(format!("unsafe destination {:?}: {err}", e.rel_path))
                })?;
                conflict |= !resume && dst.try_exists()?;
            }
            ensure!(!conflict, "destination already exists");
            if resume {
                let mut checkpoint = guarded::open(&state, false, false)?;
                guarded::single_link(&checkpoint).map_err(|e| security.trip(e.to_string()))?;
                ensure!(
                    checkpoint.metadata()?.len() == 32 + bits.len() as u64,
                    "invalid state size"
                );
                let mut stored = [0; 32];
                checkpoint.read_exact(&mut stored)?;
                ensure!(stored == digest, "wrong checkpoint");
                checkpoint.read_exact(&mut bits)?;
                let used = manifest.chunks.len() % 8;
                ensure!(
                    used == 0 || bits.last().is_some_and(|b| b >> used == 0),
                    "invalid bitmap padding"
                );
                security.track(&state);
                security.track(&staging);
            } else {
                guarded::mkdir(&staging)?;
                security.track(&state);
                security.track(&staging);
                save(&state, &digest, &bits, &security)?;
            }
            // A crash after removing the empty staging directory can leave the
            // final checkpoint behind. Published files are reverified below.
            if resume && !staging.try_exists()? {
                guarded::mkdir(&staging)?;
            }
            regular(&staging.symlink_metadata()?).map_err(|e| security.trip(e.to_string()))?;
            ensure!(staging.is_dir(), "invalid staging path");
            #[cfg(unix)]
            if resume {
                use std::os::unix::fs::PermissionsExt;
                guarded::directory(&staging)?.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            let mut existing = HashSet::new();
            for (i, e) in manifest.files.iter().enumerate() {
                security.live()?;
                let dst = checked(&root, &e.rel_path).map_err(|err| {
                    security.trip(format!("unsafe destination {:?}: {err}", e.rel_path))
                })?;
                if e.directory {
                    if resume && dst.try_exists()? {
                        ensure!(dst.is_dir(), "invalid resume directory");
                        existing.insert(i);
                    }
                    // Keep incomplete transfers in staging. Creating directories
                    // at publication preserves their modes across interrupted writes.
                    continue;
                }
                let part = staging.join(i.to_string());
                if dst.try_exists()? {
                    ensure!(resume, "destination exists: {}", e.rel_path);
                    let file = verified_file(&dst, e)?;
                    if part.symlink_metadata().is_ok() {
                        // Crash between linking a verified file and removing its staging name.
                        check_staging(&security, &part)?;
                        guarded::check_link_pair(&file, &part)
                            .map_err(|e| security.trip(e.to_string()))?;
                        guarded::remove(&part, false)?;
                    }
                    guarded::single_link(&file).map_err(|e| security.trip(e.to_string()))?;
                    existing.insert(i);
                    continue;
                }
                if resume && part.symlink_metadata().is_ok() {
                    check_staging(&security, &part)?;
                    let file = guarded::open(&part, false, false)?;
                    guarded::single_link(&file).map_err(|e| security.trip(e.to_string()))?;
                    ensure!(file.metadata()?.len() == e.size, "invalid partial size");
                } else {
                    guarded::open(&part, true, true)?.set_len(e.size)?;
                }
            }
            for (i, c) in manifest.chunks.iter().enumerate() {
                if existing.contains(&c.file) {
                    // The entire published file was verified above.
                    bits[i / 8] |= 1 << (i % 8);
                } else if marked(&bits, i) {
                    let path = staging.join(c.file.to_string());
                    if !read_at(&path, c).is_ok_and(|data| valid(&data, c)) {
                        bits[i / 8] &= !(1 << (i % 8));
                    }
                }
            }
            let receiver = Self {
                security: security.clone(),
                _lock: lock,
                root,
                state,
                staging,
                manifest,
                bits,
                digest,
                dirty: 0,
                existing,
            };
            receiver.persist()?;
            Ok(receiver)
        })
        .await?
    }
    fn persist(&self) -> Result<()> {
        save(&self.state, &self.digest, &self.bits, &self.security)
    }
    pub async fn checkpoint(&mut self) -> Result<()> {
        let (path, digest, bits) = (self.state.clone(), self.digest, self.bits.clone());
        let security = self.security.clone();
        spawn_blocking(move || {
            let _guard = security.writing()?;
            save(&path, &digest, &bits, &security)
        })
        .await??;
        self.dirty = 0;
        Ok(())
    }
    pub async fn write(&mut self, index: usize, compressed: bool, bytes: Vec<u8>) -> Result<bool> {
        let c = self
            .manifest
            .chunks
            .get(index)
            .context("bad chunk index")?
            .clone();
        self.security.live()?;
        if self.has(index) {
            return Ok(true);
        }
        let path = self.staging.join(c.file.to_string());
        let size = self.manifest.files[c.file].size;
        let security = self.security.clone();
        let ok = spawn_blocking(move || -> Result<bool> {
            check_range(&c, size)?;
            if bytes.len() > c.len {
                return Ok(false);
            }
            let data = if compressed {
                // Only accept one frame. Bound both output and decoder history.
                let Ok(declared) = zstd::zstd_safe::get_frame_content_size(&bytes) else {
                    return Ok(false);
                };
                if declared.is_some_and(|size| size != c.len as u64)
                    || zstd::zstd_safe::find_frame_compressed_size(&bytes) != Ok(bytes.len())
                {
                    return Ok(false);
                }
                let mut decoder = zstd::bulk::Decompressor::new()?;
                decoder.window_log_max(MAX_CHUNK.ilog2())?;
                let Ok(data) = decoder.decompress(&bytes, c.len) else {
                    return Ok(false);
                };
                data
            } else {
                bytes
            };
            if !valid(&data, &c) {
                return Ok(false);
            }
            let _guard = security.writing()?;
            security.check_canary()?;
            check_staging(&security, &path)?;
            let mut f = guarded::open(&path, true, false)?;
            guarded::single_link(&f).map_err(|e| security.trip(e.to_string()))?;
            if f.metadata()?.len() != size {
                return Err(security.trip("partial size changed"));
            }
            f.seek(SeekFrom::Start(c.offset))?;
            f.write_all(&data)?;
            f.sync_data()?;
            Ok(true)
        })
        .await??;
        if ok {
            self.bits[index / 8] |= 1 << (index % 8);
            self.dirty += 1;
            if self.dirty >= 8 {
                self.checkpoint().await?;
            }
        }
        Ok(ok)
    }
    pub async fn finish(mut self) -> Result<()> {
        self.checkpoint().await?;
        spawn_blocking(move || {
            let security = &self.security;
            let _guard = security.writing()?;
            security.check_canary()?;
            ensure!(
                (0..self.manifest.chunks.len()).all(|i| self.has(i)),
                "incomplete transfer"
            );
            for (i, e) in self.manifest.files.iter().enumerate() {
                if e.directory {
                    let dst = checked(&self.root, &e.rel_path)
                        .map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
                    security.live()?;
                    if !self.existing.contains(&i) {
                        guarded::mkdir(&dst)?;
                    } else {
                        ensure!(dst.is_dir(), "resume directory changed");
                    }
                    continue;
                }
                let part = self.staging.join(i.to_string());
                let dst = checked(&self.root, &e.rel_path)
                    .map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
                security.live()?;
                if self.existing.contains(&i) {
                    guarded::single_link(&verified_file(&dst, e)?)
                        .map_err(|e| security.trip(e.to_string()))?;
                    continue;
                }
                check_staging(security, &part)?;
                let file = verified_file(&part, e)?;
                security.check_canary()?;
                guarded::single_link(&file).map_err(|e| security.trip(e.to_string()))?;
                guarded::publish(&file, &part, &dst)?;
                let published = verified_file(&dst, e)?;
                guarded::check_link_pair(&published, &part)
                    .map_err(|e| security.trip(e.to_string()))?;
                drop(file);
                guarded::remove(&part, false)?;
                guarded::single_link(&published).map_err(|e| security.trip(e.to_string()))?;
                #[cfg(windows)]
                let published = guarded::attributes(&dst, Some(&published))?;
                set_mode(&published, e.mode)?;
            }
            for (i, e) in self.manifest.files.iter().enumerate().rev() {
                if !e.directory {
                    continue;
                }
                security.live()?;
                let path = checked(&self.root, &e.rel_path)
                    .map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
                if self.existing.contains(&i) {
                    continue;
                }
                #[cfg(unix)]
                set_mode(&guarded::directory(&path)?, e.mode)?;
                #[cfg(windows)]
                set_mode(&guarded::attributes(&path, None)?, e.mode)?;
            }
            security.check_canary()?;
            guarded::remove(&self.staging, true)?;
            guarded::remove(&self.state, false)?;
            Ok(())
        })
        .await?
    }
}

fn set_mode(file: &File, mode: u32) -> Result<()> {
    let mut perms = file.metadata()?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(mode);
    }
    #[cfg(not(unix))]
    perms.set_readonly(mode & 0o200 == 0);
    file.set_permissions(perms)?;
    Ok(())
}

fn verified_file(path: &Path, entry: &Entry) -> Result<File> {
    let mut f = guarded::open(path, false, false)?;
    ensure!(
        f.metadata()?.len() == entry.size,
        "whole file size mismatch"
    );
    let mut h = blake3::Hasher::new();
    let count = std::io::copy(&mut (&mut f).take(entry.size), &mut h)?;
    ensure!(
        count == entry.size
            && f.metadata()?.len() == entry.size
            && h.finalize().as_bytes() == &entry.hash,
        "whole file hash mismatch"
    );
    Ok(f)
}

fn check_staging(security: &Controller, path: &Path) -> Result<()> {
    let dir = path.parent().context("staging directory missing")?;
    check_root(dir.parent().context("missing output")?, security)?;
    for p in [dir, path] {
        regular(&p.symlink_metadata()?)
            .map_err(|e| security.trip(format!("unsafe staging path: {e}")))?;
    }
    ensure!(path.is_file(), "invalid partial file");
    Ok(())
}
fn save(path: &Path, digest: &Digest, bits: &[u8], security: &Controller) -> Result<()> {
    security.check_canary()?;
    check_root(path.parent().context("missing output")?, security)?;
    match path.symlink_metadata() {
        Ok(meta) => {
            regular(&meta).map_err(|e| security.trip(format!("unsafe checkpoint: {e}")))?;
            ensure!(meta.is_file(), "invalid state path");
            let state = guarded::open(path, false, false)?;
            guarded::single_link(&state).map_err(|e| security.trip(e.to_string()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let tmp = path.with_extension(format!("tmp-{:032x}", rand::random::<u128>()));
    let mut f = guarded::open(&tmp, true, true)?;
    security.track(&tmp);
    let result = (|| -> Result<()> {
        f.write_all(digest)?;
        f.write_all(bits)?;
        f.sync_all()?;
        drop(f);
        security.check_canary()?;
        guarded::replace_state(&tmp, path)
    })();
    if result.is_ok() || guarded::remove(&tmp, false).is_ok() {
        security.untrack(&tmp);
    }
    result
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod manifest_safety {
    use super::*;

    #[tokio::test]
    async fn unsafe_manifest_names_trip_immediately() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("sample");
        fs::write(&file, b"data")?;
        let source = Source::build(file, 4).await?;
        for name in [
            "../outside.txt",
            r"..\outside.txt",
            "/outside.txt",
            r"C:\outside.txt",
            r"\\server\share\outside.txt",
        ] {
            let mut manifest = (*source.manifest).clone();
            manifest.files[0].rel_path = name.into();
            let security = FailsafeController::ephemeral();
            assert!(sanitize(name).is_err(), "{name}");
            assert!(security.manifest(&manifest).is_err(), "{name}");
            assert!(security.reason().unwrap().starts_with("unsafe rel_path"));
            assert!(security.live().is_err());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nested_symlink_trips_before_destination_conflict() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("folder");
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside.txt");
        fs::create_dir(&src)?;
        fs::write(src.join("item"), b"new")?;
        fs::write(&outside, b"original")?;
        fs::create_dir_all(out.join("folder"))?;
        std::os::unix::fs::symlink(&outside, out.join("folder/item"))?;
        let manifest = Source::build(src, 4).await?.manifest;
        let security = FailsafeController::ephemeral();
        let result = Receiver::open_protected(out.clone(), manifest, security.clone()).await;
        assert!(result.is_err());
        assert!(security.live().is_err());
        assert!(security.reason().unwrap().starts_with("unsafe destination"));
        assert_eq!(fs::read(outside)?, b"original");
        assert_eq!(fs::read_dir(out)?.count(), 1);
        Ok(())
    }
}
