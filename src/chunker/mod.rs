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
                offset += c.len as u64;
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
                let meta = path.metadata()?;
                let mut entry = Entry {
                    rel_path,
                    mode: mode(&meta),
                    directory: meta.is_dir(),
                    hash: [0; 32],
                    size: 0,
                };
                if !entry.directory {
                    let mut file = File::open(path)?;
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
                        entry.size += len as u64;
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
            let path = checked(&root, &m.files[c.file].rel_path)?;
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

fn read_at(path: &Path, c: &Chunk) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(c.offset))?;
    let mut data = vec![0; c.len];
    f.read_exact(&mut data)?;
    Ok(data)
}
fn valid(data: &[u8], c: &Chunk) -> bool {
    data.len() == c.len && blake3::hash(data).as_bytes() == &c.hash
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
    #[cfg(unix)]
    _lock: File,
    root: PathBuf,
    state: PathBuf,
    staging: PathBuf,
    manifest: Arc<Manifest>,
    bits: Vec<u8>,
    digest: Digest,
    dirty: usize,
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
            if let Ok(meta) = out.symlink_metadata() {
                regular(&meta).map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
            }
            private_dir(&out, true)?;
            let root = out.canonicalize()?;
            #[cfg(unix)]
            let lock = {
                let dir = File::open(&root)?;
                dir.try_lock()
                    .context("cannot lock output directory for receipt")?;
                dir
            };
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
                let meta = state.symlink_metadata()?;
                ensure!(meta.is_file(), "invalid state file");
                regular(&meta)?;
                ensure!(meta.len() == 32 + bits.len() as u64, "invalid state size");
                let data = fs::read(&state)?;
                ensure!(
                    data.get(..32) == Some(digest.as_slice()) && data.len() == 32 + bits.len(),
                    "wrong checkpoint"
                );
                bits.copy_from_slice(&data[32..]);
                security.track(&state);
                security.track(&staging);
            } else {
                private_dir(&staging, false)?;
                security.track(&state);
                security.track(&staging);
                save(&state, &digest, &bits, &security)?;
            }
            regular(&staging.symlink_metadata()?)?;
            ensure!(staging.is_dir(), "invalid staging path");
            #[cfg(unix)]
            if resume {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
            }
            for (i, e) in manifest.files.iter().enumerate() {
                security.live()?;
                let dst = checked(&root, &e.rel_path).map_err(|err| {
                    security.trip(format!("unsafe destination {:?}: {err}", e.rel_path))
                })?;
                if e.directory {
                    private_dir(&dst, true)?;
                    continue;
                }
                if dst.try_exists()? {
                    ensure!(
                        resume && matches_file(&dst, e)?,
                        "destination exists: {}",
                        e.rel_path
                    );
                    continue;
                }
                let part = staging.join(i.to_string());
                if resume && part.symlink_metadata().is_ok() {
                    regular(&part.symlink_metadata()?).map_err(|e| security.trip(e.to_string()))?;
                    ensure!(part.is_file(), "invalid partial file");
                } else {
                    private_file(&part)?.set_len(e.size)?;
                }
            }
            for (i, c) in manifest.chunks.iter().enumerate() {
                if marked(&bits, i) {
                    let path = staging.join(c.file.to_string());
                    if path.try_exists()? && !read_at(&path, c).is_ok_and(|data| valid(&data, c)) {
                        bits[i / 8] &= !(1 << (i % 8));
                    }
                }
            }
            let receiver = Self {
                security: security.clone(),
                #[cfg(unix)]
                _lock: lock,
                root,
                state,
                staging,
                manifest,
                bits,
                digest,
                dirty: 0,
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
        if self.has(index) {
            return Ok(true);
        }
        let path = self.staging.join(c.file.to_string());
        let security = self.security.clone();
        let ok = spawn_blocking(move || -> Result<bool> {
            if bytes.len() > c.len {
                return Ok(false);
            }
            let data = if compressed {
                let Ok(data) = zstd::bulk::decompress(&bytes, c.len) else {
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
            let mut f = OpenOptions::new().write(true).open(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if f.metadata()?.nlink() != 1 {
                    return Err(security.trip("hard-linked staging file"));
                }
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
                    continue;
                }
                let part = self.staging.join(i.to_string());
                let dst = checked(&self.root, &e.rel_path)
                    .map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
                security.live()?;
                if part.symlink_metadata().is_ok() {
                    check_staging(security, &part)?;
                    ensure!(matches_file(&part, e)?, "whole file hash mismatch");
                    security.check_canary()?;
                    // Hard-link publication cannot replace an unrelated destination.
                    if !dst.try_exists()? {
                        fs::hard_link(&part, &dst)?;
                    }
                    ensure!(matches_file(&dst, e)?, "destination changed");
                    fs::remove_file(part)?;
                } else {
                    ensure!(matches_file(&dst, e)?, "published file changed");
                }
            }
            for e in self.manifest.files.iter().rev() {
                security.live()?;
                let path = checked(&self.root, &e.rel_path)
                    .map_err(|e| security.trip(format!("unsafe destination: {e}")))?;
                let mut perms = path.metadata()?.permissions();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    perms.set_mode(e.mode);
                }
                #[cfg(not(unix))]
                perms.set_readonly(e.mode & 0o200 == 0);
                fs::set_permissions(path, perms)?;
            }
            security.check_canary()?;
            fs::remove_file(&self.state)?;
            fs::remove_dir(&self.staging)?;
            Ok(())
        })
        .await?
    }
}

fn matches_file(path: &Path, entry: &Entry) -> Result<bool> {
    let mut f = File::open(path)?;
    if f.metadata()?.len() != entry.size {
        return Ok(false);
    }
    let mut h = blake3::Hasher::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(h.finalize().as_bytes() == &entry.hash)
}

fn check_staging(security: &Controller, path: &Path) -> Result<()> {
    let dir = path.parent().context("staging directory missing")?;
    for p in [dir, path] {
        regular(&p.symlink_metadata()?)
            .map_err(|e| security.trip(format!("unsafe staging path: {e}")))?;
    }
    ensure!(path.is_file(), "invalid partial file");
    Ok(())
}
fn save(path: &Path, digest: &Digest, bits: &[u8], security: &Controller) -> Result<()> {
    security.live()?;
    let tmp = path.with_extension(format!("tmp-{:032x}", rand::random::<u128>()));
    let mut f = private_file(&tmp)?;
    security.track(&tmp);
    f.write_all(digest)?;
    f.write_all(bits)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    security.untrack(&tmp);
    #[cfg(unix)]
    File::open(path.parent().context("no parent")?)?.sync_all()?;
    Ok(())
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
