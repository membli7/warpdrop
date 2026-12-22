//! Keep parent directories open across operations and never follow a final
//! symlink. Callers supply canonical roots and sanitized relative paths.
use super::regular;
use anyhow::{ensure, Context, Result};
#[cfg(unix)]
use rustix::fs::{self as at, AtFlags, Mode, OFlags};
#[cfg(not(unix))]
use std::fs;
use std::{fs::File, path::Path};

#[cfg(unix)]
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[cfg(unix)]
pub(super) fn directory(path: &Path) -> Result<File> {
    use std::path::Component;
    ensure!(path.is_absolute(), "expected absolute directory");
    let mut dir = at::open("/", DIR, Mode::empty())?;
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => dir = at::openat(&dir, name, DIR, Mode::empty())?,
            _ => anyhow::bail!("unsafe directory"),
        }
    }
    Ok(dir.into())
}

#[cfg(unix)]
fn parent(path: &Path) -> Result<(File, &std::ffi::OsStr)> {
    Ok((
        directory(path.parent().context("missing directory")?)?,
        path.file_name().context("missing filename")?,
    ))
}

// FILE_FLAG_OPEN_REPARSE_POINT only protects the last component. Open
// ancestors in order and deny delete sharing until the operation completes.
#[cfg(windows)]
fn pin_parents(path: &Path) -> Result<Vec<File>> {
    let parent = path.parent().context("missing directory")?;
    ensure!(parent.is_absolute(), "expected absolute directory");
    let dirs: Vec<_> = parent.ancestors().collect();
    dirs.into_iter().rev().map(directory).collect()
}

#[cfg(windows)]
pub(super) fn lock_output(root: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    let path = root.join(".warpdrop-lock");
    let _parents = pin_parents(&path)?;
    // Denying directory writes would also prevent our own checkpoint renames.
    // CREATE_NEW never opens an existing link, and Windows releases the name
    // when the last handle closes, including on abnormal process termination.
    Ok(fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?)
}

#[cfg(windows)]
fn directory(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    regular(&meta)?;
    ensure!(meta.is_dir(), "expected directory");
    Ok(file)
}

pub(super) fn open(path: &Path, write: bool, create: bool) -> Result<File> {
    #[cfg(windows)]
    let _parents = pin_parents(path)?;
    #[cfg(unix)]
    let file: File = {
        let (dir, name) = parent(path)?;
        let mut flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        flags |= if write {
            OFlags::WRONLY
        } else {
            OFlags::RDONLY
        };
        if create {
            flags |= OFlags::CREATE | OFlags::EXCL;
        }
        at::openat(dir, name, flags, Mode::from_raw_mode(0o600))?.into()
    };
    #[cfg(not(unix))]
    let file = {
        let mut options = fs::OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        options
            .read(!write)
            .write(write)
            .create_new(create)
            .open(path)?
    };
    let meta = file.metadata()?;
    regular(&meta)?;
    ensure!(meta.is_file(), "expected regular file");
    Ok(file)
}

#[derive(PartialEq)]
struct FileId {
    volume: u64,
    index: u64,
    links: u64,
}

#[cfg(unix)]
fn identity(file: &File) -> Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(FileId {
        volume: meta.dev(),
        index: meta.ino(),
        links: meta.nlink(),
    })
}

#[cfg(windows)]
fn identity(file: &File) -> Result<FileId> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns a live handle and info is writable for the duration of this call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(FileId {
        volume: info.dwVolumeSerialNumber.into(),
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        links: info.nNumberOfLinks.into(),
    })
}

pub(super) fn same_file(a: &File, b: &File) -> Result<bool> {
    let a = identity(a)?;
    let b = identity(b)?;
    Ok(a.volume == b.volume && a.index == b.index)
}

pub(super) fn single_link(file: &File) -> Result<()> {
    ensure!(identity(file)?.links == 1, "hard-linked file");
    Ok(())
}

#[cfg(windows)]
pub(super) fn attributes(path: &Path, original: Option<&File>) -> Result<File> {
    #[cfg(windows)]
    let _parents = pin_parents(path)?;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    regular(&file.metadata()?)?;
    if let Some(original) = original {
        ensure!(
            identity(original)? == identity(&file)?,
            "published file changed"
        );
    } else {
        ensure!(file.metadata()?.is_dir(), "expected directory");
    }
    Ok(file)
}

pub(super) fn mkdir(path: &Path) -> Result<()> {
    #[cfg(windows)]
    let _parents = pin_parents(path)?;
    #[cfg(unix)]
    {
        let (dir, name) = parent(path)?;
        at::mkdirat(dir, name, Mode::from_raw_mode(0o700))?;
    }
    #[cfg(not(unix))]
    super::private_dir(path, false)?;
    Ok(())
}

pub(super) fn replace_state(tmp: &Path, path: &Path) -> Result<()> {
    #[cfg(windows)]
    let _parents = pin_parents(path)?;
    ensure!(
        tmp.parent() == path.parent(),
        "checkpoint directory mismatch"
    );
    #[cfg(unix)]
    {
        let (dir, name) = parent(path)?;
        at::renameat(
            &dir,
            tmp.file_name().context("missing temporary name")?,
            &dir,
            name,
        )?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::rename(tmp, path).context("replace checkpoint")?;
    Ok(())
}

pub(super) fn remove(path: &Path, is_dir: bool) -> Result<()> {
    #[cfg(windows)]
    let _parents = pin_parents(path)?;
    #[cfg(unix)]
    {
        let (dir, name) = parent(path)?;
        let flags = if is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        at::unlinkat(dir, name, flags)?;
    }
    #[cfg(not(unix))]
    if is_dir {
        fs::remove_dir(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

// Linux links the exact open inode that passed BLAKE3 verification, even if
// the staging name changes. Never fall back to an unchecked path on failure.
pub(super) fn publish(file: &File, part: &Path, dst: &Path) -> Result<()> {
    #[cfg(windows)]
    let _parents = (pin_parents(part)?, pin_parents(dst)?);
    single_link(file)?;
    ensure!(
        identity(file)? == identity(&open(part, false, false)?)?,
        "staging file changed"
    );
    #[cfg(unix)]
    {
        let (dir, name) = parent(dst)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = format!("/proc/self/fd/{}", file.as_raw_fd());
            at::linkat(at::CWD, fd, &dir, name, AtFlags::SYMLINK_FOLLOW)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (staging, source) = parent(part)?;
            at::linkat(staging, source, &dir, name, AtFlags::empty())?;
        }
    }
    #[cfg(not(unix))]
    fs::hard_link(part, dst)?;
    Ok(())
}

pub(super) fn check_link_pair(file: &File, part: &Path) -> Result<()> {
    let id = identity(file)?;
    ensure!(
        id.links == 2 && id == identity(&open(part, false, false)?)?,
        "unexpected staging links"
    );
    Ok(())
}
