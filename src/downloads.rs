use anyhow::{ensure, Context, Result};
use std::{env, path::PathBuf};

/// Resolve without creating anything before receiver consent.
pub fn destination() -> Result<PathBuf> {
    let downloads = match env::var_os("WARPDROP_DOWNLOADS") {
        Some(path) => PathBuf::from(path),
        None => platform_downloads()?,
    };
    ensure!(
        downloads.is_absolute(),
        "Downloads must be an absolute path"
    );
    let path = downloads.join("Warpdrop");
    match path.symlink_metadata() {
        Ok(meta) => {
            crate::chunker::regular(&meta)?;
            ensure!(meta.is_dir(), "Warpdrop destination must be a directory");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(path)
}

fn platform_downloads() -> Result<PathBuf> {
    #[cfg(any(windows, target_os = "linux"))]
    if cfg!(windows) || env::var_os("WSL_DISTRO_NAME").is_some() {
        return windows_downloads();
    }
    Ok(env::home_dir()
        .context("cannot determine home directory")?
        .join("Downloads"))
}

#[cfg(any(windows, target_os = "linux"))]
fn windows_downloads() -> Result<PathBuf> {
    use std::process::Command;
    #[cfg(windows)]
    let powershell = PathBuf::from(env::var_os("SystemRoot").context("missing SystemRoot")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    #[cfg(target_os = "linux")]
    let powershell = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe";
    let output = Command::new(powershell).args(["-NoProfile", "-NonInteractive", "-Command",
        r"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); [Console]::Write((Get-ItemPropertyValue -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction Stop))"
    ]).output().context("cannot query Windows Downloads, set WARPDROP_DOWNLOADS")?;
    ensure!(
        output.status.success() && !output.stdout.is_empty(),
        "cannot resolve Windows Downloads, set WARPDROP_DOWNLOADS"
    );
    let path = String::from_utf8(output.stdout)?;
    #[cfg(target_os = "linux")]
    {
        let converted = Command::new("/usr/bin/wslpath")
            .args(["-u", &path])
            .output()?;
        ensure!(
            converted.status.success(),
            "cannot translate Windows Downloads"
        );
        Ok(PathBuf::from(
            String::from_utf8(converted.stdout)?.trim_end(),
        ))
    }
    #[cfg(windows)]
    Ok(PathBuf::from(path))
}
