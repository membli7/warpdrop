use super::*;
use tempfile::tempdir;

#[test]
fn reject_unsafe_paths() {
    for p in [
        "../evil",
        "/tmp/evil",
        "a/../../x",
        "C:/outside",
        "C:evil",
        r"\\server\share",
        r"a\..\x",
        "a//b",
        "a/./b",
        "file:stream",
        "CON.txt",
        ".warpdrop-bad",
        "bad.",
    ] {
        assert!(sanitize(p).is_err(), "{p}");
    }
    sanitize("folder/.hidden").unwrap();
}

#[tokio::test]
async fn audited_offer_rejects_log_and_alias_before_sharing() -> Result<()> {
    let tmp = tempdir()?;
    let log = tmp.path().join("warpdrop-audit.jsonl");
    let c = FailsafeController::new(1024, &log, false)?;
    let share = tmp.path().join("share");
    fs::create_dir(&share)?;
    fs::write(share.join("file"), b"safe")?;
    Source::build_for_send(share.clone(), 32, &c).await?;
    fs::hard_link(&log, share.join("alias"))?;
    for path in [log, share, tmp.path().to_owned()] {
        let Err(err) = Source::build_for_send(path, 32, &c).await else {
            panic!("source included the active audit log");
        };
        assert!(err.to_string().contains("active audit log"));
    }
    Ok(())
}

#[tokio::test]
async fn nested_roundtrip() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("folder");
    let out = tmp.path().join("out");
    fs::create_dir_all(src.join("sub/empty")).unwrap();
    fs::write(src.join("sub/data"), vec![42; 2049]).unwrap();
    fs::write(src.join("blank"), []).unwrap();
    let source = Source::build(src, 512).await.unwrap();
    let mut recv = Receiver::open(out.clone(), source.manifest.clone())
        .await
        .unwrap();
    for i in (0..source.manifest.chunks.len()).rev() {
        let (flag, data) = source.read(i, true).await.unwrap();
        assert_eq!(flag, i < 4);
        assert!(recv.write(i, flag, data).await.unwrap());
    }
    let state = recv.state.clone();
    recv.finish().await.unwrap();
    assert!(!state.exists());
    let copy = Source::build(out.join("folder"), 512).await.unwrap();
    assert_eq!(copy.manifest, source.manifest);
}

#[tokio::test]
async fn corruption_and_resume() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("test");
    let out = tmp.path().join("out");
    fs::write(&src, b"abcdefghij").unwrap();
    let source = Source::build(src, 2).await.unwrap();
    let mut recv = Receiver::open(out.clone(), source.manifest.clone())
        .await
        .unwrap();
    assert!(!recv.write(0, false, b"xx".to_vec()).await.unwrap());
    assert!(!recv.has(0));
    for i in 0..2 {
        let (_, data) = source.read(i, false).await.unwrap();
        assert!(recv.write(i, false, data).await.unwrap());
    }
    recv.checkpoint().await.unwrap();
    let part = recv.staging.join("0");
    drop(recv);
    OpenOptions::new()
        .write(true)
        .open(&part)
        .unwrap()
        .write_all(b"xx")
        .unwrap();
    let mut recv = Receiver::open(out.clone(), source.manifest.clone())
        .await
        .unwrap();
    assert!(!recv.has(0));
    assert!(recv.has(1));
    for i in 0..5 {
        if !recv.has(i) {
            let (_, data) = source.read(i, false).await.unwrap();
            assert!(recv.write(i, false, data).await.unwrap());
        }
    }
    let state = recv.state.clone();
    fs::write(&part, b"0123456789").unwrap();
    assert!(recv.finish().await.is_err());
    assert!(state.exists());
    assert!(!out.join("test").exists());
}

#[tokio::test]
async fn malformed_layout_and_existing_destination() {
    let tmp = tempdir().unwrap();
    let file = tmp.path().join("test");
    fs::write(&file, b"abc").unwrap();
    let src = Source::build(file.clone(), 2).await.unwrap();
    let mut bad = (*src.manifest).clone();
    bad.chunks[0].offset = 1;
    bad.transfer_id = bad.id().unwrap();
    assert!(bad.validate().is_err());
    assert!(Receiver::open(tmp.path().to_owned(), src.manifest)
        .await
        .is_err());
    assert_eq!(fs::read(file).unwrap(), b"abc");
}

#[cfg(unix)]
#[test]
fn reject_symlink_parent() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::os::unix::fs::symlink(root.parent().unwrap(), root.join("link")).unwrap();
    assert!(checked(&root, "link/out").is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn private_staging_and_exclusive_receipt() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"test")?;
    let m = Source::build(src, 2).await?.manifest;
    let out = tmp.path().join("out");
    let r = Receiver::open(out.clone(), m.clone()).await?;
    for path in [&out, &r.staging, &r.state, &r.staging.join("0")] {
        assert_eq!(mode(&path.metadata()?) & 0o077, 0);
    }
    assert!(Receiver::open(out.clone(), m.clone()).await.is_err());
    drop(r);
    Receiver::open(out, m).await?;
    Ok(())
}

#[tokio::test]
async fn resume_rechecks_forged_bits_and_rejects_corrupt_state() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"abcdefgh")?;
    let m = Source::build(src, 4).await?.manifest;
    let out = tmp.path().join("out");
    let mut r = Receiver::open(out.clone(), m.clone()).await?;
    assert!(r.write(0, false, b"abcd".to_vec()).await?);
    r.checkpoint().await?;
    let state = r.state.clone();
    let part = r.staging.join("0");
    drop(r);
    let mut data = fs::read(&state)?;
    data[32] = 3;
    fs::write(&state, &data)?;
    let r = Receiver::open(out.clone(), m.clone()).await?;
    assert_eq!(r.bitmap(), &[1]);
    drop(r);
    data[32] = 0x80;
    fs::write(&state, &data)?;
    assert!(Receiver::open(out.clone(), m.clone()).await.is_err());
    data[32] = 1;
    data[0] ^= 1;
    fs::write(&state, &data)?;
    assert!(Receiver::open(out.clone(), m.clone()).await.is_err());
    data[0] ^= 1;
    fs::write(&state, &data)?;
    fs::write(part, b"short")?;
    assert!(Receiver::open(out.clone(), m).await.is_err());
    assert!(!out.join("item").exists());
    Ok(())
}

#[tokio::test]
async fn bounded_zstd_and_whole_file_verification() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, [7; 1024])?;
    let m = Source::build(src, 1024).await?.manifest;
    let out = tmp.path().join("out");
    let mut r = Receiver::open(out.clone(), m).await?;
    let bomb = zstd::bulk::compress(&vec![7; 1 << 20], 1)?;
    assert!(bomb.len() < 1024);
    assert!(!r.write(0, true, bomb).await?);
    let valid = zstd::bulk::compress(&[7; 1024], 1)?;
    let mut trailing = valid.clone();
    trailing.extend(zstd::bulk::compress(&[], 1)?);
    assert!(!r.write(0, true, trailing).await?);
    assert!(!r.has(0));
    assert!(r.write(0, true, valid).await?);
    fs::write(r.staging.join("0"), [8; 1024])?;
    assert!(r.finish().await.is_err());
    assert!(!out.join("item").exists());
    Ok(())
}

#[tokio::test]
async fn invalid_offsets_and_sizes_are_rejected() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"ab")?;
    let mut source = Source::build(src, 2).await?;
    let m = Arc::make_mut(&mut source.manifest);
    m.chunks[0].offset = u64::MAX;
    assert!(m.validate().is_err());
    assert!(source.read(0, false).await.is_err());
    let m = Arc::make_mut(&mut source.manifest);
    m.chunks[0].offset = 0;
    m.chunks[0].len = usize::MAX;
    assert!(m.validate().is_err());
    assert!(source.read(0, false).await.is_err());
    Ok(())
}

#[tokio::test]
async fn hard_linked_partial_is_never_written_or_resumed() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"good")?;
    let m = Source::build(src, 4).await?.manifest;
    let out = tmp.path().join("out");
    let mut r = Receiver::open(out.clone(), m.clone()).await?;
    let outside = tmp.path().join("outside");
    let part = r.staging.join("0");
    fs::write(&outside, b"safe")?;
    fs::remove_file(&part)?;
    fs::hard_link(&outside, &part)?;
    assert!(r.write(0, false, b"good".to_vec()).await.is_err());
    drop(r);
    assert!(Receiver::open(out, m).await.is_err());
    assert_eq!(fs::read(outside)?, b"safe");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_swap_cannot_redirect_publication() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("folder");
    fs::create_dir(&src)?;
    fs::write(src.join("item"), b"good")?;
    let out = tmp.path().join("out");
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    let m = Source::build(src, 4).await?.manifest;
    let mut r = Receiver::open(out.clone(), m).await?;
    assert!(r.write(0, false, b"good".to_vec()).await?);
    let dst = checked(&r.root, "folder/item")?;
    let part = r.staging.join("1");
    let file = verified_file(&part, &r.manifest.files[1])?;
    assert!(!out.join("folder").exists());
    std::os::unix::fs::symlink(&outside, out.join("folder"))?;
    assert!(guarded::publish(&file, &part, &dst).is_err());
    assert!(r.finish().await.is_err());
    assert!(!outside.join("item").exists());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn resumed_published_file_keeps_its_permissions() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"same")?;
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755))?;
    let m = Source::build(src, 4).await?.manifest;
    let out = tmp.path().join("out");
    let r = Receiver::open(out.clone(), m.clone()).await?;
    fs::remove_file(r.staging.join("0"))?;
    drop(r);
    let dst = out.join("item");
    fs::write(&dst, b"same")?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))?;
    let r = Receiver::open(out, m).await?;
    assert!(r.has(0));
    r.finish().await?;
    assert_eq!(mode(&dst.metadata()?), 0o600);
    Ok(())
}

#[tokio::test]
async fn failsafe_precedes_layout_validation_and_output_creation() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"abc")?;
    let m = Source::build(src, 2).await?.manifest;
    let out = tmp.path().join("out");
    for name in [
        "x/../y",
        r"x\../y",
        "D:relative",
        "D:/root",
        "//host/share",
        r"\\?\C:\foo",
        "/root",
    ] {
        let mut bad = (*m).clone();
        bad.files[0].rel_path = name.into();
        let c = FailsafeController::ephemeral();
        assert!(
            Receiver::open_protected(out.clone(), Arc::new(bad), c.clone())
                .await
                .is_err()
        );
        assert!(c.reason().unwrap().contains("unsafe rel_path"));
        assert!(c.live().is_err());
        assert!(!out.exists());
    }
    for total in [0, 3] {
        let mut bad = (*m).clone();
        bad.total_bytes = total;
        let c = FailsafeController::new(2, &tmp.path().join(format!("audit-{total}")), false)?;
        assert!(
            Receiver::open_protected(out.clone(), Arc::new(bad), c.clone())
                .await
                .is_err()
        );
        assert!(c.reason().unwrap().contains("--max-bytes"));
        assert!(c.live().is_err());
        assert!(!out.exists());
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn linked_output_ancestor_and_checkpoint_trip_before_writing() -> Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = tempdir()?;
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    let link = tmp.path().join("link");
    symlink(&outside, &link)?;
    let c = FailsafeController::ephemeral();
    assert!(c.arm(&link.join("new")).is_err());
    assert!(c.live().is_err());
    assert!(!outside.join("new").exists());

    let src = tmp.path().join("item");
    fs::write(&src, b"abc")?;
    let m = Source::build(src.clone(), 2).await?.manifest;
    let mut r = Receiver::open(tmp.path().join("out"), m).await?;
    fs::remove_file(&r.state)?;
    symlink(&src, &r.state)?;
    assert!(r.checkpoint().await.is_err());
    assert!(r.security.live().is_err());
    assert!(r.state.is_symlink());
    assert_eq!(fs::read(src)?, b"abc");
    Ok(())
}

#[tokio::test]
async fn write_rejects_truncated_partial_without_extending_it() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"abcd")?;
    let m = Source::build(src, 2).await?.manifest;
    let mut r = Receiver::open(tmp.path().join("out"), m).await?;
    let part = r.staging.join("0");
    fs::write(&part, b"a")?;
    assert!(r.write(1, false, b"cd".to_vec()).await.is_err());
    assert_eq!(fs::read(part)?, b"a");
    assert!(!r.has(1));
    Ok(())
}

#[tokio::test]
async fn resume_after_staging_cleanup_rechecks_published_file() -> Result<()> {
    let tmp = tempdir()?;
    let src = tmp.path().join("item");
    fs::write(&src, b"done")?;
    let m = Source::build(src, 4).await?.manifest;
    let out = tmp.path().join("out");
    let mut r = Receiver::open(out.clone(), m.clone()).await?;
    assert!(r.write(0, false, b"done".to_vec()).await?);
    r.checkpoint().await?;
    fs::rename(r.staging.join("0"), out.join("item"))?;
    fs::remove_dir(&r.staging)?;
    drop(r);
    let r = Receiver::open(out.clone(), m).await?;
    assert!(r.has(0));
    r.finish().await?;
    assert_eq!(fs::read(out.join("item"))?, b"done");
    assert_eq!(fs::read_dir(out)?.count(), 1);
    Ok(())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::{symlink_dir, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    async fn sample(base: &Path) -> Result<Arc<Manifest>> {
        let src = base.join("item");
        fs::write(&src, b"good")?;
        Ok(Source::build(src, 4).await?.manifest)
    }

    #[tokio::test]
    async fn symlink_ancestor_is_rejected() -> Result<()> {
        let tmp = tempdir()?;
        let link = tmp.path().join("alias");
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside)?;
        let link = match symlink_dir(&outside, &link) {
            Ok(()) => link,
            Err(e) if e.raw_os_error() == Some(1314) => {
                // On machines without symlink privileges, inspect the OS compatibility
                // link using only read-only path validation.
                let users = PathBuf::from(std::env::var_os("PUBLIC").context("PUBLIC")?);
                let link = users.parent().context("Users")?.join("All Users");
                ensure!(
                    link.symlink_metadata()?.is_symlink(),
                    "no real symlink fixture"
                );
                let c = FailsafeController::ephemeral();
                assert!(check_output_ancestors(&link.join("child"), &c).is_err());
                assert!(c.reason().is_some());
                assert!(
                    checked(&link.parent().unwrap().canonicalize()?, "All Users/child").is_err()
                );
                assert!(regular(&link.symlink_metadata()?).is_err());
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let c = FailsafeController::ephemeral();
        assert!(c.arm(&link.join("child")).is_err());
        assert!(c.reason().is_some());
        assert!(!outside.join("child").exists());
        Ok(())
    }

    #[tokio::test]
    async fn junction_swap_cannot_redirect_partial_writes() -> Result<()> {
        let tmp = tempdir()?;
        let mut r = Receiver::open(tmp.path().join("out"), sample(tmp.path()).await?).await?;
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("0"), b"safe")?;
        fs::rename(&r.staging, tmp.path().join("held"))?;
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile","-NonInteractive","-Command",
                "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:WD_LINK -Target $env:WD_TARGET | Out-Null"])
            .env("WD_LINK",r.staging.to_string_lossy().trim_start_matches(r"\\?\"))
            .env("WD_TARGET",&outside).status()?;
        assert!(status.success());
        assert!(regular(&r.staging.symlink_metadata()?).is_err());
        assert!(guarded::open(&r.staging.join("0"), true, false).is_err());
        assert!(r.write(0, false, b"good".to_vec()).await.is_err());
        assert!(r.security.reason().is_some());
        assert_eq!(fs::read(outside.join("0"))?, b"safe");
        Ok(())
    }

    #[tokio::test]
    async fn checkpoint_sharing_violation_preserves_previous_snapshot() -> Result<()> {
        let tmp = tempdir()?;
        let mut r = Receiver::open(tmp.path().join("out"), sample(tmp.path()).await?).await?;
        let old = fs::read(&r.state)?;
        let entries = fs::read_dir(&r.root)?.count();
        assert!(r.write(0, false, b"good".to_vec()).await?);
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&r.state)?;
        assert!(r.checkpoint().await.is_err());
        assert_eq!(fs::read(&r.state)?, old);
        assert_eq!(fs::read_dir(&r.root)?.count(), entries);
        drop(reader);
        // A reader sharing delete access must still see the complete old inode.
        let mut snapshot = File::open(&r.state)?;
        r.checkpoint().await?;
        let mut bytes = Vec::new();
        snapshot.read_to_end(&mut bytes)?;
        assert_eq!(bytes, old);
        let mut expected = old;
        expected[32] = 1;
        assert_eq!(fs::read(&r.state)?, expected);
        assert_eq!(fs::read_dir(&r.root)?.count(), entries);
        Ok(())
    }

    #[tokio::test]
    async fn checkpoint_hard_link_trips() -> Result<()> {
        let tmp = tempdir()?;
        let mut r = Receiver::open(tmp.path().join("out"), sample(tmp.path()).await?).await?;
        let outside = tmp.path().join("outside");
        fs::hard_link(&r.state, &outside)?;
        let old = fs::read(&outside)?;
        assert!(r.checkpoint().await.is_err());
        assert!(r.security.reason().is_some());
        assert_eq!(fs::read(outside)?, old);
        Ok(())
    }

    #[tokio::test]
    async fn output_has_one_receiver() -> Result<()> {
        let tmp = tempdir()?;
        let m = sample(tmp.path()).await?;
        let out = tmp.path().join("out");
        let r = Receiver::open(out.clone(), m.clone()).await?;
        assert!(Receiver::open(out.clone(), m.clone()).await.is_err());
        drop(r);
        Receiver::open(out, m).await?;
        Ok(())
    }
}
