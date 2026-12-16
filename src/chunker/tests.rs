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
