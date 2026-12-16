use anyhow::{ensure, Result};

pub async fn frame(tx: &mut quinn::SendStream, kind: u8, data: &[u8]) -> Result<()> {
    tx.write_all(&[kind]).await?;
    tx.write_all(&(data.len() as u32).to_be_bytes()).await?;
    tx.write_all(data).await?;
    Ok(())
}
pub async fn read(rx: &mut quinn::RecvStream, kind: u8) -> Result<Vec<u8>> {
    let mut header = [0; 5];
    rx.read_exact(&mut header).await?;
    ensure!(header[0] == kind);
    let len = u32::from_be_bytes(header[1..].try_into()?) as usize;
    ensure!(len <= 32, "unexpected test response length");
    let mut bytes = vec![0; len];
    rx.read_exact(&mut bytes).await?;
    Ok(bytes)
}
