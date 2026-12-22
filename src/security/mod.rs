//! One controller per transfer. All listeners and workers share the same latch.
mod audit;
use crate::{
    chunker::{self, Manifest},
    crypto::{Pake, Session},
};
use anyhow::{ensure, Context, Result};
pub use audit::verify_audit;
use dashmap::DashMap;
use std::{
    collections::HashSet,
    fs,
    future::Future,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::Semaphore, time::sleep};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_MAX: u64 = 10 << 30;
const TTL: Duration = Duration::from_secs(1800);
fn now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

struct BlockEntry {
    failures: u8,
    expires: Instant,
}
#[derive(Default, Zeroize)]
pub(crate) struct Secrets {
    pub(crate) token: String,
    pub(crate) pake: Option<Pake>,
    pub(crate) session: Option<Session>,
}
struct Canary {
    path: PathBuf,
    expected: String,
    modified: SystemTime,
}
impl Canary {
    fn intact(&self) -> Result<()> {
        let root = self.path.parent().context("missing canary directory")?;
        chunker::regular(&root.symlink_metadata()?)?;
        ensure!(root.canonicalize()? == root, "canary directory moved");
        let meta = self.path.symlink_metadata()?;
        chunker::regular(&meta)?;
        ensure!(
            meta.is_file() && meta.modified()? == self.modified,
            "canary replaced"
        );
        let mut data = Vec::new();
        fs::File::open(&self.path)?
            .take(65)
            .read_to_end(&mut data)?;
        ensure!(data == self.expected.as_bytes(), "canary contents changed");
        Ok(())
    }
}

pub struct FailsafeController {
    pub(crate) secrets: Mutex<Zeroizing<Secrets>>,
    pub(crate) handshake: tokio::sync::Mutex<()>,
    owner: Mutex<Option<IpAddr>>,
    peers: DashMap<IpAddr, BlockEntry>,
    incidents: AtomicUsize,
    audit: Mutex<Option<audit::Audit>>,
    pub(crate) stop: CancellationToken,
    reason: OnceLock<String>,
    transition: Mutex<()>,
    max: u64,
    used: AtomicU64,
    mismatches: AtomicUsize,
    canary: Mutex<Option<Canary>>,
    partials: Mutex<HashSet<PathBuf>>,
    // A cancelled spawn_blocking job can outlive its async caller. Drain writes
    // before moving evidence and reject late jobs after the latch is set.
    io: Mutex<()>,
    pub(crate) traps: bool,
    pub(crate) slots: Arc<Semaphore>,
    id: String,
    endpoint: Mutex<Option<quinn::Endpoint>>,
    pub(crate) web: axum_server::Handle<std::net::SocketAddr>,
}
pub type Controller = Arc<FailsafeController>;
impl Drop for FailsafeController {
    fn drop(&mut self) {
        self.stop.cancel();
        if self.reason.get().is_none() {
            if let Ok(Some(c)) = self.canary.get_mut() {
                if c.intact().is_ok() {
                    let _ = fs::remove_file(&c.path);
                }
            }
        }
    }
}
impl FailsafeController {
    pub fn new(max: u64, path: &Path, traps: bool) -> Result<Controller> {
        Ok(Self::build(max, Some(audit::Audit::open(path)?), traps))
    }
    pub fn ephemeral() -> Controller {
        Self::build(DEFAULT_MAX, None, false)
    }
    fn build(max: u64, audit: Option<audit::Audit>, traps: bool) -> Controller {
        Arc::new(Self {
            secrets: Mutex::new(Zeroizing::new(Secrets::default())),
            handshake: tokio::sync::Mutex::new(()),
            owner: Mutex::default(),
            peers: DashMap::new(),
            incidents: AtomicUsize::new(0),
            audit: Mutex::new(audit),
            stop: CancellationToken::new(),
            reason: OnceLock::new(),
            transition: Mutex::new(()),
            max,
            used: AtomicU64::new(0),
            mismatches: AtomicUsize::new(0),
            canary: Mutex::default(),
            partials: Mutex::default(),
            io: Mutex::new(()),
            traps,
            slots: Arc::new(Semaphore::new(64)),
            id: format!("{:032x}", rand::random::<u128>()),
            endpoint: Mutex::default(),
            web: axum_server::Handle::new(),
        })
    }
    pub fn reason(&self) -> Option<&str> {
        self.reason.get().map(String::as_str)
    }
    pub fn cleared(&self) -> bool {
        let keys = self.secrets.lock().unwrap();
        keys.token.is_empty() && keys.session.is_none() && keys.pake.is_none()
    }
    fn log(&self, event: &str, ip: Option<IpAddr>, detail: &str) -> Result<()> {
        if let Some(a) = self.audit.lock().unwrap().as_mut() {
            a.append(&self.id, event, ip, detail)?;
        }
        Ok(())
    }
    pub(crate) fn attach(&self, ep: &quinn::Endpoint) -> Result<()> {
        let mut slot = self.endpoint.lock().unwrap();
        self.live()?;
        *slot = Some(ep.clone());
        Ok(())
    }
    pub fn trip(&self, reason: impl Into<String>) -> anyhow::Error {
        let _transition = self.transition.lock().unwrap();
        if self.reason.set(reason.into()).is_ok() {
            self.stop.cancel();
            self.secrets.lock().unwrap().zeroize();
            if let Some(ep) = self.endpoint.lock().unwrap().take() {
                ep.close(42u32.into(), b"security shutdown");
            }
            self.web.shutdown();
            let detail = self.reason().unwrap();
            if let Err(e) = self.log("FAILSAFE_TRIPPED", None, detail) {
                eprintln!("Audit write failed: {e}");
            }
        }
        anyhow::anyhow!("FAILSAFE_TRIPPED: {}", self.reason().unwrap())
    }
    pub(crate) fn live(&self) -> Result<()> {
        ensure!(
            self.reason().is_none() && !self.stop.is_cancelled(),
            "security shutdown"
        );
        Ok(())
    }
    pub fn blocked(&self, ip: IpAddr) -> bool {
        self.peers
            .get(&ip)
            .is_some_and(|b| b.expires > Instant::now() && b.failures >= 3)
    }
    pub(crate) fn audit_handle(&self) -> Result<Option<fs::File>> {
        self.audit
            .lock()
            .unwrap()
            .as_ref()
            .map(audit::Audit::file_handle)
            .transpose()
    }

    pub(crate) fn audited(&self) -> bool {
        self.audit.lock().unwrap().is_some()
    }
    pub fn incident(&self, ip: IpAddr, decoy: bool, detail: &str) {
        let now = Instant::now();
        if self.incidents.fetch_add(1, Ordering::Relaxed) % 1024 == 1023 {
            self.peers.retain(|_, entry| entry.expires > now);
        }
        let mut b = self.peers.entry(ip).or_insert(BlockEntry {
            failures: 0,
            expires: now + TTL,
        });
        if b.expires <= now {
            b.failures = 0;
        }
        let was = b.failures >= 3;
        b.failures = if decoy {
            3
        } else {
            b.failures.saturating_add(1)
        };
        b.expires = now + TTL;
        let block = !was && b.failures >= 3;
        drop(b);
        let event = if decoy { "PROBE" } else { "AUTH_FAILURE" };
        if self.log(event, Some(ip), detail).is_err()
            || (block && self.log("BLOCK", Some(ip), "1800s").is_err())
        {
            let _ = self.trip("audit log unavailable");
        }
    }
    pub(crate) fn claim(&self, ip: IpAddr) -> Result<()> {
        let mut owner = self.owner.lock().unwrap();
        if *owner.get_or_insert(ip) != ip {
            return Err(self.trip(format!("session replay from {ip}")));
        }
        self.live()
    }
    pub fn manifest(&self, m: &Manifest) -> Result<()> {
        if m.files.len() > 100_000 {
            return Err(self.trip("manifest exceeds 100000 entries"));
        }
        if m.total_bytes > self.max {
            return Err(self.trip(format!("offer exceeds --max-bytes {}", self.max)));
        }
        let mut remaining = self.max;
        for f in &m.files {
            if chunker::sanitize(&f.rel_path).is_err() {
                let name: String = f.rel_path.chars().take(256).collect();
                return Err(self.trip(format!("unsafe rel_path {name:?}")));
            }
            remaining = remaining
                .checked_sub(f.size)
                .ok_or_else(|| self.trip("manifest sizes exceed --max-bytes"))?;
        }
        self.live()
    }
    pub fn charge(&self, n: u64) -> Result<()> {
        self.live()?;
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                v.checked_add(n).filter(|v| *v <= self.max)
            })
            .map_err(|_| self.trip(format!("session exceeds --max-bytes {}", self.max)))?;
        Ok(())
    }
    pub(crate) fn mismatch(&self) -> Result<()> {
        if self.mismatches.fetch_add(1, Ordering::Relaxed) >= 5 {
            return Err(self.trip("six HASH_MISMATCH failures"));
        }
        Ok(())
    }
    pub(crate) fn writing(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        let lock = self.io.lock().unwrap();
        self.live()?;
        Ok(lock)
    }
    pub(crate) fn track(&self, path: &Path) {
        self.partials.lock().unwrap().insert(path.to_owned());
    }
    pub(crate) fn untrack(&self, path: &Path) {
        self.partials.lock().unwrap().remove(path);
    }
    pub fn arm(self: &Arc<Self>, out: &Path) -> Result<()> {
        let _guard = self.writing()?;
        ensure!(
            self.canary.lock().unwrap().is_none(),
            "output already armed"
        );
        let path =
            chunker::output_root(out, self)?.join(format!(".warpdrop-canary-{}.txt", self.id));
        let expected = blake3::hash(&rand::random::<[u8; 32]>())
            .to_hex()
            .to_string();
        let mut f = chunker::private_file(&path)?;
        f.write_all(expected.as_bytes())?;
        f.sync_all()?;
        drop(f);
        let modified = path.metadata()?.modified()?;
        *self.canary.lock().unwrap() = Some(Canary {
            path,
            expected,
            modified,
        });
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                let Some(c) = weak.upgrade() else { break };
                if c.check_canary().is_err() {
                    break;
                }
            }
        });
        Ok(())
    }
    pub fn check_canary(&self) -> Result<()> {
        self.live()?;
        if let Some(c) = self.canary.lock().unwrap().as_ref() {
            c.intact()
                .map_err(|e| self.trip(format!("canary tamper: {e}")))?;
        }
        Ok(())
    }
    fn quarantine(&self) -> Result<()> {
        let _guard = self.io.lock().unwrap();
        let canary = self.canary.lock().unwrap();
        let Some(c) = canary.as_ref() else {
            return Ok(());
        };
        let root = c.path.parent().context("missing output")?;
        chunker::regular(&root.symlink_metadata()?)?;
        ensure!(root.canonicalize()? == root, "output moved");
        let dest = root.join(format!(".warpdrop-quarantine-{}-{}", now(), self.id));
        chunker::private_dir(&dest, false)?;
        let mut paths = self.partials.lock().unwrap().clone();
        paths.insert(c.path.clone());
        let mut errors = Vec::new();
        for p in paths {
            if p.parent() != Some(root) {
                continue;
            }
            let to = dest.join(p.file_name().unwrap());
            match fs::rename(&p, &to) {
                Ok(()) => {
                    if let Err(e) = readonly(&to) {
                        errors.push(e.to_string());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => errors.push(format!("{}: {e}", p.display())),
            }
        }
        // Seal the container after all tracked entries have been moved.
        let mut perms = dest.metadata()?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&dest, perms)?;
        ensure!(errors.is_empty(), "quarantine incomplete: {errors:?}");
        Ok(())
    }
    pub async fn supervise<T>(&self, task: impl Future<Output = Result<T>>) -> Result<T> {
        let result = tokio::select! {biased;
            _=self.stop.cancelled()=>Err(anyhow::anyhow!("security shutdown")),
            r=task=>r,
        };
        if self.reason().is_none() {
            let _ = self.check_canary();
        }
        self.stop.cancel();
        self.web.shutdown();
        self.secrets.lock().unwrap().zeroize();
        if let Some(reason) = self.reason() {
            drop(self.transition.lock().unwrap());
            eprintln!("\x1b[1;31mFAILSAFE_TRIPPED: {reason}\x1b[0m");
            if let Err(e) = self.quarantine() {
                eprintln!("Quarantine error: {e}");
            }
            anyhow::bail!("FAILSAFE_TRIPPED: {reason}");
        }
        let _guard = self.io.lock().unwrap();
        if let Some(c) = self.canary.lock().unwrap().take() {
            fs::remove_file(c.path)?;
        }
        result
    }
    pub(crate) fn bait(&self, path: &str) -> String {
        match path {
            "/config.json" | "/api/v1/keys" => format!(
                r#"{{"CANARY_KEY_ID":"{}","environment":"production"}}"#,
                self.id
            ),
            "/admin" | "/wp-login.php" => format!(
                r#"<title>Sign in</title><form>Administrator login</form><!-- CANARY_KEY_ID={} -->"#,
                self.id
            ),
            _ => format!("CANARY_KEY_ID={}\nAPP_ENV=production\n", self.id),
        }
    }
    pub fn active_tarpits(&self) -> usize {
        64 - self.slots.available_permits()
    }
    pub async fn decoys(self: &Arc<Self>, ports: &[u16], loopback: bool) -> Result<Vec<u16>> {
        let mut bound = vec![];
        if !self.traps {
            return Ok(bound);
        }
        let host = if loopback {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        for &port in ports {
            ensure!(port > 1024, "invalid decoy port");
            let listener = match TcpListener::bind((host, port)).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Skipping decoy port {port}: {e}");
                    continue;
                }
            };
            bound.push(port);
            drop(self.spawn_decoy(listener, port));
        }
        Ok(bound)
    }

    /// Bind an ephemeral loopback listener and return a handle to its accept loop.
    /// Joining the handle after cancellation confirms the listener has closed.
    pub async fn loopback_decoy(
        self: &Arc<Self>,
        host: IpAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        ensure!(self.traps, "decoys disabled");
        ensure!(host.is_loopback(), "expected loopback address");
        let listener = TcpListener::bind((host, 0)).await?;
        let addr = listener.local_addr()?;
        ensure!(addr.port() > 1024, "invalid decoy port");
        Ok((addr, self.spawn_decoy(listener, addr.port())))
    }

    fn spawn_decoy(
        self: &Arc<Self>,
        listener: TcpListener,
        port: u16,
    ) -> tokio::task::JoinHandle<()> {
        let c = self.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = c.stop.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((mut socket, peer)) = accepted else {
                    break;
                };
                c.incident(peer.ip(), true, &format!("TCP {port}"));
                let Ok(slot) = c.slots.clone().try_acquire_owned() else {
                    continue;
                };
                let stop = c.stop.clone();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n{}",
                    c.bait("/.env")
                );
                tokio::spawn(async move {
                    let _permit = slot;
                    tokio::select! {
                        _ = stop.cancelled() => {},
                        _ = async {
                            for b in response.bytes() {
                                if socket.write_u8(b).await.is_err() {
                                    break;
                                }
                                sleep(Duration::from_millis(500)).await;
                            }
                        } => {}
                    }
                });
            }
        })
    }
}
fn readonly(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    if chunker::regular(&meta).is_err() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            readonly(&entry?.path())?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.is_file() && meta.nlink() > 1 {
            return Ok(());
        }
    }
    #[cfg(windows)]
    if meta.is_file() {
        return chunker::quarantine_file(path);
    }
    let mut perms = meta.permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Role;
    #[tokio::test]
    async fn ephemeral_decoys_require_enabled_loopback() {
        let disabled = FailsafeController::ephemeral();
        let local = Ipv4Addr::LOCALHOST.into();
        assert!(disabled.loopback_decoy(local).await.is_err());
        let enabled = FailsafeController::build(100, None, true);
        let other = Ipv4Addr::new(192, 0, 2, 1).into();
        let err = enabled.loopback_decoy(other).await.unwrap_err();
        assert_eq!(err.to_string(), "expected loopback address");
    }

    #[test]
    fn blocks_expire_and_audit_detects_edits() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("log");
        let c = FailsafeController::new(100, &path, true)?;
        let other = FailsafeController::new(100, &path, true)?;
        let ip = Ipv4Addr::LOCALHOST.into();
        for i in 1..=3 {
            c.incident(ip, false, "SPAKE2");
            assert_eq!(c.blocked(ip), i == 3);
            other.incident(ip, false, "web");
        }
        c.peers.get_mut(&ip).unwrap().expires = Instant::now();
        assert!(!c.blocked(ip));
        verify_audit(&path)?;
        let log = fs::read_to_string(&path)?;
        assert_eq!(log.lines().count(), 8);
        fs::write(&path, log.replacen("SPAKE2", "edited", 1))?;
        assert!(verify_audit(&path).is_err());
        assert!(FailsafeController::new(100, &path, true).is_err());
        Ok(())
    }
    #[test]
    fn six_mismatches_wipe_active_secrets() -> Result<()> {
        let c = FailsafeController::ephemeral();
        let a = Pake::start(Role::Sender, "4-cobalt-anvil")?;
        let b = Pake::start(Role::Receiver, "4-cobalt-anvil")?;
        {
            let mut keys = c.secrets.lock().unwrap();
            keys.session = Some(a.finish(b.message(), &[1; 32])?);
            keys.pake = Some(b);
            keys.token = "fixture".into();
        }
        for _ in 0..5 {
            c.mismatch()?;
        }
        assert!(!c.cleared());
        assert!(c.mismatch().is_err());
        assert!(c.stop.is_cancelled() && c.cleared());
        let _ = c.trip("other");
        assert!(c.reason().unwrap().contains("HASH_MISMATCH"));
        Ok(())
    }
    #[test]
    fn replay_and_overflow() {
        let c = FailsafeController::ephemeral();
        let ip = Ipv4Addr::LOCALHOST.into();
        c.claim(ip).unwrap();
        c.claim(ip).unwrap();
        assert!(c.claim(Ipv4Addr::new(127, 0, 0, 2).into()).is_err());
        let c = FailsafeController::build(u64::MAX, None, false);
        c.charge(u64::MAX).unwrap();
        assert!(c.charge(1).is_err());
    }
    #[tokio::test]
    async fn evidence_is_scoped_and_readonly() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let c = FailsafeController::ephemeral();
        c.arm(&root)?;
        let partial = root.join(".warpdrop-example.part");
        fs::write(&partial, "evidence")?;
        c.track(&partial);
        let unrelated = root.join(".warpdrop-unrelated.part");
        fs::write(&unrelated, "other")?;
        let trip = async { Err::<(), _>(c.trip("fixture")) };
        assert!(c.supervise(trip).await.is_err());
        assert!(unrelated.exists() && !partial.exists());
        let dir = fs::read_dir(&root)?
            .flatten()
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".warpdrop-quarantine-")
            })
            .unwrap();
        let evidence = dir.path().join(".warpdrop-example.part");
        assert_eq!(fs::read(&evidence)?, b"evidence");
        assert!(evidence.metadata()?.permissions().readonly());
        Ok(())
    }
}
