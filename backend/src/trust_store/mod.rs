//! The container's root-certificate store (Settings › Root CAs).
//!
//! Three layers:
//! * the system set — what the image ships (Debian's `ca-certificates` in the
//!   Docker image) and what xray would load on its own: Go's bundle file plus
//!   the certificate directories beside it;
//! * the operator's own CAs, kept in the database so they outlive the
//!   container;
//! * which of them the core trusts — system roots can be switched off one at a
//!   time or all together.
//!
//! The core is a Go program, and on Linux Go reads its roots ONCE, the first
//! time it needs them, from `SSL_CERT_FILE` and `SSL_CERT_DIR`. So the panel
//! never edits the image's files: it writes the merged set to a file of its own
//! and starts xray with the two variables pointing there. A change therefore
//! takes a core restart, and the page says so. Each bundle is named after its
//! content and never rewritten, so a running core keeps reading the file it
//! was started with right up to its restart.
//!
//! On Windows and macOS Go asks the OS instead and ignores both variables:
//! there the store reaches only the panel's own HTTPS requests.

pub mod cert;
pub mod fetch;

use std::{
    collections::{BTreeSet, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
};

use parking_lot::RwLock;
use sha2::{Digest, Sha256};

pub use cert::{CertInfo, Parsed};

use crate::db::DbPool;

/// Where the bundles go, under the data directory.
const DIR: &str = "data/trust";

/// Whether the core takes its roots from the bundle this module writes.
pub const CORE_APPLIES: bool = cfg!(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    ))
));

/// Go's bundle files and certificate directories on Linux
/// (`crypto/x509/root_linux.go`), in its order: the first readable file wins,
/// every directory is read.
const GO_CERT_FILES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const GO_CERT_DIRS: [&str; 2] = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

// ---------------------------------------------------------------------------
// What the database holds
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StoredCa {
    pub cert: Parsed,
    pub enabled: bool,
    pub added_at: String,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub custom: Vec<StoredCa>,
    /// Fingerprints of system roots switched off. Kept even when the image
    /// stops shipping one: a later image may bring it back.
    pub disabled_system: BTreeSet<String>,
    pub system_roots: bool,
    pub for_panel: bool,
}

impl Store {
    pub async fn load(db: &DbPool) -> anyhow::Result<Self> {
        let rows: Vec<(String, i64, String)> =
            sqlx::query_as("SELECT pem, enabled, added_at FROM trust_cas ORDER BY added_at, rowid")
                .fetch_all(db)
                .await?;
        let custom = rows
            .into_iter()
            .filter_map(|(pem, enabled, added_at)| {
                let cert = cert::read_lenient(pem.as_bytes()).into_iter().next();
                if cert.is_none() {
                    tracing::warn!("trust store: a saved CA no longer reads as a certificate");
                }
                Some(StoredCa {
                    cert: cert?,
                    enabled: enabled != 0,
                    added_at,
                })
            })
            .collect();
        let disabled_system = sqlx::query_scalar("SELECT fingerprint FROM trust_system_disabled")
            .fetch_all(db)
            .await?
            .into_iter()
            .collect();
        let (system_roots, for_panel): (i64, i64) =
            sqlx::query_as("SELECT system_roots, for_panel FROM trust_settings WHERE id = 1")
                .fetch_optional(db)
                .await?
                .unwrap_or((1, 1));
        Ok(Self {
            custom,
            disabled_system,
            system_roots: system_roots != 0,
            for_panel: for_panel != 0,
        })
    }

    pub async fn save(&self, db: &DbPool) -> anyhow::Result<()> {
        let mut tx = db.begin().await?;
        sqlx::query("DELETE FROM trust_cas")
            .execute(&mut *tx)
            .await?;
        for ca in &self.custom {
            sqlx::query(
                "INSERT INTO trust_cas (fingerprint, pem, enabled, added_at) VALUES (?, ?, ?, ?)",
            )
            .bind(&ca.cert.info.fingerprint)
            .bind(ca.cert.pem())
            .bind(i64::from(ca.enabled))
            .bind(&ca.added_at)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM trust_system_disabled")
            .execute(&mut *tx)
            .await?;
        for fp in &self.disabled_system {
            sqlx::query("INSERT INTO trust_system_disabled (fingerprint) VALUES (?)")
                .bind(fp)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO trust_settings (id, system_roots, for_panel) VALUES (1, ?, ?)
             ON CONFLICT(id) DO UPDATE SET system_roots = excluded.system_roots,
                                           for_panel = excluded.for_panel",
        )
        .bind(i64::from(self.system_roots))
        .bind(i64::from(self.for_panel))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Nothing here differs from what the core would do on its own — so it is
    /// started with no variables at all, exactly as before this page existed.
    pub fn is_default(&self) -> bool {
        self.system_roots
            && self.disabled_system.is_empty()
            && !self.custom.iter().any(|c| c.enabled)
    }

    /// The roots in force: the system set less what is switched off, then the
    /// operator's own, each certificate once.
    pub fn effective<'a>(&'a self, system: &'a SystemSet) -> Vec<&'a Parsed> {
        let mut seen = HashSet::new();
        let system_part = system
            .certs
            .iter()
            .filter(|_| self.system_roots)
            .filter(|c| !self.disabled_system.contains(&c.info.fingerprint));
        let custom_part = self.custom.iter().filter(|c| c.enabled).map(|c| &c.cert);
        system_part
            .chain(custom_part)
            .filter(|c| seen.insert(c.info.fingerprint.clone()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// The system set
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SystemSet {
    /// The bundle file read, else the first directory that held anything.
    pub source: Option<String>,
    /// Sorted by name.
    pub certs: Vec<Parsed>,
}

/// What the core would load on its own, read the way Go reads it.
///
/// `SSL_CERT_FILE` / `SSL_CERT_DIR` set on the panel itself are honoured as
/// Go would honour them — xray inherits the panel's environment — and on a
/// platform where Go asks the OS they are the only source there is.
pub fn read_system() -> SystemSet {
    let env_file = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty());
    let env_dirs = std::env::var_os("SSL_CERT_DIR").filter(|v| !v.is_empty());
    let files: Vec<PathBuf> = match env_file {
        Some(f) => vec![f.into()],
        None if CORE_APPLIES => GO_CERT_FILES.iter().map(PathBuf::from).collect(),
        None => Vec::new(),
    };
    let dirs: Vec<PathBuf> = match env_dirs {
        // OpenSSL's separator, which Go follows.
        Some(d) => d
            .to_string_lossy()
            .split(':')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
        None if CORE_APPLIES => GO_CERT_DIRS.iter().map(PathBuf::from).collect(),
        None => Vec::new(),
    };

    let mut set = SystemSet::default();
    let mut seen = HashSet::new();
    let mut take = |bytes: &[u8], certs: &mut Vec<Parsed>| {
        for c in cert::read_lenient(bytes) {
            if seen.insert(c.info.fingerprint.clone()) {
                certs.push(c);
            }
        }
    };
    let mut certs = Vec::new();
    for file in &files {
        if let Ok(bytes) = std::fs::read(file) {
            take(&bytes, &mut certs);
            set.source = Some(file.display().to_string());
            break;
        }
    }
    for dir in &dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        paths.sort();
        let before = certs.len();
        for path in paths {
            // `metadata` follows links: Debian's directory is mostly symlinks.
            if std::fs::metadata(&path).is_ok_and(|m| m.is_file())
                && let Ok(bytes) = std::fs::read(&path)
            {
                take(&bytes, &mut certs);
            }
        }
        if set.source.is_none() && certs.len() > before {
            set.source = Some(dir.display().to_string());
        }
    }
    certs.sort_by_cached_key(|c| c.info.name.to_lowercase());
    set.certs = certs;
    set
}

// ---------------------------------------------------------------------------
// What the running parts use
// ---------------------------------------------------------------------------

/// The variables a core start gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreEnv {
    pub bundle: PathBuf,
    /// Empty on purpose: Go reads every file in its certificate directories,
    /// and left to its defaults it would read the system's back in.
    pub dir: PathBuf,
    /// The bundle's content hash, also in its file name.
    pub tag: String,
}

/// The roots the panel's own HTTPS clients verify against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum PanelRoots {
    /// The OS's own, as before this page existed.
    #[default]
    System,
    /// The OS's plus these.
    Merge(Arc<[Vec<u8>]>),
    /// These and nothing else.
    Only(Arc<[Vec<u8>]>),
}

#[derive(Default)]
struct Runtime {
    /// For the next core start; `None` = no variables.
    core: Option<CoreEnv>,
    /// The tag the running core was started with; `None` = no variables.
    applied: Option<String>,
    panel: PanelRoots,
    /// Bumped whenever `panel` changes, so cached clients are rebuilt.
    generation: u64,
}

static RUNTIME: LazyLock<RwLock<Runtime>> = LazyLock::new(Default::default);

/// Read the store, write the bundle the next core start gets, and move the
/// panel's own clients over. At boot, before xray starts, and after every
/// save.
pub async fn apply(db: &DbPool) -> anyhow::Result<()> {
    let store = Store::load(db).await?;
    tokio::task::spawn_blocking(move || apply_blocking(&store, Path::new(DIR)))
        .await
        .map_err(|e| anyhow::anyhow!("trust store task failed: {e}"))?
}

fn apply_blocking(store: &Store, dir: &Path) -> anyhow::Result<()> {
    let system = read_system();
    let core = if CORE_APPLIES && !store.is_default() {
        Some(write_bundle(dir, &store.effective(&system))?)
    } else {
        None
    };
    let panel = panel_roots(store, &system);
    let mut rt = RUNTIME.write();
    if rt.panel != panel {
        rt.generation += 1;
        rt.panel = panel;
    }
    rt.core = core;
    let keep: Vec<String> = rt
        .core
        .iter()
        .map(|c| c.tag.clone())
        .chain(rt.applied.clone())
        .collect();
    drop(rt);
    sweep(dir, &keep);
    Ok(())
}

fn write_bundle(dir: &Path, certs: &[&Parsed]) -> anyhow::Result<CoreEnv> {
    let text: String = certs.iter().map(|c| c.pem()).collect();
    let tag = crate::xray::keygen::hex_lower(&Sha256::digest(text.as_bytes()))[..16].to_owned();
    let empty_dir = dir.join("certs.d");
    std::fs::create_dir_all(&empty_dir)?;
    let bundle = dir.join(format!("ca-bundle-{tag}.pem"));
    if !bundle.exists() {
        // Whole or not at all: a core starting mid-write would read half a set.
        let tmp = dir.join(format!(".ca-bundle-{tag}.tmp"));
        std::fs::write(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, &bundle)?;
    }
    Ok(CoreEnv {
        bundle: std::path::absolute(&bundle)?,
        dir: std::path::absolute(&empty_dir)?,
        tag,
    })
}

/// Drop bundles neither the running core nor the next start needs.
fn sweep(dir: &Path, keep: &[String]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(tag) = bundle_tag(&name)
            && !keep.iter().any(|k| k == tag)
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn bundle_tag(file_name: &str) -> Option<&str> {
    file_name.strip_prefix("ca-bundle-")?.strip_suffix(".pem")
}

fn panel_roots(store: &Store, system: &SystemSet) -> PanelRoots {
    if !store.for_panel || store.is_default() {
        return PanelRoots::System;
    }
    // reqwest refuses to build a client over a root rustls will not take;
    // one odd certificate must not cost the panel every HTTPS request.
    let usable = |c: &&Parsed| {
        rustls::RootCertStore::empty()
            .add(rustls::pki_types::CertificateDer::from(c.der.as_slice()))
            .is_ok()
    };
    if store.system_roots && store.disabled_system.is_empty() {
        let own = store.custom.iter().filter(|c| c.enabled).map(|c| &c.cert);
        PanelRoots::Merge(own.filter(usable).map(|c| c.der.clone()).collect())
    } else {
        let all = store.effective(system).into_iter();
        PanelRoots::Only(all.filter(usable).map(|c| c.der.clone()).collect())
    }
}

/// `reqwest::Client::builder()` over the store's roots. Every request the
/// panel makes to the outside world starts here.
pub fn http_client() -> reqwest::ClientBuilder {
    let roots = RUNTIME.read().panel.clone();
    let builder = reqwest::Client::builder();
    let certs = |ders: &[Vec<u8>]| -> Vec<reqwest::Certificate> {
        ders.iter()
            .filter_map(|d| reqwest::Certificate::from_der(d).ok())
            .collect()
    };
    match roots {
        PanelRoots::System => builder,
        PanelRoots::Merge(ders) => builder.tls_certs_merge(certs(&ders)),
        PanelRoots::Only(ders) => builder.tls_certs_only(certs(&ders)),
    }
}

/// Changes whenever [`http_client`] would build a different client.
pub fn generation() -> u64 {
    RUNTIME.read().generation
}

/// The variables for a core about to start, if the store has any.
pub fn core_env() -> Option<CoreEnv> {
    RUNTIME.read().core.clone()
}

/// Set [`core_env`] on a core about to start; returns its tag.
pub fn set_core_env(cmd: &mut tokio::process::Command) -> Option<String> {
    let env = core_env()?;
    cmd.env("SSL_CERT_FILE", &env.bundle)
        .env("SSL_CERT_DIR", &env.dir);
    Some(env.tag)
}

/// The panel started the core with `tag` (`None`: no variables).
pub fn note_core_started(tag: Option<String>) {
    RUNTIME.write().applied = tag;
}

/// The panel found a core already running: what was it started with?
/// `ssl_cert_file` is that process's `SSL_CERT_FILE`, if it could be read.
pub fn note_core_adopted(ssl_cert_file: Option<&str>) {
    let tag = ssl_cert_file
        .and_then(|f| Path::new(f).file_name()?.to_str().map(str::to_owned))
        .and_then(|name| bundle_tag(&name).map(str::to_owned));
    note_core_started(tag);
}

/// Whether the running core trusts a different set than the store now holds.
pub fn restart_required(core_running: bool) -> bool {
    if !CORE_APPLIES || !core_running {
        return false;
    }
    let rt = RUNTIME.read();
    rt.core.as_ref().map(|c| &c.tag) != rt.applied.as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(name: &str) -> Parsed {
        cert::read_strict(&cert::tests::ca_pem(name))
            .expect("read")
            .remove(0)
    }

    fn store(custom: Vec<(Parsed, bool)>) -> Store {
        Store {
            custom: custom
                .into_iter()
                .map(|(cert, enabled)| StoredCa {
                    cert,
                    enabled,
                    added_at: String::new(),
                })
                .collect(),
            disabled_system: BTreeSet::new(),
            system_roots: true,
            for_panel: true,
        }
    }

    fn system(names: &[&str]) -> SystemSet {
        SystemSet {
            source: None,
            certs: names.iter().map(|n| parsed(n)).collect(),
        }
    }

    fn names(certs: &[&Parsed]) -> Vec<String> {
        certs.iter().map(|c| c.info.name.clone()).collect()
    }

    #[test]
    fn default_until_something_changes() {
        let mut s = store(vec![(parsed("Mine"), false)]);
        assert!(s.is_default(), "a switched-off CA changes nothing");
        s.custom[0].enabled = true;
        assert!(!s.is_default());
        let mut s = store(vec![]);
        s.system_roots = false;
        assert!(!s.is_default());
        let mut s = store(vec![]);
        s.disabled_system.insert("AA".into());
        assert!(!s.is_default());
    }

    #[test]
    fn effective_set() {
        let sys = system(&["Sys A", "Sys B"]);
        let mut s = store(vec![(parsed("Mine"), true), (parsed("Off"), false)]);
        assert_eq!(names(&s.effective(&sys)), ["Sys A", "Sys B", "Mine"]);
        s.disabled_system
            .insert(sys.certs[0].info.fingerprint.clone());
        assert_eq!(names(&s.effective(&sys)), ["Sys B", "Mine"]);
        s.system_roots = false;
        assert_eq!(names(&s.effective(&sys)), ["Mine"]);
    }

    #[test]
    fn a_ca_the_system_already_has_counts_once() {
        let sys = system(&["Shared"]);
        let s = store(vec![(sys.certs[0].clone(), true)]);
        assert_eq!(s.effective(&sys).len(), 1);
    }

    #[test]
    fn panel_roots_follow_the_store() {
        let sys = system(&["Sys"]);
        let mine = parsed("Mine");
        let mut s = store(vec![(mine.clone(), true)]);
        assert_eq!(
            panel_roots(&s, &sys),
            PanelRoots::Merge(vec![mine.der.clone()].into())
        );
        s.disabled_system
            .insert(sys.certs[0].info.fingerprint.clone());
        assert_eq!(
            panel_roots(&s, &sys),
            PanelRoots::Only(vec![mine.der].into())
        );
        s.for_panel = false;
        assert_eq!(panel_roots(&s, &sys), PanelRoots::System);
        assert_eq!(panel_roots(&store(vec![]), &sys), PanelRoots::System);
    }

    #[test]
    fn bundle_is_named_after_its_content_and_swept() {
        let dir =
            std::env::temp_dir().join(format!("rxui-trust-{}", uuid::Uuid::new_v4().simple()));
        let a = parsed("A");
        let b = parsed("B");
        let one = write_bundle(&dir, &[&a]).expect("one");
        let again = write_bundle(&dir, &[&a]).expect("again");
        assert_eq!(one, again);
        let two = write_bundle(&dir, &[&a, &b]).expect("two");
        assert_ne!(one.tag, two.tag);
        let text = std::fs::read_to_string(&two.bundle).expect("read");
        assert_eq!(cert::read_lenient(text.as_bytes()).len(), 2);
        assert!(two.dir.is_dir());
        assert_eq!(std::fs::read_dir(&two.dir).expect("dir").count(), 0);
        sweep(&dir, std::slice::from_ref(&two.tag));
        assert!(!one.bundle.exists());
        assert!(two.bundle.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopted_core_tag_comes_from_the_file_name() {
        assert_eq!(bundle_tag("ca-bundle-0123abcd.pem"), Some("0123abcd"));
        assert_eq!(bundle_tag("ca-certificates.crt"), None);
    }
}
