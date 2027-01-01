//! Certificates from Let's Encrypt: issued from the inbound form, renewed here.
//!
//! An inbound refers to one by its domain (`TlsCertSource::Acme`). The database
//! holds the certificate itself and a copy goes into files for the core, which
//! is given both the contents and the paths: with paths it re-reads the files
//! every hour on its own, so a renewal reaches clients without touching the
//! inbound or its connections.

pub mod challenge;
mod order;
#[cfg(test)]
mod tests;

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

use anyhow::Context as _;
use instant_acme::LetsEncrypt;
use serde::Serialize;
use tokio::sync::Mutex;
use ts_rs::TS;

use self::order::{Authority, Issued};
use crate::{db::DbPool, security::SecurityConfig, xray::keygen::cert_subject_name};

/// Where the files go, under the data directory.
const DIR: &str = "data/acme";

/// How often the certificates in use are looked over.
const CHECK_EVERY: Duration = Duration::from_hours(1);

/// How long a failed renewal rests. Let's Encrypt allows a domain five failed
/// checks an hour; there is a month to get it right.
const RETRY_AFTER_SECS: i64 = 6 * 3600;

/// An order that hangs must not hold the next one back for ever.
const ORDER_LIMIT: Duration = Duration::from_mins(4);

/// Orders take turns: each needs port 80 to itself.
static ORDERS: LazyLock<Mutex<()>> = LazyLock::new(Mutex::default);

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoredCert {
    pub domain: String,
    directory: String,
    cert: String,
    key: String,
    not_before: i64,
    pub not_after: i64,
    last_attempt: i64,
    pub last_error: String,
}

impl StoredCert {
    /// In the last third of its life — when the CA asks to renew, whatever that
    /// life is (90 days today, 45 announced).
    const fn due(&self, now: i64) -> bool {
        self.not_after - now < (self.not_after - self.not_before) / 3
    }
}

/// A certificate as the inbound form shows it.
#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/acme.ts")]
pub struct AcmeCert {
    pub domain: String,
    /// Unix seconds.
    #[ts(type = "number")]
    pub not_after: i64,
    /// Why the last renewal failed; `null` when it did not.
    pub last_error: Option<String>,
}

impl From<StoredCert> for AcmeCert {
    fn from(c: StoredCert) -> Self {
        Self {
            domain: c.domain,
            not_after: c.not_after,
            last_error: Some(c.last_error).filter(|e| !e.is_empty()),
        }
    }
}

fn authority() -> Authority {
    Authority {
        // For trying it out against the CA's staging server or a local one.
        directory: std::env::var("ACME_DIRECTORY_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| LetsEncrypt::Production.url().to_owned()),
        http_port: 80,
    }
}

/// The name to ask a certificate for, as it goes into DNS: lower case, a
/// national domain in its `xn--` form. Only whole domain names pass: the CA
/// gives no certificate for an address this way, and proves a wildcard only
/// through DNS.
pub fn normalize_domain(raw: &str) -> anyhow::Result<String> {
    let name = raw.trim().trim_end_matches('.');
    anyhow::ensure!(!name.is_empty(), "enter a domain");
    anyhow::ensure!(
        !name.starts_with("*."),
        "a wildcard certificate cannot be issued this way — enter the exact domain"
    );
    let ascii = reqwest::Url::parse(&format!("http://{name}/"))
        .ok()
        .filter(|u| u.path() == "/" && u.port().is_none() && u.username().is_empty())
        .and_then(|u| u.host_str().map(str::to_owned))
        .with_context(|| format!("{name:?} is not a domain name"))?;
    let domain = cert_subject_name(&ascii)?;
    anyhow::ensure!(
        domain.contains('.') && domain.parse::<std::net::IpAddr>().is_err(),
        "{domain:?} is not a public domain name"
    );
    Ok(domain)
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

pub struct Files {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Where a domain's certificate lies for the core, absolute. The name comes
/// from an inbound and turns into a path, so it is checked first.
pub fn files(domain: &str) -> anyhow::Result<Files> {
    files_in(Path::new(DIR), domain)
}

fn files_in(dir: &Path, domain: &str) -> anyhow::Result<Files> {
    let dir = std::path::absolute(dir.join(normalize_domain(domain)?))?;
    Ok(Files {
        cert: dir.join("fullchain.pem"),
        key: dir.join("privkey.pem"),
    })
}

fn write_files(dir: &Path, cert: &StoredCert) -> anyhow::Result<()> {
    let files = files_in(dir, &cert.domain)?;
    put(&files.key, &cert.key)?;
    put(&files.cert, &cert.cert)
}

/// Whole or not at all, and never absent: the core stops re-reading for good
/// the first time it finds a file missing.
fn put(path: &Path, text: &str) -> anyhow::Result<()> {
    if std::fs::read_to_string(path).is_ok_and(|now| now == text) {
        return Ok(());
    }
    let writing = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
    };
    writing().with_context(|| format!("writing {}", path.display()))
}

/// Lay every certificate out for the core. At boot, before it starts, and after
/// a restored backup brought certificates this host has no files for.
pub async fn write_all_files(db: &DbPool) {
    match load_all(db).await {
        Ok(certs) => {
            for cert in certs {
                if let Err(e) = write_files(Path::new(DIR), &cert) {
                    tracing::error!("certificate for {}: {e:#}", cert.domain);
                }
            }
        }
        Err(e) => tracing::error!("certificates not read: {e}"),
    }
}

// ---------------------------------------------------------------------------
// The database
// ---------------------------------------------------------------------------

pub async fn load_all(db: &DbPool) -> sqlx::Result<Vec<StoredCert>> {
    sqlx::query_as("SELECT * FROM acme_certs ORDER BY domain")
        .fetch_all(db)
        .await
}

async fn load(db: &DbPool, domain: &str) -> sqlx::Result<Option<StoredCert>> {
    sqlx::query_as("SELECT * FROM acme_certs WHERE domain = ?")
        .bind(domain)
        .fetch_optional(db)
        .await
}

async fn save(db: &DbPool, c: &StoredCert) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO acme_certs \
         (domain, directory, cert, key, not_before, not_after, last_attempt, last_error) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&c.domain)
    .bind(&c.directory)
    .bind(&c.cert)
    .bind(&c.key)
    .bind(c.not_before)
    .bind(c.not_after)
    .bind(c.last_attempt)
    .bind(&c.last_error)
    .execute(db)
    .await?;
    Ok(())
}

/// The domains inbounds refer to, switched-off ones included: one switched back
/// on must not come up with an expired certificate.
async fn in_use(db: &DbPool) -> anyhow::Result<HashSet<String>> {
    let configs: Vec<String> = sqlx::query_scalar("SELECT security_config FROM inbounds")
        .fetch_all(db)
        .await?;
    Ok(configs
        .iter()
        .filter_map(|json| serde_json::from_str(json).ok())
        .flat_map(|security| match security {
            SecurityConfig::Tls(tls) => tls.acme_domains(),
            SecurityConfig::None(_) | SecurityConfig::Reality(_) => Vec::new(),
        })
        // As the table spells it: an inbound made through the API may not.
        .filter_map(|domain| normalize_domain(&domain).ok())
        .collect())
}

// ---------------------------------------------------------------------------
// Issuing and renewing
// ---------------------------------------------------------------------------

/// A certificate for `domain`, and whether one already held was good enough:
/// Let's Encrypt gives the same name only five a week. With `anew` a fresh one
/// is asked for regardless.
pub async fn issue(db: &DbPool, domain: &str, anew: bool) -> anyhow::Result<(StoredCert, bool)> {
    obtain(db, &authority(), Path::new(DIR), domain, anew).await
}

async fn obtain(
    db: &DbPool,
    ca: &Authority,
    dir: &Path,
    domain: &str,
    anew: bool,
) -> anyhow::Result<(StoredCert, bool)> {
    let _turn = ORDERS.lock().await;
    let now = chrono::Utc::now().timestamp();
    let held = load(db, domain).await?;
    if let Some(cert) = &held
        && !anew
        && cert.directory == ca.directory
        && !cert.due(now)
    {
        write_files(dir, cert)?;
        return Ok((cert.clone(), true));
    }
    let issued = tokio::time::timeout(ORDER_LIMIT, order::issue(db, ca, domain))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("Let's Encrypt took too long, try again")));
    let stored = issued.and_then(|issued| to_store(issued, domain, &ca.directory, now));
    match stored {
        Ok(cert) => {
            save(db, &cert).await?;
            write_files(dir, &cert)?;
            tracing::info!("certificate for {domain} issued by Let's Encrypt");
            Ok((cert, false))
        }
        Err(e) => {
            // Kept only for one that is due, which is retried and then clears it.
            // Renewed early by hand, the reason is on the screen already, and
            // would otherwise stay on the card for months.
            if let Some(mut cert) = held
                && cert.due(now)
            {
                cert.last_attempt = now;
                cert.last_error = format!("{e:#}");
                save(db, &cert).await?;
            }
            Err(e)
        }
    }
}

fn to_store(issued: Issued, domain: &str, directory: &str, now: i64) -> anyhow::Result<StoredCert> {
    let (_, block) = x509_parser::pem::parse_x509_pem(issued.chain.as_bytes())
        .map_err(|e| anyhow::anyhow!("Let's Encrypt sent no certificate: {e}"))?;
    let leaf = block
        .parse_x509()
        .map_err(|e| anyhow::anyhow!("Let's Encrypt sent an unreadable certificate: {e}"))?;
    let validity = leaf.validity();
    Ok(StoredCert {
        domain: domain.to_owned(),
        directory: directory.to_owned(),
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        cert: issued.chain,
        key: issued.key,
        last_attempt: now,
        last_error: String::new(),
    })
}

pub fn spawn_renewals(db: DbPool) {
    tokio::spawn(async move {
        // Not in the rush of a boot, where the inbounds are still coming up.
        tokio::time::sleep(Duration::from_mins(2)).await;
        loop {
            if let Err(e) = renew(&db, &authority(), Path::new(DIR)).await {
                tracing::warn!("certificates not looked over: {e:#}");
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

async fn renew(db: &DbPool, ca: &Authority, dir: &Path) -> anyhow::Result<()> {
    let used = in_use(db).await?;
    let now = chrono::Utc::now().timestamp();
    for cert in load_all(db).await? {
        if used.contains(&cert.domain) {
            let rested = now - cert.last_attempt >= RETRY_AFTER_SECS;
            if cert.due(now)
                && (cert.last_error.is_empty() || rested)
                && let Err(e) = obtain(db, ca, dir, &cert.domain, false).await
            {
                tracing::error!("certificate for {} not renewed: {e:#}", cert.domain);
            }
        } else if cert.not_after < now {
            // Nothing refers to it and it is no good to anything that might.
            sqlx::query("DELETE FROM acme_certs WHERE domain = ?")
                .bind(&cert.domain)
                .execute(db)
                .await?;
            if let Ok(files) = files_in(dir, &cert.domain)
                && let Some(folder) = files.cert.parent()
            {
                let _ = std::fs::remove_dir_all(folder);
            }
        }
    }
    Ok(())
}
