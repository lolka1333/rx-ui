//! One certificate from the CA: account, order, proof of the domain, signing.

use std::{future::Future, pin::Pin, time::Duration};

use anyhow::Context as _;
use axum::{body::Bytes, http};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    Error, HttpClient, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};

use super::challenge;
use crate::db::DbPool;

/// Where the CA is, and the port it checks a domain on.
pub struct Authority {
    pub directory: String,
    pub http_port: u16,
}

/// A certificate as the CA signed it, with the key it was made for. PEM.
pub struct Issued {
    /// The leaf and the intermediates after it.
    pub chain: String,
    pub key: String,
}

/// Waiting for the CA: it checks a domain from several places, and a port that
/// drops packets costs it ten seconds or so before it says no.
const PATIENCE: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_millis(500))
    .backoff(1.5)
    .timeout(Duration::from_secs(75));

const ACCOUNT_GONE: &str = "urn:ietf:params:acme:error:accountDoesNotExist";

pub async fn issue(db: &DbPool, ca: &Authority, domain: &str) -> anyhow::Result<Issued> {
    // Before the CA hears of it: a failed check counts against the domain's
    // hourly limit there.
    let listener = match challenge::Listener::open(ca.http_port) {
        Ok(l) => Some(l),
        Err(e) => {
            anyhow::ensure!(
                challenge::answered_by_another(domain).await,
                "{}",
                port_refused(ca.http_port, &e)
            );
            None
        }
    };
    let issued = place_order(db, ca, domain).await;
    if let Some(l) = listener {
        l.close().await;
    }
    issued
}

fn port_refused(port: u16, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return format!("the panel is not allowed to open port {port}: {e}");
    }
    format!(
        "port {port} is taken by another program, and it does not pass \
         /.well-known/acme-challenge/ on to the panel: {e}"
    )
}

async fn place_order(db: &DbPool, ca: &Authority, domain: &str) -> anyhow::Result<Issued> {
    let names = [Identifier::Dns(domain.to_owned())];
    let request = NewOrder::new(&names);
    let mut order = match account(db, &ca.directory).await?.new_order(&request).await {
        // The CA forgot the account (a test server does on every restart).
        Err(Error::Api(p)) if p.r#type.as_deref() == Some(ACCOUNT_GONE) => {
            sqlx::query("DELETE FROM acme_account WHERE directory = ?")
                .bind(&ca.directory)
                .execute(db)
                .await?;
            account(db, &ca.directory).await?.new_order(&request).await
        }
        other => other,
    }
    .map_err(refused)?;

    // Held until the order settles: the CA may ask more than once.
    let _offers = offer_answers(&mut order).await?;
    match order.poll_ready(&PATIENCE).await {
        Ok(OrderStatus::Ready) => {}
        outcome => {
            let said = match outcome {
                Err(e) => format!("{:#}", refused(e)),
                Ok(status) => format!("the order ended up {status:?}"),
            };
            let why = failed_check(&mut order).await.unwrap_or(said);
            anyhow::bail!("Let's Encrypt could not confirm {domain}: {why}");
        }
    }

    let (key, csr) = signing_request(domain)?;
    order.finalize_csr(&csr).await.map_err(refused)?;
    let chain = order.poll_certificate(&PATIENCE).await.map_err(refused)?;
    Ok(Issued { chain, key })
}

/// Put up the answer for every name still to be proven and tell the CA to look.
async fn offer_answers(order: &mut Order) -> anyhow::Result<Vec<challenge::Offer>> {
    let mut offers = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(refused)?;
        // Proven by a recent order: the CA remembers it for a while.
        if authorization.status == AuthorizationStatus::Valid {
            continue;
        }
        let mut check = authorization
            .challenge(ChallengeType::Http01)
            .context("the CA does not offer the check on port 80 for this domain")?;
        offers.push(challenge::offer(
            &check.token,
            check.key_authorization().as_str(),
        ));
        check.set_ready().await.map_err(refused)?;
    }
    Ok(offers)
}

/// The CA's own words on why the check failed. They hang on the challenge, not
/// on the order.
async fn failed_check(order: &mut Order) -> Option<String> {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        let Ok(state) = authorization.refresh().await else {
            continue;
        };
        let detail = state
            .challenges
            .iter()
            .find_map(|c| c.error.as_ref()?.detail.clone());
        if detail.is_some() {
            return detail;
        }
    }
    None
}

/// A fresh P-256 key and the request to sign it. The crate has one of its own,
/// but on P-384, which few servers use.
fn signing_request(domain: &str) -> anyhow::Result<(String, Vec<u8>)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])?;
    // The CA reads the name from the SAN and ignores the subject.
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

/// The account orders are placed under, opened on the first one. Opening it
/// accepts the CA's terms, which the form says next to the button.
async fn account(db: &DbPool, directory: &str) -> anyhow::Result<Account> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT credentials FROM acme_account WHERE directory = ?")
            .bind(directory)
            .fetch_optional(db)
            .await?;
    let http = Box::new(PanelHttp::new()?);
    if let Some(json) = stored {
        let credentials: AccountCredentials =
            serde_json::from_str(&json).context("the stored Let's Encrypt account is damaged")?;
        return Account::builder_with_http(http)
            .from_credentials(credentials)
            .await
            .map_err(refused);
    }
    let (account, credentials) = Account::builder_with_http(http)
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_owned(),
            None,
        )
        .await
        .map_err(refused)?;
    sqlx::query("INSERT OR REPLACE INTO acme_account (directory, credentials) VALUES (?, ?)")
        .bind(directory)
        .bind(serde_json::to_string(&credentials)?)
        .execute(db)
        .await?;
    Ok(account)
}

/// What the CA said, or why it could not be asked.
fn refused(e: Error) -> anyhow::Error {
    match e {
        Error::Api(problem) => {
            let said = problem
                .detail
                .clone()
                .unwrap_or_else(|| problem.to_string());
            anyhow::anyhow!("Let's Encrypt refused: {said}")
        }
        Error::Timeout(_) => anyhow::anyhow!("Let's Encrypt did not finish in time, try again"),
        other => anyhow::Error::from(other).context("the request to Let's Encrypt failed"),
    }
}

/// The ACME client's requests, sent by the panel's own HTTP client: they verify
/// against the roots set in Settings › Root CAs.
struct PanelHttp(reqwest::Client);

impl PanelHttp {
    fn new() -> reqwest::Result<Self> {
        crate::trust_store::http_client()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map(Self)
    }
}

impl HttpClient for PanelHttp {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |e: reqwest::Error| Error::Other(Box::new(e));
            let (parts, body) = request.into_parts();
            // In memory already: an ACME request is a few kilobytes of JSON.
            let body = axum::body::to_bytes(axum::body::Body::new(body), usize::MAX)
                .await
                .map_err(|e| Error::Other(Box::new(e)))?;
            let response = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(other)?;
            Ok(http::Response::<reqwest::Body>::from(response).into())
        })
    }
}
