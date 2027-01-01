//! The whole path against a small CA of our own: it speaks the protocol over
//! plain HTTP and checks the domain for real, by fetching the answer.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use x509_parser::prelude::{FromDer as _, X509CertificationRequest};

use super::*;

const DOMAIN: &str = "vpn.example.com";
const TIMEOUT: &str = "Timeout during connect (likely firewall problem)";

#[derive(Default, Clone)]
enum Stage {
    #[default]
    Pending,
    Ready,
    Refused(String),
    Issued,
}

#[derive(Default)]
struct Ca {
    base: String,
    /// Where it looks for the answer.
    http_port: u16,
    /// Cannot reach the domain, whatever the panel does.
    unreachable: AtomicBool,
    /// Checked the domain a while ago and takes its word for it.
    remembers: AtomicBool,
    /// Does not know the account the next order is placed under.
    forgetful: AtomicBool,
    accounts: AtomicUsize,
    orders: AtomicUsize,
    stage: parking_lot::Mutex<Stage>,
}

impl Ca {
    fn order(&self) -> Value {
        let status = match *self.stage.lock() {
            Stage::Pending => "pending",
            Stage::Ready => "ready",
            Stage::Refused(_) => "invalid",
            Stage::Issued => "valid",
        };
        json!({
            "status": status,
            "authorizations": [format!("{}/authorization", self.base)],
            "finalize": format!("{}/finalize", self.base),
            "certificate": format!("{}/certificate", self.base),
        })
    }

    fn challenge(&self) -> Value {
        let (status, error) = match &*self.stage.lock() {
            Stage::Pending => ("pending", Value::Null),
            Stage::Ready | Stage::Issued => ("valid", Value::Null),
            Stage::Refused(why) => ("invalid", json!({ "detail": why })),
        };
        json!({
            "type": "http-01",
            "url": format!("{}/challenge", self.base),
            "token": "tok",
            "status": status,
            "error": error,
        })
    }

    async fn look(&self) -> Stage {
        if self.unreachable.load(SeqCst) {
            return Stage::Refused(TIMEOUT.into());
        }
        let port = self.http_port;
        let url = format!("http://127.0.0.1:{port}/.well-known/acme-challenge/tok");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        match client.get(url).send().await {
            Ok(r) if r.status() == StatusCode::OK => {
                let text = r.text().await.unwrap();
                assert!(text.starts_with("tok."), "the token and the key: {text}");
                Stage::Ready
            }
            other => Stage::Refused(format!("{other:?}")),
        }
    }
}

/// Every answer carries a nonce for the next request.
fn reply(status: StatusCode, body: impl IntoResponse) -> Response {
    (status, [("replay-nonce", "nonce")], body).into_response()
}

fn created(url: String, body: Value) -> Response {
    let headers = [
        ("replay-nonce", "nonce".to_owned()),
        (header::LOCATION.as_str(), url),
    ];
    (StatusCode::CREATED, headers, Json(body)).into_response()
}

fn payload(body: &Bytes) -> Value {
    let jws: Value = serde_json::from_slice(body).unwrap();
    let raw = URL_SAFE_NO_PAD.decode(jws["payload"].as_str().unwrap());
    serde_json::from_slice(&raw.unwrap()).unwrap()
}

async fn directory(State(ca): State<Arc<Ca>>) -> Json<Value> {
    let at = |page: &str| format!("{}/{page}", ca.base);
    Json(json!({
        "newNonce": at("nonce"),
        "newAccount": at("account"),
        "newOrder": at("new-order"),
    }))
}

async fn new_account(State(ca): State<Arc<Ca>>, body: Bytes) -> Response {
    assert_eq!(payload(&body)["termsOfServiceAgreed"], true);
    let n = ca.accounts.fetch_add(1, SeqCst);
    created(format!("{}/account/{n}", ca.base), json!({}))
}

async fn new_order(State(ca): State<Arc<Ca>>, body: Bytes) -> Response {
    if ca.forgetful.swap(false, SeqCst) {
        let problem = json!({
            "type": "urn:ietf:params:acme:error:accountDoesNotExist",
            "detail": "no such account",
        });
        return reply(StatusCode::BAD_REQUEST, Json(problem));
    }
    assert_eq!(payload(&body)["identifiers"][0]["value"], DOMAIN);
    ca.orders.fetch_add(1, SeqCst);
    *ca.stage.lock() = if ca.remembers.load(SeqCst) {
        Stage::Ready
    } else {
        Stage::Pending
    };
    created(format!("{}/order", ca.base), ca.order())
}

async fn authorization(State(ca): State<Arc<Ca>>) -> Response {
    let challenge = ca.challenge();
    let body = json!({
        "identifier": { "type": "dns", "value": DOMAIN },
        "status": challenge["status"],
        "challenges": [challenge],
    });
    reply(StatusCode::OK, Json(body))
}

async fn challenge_ready(State(ca): State<Arc<Ca>>) -> Response {
    let before = ca.challenge();
    let found = ca.look().await;
    *ca.stage.lock() = found;
    reply(StatusCode::OK, Json(before))
}

async fn finalize(State(ca): State<Arc<Ca>>, body: Bytes) -> Response {
    let csr = payload(&body)["csr"].as_str().unwrap().to_owned();
    let der = URL_SAFE_NO_PAD.decode(csr).unwrap();
    let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
    assert!(
        format!(
            "{:?}",
            csr.requested_extensions().unwrap().collect::<Vec<_>>()
        )
        .contains(DOMAIN),
        "the domain is in the request"
    );
    *ca.stage.lock() = Stage::Issued;
    reply(StatusCode::OK, Json(ca.order()))
}

/// Not signed for the key it was asked with; the panel takes only its dates.
async fn certificate() -> Response {
    let cert = crate::xray::keygen::generate_self_signed_cert(DOMAIN).unwrap();
    reply(StatusCode::OK, cert.certificate)
}

async fn free_port() -> u16 {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    probe.local_addr().unwrap().port()
}

struct Bench {
    ca: Arc<Ca>,
    authority: Authority,
    db: DbPool,
    dir: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bench {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let ca = Arc::new(Ca {
            base: base.clone(),
            http_port: free_port().await,
            ..Ca::default()
        });
        let app =
            Router::new()
                .route("/directory", get(directory))
                .route("/nonce", get(|| async { reply(StatusCode::OK, ()) }))
                .route("/account", post(new_account))
                .route("/new-order", post(new_order))
                .route(
                    "/order",
                    post(|State(ca): State<Arc<Ca>>| async move {
                        reply(StatusCode::OK, Json(ca.order()))
                    }),
                )
                .route("/authorization", post(authorization))
                .route("/challenge", post(challenge_ready))
                .route("/finalize", post(finalize))
                .route("/certificate", post(certificate))
                .with_state(Arc::clone(&ca));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::db::MIGRATOR.run(&db).await.unwrap();
        Self {
            authority: Authority {
                directory: format!("{base}/directory"),
                http_port: ca.http_port,
            },
            ca,
            db,
            dir: std::env::temp_dir().join(format!("rxui-acme-{}", uuid::Uuid::new_v4())),
        }
    }

    async fn obtain(&self) -> anyhow::Result<(StoredCert, bool)> {
        self.ask(false).await
    }

    async fn ask(&self, anew: bool) -> anyhow::Result<(StoredCert, bool)> {
        // Orders within one process share the token map; here, the token too.
        super::obtain(&self.db, &self.authority, &self.dir, DOMAIN, anew).await
    }

    fn on_disk(&self) -> (String, String) {
        let files = files_in(&self.dir, DOMAIN).unwrap();
        (
            std::fs::read_to_string(files.cert).unwrap(),
            std::fs::read_to_string(files.key).unwrap(),
        )
    }

    /// Age the stored certificate: this many days of 90 are left.
    async fn leave_days(&self, left: i64) {
        let now = chrono::Utc::now().timestamp();
        sqlx::query("UPDATE acme_certs SET not_before = ?, not_after = ?")
            .bind(now + (left - 90) * 86_400)
            .bind(now + left * 86_400)
            .execute(&self.db)
            .await
            .unwrap();
    }

    /// The domain spelled as a hand-made request might.
    async fn inbound_using_it(&self) {
        let security = json!({
            "kind": "tls",
            "certificates": [{ "source": "acme", "cert": DOMAIN.to_uppercase(), "key": "" }],
        });
        sqlx::query("INSERT INTO inbounds (id, tag, port, enabled, security_config) VALUES ('i', 'i', 443, 0, ?)")
            .bind(security.to_string())
            .execute(&self.db)
            .await
            .unwrap();
    }

    async fn renew(&self) {
        super::renew(&self.db, &self.authority, &self.dir)
            .await
            .unwrap();
    }

    async fn stored(&self) -> Option<StoredCert> {
        load(&self.db, DOMAIN).await.unwrap()
    }
}

#[tokio::test]
async fn issues_once_and_keeps_it() {
    let bench = Bench::new().await;
    let (cert, reused) = bench.obtain().await.unwrap();
    assert!(!reused);
    assert!(cert.key.contains("PRIVATE KEY"));
    assert_eq!(bench.on_disk(), (cert.cert.clone(), cert.key.clone()));

    // Asked again it is the same one, and lost files come back.
    std::fs::remove_dir_all(&bench.dir).unwrap();
    let (again, reused) = bench.obtain().await.unwrap();
    assert!(reused);
    assert_eq!(again.cert, cert.cert);
    assert_eq!(bench.on_disk(), (cert.cert, cert.key));
    assert_eq!(bench.ca.orders.load(SeqCst), 1);
}

#[tokio::test]
async fn a_refusal_carries_the_reason_and_stores_nothing() {
    let bench = Bench::new().await;
    bench.ca.unreachable.store(true, SeqCst);
    let error = bench.obtain().await.unwrap_err().to_string();
    assert!(error.contains(DOMAIN) && error.contains(TIMEOUT), "{error}");
    assert!(bench.stored().await.is_none());
    // The port is free for the next try.
    bench.ca.unreachable.store(false, SeqCst);
    bench.obtain().await.unwrap();
}

#[tokio::test]
async fn a_busy_port_stops_it_before_the_ca_hears() {
    let bench = Bench::new().await;
    let _taken = tokio::net::TcpListener::bind(("0.0.0.0", bench.ca.http_port))
        .await
        .unwrap();
    let error = bench.obtain().await.unwrap_err().to_string();
    assert!(error.contains("taken by another program"), "{error}");
    assert_eq!(bench.ca.accounts.load(SeqCst), 0);
}

#[tokio::test]
async fn one_account_reopened_when_forgotten() {
    let bench = Bench::new().await;
    bench.obtain().await.unwrap();
    bench.leave_days(-1).await;
    bench.obtain().await.unwrap();
    assert_eq!(bench.ca.accounts.load(SeqCst), 1, "the account is reused");
    bench.leave_days(-1).await;
    bench.ca.forgetful.store(true, SeqCst);
    bench.obtain().await.unwrap();
    assert_eq!(bench.ca.accounts.load(SeqCst), 2);
}

#[tokio::test]
async fn renews_in_the_last_third_what_an_inbound_uses() {
    let bench = Bench::new().await;
    bench.obtain().await.unwrap();
    let orders = || bench.ca.orders.load(SeqCst);

    bench.leave_days(20).await;
    bench.renew().await;
    assert_eq!(orders(), 1, "no inbound refers to it");

    bench.inbound_using_it().await;
    bench.leave_days(40).await;
    bench.renew().await;
    assert_eq!(orders(), 1, "40 days of 90 are enough");

    bench.leave_days(20).await;
    let old = bench.stored().await.unwrap();
    bench.renew().await;
    let new = bench.stored().await.unwrap();
    assert_eq!(orders(), 2);
    assert_ne!(new.key, old.key);
    assert_eq!(
        bench.on_disk(),
        (new.cert, new.key),
        "the core finds it there"
    );
}

/// The button on the card. The CA has just checked the domain and does not ask
/// again; a failure leaves the certificate, and no note on it, as they were.
#[tokio::test]
async fn renewed_by_hand_before_its_time() {
    let bench = Bench::new().await;
    let (old, _) = bench.obtain().await.unwrap();

    bench.ca.remembers.store(true, SeqCst);
    let (new, reused) = bench.ask(true).await.unwrap();
    assert!(!reused);
    assert_ne!(new.key, old.key);
    assert_eq!(bench.on_disk(), (new.cert.clone(), new.key.clone()));

    bench.ca.remembers.store(false, SeqCst);
    bench.ca.unreachable.store(true, SeqCst);
    assert!(bench.ask(true).await.is_err());
    let held = bench.stored().await.unwrap();
    assert_eq!((held.key, held.last_error), (new.key, String::new()));
}

#[tokio::test]
async fn a_failed_renewal_keeps_the_old_one_and_rests() {
    let bench = Bench::new().await;
    bench.obtain().await.unwrap();
    bench.inbound_using_it().await;
    bench.leave_days(20).await;
    let old = bench.stored().await.unwrap();

    bench.ca.unreachable.store(true, SeqCst);
    bench.renew().await;
    let held = bench.stored().await.unwrap();
    assert!(held.last_error.contains(TIMEOUT), "{}", held.last_error);
    assert_eq!(held.key, old.key);
    assert_eq!(bench.on_disk(), (old.cert, old.key));

    bench.ca.unreachable.store(false, SeqCst);
    bench.renew().await;
    assert_eq!(
        bench.ca.orders.load(SeqCst),
        2,
        "not again within six hours"
    );
    sqlx::query("UPDATE acme_certs SET last_attempt = last_attempt - ?")
        .bind(RETRY_AFTER_SECS)
        .execute(&bench.db)
        .await
        .unwrap();
    bench.renew().await;
    assert_eq!(bench.stored().await.unwrap().last_error, "");
}

#[tokio::test]
async fn an_expired_one_nobody_uses_is_dropped() {
    let bench = Bench::new().await;
    bench.obtain().await.unwrap();
    bench.leave_days(-1).await;
    bench.renew().await;
    assert!(bench.stored().await.is_none());
    assert!(!files_in(&bench.dir, DOMAIN).unwrap().cert.exists());
}

#[test]
fn domains_are_taken_as_dns_has_them() {
    let ok = |raw: &str| normalize_domain(raw).unwrap();
    assert_eq!(ok(" VPN.Example.com. "), "vpn.example.com");
    assert_eq!(ok("пример.рф"), "xn--e1afmkfd.xn--p1ai");
    for bad in [
        "",
        "localhost",
        "1.2.3.4",
        "[::1]",
        "*.example.com",
        "https://example.com",
        "example.com:443",
        "example.com/path",
        "user@example.com",
        "../../etc",
        "a b.com",
        "-a.com",
        "a..com",
    ] {
        assert!(normalize_domain(bad).is_err(), "{bad:?} must not pass");
    }
}
