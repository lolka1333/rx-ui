//! Nodes: other panels this one manages.
//!
//! A node is an ordinary panel that has issued a node key (`key`); this side
//! talks to its normal API with that key. This module is the registry — which
//! panels, at what address, with which key, and whether each answers right
//! now. Built on it:
//! * `traffic` — every node's per-client traffic, added to the local figures;
//! * `remote` — the nodes' inbounds and clients, shown and managed from here,
//!   and a node's own API passed through for what spans both servers;
//! * `quota` — one traffic limit per user across every server;
//! * `subscription` — one subscription with every server's links.
//!
//! Status is probed live on every list (`/api/dashboard/overview` on the node),
//! all nodes at once with a short timeout, so one dead server costs the page a
//! few seconds at most, never a hang. A node is saved only once it has answered
//! with its key: a typo in the address or the key is caught at the form, not
//! later as a mystery red dot.

pub mod key;
pub mod quota;
pub mod remote;
pub mod subscription;
pub mod terms;
pub mod traffic;

use crate::{
    AppState,
    auth::AuthUser,
    error::{AppError, AppResult},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{any, get, patch},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// Long enough for a distant server on a bad route, short enough that a list
/// with a dead node still renders promptly.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Handshakes one round-trip measurement times back to back; the fastest is
/// the answer (see [`handshake_ms`]).
const HANDSHAKE_SAMPLES: usize = 3;
/// For an action the operator started and waits on: a write that touches many
/// rows, an xray restart on the node. Connecting is still bounded by
/// [`PROBE_TIMEOUT`], so a dead node fails as fast as on a list.
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);
/// An xray install or a geofile update on the node: the node downloads the
/// release from GitHub (some 30 MB) or the lists (some 40 MB) before it
/// answers, which on a slow route takes minutes.
const INSTALL_TIMEOUT: Duration = Duration::from_mins(5);
const NAME_MAX: usize = 64;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/traffic", get(traffic::by_email))
        .route("/inbounds", get(remote::inbounds))
        .route("/{id}", patch(update).delete(remove))
        .route("/{id}/api/{*path}", any(remote::passthrough))
}

#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeView {
    pub id: String,
    pub name: String,
    /// The node panel's base address: scheme, host, port, URL prefix.
    pub url: String,
    /// Accept a certificate that does not verify (a self-signed one).
    pub insecure_tls: bool,
    pub created_at: String,
    pub status: NodeStatus,
    /// The node's clients as last read by the traffic poller.
    pub traffic: NodeTrafficSummary,
}

/// What the traffic poller last read from a node, summed over its clients.
#[derive(Debug, Clone, Default, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeTrafficSummary {
    pub clients: u32,
    #[ts(type = "number")]
    pub uplink_total: u64,
    #[ts(type = "number")]
    pub downlink_total: u64,
    /// When it was read (UTC `YYYY-MM-DD HH:MM:SS`); `None` before the first read.
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ts_rs::TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub enum NodeState {
    /// Answered with its key.
    Online,
    /// No answer: down, firewalled, wrong address or port.
    Offline,
    /// Answered, but refused the key (revoked or reissued on the node).
    Unauthorized,
    /// Answered something that is not a panel's reply.
    Error,
}

#[derive(Debug, Clone, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeStatus {
    pub state: NodeState,
    /// What went wrong, for anything but `online`.
    pub detail: Option<String>,
    pub latency_ms: Option<u32>,
    pub info: Option<NodeInfo>,
}

/// The node's own dashboard numbers, read leniently: a node on another panel
/// version may lack a field, and that must not turn it into an error.
#[derive(Debug, Clone, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeInfo {
    /// Absent on panels older than this field.
    pub panel_version: Option<String>,
    pub xray_running: bool,
    pub xray_version: Option<String>,
    pub cpu_percent: f32,
    #[ts(type = "number")]
    pub memory_used_bytes: u64,
    #[ts(type = "number")]
    pub memory_total_bytes: u64,
    /// The disk the node's panel runs from. Both zero when it could not tell.
    #[ts(type = "number")]
    pub disk_used_bytes: u64,
    #[ts(type = "number")]
    pub disk_total_bytes: u64,
    #[ts(type = "number")]
    pub uptime_seconds: u64,
    pub inbounds_total: u32,
    pub inbounds_enabled: u32,
}

#[derive(Debug, Deserialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeCreate {
    pub name: String,
    pub url: String,
    pub api_key: String,
    #[serde(default)]
    pub insecure_tls: bool,
}

/// Every field optional; an absent one keeps what is stored. An empty key also
/// keeps it — the form never shows the stored key, so blank means "unchanged".
#[derive(Debug, Default, Deserialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeUpdate {
    #[ts(optional)]
    pub name: Option<String>,
    #[ts(optional)]
    pub url: Option<String>,
    #[ts(optional)]
    pub api_key: Option<String>,
    #[ts(optional)]
    pub insecure_tls: Option<bool>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct NodeRow {
    id: String,
    name: String,
    url: String,
    api_key: String,
    insecure_tls: i64,
    created_at: String,
}

impl NodeRow {
    fn view(self, status: NodeStatus, traffic: NodeTrafficSummary) -> NodeView {
        NodeView {
            id: self.id,
            name: self.name,
            url: self.url,
            insecure_tls: self.insecure_tls != 0,
            created_at: self.created_at,
            status,
            traffic,
        }
    }
}

async fn list(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<Vec<NodeView>>> {
    let rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT id, name, url, api_key, insecure_tls, created_at FROM nodes ORDER BY created_at, name",
    )
    .fetch_all(&state.db)
    .await?;
    let statuses = futures_util::future::join_all(
        rows.iter()
            .map(|r| probe(&r.url, &r.api_key, r.insecure_tls != 0)),
    )
    .await;
    let mut summaries = traffic_summaries(&state).await?;
    Ok(Json(
        rows.into_iter()
            .zip(statuses)
            .map(|(row, status)| {
                let traffic = summaries.remove(&row.id).unwrap_or_default();
                row.view(status, traffic)
            })
            .collect(),
    ))
}

async fn create(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<NodeCreate>,
) -> AppResult<Json<NodeView>> {
    let row = NodeRow {
        id: uuid::Uuid::new_v4().to_string(),
        name: valid_name(&body.name)?,
        url: normalize_url(&body.url).map_err(AppError::BadRequest)?,
        api_key: valid_key(&body.api_key)?,
        insecure_tls: i64::from(body.insecure_tls),
        created_at: String::new(),
    };
    refuse_duplicate(&state, &row.url, None).await?;
    let status = must_answer(&row).await?;
    sqlx::query("INSERT INTO nodes (id, name, url, api_key, insecure_tls) VALUES (?, ?, ?, ?, ?)")
        .bind(&row.id)
        .bind(&row.name)
        .bind(&row.url)
        .bind(&row.api_key)
        .bind(row.insecure_tls)
        .execute(&state.db)
        .await?;
    let saved = load(&state, &row.id).await?;
    // Not read yet: the poller picks it up on its next beat.
    Ok(Json(saved.view(status, NodeTrafficSummary::default())))
}

async fn update(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<NodeUpdate>,
) -> AppResult<Json<NodeView>> {
    let stored = load(&state, &id).await?;
    let mut row = stored.clone();
    if let Some(name) = &body.name {
        row.name = valid_name(name)?;
    }
    if let Some(url) = &body.url {
        row.url = normalize_url(url).map_err(AppError::BadRequest)?;
    }
    if let Some(key) = body.api_key.as_deref().filter(|k| !k.trim().is_empty()) {
        row.api_key = valid_key(key)?;
    }
    if let Some(insecure) = body.insecure_tls {
        row.insecure_tls = i64::from(insecure);
    }
    refuse_duplicate(&state, &row.url, Some(&id)).await?;
    // A rename alone needs no round trip; a new address, key or TLS mode must
    // be proven before it replaces one that worked.
    let reaches_differently = row.url != stored.url
        || row.api_key != stored.api_key
        || row.insecure_tls != stored.insecure_tls;
    let status = if reaches_differently {
        must_answer(&row).await?
    } else {
        probe(&row.url, &row.api_key, row.insecure_tls != 0).await
    };
    sqlx::query("UPDATE nodes SET name = ?, url = ?, api_key = ?, insecure_tls = ? WHERE id = ?")
        .bind(&row.name)
        .bind(&row.url)
        .bind(&row.api_key)
        .bind(row.insecure_tls)
        .bind(&id)
        .execute(&state.db)
        .await?;
    let traffic = traffic_summaries(&state)
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(row.view(status, traffic)))
}

async fn remove(
    _user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    if let Ok(node) = remote::access(&state, &id).await {
        quota::release(&state, &node).await;
    }
    let gone = sqlx::query("DELETE FROM nodes WHERE id = ?")
        .bind(&id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if gone == 0 {
        return Err(AppError::NotFound);
    }
    state.node_directory.forget(&id).await;
    quota::after_node_removed(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

#[allow(clippy::cast_sign_loss)] // sums of non-negative counters
async fn traffic_summaries(state: &AppState) -> AppResult<HashMap<String, NodeTrafficSummary>> {
    // The node's clients now: rows of users that left it only count toward
    // those users' limits (see `traffic`), not toward the node's figures.
    let rows: Vec<(String, Option<String>, i64, i64, i64)> = sqlx::query_as(
        "SELECT n.id, n.traffic_at, COUNT(t.email), \
         COALESCE(SUM(t.uplink_total), 0), COALESCE(SUM(t.downlink_total), 0) \
         FROM nodes n LEFT JOIN node_client_traffic t ON t.node_id = n.id AND t.gone = 0 \
         GROUP BY n.id",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, clients, up, down)| {
            (
                id,
                NodeTrafficSummary {
                    clients: u32::try_from(clients).unwrap_or(u32::MAX),
                    uplink_total: up.max(0) as u64,
                    downlink_total: down.max(0) as u64,
                    updated_at: at,
                },
            )
        })
        .collect())
}

async fn load(state: &AppState, id: &str) -> AppResult<NodeRow> {
    sqlx::query_as(
        "SELECT id, name, url, api_key, insecure_tls, created_at FROM nodes WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)
}

async fn refuse_duplicate(state: &AppState, url: &str, except: Option<&str>) -> AppResult<()> {
    let taken: Option<String> =
        sqlx::query_scalar("SELECT name FROM nodes WHERE url = ? AND id <> ?")
            .bind(url)
            .bind(except.unwrap_or(""))
            .fetch_optional(&state.db)
            .await?;
    taken.map_or(Ok(()), |name| {
        Err(AppError::Conflict(format!(
            "this address is already added as node \"{name}\""
        )))
    })
}

/// Probe, and turn anything but a keyed answer into the form's error.
async fn must_answer(row: &NodeRow) -> AppResult<NodeStatus> {
    let status = probe(&row.url, &row.api_key, row.insecure_tls != 0).await;
    if status.state == NodeState::Online {
        return Ok(status);
    }
    let why = status.detail.unwrap_or_default();
    Err(AppError::BadRequest(match status.state {
        NodeState::Unauthorized => {
            "the node refused the key — copy it again from the node's Settings → Access".into()
        }
        _ => format!("the node did not answer as a panel: {why}"),
    }))
}

fn valid_name(raw: &str) -> AppResult<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("node name is empty".into()));
    }
    if name.chars().count() > NAME_MAX {
        return Err(AppError::BadRequest(format!(
            "node name is longer than {NAME_MAX} characters"
        )));
    }
    Ok(name.to_owned())
}

fn valid_key(raw: &str) -> AppResult<String> {
    let key = raw.trim();
    if !key.starts_with(key::NODE_KEY_PREFIX) || key.len() <= key::NODE_KEY_PREFIX.len() {
        return Err(AppError::BadRequest(format!(
            "not a node key: it starts with \"{}\" — issue one in the node's Settings → Access",
            key::NODE_KEY_PREFIX
        )));
    }
    Ok(key.to_owned())
}

/// The node panel's base address, as requests are built from it:
/// `scheme://host[:port][/prefix]`, no trailing slash. A bare `host:port` is
/// taken as http, the way panels are usually reached.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("http://{raw}")
    };
    let mut url = reqwest::Url::parse(&with_scheme)
        .map_err(|e| format!("node address is not a URL ({e}): {raw}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("node address must be http or https: {raw}"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("node address has no host: {raw}"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("node address must not carry a login — the key does that".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "node address must not carry ?query or #fragment: {raw}"
        ));
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Ask the node for its dashboard with the key. Never fails: every outcome is
/// a status the list can show.
pub async fn probe(base: &str, api_key: &str, insecure_tls: bool) -> NodeStatus {
    let down = |state, detail: String| NodeStatus {
        state,
        detail: Some(detail),
        latency_ms: None,
        info: None,
    };
    let client = match http_client(insecure_tls) {
        Ok(c) => c,
        Err(e) => return down(NodeState::Error, format!("http client: {e}")),
    };
    let started = Instant::now();
    let (handshake, sent) = tokio::join!(
        handshake_ms(base),
        client
            .get(format!("{base}/api/dashboard/overview"))
            .bearer_auth(api_key)
            .send()
    );
    let resp = match sent {
        Ok(r) => r,
        Err(e) => {
            let why = if e.is_timeout() {
                format!("no answer within {} s", PROBE_TIMEOUT.as_secs())
            } else if e.is_connect() {
                format!("cannot connect: {}", root_cause(&e))
            } else {
                root_cause(&e)
            };
            return down(NodeState::Offline, why);
        }
    };
    let latency_ms = handshake
        .unwrap_or_else(|| u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX));
    let code = resp.status();
    if code == reqwest::StatusCode::UNAUTHORIZED {
        return down(NodeState::Unauthorized, "the node refused the key".into());
    }
    if code == reqwest::StatusCode::NOT_FOUND {
        return down(
            NodeState::Error,
            "no panel API at this address (404) — is the URL prefix missing?".into(),
        );
    }
    if !code.is_success() {
        return down(NodeState::Error, format!("the node answered HTTP {code}"));
    }
    let info = resp.json::<Value>().await.ok().as_ref().and_then(info_from);
    info.map_or_else(
        || down(NodeState::Error, "the answer is not a panel's".into()),
        |info| NodeStatus {
            state: NodeState::Online,
            detail: None,
            latency_ms: Some(latency_ms),
            info: Some(info),
        },
    )
}

/// The round trip to the node's address, as `ping` shows it: how long a TCP
/// handshake there takes, which the node's kernel answers by itself — the
/// fastest of a few, so an idle path's wake-up is not the figure. Timing
/// the dashboard request instead counted a fresh connection's handshake, the
/// request itself and the node building its answer — twice the ping and more
/// (80 ms on a 36 ms route). `None` when the address does not resolve or does
/// not take a direct connection (a node reached through a proxy): the caller
/// falls back to timing the request.
async fn handshake_ms(base: &str) -> Option<u32> {
    let url = reqwest::Url::parse(base).ok()?;
    let port = url.port_or_known_default()?;
    // An IPv6 host comes bracketed; an IP is taken as it is, a name resolved —
    // before the clock starts: a slow DNS answer is not the route.
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let addr = tokio::time::timeout(PROBE_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?
        .next()?;
    // The first handshake also pays whatever an idle path charges to wake up
    // — a tunnel that dozes between polls (Cloudflare's Zero Trust client
    // sends its first packet after a quiet spell some 100 ms late), a NAT or
    // conntrack entry made afresh — which `ping` shows as one slow line among
    // fast ones. Timing that one alone put the route's cold start on the list
    // every poll, so a few go back to back and the fastest is the round trip.
    let mut best: Option<u32> = None;
    for _ in 0..HANDSHAKE_SAMPLES {
        let started = Instant::now();
        let connected = tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok());
        if !connected {
            // The first one failing means no direct way there; a later one
            // failing leaves what was already timed.
            break;
        }
        let ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        best = Some(best.map_or(ms, |b| b.min(ms)));
    }
    best
}

/// The client every request to a node goes through: bounded, and lenient about
/// the certificate only where the operator said so for that node.
fn http_client(insecure_tls: bool) -> reqwest::Result<reqwest::Client> {
    pooled(Calls::Reads, insecure_tls)
}

/// The client for a call the operator made through this panel (see
/// [`ACTION_TIMEOUT`]).
fn action_client(insecure_tls: bool) -> reqwest::Result<reqwest::Client> {
    pooled(Calls::Actions, insecure_tls)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Calls {
    Reads,
    Actions,
}

/// One client per kind of call, kept for the life of the process, so its pool
/// holds the connections to each node open from one beat to the next. A client
/// built per call opened a new connection for every request — three every 15 s
/// per node, each a line in the node's firewall log.
///
/// Rebuilt when Settings › Root CAs changes what the panel trusts: a client
/// keeps the roots it was built with.
fn pooled(calls: Calls, insecure_tls: bool) -> reqwest::Result<reqwest::Client> {
    type Pool = (u64, HashMap<(Calls, bool), reqwest::Client>);
    static CLIENTS: std::sync::LazyLock<parking_lot::Mutex<Pool>> =
        std::sync::LazyLock::new(Default::default);
    let generation = crate::trust_store::generation();
    let mut guard = CLIENTS.lock();
    let (built_for, clients) = &mut *guard;
    if *built_for != generation {
        clients.clear();
        *built_for = generation;
    }
    if let Some(c) = clients.get(&(calls, insecure_tls)) {
        return Ok(c.clone());
    }
    let builder = crate::trust_store::http_client().danger_accept_invalid_certs(insecure_tls);
    let client = match calls {
        Calls::Reads => builder.timeout(PROBE_TIMEOUT),
        Calls::Actions => builder
            .connect_timeout(PROBE_TIMEOUT)
            .timeout(ACTION_TIMEOUT),
    }
    .build()?;
    clients.insert((calls, insecure_tls), client.clone());
    drop(guard);
    Ok(client)
}

/// GET a node's API with its key and decode the JSON — the shape every later
/// node feature reads through. Any non-2xx is an error.
pub async fn get_json<T: DeserializeOwned>(
    base: &str,
    api_key: &str,
    insecure_tls: bool,
    path: &str,
) -> anyhow::Result<T> {
    let resp = http_client(insecure_tls)?
        .get(format!("{base}{path}"))
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!(root_cause(&e)))?
        .error_for_status()?;
    Ok(resp.json::<T>().await?)
}

/// The innermost error: reqwest's own text is "error sending request for url
/// (…)", and the reason (refused, reset, certificate) sits under it.
fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cause = e;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

#[allow(clippy::cast_possible_truncation)] // a CPU percentage fits an f32
fn info_from(v: &Value) -> Option<NodeInfo> {
    let system = v.get("system")?;
    let xray = v.get("xray")?;
    let u64_of = |o: &Value, k: &str| o.get(k).and_then(Value::as_u64).unwrap_or(0);
    let str_of = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
    Some(NodeInfo {
        panel_version: str_of(v, "panel_version"),
        xray_running: xray
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        xray_version: str_of(xray, "version"),
        cpu_percent: system
            .get("cpu_percent")
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
        memory_used_bytes: u64_of(system, "memory_used_bytes"),
        memory_total_bytes: u64_of(system, "memory_total_bytes"),
        disk_used_bytes: u64_of(system, "disk_used_bytes"),
        disk_total_bytes: u64_of(system, "disk_total_bytes"),
        uptime_seconds: u64_of(system, "uptime_seconds"),
        inbounds_total: u32::try_from(u64_of(v, "inbounds_total")).unwrap_or(u32::MAX),
        inbounds_enabled: u32::try_from(u64_of(v, "inbounds_enabled")).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_ping_is_a_handshake_and_a_closed_port_has_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // No HTTP is spoken: the listener never accepts, the kernel answers.
        let ms = handshake_ms(&format!("http://127.0.0.1:{port}/prefix")).await;
        assert!(ms.is_some_and(|ms| ms < 1000), "{ms:?}");
        drop(listener);
        assert_eq!(
            handshake_ms(&format!("http://127.0.0.1:{port}")).await,
            None
        );
    }

    #[test]
    fn node_addresses_are_normalised() {
        assert_eq!(
            normalize_url("1.2.3.4:8080").unwrap(),
            "http://1.2.3.4:8080"
        );
        assert_eq!(
            normalize_url(" https://de1.example.net/ ").unwrap(),
            "https://de1.example.net"
        );
        assert_eq!(
            normalize_url("http://h:2053/secret/").unwrap(),
            "http://h:2053/secret"
        );
        assert_eq!(
            normalize_url("http://h:80").unwrap(),
            "http://h",
            "default port dropped"
        );
        assert_eq!(
            normalize_url("http://[2001:db8::1]:8080").unwrap(),
            "http://[2001:db8::1]:8080"
        );
        assert!(normalize_url("ftp://h").is_err());
        assert!(normalize_url("http://admin:pw@h").is_err());
        assert!(normalize_url("http://h/?x=1").is_err());
        assert!(normalize_url("").is_err());
    }

    #[test]
    fn keys_must_look_like_node_keys() {
        assert!(valid_key("rxn_abc").is_ok());
        assert_eq!(valid_key("  rxn_abc ").unwrap(), "rxn_abc");
        assert!(valid_key("rxn_").is_err());
        assert!(valid_key("eyJhbGciOi.jwt").is_err());
    }

    #[test]
    fn a_dashboard_reads_leniently() {
        let full = serde_json::json!({
            "system": {
                "cpu_percent": 12.5, "memory_used_bytes": 100, "memory_total_bytes": 400,
                "disk_used_bytes": 30, "disk_total_bytes": 90, "uptime_seconds": 60
            },
            "xray": { "running": true, "version": "26.11.9" },
            "inbounds_total": 3, "inbounds_enabled": 2, "panel_version": "0.1.1"
        });
        let info = info_from(&full).unwrap();
        assert!(info.xray_running);
        assert_eq!(info.xray_version.as_deref(), Some("26.11.9"));
        assert_eq!((info.inbounds_total, info.inbounds_enabled), (3, 2));
        assert_eq!(info.panel_version.as_deref(), Some("0.1.1"));
        assert_eq!((info.disk_used_bytes, info.disk_total_bytes), (30, 90));
        // An older panel: no version field, and that is not an error.
        let old = serde_json::json!({ "system": {}, "xray": { "running": false } });
        assert_eq!(info_from(&old).unwrap().panel_version, None);
        assert!(info_from(&serde_json::json!({ "error": "x" })).is_none());
    }

    #[tokio::test]
    async fn a_dead_address_is_offline_not_an_error() {
        // Port 9 (discard) on loopback: nothing listens there.
        let s = probe("http://127.0.0.1:9", "rxn_x", false).await;
        assert_eq!(s.state, NodeState::Offline);
        assert!(s.detail.is_some());
    }
}
