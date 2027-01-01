//! The nodes' inbounds and clients, shown and managed from the main panel.
//!
//! A node stays the owner of its clients. This panel keeps no copy to keep in
//! step: it reads each node's inbounds and clients on the poller's beat (into
//! [`NodeDirectory`]) and shows them beside its own, and every action on one of
//! them is sent to the node, through the node's own API, to do there. A client
//! changed on the node directly simply shows changed on the next read — save
//! its limit and expiry, which are the user's on every server: a change to
//! those there is taken here and on the user's other nodes (`terms`).
//!
//! A node's rows travel under a composite id, `node:<node id>:<id there>`, and
//! so do its inbounds. With that, the Clients page needs no second code path:
//! its toggle, delete, reset and share actions call `/api/clients/{id}/…` as
//! always, and [`forward`] hands any such call with a node id to that node.
//! The one write that spans servers — the form's `bulk-assign`, which names a
//! user's whole attachment set — is split by the clients handler, local ids
//! there and the node ids through [`assign`].
//!
//! What is the node's as a whole rather than one client's (its inbounds,
//! outbounds, routing, xray) is reached through [`passthrough`]: the node's own
//! API as it is, for the pages here that edit a node's settings as they edit
//! this panel's, and for screens that set something up on both at once.

use super::terms::Terms;
use crate::{
    AppState,
    auth::AuthUser,
    db::DbPool,
    error::{AppError, AppResult},
    models::{Client, ClientNodeFailure},
};
use axum::{
    Json,
    body::Body,
    extract::{FromRequestParts, Path, Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{RwLock, RwLockReadGuard};

pub const PREFIX: &str = "node:";
/// A client call carries a small JSON body; anything bigger is not one.
const FORWARD_BODY_MAX: usize = 1 << 20;

/// `node:<node id>:<id on the node>`.
pub fn remote_id(node_id: &str, id: &str) -> String {
    format!("{PREFIX}{node_id}:{id}")
}

/// The node and its own id, for a composite id; `None` for a local one.
pub fn parse(id: &str) -> Option<(&str, &str)> {
    let (node, rid) = id.strip_prefix(PREFIX)?.split_once(':')?;
    (!node.is_empty() && !rid.is_empty()).then_some((node, rid))
}

/// What a node holds, as last read: raw JSON, so a node on another panel
/// version is shown as it is rather than refused for a field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeContents {
    /// The node's name here; not part of what is saved, the row has it.
    #[serde(skip)]
    pub name: String,
    pub inbounds: Vec<Value>,
    pub clients: Vec<Value>,
}

/// How long a traffic reset made through this panel is remembered: longer
/// than any read of a node can take, so a read asked before the reset is
/// always recognised as older (see `traffic::store`).
const RESET_MEMORY: Duration = Duration::from_secs(600);

/// Every node's contents by node id, and the traffic resets made through this
/// panel. Cheap to clone (Arc).
#[derive(Clone, Default)]
pub struct NodeDirectory {
    inner: Arc<RwLock<Entries>>,
    resets: Arc<Mutex<HashMap<(String, String), Instant>>>,
    /// The limit and expiry settled on per user with no rows here (`terms`).
    settled: Arc<tokio::sync::Mutex<HashMap<String, Terms>>>,
    /// Nodes whose last read failed (`subscription` does not wait on them).
    down: Arc<Mutex<HashSet<String>>>,
}

#[derive(Default)]
struct Entries {
    nodes: HashMap<String, NodeContents>,
    /// Nodes removed while this process runs. A read of one that was under way
    /// as it was removed must not bring it back; ids are never reused.
    removed: HashSet<String>,
}

impl NodeDirectory {
    /// The directory as last saved, so a restart while a node is down still
    /// knows its clients: their rows on the Clients page, their subscription
    /// tokens. Each node's next successful read replaces its entry.
    pub async fn load(db: &DbPool) -> Self {
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT id, name, contents FROM nodes WHERE contents <> ''")
                .fetch_all(db)
                .await
                .unwrap_or_default();
        let saved = rows
            .into_iter()
            .filter_map(|(id, name, json)| {
                let mut contents: NodeContents = serde_json::from_str(&json).ok()?;
                contents.name = name;
                Some((id, contents))
            })
            .collect();
        Self {
            inner: Arc::new(RwLock::new(Entries {
                nodes: saved,
                removed: HashSet::new(),
            })),
            resets: Arc::default(),
            settled: Arc::default(),
            down: Arc::default(),
        }
    }

    /// Whether the node's last read failed; `false` before the first.
    pub fn is_down(&self, node_id: &str) -> bool {
        self.down.lock().contains(node_id)
    }

    fn mark_read(&self, node_id: &str, ok: bool) {
        let mut down = self.down.lock();
        if ok {
            down.remove(node_id);
        } else {
            down.insert(node_id.to_owned());
        }
    }

    /// The limits and expiries settled on for users only on nodes, locked:
    /// `terms` takes one node's change at a time.
    pub async fn settled(&self) -> tokio::sync::MutexGuard<'_, HashMap<String, Terms>> {
        self.settled.lock().await
    }

    /// Every node's contents, read in place. Hold it across no `.await`: a
    /// node's read waits for it to be dropped.
    pub async fn read(&self) -> RwLockReadGuard<'_, HashMap<String, NodeContents>> {
        RwLockReadGuard::map(self.inner.read().await, |e| &e.nodes)
    }

    /// Store a node's contents: whether they changed, or `None` when the node
    /// was removed meanwhile and they were dropped.
    async fn put(&self, node_id: &str, contents: NodeContents) -> Option<bool> {
        let mut entries = self.inner.write().await;
        if entries.removed.contains(node_id) {
            return None;
        }
        let before = entries.nodes.insert(node_id.to_owned(), contents);
        Some(before.as_ref() != entries.nodes.get(node_id))
    }

    /// A node was removed: drop what was read from it, and what a read still
    /// under way would bring.
    pub async fn forget(&self, node_id: &str) {
        let mut entries = self.inner.write().await;
        entries.removed.insert(node_id.to_owned());
        entries.nodes.remove(node_id);
    }

    async fn retain(&self, node_ids: &HashSet<String>) {
        self.inner
            .write()
            .await
            .nodes
            .retain(|id, _| node_ids.contains(id));
    }

    /// A user's traffic on a node was just reset through this panel.
    pub fn mark_reset(&self, node_id: &str, email: &str) {
        let mut resets = self.resets.lock();
        resets.retain(|_, at| at.elapsed() < RESET_MEMORY);
        resets.insert((node_id.to_owned(), email.to_owned()), Instant::now());
    }

    /// Whether the user's traffic on the node was reset at or after `since`.
    pub fn reset_since(&self, node_id: &str, email: &str, since: Instant) -> bool {
        self.resets
            .lock()
            .get(&(node_id.to_owned(), email.to_owned()))
            .is_some_and(|at| *at >= since)
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NodeAccess {
    pub id: String,
    pub name: String,
    pub url: String,
    pub api_key: String,
    pub insecure_tls: i64,
}

impl NodeAccess {
    const fn insecure(&self) -> bool {
        self.insecure_tls != 0
    }
}

pub async fn accesses(db: &DbPool) -> sqlx::Result<Vec<NodeAccess>> {
    sqlx::query_as(
        "SELECT id, name, url, api_key, insecure_tls FROM nodes ORDER BY created_at, name",
    )
    .fetch_all(db)
    .await
}

pub async fn access(state: &AppState, node_id: &str) -> AppResult<NodeAccess> {
    sqlx::query_as("SELECT id, name, url, api_key, insecure_tls FROM nodes WHERE id = ?")
        .bind(node_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Read a node's inbounds and clients into the directory, and save them when
/// they changed. Every read goes through here, so a limit or expiry changed on
/// the node is seen by whichever read comes first, and taken (`terms`).
pub async fn refresh(state: &AppState, node: &NodeAccess) -> anyhow::Result<()> {
    let (inbounds, clients) = tokio::join!(
        super::get_json::<Value>(&node.url, &node.api_key, node.insecure(), "/api/inbounds"),
        super::get_json::<Value>(&node.url, &node.api_key, node.insecure(), "/api/clients"),
    );
    let read = inbounds.and_then(|i| Ok((i, clients?)));
    state.node_directory.mark_read(&node.id, read.is_ok());
    let (inbounds, clients) = read?;
    let contents = NodeContents {
        name: node.name.clone(),
        inbounds: own(list_of(inbounds)),
        clients: own(list_of(clients)),
    };
    let edits = state
        .node_directory
        .read()
        .await
        .get(&node.id)
        .map_or_else(Vec::new, |before| {
            super::terms::edits(&before.clients, &contents.clients)
        });
    let json = serde_json::to_string(&contents)?;
    match state.node_directory.put(&node.id, contents).await {
        // Removed meanwhile.
        None => return Ok(()),
        Some(true) => {
            sqlx::query("UPDATE nodes SET contents = ? WHERE id = ?")
                .bind(json)
                .bind(&node.id)
                .execute(&state.db)
                .await?;
        }
        Some(false) => {}
    }
    if !edits.is_empty() {
        super::terms::adopt(state, node, edits).await;
    }
    Ok(())
}

/// Every node, at once; a node that does not answer keeps what was last read,
/// and a node no longer registered is dropped.
pub async fn refresh_all(state: &AppState) {
    let nodes = match accesses(&state.db).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("node directory: nodes not listed: {e}");
            return;
        }
    };
    state
        .node_directory
        .retain(&nodes.iter().map(|n| n.id.clone()).collect())
        .await;
    let reads = futures_util::future::join_all(nodes.iter().map(|n| refresh(state, n))).await;
    for (node, read) in nodes.iter().zip(reads) {
        if let Err(e) = read {
            tracing::debug!("node {}: inbounds/clients not read: {e:#}", node.url);
        }
    }
}

/// Only the node's own: a node that itself manages panels lists their rows and
/// inbounds too, under composite ids. Taking those in would nest the ids one
/// level deeper on every read when two panels manage each other.
fn own(list: Vec<Value>) -> Vec<Value> {
    list.into_iter()
        .filter(|v| {
            !v.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.starts_with(PREFIX))
        })
        .collect()
}

/// A list endpoint's answer: a bare array, or one under `items`.
fn list_of(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        Value::Object(mut o) => match o.remove("items") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// `GET /api/nodes/inbounds`: every node's inbounds, ids composite, the tag
/// naming the node so a picker can tell `vless` here from `vless` there. The
/// tag as the node has it rides along (`tag_on_node`), for the Inbounds page:
/// it edits a node's inbound through the node's own API, raw id and tag.
pub async fn inbounds(_user: AuthUser, State(state): State<AppState>) -> Json<Vec<Value>> {
    let mut out = Vec::new();
    for (node_id, c) in state.node_directory.read().await.iter() {
        for ib in &c.inbounds {
            out.push(present_inbound(node_id, &c.name, ib.clone()));
        }
    }
    out.sort_by(|a, b| {
        let key = |v: &Value| {
            v.get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        key(a).cmp(&key(b))
    });
    Json(out)
}

fn present_inbound(node_id: &str, node_name: &str, mut ib: Value) -> Value {
    if let Some(o) = ib.as_object_mut() {
        if let Some(id) = o.get("id").and_then(Value::as_str).map(str::to_owned) {
            o.insert("id".into(), remote_id(node_id, &id).into());
        }
        let tag = o
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        o.insert("tag".into(), format!("{tag} · {node_name}").into());
        o.insert("tag_on_node".into(), tag.into());
        o.insert("node_id".into(), node_id.into());
        o.insert("node_name".into(), node_name.into());
    }
    ib
}

/// Every node's clients, ids composite, as the Clients list shows them. A row
/// a node sent in a shape this build cannot read is left out, not fatal.
pub async fn clients(state: &AppState) -> Vec<Client> {
    let mut out = Vec::new();
    for (node_id, c) in state.node_directory.read().await.iter() {
        for row in &c.clients {
            let mut row = row.clone();
            rewrite_ids(node_id, &mut row);
            match serde_json::from_value::<Client>(row) {
                Ok(client) => out.push(client),
                Err(e) => tracing::debug!("node {node_id}: client row not readable: {e}"),
            }
        }
    }
    out
}

/// Give every client-shaped object (`id` + `inbound_id`) in a node's answer
/// composite ids, however deep it sits (bulk results nest them in arrays).
fn rewrite_ids(node_id: &str, v: &mut Value) {
    match v {
        Value::Array(items) => items.iter_mut().for_each(|i| rewrite_ids(node_id, i)),
        Value::Object(o) => {
            let ids = (
                o.get("id").and_then(Value::as_str).map(str::to_owned),
                o.get("inbound_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            );
            if let (Some(id), Some(inbound_id)) = ids {
                o.insert("id".into(), remote_id(node_id, &id).into());
                o.insert("inbound_id".into(), remote_id(node_id, &inbound_id).into());
            }
            o.values_mut().for_each(|x| rewrite_ids(node_id, x));
        }
        _ => {}
    }
}

/// Middleware on `/api/clients`: a call addressed to a node's client goes to
/// that node, and its answer comes back with composite ids. Everything else
/// passes through untouched.
pub async fn forward(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some((node_id, rid, suffix)) = split_path(req.uri().path()) else {
        return next.run(req).await;
    };
    match forward_to_node(&state, req, &node_id, &rid, &suffix).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// `/node:<n>:<id>[/rest]` → (n, id, "/rest"). The router has already taken
/// the `/api/clients` prefix off.
fn split_path(path: &str) -> Option<(String, String, String)> {
    let rest = path.strip_prefix('/')?;
    let (segment, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let (node, rid) = parse(segment)?;
    let tail = if tail.is_empty() {
        String::new()
    } else {
        format!("/{tail}")
    };
    Some((node.to_owned(), rid.to_owned(), tail))
}

async fn forward_to_node(
    state: &AppState,
    req: Request,
    node_id: &str,
    rid: &str,
    suffix: &str,
) -> AppResult<Response> {
    let (mut parts, body) = req.into_parts();
    // The handlers this skips would have checked the session; so does this.
    AuthUser::from_request_parts(&mut parts, state).await?;
    let node = access(state, node_id).await?;
    // The two actions that are the user's on every server, not just the row's:
    // a traffic reset and a new subscription token. The email is looked up
    // before the call.
    let per_user =
        parts.method == Method::POST && matches!(suffix, "/reset-traffic" | "/rotate-sub-token");
    let email = if per_user {
        email_of(&state.node_directory, node_id, rid).await
    } else {
        None
    };
    let body = axum::body::to_bytes(body, FORWARD_BODY_MAX)
        .await
        .map_err(|e| AppError::BadRequest(format!("request body: {e}")))?;
    let Relayed { status, bytes, .. } = relay(
        &node,
        parts.method.clone(),
        &format!("/clients/{rid}{suffix}"),
        parts.uri.query(),
        body,
    )
    .await?;
    if parts.method != Method::GET && status.is_success() {
        match email {
            Some(email) if suffix == "/reset-traffic" => after_reset(state, &node, &email).await,
            rotated => {
                // A new token revokes every URL the user had: the ones this
                // panel kept for it too.
                if let Some(email) = rotated
                    && let Err(e) = super::subscription::drop_kept_tokens(&state.db, &email).await
                {
                    tracing::warn!("{email}: kept subscription tokens not dropped: {e}");
                }
                // Show the change on the next list, not a beat later.
                if let Err(e) = refresh(state, &node).await {
                    tracing::debug!("node {}: re-read after a change failed: {e:#}", node.url);
                }
            }
        }
    }
    let out = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut v) => {
            rewrite_ids(&node.id, &mut v);
            serde_json::to_vec(&v).unwrap_or_else(|_| bytes.to_vec())
        }
        Err(_) => bytes.to_vec(),
    };
    respond(status, out)
}

/// `/api/nodes/{id}/api/{*path}`: the node's own API, called with its key —
/// what the node answers comes back as it is, ids and all. For screens here
/// that set something up on a node as a whole (a reverse pair: a client and a
/// rule on one side, an outbound on the other, xray restarted on both), for
/// the node's inbounds, outbounds, rules and Xray settings on the pages that
/// show this panel's, and for the node's xray itself: its version, a restart,
/// its geofiles.
pub async fn passthrough(
    _user: AuthUser,
    State(state): State<AppState>,
    Path((node_id, _)): Path<(String, String)>,
    req: Request,
) -> AppResult<Response> {
    let node = access(&state, &node_id).await?;
    let (parts, body) = req.into_parts();
    // The raw path, not the decoded capture: passed on exactly as it came.
    let path = parts
        .uri
        .path()
        .strip_prefix(&format!("/{node_id}/api"))
        .unwrap_or_default()
        .to_owned();
    let body = axum::body::to_bytes(body, FORWARD_BODY_MAX)
        .await
        .map_err(|e| AppError::BadRequest(format!("request body: {e}")))?;
    let writes = parts.method != Method::GET;
    let Relayed {
        status,
        bytes,
        data_rev,
    } = relay(&node, parts.method, &path, parts.uri.query(), body).await?;
    if writes && status.is_success() {
        // A client made there shows on the Clients page now, not a beat later.
        if let Err(e) = refresh(&state, &node).await {
            tracing::debug!("node {}: re-read after a change failed: {e:#}", node.url);
        }
    }
    let mut response = respond(status, bytes.to_vec())?;
    // The node's count, under a name of its own: this panel stamps its own
    // count over `x-data-rev` on the way out.
    if let Some(rev) = data_rev {
        response
            .headers_mut()
            .insert(crate::api::data_rev::NODE_HEADER, rev);
    }
    Ok(response)
}

/// What a node answered to a call passed on to it.
struct Relayed {
    status: StatusCode,
    bytes: axum::body::Bytes,
    /// Its count of changes (`data_rev`), when it is a panel that keeps one.
    data_rev: Option<header::HeaderValue>,
}

/// One call passed on to a node's API (`path` is under its `/api`), with the
/// node's key; its answer back. A refused key is an error here, never a 401 to
/// the browser: that means "your session is gone" and would log the operator
/// out of THIS panel.
async fn relay(
    node: &NodeAccess,
    method: Method,
    path: &str,
    query: Option<&str>,
    body: axum::body::Bytes,
) -> AppResult<Relayed> {
    let query = query.map_or_else(String::new, |q| format!("?{q}"));
    let mut request = super::action_client(node.insecure())
        .map_err(|e| AppError::Internal(anyhow::anyhow!("http client: {e}")))?
        .request(method, format!("{}/api{path}{query}", node.url))
        .bearer_auth(&node.api_key);
    if slow(path) {
        request = request.timeout(super::INSTALL_TIMEOUT);
    }
    if !body.is_empty() {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let resp = request.send().await.map_err(|e| unreachable(node, &e))?;
    let status = resp.status();
    let data_rev = resp.headers().get(crate::api::data_rev::HEADER).cloned();
    let bytes = resp.bytes().await.map_err(|e| unreachable(node, &e))?;
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(key_refused(node));
    }
    Ok(Relayed {
        status,
        bytes,
        data_rev,
    })
}

/// Calls the node answers only once a download is done — an xray release, or
/// the geofiles (two lists of some 20 MB, then a restart) — or once Let's
/// Encrypt has checked a domain.
fn slow(path: &str) -> bool {
    matches!(
        path,
        "/xray/install" | "/xray/geofiles/update" | "/acme/issue"
    )
}

fn respond(status: StatusCode, body: Vec<u8>) -> AppResult<Response> {
    let mut response = Response::builder().status(status);
    if !body.is_empty() {
        response = response.header(header::CONTENT_TYPE, "application/json");
    }
    response
        .body(Body::from(body))
        .map_err(|e| AppError::Internal(anyhow::anyhow!("response: {e}")))
}

/// A user's traffic was just reset on a node. Its share here is zeroed at once,
/// with what it used on nodes it has left (a reset is the user's, everywhere),
/// and a poll already under way is kept from writing the old totals back. Then
/// the node is re-read and the shared quota runs, so the user is back on every
/// server now rather than a beat later.
async fn after_reset(state: &AppState, node: &NodeAccess, email: &str) {
    state.node_directory.mark_reset(&node.id, email);
    let zeroed = sqlx::query(
        "UPDATE node_client_traffic SET uplink_total = 0, downlink_total = 0 \
         WHERE node_id = ? AND email = ?",
    )
    .bind(&node.id)
    .bind(email)
    .execute(&state.db)
    .await;
    if let Err(e) = zeroed {
        tracing::warn!("node {}: share not zeroed after reset: {e}", node.url);
    }
    if let Err(e) = super::traffic::zero_departed(&state.db, email).await {
        tracing::warn!("{email}: usage on departed nodes not zeroed: {e}");
    }
    if let Err(e) = refresh(state, node).await {
        tracing::debug!("node {}: re-read after reset failed: {e:#}", node.url);
    }
    super::quota::enforce(state).await;
}

async fn email_of(dir: &NodeDirectory, node_id: &str, row_id: &str) -> Option<String> {
    dir.read()
        .await
        .get(node_id)?
        .clients
        .iter()
        .find(|r| r.get("id").and_then(Value::as_str) == Some(row_id))?
        .get("email")?
        .as_str()
        .map(str::to_owned)
}

fn unreachable(node: &NodeAccess, e: &reqwest::Error) -> AppError {
    AppError::BadRequest(format!(
        "node \"{}\" did not answer: {}",
        node.name,
        super::root_cause(e)
    ))
}

fn key_refused(node: &NodeAccess) -> AppError {
    AppError::BadRequest(format!(
        "node \"{}\" refused its key — issue a new one there and update the node",
        node.name
    ))
}

/// A user as every server should carry it: what `bulk-assign` sends to a node
/// so the client connects with the same credentials everywhere.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteUser {
    pub email: String,
    pub uuid: String,
    pub auth: Option<String>,
    pub flow: Option<String>,
    pub reverse_tag: Option<String>,
    pub note: Option<String>,
    pub traffic_limit_bytes: Option<i64>,
    /// As the operator sent it; the node normalises it itself.
    pub expires_at: Option<String>,
    /// Switched off by hand: applied after the assign, as a node creates new
    /// rows switched on.
    #[serde(skip)]
    pub switched_off: bool,
}

/// The node inbounds a `bulk-assign` names, validated against what the nodes
/// last reported: `(node id, inbound id there, is it Hysteria 2)`.
pub async fn resolve_targets(
    state: &AppState,
    ids: &[&str],
) -> AppResult<Vec<(String, String, bool)>> {
    let dir = state.node_directory.read().await;
    let mut out = Vec::new();
    for id in ids {
        let (node_id, rid) = parse(id).ok_or(AppError::NotFound)?;
        let inbound = dir
            .get(node_id)
            .and_then(|c| {
                c.inbounds
                    .iter()
                    .find(|ib| ib.get("id").and_then(Value::as_str) == Some(rid))
            })
            .ok_or_else(|| {
                AppError::BadRequest(format!(
                    "inbound {id} is not on its node (any more) — reload the page"
                ))
            })?;
        let hysteria =
            inbound.pointer("/protocol/kind").and_then(Value::as_str) == Some("hysteria2");
        out.push((node_id.to_owned(), rid.to_owned(), hysteria));
    }
    drop(dir);
    Ok(out)
}

/// The credentials an email already has on the nodes (first row found), so a
/// user that so far lives only there keeps them when it is edited from here.
pub async fn existing_credentials(
    state: &AppState,
    email: &str,
) -> Option<(String, Option<String>)> {
    state
        .node_directory
        .read()
        .await
        .values()
        .flat_map(|c| c.clients.iter())
        .find(|r| r.get("email").and_then(Value::as_str) == Some(email))
        .and_then(|r| {
            let uuid = r.get("uuid")?.as_str()?.to_owned();
            let auth = r.get("auth").and_then(Value::as_str).map(str::to_owned);
            Some((uuid, auth))
        })
}

/// Put the user on exactly `targets` across the nodes: assign it where it is
/// wanted, remove it from nodes that have it and are no longer named. Every
/// node is tried; the ones that failed are reported, not fatal — the local
/// write and the other nodes stand.
pub async fn assign(
    state: &AppState,
    user: &RemoteUser,
    targets: &[(String, String, bool)],
) -> Vec<ClientNodeFailure> {
    let nodes = match accesses(&state.db).await {
        Ok(n) => n,
        Err(e) => {
            return vec![ClientNodeFailure {
                node_name: String::new(),
                message: format!("nodes not listed: {e}"),
            }];
        }
    };
    // Per node: the inbounds wanted there, the rows it has now.
    let plan: Vec<(&NodeAccess, Vec<&str>, Vec<String>)> = {
        let dir = state.node_directory.read().await;
        nodes
            .iter()
            .map(|node| {
                let want = targets
                    .iter()
                    .filter(|(n, _, _)| *n == node.id)
                    .map(|(_, ib, _)| ib.as_str())
                    .collect();
                (node, want, row_ids(dir.get(&node.id), &user.email, false))
            })
            .collect()
    };
    // Every node at once: a dead one costs the form one timeout, not one per
    // node in turn.
    let work = plan.into_iter().filter_map(|(node, want, has)| {
        if want.is_empty() && has.is_empty() {
            return None;
        }
        Some(async move {
            let result = if want.is_empty() {
                remove_rows(node, &has).await
            } else {
                assign_on(state, node, user, &want).await
            };
            // Re-read only what was written: a node that did not answer would
            // only cost another timeout.
            if result.is_ok()
                && let Err(e) = refresh(state, node).await
            {
                tracing::debug!("node {}: re-read after assign failed: {e:#}", node.url);
            }
            result.err().map(|message| ClientNodeFailure {
                node_name: node.name.clone(),
                message,
            })
        })
    });
    futures_util::future::join_all(work)
        .await
        .into_iter()
        .flatten()
        .collect()
}

async fn assign_on(
    state: &AppState,
    node: &NodeAccess,
    user: &RemoteUser,
    inbound_ids: &[&str],
) -> Result<(), String> {
    let mut body = serde_json::to_value(user).map_err(|e| e.to_string())?;
    body["inbound_ids"] = serde_json::json!(inbound_ids);
    send(node, Method::POST, "/api/clients/bulk-assign", Some(&body)).await?;
    if user.switched_off {
        // Switched off here means off there too, new rows included.
        if let Err(e) = refresh(state, node).await {
            return Err(format!("assigned, but not re-read to switch it off: {e:#}"));
        }
        let rows = row_ids(
            state.node_directory.read().await.get(&node.id),
            &user.email,
            true,
        );
        for id in rows {
            send(
                node,
                Method::PATCH,
                &format!("/api/clients/{id}"),
                Some(&serde_json::json!({ "enabled": false })),
            )
            .await?;
        }
    }
    Ok(())
}

/// The ids of an email's rows on one node, as last read; only the switched-on
/// ones when `enabled_only`.
fn row_ids(contents: Option<&NodeContents>, email: &str, enabled_only: bool) -> Vec<String> {
    contents.map_or_else(Vec::new, |c| {
        c.clients
            .iter()
            .filter(|r| r.get("email").and_then(Value::as_str) == Some(email))
            .filter(|r| !enabled_only || r.get("enabled").and_then(Value::as_bool) == Some(true))
            .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_owned))
            .collect()
    })
}

async fn remove_rows(node: &NodeAccess, ids: &[String]) -> Result<(), String> {
    for id in ids {
        send(node, Method::DELETE, &format!("/api/clients/{id}"), None).await?;
    }
    Ok(())
}

/// A JSON call to a node, for the sibling modules (the shared quota).
pub async fn send_json(
    node: &NodeAccess,
    method: Method,
    path: &str,
    body: &Value,
) -> Result<(), String> {
    send(node, method, path, Some(body)).await
}

/// One call to a node, its failure as the text the operator should read.
async fn send(
    node: &NodeAccess,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<(), String> {
    let client = super::http_client(node.insecure()).map_err(|e| e.to_string())?;
    let mut request = client
        .request(method, format!("{}{path}", node.url))
        .bearer_auth(&node.api_key);
    if let Some(b) = body {
        request = request.json(b);
    }
    let resp = request
        .send()
        .await
        .map_err(|e| format!("no answer: {}", super::root_cause(&e)))?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err("the node refused its key".into());
    }
    let text = resp.text().await.unwrap_or_default();
    let reason = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or(text);
    Err(format!("HTTP {status}: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_calls_get_the_long_timeout() {
        assert!(slow("/xray/install"));
        assert!(slow("/xray/geofiles/update"));
        assert!(slow("/acme/issue"));
        assert!(!slow("/xray/geofiles"));
        assert!(!slow("/xray/restart"));
        assert!(!slow("/outbounds"));
    }

    #[test]
    fn composite_ids_round_trip() {
        let id = remote_id("9f1c-node", "c-42");
        assert_eq!(id, "node:9f1c-node:c-42");
        assert_eq!(parse(&id), Some(("9f1c-node", "c-42")));
        assert_eq!(parse("c-42"), None, "a local id is not a node's");
        assert_eq!(parse("node::c-42"), None);
        assert_eq!(parse("node:n:"), None);
    }

    #[test]
    fn a_forwarded_path_splits_into_node_id_and_rest() {
        assert_eq!(
            split_path("/node:n1:c1/share-link"),
            Some(("n1".into(), "c1".into(), "/share-link".into()))
        );
        assert_eq!(
            split_path("/node:n1:c1"),
            Some(("n1".into(), "c1".into(), String::new()))
        );
        assert_eq!(split_path("/bulk-assign"), None);
        assert_eq!(split_path("/c1/share-link"), None);
    }

    #[test]
    fn client_shaped_objects_get_composite_ids_at_any_depth() {
        let mut v = serde_json::json!({
            "created": [{ "id": "c1", "inbound_id": "i1", "email": "a" }],
            "removed": [{ "id": "c2", "inbound_id": "i2" }],
            "link": "vless://x"
        });
        rewrite_ids("n", &mut v);
        assert_eq!(v["created"][0]["id"], "node:n:c1");
        assert_eq!(v["created"][0]["inbound_id"], "node:n:i1");
        assert_eq!(v["removed"][0]["id"], "node:n:c2");
        assert_eq!(v["link"], "vless://x");
    }

    #[test]
    fn a_node_inbound_names_its_node() {
        let ib = present_inbound("n", "DE", serde_json::json!({ "id": "i1", "tag": "vless" }));
        assert_eq!(ib["id"], "node:n:i1");
        assert_eq!(ib["tag"], "vless · DE");
        assert_eq!(ib["tag_on_node"], "vless");
        assert_eq!(ib["node_name"], "DE");
    }

    #[test]
    fn a_node_s_own_rows_only_never_the_panels_it_manages() {
        // Two panels managing each other: B lists A's rows under composite ids.
        let listed = vec![
            serde_json::json!({ "id": "c1", "email": "bob" }),
            serde_json::json!({ "id": "node:A:c9", "email": "alice" }),
        ];
        let kept = own(listed);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["id"], "c1");
    }

    #[tokio::test]
    async fn the_directory_survives_a_restart() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::db::MIGRATOR.run(&db).await.unwrap();
        let saved = serde_json::json!({ "inbounds": [], "clients": [{ "id": "c1", "email": "bob", "sub_token": "t" }] });
        sqlx::query("INSERT INTO nodes (id, name, url, api_key, contents) VALUES ('n1', 'DE', 'http://de', 'rxn_x', ?)")
            .bind(saved.to_string())
            .execute(&db)
            .await
            .unwrap();
        // A node never read yet has nothing saved and is simply absent.
        sqlx::query(
            "INSERT INTO nodes (id, name, url, api_key) VALUES ('n2', 'JP', 'http://jp', 'rxn_y')",
        )
        .execute(&db)
        .await
        .unwrap();
        let loaded = NodeDirectory::load(&db).await;
        let dir = loaded.read().await;
        assert_eq!(dir.len(), 1);
        assert_eq!(dir["n1"].name, "DE");
        assert_eq!(dir["n1"].clients[0]["sub_token"], "t");
    }

    #[tokio::test]
    async fn a_read_under_way_does_not_bring_a_removed_node_back() {
        let dir = NodeDirectory::default();
        assert_eq!(dir.put("n1", NodeContents::default()).await, Some(true));
        assert_eq!(
            dir.put("n1", NodeContents::default()).await,
            Some(false),
            "the same again is no change"
        );
        dir.forget("n1").await;
        assert_eq!(dir.put("n1", NodeContents::default()).await, None);
        assert!(dir.read().await.is_empty());
    }

    #[test]
    fn lists_come_bare_or_under_items() {
        assert_eq!(list_of(serde_json::json!([1, 2])).len(), 2);
        assert_eq!(list_of(serde_json::json!({ "items": [1] })).len(), 1);
        assert_eq!(
            list_of(serde_json::json!({ "error": "x" })),
            Vec::<Value>::new()
        );
    }
}
