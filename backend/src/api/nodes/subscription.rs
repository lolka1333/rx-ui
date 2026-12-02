//! One subscription for every server a user is on.
//!
//! The main panel's `/sub/{token}` bundles the user's links from this panel and
//! from every node that has the user. A node builds its own links (its address,
//! ports, SNI and keys are its own) — this side asks it for them through its
//! API and puts them after the local ones, each named `<node> · <inbound>` so the
//! client app tells the servers apart.
//!
//! Client apps refetch subscriptions on a timer, often all at once, so a node's
//! links are kept (`node_sub_links`) and reused for a few minutes rather than
//! asked for on every fetch. A node that does not answer keeps its last links
//! in the bundle — across restarts too: a server that is briefly unreachable
//! must not vanish from the user's app until the next refresh brings it back.
//!
//! A user only on nodes has no token here of its own. This panel accepts the
//! nodes' tokens for it, and keeps the token it issued when the user was moved
//! off it ([`owner_of_node_token`]), so neither URL stops working. A kept token
//! answers only while the user is on some server, and a new token for the user
//! drops it.

use super::remote::{NodeAccess, NodeContents};
use crate::{AppState, db::DbPool};
use serde::Deserialize;
use serde_json::Value;

/// How long a node's links for a user are reused without asking again.
const FRESH_MINUTES: i64 = 5;

#[derive(Deserialize)]
struct ShareLink {
    link: String,
}

/// The email a token belongs to among the nodes' users: a node row's own token,
/// or one this panel issued before moving the user onto nodes only.
pub async fn owner_of_node_token(state: &AppState, token: &str) -> Option<String> {
    let on_a_node = find_on_nodes(state, |r| {
        (r.get("sub_token").and_then(Value::as_str) == Some(token))
            .then(|| r.get("email").and_then(Value::as_str).map(str::to_owned))
            .flatten()
    })
    .await;
    if on_a_node.is_some() {
        return on_a_node;
    }
    let kept: String = sqlx::query_scalar("SELECT email FROM node_user_tokens WHERE token = ?")
        .bind(token)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    // Only while the user is on some server: a user removed everywhere and
    // added again is not the one the old URL was given to.
    let here: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM clients WHERE email = ?)")
        .bind(&kept)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);
    let on_nodes = find_on_nodes(state, |r| {
        (r.get("email").and_then(Value::as_str) == Some(kept.as_str())).then_some(())
    })
    .await
    .is_some();
    (here || on_nodes).then_some(kept)
}

/// The first answer `f` gives for a node row, read in place.
async fn find_on_nodes<T>(state: &AppState, f: impl Fn(&Value) -> Option<T>) -> Option<T> {
    state
        .node_directory
        .read()
        .await
        .values()
        .flat_map(|c| c.clients.iter())
        .find_map(f)
}

/// Remember this panel's token of a user that is moving onto nodes only.
pub async fn keep_token(db: &DbPool, token: &str, email: &str) -> sqlx::Result<()> {
    sqlx::query("INSERT OR REPLACE INTO node_user_tokens (token, email) VALUES (?, ?)")
        .bind(token)
        .bind(email)
        .execute(db)
        .await
        .map(|_| ())
}

/// The user's subscription was given a new token: the ones kept for it stop
/// answering too.
pub async fn drop_kept_tokens<'e>(
    db: impl sqlx::SqliteExecutor<'e>,
    email: &str,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM node_user_tokens WHERE email = ?")
        .bind(email)
        .execute(db)
        .await
        .map(|_| ())
}

/// What the user used beyond this panel's rows — on the nodes, and here before
/// it moved onto nodes only — and its node rows' limit and expiry, for the
/// subscription's usage header. `(upload, download, limit, expire)`; the limit
/// is `None` when any row is unlimited or there are no rows.
pub async fn usage(state: &AppState, email: &str) -> (i64, i64, Option<i64>, Option<String>) {
    let (up, down): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(up), 0), COALESCE(SUM(down), 0) FROM ( \
           SELECT uplink_total AS up, downlink_total AS down FROM node_client_traffic \
           WHERE email = ?1 \
           UNION ALL SELECT uplink_total, downlink_total FROM departed_traffic WHERE email = ?1)",
    )
    .bind(email)
    .fetch_one(&state.db)
    .await
    .unwrap_or((0, 0));
    // Each row's (limit, expiry).
    let rows: Vec<(Option<i64>, Option<String>)> = state
        .node_directory
        .read()
        .await
        .values()
        .flat_map(|c| c.clients.iter())
        .filter(|r| r.get("email").and_then(Value::as_str) == Some(email))
        .map(|r| {
            (
                r.get("traffic_limit_bytes").and_then(Value::as_i64),
                r.get("expires_at")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            )
        })
        .collect();
    let limit = if rows.is_empty() || rows.iter().any(|(limit, _)| limit.is_none()) {
        None
    } else {
        rows.iter().filter_map(|(limit, _)| *limit).max()
    };
    let expire = rows.into_iter().filter_map(|(_, expire)| expire).min();
    (up, down, limit, expire)
}

/// Every node's links for the user, in node order, each named after its node.
pub async fn links_for(state: &AppState, email: &str) -> Vec<String> {
    let nodes = match super::remote::accesses(&state.db).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("subscription: nodes not listed: {e}");
            return Vec::new();
        }
    };
    let rows: Vec<Vec<String>> = {
        let dir = state.node_directory.read().await;
        nodes
            .iter()
            .map(|node| {
                dir.get(&node.id)
                    .map_or_else(Vec::new, |c| linkable_rows(c, email))
            })
            .collect()
    };
    let reads = futures_util::future::join_all(
        nodes
            .iter()
            .zip(rows)
            .map(|(node, row_ids)| node_links(&state.db, node, row_ids, email)),
    )
    .await;
    reads.into_iter().flatten().collect()
}

/// One node's links for the user's rows there: the saved ones while fresh and
/// built from the same rows, else asked for; a failed ask falls back to the
/// saved ones, however old.
async fn node_links(
    db: &DbPool,
    node: &NodeAccess,
    row_ids: Vec<String>,
    email: &str,
) -> Vec<String> {
    if row_ids.is_empty() {
        return Vec::new();
    }
    // The links follow the node's row order; the key does not.
    let mut rows_key = row_ids.clone();
    rows_key.sort_unstable();
    let rows_key = rows_key.join(",");
    let saved: Option<(String, i64)> = sqlx::query_as(
        "SELECT links, fetched_at >= datetime('now', ?) AND row_ids = ? FROM node_sub_links \
         WHERE node_id = ? AND email = ?",
    )
    .bind(format!("-{FRESH_MINUTES} minutes"))
    .bind(&rows_key)
    .bind(&node.id)
    .bind(email)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let saved_links = |json: &str| serde_json::from_str::<Vec<String>>(json).unwrap_or_default();
    if let Some((json, current)) = &saved
        && *current != 0
    {
        return saved_links(json);
    }
    let paths: Vec<String> = row_ids
        .iter()
        .map(|id| format!("/api/clients/{id}/share-link"))
        .collect();
    let asked = futures_util::future::join_all(paths.iter().map(|path| {
        super::get_json::<ShareLink>(&node.url, &node.api_key, node.insecure_tls != 0, path)
    }))
    .await;
    if let Some(e) = asked.iter().find_map(|r| r.as_ref().err()) {
        tracing::debug!("subscription: node {} links not read: {e:#}", node.url);
        return saved.map_or_else(Vec::new, |(json, _)| saved_links(&json));
    }
    let links: Vec<String> = asked
        .into_iter()
        .flatten()
        .map(|s| named(&s.link, &node.name))
        .collect();
    let stored = sqlx::query(
        "INSERT OR REPLACE INTO node_sub_links (node_id, email, links, row_ids, fetched_at) \
         VALUES (?, ?, ?, ?, datetime('now'))",
    )
    .bind(&node.id)
    .bind(email)
    .bind(serde_json::to_string(&links).unwrap_or_default())
    .bind(&rows_key)
    .execute(db)
    .await;
    if let Err(e) = stored {
        tracing::warn!("subscription: node {} links not saved: {e}", node.url);
    }
    links
}

/// The user's switched-on rows on a node that make a subscription link: not
/// `WireGuard`, whose config is a file, not a URI (the local bundle skips those
/// for the same reason).
fn linkable_rows(contents: &NodeContents, email: &str) -> Vec<String> {
    let wireguard: Vec<&str> = contents
        .inbounds
        .iter()
        .filter(|ib| ib.pointer("/protocol/kind").and_then(Value::as_str) == Some("wireguard"))
        .filter_map(|ib| ib.get("id").and_then(Value::as_str))
        .collect();
    contents
        .clients
        .iter()
        .filter(|r| r.get("email").and_then(Value::as_str) == Some(email))
        .filter(|r| r.get("enabled").and_then(Value::as_bool) == Some(true))
        .filter(|r| {
            r.get("inbound_id")
                .and_then(Value::as_str)
                .is_none_or(|ib| !wireguard.contains(&ib))
        })
        .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// `<node> · <name>`: the link's own name (the `#fragment`, the inbound tag)
/// prefixed with the node's, so a user on two servers with the same inbound
/// names sees which is which.
fn named(link: &str, node_name: &str) -> String {
    let (base, fragment) = link.rsplit_once('#').unwrap_or((link, ""));
    let name = urlencoding::decode(fragment)
        .map_or_else(|_| fragment.to_owned(), std::borrow::Cow::into_owned);
    let label = if name.is_empty() {
        node_name.to_owned()
    } else {
        format!("{node_name} · {name}")
    };
    format!("{base}#{}", urlencoding::encode(&label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_link_is_named_after_its_node() {
        assert_eq!(
            named("vless://u@h:443?security=tls#node-vless", "DE"),
            format!(
                "vless://u@h:443?security=tls#{}",
                urlencoding::encode("DE · node-vless")
            )
        );
        // A tag that was already percent-encoded is not encoded twice.
        assert_eq!(
            named("hysteria2://a@h:1#my%20tag", "JP"),
            format!("hysteria2://a@h:1#{}", urlencoding::encode("JP · my tag"))
        );
        assert_eq!(named("vless://u@h:443", "DE"), "vless://u@h:443#DE");
    }

    #[test]
    fn only_switched_on_uri_rows_make_links() {
        let contents = NodeContents {
            name: "DE".into(),
            inbounds: vec![
                serde_json::json!({ "id": "i1", "protocol": { "kind": "vless" } }),
                serde_json::json!({ "id": "wg", "protocol": { "kind": "wireguard" } }),
            ],
            clients: vec![
                serde_json::json!({ "id": "r1", "inbound_id": "i1", "email": "alice", "enabled": true }),
                serde_json::json!({ "id": "r2", "inbound_id": "wg", "email": "alice", "enabled": true }),
                serde_json::json!({ "id": "r3", "inbound_id": "i1", "email": "alice", "enabled": false }),
                serde_json::json!({ "id": "r4", "inbound_id": "i1", "email": "bob", "enabled": true }),
            ],
        };
        assert_eq!(linkable_rows(&contents, "alice"), vec!["r1".to_owned()]);
    }
}
