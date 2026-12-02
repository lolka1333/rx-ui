//! One traffic limit per user across every server.
//!
//! A user's limit is the user's, wherever the bytes go. This panel's own rows
//! already count the nodes' usage (`traffic::node_usage`, read by the local
//! poller and by the write path's recheck), so they stop on the shared total —
//! with the usual reason `quota`. What is left is the nodes' rows: a node only
//! knows its own share and would keep serving the user past the limit.
//!
//! So on every beat (and right after a traffic reset) this panel:
//! * stops each switched-on node row whose user is at or over its limit in
//!   all — on the node, with reason `shared_quota`. Not `quota`: a node's own
//!   recheck lifts a `quota` stop as soon as its share is under the limit, which
//!   on its share alone it usually is, and would undo the stop in the same
//!   write. `shared_quota` is a stop only this side lifts;
//! * lifts those stops once the user is under its limit again (reset, raised or
//!   cleared limit);
//! * lifts its own rows' `quota` stops the same way: the shared total can drop
//!   after the local recheck last ran — a group reset reaches the node after
//!   this panel's rows, and nothing else would write the user again.
//!
//! Whose limit: this panel's, when the user has rows here — it is the one the
//! form wrote and pushed everywhere, or took from a node it was changed on
//! (`terms`). A user only on nodes is held to its rows' own limit there.

use super::remote::{NodeAccess, NodeContents, refresh};
use crate::{AppState, db::DbPool};
use axum::http::Method;
use serde_json::Value;
use std::collections::HashMap;

pub const SHARED_QUOTA: &str = "shared_quota";

/// A user's usage, limit and quota stop on this panel, per email.
struct Local {
    used: u64,
    limit: Option<u64>,
    /// Some row of it is off with reason `quota`.
    quota_stopped: bool,
}

/// What to do to one node row.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Stop,
    Lift,
}

pub async fn enforce(state: &AppState) {
    // No node known: nothing here counts usage from elsewhere, and the local
    // poller and recheck cover this panel on their own.
    if state.node_directory.read().await.is_empty() {
        return;
    }
    let on_nodes = crate::traffic::node_usage(&state.db).await;
    let local = match local_users(&state.db).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("shared quota: local users not read: {e}");
            return;
        }
    };
    lift_local(state, &local, &on_nodes).await;

    let actions = node_actions(&*state.node_directory.read().await, &local, &on_nodes);
    if actions.is_empty() {
        return;
    }
    let nodes = match super::remote::accesses(&state.db).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("shared quota: nodes not listed: {e}");
            return;
        }
    };
    // Every node at once, like any other write that spans them.
    futures_util::future::join_all(nodes.iter().filter_map(|node| {
        let mine: Vec<&(String, String, Action)> =
            actions.iter().filter(|(n, ..)| *n == node.id).collect();
        (!mine.is_empty()).then(|| apply_on(state, node, mine))
    }))
    .await;
}

/// Send one node its stops and lifts, then re-read it to confirm them.
async fn apply_on(state: &AppState, node: &NodeAccess, actions: Vec<&(String, String, Action)>) {
    let mut sent = false;
    for (_, row_id, action) in &actions {
        let body = match action {
            Action::Stop => {
                serde_json::json!({ "enabled": false, "disabled_reason": SHARED_QUOTA })
            }
            Action::Lift => serde_json::json!({ "enabled": true }),
        };
        let path = format!("/api/clients/{row_id}");
        match super::remote::send_json(node, Method::PATCH, &path, &body).await {
            Ok(()) => {
                sent = true;
                tracing::info!("shared quota: {action:?} a row on node {}", node.name);
            }
            Err(e) => tracing::warn!("shared quota: {action:?} on node {} failed: {e}", node.name),
        }
    }
    if !sent {
        return;
    }
    if let Err(e) = refresh(state, node).await {
        tracing::debug!(
            "node {}: re-read after a quota change failed: {e:#}",
            node.url
        );
        return;
    }
    warn_unrecorded_reason(
        node,
        state
            .node_directory
            .read()
            .await
            .get(&node.id)
            .map_or(&[][..], |c| c.clients.as_slice()),
        &actions,
    );
}

/// A node on an older panel takes the stop but not its reason, and records it
/// as manual — a stop this side never lifts. Say so, once per stop.
fn warn_unrecorded_reason(
    node: &NodeAccess,
    rows: &[Value],
    actions: &[&(String, String, Action)],
) {
    for (_, row_id, action) in actions {
        let row = rows
            .iter()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(row_id));
        let reason = row
            .and_then(|r| r.get("disabled_reason"))
            .and_then(Value::as_str);
        if *action == Action::Stop && reason.is_some_and(|r| r != SHARED_QUOTA) {
            tracing::warn!(
                "shared quota: node {} recorded the stop as {reason:?} — update its panel, \
                 or the user will stay off there after a reset",
                node.name
            );
        }
    }
}

/// A node is about to be removed: bring back its rows this side stopped. Once
/// the node is no longer managed, nothing would ever lift a `shared_quota` stop
/// there. Best effort — a node that does not answer is removed all the same.
pub async fn release(state: &AppState, node: &NodeAccess) {
    let held: Vec<String> = state
        .node_directory
        .read()
        .await
        .get(&node.id)
        .map_or(&[][..], |c| c.clients.as_slice())
        .iter()
        .filter(|r| r.get("disabled_reason").and_then(Value::as_str) == Some(SHARED_QUOTA))
        .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for row_id in &held {
        let path = format!("/api/clients/{row_id}");
        let body = serde_json::json!({ "enabled": true });
        if let Err(e) = super::remote::send_json(node, Method::PATCH, &path, &body).await {
            tracing::warn!(
                "node {} removed with a user still stopped there by the shared quota: {e}",
                node.name
            );
            return;
        }
    }
}

/// After a node is removed, what users used there no longer counts, and some of
/// this panel's quota stops may have lost their reason. Called directly, as
/// [`enforce`] does nothing once the last node is gone.
pub async fn after_node_removed(state: &AppState) {
    let on_nodes = crate::traffic::node_usage(&state.db).await;
    match local_users(&state.db).await {
        Ok(local) => lift_local(state, &local, &on_nodes).await,
        Err(e) => tracing::warn!("shared quota: local users not read: {e}"),
    }
}

/// This panel's `quota` stops whose user is under its limit in all again: write
/// the user back as it is, which runs the (shared-total) recheck that lifts it.
async fn lift_local(
    state: &AppState,
    local: &HashMap<String, Local>,
    on_nodes: &HashMap<String, u64>,
) {
    for (email, l) in local {
        if !l.quota_stopped {
            continue;
        }
        let used = l.used + on_nodes.get(email).copied().unwrap_or(0);
        if l.limit.is_some_and(|limit| used >= limit) {
            continue;
        }
        if let Err(e) = rewrite_user(state, email).await {
            tracing::warn!("shared quota: {email} not brought back here: {e}");
        }
    }
}

async fn rewrite_user(state: &AppState, email: &str) -> crate::error::AppResult<()> {
    use crate::api::clients::user;
    let Some(stored) = user::load_user(&state.db, email).await? else {
        return Ok(());
    };
    let inbounds = crate::api::inbounds::fetch_inbounds_batch(state, &stored.inbound_ids()).await?;
    user::apply_user(
        state,
        &user::UserWrite {
            email: email.to_owned(),
            rename_from: None,
            fields: stored.fields,
            inbounds,
        },
    )
    .await?;
    tracing::info!("shared quota: {email} is under its limit again, back on here");
    Ok(())
}

#[allow(clippy::cast_sign_loss)] // counters and limits are never negative
async fn local_users(db: &DbPool) -> sqlx::Result<HashMap<String, Local>> {
    let rows: Vec<(String, i64, Option<i64>, i64)> = sqlx::query_as(
        "SELECT email, MAX(uplink_total + downlink_total), MAX(traffic_limit_bytes), \
                MAX(enabled = 0 AND disabled_reason = 'quota') \
         FROM clients GROUP BY email",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(email, used, limit, quota_stopped)| {
            (
                email,
                Local {
                    used: used.max(0) as u64,
                    limit: limit.filter(|l| *l >= 0).map(|l| l as u64),
                    quota_stopped: quota_stopped != 0,
                },
            )
        })
        .collect())
}

/// Every node row to stop or bring back: `(node id, row id, action)`. Pure,
/// for the tests.
fn node_actions(
    dir: &HashMap<String, NodeContents>,
    local: &HashMap<String, Local>,
    on_nodes: &HashMap<String, u64>,
) -> Vec<(String, String, Action)> {
    let mut out = Vec::new();
    for (node_id, contents) in dir {
        for row in &contents.clients {
            let (Some(email), Some(row_id)) = (
                row.get("email").and_then(Value::as_str),
                row.get("id").and_then(Value::as_str),
            ) else {
                continue;
            };
            let enabled = row.get("enabled").and_then(Value::as_bool) == Some(true);
            let held = !enabled
                && row.get("disabled_reason").and_then(Value::as_str) == Some(SHARED_QUOTA);
            if !enabled && !held {
                // Off for its own reasons (manual, the node's own quota or
                // expiry): not this side's to touch.
                continue;
            }
            let here = local.get(email);
            // This panel's limit when the user is here at all (even "none");
            // otherwise the row's own.
            let limit = here.map_or_else(
                || row.get("traffic_limit_bytes").and_then(Value::as_u64),
                |l| l.limit,
            );
            let used = here.map_or(0, |l| l.used) + on_nodes.get(email).copied().unwrap_or(0);
            let over = limit.is_some_and(|limit| used >= limit);
            if enabled && over {
                out.push((node_id.clone(), row_id.to_owned(), Action::Stop));
            } else if held && !over {
                out.push((node_id.clone(), row_id.to_owned(), Action::Lift));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(rows: Vec<Value>) -> HashMap<String, NodeContents> {
        HashMap::from([(
            "n1".to_owned(),
            NodeContents {
                name: "DE".into(),
                inbounds: Vec::new(),
                clients: rows,
            },
        )])
    }

    fn row(
        id: &str,
        email: &str,
        enabled: bool,
        reason: Option<&str>,
        limit: Option<u64>,
    ) -> Value {
        serde_json::json!({
            "id": id, "email": email, "enabled": enabled,
            "disabled_reason": reason, "traffic_limit_bytes": limit,
        })
    }

    fn here(used: u64, limit: Option<u64>) -> HashMap<String, Local> {
        HashMap::from([(
            "alice".to_owned(),
            Local {
                used,
                limit,
                quota_stopped: false,
            },
        )])
    }

    fn nodes_used(n: u64) -> HashMap<String, u64> {
        HashMap::from([("alice".to_owned(), n)])
    }

    #[test]
    fn the_shared_total_stops_a_node_row_its_own_share_would_not() {
        // 6 used here + 5 on the node = 11 against a limit of 10: the node alone
        // (5) would carry on.
        let acts = node_actions(
            &dir(vec![row("r1", "alice", true, None, Some(10))]),
            &here(6, Some(10)),
            &nodes_used(5),
        );
        assert_eq!(acts, vec![("n1".into(), "r1".into(), Action::Stop)]);
    }

    #[test]
    fn under_the_limit_nothing_is_sent() {
        let acts = node_actions(
            &dir(vec![row("r1", "alice", true, None, Some(10))]),
            &here(2, Some(10)),
            &nodes_used(5),
        );
        assert_eq!(acts, Vec::new());
    }

    #[test]
    fn a_shared_stop_is_lifted_once_the_user_is_under_again() {
        let held = row("r1", "alice", false, Some(SHARED_QUOTA), Some(10));
        let acts = node_actions(&dir(vec![held.clone()]), &here(0, Some(10)), &nodes_used(0));
        assert_eq!(acts, vec![("n1".into(), "r1".into(), Action::Lift)]);
        // Still over: stays held, nothing sent.
        let still = node_actions(&dir(vec![held]), &here(9, Some(10)), &nodes_used(5));
        assert_eq!(still, Vec::new());
    }

    #[test]
    fn rows_off_for_their_own_reasons_are_not_touched() {
        for reason in ["manual", "quota", "expired"] {
            let acts = node_actions(
                &dir(vec![row("r1", "alice", false, Some(reason), Some(10))]),
                &here(0, Some(10)),
                &nodes_used(0),
            );
            assert_eq!(acts, Vec::new(), "{reason}");
        }
    }

    #[test]
    fn this_panel_s_limit_wins_even_when_it_is_none() {
        // Unlimited here; the node row still carries an old limit of 1.
        let acts = node_actions(
            &dir(vec![row("r1", "alice", true, None, Some(1))]),
            &here(50, None),
            &nodes_used(50),
        );
        assert_eq!(acts, Vec::new());
    }

    #[test]
    fn a_user_only_on_nodes_is_held_to_its_rows_limit() {
        let bob = HashMap::from([("bob".to_owned(), 12)]);
        let acts = node_actions(
            &dir(vec![row("r2", "bob", true, None, Some(10))]),
            &HashMap::new(),
            &bob,
        );
        assert_eq!(acts.len(), 1);
        let unlimited = node_actions(
            &dir(vec![row("r3", "bob", true, None, None)]),
            &HashMap::new(),
            &bob,
        );
        assert_eq!(unlimited, Vec::new());
    }
}
