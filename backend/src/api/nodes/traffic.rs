//! Every node's per-client traffic on the main panel.
//!
//! A node already keeps, per email, the same lifetime totals and live rates
//! this panel keeps for its own clients (`/api/clients/stats`). The poller here
//! reads that from every node on a fixed beat and stores it, one row per
//! (node, email). The Clients page then adds them to the local figures, so a
//! client on three servers shows what it used on all three.
//!
//! Stored rather than kept in memory: a node that goes quiet has not stopped
//! having used what it used, and a main panel that restarts should not forget
//! it either. What does go stale is the live part — rates and online — which is
//! reported only while the node's last read is recent.
//!
//! A user the node no longer reports keeps its row, marked `gone`: the bytes it
//! used there still count against its limit (moving a user to another node must
//! not hand them back). The same goes for a user moved off this panel onto nodes
//! only (`departed_traffic`). A traffic reset is what zeroes them; they go with
//! the user once it is on no server at all.

use super::remote::NodeDirectory;
use crate::{AppState, auth::AuthUser, db::DbPool, error::AppResult};
use axum::{Json, extract::State};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// One read of every node per beat. The per-node request is bounded by the
/// client timeout, so a dead node never stretches a beat.
pub const POLL: Duration = Duration::from_secs(15);
/// Rates and online older than this are not live any more (three missed beats).
const FRESH_SECS: i64 = 45;

/// One node's share of a client's traffic.
#[derive(Debug, Clone, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeClientShare {
    /// Empty for this panel's own share of a user moved off it onto nodes
    /// only: what it used here before (always `gone`).
    pub node_id: String,
    pub node_name: String,
    #[ts(type = "number")]
    pub uplink_total: u64,
    #[ts(type = "number")]
    pub downlink_total: u64,
    /// Zero, like `online` is false, unless the node was read recently and
    /// still has the user.
    #[ts(type = "number")]
    pub uplink_bps: u64,
    #[ts(type = "number")]
    pub downlink_bps: u64,
    pub online: bool,
    /// The node answered recently; otherwise the totals are its last known.
    pub fresh: bool,
    /// The node no longer has the user: what it used there before it left.
    pub gone: bool,
}

/// What a node reports per email — read leniently, every field defaulted, so a
/// node on another panel version still counts.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NodeSnapshot {
    online: bool,
    uplink_total: u64,
    downlink_total: u64,
    uplink_bps: u64,
    downlink_bps: u64,
}

/// `GET /api/nodes/traffic`: every email's shares, one per node that has (or
/// had) it.
pub async fn by_email(
    _user: AuthUser,
    State(state): State<AppState>,
) -> AppResult<Json<HashMap<String, Vec<NodeClientShare>>>> {
    Ok(Json(load_shares(&state.db).await?))
}

#[allow(clippy::cast_sign_loss)] // counters are written from u64 and never negative
pub async fn load_shares(db: &DbPool) -> AppResult<HashMap<String, Vec<NodeClientShare>>> {
    type Row = (String, String, String, i64, i64, i64, i64, i64, i64, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT t.email, n.id, n.name, t.uplink_total, t.downlink_total, t.uplink_bps, \
                t.downlink_bps, t.online, t.gone, \
                COALESCE(n.traffic_at >= datetime('now', ?), 0) \
         FROM node_client_traffic t JOIN nodes n ON n.id = t.node_id \
         ORDER BY n.created_at, n.name",
    )
    .bind(format!("-{FRESH_SECS} seconds"))
    .fetch_all(db)
    .await?;
    let departed: Vec<(String, i64, i64)> =
        sqlx::query_as("SELECT email, uplink_total, downlink_total FROM departed_traffic")
            .fetch_all(db)
            .await?;
    let mut out: HashMap<String, Vec<NodeClientShare>> = HashMap::new();
    for (email, up, down) in departed {
        out.entry(email).or_default().push(NodeClientShare {
            node_id: String::new(),
            node_name: String::new(),
            uplink_total: up.max(0) as u64,
            downlink_total: down.max(0) as u64,
            uplink_bps: 0,
            downlink_bps: 0,
            online: false,
            fresh: true,
            gone: true,
        });
    }
    for (email, node_id, node_name, up, down, up_bps, down_bps, online, gone, fresh) in rows {
        let gone = gone != 0;
        let live = fresh != 0 && !gone;
        out.entry(email).or_default().push(NodeClientShare {
            node_id,
            node_name,
            uplink_total: up.max(0) as u64,
            downlink_total: down.max(0) as u64,
            uplink_bps: if live { up_bps.max(0) as u64 } else { 0 },
            downlink_bps: if live { down_bps.max(0) as u64 } else { 0 },
            online: live && online != 0,
            fresh: fresh != 0,
            gone,
        });
    }
    Ok(out)
}

/// Zero what the user used on the servers it has left — nodes, and this panel
/// if it moved off it — as part of any traffic reset: there is no row left to
/// reset there.
pub async fn zero_departed(db: &DbPool, email: &str) -> sqlx::Result<()> {
    let mut tx = crate::db::begin_write(db).await?;
    sqlx::query(
        "UPDATE node_client_traffic SET uplink_total = 0, downlink_total = 0 \
         WHERE email = ? AND gone = 1",
    )
    .bind(email)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM departed_traffic WHERE email = ?")
        .bind(email)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// What a user used on this panel, kept as its rows here go: it moved onto
/// nodes only. Added to what an earlier move kept.
pub async fn keep_departed(db: &DbPool, email: &str, up: i64, down: i64) -> sqlx::Result<()> {
    if up == 0 && down == 0 {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO departed_traffic (email, uplink_total, downlink_total) VALUES (?, ?, ?) \
         ON CONFLICT (email) DO UPDATE SET \
           uplink_total = uplink_total + excluded.uplink_total, \
           downlink_total = downlink_total + excluded.downlink_total",
    )
    .bind(email)
    .bind(up)
    .bind(down)
    .execute(db)
    .await
    .map(|_| ())
}

/// Users on no server any more — none of this panel's rows, on no node — take
/// what was kept for them along: usage on servers they had left, the
/// subscription tokens kept for them. The same email added later is a new user
/// and starts clean. Only once every node has been read: one that has not may
/// still have the user.
async fn forget_departed_users(state: &AppState) -> anyhow::Result<()> {
    let registered: Vec<String> = sqlx::query_scalar("SELECT id FROM nodes")
        .fetch_all(&state.db)
        .await?;
    let on_nodes = {
        let dir = state.node_directory.read().await;
        if !registered.iter().all(|id| dir.contains_key(id)) {
            return Ok(());
        }
        let emails: Vec<&str> = dir
            .values()
            .flat_map(|c| c.clients.iter())
            .filter_map(|r| r.get("email").and_then(serde_json::Value::as_str))
            .collect();
        let json = serde_json::to_string(&emails);
        drop(dir);
        json?
    };
    let mut tx = crate::db::begin_write(&state.db).await?;
    for kept in [
        "node_client_traffic WHERE gone = 1 AND",
        "departed_traffic WHERE",
        "node_user_tokens WHERE",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {kept} email NOT IN (SELECT email FROM clients) \
             AND email NOT IN (SELECT value FROM json_each(?))"
        )))
        .bind(&on_nodes)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub fn spawn_poller(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(POLL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            // Traffic and the nodes' inbounds/clients on the same beat.
            let (traffic, ()) = tokio::join!(
                poll_all(&state.db, &state.node_directory),
                super::remote::refresh_all(&state)
            );
            if let Err(e) = traffic {
                tracing::warn!("node traffic poll failed: {e:#}");
            }
            if let Err(e) = forget_departed_users(&state).await {
                tracing::warn!("departed users not cleaned up: {e:#}");
            }
            // With fresh figures from every node: stop the node rows whose
            // user is over its limit in all.
            super::quota::enforce(&state).await;
        }
    });
}

async fn poll_all(db: &DbPool, dir: &NodeDirectory) -> anyhow::Result<()> {
    let nodes: Vec<(String, String, String, i64)> =
        sqlx::query_as("SELECT id, url, api_key, insecure_tls FROM nodes")
            .fetch_all(db)
            .await?;
    // Stamped before asking: a reset that lands after this moment is newer
    // than anything these reads can say (see `store`).
    let asked_at = Instant::now();
    let reads = futures_util::future::join_all(nodes.iter().map(|(_, url, key, insecure)| {
        super::get_json::<HashMap<String, NodeSnapshot>>(
            url,
            key,
            *insecure != 0,
            "/api/clients/stats",
        )
    }))
    .await;
    for ((id, url, _, _), read) in nodes.iter().zip(reads) {
        match read {
            // One node's write failing must not cost the others theirs.
            Ok(snapshots) => {
                let reset = |email: &str| dir.reset_since(id, email, asked_at);
                if let Err(e) = store(db, id, &snapshots, reset).await {
                    tracing::warn!("node {url}: traffic not stored: {e:#}");
                }
            }
            // Quiet at debug: the Nodes page already shows the node as down,
            // and a dead node would otherwise log every 15 s forever.
            Err(e) => tracing::debug!("node {url}: traffic not read: {e}"),
        }
    }
    Ok(())
}

/// Write what a node just reported and stamp the read. Every row of the node
/// is first marked `gone`; the emails it reported are written back present.
/// An email reset since the read was asked keeps its zeroed figures — the read
/// predates the reset and would bring the old totals back.
async fn store(
    db: &DbPool,
    node_id: &str,
    snapshots: &HashMap<String, NodeSnapshot>,
    reset_since_asked: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    let mut tx = crate::db::begin_write(db).await?;
    sqlx::query(
        "UPDATE node_client_traffic SET gone = 1, uplink_bps = 0, downlink_bps = 0, online = 0 \
         WHERE node_id = ?",
    )
    .bind(node_id)
    .execute(&mut *tx)
    .await?;
    for (email, s) in snapshots {
        if reset_since_asked(email) {
            sqlx::query("UPDATE node_client_traffic SET gone = 0 WHERE node_id = ? AND email = ?")
                .bind(node_id)
                .bind(email)
                .execute(&mut *tx)
                .await?;
            continue;
        }
        let num = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        sqlx::query(
            "INSERT INTO node_client_traffic \
             (node_id, email, uplink_total, downlink_total, uplink_bps, downlink_bps, online, gone) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 0) \
             ON CONFLICT (node_id, email) DO UPDATE SET \
               uplink_total = excluded.uplink_total, downlink_total = excluded.downlink_total, \
               uplink_bps = excluded.uplink_bps, downlink_bps = excluded.downlink_bps, \
               online = excluded.online, gone = 0",
        )
        .bind(node_id)
        .bind(email)
        .bind(num(s.uplink_total))
        .bind(num(s.downlink_total))
        .bind(num(s.uplink_bps))
        .bind(num(s.downlink_bps))
        .bind(i64::from(s.online))
        .execute(&mut *tx)
        .await?;
    }
    // A node deleted between the read and now has no parent row: the foreign
    // key refuses the inserts above and the whole batch rolls back.
    sqlx::query("UPDATE nodes SET traffic_at = datetime('now') WHERE id = ?")
        .bind(node_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> DbPool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::db::MIGRATOR.run(&pool).await.unwrap();
        for (id, name) in [("n1", "DE"), ("n2", "JP")] {
            sqlx::query("INSERT INTO nodes (id, name, url, api_key) VALUES (?, ?, ?, 'rxn_x')")
                .bind(id)
                .bind(name)
                .bind(format!("http://{id}"))
                .execute(&pool)
                .await
                .unwrap();
        }
        pool
    }

    fn snap(up: u64, down: u64, online: bool) -> NodeSnapshot {
        NodeSnapshot {
            online,
            uplink_total: up,
            downlink_total: down,
            uplink_bps: 7,
            downlink_bps: 9,
        }
    }

    async fn put(db: &DbPool, node: &str, rows: Vec<(&str, NodeSnapshot)>) {
        let map = rows.into_iter().map(|(e, s)| (e.to_owned(), s)).collect();
        store(db, node, &map, |_| false).await.unwrap();
    }

    #[tokio::test]
    async fn each_node_s_share_is_kept_per_email() {
        let db = pool().await;
        put(
            &db,
            "n1",
            vec![("alice", snap(10, 20, true)), ("bob", snap(1, 2, false))],
        )
        .await;
        put(&db, "n2", vec![("alice", snap(100, 200, false))]).await;
        let shares = load_shares(&db).await.unwrap();
        let alice = &shares["alice"];
        assert_eq!(alice.len(), 2);
        let total: u64 = alice
            .iter()
            .map(|s| s.uplink_total + s.downlink_total)
            .sum();
        assert_eq!(total, 330);
        let de = alice.iter().find(|s| s.node_name == "DE").unwrap();
        assert!(
            de.fresh && de.online && !de.gone && de.uplink_bps == 7,
            "just read: live"
        );
        assert_eq!(shares["bob"].len(), 1);
    }

    #[tokio::test]
    async fn a_user_that_left_a_node_keeps_what_it_used_there() {
        let db = pool().await;
        put(
            &db,
            "n1",
            vec![("alice", snap(10, 20, true)), ("bob", snap(1, 2, true))],
        )
        .await;
        // bob was moved off the node; alice moved on.
        put(&db, "n1", vec![("alice", snap(50, 60, true))]).await;
        let shares = load_shares(&db).await.unwrap();
        let bob = &shares["bob"][0];
        assert!(bob.gone && !bob.online && bob.uplink_bps == 0);
        assert_eq!(
            (bob.uplink_total, bob.downlink_total),
            (1, 2),
            "still counts"
        );
        assert_eq!(shares["alice"][0].uplink_total, 50);
        assert_eq!(crate::traffic::node_usage(&db).await["bob"], 3);
        // Back on the node: present again.
        put(&db, "n1", vec![("bob", snap(4, 4, false))]).await;
        assert!(!load_shares(&db).await.unwrap()["bob"][0].gone);
    }

    #[tokio::test]
    async fn a_reset_zeroes_what_the_user_used_on_nodes_it_left() {
        let db = pool().await;
        put(&db, "n1", vec![("bob", snap(5, 5, true))]).await;
        put(&db, "n1", vec![]).await;
        zero_departed(&db, "bob").await.unwrap();
        assert_eq!(
            crate::traffic::node_usage(&db)
                .await
                .get("bob")
                .copied()
                .unwrap_or(0),
            0
        );
    }

    #[tokio::test]
    async fn a_user_moved_onto_nodes_keeps_what_it_used_here() {
        let db = pool().await;
        keep_departed(&db, "carol", 3, 4).await.unwrap();
        // Moved back and off again: the second stay adds up.
        keep_departed(&db, "carol", 1, 1).await.unwrap();
        put(&db, "n1", vec![("carol", snap(10, 10, true))]).await;
        assert_eq!(crate::traffic::node_usage(&db).await["carol"], 29);
        let shares = &load_shares(&db).await.unwrap()["carol"];
        let here = shares.iter().find(|s| s.node_id.is_empty()).unwrap();
        assert_eq!(
            (here.uplink_total, here.downlink_total, here.gone),
            (4, 5, true)
        );
        // A reset is the user's everywhere, this panel's past share included.
        zero_departed(&db, "carol").await.unwrap();
        assert_eq!(crate::traffic::node_usage(&db).await["carol"], 20);
    }

    #[tokio::test]
    async fn a_read_asked_before_a_reset_does_not_bring_the_old_totals_back() {
        let db = pool().await;
        put(&db, "n1", vec![("alice", snap(0, 0, true))]).await; // just reset to zero
        let stale = HashMap::from([("alice".to_owned(), snap(9, 9, true))]);
        store(&db, "n1", &stale, |email| email == "alice")
            .await
            .unwrap();
        let s = &load_shares(&db).await.unwrap()["alice"][0];
        assert_eq!((s.uplink_total, s.downlink_total, s.gone), (0, 0, false));
    }

    #[tokio::test]
    async fn a_quiet_node_keeps_its_totals_but_not_its_rates() {
        let db = pool().await;
        put(&db, "n1", vec![("alice", snap(10, 20, true))]).await;
        sqlx::query("UPDATE nodes SET traffic_at = datetime('now', '-5 minutes') WHERE id = 'n1'")
            .execute(&db)
            .await
            .unwrap();
        let s = &load_shares(&db).await.unwrap()["alice"][0];
        assert_eq!((s.uplink_total, s.downlink_total), (10, 20));
        assert!(!s.fresh && !s.online && s.uplink_bps == 0 && s.downlink_bps == 0);
    }

    #[tokio::test]
    async fn removing_a_node_removes_its_shares() {
        let db = pool().await;
        put(&db, "n1", vec![("alice", snap(10, 20, true))]).await;
        sqlx::query("DELETE FROM nodes WHERE id = 'n1'")
            .execute(&db)
            .await
            .unwrap();
        assert!(load_shares(&db).await.unwrap().is_empty());
    }

    #[test]
    fn a_node_snapshot_reads_leniently() {
        let s: NodeSnapshot = serde_json::from_str(r#"{"uplink_total": 5}"#).unwrap();
        assert_eq!((s.uplink_total, s.downlink_total, s.online), (5, 0, false));
    }
}
