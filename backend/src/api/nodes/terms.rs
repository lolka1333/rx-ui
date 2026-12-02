//! A user's traffic limit and expiry, the same on every server it is on.
//!
//! The form here writes them to every server at once. They can also be changed
//! on a node directly, and then the last change wins: when a node's read shows
//! a user's limit or expiry there changed since the read before, to something
//! other than what this panel holds, it was changed on the node. This panel
//! takes the new value for its own rows and hands it to the user's other nodes.
//!
//! What this panel holds is its own rows' value for a user that has some, and
//! for a user only on nodes the value it last settled on. That is what stops a
//! change from bouncing: a value this panel wrote comes back from the node as
//! the one it holds and goes no further, and two nodes changed at once settle
//! on one of the two values instead of trading them on every read.
//!
//! The read before is the saved directory, so a change made while this panel
//! was down is caught on its first read after.

use super::remote::NodeAccess;
use crate::{AppState, api::clients::user, error::AppResult, models::patch::PatchField};
use axum::http::Method;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// A user's limit and expiry on one server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Terms {
    pub limit: Option<i64>,
    /// As stored: UTC `YYYY-MM-DD HH:MM:SS`.
    pub expires_at: Option<String>,
}

impl Terms {
    fn of(row: &Value) -> Self {
        Self {
            limit: row.get("traffic_limit_bytes").and_then(Value::as_i64),
            expires_at: text(row, "expires_at").map(str::to_owned),
        }
    }
}

/// A user's terms changed on a node: what they are now, and which of the two
/// changed.
#[derive(Debug, PartialEq, Eq)]
pub struct Edit {
    email: String,
    now: Terms,
    limit: bool,
    expires_at: bool,
}

/// What to pass on: each of the two set, cleared or left.
#[derive(Debug, PartialEq, Eq)]
struct Change {
    limit: PatchField<i64>,
    expires_at: PatchField<String>,
}

fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

/// The users whose terms a node's new read shows changed since the read
/// before. A row new to the read is no change: the user was just put there.
pub fn edits(before: &[Value], after: &[Value]) -> Vec<Edit> {
    let before: HashMap<&str, &Value> = before
        .iter()
        .filter_map(|r| Some((text(r, "id")?, r)))
        .collect();
    let mut out: Vec<Edit> = Vec::new();
    for row in after {
        let (Some(id), Some(email)) = (text(row, "id"), text(row, "email")) else {
            continue;
        };
        // The same row of the same user: a renamed one is another user now.
        let Some(old) = before
            .get(id)
            .filter(|old| text(old, "email") == Some(email))
        else {
            continue;
        };
        // A node writes a user's rows together: one is enough.
        if out.iter().any(|e| e.email == email) {
            continue;
        }
        let (was, now) = (Terms::of(old), Terms::of(row));
        let (limit, expires_at) = (was.limit != now.limit, was.expires_at != now.expires_at);
        if limit || expires_at {
            out.push(Edit {
                email: email.to_owned(),
                now,
                limit,
                expires_at,
            });
        }
    }
    out
}

impl Edit {
    /// What of the edit differs from what this panel holds — all of it when
    /// nothing is held — or `None` when nothing does.
    fn against(&self, held: Option<&Terms>) -> Option<Change> {
        let limit = if self.limit && held.is_none_or(|h| h.limit != self.now.limit) {
            self.now.limit.map_or(PatchField::Clear, PatchField::Set)
        } else {
            PatchField::Unchanged
        };
        let expires_at =
            if self.expires_at && held.is_none_or(|h| h.expires_at != self.now.expires_at) {
                self.now
                    .expires_at
                    .clone()
                    .map_or(PatchField::Clear, PatchField::Set)
            } else {
                PatchField::Unchanged
            };
        (limit != PatchField::Unchanged || expires_at != PatchField::Unchanged)
            .then_some(Change { limit, expires_at })
    }
}

impl Change {
    fn apply(&self, limit: &mut Option<i64>, expires_at: &mut Option<String>) {
        if let Some(l) = self.limit.as_change() {
            *limit = l.copied();
        }
        if let Some(e) = self.expires_at.as_change() {
            *expires_at = e.cloned();
        }
    }

    /// The PATCH a node takes it as; `None` for an expiry not in the stored
    /// form (a node on another version), which this panel cannot pass on.
    fn body(&self) -> Option<Value> {
        let mut body = Map::new();
        if let Some(l) = self.limit.as_change() {
            body.insert(
                "traffic_limit_bytes".into(),
                l.map_or(Value::Null, |l| (*l).into()),
            );
        }
        if let Some(e) = self.expires_at.as_change() {
            let e = match e {
                None => Value::Null,
                Some(stored) => rfc3339(stored)?.into(),
            };
            body.insert("expires_at".into(), e);
        }
        Some(Value::Object(body))
    }
}

/// A stored expiry as the API takes one.
fn rfc3339(stored: &str) -> Option<String> {
    chrono::NaiveDateTime::parse_from_str(stored, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|t| t.and_utc().to_rfc3339())
}

/// Take what was changed on `from` here, and pass it to the users' other
/// nodes.
pub async fn adopt(state: &AppState, from: &NodeAccess, edits: Vec<Edit>) {
    for edit in edits {
        let Some(body) = settle(state, from, &edit).await else {
            continue;
        };
        tracing::info!(
            "node {}: the limit or expiry of {} was changed there, taken here",
            from.name,
            edit.email
        );
        spread(state, &from.id, &edit.email, &body).await;
    }
}

/// Make the edit this panel's: on its rows for a user that has some, else as
/// the value settled on. The PATCH to pass on, or `None` when this panel holds
/// the value already — its own write, back from the node.
async fn settle(state: &AppState, from: &NodeAccess, edit: &Edit) -> Option<Value> {
    // One edit at a time: two nodes changed at once must not both win.
    let mut settled = state.node_directory.settled().await;
    let stored = match user::load_user(&state.db, &edit.email).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("node {}: {} not read here: {e}", from.name, edit.email);
            return None;
        }
    };
    let held = stored.as_ref().map_or_else(
        || settled.get(&edit.email).cloned(),
        |s| {
            Some(Terms {
                limit: s.fields.traffic_limit_bytes,
                expires_at: s.fields.expires_at.clone(),
            })
        },
    );
    let change = edit.against(held.as_ref())?;
    let Some(body) = change.body() else {
        tracing::warn!(
            "node {}: the expiry of {} is {:?}, not a form this panel reads: not taken",
            from.name,
            edit.email,
            edit.now.expires_at
        );
        return None;
    };
    if let Some(stored) = stored {
        if let Err(e) = write_here(state, &edit.email, stored, &change).await {
            tracing::warn!(
                "node {}: the new limit or expiry of {} not written here: {e}",
                from.name,
                edit.email
            );
            return None;
        }
    } else {
        let t = settled
            .entry(edit.email.clone())
            .or_insert_with(|| edit.now.clone());
        change.apply(&mut t.limit, &mut t.expires_at);
    }
    drop(settled);
    Some(body)
}

async fn write_here(
    state: &AppState,
    email: &str,
    stored: user::StoredUser,
    change: &Change,
) -> AppResult<()> {
    let inbounds = crate::api::inbounds::fetch_inbounds_batch(state, &stored.inbound_ids()).await?;
    let mut fields = stored.fields;
    change.apply(&mut fields.traffic_limit_bytes, &mut fields.expires_at);
    user::apply_user(
        state,
        &user::UserWrite {
            email: email.to_owned(),
            rename_from: None,
            fields,
            inbounds,
        },
    )
    .await?;
    Ok(())
}

/// Tell the user's other nodes, each whatever its last read shows: that read
/// may be older than the change. A PATCH to one row is the user's there.
async fn spread(state: &AppState, from: &str, email: &str, body: &Value) {
    let rows: Vec<(String, String)> = state
        .node_directory
        .read()
        .await
        .iter()
        .filter(|(id, _)| id.as_str() != from)
        .filter_map(|(id, c)| {
            let row = c.clients.iter().find(|r| text(r, "email") == Some(email))?;
            Some((id.clone(), text(row, "id")?.to_owned()))
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let nodes = match super::remote::accesses(&state.db).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("nodes not listed to pass on a new limit or expiry: {e}");
            return;
        }
    };
    futures_util::future::join_all(rows.iter().filter_map(|(node_id, row)| {
        let node = nodes.iter().find(|n| &n.id == node_id)?;
        Some(async move {
            let path = format!("/api/clients/{row}");
            if let Err(e) = super::remote::send_json(node, Method::PATCH, &path, body).await {
                tracing::warn!(
                    "node {}: the new limit or expiry of {email} not passed on: {e}",
                    node.name
                );
            }
        })
    }))
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, email: &str, limit: Option<i64>, expires_at: Option<&str>) -> Value {
        serde_json::json!({
            "id": id, "email": email,
            "traffic_limit_bytes": limit, "expires_at": expires_at,
        })
    }

    const GB100: i64 = 100 << 30;
    const GB50: i64 = 50 << 30;

    #[test]
    fn a_limit_changed_on_the_node_is_an_edit_and_a_new_row_is_not() {
        let before = [row("r1", "test2", Some(GB100), None)];
        let after = [
            row("r1", "test2", Some(GB50), None),
            row("r2", "test2", Some(GB50), None),
            row("r3", "new", Some(1), None),
        ];
        assert_eq!(
            edits(&before, &after),
            [Edit {
                email: "test2".into(),
                now: Terms {
                    limit: Some(GB50),
                    expires_at: None,
                },
                limit: true,
                expires_at: false,
            }]
        );
        assert_eq!(edits(&after, &after), []);
    }

    #[test]
    fn a_renamed_row_is_another_user_not_an_edit() {
        let before = [row("r1", "old", Some(1), None)];
        let after = [row("r1", "new", Some(2), None)];
        assert_eq!(edits(&before, &after), []);
    }

    #[test]
    fn only_what_differs_from_what_this_panel_holds_is_taken() {
        let exp = "2027-01-01 00:00:00";
        let edit = &edits(
            &[row("r1", "u", Some(GB100), None)],
            &[row("r1", "u", Some(GB50), Some(exp))],
        )[0];
        // This panel's own write, back from the node: nothing to do.
        let held = Terms {
            limit: Some(GB50),
            expires_at: Some(exp.into()),
        };
        assert_eq!(edit.against(Some(&held)), None);
        // Only the limit is new here.
        let held = Terms {
            limit: Some(GB100),
            expires_at: Some(exp.into()),
        };
        assert_eq!(
            edit.against(Some(&held)),
            Some(Change {
                limit: PatchField::Set(GB50),
                expires_at: PatchField::Unchanged,
            })
        );
        // Nothing held (a user only on nodes, first change seen): all of it.
        assert_eq!(
            edit.against(None),
            Some(Change {
                limit: PatchField::Set(GB50),
                expires_at: PatchField::Set(exp.into()),
            })
        );
    }

    #[test]
    fn a_cleared_value_is_passed_on_as_null_and_the_expiry_as_rfc3339() {
        let change = Change {
            limit: PatchField::Clear,
            expires_at: PatchField::Set("2027-01-01 12:30:00".into()),
        };
        assert_eq!(
            change.body(),
            Some(serde_json::json!({
                "traffic_limit_bytes": null,
                "expires_at": "2027-01-01T12:30:00+00:00",
            }))
        );
        // What the node reads back is the stored form this panel compares.
        let only_limit = Change {
            limit: PatchField::Set(5),
            expires_at: PatchField::Unchanged,
        };
        assert_eq!(
            only_limit.body(),
            Some(serde_json::json!({ "traffic_limit_bytes": 5 }))
        );
        let foreign = Change {
            limit: PatchField::Unchanged,
            expires_at: PatchField::Set("31.12.2027".into()),
        };
        assert_eq!(foreign.body(), None);
    }
}
