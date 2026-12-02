//! This panel as a node: the key a main panel presents to manage it.
//!
//! The key is a bearer credential with the admin's full rights — a main panel
//! needs the same API the operator uses (inbounds, clients, xray). It is shown
//! once, when issued; only its SHA-256 is stored, so a leaked database does not
//! leak a working key. Issuing a new one replaces the old; revoking leaves none.
//!
//! The `rxn_` prefix tells it apart from a session JWT in the same
//! `Authorization: Bearer` header (see `AuthUser`), so a node request costs no
//! JWT decode and a JWT no key lookup.

use crate::{
    AppState,
    auth::AuthUser,
    db::DbPool,
    error::{AppError, AppResult},
    models::Claims,
    xray::keygen::{hex_lower, os_random_bytes},
};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const NODE_KEY_PREFIX: &str = "rxn_";

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(status).post(issue).delete(revoke))
}

/// Whether a key is out. The key itself is never readable again.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct NodeKeyStatus {
    pub issued: bool,
}

/// A freshly issued key — the only time it is ever sent.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/node.ts")]
pub struct IssuedNodeKey {
    pub key: String,
}

async fn status(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<NodeKeyStatus>> {
    Ok(Json(NodeKeyStatus {
        issued: !stored_hash(&state.db).await?.is_empty(),
    }))
}

async fn issue(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<IssuedNodeKey>> {
    // 32 bytes from the OS CSPRNG: not guessable, so no attempt limit is needed.
    let key = format!("{NODE_KEY_PREFIX}{}", hex_lower(&os_random_bytes::<32>()));
    sqlx::query("UPDATE panel_settings SET node_key_hash = ? WHERE id = 1")
        .bind(hash(&key))
        .execute(&state.db)
        .await?;
    tracing::warn!("node key issued — a main panel holding it can manage this one");
    Ok(Json(IssuedNodeKey { key }))
}

async fn revoke(_user: AuthUser, State(state): State<AppState>) -> AppResult<StatusCode> {
    sqlx::query("UPDATE panel_settings SET node_key_hash = '' WHERE id = 1")
        .execute(&state.db)
        .await?;
    tracing::warn!("node key revoked");
    Ok(StatusCode::NO_CONTENT)
}

fn hash(key: &str) -> String {
    hex_lower(&Sha256::digest(key.as_bytes()))
}

async fn stored_hash(db: &DbPool) -> AppResult<String> {
    Ok(
        sqlx::query_scalar("SELECT node_key_hash FROM panel_settings WHERE id = 1")
            .fetch_optional(db)
            .await?
            .unwrap_or_default(),
    )
}

/// The session a valid node key stands for: the panel's admin (there is only
/// one), with that account's current token version so the claims match what
/// the revocation check expects. A wrong, revoked or never-issued key is
/// `Unauthorized`, exactly like a bad JWT.
pub async fn claims_for(db: &DbPool, key: &str) -> AppResult<Claims> {
    let stored = stored_hash(db).await?;
    if stored.is_empty() || stored != hash(key) {
        return Err(AppError::Unauthorized);
    }
    let (sub, username, tv): (String, String, i64) = sqlx::query_as(
        "SELECT id, username, token_version FROM users ORDER BY created_at, id LIMIT 1",
    )
    .fetch_optional(db)
    .await?
    .ok_or(AppError::Unauthorized)?;
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    Ok(Claims {
        sub,
        username,
        is_admin: true,
        tv,
        // A key has no expiry of its own; the claims live for this request.
        exp: now + 60,
        iat: now,
        via_node_key: true,
    })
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
        sqlx::query("INSERT INTO users (id, username, password_hash) VALUES ('u1', 'admin', 'x')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    async fn set_key(db: &DbPool, key: &str) {
        sqlx::query("UPDATE panel_settings SET node_key_hash = ? WHERE id = 1")
            .bind(hash(key))
            .execute(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_issued_key_and_only_it_opens_the_panel() {
        let db = pool().await;
        assert!(
            claims_for(&db, "rxn_anything").await.is_err(),
            "no key issued: nothing opens"
        );
        set_key(&db, "rxn_right").await;
        let claims = claims_for(&db, "rxn_right").await.unwrap();
        assert_eq!(
            (claims.sub.as_str(), claims.username.as_str()),
            ("u1", "admin")
        );
        assert_eq!(claims.tv, 1, "the account's live token version");
        assert!(claims_for(&db, "rxn_wrong").await.is_err());
        sqlx::query("UPDATE panel_settings SET node_key_hash = '' WHERE id = 1")
            .execute(&db)
            .await
            .unwrap();
        assert!(
            claims_for(&db, "rxn_right").await.is_err(),
            "revoked: the old key no longer opens it"
        );
    }

    #[test]
    fn only_the_hash_is_kept() {
        let h = hash("rxn_secret");
        assert_eq!(h.len(), 64);
        assert!(!h.contains("secret"));
    }
}
