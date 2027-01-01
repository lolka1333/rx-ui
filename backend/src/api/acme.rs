//! Let's Encrypt certificates for TLS inbounds. See [`crate::acme`].
//!
//! Like the generators in `keygen`, issuing touches no inbound: the form puts
//! the domain into its certificate row and the next save applies it.

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AppState,
    acme::{self, AcmeCert},
    auth::AuthUser,
    error::{AppError, AppResult},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/certs", get(list))
        .route("/issue", post(issue))
}

#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/acme.ts")]
pub struct AcmeIssueRequest {
    pub domain: String,
    /// Get a new certificate even if the one held is good for a while yet.
    #[serde(default)]
    pub anew: bool,
}

#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/acme.ts")]
pub struct AcmeIssued {
    pub cert: AcmeCert,
    /// The panel already held a certificate for this domain, good for a while
    /// yet, and no new one was asked for.
    pub reused: bool,
}

async fn list(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<Vec<AcmeCert>>> {
    let certs = acme::load_all(&state.db).await?;
    Ok(Json(certs.into_iter().map(AcmeCert::from).collect()))
}

async fn issue(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<AcmeIssueRequest>,
) -> AppResult<Json<AcmeIssued>> {
    let domain =
        acme::normalize_domain(&req.domain).map_err(|e| AppError::BadRequest(e.to_string()))?;
    // Said here at once; the CA would count it as a failed check.
    if let Err(e) = tokio::net::lookup_host((domain.as_str(), 80)).await {
        return Err(AppError::BadRequest(format!(
            "{domain} does not resolve to an address — point its A record at this server: {e}"
        )));
    }
    // Detached: an order takes a while, and giving up on the page half way must
    // not waste it. Asked again, it finds the certificate there.
    let order =
        crate::uncancellable(async move { acme::issue(&state.db, &domain, req.anew).await });
    let (cert, reused) = order
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("issue task did not finish: {e}")))?
        .map_err(AppError::Internal)?;
    Ok(Json(AcmeIssued {
        cert: cert.into(),
        reused,
    }))
}
