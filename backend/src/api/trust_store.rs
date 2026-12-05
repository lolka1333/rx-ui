//! Settings › Root CAs. See [`crate::trust_store`] for how the store reaches
//! the core and the panel.
//!
//! The page saves the whole store at once — its own CAs, the system roots
//! switched off, the two switches — and gets the fresh view back. Adding a CA
//! goes through `inspect` (pasted or dropped PEM) or `fetch` (a server's
//! chain) first, so the operator sees what they are about to trust.

use std::collections::{BTreeSet, HashSet};

use axum::{
    Json, Router,
    extract::State,
    http::header,
    response::IntoResponse,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AppState,
    auth::AuthUser,
    error::{AppError, AppResult},
    trust_store::{self, CertInfo, Parsed, Store, StoredCa, cert},
};

/// More than anyone keeps; a ceiling on what one request can make the panel
/// parse and write.
const MAX_CUSTOM: usize = 200;
const MAX_DISABLED: usize = 2000;
const MAX_PEM_BYTES: usize = 256 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(view).put(update))
        .route("/inspect", post(inspect))
        .route("/fetch", post(fetch))
        .route("/bundle", get(bundle))
}

#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct SystemRoot {
    pub cert: CertInfo,
    pub enabled: bool,
}

#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct CustomCa {
    pub cert: CertInfo,
    pub pem: String,
    pub enabled: bool,
    /// UTC, `YYYY-MM-DD HH:MM:SS`.
    pub added_at: String,
}

#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
// Four independent facts the page shows side by side, not states of one thing.
#[allow(clippy::struct_excessive_bools)]
pub struct TrustStoreView {
    /// The core takes its roots from this store. False on Windows and macOS,
    /// where it asks the OS; the store then reaches only the panel.
    pub core_applies: bool,
    /// The bundle file (or directory) the system roots were read from;
    /// `None` when there is none to read.
    pub system_source: Option<String>,
    pub system: Vec<SystemRoot>,
    pub custom: Vec<CustomCa>,
    /// Every system root switched off, by fingerprint — including ones this
    /// image no longer ships, which `system` cannot show. The page sends the
    /// set back whole, so a root that returns with a later image stays off.
    pub disabled_system: Vec<String>,
    pub system_roots: bool,
    pub for_panel: bool,
    /// The running core trusts an older set: it reads roots only at start.
    pub restart_required: bool,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct TrustStoreUpdate {
    /// In display order. One certificate each — `inspect` splits a bundle.
    pub custom: Vec<CustomCaInput>,
    /// Fingerprints of the system roots to switch off.
    pub disabled_system: Vec<String>,
    pub system_roots: bool,
    pub for_panel: bool,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct CustomCaInput {
    pub pem: String,
    pub enabled: bool,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct InspectRequest {
    pub pem: String,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct FetchRequest {
    /// `host`, `host:port` or `[v6]:port`; 443 when no port is given.
    pub address: String,
}

/// A certificate offered for the store, not yet in it.
#[derive(Debug, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct InspectedCert {
    pub cert: CertInfo,
    pub pem: String,
}

async fn view(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<TrustStoreView>> {
    Ok(Json(build_view(&state).await?))
}

async fn build_view(state: &AppState) -> AppResult<TrustStoreView> {
    let store = Store::load(&state.db).await.map_err(AppError::Internal)?;
    let system = tokio::task::spawn_blocking(trust_store::read_system)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("reading system roots: {e}")))?;
    let running = state.xray.status().await.running;
    Ok(TrustStoreView {
        core_applies: trust_store::CORE_APPLIES,
        system_source: system.source,
        system: system
            .certs
            .into_iter()
            .map(|c| SystemRoot {
                enabled: !store.disabled_system.contains(&c.info.fingerprint),
                cert: c.info,
            })
            .collect(),
        custom: store
            .custom
            .iter()
            .map(|c| CustomCa {
                cert: c.cert.info.clone(),
                pem: c.cert.pem(),
                enabled: c.enabled,
                added_at: c.added_at.clone(),
            })
            .collect(),
        disabled_system: store.disabled_system.iter().cloned().collect(),
        system_roots: store.system_roots,
        for_panel: store.for_panel,
        restart_required: trust_store::restart_required(running),
    })
}

async fn update(
    _user: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<TrustStoreUpdate>,
) -> AppResult<Json<TrustStoreView>> {
    let previous = Store::load(&state.db).await.map_err(AppError::Internal)?;
    let store = validate(body, &previous)?;
    store.save(&state.db).await.map_err(AppError::Internal)?;
    trust_store::apply(&state.db)
        .await
        .map_err(|e| AppError::Internal(e.context("applying the trust store")))?;
    Ok(Json(build_view(&state).await?))
}

/// Turn the page's request into the store to save. `previous` lends a CA
/// already kept its original `added_at`.
fn validate(body: TrustStoreUpdate, previous: &Store) -> AppResult<Store> {
    if body.custom.len() > MAX_CUSTOM {
        return Err(AppError::BadRequest(format!(
            "at most {MAX_CUSTOM} CAs can be kept"
        )));
    }
    if body.disabled_system.len() > MAX_DISABLED {
        return Err(AppError::BadRequest(
            "too many system roots switched off".to_owned(),
        ));
    }
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut seen = HashSet::new();
    let mut custom = Vec::with_capacity(body.custom.len());
    for (i, input) in body.custom.into_iter().enumerate() {
        let n = i + 1;
        if input.pem.len() > MAX_PEM_BYTES {
            return Err(AppError::BadRequest(format!("CA {n} is too large")));
        }
        let mut certs = cert::read_strict(&input.pem)
            .map_err(|e| AppError::BadRequest(format!("CA {n}: {e}")))?;
        if certs.len() != 1 {
            return Err(AppError::BadRequest(format!(
                "CA {n} holds {} certificates; add them one by one",
                certs.len()
            )));
        }
        let cert = certs.remove(0);
        if !cert.info.is_ca {
            return Err(AppError::BadRequest(format!(
                "{} is not a CA certificate: it cannot vouch for other certificates",
                cert.info.name
            )));
        }
        if !seen.insert(cert.info.fingerprint.clone()) {
            continue;
        }
        let added_at = previous
            .custom
            .iter()
            .find(|c| c.cert.info.fingerprint == cert.info.fingerprint)
            .map_or_else(|| now.clone(), |c| c.added_at.clone());
        custom.push(StoredCa {
            cert,
            enabled: input.enabled,
            added_at,
        });
    }
    let mut disabled_system = BTreeSet::new();
    for fp in body.disabled_system {
        let fp = fp.trim().to_ascii_uppercase();
        if !cert::is_fingerprint(&fp) {
            return Err(AppError::BadRequest(format!(
                "'{fp}' is not a SHA-256 fingerprint"
            )));
        }
        disabled_system.insert(fp);
    }
    if !body.system_roots && !custom.iter().any(|c| c.enabled) {
        return Err(AppError::BadRequest(
            "with system roots off, at least one CA of your own must stay on — otherwise no TLS connection would verify"
                .to_owned(),
        ));
    }
    Ok(Store {
        custom,
        disabled_system,
        system_roots: body.system_roots,
        for_panel: body.for_panel,
    })
}

async fn inspect(
    _user: AuthUser,
    Json(body): Json<InspectRequest>,
) -> AppResult<Json<Vec<InspectedCert>>> {
    if body.pem.len() > MAX_PEM_BYTES {
        return Err(AppError::BadRequest("PEM is too large".to_owned()));
    }
    let certs = cert::read_strict(&body.pem).map_err(AppError::BadRequest)?;
    Ok(Json(certs.iter().map(inspected).collect()))
}

async fn fetch(
    _user: AuthUser,
    Json(body): Json<FetchRequest>,
) -> AppResult<Json<Vec<InspectedCert>>> {
    let chain = trust_store::fetch::chain(&body.address)
        .await
        .map_err(|e| AppError::BadRequest(format!("{e:#}")))?;
    let certs: Vec<Parsed> = chain.into_iter().filter_map(Parsed::from_der).collect();
    if certs.is_empty() {
        return Err(AppError::BadRequest(
            "the server's certificates could not be read".to_owned(),
        ));
    }
    Ok(Json(certs.iter().map(inspected).collect()))
}

fn inspected(c: &Parsed) -> InspectedCert {
    InspectedCert {
        cert: c.info.clone(),
        pem: c.pem(),
    }
}

/// The roots in force, as one PEM file.
async fn bundle(_user: AuthUser, State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    let store = Store::load(&state.db).await.map_err(AppError::Internal)?;
    let text = tokio::task::spawn_blocking(move || {
        let system = trust_store::read_system();
        store
            .effective(&system)
            .iter()
            .map(|c| c.pem())
            .collect::<String>()
    })
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("building the bundle: {e}")))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"ca-bundle.pem\"",
            ),
        ],
        text,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Store {
        Store {
            custom: Vec::new(),
            disabled_system: BTreeSet::new(),
            system_roots: true,
            for_panel: true,
        }
    }

    fn update(custom: Vec<(String, bool)>, system_roots: bool) -> TrustStoreUpdate {
        TrustStoreUpdate {
            custom: custom
                .into_iter()
                .map(|(pem, enabled)| CustomCaInput { pem, enabled })
                .collect(),
            disabled_system: Vec::new(),
            system_roots,
            for_panel: true,
        }
    }

    fn bad(r: AppResult<Store>) -> String {
        match r {
            Err(AppError::BadRequest(m)) => m,
            Err(e) => panic!("expected 400, got {e}"),
            Ok(_) => panic!("expected 400, got Ok"),
        }
    }

    #[test]
    fn keeps_a_ca() {
        let pem = cert::tests::ca_pem("Mine");
        let s = validate(update(vec![(pem, true)], true), &empty()).expect("ok");
        assert_eq!(s.custom.len(), 1);
        assert!(s.custom[0].enabled);
        assert_ne!(s.custom[0].added_at, "");
    }

    #[test]
    fn refuses_a_server_certificate() {
        let m = bad(validate(
            update(vec![(cert::tests::leaf_pem(), true)], true),
            &empty(),
        ));
        assert!(m.contains("not a CA"), "{m}");
    }

    #[test]
    fn refuses_a_bundle_in_one_entry() {
        let pem = format!("{}{}", cert::tests::ca_pem("A"), cert::tests::ca_pem("B"));
        let m = bad(validate(update(vec![(pem, true)], true), &empty()));
        assert!(m.contains("one by one"), "{m}");
    }

    #[test]
    fn system_off_needs_a_ca_of_your_own() {
        let m = bad(validate(update(vec![], false), &empty()));
        assert!(m.contains("system roots off"), "{m}");
        let pem = cert::tests::ca_pem("Mine");
        let m = bad(validate(
            update(vec![(pem.clone(), false)], false),
            &empty(),
        ));
        assert!(m.contains("system roots off"), "{m}");
        assert!(validate(update(vec![(pem, true)], false), &empty()).is_ok());
    }

    #[test]
    fn duplicates_collapse_and_added_at_is_kept() {
        let pem = cert::tests::ca_pem("Mine");
        let first = validate(update(vec![(pem.clone(), true)], true), &empty()).expect("first");
        let mut previous = first;
        previous.custom[0].added_at = "2020-01-01 00:00:00".to_owned();
        let again = validate(
            update(vec![(pem.clone(), true), (pem, false)], true),
            &previous,
        )
        .expect("again");
        assert_eq!(again.custom.len(), 1);
        assert_eq!(again.custom[0].added_at, "2020-01-01 00:00:00");
    }

    #[test]
    fn fingerprints_are_normalised_and_checked() {
        let fp = cert::fingerprint(b"x");
        let mut u = update(vec![], true);
        u.disabled_system = vec![format!(" {} ", fp.to_lowercase())];
        let s = validate(u, &empty()).expect("ok");
        assert!(s.disabled_system.contains(&fp));
        let mut u = update(vec![], true);
        u.disabled_system = vec!["nope".to_owned()];
        assert!(bad(validate(u, &empty())).contains("fingerprint"));
    }
}
