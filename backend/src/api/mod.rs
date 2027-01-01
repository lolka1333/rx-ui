pub mod acme;
pub mod auth;
pub mod backup;
pub mod clients;
pub mod dashboard;
pub mod data_rev;
pub mod inbounds;
pub mod keygen;
pub mod logs;
pub mod mojang;
pub mod nodes;
pub mod outbounds;
pub mod settings;
pub mod subscription;
pub mod trust_store;
pub mod xray;

use crate::{AppState, static_assets};
use axum::{Router, routing::get};

pub fn router(state: AppState) -> Router {
    Router::new()
        // Explicit mount-root route: serves the SPA at `/` (root mode) and at
        // the prefix root after nest-strip (`/secret/`), which axum's `nest`
        // won't route to the fallback on its own.
        .route("/", get(static_assets::serve_index_root))
        .route("/api/health", get(|| async { "ok" }))
        .nest("/api/acme", acme::routes())
        .nest("/api/auth", auth::routes())
        .nest("/api/backup", backup::routes())
        .nest("/api/dashboard", dashboard::routes())
        .nest("/api/inbounds", inbounds::routes())
        .nest("/api/keygen", keygen::routes())
        // Two parallel mounts for clients — same DB rows, two URL styles:
        //   * `/api/inbounds/{inbound_id}/clients` — nested, inbound is
        //     context. The UI only creates through it (the reverse-proxy
        //     wizard); the global handlers below delegate to these.
        //   * `/api/clients` — global, inbound_id passed in query or body.
        //     Used by the top-level Clients page for cross-inbound list,
        //     filter, and bulk operations.
        .nest("/api/inbounds/{inbound_id}/clients", clients::routes())
        // A node's client (`node:<node>:<id>`) is acted on by that node; the
        // middleware hands such calls over before any local handler runs.
        .nest(
            "/api/clients",
            clients::routes_global().layer(axum::middleware::from_fn_with_state(
                state.clone(),
                nodes::remote::forward,
            )),
        )
        .nest("/api/logs", logs::routes())
        // Minecraft profile lookup for the XMC finalmask form. Operator-
        // triggered only — see the module header on what it discloses.
        .nest("/api/mojang", mojang::routes())
        // This panel managing others, and others managing this one.
        .nest("/api/nodes", nodes::routes())
        .nest("/api/node-key", nodes::key::routes())
        .nest("/api/outbounds", outbounds::routes())
        .nest("/api/settings", settings::routes())
        .nest("/api/trust-store", trust_store::routes())
        .nest("/api/xray", xray::routes())
        // NOTE: the public `/sub` endpoint is intentionally NOT mounted here —
        // it's added at the ROOT in `build_router`, OUTSIDE the optional admin
        // URL prefix, so client apps keep pulling from a bare `host/sub/token`
        // even when the panel itself is hidden under a secret path.
        // Frontend SPA fallback — catches everything not claimed by an `/api/*`
        // nest above. Added BEFORE `.with_state` so it can extract `State` to
        // read the mount prefix and stamp the right `<base href>` into the
        // served index.html. In dev mode the embedded assets directory may be
        // empty (Vite serves the live frontend on :5173 directly), so hitting /
        // on :8080 in dev returns a "frontend assets not embedded" 500 — that's
        // intentional, browse via the Vite dev server.
        .fallback(static_assets::serve)
        // Lets an open page see changes it did not make (see `data_rev`).
        .layer(axum::middleware::from_fn_with_state(
            state.data_rev.clone(),
            data_rev::track,
        ))
        .with_state(state)
}
