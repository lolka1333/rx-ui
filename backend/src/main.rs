mod acme;
mod api;
mod auth;
mod db;
mod error;
mod host;
mod inbound_traffic;
mod logs;
mod models;
mod outbound_traffic;
// Trait-based protocol / transport / security modules. The orchestrator
// (`xray::orchestrator`) composes one of each per inbound; the Inbound
// row carries one tagged-enum per layer as JSON-blob columns.
mod protocols;
mod security;
mod static_assets;
mod traffic;
mod transports;
mod trust_store;
mod xray;

use crate::{
    auth::JwtKeys,
    db::DbPool,
    host::HostMonitor,
    logs::LogBuffer,
    xray::{XrayClient, XrayController, grpc},
};
use anyhow::Context as _;
use axum::{extract::FromRef, response::IntoResponse};
use std::{
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};
use tokio::sync::{RwLock, oneshot};
use tower_http::{compression::CompressionLayer, cors::CorsLayer, trace::TraceLayer};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
pub struct AppState {
    pub db: DbPool,
    pub jwt: JwtKeys,
    pub xray: XrayController,
    pub xray_client: XrayClient,
    pub host: HostMonitor,
    pub logs: LogBuffer,
    pub traffic: traffic::TrafficStore,
    /// Inbound tags that moved bytes on the last poll tick — the live-activity
    /// glow on the Inbounds page. Written by the inbound-traffic poller, read by
    /// the `/inbounds/stats` handler. Ephemeral (in-memory), unlike the totals:
    /// it's the accurate per-inbound "moving now" signal, so a client hopping
    /// between inbounds lights up the one it's actually on.
    pub inbound_live: inbound_traffic::InboundLiveStore,
    /// URL prefix the panel currently serves under. Read by
    /// `build_router` at router-build time and mounted as a static
    /// `nest`; saving a new prefix rebuilds the router and rebinds the
    /// listener (see the settings handler) — it is not a per-request
    /// lookup. Stored behind a lock so the rebuild reads the latest value.
    pub base_path: Arc<RwLock<String>>,
    /// Port the currently-active TCP listener is bound to. Used by
    /// the settings handler to decide whether a port change needs a
    /// listener re-bind, and surfaced for logging.
    pub current_port: Arc<AtomicU16>,
    /// Interface the process bound at startup (`PANEL_HOST`, default
    /// `0.0.0.0`). Every rebind reads it instead of picking its own: a panel
    /// put on loopback behind a reverse proxy must stay there, and a rebind
    /// that chose `0.0.0.0` on its own would put the admin login on every
    /// interface the moment an operator changed the port — with nothing in
    /// the UI to say so.
    pub bind_host: Arc<str>,
    /// Every node's inbounds and clients as last read (see `api::nodes::remote`).
    pub node_directory: api::nodes::remote::NodeDirectory,
    /// How many changes the API has taken, for open pages to notice the ones
    /// made elsewhere (see `api::data_rev`).
    pub data_rev: api::data_rev::DataRev,
    /// `oneshot::Sender` that signals the current listener task to
    /// gracefully shut down. Replaced (and the old handle dropped /
    /// scheduled for shutdown) when a new listener takes over.
    pub listener_shutdown: Arc<RwLock<Option<oneshot::Sender<()>>>>,
    /// Port of the optional sub-only listener (`0` = not running).
    /// Mirrors `current_port` semantics — the settings handler reads
    /// this to decide between spawn / shutdown / rebind on each PUT.
    pub current_sub_port: Arc<AtomicU16>,
    /// Shutdown handle for the sub-only listener task. `None` when
    /// `current_sub_port == 0`; populated after a successful spawn.
    pub sub_listener_shutdown: Arc<RwLock<Option<oneshot::Sender<()>>>>,
    /// Serialises everything that applies config to xray or (re)starts the
    /// process: the hot routing path, its recovery restart, and the /xray
    /// start|restart|install handlers. Without it two callers can interleave a
    /// stop with a start (spawning a second process on the still-held API port)
    /// or race each other's config writes.
    pub xray_apply: Arc<tokio::sync::Mutex<()>>,
    /// Whether the config xray was last (re)started with carried the
    /// `direct-ipv4` outbound. Only the bootstrap config creates it, so the
    /// hot routing path uses this to tell "the live process already has it"
    /// (push a rule targeting it) from "it doesn't yet" (restart instead of
    /// pushing a rule with no outbound behind it). Set by
    /// `reload::write_bootstrap_config`, which runs before every start.
    pub live_ipv4_outbound: Arc<AtomicBool>,
    /// Set when a routing push failed for a reason that may clear up on its own
    /// (xray down, unreachable, a DB blip). The settings handler pushes again on
    /// the next save even if nothing routing-related changed, so the operator's
    /// obvious recovery — hit Save again — isn't a silent no-op. Deliberately
    /// NOT set for a rule set xray refuses to build: re-pushing that costs a
    /// recovery restart every time, so it waits for the operator to edit it.
    pub routing_out_of_sync: Arc<AtomicBool>,
    /// Why the live router is out of step with the DB, or `None` when it is in
    /// step. Separate from the flag above because the two answer different
    /// questions: that one is "push again?", this one is "is the router stale?".
    /// A rule xray refuses answers no to the first and yes to the second, and
    /// collapsing them into one bool is how a stale router goes back to being
    /// reported as a clean save.
    pub routing_stale: Arc<RwLock<Option<String>>>,
}

impl FromRef<AppState> for DbPool {
    fn from_ref(s: &AppState) -> Self {
        s.db.clone()
    }
}

/// Boot-time bind of the optional dedicated subscription listener. A non-zero
/// `db_sub_port` starts a second listener serving only `/sub/<token>`. Its TLS is
/// independent of the panel's (`sub_tls_mode`), so the logged scheme is derived
/// from the sub config, not the panel's. Bind failures are logged, never fatal —
/// the main listener still works and the port is fixable from the UI.
async fn boot_sub_listener(state: &AppState, host: &str, db_sub_port: i32) {
    let Ok(sub_port) = u16::try_from(db_sub_port) else {
        return;
    };
    if sub_port == 0 {
        return;
    }
    match api::settings::spawn_sub_listener(state, host, sub_port, build_sub_router(state.clone()))
        .await
    {
        Ok((tx, is_https)) => {
            *state.sub_listener_shutdown.write().await = Some(tx);
            state.current_sub_port.store(sub_port, Ordering::Relaxed);
            // Scheme comes from what actually bound, not from a separate TLS
            // read — `spawn_sub_listener` may have fallen back to plain HTTP.
            let scheme = if is_https { "https" } else { "http" };
            tracing::info!("subscription listener on {scheme}://{host}:{sub_port}/sub/<token>");
        }
        Err(e) => {
            tracing::warn!("failed to bind subscription listener on port {sub_port}: {e}");
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    // Compose two tracing layers: the standard stdout fmt + our in-memory
    // ring buffer so `/api/logs` can serve recent entries to the panel UI.
    let log_buffer = LogBuffer::new();
    // If RUST_LOG is set but unparseable, surface that on stderr — tracing
    // isn't initialised yet so we can't `tracing::warn!`. Without this, a
    // typo in RUST_LOG silently falls back to "info" and the operator never
    // sees why their filter didn't take effect.
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|e| {
        if std::env::var_os("RUST_LOG").is_some() {
            eprintln!("RUST_LOG is set but failed to parse ({e}); falling back to 'info'");
        }
        EnvFilter::new("info")
    });
    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer().compact())
        .with(logs::BufferLayer {
            buffer: log_buffer.clone(),
        })
        .init();

    // Pin aws-lc-rs as the process-default rustls CryptoProvider for the
    // optional panel HTTPS listener. Idempotent; the redundant-install error
    // is ignored.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Default: SQLite file next to the working directory. On a Linux server
    // this means `<cwd>/data/panel.db` — no hand-tweaked absolute paths, the
    // same binary works on Windows and Linux.
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://data/panel.db".to_string());
    // Resolve the JWT signing secret. Tries (in order): env var,
    // persisted `data/jwt_secret` file, or generates a fresh one and
    // writes it there. The "zero-config first run" path lets an
    // operator double-click the .exe and have it just work — same
    // pattern as Caddy / Gitea / n8n use.
    let jwt_secret = resolve_or_generate_jwt_secret(std::path::Path::new("data"))?;
    // xray + geofiles + config live next to the panel by default. Auto-install
    // on first run drops them into ./data/xray/. Override with env vars to use
    // a system-wide xray (e.g. /usr/local/bin/xray managed by systemd).
    let (xray_binary, xray_config) = resolve_xray_paths();
    // Every interface by default, as the Docker image always had it: a panel
    // downloaded onto a server is opened from elsewhere. Behind a reverse
    // proxy on the same host, set 127.0.0.1.
    let host = std::env::var("PANEL_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let env_port: u16 = std::env::var("PANEL_PORT")
        .ok()
        .and_then(|s| u16::from_str(&s).ok())
        .unwrap_or(api::settings::DEFAULT_PANEL_PORT);

    let db = db::init_pool(&database_url).await?;
    bootstrap_admin(&db).await?;

    // Read DB-stored runtime settings (panel port + URL prefix + optional
    // sub-port); see `settings::load_for_boot`.
    let (db_port, base_path, db_sub_port) = api::settings::load_for_boot(&db).await;
    // A stored port wins so the operator can move the panel from the UI without
    // editing files — EXCEPT while it still holds the schema default. The
    // settings row is seeded by migration 0019 (`panel_port INTEGER NOT NULL
    // DEFAULT 8080` + an immediate INSERT), so "8080" is indistinguishable from
    // "never chosen", and treating the row's existence as a choice would make
    // `PANEL_PORT` dead on every install. The cost is the one collision an
    // operator can hit deliberately: picking 8080 in the UI *and* setting
    // `PANEL_PORT` to something else hands the env value the port.
    let port = match db_port {
        Some(p) if p != api::settings::DEFAULT_PANEL_PORT => p,
        _ => env_port,
    };

    // The nodes as last saved: a node down at boot still has its clients known.
    let node_directory = api::nodes::remote::NodeDirectory::load(&db).await;
    let state = AppState {
        db,
        jwt: JwtKeys::from_secret(&jwt_secret).context("JWT secret")?,
        xray: XrayController::new(xray_binary, xray_config, log_buffer.clone()),
        xray_client: XrayClient::new(grpc::DEFAULT_ENDPOINT),
        host: HostMonitor::spawn().context("host stats")?,
        logs: log_buffer,
        traffic: traffic::TrafficStore::new(),
        inbound_live: inbound_traffic::InboundLiveStore::new(),
        base_path: Arc::new(RwLock::new(base_path.clone())),
        current_port: Arc::new(AtomicU16::new(port)),
        bind_host: Arc::from(host.as_str()),
        node_directory,
        data_rev: api::data_rev::DataRev::new(),
        listener_shutdown: Arc::new(RwLock::new(None)),
        current_sub_port: Arc::new(AtomicU16::new(0)),
        live_ipv4_outbound: Arc::new(AtomicBool::new(false)),
        routing_out_of_sync: Arc::new(AtomicBool::new(false)),
        routing_stale: Arc::new(RwLock::new(None)),
        xray_apply: Arc::new(tokio::sync::Mutex::new(())),
        sub_listener_shutdown: Arc::new(RwLock::new(None)),
    };

    // Whether an xray was ALREADY running before we touched anything. Decides
    // below whether a pending geofile apply counts as paid: an adopted process
    // is still serving the lists it parsed before the panel came up.
    let adopted_running_xray =
        xray::control::XrayController::detect_external_pid_for(&state.xray.binary).is_some();

    // Attach to a running xray, or lay down the bootstrap config and start
    // one. Failure here is logged but does not abort the panel — login still
    // works and the operator can diagnose via `/api/logs` and `/api/xray/*`.
    if let Err(e) = xray::reload::bootstrap(&state).await {
        // `{e:#}` walks the chain: the config writer frames its IO errors with
        // what it was doing, and the plain form would print only that framing —
        // on the boot path, where xray never came up, the OS cause is the whole
        // answer.
        tracing::warn!("xray bootstrap skipped: {e:#}");
    }

    // A pending geofile apply is paid off only if the core actually re-read the
    // files — i.e. only when the panel STARTED xray rather than attaching to one
    // that was already running (see `reload::bootstrap`). Clearing it
    // unconditionally hid a genuinely pending apply behind a panel-only restart.
    if !adopted_running_xray {
        let _ = sqlx::query!("UPDATE panel_settings SET geo_apply_pending = 0 WHERE id = 1")
            .execute(&state.db)
            .await;
    }

    spawn_background_tasks(&state);

    // Reconcile in-memory xray state with the panel DB. xray's
    // HandlerService stores inbounds in memory only — every cold start
    // (panel boot, xray crash + supervisor restart) needs us to push the
    // enabled rows back in. We run this in a tokio task so a slow gRPC dial
    // doesn't delay the HTTP listener coming up.
    let reconcile_state = state.clone();
    tokio::spawn(async move {
        // Same gate the /xray handlers and the hot routing push take: on the
        // attach path `bootstrap` spawns a routing apply that can end in a
        // restart, and pushing inbounds into a process being killed would lose
        // them. Holding it here makes the two boot tasks take turns — whichever
        // runs second sees a settled process. (`rebuild_and_restart` ends with
        // its own `resync_xray_state`, so a restart that wins the race still
        // leaves the inbounds pushed.)
        let _apply = reconcile_state.xray_apply.lock().await;
        if let Err(e) = reconcile_inbounds_with_xray(&reconcile_state).await {
            tracing::error!("xray reconciliation failed: {e}");
        }
        // Custom outbounds are HandlerService state too — push them after the
        // inbounds so routing rules that target a custom outbound resolve.
        if let Err(e) = crate::api::outbounds::reconcile_outbounds_with_xray(&reconcile_state).await
        {
            tracing::error!("xray outbound reconciliation failed: {e}");
        }
    });

    // Build the initial router. The URL prefix is mounted statically by
    // `build_router` (it reads `state.base_path` once, at build time).
    // Changing the prefix or the port later rebuilds the router and swaps
    // the `TcpListener`: a new listener task is spawned and the old one is
    // left to finish in-flight requests before shutting down (see
    // `spawn_listener` + the settings handler's swap path).
    let app = build_router(state.clone()).await;

    // Bind the initial listener (HTTPS if the operator configured a cert/key,
    // else plain HTTP) and stash its shutdown channel so the settings handler
    // can later swap it for a new one.
    let (initial_tx, served_tls) =
        api::settings::spawn_main_listener(&state, &host, port, app).await?;
    *state.listener_shutdown.write().await = Some(initial_tx);
    let scheme = if served_tls { "https" } else { "http" };
    let display_path = if base_path.is_empty() {
        "/"
    } else {
        base_path.as_str()
    };
    tracing::info!("backend listening on {scheme}://{host}:{port}{display_path}");

    // Optional sub-only listener — bound only when the operator configured a
    // non-zero sub_port. Bind failures are logged, never fatal (see the helper).
    boot_sub_listener(&state, &host, db_sub_port).await;

    // Main thread blocks on ctrl-c. The HTTP listener lives in a
    // separate task spawned by `spawn_listener`, which lets the
    // settings handler swap listener tasks at runtime without ever
    // touching this main future.
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutdown signal received");
    // Take the shutdown sender out of the lock in a separate statement
    // — holding the `RwLockWriteGuard` across the `tx.send(())` would
    // pin the lock across a `.await`-free but still significant
    // `Drop`, which clippy flags as a potential dead-lock surface
    // (`significant_drop_in_scrutinee`). The take-then-send pattern
    // releases the lock the moment we have ownership of the sender.
    let shutdown_tx = state.listener_shutdown.write().await.take();
    if let Some(tx) = shutdown_tx {
        let _ = tx.send(());
    }
    let sub_shutdown_tx = state.sub_listener_shutdown.write().await.take();
    if let Some(tx) = sub_shutdown_tx {
        let _ = tx.send(());
    }
    Ok(())
}

/// Long-lived background tasks, all detached and all tolerant of xray being
/// down: each either polls on its own cadence or sits idle until a setting
/// turns it on. Grouped out of `main` because they are one concern — what the
/// panel does on a timer — and because reading `main` should not mean reading
/// four spawn sites.
fn spawn_background_tasks(state: &AppState) {
    // Per-user traffic + online poll, every 5s, into `state.traffic`. The REST
    // handler reads the latest snapshot under a short read lock.
    traffic::spawn_traffic_poller(
        state.xray_client.clone(),
        state.traffic.clone(),
        state.db.clone(),
    );

    // Per-outbound lifetime traffic — same cadence, persisted into
    // `outbound_traffic` so the Outbounds page totals survive xray restarts
    // (xray's per-outbound counters are session-only).
    outbound_traffic::spawn_outbound_traffic_poller(state.xray_client.clone(), state.db.clone());

    // Per-inbound lifetime traffic — same cadence, persisted into
    // `inbound_traffic` so the Inbounds page shows an accurate per-inbound
    // split (xray's per-inbound counters are session-only, and its per-user
    // counters can't attribute a shared client's bytes to a single inbound).
    inbound_traffic::spawn_inbound_traffic_poller(
        state.xray_client.clone(),
        state.db.clone(),
        state.inbound_live.clone(),
    );

    // Every node's per-client traffic, inbounds and clients, read on one beat;
    // then the shared quota. Nothing to read and nothing to do with no nodes.
    api::nodes::traffic::spawn_poller(state.clone());

    // Let's Encrypt certificates of the inbounds, renewed in their last third.
    acme::spawn_renewals(state.db.clone());

    // Nightly geofile refresh; idle unless the operator picked a source AND
    // enabled auto-update, both re-read on every tick.
    api::xray::spawn_geofile_updater(state.clone());
}

/// auto-install location under `data/xray/`; `XRAY_BINARY` / `XRAY_CONFIG`
/// override for a system-managed xray (e.g. `/usr/local/bin/xray`).
fn resolve_xray_paths() -> (PathBuf, PathBuf) {
    let install_dir = xray::installer::default_install_dir(std::path::Path::new("data"));
    let xray_binary = PathBuf::from(std::env::var("XRAY_BINARY").unwrap_or_else(|_| {
        install_dir
            .join(xray::installer::binary_name())
            .to_string_lossy()
            .into_owned()
    }));
    let xray_config = PathBuf::from(std::env::var("XRAY_CONFIG").unwrap_or_else(|_| {
        install_dir
            .join("config.json")
            .to_string_lossy()
            .into_owned()
    }));
    (xray_binary, xray_config)
}

/// Build the public-facing axum router with the URL prefix mounted
/// statically.
///
/// Called once at boot, and again from the settings handler
/// on every path / port change — we never modify a running router
/// instance, we build a fresh one and hand it to a new TCP listener
/// task. The static-nest approach gives axum the well-trodden routing
/// path it knows how to match against; dynamic URI rewriting in a
/// layer behaved oddly with the SPA fallback in axum 0.8.
pub async fn build_router(state: AppState) -> axum::Router {
    let inner = api::router(state.clone());
    let base_path = state.base_path.read().await.clone();
    let routed = if base_path.is_empty() {
        inner
    } else {
        // axum's `nest` does not route the bare `{prefix}/` (trailing slash) to
        // the inner router, so an outer fallback redirects `{prefix}/` to the
        // no-slash form the SPA is served at, and 404s anything outside the
        // prefix. Temporary (307) so a later prefix change isn't cached stale.
        let bare = base_path.clone();
        let with_slash = format!("{base_path}/");
        axum::Router::new()
            .nest(&base_path, inner)
            .fallback(move |req: axum::extract::Request| {
                let (bare, with_slash) = (bare.clone(), with_slash.clone());
                async move {
                    if req.uri().path() == with_slash {
                        axum::response::Redirect::temporary(&bare).into_response()
                    } else {
                        axum::http::StatusCode::NOT_FOUND.into_response()
                    }
                }
            })
    };
    // Mount the public endpoints at the ROOT, OUTSIDE any base_path nest:
    //   * `/sub` — client apps (v2rayN, Hiddify, …) pull from a bare
    //     `host/sub/token`, so it must stay reachable even when the panel is
    //     hidden under a secret prefix.
    //   * `/assets/*` — the public `/sub` landing page loads its SPA bundle via
    //     a root `<base href>`, so the fingerprinted asset files must resolve at
    //     the root too. Only the asset files are exposed here (no SPA shell, no
    //     secret path baked in); the admin UI still lives under the prefix.
    //   * `/healthz` — so the container HEALTHCHECK passes when `/` 404s under a
    //     prefix. Bare "ok", nothing that identifies the admin panel.
    let mut app = routed
        .nest("/sub", api::subscription::routes().with_state(state))
        .route(
            "/assets/{*path}",
            axum::routing::get(static_assets::serve_asset),
        )
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        // The CA's check of a domain, when it reaches the panel rather than the
        // port-80 listener an order opens: the panel on port 80 itself, or a
        // proxy there passing the path on. 404 unless an order is open.
        .merge(acme::challenge::routes())
        // gzip for whoever asks: a main panel reads this one's client and
        // inbound lists every 15 s when it is a node, and JSON shrinks about
        // tenfold. Images and gRPC are left alone by the layer's defaults.
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http());
    if cfg!(debug_assertions) {
        app = app.layer(CorsLayer::permissive());
    }
    app
}

/// Build a stripped-down router for the optional sub-only listener.
///
/// Exposes ONLY `/sub/{token}` (whose handler serves the landing page itself for
/// browser visits) plus `/assets/*` for the bundle that landing loads — no admin
/// `/api/*` and, crucially, NO SPA-shell fallback. A catch-all `serve_root` would
/// render the admin `index.html` for `/` and every client route, leaking the
/// login screen on a port meant to be published (behind a CDN/tunnel); here
/// anything outside `/sub` and `/assets` 404s. URL prefix is intentionally
/// ignored: the sub-port exists exactly to give the public endpoint a stable,
/// predictable address.
pub fn build_sub_router(state: AppState) -> axum::Router {
    let app = axum::Router::new()
        .nest("/sub", api::subscription::routes().with_state(state))
        .route(
            "/assets/{*path}",
            axum::routing::get(static_assets::serve_asset),
        )
        .layer(TraceLayer::new_for_http());
    if cfg!(debug_assertions) {
        app.layer(CorsLayer::permissive())
    } else {
        app
    }
}

/// Resolution order:
///   1. `JWT_SECRET` env var — honour explicit operator config. Bail
///      with a clear message if it's set but too short.
///   2. `<data>/jwt_secret` file — re-use across restarts so sessions
///      survive panel reboots. Already-issued JWTs stay valid.
///   3. Generate fresh 32 bytes (64 hex chars) via OS-RNG, write to
///      `<data>/jwt_secret`, log a one-time notice. On Unix the file
///      gets mode 0600.
///
/// The "zero-config first run" lets the binary Just Work after a
/// single download — same UX as Caddy/Gitea/n8n. Operators
/// who care can still pre-set `JWT_SECRET` env or pre-write the file
/// (e.g. for clustered/secrets-managed deployments).
///
/// To rotate the secret: delete the file and restart. All existing
/// session tokens are immediately invalidated (next API call → 401 →
/// frontend logs out gracefully).
fn resolve_or_generate_jwt_secret(data_dir: &std::path::Path) -> anyhow::Result<String> {
    const MIN_LEN: usize = 32;

    if let Ok(env_val) = std::env::var("JWT_SECRET") {
        if env_val.len() < MIN_LEN {
            anyhow::bail!(
                "JWT_SECRET env var is too short ({} chars, need {}+). \
                 Either set a longer value, or UNSET it to let the panel \
                 auto-generate one into {}/jwt_secret.",
                env_val.len(),
                MIN_LEN,
                data_dir.display()
            );
        }
        return Ok(env_val);
    }

    let secret_file = data_dir.join("jwt_secret");
    if secret_file.exists() {
        let s = std::fs::read_to_string(&secret_file)
            .map_err(|e| anyhow::anyhow!("read {}: {e}", secret_file.display()))?
            .trim()
            .to_owned();
        if s.len() >= MIN_LEN {
            return Ok(s);
        }
        tracing::warn!(
            "{} exists but is too short ({} chars) — regenerating",
            secret_file.display(),
            s.len()
        );
    }

    // Fresh generation. 32 bytes from OS-RNG → 64 hex chars (256 bits of
    // entropy, well above HS256's 128-bit security target).
    let hex = crate::xray::keygen::hex_lower(&crate::xray::keygen::os_random_bytes::<32>());

    if let Some(parent) = secret_file.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(&secret_file, &hex)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", secret_file.display()))?;
    // chmod 600 on Unix; Windows ACL is left at the default
    // (typically inherits from parent dir, which is fine for a
    // single-user self-hosted panel).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&secret_file, perms)
            .map_err(|e| anyhow::anyhow!("chmod {}: {e}", secret_file.display()))?;
    }

    tracing::warn!(
        "Generated fresh JWT_SECRET (saved to {}). \
         Sessions will persist across panel restarts. \
         Delete the file to rotate (invalidates all live tokens).",
        secret_file.display()
    );
    Ok(hex)
}

/// Push every `enabled=1` inbound from the panel DB into the running xray
/// via `HandlerService.AddInbound`. xray keeps handler state in memory, so
/// this must run after every xray (re)start; otherwise the panel and xray
/// would silently disagree about what's listening.
///
/// Failures on individual inbounds are logged but don't abort the loop —
/// one broken row (e.g. corrupt JSON in `protocol_config`) shouldn't stop
/// the other inbounds from coming up. The operator sees the error in
/// `/api/logs` and can fix or delete the bad row.
pub(crate) async fn reconcile_inbounds_with_xray(state: &AppState) -> anyhow::Result<()> {
    // Pushing handlers into a process that isn't there is not just useless, it's
    // slow in the worst way: a failed dial is never cached, so every RPC pays
    // the full 5s `connect_with_retry` budget — two per row. On a panel with a
    // dozen inbounds that's minutes, and callers hold `xray_apply` across this,
    // which would leave the operator's Start button queued behind it exactly
    // when xray is down. Skip; whatever brings xray up next re-runs the push.
    if !state.xray.status().await.running {
        tracing::info!("xray not running, skipping inbound reconcile until it starts");
        return Ok(());
    }
    // Same row shape and same decoder the API reads inbounds through — a new
    // layer column has one place to be added, not two, and the reconciler
    // cannot silently start skipping every row because it missed one.
    let rows = api::inbounds::load_enabled_inbound_rows(&state.db).await?;

    let total = rows.len();
    let mut pushed = 0usize;
    for r in rows {
        let tag = r.tag.clone();
        // A corrupt blob is a per-row skip with a warning: one bad row (an
        // aborted backfill, a crash mid-write) must not stall the rest.
        let inb = match api::inbounds::row_to_inbound(r) {
            Ok(inb) => inb,
            Err(e) => {
                tracing::warn!("inbound tag={tag} failed to decode, skipping: {e}");
                continue;
            }
        };
        // Skipped before the remove below, so a handler the running core does
        // have under this tag is left alone.
        if let Err(e) = state.xray.check_mask(&inb.finalmask).await {
            tracing::error!("inbound tag={tag} not started: {e}");
            continue;
        }
        // Pull enabled clients in a separate per-inbound query — keeps
        // the reconciliation join-free and lets a client-query failure
        // skip just one inbound instead of poisoning the whole reload.
        let clients = match crate::api::clients::load_enabled_clients(&state.db, &inb.id).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("inbound tag={tag} client query failed, skipping: {e}");
                continue;
            }
        };
        let handler = match xray::orchestrator::inbound_to_handler_config(&inb, &clients) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("inbound tag={tag} proto build failed, skipping: {e}");
                continue;
            }
        };
        // Idempotency: when the panel restarts but xray is already
        // running (we attached to it via `XrayController::attach_or_start`),
        // the previous panel session's inbounds are still in xray's
        // in-memory handler map. A naive AddInbound would 409 with
        // "existing tag found"; remove-first guarantees we converge
        // xray's state to the current DB regardless of what was there
        // before. The remove is best-effort — a fresh xray instance has
        // nothing to remove.
        let _ = state.xray_client.remove_inbound(&tag).await;
        match state.xray_client.add_inbound(handler).await {
            Ok(()) => pushed += 1,
            Err(e) => tracing::warn!("inbound tag={tag} AddInbound failed: {e}"),
        }
    }

    tracing::info!("xray reconciliation: pushed {pushed}/{total} enabled inbounds");
    Ok(())
}

/// Re-sync xray after a panel-initiated (re)start of the process.
///
/// A freshly (re)started xray has empty in-memory handlers, and the cached
/// gRPC channel still points at the now-dead previous process. Drop the
/// channel so the next call re-dials, then re-push every enabled inbound.
/// Without this, a version switch / restart from the UI leaves xray with no
/// proxy inbounds until the panel itself restarts — and `AddUser` (adding a
/// client) then fails with "handler not found". Best-effort: errors are
/// logged, not propagated, so the triggering request still succeeds.
pub(crate) async fn resync_xray_state(state: &AppState) {
    state.xray_client.invalidate().await;
    if let Err(e) = reconcile_inbounds_with_xray(state).await {
        tracing::error!("xray re-sync after restart failed: {e}");
    }
    // Custom outbounds live in the same in-memory HandlerService set — re-push
    // them after the inbounds so routing targets resolve post-restart.
    if let Err(e) = crate::api::outbounds::reconcile_outbounds_with_xray(state).await {
        tracing::error!("xray outbound re-sync after restart failed: {e}");
    }
}

/// Run a critical section on its own task, so a client that goes away cannot
/// cancel it half-done.
///
/// axum drops a handler's future the moment its connection closes. That is
/// right for ordinary requests and badly wrong for the xray apply sequence:
/// restarting the core cuts every tunnel it serves, and an operator who
/// reaches the panel THROUGH one of them has just severed the request that
/// ordered the restart. The handler is then dropped wherever it had got to —
/// in practice after the process came back but before `resync_xray_state`
/// re-pushed the inbounds. Those exist only in xray's memory (the bootstrap
/// config carries the api inbound and nothing else), so what is left running
/// is a core serving nobody, and an operator locked out of the panel they
/// would fix it from.
///
/// Spawning detaches the work from the request: awaiting the returned handle
/// can be cancelled, the task itself still runs to completion.
///
/// Deliberately a plain `fn` and not an `async fn` — the spawn has to happen
/// when the call is made, not when someone first polls it, or a caller dropped
/// before its first poll would never start the work at all.
pub(crate) fn uncancellable<F, T>(work: F) -> tokio::task::JoinHandle<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    tokio::spawn(work)
}

async fn bootstrap_admin(db: &DbPool) -> anyhow::Result<()> {
    let count = sqlx::query_scalar!("SELECT COUNT(*) FROM users")
        .fetch_one(db)
        .await?;
    if count == 0 {
        let id = uuid::Uuid::new_v4().to_string();
        // Treat an empty or whitespace-only `ADMIN_INITIAL_PASSWORD` the same
        // as unset — otherwise a misconfigured `.env` (`ADMIN_INITIAL_PASSWORD=`
        // or `ADMIN_INITIAL_PASSWORD="   "`) silently creates an admin with a
        // blank/whitespace password that argon2 happily hashes but no one can
        // type at the login form.
        let env_password = std::env::var("ADMIN_INITIAL_PASSWORD")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let password = env_password.as_deref().unwrap_or("admin");
        let hash = crate::auth::hash_password(password)?;
        sqlx::query!(
            "INSERT INTO users (id, username, password_hash, is_admin) VALUES (?, 'admin', ?, 1)",
            id,
            hash
        )
        .execute(db)
        .await?;
        if env_password.is_some() {
            tracing::warn!(
                "created admin user 'admin' with password from ADMIN_INITIAL_PASSWORD — change it via the panel"
            );
        } else {
            tracing::warn!(
                "created default admin user (username='admin', password='admin') — change it immediately via the panel"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// The guarantee `uncancellable` exists for. Dropping the caller is exactly
    /// what axum does to a handler whose client disappeared, and the restart
    /// sequence disappears its own client by design. Pinned against the helper
    /// rather than the handler because the real path needs a live xray.
    #[tokio::test]
    async fn uncancellable_work_outlives_a_dropped_caller() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let handle = super::uncancellable(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            flag.store(true, Ordering::SeqCst);
        });
        // Already spawned at this point, so dropping the handle abandons the
        // result — not the work.
        drop(handle);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            done.load(Ordering::SeqCst),
            "work must finish even though nothing awaited it"
        );
    }
}
