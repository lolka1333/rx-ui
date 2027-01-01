<p align="center">
  <img src="rx-ui-banner-1280.png" alt="rx-ui — Xray-core admin panel" width="100%">
</p>

# rx-ui

Self-hosted admin panel for [Xray-core](https://github.com/XTLS/Xray-core).
VLESS + Reality/TLS + TCP/WebSocket/XHTTP, fully managed through Xray's
gRPC `HandlerService` (no config-file restarts).

## What this is

- **Backend** (`backend/`): Rust + axum + sqlx (SQLite) + tonic gRPC.
  Manages inbounds and clients, pushes changes into the running xray
  process at runtime, generates Reality keypairs, builds share-links.
- **Frontend** (`frontend/`): React + Antd v6. Operator-facing UI for
  inbound/client CRUD, dashboard with CPU/RAM/xray status, settings.
- **Xray binary**: bootstrapped on first run (downloaded via the
  "Xray updates" modal) or attached to an existing process.

For the system architecture — process model, request flow,
schema choices — see [ARCHITECTURE.md](ARCHITECTURE.md).

## Wire obfuscation (FinalMask)

Inbounds can wrap the post-handshake socket in an extra masking layer
(`streamSettings.finalmask`), configured per-inbound in the FinalMask tab
and shipped to clients automatically through the share-link `fm=` parameter:

- **Tsudoku** — UUID-keyed TCP/UDP payload obfuscation, on cores since
  v26.12.31. Older cores have **Sudoku** in its place; the two do not
  interoperate, and the panel offers whichever the installed core has.
- **Fragment** — client-side TCP `ClientHello` fragmentation (anti-SNI-DPI).
- **Noise** — an ordered list of UDP prefix items (for QUIC / Hysteria 2),
  each a literal hex prefix **or** a random-length range, with an optional
  per-item delay — masks well-known long-header byte patterns.
- **Salamander** — Hysteria 2's native UDP obfs.

Server and client settings are derived from the same source, so the values
stay symmetric and importing the share-link into v2rayN / Hiddify / sing-box
just works.

## Quick start

### Single-binary release (the easy way)

No Docker needed: grab the archive for your platform from
[Releases](https://github.com/lolka1333/rx-ui/releases/latest), unpack it
into a fresh folder, run it. That's it.

| Archive | Runs on |
|---|---|
| `rx-ui-linux-x86_64.tar.gz` | any x86_64 Linux (static build, no glibc version to match) |
| `rx-ui-linux-arm64.tar.gz` | any arm64 Linux (static build) |
| `rx-ui-windows-x86_64.zip` | Windows 10/11, Server 2016+ |

```bash
curl -LO https://github.com/lolka1333/rx-ui/releases/latest/download/rx-ui-linux-x86_64.tar.gz
tar xzf rx-ui-linux-x86_64.tar.gz && cd rx-ui-linux-x86_64
./rx-ui     # zero-config: nothing else to set up
```

On Windows, unzip and run `rx-ui.exe`. The panel listens on
`0.0.0.0:8080` — every interface. Behind a reverse proxy on the same host,
set `PANEL_HOST=127.0.0.1`.

On first start the binary auto-creates a `data/` directory in the
folder it runs from and bootstraps everything:

- `data/jwt_secret` — fresh 32-byte secret (so login sessions survive
  restarts). Delete the file to rotate.
- `data/panel.db` — SQLite database with all schema migrations applied.
- `data/xray/xray.exe` — latest stable xray-core, downloaded from GitHub
  releases. Geofiles included.
- Default admin user `admin` / `admin` — **change immediately** via the
  panel's settings.

Open `http://localhost:8080` in a browser, log in, you're running.

To keep it running on a Linux server, a systemd unit (the binary and its
`data/` in `/opt/rx-ui`):

```ini
# /etc/systemd/system/rx-ui.service
[Unit]
Description=rx-ui
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/rx-ui
ExecStart=/opt/rx-ui/rx-ui
# Shut down through the same path as Ctrl+C.
KillSignal=SIGINT
# `always`, not `on-failure`: the panel restarts itself (HTTPS, restored
# backups) by exiting cleanly and relying on this to start it again.
Restart=always
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload && systemctl enable --now rx-ui
```

### Docker (compose)

Build and run everything — frontend, backend, embedded SPA — in a container,
with no Rust/Node toolchain on the host:

```bash
docker compose up -d --build     # build image + start
docker compose logs -f           # follow logs
docker compose down              # stop (data volume kept)
```

Same zero-config bootstrap as the release binary (admin / admin, generated
JWT secret, xray-core fetched on first run). All state lives in the
`rx-ui-data` Docker volume.

`docker-compose.yml` uses **host networking** — the right mode for a VPN
panel, since the xray inbounds you create bind operator-chosen ports and host
mode makes them all reachable. It's Linux-only; on Docker Desktop
(macOS/Windows) switch to the commented bridge `ports:` fallback (panel UI
only). Optional tuning (port, log level, `JWT_SECRET`, initial admin password)
goes in `.env` — copy `.env.example` to `.env`.

### Dev workflow (running from source)

```bash
# Prerequisites:
#   - Rust 1.95+ (rustup auto-installs from rust-toolchain.toml)
#   - Node 22+ and pnpm 10+ (.nvmrc + package.json engines)
#   - protoc (vendored via protoc-bin-vendored crate; no system install needed)

# Backend (no .env needed — same auto-bootstrap as release):
cd backend
cargo run                  # starts on :8080

# Frontend (separate terminal):
cd frontend
pnpm install
pnpm run dev               # Vite on :5173, proxies /api → :8080
```

In dev mode you browse the frontend on **:5173** (with HMR); in
release mode the SPA is embedded in the binary and served from
**:8080** alongside the API. Same code, two delivery modes.

### Building a release binary

```bash
cd frontend && pnpm install && pnpm build     # produces frontend/dist/
cd ../backend && cargo build --release         # embeds dist/ into the binary

# Result: target/release/rx-ui.exe (~10 MB on Windows)
```

The backend listens on `0.0.0.0:8080` (override with `PANEL_HOST` /
`PANEL_PORT` env). On first start it creates `backend/data/panel.db`
and applies all migrations in `backend/migrations/`.

The xray binary lives in `backend/data/xray/` after the first
"Install xray" click in the panel; the backend then either spawns it
as a child or attaches to an existing process with the same exe path.

## Environment

All env vars are optional — the binary uses sensible defaults and
auto-generates secrets where needed. Set them only if you want to
override behaviour (e.g. systemd service with custom paths).

| Var | Default | Purpose |
|---|---|---|
| `JWT_SECRET` | auto-generated, persisted to `data/jwt_secret` | HS256 secret for session tokens. Set explicitly if you manage secrets externally (Vault, env injection from systemd, etc.) |
| `DATABASE_URL` | `sqlite://data/panel.db` | SQLite connection string |
| `PANEL_HOST` | `0.0.0.0` | Backend bind host (set to `127.0.0.1` behind a reverse proxy on the same host) |
| `PANEL_PORT` | `8080` | Backend bind port |
| `XRAY_BINARY` | `data/xray/xray.exe` (Win) or `data/xray/xray` (Unix) | xray executable path |
| `XRAY_CONFIG` | `data/xray/config.json` | xray's bootstrap config (auto-generated on first run) |
| `RUST_LOG` | `rx_ui=info,sqlx=warn` | tracing filter |

Optional `.env` file in the binary's CWD is auto-loaded via `dotenvy`.

## Project layout

```
rx-ui/
├── backend/                     # Rust workspace member (the binary)
│   ├── src/
│   │   ├── main.rs              # bootstrap + reconcile-on-startup
│   │   ├── db.rs                # SQLite pool + embedded-migration runner
│   │   ├── auth.rs              # JWT (HS256) keys + argon2 password hashing
│   │   ├── error.rs             # AppError + IntoResponse
│   │   ├── traffic.rs           # per-client traffic accounting
│   │   ├── host.rs              # host CPU / memory sampler (dashboard)
│   │   ├── logs.rs              # in-memory log ring buffer (GET /api/logs)
│   │   ├── static_assets.rs     # serve the embedded React SPA
│   │   ├── api/                 # axum routes: auth, inbounds, clients, dashboard, settings, subscription, xray, logs
│   │   ├── models/              # shared data types (Inbound, Client, ...) — ts-rs exported
│   │   ├── protocols/           # per-protocol config (vless, hysteria)
│   │   ├── transports/          # per-transport config (tcp, ws, xhttp, quic, hysteria, sockopt, finalmask)
│   │   ├── security/            # security layer (none / tls / reality)
│   │   └── xray/                # everything xray-related
│   │       ├── control.rs       # spawn / attach / stop the xray process
│   │       ├── grpc.rs          # gRPC HandlerService client wrapper
│   │       ├── orchestrator.rs  # reconcile panel state → xray (add/remove inbounds)
│   │       ├── config_gen.rs    # build the xray config.json
│   │       ├── reload.rs        # live-reload inbound/config changes
│   │       ├── share_link.rs    # build share-link / vless:// URLs
│   │       ├── keygen.rs        # Reality x25519 + short_id
│   │       ├── installer.rs     # download the xray binary from GitHub
│   │       └── proto.rs         # tonic-generated proto module tree
│   ├── migrations/              # sqlx migrations (numeric prefix = order)
│   ├── proto/                   # vendored xray-core .proto files
│   ├── data/                    # runtime: DB, xray binary + config (gitignored)
│   └── .sqlx/                   # sqlx offline query cache (committed to source)
├── frontend/                    # Vite + React + Antd
│   ├── src/
│   │   ├── App.tsx, Root.tsx    # app shell + providers
│   │   ├── pages/               # views: Dashboard, Inbounds, Clients, Settings, Login, SubscriptionLanding
│   │   ├── components/          # shared UI: Sidebar, LogsModal, XrayUpdatesModal, ServerInfoCard, QrCard, ...
│   │   ├── api/                 # axios client + auto-generated TS types
│   │   ├── stores/              # zustand: auth, theme, locale, nav
│   │   ├── i18n/                # ru.ts (source) + en.ts (mirror)
│   │   ├── theme/               # Antd theme tokens
│   │   └── lib/                 # shared helpers
│   └── package.json
├── Dockerfile, docker-compose.yml   # container build + run
├── .github/workflows/ci.yml     # CI: cargo fmt+clippy+test, pnpm typecheck+build
├── rust-toolchain.toml          # Rust 1.95 pin
├── .nvmrc                       # Node 22 pin
└── Cargo.toml                   # workspace root
```

## Development workflow

```bash
# Backend changes
cd backend
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo test                                  # unit tests covering pure logic
cargo sqlx prepare -- --bin rx-ui  # after editing any sqlx::query!()

# Frontend changes
cd frontend
pnpm run typecheck
pnpm run lint
pnpm run build                              # full Vite production build

# After Rust model changes: regenerate TS types
cd backend
cargo test export_bindings                  # ts-rs runs as #[test] fns
# Generated files land in frontend/src/api/types/ — commit them.
```

## Migrations

Every schema change = new file `backend/migrations/NNNN_short_description.sql`,
applied automatically on backend boot via `sqlx::migrate!()`. **Never edit
an already-applied migration** — the checksum tracking in `_sqlx_migrations`
will refuse to start. Add a corrective migration instead.

## Adding a new inbound field — the cost

A reasonable approximation: ~9-14 file edits per new column on the `inbounds`
table. The full chain is documented in [ARCHITECTURE.md § "Adding a field"](
ARCHITECTURE.md#adding-an-inbound-field). This is a known maintenance pain
point — see the same doc for the planned `config_json` blob refactor.

## License

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You may use,
modify, fork, and self-host this project — including commercially — as long as
it stays under the AGPL. The network clause is the important part for a panel:
if you run a modified version as a service for others, you must make its source
available to them. See [NOTICE](NOTICE) for copyright and attribution.
