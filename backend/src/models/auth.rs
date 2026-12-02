use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One name server for the core's resolver, mirroring xray's `NameServerConfig`.
///
/// Everything except `address` is optional and, when left at its default, is
/// omitted from the emitted config — a server carrying only an address is
/// written as a plain string, exactly as a hand-written config would have it.
///
/// The per-server fields are what make split-horizon DNS possible: `domains`
/// says which names this server answers (a country resolver for the country's
/// own domains, a foreign one for the rest), while `expect_ips` /
/// `unexpected_ips` filter the answer itself — the standard defence against a
/// resolver that lies about which country an address is in.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct DnsServer {
    /// IP, hostname, `localhost`, or a `scheme://` URL (`DoH` / `DoQ` / `DoT`).
    pub address: String,
    /// 0 = the transport's own default (53 for plain DNS).
    #[serde(default)]
    pub port: u32,
    /// Only these domains go to this server. Empty = it answers anything.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Answers are accepted only if an address matches. `*` keeps the server
    /// preferred without filtering.
    #[serde(default)]
    pub expect_ips: Vec<String>,
    /// Mirror image: an answer matching these is rejected.
    #[serde(default)]
    pub unexpected_ips: Vec<String>,
    /// Keep this server out of the fallback chain — it answers its own
    /// `domains` and nothing else.
    #[serde(default)]
    pub skip_fallback: bool,
    /// Its answer ends the query: no other server is consulted afterwards.
    #[serde(default)]
    pub final_query: bool,
    /// Per-query timeout in ms. 0 = the core's default.
    #[serde(default)]
    pub timeout_ms: u32,
    /// EDNS client subnet sent to THIS server only.
    #[serde(default)]
    pub client_ip: String,
    /// Overrides the section-wide `queryStrategy` for this server.
    #[serde(default)]
    pub query_strategy: String,
}

/// A static `hosts` entry: a name (or `domain:` / `geosite:` / `regexp:`
/// matcher) pinned to one or more addresses, answered before any server is
/// asked.
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct DnsHost {
    pub domain: String,
    pub values: Vec<String>,
}

/// One operator-defined routing rule. Stored (by id) in `xray_custom_rules`;
/// its position in the evaluation order is held separately in
/// `xray_rule_order`. All matchers are AND-ed; an empty matcher is omitted.
/// v1 target is a single `outbound_tag` (direct / blocked / direct-ipv4).
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct RoutingRule {
    pub id: String,
    pub enabled: bool,
    /// Panel-only label; not emitted to xray.
    pub name: String,
    pub domain: Vec<String>,
    pub ip: Vec<String>,
    pub source_ip: Vec<String>,
    pub port: String,
    pub source_port: String,
    pub network: Vec<String>,
    pub protocol: Vec<String>,
    pub inbound_tag: Vec<String>,
    pub user: Vec<String>,
    /// Matches the OS xray itself is running on (`runtime.GOOS`: "linux",
    /// "windows", "darwin", ...). One panel drives one core on one machine, so
    /// a rule keyed on this either always matches or never does — it earns its
    /// place only in a config shared between hosts, which is why it is offered
    /// among the advanced matchers rather than beside the everyday ones.
    #[serde(default)]
    pub local_os: Vec<String>,
    pub outbound_tag: String,
}

/// Runtime configuration the panel reads from DB at boot. Holds the
/// values an operator can change from the UI without editing the env
/// file: TCP port + URL prefix the panel binds to, plus subscription
/// knobs that shape what `/sub/{token}` returns to client apps. Panel
/// access fields are applied live (port via dual-listener swap, base
/// path via router rebuild); subscription fields are read on every
/// subscription request, so they take effect immediately.
// A flat settings DTO mirroring the panel_settings columns 1:1 — the bool
// fields are independent toggles, not a state machine, so the "refactor into
// enums" advice doesn't apply here.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct PanelSettings {
    /// Port number; clamped to [1, 65535] at write time.
    pub panel_port: i32,
    /// URL prefix the panel mounts under (e.g. `/secret-admin`).
    /// Stored with leading slash, no trailing slash; empty string
    /// means "mount at root" (the historical behaviour).
    pub panel_base_path: String,
    /// Global kill-switch for `/sub/{token}`. False → every subscription
    /// URL 404s (same response as an invalid token, so the surface is
    /// indistinguishable from "not configured"). Individual share-links
    /// generated from the panel UI keep working.
    pub sub_enabled: bool,
    /// Optional hostname to substitute for the auto-detected IPv4 / IPv6
    /// inside every share-link in the subscription bundle — i.e. the server
    /// address clients dial. Empty ≡ keep auto-detect (the panel's outbound
    /// IP). Distinct from `sub_link_host`, which is the host of the
    /// subscription URL itself.
    pub sub_host_override: String,
    /// Optional host for the subscription URL itself (the `/sub/{token}`
    /// link the operator shares), independent of `sub_host_override` (the
    /// server address baked into the configs). Empty ≡ the panel's own
    /// address (the origin the admin opens). Lets the shareable link point
    /// at the panel domain while the configs dial a separate tunnel / CDN.
    /// Either a bare host or a whole origin (`https://sub.example.com`), the
    /// latter fixing the link's scheme and port too — for a subscription
    /// published behind a proxy on 443 while the panel listens on HTTP.
    pub sub_link_host: String,
    /// Drop the port from the subscription link — for a panel published
    /// behind a reverse proxy on a standard port. Off ≡ the link as built.
    pub sub_link_hide_port: bool,
    /// Make the subscription link `https://` whatever the panel itself
    /// serves — for TLS terminated by a proxy in front. Off ≡ the scheme the
    /// link was built with.
    pub sub_link_force_https: bool,
    /// Hours emitted as `Profile-Update-Interval` so client apps refresh
    /// the subscription on their own. Default 12, range [1, 168].
    pub sub_update_interval_hours: i32,
    /// Operator-set service name shown in the public subscription
    /// landing page header. Empty string ≡ no override → the landing
    /// falls back to a neutral generic ("Подписка"). Validation
    /// strips control characters and caps at 60 chars.
    pub sub_brand_name: String,
    /// Operator-set URL of the main service (landing, support chat,
    /// telegram bot…) shown as a "Перейти на сервис" button in the
    /// subscription page header. Empty ≡ button hidden. Validated as
    /// `http(s)://...` only, no other schemes.
    pub sub_service_url: String,
    /// Optional dedicated TCP port for the public /sub/{token} endpoint.
    /// `0` ≡ disabled (only the main panel port serves subscriptions).
    /// Non-zero spins a second axum listener with the admin /api/*
    /// routes stripped — useful for putting the public endpoint behind
    /// a separate firewall rule / CDN without exposing the admin API.
    pub sub_port: i32,
    /// `domainStrategy` of the freedom (`direct`) outbound: `AsIs`,
    /// `UseIP*`, or `ForceIP*`. Lives in the bootstrap config, so a
    /// change only applies on the next xray restart.
    pub xray_freedom_strategy: String,
    /// `domainStrategy` of the routing block: `AsIs`, `IPIfNonMatch`,
    /// or `IPOnDemand`. Same restart-to-apply rule as above.
    pub xray_routing_strategy: String,
    /// Private ranges the freedom outbound may reach despite the core's
    /// built-in block on them. Empty (the default) leaves that block whole:
    /// a connected client cannot touch the server's own network. Same
    /// restart-to-apply rule as the two strategies above.
    pub xray_freedom_allow_private: Vec<String>,
    /// How long `direct` stalls before dropping a connection it is going to
    /// block, as xray writes a range: `"30-90"`, or a single `"45"`. An instant
    /// refusal tells a prober that something decided; a stall looks like an
    /// unreachable host. Empty ≡ the core's own 30~90 seconds. Restart to
    /// apply, like the strategies above.
    pub xray_freedom_block_delay: String,
    /// URL the "test outbound" button fetches from the server to confirm
    /// the egress reaches the internet. Stored only; not part of the xray
    /// config (a single freedom outbound needs no observatory).
    pub xray_test_url: String,
    /// Block the sniffed `bittorrent` protocol via a blackhole outbound
    /// (needs inbound sniffing enabled to detect it).
    pub xray_block_bittorrent: bool,
    /// Destinations blackholed. Each entry is a domain, IP/CIDR, or a
    /// `geoip:`/`geosite:`/`ext:` matcher xray understands. Stored as a JSON
    /// array in the DB; surfaced here as a list.
    pub xray_blocked_ips: Vec<String>,
    pub xray_blocked_domains: Vec<String>,
    /// Matchers routed to the `direct` outbound — the mirror of the blocked
    /// pair above. Same syntax, opposite destination: these bypass the proxy
    /// chain instead of being blackholed.
    pub xray_direct_ips: Vec<String>,
    pub xray_direct_domains: Vec<String>,
    /// Domains forced out over IPv4 (routed to a freedom `UseIPv4` outbound).
    pub xray_ipv4_domains: Vec<String>,
    /// Name servers for the core's own resolver, in query order. Empty (with no
    /// hosts either) = emit no `dns` section at all, which leaves xray on the
    /// host resolver.
    pub xray_dns_servers: Vec<DnsServer>,
    /// Static answers, consulted before any server.
    pub xray_dns_hosts: Vec<DnsHost>,
    /// `UseIP` / `UseIPv4` / `UseIPv6` / `UseSystem` — which address families
    /// the resolver may return.
    pub xray_dns_query_strategy: String,
    /// EDNS client subnet: the address upstreams should answer as if the query
    /// came from. On a relay abroad this is what stops a CDN from handing back
    /// its own region's edge.
    pub xray_dns_client_ip: String,
    /// Routing tag stamped on the resolver's own queries, so a rule can decide
    /// where they go. Empty = the core generates a random one, which no rule
    /// can name.
    pub xray_dns_tag: String,
    pub xray_dns_disable_cache: bool,
    /// Never consult another server when the chosen one fails.
    pub xray_dns_disable_fallback: bool,
    /// Softer: only skip the fallback when a server matched by `domains`.
    pub xray_dns_disable_fallback_if_match: bool,
    /// Ask every server at once and take the first answer.
    pub xray_dns_parallel_query: bool,
    /// Also read the operating system's hosts file.
    pub xray_dns_use_system_hosts: bool,
    /// Keep answering from an expired entry while refreshing it.
    pub xray_dns_serve_stale: bool,
    /// How long an expired entry may still be served, in seconds.
    pub xray_dns_serve_expired_ttl: u32,
    /// Answer the clients' DNS queries (port 53 through the tunnel) with the
    /// core's own resolver, so a zone configured above reaches them too.
    pub xray_dns_serve_clients: bool,
    /// Operator-defined ordered routing rules, applied after the built-in ones.
    pub xray_custom_rules: Vec<RoutingRule>,
    /// Full evaluation order as tokens (system keys + custom rule ids).
    pub xray_rule_order: Vec<String>,
    /// Whether the panel serves its own port over HTTPS using an
    /// operator-provided cert+key. TLS binds at process start, so a change
    /// applies on the next panel restart.
    pub panel_tls_enabled: bool,
    /// PEM certificate (chain) for the panel HTTPS listener. Public material,
    /// round-tripped to the UI so the operator can review and replace it.
    pub panel_tls_cert: String,
    /// Whether a private key is stored. The key itself is never returned to the
    /// client — the UI shows a "key configured" state and only transmits a key
    /// when the operator pastes a replacement.
    pub panel_tls_key_set: bool,
    /// Subscription TLS mode: `inherit` (serve /sub over the panel cert —
    /// default), `off` (plain HTTP, for a CDN/tunnel that terminates TLS
    /// upstream), or `custom` (a separate cert/key just for the /sub endpoint).
    pub sub_tls_mode: String,
    /// PEM certificate for the `custom` subscription TLS mode. Public material,
    /// round-tripped to the UI; empty unless a custom cert was set.
    pub sub_cert_pem: String,
    /// Whether a separate subscription private key is stored (mode `custom`).
    /// Like the panel key, the key itself is never returned — only whether one
    /// is set.
    pub sub_key_set: bool,
}

/// Body for `PUT /api/settings/panel`. Same shape as the read view —
/// kept as a separate type because future writable settings (CORS
/// allowlist, log level, etc.) may carry different validation than
/// the read response.
#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
// Same story as `PanelSettings` above: independent toggles mirroring columns,
// not a state machine hiding in booleans.
#[allow(clippy::struct_excessive_bools)]
pub struct PanelSettingsUpdate {
    pub panel_port: i32,
    pub panel_base_path: String,
    pub sub_enabled: bool,
    pub sub_host_override: String,
    #[serde(default)]
    pub sub_link_host: String,
    #[serde(default)]
    pub sub_link_hide_port: bool,
    #[serde(default)]
    pub sub_link_force_https: bool,
    pub sub_update_interval_hours: i32,
    pub sub_brand_name: String,
    pub sub_service_url: String,
    pub sub_port: i32,
    pub xray_freedom_strategy: String,
    pub xray_routing_strategy: String,
    #[serde(default)]
    pub xray_freedom_allow_private: Vec<String>,
    #[serde(default)]
    pub xray_freedom_block_delay: String,
    pub xray_test_url: String,
    pub xray_block_bittorrent: bool,
    pub xray_blocked_ips: Vec<String>,
    pub xray_blocked_domains: Vec<String>,
    #[serde(default)]
    pub xray_direct_ips: Vec<String>,
    #[serde(default)]
    pub xray_direct_domains: Vec<String>,
    pub xray_ipv4_domains: Vec<String>,
    #[serde(default)]
    pub xray_dns_servers: Vec<DnsServer>,
    #[serde(default)]
    pub xray_dns_hosts: Vec<DnsHost>,
    #[serde(default)]
    pub xray_dns_query_strategy: String,
    #[serde(default)]
    pub xray_dns_client_ip: String,
    #[serde(default)]
    pub xray_dns_tag: String,
    #[serde(default)]
    pub xray_dns_disable_cache: bool,
    #[serde(default)]
    pub xray_dns_disable_fallback: bool,
    #[serde(default)]
    pub xray_dns_disable_fallback_if_match: bool,
    #[serde(default)]
    pub xray_dns_parallel_query: bool,
    #[serde(default)]
    pub xray_dns_use_system_hosts: bool,
    #[serde(default)]
    pub xray_dns_serve_stale: bool,
    #[serde(default)]
    pub xray_dns_serve_expired_ttl: u32,
    #[serde(default)]
    pub xray_dns_serve_clients: bool,
    #[serde(default)]
    pub xray_custom_rules: Vec<RoutingRule>,
    #[serde(default)]
    pub xray_rule_order: Vec<String>,
    #[serde(default)]
    pub panel_tls_enabled: bool,
    #[serde(default)]
    pub panel_tls_cert: String,
    /// New private key (PEM). Empty string ≡ keep the stored key — so saving any
    /// other settings section doesn't wipe it and the key need only be pasted
    /// once. A non-empty value replaces the stored key.
    #[serde(default)]
    pub panel_tls_key: String,
    /// Subscription TLS mode: `inherit` | `off` | `custom`. Empty ≡ `inherit`.
    #[serde(default)]
    pub sub_tls_mode: String,
    #[serde(default)]
    pub sub_cert_pem: String,
    /// New subscription private key (PEM). Empty ≡ keep the stored one (same
    /// convention as `panel_tls_key`).
    #[serde(default)]
    pub sub_key_pem: String,
}

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct LoginResponse {
    pub token: String,
    pub user: UserView,
}

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct UserView {
    pub id: String,
    pub username: String,
    pub is_admin: bool,
}

/// Body for `POST /api/auth/credentials`.
///
/// `current_password` is always required — proves the caller actually
/// knows the existing password, not just that they hold a still-valid
/// session token (a token can outlive the admin's awareness of it).
/// `new_username` / `new_password` are individually optional so the
/// operator can change either one without re-typing the other; an
/// empty / whitespace-only string is treated the same as "not set".
/// The handler rejects bodies where neither new field carries a value.
#[derive(Debug, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub struct ChangeCredentialsRequest {
    pub current_password: String,
    pub new_username: Option<String>,
    pub new_password: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub username: String,
    pub is_admin: bool,
    /// Snapshot of `users.token_version` at the time the token was issued.
    /// Every authenticated request re-fetches this column from the DB and
    /// rejects the token if it doesn't match — that's how "logout everywhere"
    /// / "rotate after password change" will be implemented without an
    /// in-memory blocklist.
    pub tv: i64,
    // u64 (not usize) so the type is stable across 32/64-bit targets and the
    // sign-checked conversion in `create_token` errors loudly instead of
    // silently producing a 0-valued (= already-expired or eternal) token.
    pub exp: u64,
    pub iat: u64,
    /// The caller is a panel managing this one, with its node key — never part
    /// of a token. A write it makes is about this panel only: it must not
    /// spread on to the nodes this panel manages in turn.
    #[serde(skip)]
    pub via_node_key: bool,
}
