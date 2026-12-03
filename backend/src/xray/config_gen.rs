//! Bootstrap xray config.json generator.
//!
//! Produces the *static* config xray needs to come up with a working
//! `HandlerService` API listener. User-facing inbounds are NOT written
//! here — they are pushed into the running xray dynamically via
//! `HandlerService.AddInbound`. This file is therefore deliberately
//! tiny: only what xray refuses to start without.
//!
//! The validate-then-atomic-rename helper (`write_config_validated`)
//! is kept because boot still runs `xray run -test` on the bootstrap
//! config before handing it to the live process.

use crate::models::{DnsHost, DnsServer, RoutingRule};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tokio::{fs, io::AsyncWriteExt, process::Command};

/// Build the bootstrap xray config. Minimum needed for a working
/// `HandlerService` + `StatsService` gRPC, plus a default outbound:
///
///   * `log.loglevel=warning`: xray emits HTTP/2 client-side cancels
///     (`stream error: stream ID N; CANCEL`) at INFO, one line per
///     dropped stream — a chatty noise floor that buries any real
///     event. The diagnostics we actually care about (Reality
///     handshake failures, TLS errors, real outbound failures) are
///     all WARN/ERROR, so `warning` keeps the signal and drops the
///     noise. `AddInbound` results are surfaced through the gRPC
///     response, not the log stream, so they're unaffected.
///   * `api` + dokodemo-door inbound on 127.0.0.1:62789: the gRPC entry
///     point. `HandlerService` for runtime inbound/user CRUD,
///     `StatsService` for the per-user traffic + online counters
///     surfaced on the Clients page.
///   * `stats: {}` + `policy.levels.0.statsUser*`: xray collects per-
///     user uplink / downlink / online counters only when the policy
///     opt-in is set. Without these the `StatsService` RPCs return empty.
///   * a `direct` (freedom) outbound + a `blocked` (blackhole) outbound.
///     Every dynamically-added inbound forwards through `direct`; how it
///     resolves domains is operator-configurable (`freedom_strategy`, emitted
///     as `sockopt.domainStrategy`) so the egress can force IPv4/IPv6.
///     `blocked` is the sink for the block rules below.
///   * routing rules: the api-inbound pin (without it API calls fall through
///     to `direct` and bounce), then the operator's block / IPv4-force rules.
///     The routing block's `domainStrategy` (`routing_strategy`) decides
///     whether rules may match on the resolved destination IP.
///
/// All fields come from `panel_settings`, read by the caller (boot + xray
/// restart) — see `reload::write_bootstrap_config`.
pub struct BootstrapSettings {
    pub freedom_strategy: String,
    pub routing_strategy: String,
    pub block_bittorrent: bool,
    pub blocked_ips: Vec<String>,
    pub blocked_domains: Vec<String>,
    /// Routed to `direct` — the mirror of the blocked pair, same matcher
    /// syntax, opposite destination.
    pub direct_ips: Vec<String>,
    pub direct_domains: Vec<String>,
    pub ipv4_domains: Vec<String>,
    /// The core's own resolver. Empty servers AND empty hosts mean the config
    /// carries no `dns` section at all — see `dns_section`.
    pub dns: DnsSettings,
    /// Route the clients' DNS (port 53) to `dns-out`, so the resolver above
    /// answers them too — see `dns_clients_rule`.
    pub dns_serve_clients: bool,
    /// Whether any enabled custom outbound is a reverse bridge (VLESS with a
    /// reverse tag). Bridges need `direct` to carry explicit `finalRules` —
    /// see `PRIVATE_IP_RANGES` and the emit site in `build_bootstrap_config`.
    pub has_reverse_bridge: bool,
    /// Private ranges a client may reach through `direct` despite the core's
    /// built-in block — see `build_direct_outbound`. Empty means the core's
    /// default stands untouched, which is what every install ran on before
    /// this setting existed.
    pub freedom_allow_private: Vec<String>,
    /// How long the block rule below waits before it drops the connection, as
    /// xray's own range spelling. Empty leaves the core's 30~90 seconds alone.
    pub freedom_block_delay: String,
    /// Operator-defined rules, keyed by id; their order comes from `rule_order`.
    pub custom_rules: Vec<RoutingRule>,
    /// Full evaluation order: system tokens + custom rule ids, first-match-wins.
    pub rule_order: Vec<String>,
}

/// A rule the panel emits by itself, as opposed to one the operator wrote.
///
/// Declared as a type so it can cross into TypeScript: the routing editor keeps
/// a label and a target for every system row, and typing that table by this
/// union makes the compiler refuse a frontend that has not been taught about a
/// token added here. The list used to be two hand-written arrays, one per
/// language, each with a comment asking the next person to keep them in sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = "../../frontend/src/api/types/settings.ts")]
pub enum SystemToken {
    Api,
    Bittorrent,
    BlockedDomains,
    BlockedIps,
    Ipv4,
    DirectDomains,
    DirectIps,
}

impl SystemToken {
    /// In their natural default order — the order `ordered_rule_tokens` falls
    /// back to for a token the saved order does not mention.
    /// The direct pair sits AFTER `Ipv4` on purpose. Rules are first-match, so
    /// putting them earlier would take a domain that is in both the ipv4 list
    /// and a direct list away from the forced-IPv4 outbound — silently changing
    /// where existing installs send it. New tokens append; they never reorder
    /// what an upgrade inherits.
    pub const ALL: [Self; 7] = [
        Self::Api,
        Self::Bittorrent,
        Self::BlockedDomains,
        Self::BlockedIps,
        Self::Ipv4,
        Self::DirectDomains,
        Self::DirectIps,
    ];

    /// The wire spelling, which is what `rule_order` stores and what the
    /// `system_rule` matches read.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Bittorrent => "bittorrent",
            Self::BlockedDomains => "blocked_domains",
            Self::BlockedIps => "blocked_ips",
            Self::Ipv4 => "ipv4",
            Self::DirectDomains => "direct_domains",
            Self::DirectIps => "direct_ips",
        }
    }
}

/// The same tokens as strings, spelled out so the `.contains(&str)` call sites
/// stay cheap — but read out of [`SystemToken::ALL`], so the order and the
/// membership have one source and an added variant cannot quietly miss this
/// list (the length mismatch is asserted in the tests).
pub const SYSTEM_TOKENS: &[&str] = &[
    SystemToken::ALL[0].as_str(),
    SystemToken::ALL[1].as_str(),
    SystemToken::ALL[2].as_str(),
    SystemToken::ALL[3].as_str(),
    SystemToken::ALL[4].as_str(),
    SystemToken::ALL[5].as_str(),
    SystemToken::ALL[6].as_str(),
];

/// The xray rule JSON for a system token, or `None` when that token is inactive
/// for the current settings (so it contributes no rule).
fn system_rule(token: &str, s: &BootstrapSettings) -> Option<Value> {
    // Tags come from the shared constants so this stays in lockstep with its
    // proto twin (`router_rules::system_rule_proto`), which uses the same ones.
    match token {
        API_TAG => {
            Some(json!({ "type": "field", "inboundTag": [API_TAG], "outboundTag": API_TAG }))
        }
        "bittorrent" if s.block_bittorrent => {
            Some(json!({ "type": "field", "protocol": ["bittorrent"], "outboundTag": TAG_BLOCKED }))
        }
        "blocked_domains" if !s.blocked_domains.is_empty() => Some(
            json!({ "type": "field", "domain": s.blocked_domains, "outboundTag": TAG_BLOCKED }),
        ),
        "blocked_ips" if !s.blocked_ips.is_empty() => {
            Some(json!({ "type": "field", "ip": s.blocked_ips, "outboundTag": TAG_BLOCKED }))
        }
        "ipv4" if !s.ipv4_domains.is_empty() => Some(
            json!({ "type": "field", "domain": s.ipv4_domains, "outboundTag": TAG_DIRECT_IPV4 }),
        ),
        "direct_domains" if !s.direct_domains.is_empty() => {
            Some(json!({ "type": "field", "domain": s.direct_domains, "outboundTag": TAG_DIRECT }))
        }
        "direct_ips" if !s.direct_ips.is_empty() => {
            Some(json!({ "type": "field", "ip": s.direct_ips, "outboundTag": TAG_DIRECT }))
        }
        _ => None,
    }
}

/// Port 53 from any client to `dns-out`, which answers A/AAAA from the core's
/// resolver (the `dns` section, or the host's resolver without one) and
/// returns an empty answer for other record types. Emitted right after the api
/// pin, ahead of every operator rule: a rule sending a user through a relay
/// would otherwise carry that user's queries past the zone this exists for.
///
/// No loop through the resolver's own queries: those leave with the resolver's
/// tag as their inbound, and the `dns` outbound passes such a query straight on
/// instead of answering it (`IsOwnLink`, `proxy/dns/dns.go`).
fn dns_clients_rule() -> Value {
    json!({ "type": "field", "port": "53", "outboundTag": TAG_DNS_OUT })
}

/// Convert one custom rule into an xray routing-rule object. Empty matchers are
/// omitted; source/sourcePort/inboundTag/user map to xray's field names.
fn custom_rule(r: &RoutingRule) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), Value::String("field".into()));
    let arr = |v: &[String]| Value::Array(v.iter().map(|x| Value::String(x.clone())).collect());
    if !r.domain.is_empty() {
        m.insert("domain".into(), arr(&r.domain));
    }
    if !r.ip.is_empty() {
        m.insert("ip".into(), arr(&r.ip));
    }
    if !r.source_ip.is_empty() {
        m.insert("source".into(), arr(&r.source_ip));
    }
    if !r.port.trim().is_empty() {
        m.insert("port".into(), Value::String(r.port.trim().to_owned()));
    }
    if !r.source_port.trim().is_empty() {
        m.insert(
            "sourcePort".into(),
            Value::String(r.source_port.trim().to_owned()),
        );
    }
    if !r.network.is_empty() {
        m.insert("network".into(), arr(&r.network));
    }
    if !r.protocol.is_empty() {
        m.insert("protocol".into(), arr(&r.protocol));
    }
    if !r.inbound_tag.is_empty() {
        m.insert("inboundTag".into(), arr(&r.inbound_tag));
    }
    if !r.user.is_empty() {
        m.insert("user".into(), arr(&r.user));
    }
    if !r.local_os.is_empty() {
        m.insert("localOS".into(), arr(&r.local_os));
    }
    m.insert("outboundTag".into(), Value::String(r.outbound_tag.clone()));
    Value::Object(m)
}

/// Built-in outbound tags the bootstrap config emits. The routing-rule-target
/// validator (`api::settings`) and the custom-outbound-tag validator
/// (`api::outbounds`) both source from this list, so a rename here can't
/// silently desync them.
pub const TAG_DIRECT: &str = "direct";
pub const TAG_BLOCKED: &str = "blocked";
pub const TAG_DIRECT_IPV4: &str = "direct-ipv4";
/// The `dns` outbound: answers a DNS query that reaches it with the core's own
/// resolver. Always in the config, so switching client DNS on or off is a
/// routing change pushed live, never a restart. Not offered as a rule target.
pub const TAG_DNS_OUT: &str = "dns-out";
pub const BUILTIN_OUTBOUND_TAGS: &[&str] = &[TAG_DIRECT, TAG_BLOCKED, TAG_DIRECT_IPV4];

/// Tag of the internal gRPC control inbound (the dokodemo-door the panel talks
/// to xray through). Reserved: user inbounds are rejected from claiming it (see
/// `api::inbounds`), and the per-inbound traffic poller skips it so the panel's
/// own control-channel bytes never show up as user traffic.
pub const API_TAG: &str = "api";

/// Validate a tag that will enter xray's outbound-tag namespace — a custom
/// outbound's `tag`, or a client's `reverse_tag` (which becomes a routable
/// tunnel outbound once a bridge dials in). Rejects empty, reserved
/// (built-ins + `api`), and whitespace/control chars. Uniqueness / collision
/// with the OTHER tags in the namespace is the caller's job (it holds the set).
pub fn validate_routable_tag(tag: &str) -> Result<(), String> {
    let tag = tag.trim();
    if tag.is_empty() {
        return Err("tag must not be empty".to_owned());
    }
    if BUILTIN_OUTBOUND_TAGS.contains(&tag) || tag == API_TAG || tag == TAG_DNS_OUT {
        return Err(format!("tag '{tag}' is reserved"));
    }
    if tag.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "tag '{tag}' must not contain spaces or control characters"
        ));
    }
    Ok(())
}

/// Private / special-use ranges that xray's `freedom` blocks by default for
/// ordinary inbounds (`geodata::GetPrivateIPMatcher`, mirrored verbatim).
/// Supplying ANY `finalRules` makes them win over that built-in default for
/// every inbound (`freedom.go` `matchFinalRule` checks the handler's own rules
/// first), so once we emit rules we must re-state this protection ourselves or
/// the panel would open a hole into the server's own network.
const PRIVATE_IP_RANGES: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// A freedom outbound resolving domains by `strategy`.
///
/// Through `sockopt`, not freedom's own `settings.domainStrategy`: since
/// v26.9.9 freedom reads the strategy from `sockopt.domainStrategy` only. The
/// old key still loads, moved there with a deprecation warning on every start,
/// and is going away. `AsIs` is the default and needs no sockopt at all.
fn freedom_outbound(tag: &str, strategy: &str) -> Value {
    let mut out = json!({ "tag": tag, "protocol": "freedom" });
    let strategy = strategy.trim();
    if !strategy.is_empty() && !strategy.eq_ignore_ascii_case("AsIs") {
        out["streamSettings"] = json!({ "sockopt": { "domainStrategy": strategy } });
    }
    out
}

/// The `direct` (freedom) egress every inbound forwards through by default.
fn build_direct_outbound(s: &BootstrapSettings) -> Value {
    let mut direct = freedom_outbound(TAG_DIRECT, &s.freedom_strategy);
    let allow: Vec<&str> = s
        .freedom_allow_private
        .iter()
        .map(|e| e.trim())
        .filter(|e| !e.is_empty())
        .collect();
    if !s.has_reverse_bridge && allow.is_empty() {
        return direct;
    }
    let mut rules: Vec<Value> = Vec::new();
    if !allow.is_empty() {
        // First, so it wins over the block below (and over the core's own
        // default, which `matchFinalRule` only reaches once every rule here
        // has missed). `network` is deliberately absent: an omitted network
        // list builds as "every network" (`freedom.go`, `len(Networks) == 0`),
        // and these ranges are as reachable over UDP as over TCP.
        rules.push(json!({ "action": "allow", "ip": allow }));
    }
    if s.has_reverse_bridge {
        // xray blackholes EVERY connection arriving from a reverse tunnel by
        // default: the VLESS outbound stamps `Inbound{Name: "vless-reverse"}`,
        // and freedom's `getDefaultFinalRule` maps that one name to a block-all
        // rule, so a bridge can't become an open proxy into its own network.
        // Requests are swallowed and nothing is written back — indistinguishable
        // from a hung tunnel. Re-allow the traffic explicitly, keeping the
        // private-range block that ordinary inbounds get for free.
        //
        // Only the bridge needs the block spelled out. Without one, an
        // allow-list on its own is enough: unmatched destinations fall through
        // to the core's default rule, which already blocks private ranges for
        // every proxy inbound. Re-stating it here would ALSO apply it to
        // traffic that has no default rule — the core's own resolver, whose
        // session carries a tag but no inbound name — and would cut DNS to
        // every private address the operator did not list.
        let mut block = json!({ "action": "block", "ip": PRIVATE_IP_RANGES });
        // Only on the block rule: the two allow rules have nothing to delay,
        // and v26.11.9 refuses `delay` on a non-block rule outright. The key
        // was `blockDelay` before that release, which still accepts it with a
        // deprecation warning.
        let delay = s.freedom_block_delay.trim();
        if !delay.is_empty() {
            block["delay"] = Value::String(delay.to_owned());
        }
        rules.push(block);
        rules.push(json!({ "action": "allow", "network": "tcp,udp" }));
    }
    direct["settings"]["finalRules"] = Value::Array(rules);
    direct
}

/// Reconcile `rule_order` into the final first-match-wins evaluation order:
/// drop tokens that no longer exist, slot any active system tokens back into
/// the system group, then append newly-added custom ids. Shared by the JSON
/// bootstrap emitter and the proto hot-apply builder (`router_rules`) so both
/// produce an identical rule sequence.
pub fn ordered_rule_tokens(s: &BootstrapSettings) -> Vec<String> {
    let custom_ids: HashSet<&str> = s.custom_rules.iter().map(|r| r.id.as_str()).collect();
    let active_sys: Vec<&str> = SYSTEM_TOKENS
        .iter()
        .copied()
        .filter(|t| system_rule(t, s).is_some())
        .collect();
    let valid: HashSet<&str> = active_sys
        .iter()
        .copied()
        .chain(custom_ids.iter().copied())
        .collect();

    // Keep the first occurrence only: a duplicated token would emit the same
    // rule twice, and on the hot path two rules with the same `rule_tag` make
    // xray reject the whole set ("duplicate ruleTag").
    let mut seen: HashSet<&str> = HashSet::new();
    let mut order: Vec<String> = s
        .rule_order
        .iter()
        .filter(|t| valid.contains(t.as_str()) && seen.insert(t.as_str()))
        .cloned()
        .collect();
    // Insert missing active system tokens just after the last system token
    // already present (keeps new built-in blocks within the system group).
    let mut insert_at = 0;
    for (idx, tok) in order.iter().enumerate() {
        if SYSTEM_TOKENS.contains(&tok.as_str()) {
            insert_at = idx + 1;
        }
    }
    let missing_sys: Vec<&str> = active_sys
        .iter()
        .copied()
        .filter(|t| !order.iter().any(|o| o.as_str() == *t))
        .collect();
    for (offset, tok) in missing_sys.into_iter().enumerate() {
        order.insert(insert_at + offset, tok.to_owned());
    }
    // Append any custom rules not yet referenced (newly added).
    for r in &s.custom_rules {
        if !order.iter().any(|o| o == &r.id) {
            order.push(r.id.clone());
        }
    }
    // LAST, so it also catches a pin that the step above just re-inserted in the
    // middle of the system group. The api pin leads whatever the saved order
    // says: it routes the panel's own control inbound, and any rule above it can
    // capture that traffic and sever the channel needed to undo the mistake.
    if let Some(pos) = order.iter().position(|t| t == API_TAG)
        && pos != 0
    {
        let pin = order.remove(pos);
        order.insert(0, pin);
    }
    order
}

/// Whether the config needs the `direct-ipv4` freedom outbound: the IPv4-force
/// list is non-empty, or an enabled custom rule targets it. The hot-apply path
/// checks this too — that outbound only gets created here (at restart), so a
/// rule targeting it can't be pushed to a live process that lacks it.
pub fn needs_ipv4_outbound(s: &BootstrapSettings) -> bool {
    !s.ipv4_domains.is_empty()
        || s.custom_rules
            .iter()
            .any(|r| r.enabled && r.outbound_tag == TAG_DIRECT_IPV4)
}

pub fn build_bootstrap_config(s: &BootstrapSettings) -> Value {
    // `direct` + `blocked` are always present. `direct-ipv4` is added when the
    // config needs it — otherwise a rule's `outboundTag` would dangle.
    let needs_ipv4 = needs_ipv4_outbound(s);
    let mut outbounds = vec![
        build_direct_outbound(s),
        json!({ "tag": TAG_BLOCKED, "protocol": "blackhole" }),
        json!({ "tag": TAG_DNS_OUT, "protocol": "dns" }),
    ];
    if needs_ipv4 {
        outbounds.push(freedom_outbound(TAG_DIRECT_IPV4, "UseIPv4"));
    }

    // First-match-wins evaluation order (shared with the proto hot-apply path
    // in `router_rules`, so a live `AddRule` reproduces the bootstrap order).
    let custom_by_id: HashMap<&str, &RoutingRule> =
        s.custom_rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let order = ordered_rule_tokens(s);

    // Emit rules in that order; disabled custom rules are skipped. Unmatched
    // traffic falls through to the first outbound (`direct`).
    let mut rules: Vec<Value> = Vec::new();
    for tok in &order {
        if SYSTEM_TOKENS.contains(&tok.as_str()) {
            if let Some(v) = system_rule(tok, s) {
                rules.push(v);
            }
            if tok == API_TAG && s.dns_serve_clients {
                rules.push(dns_clients_rule());
            }
        } else if let Some(r) = custom_by_id.get(tok.as_str())
            && r.enabled
        {
            rules.push(custom_rule(r));
        }
    }

    let mut cfg = json!({
        "log": { "loglevel": "warning", "access": "" },
        // RoutingService lets the panel push routing-rule changes to the live
        // xray via AddRule (no restart). HandlerService = inbound/user/outbound
        // CRUD; StatsService = traffic counters.
        "api": { "tag": API_TAG, "services": ["HandlerService", "StatsService", "RoutingService"] },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true,
                    "statsUserOnline": true
                }
            },
            // Per-outbound / per-inbound traffic counters
            // (`{outbound,inbound}>>>{tag}>>>traffic>>>*`), surfaced on the
            // Outbounds / Inbounds pages so the operator sees how much flows
            // through each relay / built-in and each inbound. The inbound
            // counters give an accurate per-inbound split even when one client
            // (email) spans several inbounds — xray's per-user counters can't.
            "system": {
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true,
                "statsInboundUplink": true,
                "statsInboundDownlink": true
            }
        },
        "inbounds": [{
            "tag": API_TAG,
            "listen": "127.0.0.1",
            "port": 62789,
            "protocol": "dokodemo-door",
            "settings": { "address": "127.0.0.1" }
        }],
        "outbounds": outbounds,
        "routing": { "domainStrategy": s.routing_strategy, "rules": rules }
    });
    if let Some(dns) = dns_section(&s.dns) {
        cfg["dns"] = dns;
    }
    cfg
}

/// The core's resolver, as the panel stores it.
///
/// One struct rather than a dozen fields on `BootstrapSettings`: they are read
/// together, emitted together, and none of them means anything on its own.
// Six independent switches mirroring the core's own `dns` fields — a flat
// mirror of a config section, not a state machine dressed up as booleans.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct DnsSettings {
    pub servers: Vec<DnsServer>,
    pub hosts: Vec<DnsHost>,
    pub query_strategy: String,
    pub client_ip: String,
    pub tag: String,
    pub disable_cache: bool,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub parallel_query: bool,
    pub use_system_hosts: bool,
    pub serve_stale: bool,
    pub serve_expired_ttl: u32,
}

impl Default for DnsSettings {
    /// A default-constructed value means "nothing configured", which is the
    /// same thing as "switched off": the section is gated by having no servers
    /// and no static answers, so an empty one emits no `dns` key at all.
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            hosts: Vec::new(),
            query_strategy: String::new(),
            client_ip: String::new(),
            tag: String::new(),
            disable_cache: false,
            disable_fallback: false,
            disable_fallback_if_match: false,
            parallel_query: false,
            use_system_hosts: false,
            serve_stale: false,
            serve_expired_ttl: 0,
        }
    }
}

/// One name server. A plain address becomes a bare string — the object form is
/// only spelled out when a per-server field actually carries something, so a
/// simple setup produces the config a person would have written by hand.
fn dns_server_json(n: &DnsServer) -> Value {
    let mut o = serde_json::Map::new();
    if n.port != 0 {
        o.insert("port".into(), json!(n.port));
    }
    if !n.domains.is_empty() {
        o.insert("domains".into(), json!(n.domains));
    }
    if !n.expect_ips.is_empty() {
        o.insert("expectedIPs".into(), json!(n.expect_ips));
    }
    if !n.unexpected_ips.is_empty() {
        o.insert("unexpectedIPs".into(), json!(n.unexpected_ips));
    }
    if n.skip_fallback {
        o.insert("skipFallback".into(), json!(true));
    }
    if n.final_query {
        o.insert("finalQuery".into(), json!(true));
    }
    if n.timeout_ms != 0 {
        o.insert("timeoutMs".into(), json!(n.timeout_ms));
    }
    if !n.client_ip.is_empty() {
        o.insert("clientIp".into(), json!(n.client_ip));
    }
    if !n.query_strategy.is_empty() {
        o.insert("queryStrategy".into(), json!(n.query_strategy));
    }
    if o.is_empty() {
        return json!(n.address);
    }
    o.insert("address".into(), json!(n.address));
    Value::Object(o)
}

/// The `dns` block, or `None` when nothing was configured.
///
/// Absence is not the same as an empty section: with no `dns` at all xray falls
/// back to the host resolver, which is what every install ran on before this
/// setting existed, so an untouched panel keeps emitting the very same config.
fn dns_section(d: &DnsSettings) -> Option<Value> {
    if d.servers.is_empty() && d.hosts.is_empty() {
        return None;
    }
    let mut o = serde_json::Map::new();
    if !d.servers.is_empty() {
        o.insert(
            "servers".into(),
            Value::Array(d.servers.iter().map(dns_server_json).collect()),
        );
    }
    if !d.hosts.is_empty() {
        // xray takes one address as a string and several as an array; keep the
        // single case scalar so the file reads the way its docs do.
        let hosts: serde_json::Map<String, Value> = d
            .hosts
            .iter()
            .map(|h| {
                let v = match h.values.as_slice() {
                    [one] => json!(one),
                    many => json!(many),
                };
                (h.domain.clone(), v)
            })
            .collect();
        o.insert("hosts".into(), Value::Object(hosts));
    }
    o.insert("queryStrategy".into(), json!(d.query_strategy));
    o.insert("disableCache".into(), json!(d.disable_cache));
    // The rest are emitted only when set: every one of them is off in the core
    // by default, and a config full of `false` hides the two lines that matter.
    if !d.client_ip.is_empty() {
        o.insert("clientIp".into(), json!(d.client_ip));
    }
    if !d.tag.is_empty() {
        o.insert("tag".into(), json!(d.tag));
    }
    for (key, on) in [
        ("disableFallback", d.disable_fallback),
        ("disableFallbackIfMatch", d.disable_fallback_if_match),
        ("enableParallelQuery", d.parallel_query),
        ("useSystemHosts", d.use_system_hosts),
        ("serveStale", d.serve_stale),
    ] {
        if on {
            o.insert(key.into(), json!(true));
        }
    }
    if d.serve_expired_ttl != 0 {
        o.insert("serveExpiredTTL".into(), json!(d.serve_expired_ttl));
    }
    Some(Value::Object(o))
}

/// Write the pending config to its temp file. Split out so the caller cleans up
/// after any step without repeating the removal three times.
async fn write_tmp(tmp: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut f = fs::File::create(tmp)
        .await
        .with_context(|| format!("could not create {}", tmp.display()))?;
    f.write_all(bytes)
        .await
        .with_context(|| format!("could not write {}", tmp.display()))?;
    f.sync_all()
        .await
        .with_context(|| format!("could not flush {}", tmp.display()))?;
    Ok(())
}

/// Atomically write `value` to `path` after validating it via `xray run -test`.
/// If validation fails the tmp file is removed and the existing `path` is left
/// Name for the throwaway config handed to `xray run -test`.
///
/// The extension is load-bearing. xray v26.10.31 (upstream #7255) refuses to
/// read a config file whose extension is not one of `.jsonc .json .yml .yaml
/// .toml .pb .protobuf`, and it checks the NAME — passing `-format json` does
/// not excuse it. The obvious `config.json.tmp0` therefore made every
/// validation fail on that core, which meant xray never started at all. So the
/// sequence goes in the middle and `.json` stays on the end:
/// `config.json` + 7 -> `config.tmp7.json`.
///
/// `seq` keeps concurrent writers off each other's path; staying a sibling of
/// `path` keeps the publish a same-directory rename.
fn tmp_config_path(path: &Path, seq: u64) -> std::path::PathBuf {
    path.with_extension(format!("tmp{seq}.json"))
}

/// untouched, so the panel never overwrites a working config with a broken one.
pub async fn write_config_validated(
    binary: &Path,
    path: &Path,
    value: &Value,
) -> anyhow::Result<()> {
    // Unique per call: two writers sharing one temp path would interleave their
    // bytes, and each failure path removes the file — deleting the other's
    // in-flight write. The rename onto `path` is still the atomic publish.
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = tmp_config_path(path, seq);
    let bytes = serde_json::to_vec_pretty(value)?;
    // Clean up on ANY failure: a bare `?` here would leave a `config.tmpN.json`
    // sibling behind on every full disk or permission error, and nothing sweeps
    // them (the sequence number means each attempt leaks a fresh one). The
    // errors carry context because they reach the operator, where a naked
    // "Access is denied. (os error 5)" says nothing about what the panel was
    // doing.
    if let Err(e) = write_tmp(&tmp, &bytes).await {
        let _ = fs::remove_file(&tmp).await;
        return Err(e);
    }

    // -format json is belt and braces: the temp file already ends in `.json`
    // (see `tmp_config_path` — xray refuses to read anything else), and this
    // states the format outright for the cores that infer it. kill_on_drop
    // because this
    // future gets dropped when a client disconnects mid-save — without it the
    // validator outlives the request that asked for it.
    let output = Command::new(binary)
        .kill_on_drop(true)
        .arg("run")
        .arg("-test")
        .arg("-format")
        .arg("json")
        .arg("-config")
        .arg(&tmp)
        .output()
        .await;

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(&tmp).await;
            anyhow::bail!("failed to invoke xray for config validation: {e}");
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = fs::remove_file(&tmp).await;
        // xray prints the failure to stderr; some builds use stdout.
        let raw = if stderr.trim().is_empty() {
            &stdout
        } else {
            &stderr
        };
        // Full output to the log (the chain head names the failing stage, which
        // is worth having when debugging), condensed for the operator, who gets
        // this in a toast and needs the actionable tail to survive.
        tracing::warn!(
            "xray rejected config:
{}",
            raw.trim()
        );
        anyhow::bail!("xray rejected config: {}", condense_xray_error(raw));
    }

    if let Err(e) = fs::rename(&tmp, path).await {
        let _ = fs::remove_file(&tmp).await;
        return Err(anyhow::Error::new(e).context(format!(
            "could not replace {} with the new config",
            path.display()
        )));
    }
    tracing::info!("xray config validated and written: {}", path.display());
    Ok(())
}

/// Reduce `xray -test` output to the part that tells an operator what to fix.
///
/// The raw output leads with a version banner and a line naming our temp file,
/// then an error chain whose head is more of the same path. This is handed
/// straight to the UI, where the useful tail ("illegal domain rule: geosite:…")
/// would otherwise be pushed off the end by noise the operator can't act on.
fn condense_xray_error(raw: &str) -> String {
    let failure = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rfind(|l| l.starts_with("Failed to start:"))
        .unwrap_or_else(|| raw.trim());
    // Drop everything up to and including the config path xray echoes back.
    match failure.split_once("] > ") {
        Some((_, rest)) => rest.trim().to_string(),
        None => failure.to_string(),
    }
}

#[cfg(test)]
mod tests {
    /// `SYSTEM_TOKENS` reads its entries out of `SystemToken::ALL`, so their
    /// contents cannot disagree — but its length is written by hand, and a
    /// sixth variant would leave the last token off the end. That is what this
    /// asserts, along with every token actually earning its place.
    #[test]
    fn system_token_spellings_and_order_agree() {
        let from_enum: Vec<&str> = SystemToken::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            from_enum, SYSTEM_TOKENS,
            "SYSTEM_TOKENS vs SystemToken::ALL"
        );
        // And every one of them must actually produce a rule for some settings,
        // or the token is dead weight the UI would still offer to order.
        let mut s = base(vec![], vec![]);
        s.blocked_domains = vec!["geosite:category-ads-all".into()];
        s.ipv4_domains = vec!["geosite:netflix".into()];
        s.direct_ips = vec!["geoip:private".into()];
        s.direct_domains = vec!["geosite:category-gov-ru".into()];
        for token in SYSTEM_TOKENS {
            assert!(
                system_rule(token, &s).is_some(),
                "system token '{token}' emits no rule even when everything is on"
            );
        }
    }

    use super::*;

    /// Why every consumer of these errors formats with `{e:#}`.
    ///
    /// This pins the PROPERTY, not the consumers: `anyhow`'s plain `{e}` shows
    /// only the outermost context, so adding `.context()` here without switching
    /// the format specifier would REPLACE the OS cause instead of framing it —
    /// the operator would learn the panel couldn't write a file, but not why.
    /// A consumer that regresses to `{e}` won't fail this test; it will simply
    /// print the first line and drop the answer.
    #[tokio::test]
    async fn io_failures_keep_both_the_context_and_the_os_cause() {
        // A directory that does not exist: File::create fails with a real OS error.
        let missing = std::path::Path::new("no-such-dir-for-tests/config.json.tmp0");
        let err = write_tmp(missing, b"{}").await.unwrap_err();
        let framed = format!("{err:#}");
        assert!(framed.contains("could not create"), "{framed}");
        // The cause survives alongside it — that is what `{e:#}` buys.
        assert!(
            framed.len() > "could not create ".len() + missing.display().to_string().len(),
            "the OS cause was dropped: {framed}"
        );
        // And the bare form really does hide it, which is why consumers use {e:#}.
        assert!(!format!("{err}").contains("os error"), "{err}");
    }

    /// A live regression, not a hypothetical. xray v26.10.31 (upstream #7255)
    /// started refusing config files by extension, and it reads the NAME —
    /// `-format json` does not excuse it. The old `config.json.tmp0` made every
    /// validation fail on that core, so xray never started, the gRPC API never
    /// came up, and saving any inbound answered 500. The suffix has to stay
    /// inside the set the core accepts.
    #[test]
    fn the_validation_temp_file_keeps_an_extension_xray_will_read() {
        const ACCEPTED: [&str; 7] = ["jsonc", "json", "yml", "yaml", "toml", "pb", "protobuf"];
        let tmp = tmp_config_path(Path::new("data/xray/config.json"), 7);

        let ext = tmp
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            ACCEPTED.contains(&ext.as_str()),
            "xray would refuse {tmp:?}"
        );
        assert_eq!(
            tmp.file_name().and_then(std::ffi::OsStr::to_str),
            Some("config.tmp7.json")
        );
    }

    /// The publish is a rename onto the real path, which is only atomic while
    /// both live in one directory.
    #[test]
    fn the_validation_temp_file_stays_a_sibling() {
        let real = Path::new("data/xray/config.json");
        assert_eq!(tmp_config_path(real, 0).parent(), real.parent());
    }

    /// Two saves racing must not share a path: each failure path deletes the
    /// file, and a shared name would delete the other writer's work.
    #[test]
    fn each_validation_attempt_gets_its_own_temp_path() {
        let real = Path::new("data/xray/config.json");
        assert_ne!(tmp_config_path(real, 0), tmp_config_path(real, 1));
    }

    /// The api pin routes the panel's own control inbound. A saved order that
    /// puts a custom rule above it would let that rule capture the control
    /// traffic and cut the channel the operator needs to undo the mistake, so
    /// the emitter hoists the pin no matter what order was stored.
    #[test]
    fn api_pin_leads_even_when_the_saved_order_says_otherwise() {
        let mut s = BootstrapSettings {
            freedom_strategy: "AsIs".into(),
            routing_strategy: "AsIs".into(),
            block_bittorrent: true,
            blocked_ips: vec![],
            blocked_domains: vec![],
            direct_ips: Vec::new(),
            direct_domains: Vec::new(),
            dns: DnsSettings::default(),
            ipv4_domains: vec![],
            dns_serve_clients: false,
            has_reverse_bridge: false,
            freedom_allow_private: Vec::new(),
            freedom_block_delay: String::new(),
            custom_rules: vec![RoutingRule {
                id: "r1".into(),
                enabled: true,
                name: String::new(),
                domain: vec!["example.com".into()],
                ip: vec![],
                source_ip: vec![],
                port: String::new(),
                source_port: String::new(),
                network: vec![],
                protocol: vec![],
                inbound_tag: vec![],
                user: vec![],
                local_os: vec![],
                outbound_tag: TAG_DIRECT.into(),
            }],
            // Operator (or a hand-edited DB) dragged a custom rule above the pin.
            rule_order: vec!["r1".into(), "api".into(), "bittorrent".into()],
        };
        let order = ordered_rule_tokens(&s);
        assert_eq!(order.first().map(String::as_str), Some("api"), "{order:?}");
        // Everything else keeps the saved order.
        assert_eq!(order, vec!["api", "r1", "bittorrent"]);

        // And when the pin is missing from the saved order entirely: the
        // reconcile re-inserts it with the other system tokens, which lands it
        // mid-list — the hoist has to run after that, not before.
        s.rule_order = vec!["bittorrent".into(), "r1".into()];
        s.blocked_ips = vec!["10.0.0.0/8".into()];
        let order = ordered_rule_tokens(&s);
        // The whole sequence, not just the head: asserting only `first()` would
        // still pass if the reconcile inserted the other system tokens in the
        // wrong place.
        assert_eq!(order, vec!["api", "bittorrent", "blocked_ips", "r1"]);
    }

    /// The operator-facing half of a rejected config. The raw output leads with
    /// a banner and our temp-file path; the part that says which rule is broken
    /// is at the very end, so an untrimmed message buries it.
    #[test]
    fn xray_rejection_keeps_the_actionable_tail() {
        let raw = "Xray 26.7.11 (Xray, Penetrates Everything.) 50231ea
                   A unified platform for anti-censorship.
                   2026/07/18 19:31:32 [Info] infra/conf/serial: Reading config: &{Name:/tmp/config.json.tmp1}
                   Failed to start: main: failed to load config files: [/tmp/config.json.tmp1] > infra/conf:                    invalid field rule > common/geodata: illegal domain rule: geosite:nope > EOF";
        let condensed = condense_xray_error(raw);
        assert!(condensed.starts_with("infra/conf:"), "{condensed}");
        assert!(condensed.contains("geosite:nope"), "{condensed}");
        assert!(!condensed.contains("Penetrates Everything"), "{condensed}");
        assert!(!condensed.contains("tmp1"), "{condensed}");

        // Nothing recognisable: keep everything rather than lose the message.
        assert_eq!(condense_xray_error("  boom  "), "boom");
    }

    fn rule(id: &str, enabled: bool, target: &str) -> RoutingRule {
        RoutingRule {
            id: id.to_owned(),
            enabled,
            name: String::new(),
            domain: vec![],
            ip: vec![],
            source_ip: vec![],
            port: String::new(),
            source_port: String::new(),
            network: vec![],
            protocol: vec![],
            inbound_tag: vec![],
            user: vec![],
            local_os: vec![],
            outbound_tag: target.to_owned(),
        }
    }

    fn base(custom_rules: Vec<RoutingRule>, rule_order: Vec<&str>) -> BootstrapSettings {
        BootstrapSettings {
            freedom_strategy: "AsIs".into(),
            routing_strategy: "AsIs".into(),
            block_bittorrent: true,
            blocked_ips: vec!["10.0.0.0/8".into()],
            blocked_domains: vec![],
            direct_ips: Vec::new(),
            direct_domains: Vec::new(),
            dns_serve_clients: false,
            has_reverse_bridge: false,
            freedom_allow_private: Vec::new(),
            freedom_block_delay: String::new(),
            dns: DnsSettings::default(),
            ipv4_domains: vec![],
            custom_rules,
            rule_order: rule_order.into_iter().map(String::from).collect(),
        }
    }

    fn outbound_tags(cfg: &Value) -> Vec<String> {
        cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["outboundTag"].as_str().unwrap().to_owned())
            .collect()
    }

    fn outbound_set(cfg: &Value) -> Vec<String> {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn custom_rule_maps_fields_and_omits_empties() {
        let mut r = rule("r1", true, "blocked");
        r.name = "panel label".into(); // must NOT appear in xray output
        r.domain = vec!["full:example.com".into()];
        r.source_ip = vec!["geoip:private".into()];
        r.port = " 443 ".into(); // trimmed on emit
        let v = custom_rule(&r);
        assert_eq!(v["type"], "field");
        assert_eq!(v["domain"][0], "full:example.com");
        assert_eq!(v["source"][0], "geoip:private"); // source_ip -> source
        assert_eq!(v["port"], "443");
        assert_eq!(v["outboundTag"], "blocked");
        // Omitted: empty matchers + the panel-only name.
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("ip"));
        assert!(!obj.contains_key("sourcePort"));
        assert!(!obj.contains_key("network"));
        assert!(!obj.contains_key("name"));
    }

    #[test]
    fn empty_order_falls_back_to_defaults() {
        let cfg = build_bootstrap_config(&base(vec![rule("r1", true, "direct")], vec![]));
        // api -> bittorrent -> blocked_ips -> custom (default reconcile order).
        assert_eq!(
            outbound_tags(&cfg),
            vec!["api", "blocked", "blocked", "direct"]
        );
    }

    #[test]
    fn custom_order_interleaves_and_skips_disabled() {
        let mut r1 = rule("r1", true, "blocked");
        r1.domain = vec!["ads.example.com".into()];
        let mut r2 = rule("r2", true, "direct");
        r2.ip = vec!["8.8.8.8/32".into()];
        r2.network = vec!["tcp".into()];
        let mut r3 = rule("r3", true, "direct-ipv4");
        r3.domain = vec!["stream.example.com".into()];
        let r4 = rule("r4", false, "blocked"); // disabled -> skipped

        // r1 deliberately placed BEFORE the bittorrent/blocked-ip system rows.
        let s = base(
            vec![r1, r2, r3, r4],
            vec!["api", "r1", "bittorrent", "blocked_ips", "r2", "r3", "r4"],
        );
        let cfg = build_bootstrap_config(&s);
        assert_eq!(
            outbound_tags(&cfg),
            vec![
                "api",
                "blocked",
                "blocked",
                "blocked",
                "direct",
                "direct-ipv4"
            ]
        );
        // direct-ipv4 outbound is added because r3 targets it (ipv4_domains empty).
        assert!(outbound_set(&cfg).contains(&"direct-ipv4".to_owned()));
        // The disabled rule contributes nothing.
        assert_eq!(cfg["routing"]["rules"].as_array().unwrap().len(), 6);
    }

    /// Client DNS: port 53 goes to `dns-out` right behind the api pin, ahead of
    /// the operator's rules; off, no such rule. The outbound is there either
    /// way, so the switch never needs a restart.
    #[test]
    fn client_dns_rule_follows_the_api_pin() {
        let r1 = rule("r1", true, "blocked");
        let mut s = base(vec![r1], vec!["r1", "api", "bittorrent"]);
        let off = build_bootstrap_config(&s);
        assert!(outbound_set(&off).contains(&TAG_DNS_OUT.to_owned()));
        assert!(!outbound_tags(&off).contains(&TAG_DNS_OUT.to_owned()));

        s.dns_serve_clients = true;
        let on = build_bootstrap_config(&s);
        let rules = on["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], API_TAG);
        assert_eq!(
            rules[1],
            json!({ "type": "field", "port": "53", "outboundTag": TAG_DNS_OUT })
        );
        assert_eq!(
            rules.len(),
            off["routing"]["rules"].as_array().unwrap().len() + 1
        );
        assert_eq!(
            on["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == TAG_DNS_OUT),
            Some(&json!({ "tag": TAG_DNS_OUT, "protocol": "dns" }))
        );
    }

    #[test]
    fn dns_out_is_a_reserved_tag() {
        assert!(validate_routable_tag(TAG_DNS_OUT).is_err());
    }

    /// Without a bridge `direct` stays on xray's own defaults, which already
    /// block private ranges for ordinary inbounds. Emitting rules here would
    /// override that default for every inbound, so we must not.
    #[test]
    fn direct_has_no_final_rules_without_a_reverse_bridge() {
        let cfg = build_bootstrap_config(&base(vec![], vec![]));
        let direct = &cfg["outbounds"][0];
        assert_eq!(direct["tag"], "direct");
        assert!(direct["settings"]["finalRules"].is_null());
    }

    /// With a bridge, xray would blackhole everything coming out of the tunnel
    /// (freedom maps inbound name "vless-reverse" to a block-all rule), so
    /// `direct` must re-allow it — while restating the private-range block that
    /// supplying any `finalRules` would otherwise disable.
    #[test]
    fn reverse_bridge_makes_direct_allow_tunnelled_traffic() {
        let mut s = base(vec![], vec![]);
        s.has_reverse_bridge = true;
        let cfg = build_bootstrap_config(&s);
        let rules = cfg["outbounds"][0]["settings"]["finalRules"]
            .as_array()
            .expect("bridge present => finalRules emitted")
            .clone();
        assert_eq!(rules.len(), 2);
        // Private ranges stay blocked, and that rule must come first — the
        // allow below matches everything, so a later block would be dead.
        assert_eq!(rules[0]["action"], "block");
        let blocked = rules[0]["ip"].as_array().unwrap();
        for cidr in ["10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "fc00::/7"] {
            assert!(blocked.iter().any(|v| v == cidr), "{cidr} must be blocked");
        }
        assert_eq!(rules[1]["action"], "allow");
        assert_eq!(rules[1]["network"], "tcp,udp");
    }

    /// The delay rides on the block rule and nowhere else: the two allow rules
    /// have nothing to delay, and the core refuses `delay` on a rule that is
    /// not a block. Written as `delay`, the key v26.11.9 renamed it to.
    #[test]
    fn a_block_delay_lands_on_the_block_rule_only() {
        let mut s = base(vec![], vec![]);
        s.has_reverse_bridge = true;
        s.freedom_allow_private = vec!["192.168.1.10/32".into()];
        s.freedom_block_delay = "30-90".into();
        let cfg = build_bootstrap_config(&s);
        let rules = cfg["outbounds"][0]["settings"]["finalRules"]
            .as_array()
            .expect("finalRules emitted")
            .clone();
        for r in &rules {
            if r["action"] == "block" {
                assert_eq!(r["delay"], "30-90");
                assert!(r["blockDelay"].is_null(), "the deprecated key is gone");
            } else {
                assert!(r["delay"].is_null(), "allow rule carries a delay: {r}");
            }
        }
    }

    /// Unset means the key is absent, which is what leaves the core on its own
    /// 30~90 seconds. An emitted "0-0" would mean "block instantly" instead.
    #[test]
    fn no_block_delay_emits_no_key() {
        let mut s = base(vec![], vec![]);
        s.has_reverse_bridge = true;
        let cfg = build_bootstrap_config(&s);
        let block = cfg["outbounds"][0]["settings"]["finalRules"][0].clone();
        assert_eq!(block["action"], "block");
        assert!(block["delay"].is_null());
    }

    /// The allow-list reopens exactly what it names and nothing else. In
    /// particular it does NOT restate the private-range block: unmatched
    /// destinations fall through to the core's own default rule, which already
    /// blocks them for every proxy inbound. Restating it here would also hit
    /// traffic that has no default rule — the core's resolver, whose session
    /// carries a tag but no inbound name — and cut DNS to every private
    /// address outside the list.
    #[test]
    fn freedom_allow_private_reopens_only_listed_ranges() {
        let mut s = base(vec![], vec![]);
        s.freedom_allow_private = vec!["192.168.1.0/24".into(), " ".into(), "10.8.0.0/24".into()];
        let cfg = build_bootstrap_config(&s);
        let rules = cfg["outbounds"][0]["settings"]["finalRules"]
            .as_array()
            .expect("allow-list present => finalRules emitted")
            .clone();
        assert_eq!(rules.len(), 1, "no bridge => the allow rule stands alone");
        assert_eq!(rules[0]["action"], "allow");
        // Blank entries dropped; no `network` key, which builds as every
        // network rather than none.
        assert_eq!(rules[0]["ip"], json!(["192.168.1.0/24", "10.8.0.0/24"]));
        assert!(rules[0].get("network").is_none());
    }

    /// With both, the allow must come FIRST: the bridge's block covers every
    /// private range, so an allow placed after it would never be reached.
    #[test]
    fn freedom_allow_private_precedes_the_bridge_block() {
        let mut s = base(vec![], vec![]);
        s.has_reverse_bridge = true;
        s.freedom_allow_private = vec!["192.168.1.0/24".into()];
        let cfg = build_bootstrap_config(&s);
        let rules = cfg["outbounds"][0]["settings"]["finalRules"]
            .as_array()
            .expect("finalRules emitted")
            .clone();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["action"], "allow");
        assert_eq!(rules[0]["ip"], json!(["192.168.1.0/24"]));
        assert_eq!(rules[1]["action"], "block");
        assert_eq!(rules[2]["action"], "allow");
        assert_eq!(rules[2]["network"], "tcp,udp");
    }

    /// The strategy goes where v26.9.9+ freedom reads it. Its own
    /// `settings.domainStrategy` would be moved there anyway, with a
    /// deprecation warning in the log on every start.
    #[test]
    fn freedom_strategy_is_emitted_as_sockopt() {
        let mut s = base(vec![], vec![]);
        s.freedom_strategy = "ForceIP".into();
        s.ipv4_domains = vec!["geosite:netflix".into()];
        let cfg = build_bootstrap_config(&s);
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let by_tag = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        for (tag, strategy) in [(TAG_DIRECT, "ForceIP"), (TAG_DIRECT_IPV4, "UseIPv4")] {
            let o = by_tag(tag);
            assert_eq!(
                o["streamSettings"]["sockopt"]["domainStrategy"], strategy,
                "{tag}"
            );
            assert!(
                o["settings"]["domainStrategy"].is_null(),
                "{tag}: legacy key"
            );
        }
    }

    /// `AsIs` is xray's default: no sockopt for it, so a plain setup's
    /// `direct` stays the bare outbound it always was.
    #[test]
    fn freedom_as_is_emits_no_sockopt() {
        for strategy in ["AsIs", "asis", ""] {
            let mut s = base(vec![], vec![]);
            s.freedom_strategy = strategy.into();
            let cfg = build_bootstrap_config(&s);
            let direct = &cfg["outbounds"][0];
            assert_eq!(direct["tag"], TAG_DIRECT);
            assert!(direct.get("streamSettings").is_none(), "{strategy:?}");
            assert!(
                direct["settings"]["domainStrategy"].is_null(),
                "{strategy:?}"
            );
        }
    }

    /// A list of nothing but blanks is not a list: it must leave the core's
    /// default whole rather than emit an empty `finalRules` array, which
    /// would still count as "the handler has rules" for
    /// `shouldResolveDomainBeforeFinalRules`.
    #[test]
    fn freedom_allow_private_blank_only_emits_no_rules() {
        let mut s = base(vec![], vec![]);
        s.freedom_allow_private = vec![String::new(), "   ".into()];
        let cfg = build_bootstrap_config(&s);
        assert!(cfg["outbounds"][0]["settings"]["finalRules"].is_null());
    }

    #[test]
    fn unknown_and_stale_tokens_are_reconciled() {
        // Order references a deleted custom id ("gone") and omits an active
        // system token ("bittorrent"); generation must drop the stale one and
        // slot the missing system row back into the system block.
        let mut r1 = rule("r1", true, "blocked");
        r1.domain = vec!["x.example.com".into()];
        let s = base(vec![r1], vec!["api", "blocked_ips", "gone", "r1"]);
        let cfg = build_bootstrap_config(&s);
        // bittorrent re-inserted after the last system token present (blocked_ips).
        assert_eq!(
            outbound_tags(&cfg),
            vec!["api", "blocked", "blocked", "blocked"]
        );
    }

    #[test]
    fn routing_rule_serde_roundtrip() {
        let mut r = rule("abc", true, "blocked");
        r.domain = vec!["geosite:cn".into()];
        r.inbound_tag = vec!["inbound-1".into()];
        let json = serde_json::to_string(&r).unwrap();
        let back: RoutingRule = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, "abc");
        assert_eq!(back.outbound_tag, "blocked");
        assert_eq!(back.inbound_tag, vec!["inbound-1".to_owned()]);
        // A whole array parses too (the DB column shape).
        let arr: Vec<RoutingRule> = serde_json::from_str(&format!("[{json}]")).unwrap();
        assert_eq!(arr.len(), 1);
    }

    /// End-to-end: the generated config — with geo matchers and the full field
    /// set — must be accepted by the real xray binary. Gated on `XRAY_TEST_BIN`
    /// (path to xray) + `XRAY_TEST_ASSETS` (dir with geoip/geosite .dat), so it
    /// runs locally but self-skips in CI where xray isn't present.
    #[test]
    fn xray_accepts_generated_config() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else {
            eprintln!("skipping xray_accepts_generated_config: set XRAY_TEST_BIN to run");
            return;
        };

        let mut r1 = rule("r1", true, "blocked");
        r1.domain = vec!["geosite:telegram".into(), "full:example.com".into()];
        let mut r2 = rule("r2", true, "direct");
        r2.ip = vec!["geoip:ru".into(), "10.0.0.0/8".into()];
        r2.network = vec!["tcp".into(), "udp".into()];
        r2.protocol = vec!["http".into(), "tls".into()];
        let mut r3 = rule("r3", true, "direct-ipv4");
        r3.source_ip = vec!["geoip:private".into()];
        r3.port = "443,8080-8090".into();
        r3.user = vec!["user@example.com".into()];
        // Added in xray v26.9.8. An older core parses the key and ignores it,
        // so this assertion only bites on a core new enough to have it.
        r3.local_os = vec!["linux".into(), "windows".into()];

        let s = BootstrapSettings {
            // Not the default, so `direct` carries a sockopt next to its
            // finalRules, as on a server that forces the address family.
            freedom_strategy: "ForceIP".into(),
            routing_strategy: "IPIfNonMatch".into(),
            block_bittorrent: true,
            blocked_ips: vec!["geoip:cn".into(), "192.168.0.0/16".into()],
            blocked_domains: vec!["geosite:category-ads-all".into(), "ads.example.com".into()],
            direct_ips: Vec::new(),
            direct_domains: Vec::new(),
            dns: DnsSettings::default(),
            ipv4_domains: vec!["geosite:netflix".into()],
            // Both on, so the `direct` outbound emits the full finalRules set:
            // an allow for the listed private range, then the block rule that
            // carries `delay`, then the tunnelled-traffic allow.
            dns_serve_clients: false,
            has_reverse_bridge: true,
            freedom_allow_private: vec!["192.168.1.10/32".into()],
            freedom_block_delay: "30-90".into(),
            custom_rules: vec![r1, r2, r3, rule("r4", false, "blocked")],
            rule_order: vec![],
        };
        let cfg = build_bootstrap_config(&s);

        let path = std::env::temp_dir().join("rxui_routing_xraytest.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        let mut cmd = std::process::Command::new(bin);
        cmd.args(["run", "-test", "-format", "json", "-config"])
            .arg(&path);
        if let Ok(assets) = std::env::var("XRAY_TEST_ASSETS") {
            cmd.env("XRAY_LOCATION_ASSET", assets);
        }
        let out = cmd.output().expect("failed to run xray");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "xray rejected the generated config:\nSTDOUT: {stdout}\nSTDERR: {stderr}",
        );
        // Accepted is not enough: a key the core has moved on from still loads,
        // with a warning on every start, until the release that drops it.
        let log = format!("{stdout}{stderr}");
        assert!(
            !log.contains("deprecated") && !log.contains("migrated"),
            "the generated config uses a key the core has deprecated:\n{log}",
        );
    }

    /// No resolver chosen = no `dns` key at all. The distinction matters: an
    /// empty section would replace the host resolver with nothing, while an
    /// absent one is the config every install ran on before this setting.
    #[test]
    fn dns_section_absent_until_a_server_is_chosen() {
        let s = base(vec![], vec![]);
        let cfg = build_bootstrap_config(&s);
        assert!(
            cfg.get("dns").is_none(),
            "unset DNS must not emit a section"
        );
    }

    /// A server that carries nothing but an address is emitted as a bare
    /// string, so a simple setup produces the config a person would have
    /// written by hand. Order is the operator's: xray walks the list on a miss.
    #[test]
    fn dns_plain_servers_stay_strings_in_order() {
        let mut s = base(vec![], vec![]);
        s.dns.servers = vec![
            plain_server("https://dns.google/dns-query"),
            plain_server("1.1.1.1"),
            plain_server("localhost"),
        ];
        s.dns.query_strategy = "UseIPv4".into();
        s.dns.disable_cache = true;
        let cfg = build_bootstrap_config(&s);
        let dns = cfg.get("dns").expect("dns section");
        assert_eq!(
            dns["servers"].as_array().unwrap(),
            &vec![
                serde_json::json!("https://dns.google/dns-query"),
                serde_json::json!("1.1.1.1"),
                serde_json::json!("localhost"),
            ]
        );
        assert_eq!(dns["queryStrategy"], "UseIPv4");
        assert_eq!(dns["disableCache"], true);
    }

    /// The split-horizon case: one server answers a country's domains, the
    /// other answers the rest. Only the fields the operator filled in may
    /// appear — an object full of empty lists would be noise in the config and
    /// would change what the core does with `skipFallback`.
    #[test]
    fn dns_server_with_rules_becomes_an_object() {
        let mut s = base(vec![], vec![]);
        s.dns.servers = vec![
            DnsServer {
                address: "77.88.8.8".into(),
                port: 5353,
                domains: vec!["geosite:category-ru".into(), "domain:ru".into()],
                expect_ips: vec!["geoip:ru".into()],
                unexpected_ips: vec!["127.0.0.1".into()],
                skip_fallback: true,
                final_query: true,
                timeout_ms: 2000,
                client_ip: "5.255.255.242".into(),
                query_strategy: "UseIPv4".into(),
            },
            plain_server("1.1.1.1"),
        ];
        let cfg = build_bootstrap_config(&s);
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[1], serde_json::json!("1.1.1.1"));
        let first = &servers[0];
        assert_eq!(first["address"], "77.88.8.8");
        assert_eq!(first["port"], 5353);
        assert_eq!(first["domains"][1], "domain:ru");
        assert_eq!(first["expectedIPs"][0], "geoip:ru");
        assert_eq!(first["unexpectedIPs"][0], "127.0.0.1");
        assert_eq!(first["skipFallback"], true);
        assert_eq!(first["finalQuery"], true);
        assert_eq!(first["timeoutMs"], 2000);
        assert_eq!(first["clientIp"], "5.255.255.242");
        assert_eq!(first["queryStrategy"], "UseIPv4");
    }

    /// Emptying the resolver is what switches it off — there is no separate
    /// flag any more, and there never needed to be one: with no server and no
    /// static answer there is nothing for a `dns` section to say, so it is not
    /// written and the host resolver stays in charge.
    #[test]
    fn an_emptied_resolver_emits_no_section() {
        let mut s = base(vec![], vec![]);
        s.dns.servers = vec![plain_server("1.1.1.1")];
        s.dns.hosts = vec![DnsHost {
            domain: "router.lan".into(),
            values: vec!["192.168.1.1".into()],
        }];
        assert!(build_bootstrap_config(&s).get("dns").is_some());

        // Either half on its own is still a resolver worth emitting.
        s.dns.servers.clear();
        assert!(
            build_bootstrap_config(&s).get("dns").is_some(),
            "static answers alone are still a dns section"
        );
        s.dns.servers = vec![plain_server("1.1.1.1")];
        s.dns.hosts.clear();
        assert!(
            build_bootstrap_config(&s).get("dns").is_some(),
            "servers alone are still a dns section"
        );

        s.dns.servers.clear();
        assert!(
            build_bootstrap_config(&s).get("dns").is_none(),
            "an empty resolver must not reach the core"
        );
    }

    /// `hosts` takes one address as a string and several as an array; the panel
    /// follows that rather than always writing a list.
    #[test]
    fn dns_hosts_keep_the_cores_shape() {
        let mut s = base(vec![], vec![]);
        s.dns.hosts = vec![
            DnsHost {
                domain: "router.lan".into(),
                values: vec!["192.168.1.1".into()],
            },
            DnsHost {
                domain: "geosite:category-ads-all".into(),
                values: vec!["127.0.0.1".into(), "::1".into()],
            },
        ];
        let cfg = build_bootstrap_config(&s);
        let hosts = &cfg["dns"]["hosts"];
        assert_eq!(hosts["router.lan"], "192.168.1.1");
        assert_eq!(
            hosts["geosite:category-ads-all"],
            serde_json::json!(["127.0.0.1", "::1"])
        );
        // Hosts alone are enough to need a section: they answer before any
        // server, so an operator can use them with no resolver configured.
        assert!(cfg["dns"].get("servers").is_none());
    }

    /// Everything off must stay out of the file: the core defaults all of these
    /// to false, and a wall of `false` buries the two lines that matter.
    #[test]
    fn dns_switches_are_emitted_only_when_set() {
        let mut s = base(vec![], vec![]);
        s.dns.servers = vec![plain_server("1.1.1.1")];
        let quiet = build_bootstrap_config(&s);
        for key in [
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
            "useSystemHosts",
            "serveStale",
            "serveExpiredTTL",
            "clientIp",
            "tag",
        ] {
            assert!(
                quiet["dns"].get(key).is_none(),
                "{key} must not be emitted while unset"
            );
        }

        s.dns.disable_fallback = true;
        s.dns.disable_fallback_if_match = true;
        s.dns.parallel_query = true;
        s.dns.use_system_hosts = true;
        s.dns.serve_stale = true;
        s.dns.serve_expired_ttl = 600;
        s.dns.client_ip = "1.2.3.4".into();
        s.dns.tag = "dns-in".into();
        let loud = build_bootstrap_config(&s);
        assert_eq!(loud["dns"]["disableFallback"], true);
        assert_eq!(loud["dns"]["disableFallbackIfMatch"], true);
        assert_eq!(loud["dns"]["enableParallelQuery"], true);
        assert_eq!(loud["dns"]["useSystemHosts"], true);
        assert_eq!(loud["dns"]["serveStale"], true);
        assert_eq!(loud["dns"]["serveExpiredTTL"], 600);
        assert_eq!(loud["dns"]["clientIp"], "1.2.3.4");
        // The tag is what lets a routing rule name the resolver's own queries.
        assert_eq!(loud["dns"]["tag"], "dns-in");
    }

    /// A server with only an address, the way the simple field produces them.
    fn plain_server(address: &str) -> DnsServer {
        DnsServer {
            address: address.to_owned(),
            port: 0,
            domains: Vec::new(),
            expect_ips: Vec::new(),
            unexpected_ips: Vec::new(),
            skip_fallback: false,
            final_query: false,
            timeout_ms: 0,
            client_ip: String::new(),
            query_strategy: String::new(),
        }
    }
}
