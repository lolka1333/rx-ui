//! Composes protocol + transport + security + sniffing into xray's
//! `InboundHandlerConfig` proto. Single entry point the API and the
//! reconciliation loop both go through when they need an `AddInbound`
//! payload.
//!
//! The orchestrator knows nothing about specific protocols/transports/
//! security layers — it just dispatches via the trait objects exposed
//! by `ProtocolConfig::as_protocol()` & friends. Adding a new variant
//! anywhere in the protocol/transport/security trees doesn't require
//! changes here.

use crate::models::{
    Client, CustomOutbound, Inbound, OutboundMux, OutboundProtocolConfig, Sniffing,
};
use crate::protocols::vless::vless_client_encryption_fields;
use crate::transports::TransportConfig;
use crate::transports::udphop::UdpHop;
use crate::xray::proto::xray::app::proxyman::{
    MultiplexingConfig, ReceiverConfig, SenderConfig, SniffingConfig,
};
use crate::xray::proto::xray::common::geodata::{
    Cidr, CidrRule, Domain, DomainRule, GeoIpRule, GeoSiteRule, IpRule, domain::Type as DomainType,
    domain_rule, ip_rule,
};
use crate::xray::proto::xray::common::net::{IpOrDomain, PortList, PortRange, ip_or_domain};
use crate::xray::proto::xray::common::protocol::{ServerEndpoint, User};
use crate::xray::proto::xray::common::serial::TypedMessage;
use crate::xray::proto::xray::core::{InboundHandlerConfig, OutboundHandlerConfig};
use crate::xray::proto::xray::proxy::hysteria::ClientConfig as HysteriaClientConfig;
use crate::xray::proto::xray::proxy::masque::ClientConfig as MasqueClientConfig;
use crate::xray::proto::xray::proxy::vless::outbound::Config as VlessOutboundConfig;
use crate::xray::proto::xray::proxy::vless::{
    Account as VlessAccount, Multiplex as VlessMultiplex, Reverse as VlessReverse,
};
use crate::xray::proto::xray::proxy::wireguard::{
    DeviceConfig as WireguardDeviceConfig, PeerConfig as WireguardPeerConfig,
};
use crate::xray::proto::xray::transport::internet::{SocketConfig, StreamConfig};

const TYPE_RECEIVER_CONFIG: &str = "xray.app.proxyman.ReceiverConfig";
const TYPE_SENDER_CONFIG: &str = "xray.app.proxyman.SenderConfig";
const TYPE_VLESS_OUTBOUND: &str = "xray.proxy.vless.outbound.Config";
const TYPE_VLESS_ACCOUNT: &str = "xray.proxy.vless.Account";
const TYPE_HYSTERIA_OUTBOUND: &str = "xray.proxy.hysteria.ClientConfig";
const TYPE_WIREGUARD_OUTBOUND: &str = "xray.proxy.wireguard.DeviceConfig";
const TYPE_MASQUE_OUTBOUND: &str = "xray.proxy.masque.ClientConfig";
/// What `infra/conf` fills in when a peer names no `allowedIPs`. The JSON path
/// gets that default for free; building the proto here means saying it, and a
/// peer that allows nothing carries no traffic at all.
const WIREGUARD_ALLOW_ALL: [&str; 2] = ["0.0.0.0/0", "::0/0"];

/// Map the operator's `domainStrategy` spelling onto the proto enum, accepting
/// exactly the strings xray's own JSON config does (`infra/conf/wireguard.go`)
/// so a value copied out of an xray config keeps working here. Empty ≡ the
/// core's default: resolve a peer's domain to any A or AAAA.
fn wireguard_domain_strategy(value: &str) -> anyhow::Result<i32> {
    use crate::xray::proto::xray::proxy::wireguard::device_config::DomainStrategy;
    Ok(match value.trim().to_ascii_lowercase().as_str() {
        "" | "forceip" => DomainStrategy::ForceIp,
        "forceipv4" => DomainStrategy::ForceIp4,
        "forceipv6" => DomainStrategy::ForceIp6,
        "forceipv4v6" => DomainStrategy::ForceIp46,
        "forceipv6v4" => DomainStrategy::ForceIp64,
        other => anyhow::bail!("unsupported wireguard domain strategy: {other}"),
    } as i32)
}

/// Build the `InboundHandlerConfig` proto from an `Inbound` + its
/// enabled-only client list. Caller filters out disabled clients —
/// disabled rows stay in the panel DB but are absent from xray's
/// in-memory state, so disabling is effectively a soft-delete from
/// the wire perspective.
pub fn inbound_to_handler_config(
    inb: &Inbound,
    clients: &[Client],
) -> anyhow::Result<InboundHandlerConfig> {
    let protocol = inb.protocol.as_protocol();
    let transport = inb.transport.as_transport();
    let security = inb.security.as_security();

    // Per-user proto built once per client, then ownership-moved into
    // the protocol-specific proxy_settings message.
    let users = clients
        .iter()
        .filter(|c| c.enabled)
        .map(|c| protocol.build_user(c))
        .collect::<anyhow::Result<Vec<_>>>()?;

    // Server-side socket masks. `client_side = false` drops Fragment (it is
    // client-only — see `FinalMask::masks`); Sudoku/Noise fill their slots.
    let (tcpmasks, udpmasks) = inb.finalmask.masks(false);

    // Stream settings = transport + security composed.
    let stream_settings = StreamConfig {
        protocol_name: transport.xray_protocol_name().to_owned(),
        transport_settings: inb.transport.build_xray_transport_settings()?,
        security_type: security.xray_type_url().to_owned(),
        security_settings: security
            .build_settings()?
            .map_or_else(Vec::new, |msg| vec![msg]),
        // QUIC-based transports (Hysteria 2) populate this; others
        // return None from the trait default and leave it unset.
        quic_params: transport.quic_params_proto(),
        tcpmasks,
        udpmasks,
        // Socket options (trustedXForwardedFor / keepalive / mptcp).
        // `None` for an untouched inbound → no sockopt block, identical
        // wire output to before this field existed.
        socket_settings: inb.sockopt.to_proto(),
        ..StreamConfig::default()
    };

    let receiver = ReceiverConfig {
        port_list: Some(PortList {
            range: vec![PortRange {
                from: u32::from(inb.port),
                to: u32::from(inb.port),
            }],
        }),
        listen: Some(parse_listen_address(&inb.listen)),
        stream_settings: Some(stream_settings),
        receive_original_destination: false,
        sniffing_settings: Some(SniffingConfig {
            enabled: inb.sniffing.enabled,
            destination_override: inb.sniffing.dest_override.clone(),
            domains_excluded: build_domain_rules(&inb.sniffing.domains_excluded, false)?,
            ips_excluded: build_ip_rules(&inb.sniffing.ips_excluded, false)?,
            metadata_only: inb.sniffing.metadata_only,
            route_only: inb.sniffing.route_only,
        }),
    };

    let proxy = protocol.build_proxy_settings(users)?;
    let receiver_msg = TypedMessage {
        r#type: TYPE_RECEIVER_CONFIG.to_owned(),
        value: prost::Message::encode_to_vec(&receiver),
    };

    Ok(InboundHandlerConfig {
        tag: inb.tag.clone(),
        receiver_settings: Some(receiver_msg),
        proxy_settings: Some(proxy),
    })
}

/// The protocol half of an outbound handler: everything that differs between
/// a VLESS relay, a Hysteria endpoint and a `WireGuard` or MASQUE tunnel. Split out of
/// `outbound_to_handler_config` so that function stays about the sender and
/// the stream, which is the part every protocol shares.
fn outbound_proxy_settings(
    protocol: &OutboundProtocolConfig,
    mux: &OutboundMux,
) -> anyhow::Result<TypedMessage> {
    Ok(match protocol {
        OutboundProtocolConfig::Vless(v) => {
            // Mirror the upstream server's application-layer cipher. For native
            // (mlkem768x25519plus) this sets encryption(=key)/xor_mode/seconds/
            // padding exactly as the inbound's `build_user` does — a verbatim
            // string copy would make xray reject the key ("invalid seed length").
            let (encryption, xor_mode, seconds, padding) = vless_client_encryption_fields(
                v.encryption_mode,
                v.encryption_xor_mode,
                v.encryption_client_key.as_deref(),
                v.encryption_padding.as_deref(),
            );
            // VLESS Reverse Proxy: a non-empty tag makes this outbound a bridge
            // (dials the portal with the reverse command, offers the tunnel).
            let reverse = (!v.reverse_tag.trim().is_empty()).then(|| VlessReverse {
                tag: v.reverse_tag.trim().to_owned(),
                sniffing: None,
            });
            let account = VlessAccount {
                id: v.id.clone(),
                flow: v.flow.clone(),
                encryption,
                xor_mode,
                seconds,
                padding,
                reverse,
                ..VlessAccount::default()
            };
            let user = User {
                level: 0,
                email: String::new(),
                account: Some(TypedMessage {
                    r#type: TYPE_VLESS_ACCOUNT.to_owned(),
                    value: prost::Message::encode_to_vec(&account),
                }),
            };
            let endpoint = ServerEndpoint {
                address: Some(parse_listen_address(&v.address)),
                port: u32::from(v.port),
                user: Some(user),
            };
            let cfg = VlessOutboundConfig {
                vnext: Some(endpoint),
                multiplex: vless_multiplex(mux),
            };
            TypedMessage {
                r#type: TYPE_VLESS_OUTBOUND.to_owned(),
                value: prost::Message::encode_to_vec(&cfg),
            }
        }
        OutboundProtocolConfig::Hysteria(h) => {
            // `protocol: "hysteria"` carries only the endpoint — the server
            // address/port. The password (`auth`) lives on the paired
            // hysteria TRANSPORT (xray's dialer reads it as RequestHeaderAuth),
            // and client TLS on the security block, both built generically above.
            let cfg = HysteriaClientConfig {
                server: Some(ServerEndpoint {
                    address: Some(parse_listen_address(&h.address)),
                    port: u32::from(h.port),
                    user: None,
                }),
            };
            TypedMessage {
                r#type: TYPE_HYSTERIA_OUTBOUND.to_owned(),
                value: prost::Message::encode_to_vec(&cfg),
            }
        }
        OutboundProtocolConfig::Wireguard(w) => {
            // Keys travel as hex in the proto — the core writes `secret_key`
            // straight into wireguard-go's UAPI. See `parse_wireguard_key`.
            let peer = WireguardPeerConfig {
                public_key: crate::xray::keygen::parse_wireguard_key(&w.peer_public_key)?,
                endpoint: w.endpoint.trim().to_owned(),
                keep_alive: if w.keep_alive == 0 {
                    String::new()
                } else {
                    w.keep_alive.to_string()
                },
                allowed_ips: WIREGUARD_ALLOW_ALL.map(str::to_owned).to_vec(),
                // Hex on the wire like every other key here. Empty stays
                // empty: the core skips the `preshared_key=` line entirely,
                // which is what a peer without one expects.
                pre_shared_key: if w.pre_shared_key.trim().is_empty() {
                    String::new()
                } else {
                    crate::xray::keygen::parse_wireguard_key(&w.pre_shared_key)?
                },
            };
            let cfg = WireguardDeviceConfig {
                secret_key: crate::xray::keygen::parse_wireguard_key(&w.secret_key)?,
                endpoint: w.address.clone(),
                peers: vec![peer],
                mtu: w.mtu,
                reserved: w.reserved.clone(),
                domain_strategy: wireguard_domain_strategy(&w.domain_strategy)?,
                dns: w
                    .remote_dns
                    .iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
                is_client: true,
                // Userspace only. With a kernel TUN the core would create a
                // real interface on the host and needs the privileges to do
                // it — a surprise for a panel that otherwise touches nothing
                // outside its own process, and impossible in most containers.
                no_kernel_tun: true,
                ..WireguardDeviceConfig::default()
            };
            TypedMessage {
                r#type: TYPE_WIREGUARD_OUTBOUND.to_owned(),
                value: prost::Message::encode_to_vec(&cfg),
            }
        }
        OutboundProtocolConfig::Masque(m) => masque_proxy_settings(m)?,
    })
}

/// Mux as xray v26.12.22 and later read it: a setting of the VLESS outbound.
/// Older cores take it from `SenderConfig.multiplex_settings` instead, so
/// `outbound_to_handler_config` sends both and each core skips the field it
/// does not know.
///
/// The defaults are spelled out because the core only fills them in for a JSON
/// config. Over gRPC an empty `xudpProxyUDP443` means "reject" (the old field
/// let UDP/443 through) and a zero `maxReuseTimes` means one connection is
/// reused without limit.
fn vless_multiplex(mux: &OutboundMux) -> Option<VlessMultiplex> {
    const DEFAULT_CONCURRENCY: i32 = 8;
    const MAX_REUSE_TIMES: i32 = 1024;
    (mux.enabled && mux.concurrency >= 0).then(|| VlessMultiplex {
        max_inner_conns: if mux.concurrency == 0 {
            DEFAULT_CONCURRENCY
        } else {
            mux.concurrency
        },
        // Zero shares the pool above, as before.
        xudp_max_inner_conns: 0,
        xudp_proxy_udp443: "allow".to_owned(),
        max_reuse_times: MAX_REUSE_TIMES,
        xudp_max_reuse_times: MAX_REUSE_TIMES,
    })
}

/// `protocol: "masque"` carries only the edge's address and the tunnel's
/// resolvers; the keys and the TLS are the stream layer's (`xray::masque`).
fn masque_proxy_settings(m: &crate::models::MasqueOutbound) -> anyhow::Result<TypedMessage> {
    let (host, port) = crate::xray::masque::endpoint_parts(&m.endpoint)?;
    let cfg = MasqueClientConfig {
        server: Some(ServerEndpoint {
            address: Some(parse_listen_address(&host)),
            port: u32::from(port),
            user: None,
        }),
        remote_dns: crate::xray::masque::remote_dns(&m.remote_dns)?,
    };
    Ok(TypedMessage {
        r#type: TYPE_MASQUE_OUTBOUND.to_owned(),
        value: prost::Message::encode_to_vec(&cfg),
    })
}

/// Build the `OutboundHandlerConfig` proto from a `CustomOutbound`, ready for
/// `HandlerService.AddOutbound`. Mirrors `inbound_to_handler_config` but emits
/// a `SenderConfig` (dialer side: stream + mux + chaining + sendThrough) wrapped
/// around the same `StreamConfig` building — only the security layer differs
/// (client variant: no certs / Reality client fields), and there are no users
/// or sniffing.
pub fn outbound_to_handler_config(ob: &CustomOutbound) -> anyhow::Result<OutboundHandlerConfig> {
    let transport = ob.transport.as_transport();
    let security = ob.security.as_security();

    // Client-side socket masks, mirrored to the upstream so a symmetric Sudoku
    // (or UDP Noise) lines up — without it the server drops the connection.
    // `client_side = true` puts Fragment in the TCP slot: the dialer fragments
    // its OWN ClientHello (the asymmetric half the inbound deliberately omits).
    let (tcpmasks, mut udpmasks) = ob.finalmask.masks(true);
    // Port hopping goes LAST: the core reverses the list and wants the mask
    // that opens its own socket first (`finalmask.DialUDP`, `HandleDial`).
    // Client side only, so it is never added on the inbound path.
    if let TransportConfig::Hysteria(h) = &ob.transport
        && let Some(hop) = h.udp_hop.as_ref().and_then(UdpHop::to_typed_message)
    {
        udpmasks.push(hop);
    }

    // Chain this outbound through another one.
    //
    // This used to be `SenderConfig.proxy_settings.tag`. xray v26.9.8 reserved
    // that field number and left `sockopt.dialerProxy` as the single way to say
    // it — the two had done the same job for a while, and the sockopt one is
    // what the core's own JSON config has documented since. Same tag, same
    // behaviour, different place on the wire.
    let socket_settings = (!ob.proxy_tag.trim().is_empty()).then(|| SocketConfig {
        dialer_proxy: ob.proxy_tag.trim().to_owned(),
        ..SocketConfig::default()
    });

    // Same StreamConfig as inbounds, but the client-side security variant —
    // except for MASQUE, whose transport and TLS are fixed by what WARP's edge
    // speaks and are built from the protocol's own fields. Its generic slots
    // hold placeholders, and the masks with them are not applied.
    let stream_settings = if let OutboundProtocolConfig::Masque(m) = &ob.protocol {
        crate::xray::masque::stream_config(m, socket_settings)?
    } else {
        StreamConfig {
            socket_settings,
            protocol_name: transport.xray_protocol_name().to_owned(),
            transport_settings: ob.transport.build_xray_transport_settings()?,
            security_type: security.xray_type_url().to_owned(),
            security_settings: security
                .build_client_settings()?
                .map_or_else(Vec::new, |msg| vec![msg]),
            quic_params: transport.quic_params_proto(),
            tcpmasks,
            udpmasks,
            ..StreamConfig::default()
        }
    };

    let proxy = outbound_proxy_settings(&ob.protocol, &ob.mux)?;

    // Mux is a stream the far end has to speak. A WireGuard peer speaks
    // WireGuard, and WARP's MASQUE edge speaks CONNECT-IP: wrapping either in
    // mux produces a tunnel that dials and then carries nothing. The form does
    // not offer the switch for them, and a value left over from another
    // protocol is dropped here rather than trusted.
    //
    // Read by cores before v26.12.22; later ones use `vless_multiplex`.
    let multiplex_settings = (ob.mux.enabled
        && !matches!(
            ob.protocol,
            OutboundProtocolConfig::Wireguard(_) | OutboundProtocolConfig::Masque(_)
        ))
    .then(|| MultiplexingConfig {
        enabled: true,
        concurrency: ob.mux.concurrency,
        ..MultiplexingConfig::default()
    });

    // sendThrough: an IP literal binds `via`; anything else (CIDR / origin /
    // srcip) rides in `via_cidr`.
    let (via, via_cidr) = parse_send_through(&ob.send_through);

    let sender = SenderConfig {
        via,
        via_cidr,
        stream_settings: Some(stream_settings),
        multiplex_settings,
        // Outbound domainStrategy is not modeled — always AsIs (0).
        target_strategy: 0,
    };

    Ok(OutboundHandlerConfig {
        tag: ob.tag.clone(),
        sender_settings: Some(TypedMessage {
            r#type: TYPE_SENDER_CONFIG.to_owned(),
            value: prost::Message::encode_to_vec(&sender),
        }),
        proxy_settings: Some(proxy),
        expire: 0,
        comment: String::new(),
    })
}

/// `sendThrough` → (`via`, `via_cidr`): a bare IP binds the source address via
/// `via`; a CIDR or the `origin` / `srcip` keywords go to `via_cidr`.
fn parse_send_through(s: &str) -> (Option<IpOrDomain>, String) {
    let t = s.trim();
    if t.is_empty() {
        (None, String::new())
    } else if t.parse::<std::net::IpAddr>().is_ok() {
        (Some(parse_listen_address(t)), String::new())
    } else {
        (None, t.to_owned())
    }
}

/// Parse the `listen` column into xray's `IPOrDomain` oneof. Accepts
/// dotted-quad / IPv6 / domain — `parse::<IpAddr>` disambiguates. The
/// domain fallback can't fail, so this returns `IpOrDomain` directly
/// rather than wrapping in `Result`.
fn parse_listen_address(s: &str) -> IpOrDomain {
    use std::net::IpAddr;
    let address = match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => ip_or_domain::Address::Ip(v4.octets().to_vec()),
        Ok(IpAddr::V6(v6)) => ip_or_domain::Address::Ip(v6.octets().to_vec()),
        Err(_) => ip_or_domain::Address::Domain(s.to_owned()),
    };
    IpOrDomain {
        address: Some(address),
    }
}

/// Default geodata file names xray resolves `geosite:` / `geoip:` against
/// (`common/geodata/rule_parser.go`). We emit these as references; xray loads
/// the .dat at match time, so the panel never parses the files itself.
pub(super) const DEFAULT_GEOSITE_DAT: &str = "geosite.dat";
pub(super) const DEFAULT_GEOIP_DAT: &str = "geoip.dat";

/// Convert operator-entered domain strings into xray `DomainRule`s, mirroring
/// xray's conf parser (`parseCustomDomainRule`, default type = Substr).
/// Recognises the `full:` / `domain:` / `regexp:` / `keyword:` / `dotless:`
/// prefixes; a bare value is a substring match. When `allow_geo` is set,
/// `geosite:CODE[@attr]` becomes a `GeoSiteRule` reference (routing rules);
/// otherwise geosite/ext are rejected — sniffing exclusions have no .dat.
pub(super) fn build_domain_rules(
    domains: &[String],
    allow_geo: bool,
) -> anyhow::Result<Vec<DomainRule>> {
    domains
        .iter()
        .map(|d| build_one_domain_rule(d, allow_geo))
        .collect()
}

/// Accept exactly the matcher spellings the core's parser accepts, throwing the
/// built rule away. The `dns` section has no hot-apply path to report a bad
/// matcher on, and a `dns` block the core refuses takes the entire config with
/// it — so `api::settings` checks these at save time, through the very builders
/// the routing rules go through, rather than at the next start.
pub fn check_domain_matcher(raw: &str) -> anyhow::Result<()> {
    build_one_domain_rule(raw, true).map(drop)
}

/// The IP-side twin of [`check_domain_matcher`].
pub fn check_ip_matcher(raw: &str) -> anyhow::Result<()> {
    build_one_ip_rule(raw, true).map(drop)
}

pub(super) fn build_one_domain_rule(raw: &str, allow_geo: bool) -> anyhow::Result<DomainRule> {
    let r = raw.trim();
    anyhow::ensure!(!r.is_empty(), "empty domain rule");
    // `geosite:CODE` is literally shorthand: xray's own parser rewrites it to
    // `ext:geosite.dat:CODE` before doing anything else
    // (`common/geodata/rule_parser.go`). Doing the same here means one code path
    // builds both, and an `ext:` matcher — a rules repository shipping
    // `geosite_RU.dat` next to the default — stops being a thing the JSON
    // bootstrap accepts and the hot-apply path refuses.
    let ext_spec = r
        .strip_prefix("geosite:")
        .map(|spec| format!("{DEFAULT_GEOSITE_DAT}:{spec}"))
        .or_else(|| {
            ["ext:", "ext-domain:", "ext-site:"]
                .iter()
                .find_map(|p| r.strip_prefix(p))
                .map(str::to_owned)
        });
    if let Some(spec) = ext_spec {
        anyhow::ensure!(
            allow_geo,
            "geosite/ext domain rules aren't supported here: {r}"
        );
        // `file:CODE[@attr]` — split the file off first, mirroring
        // `parseGeoSiteRule`.
        let (file, spec) = spec
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("geo domain rule needs file:code — {r}"))?;
        anyhow::ensure!(!file.is_empty(), "empty geo file: {r}");
        // Mirror xray's parseGeoSiteRule: reject an empty attr (trailing `@`
        // or `@@`) before splitting.
        anyhow::ensure!(
            !spec.ends_with('@') && !spec.contains("@@"),
            "empty geosite attr: {r}"
        );
        // `CODE` or `CODE@attr`; xray upper-cases the code, lower-cases attrs.
        let (code, attrs) = spec.split_once('@').unwrap_or((spec, ""));
        anyhow::ensure!(!code.is_empty(), "empty geosite code: {r}");
        return Ok(DomainRule {
            value: Some(domain_rule::Value::Geosite(GeoSiteRule {
                file: file.to_owned(),
                code: code.to_uppercase(),
                attrs: attrs.to_lowercase(),
            })),
        });
    }
    let (ty, value) = if let Some(v) = r.strip_prefix("regexp:") {
        (DomainType::Regex, v.to_owned())
    } else if let Some(v) = r.strip_prefix("domain:") {
        (DomainType::Domain, v.to_owned())
    } else if let Some(v) = r.strip_prefix("full:") {
        (DomainType::Full, v.to_owned())
    } else if let Some(v) = r.strip_prefix("keyword:") {
        (DomainType::Substr, v.to_owned())
    } else if let Some(v) = r.strip_prefix("dotless:") {
        let value = if v.is_empty() {
            "^[^.]*$".to_owned()
        } else if v.contains('.') {
            anyhow::bail!("substr in dotless rule should not contain a dot: {r}");
        } else {
            format!("^[^.]*{v}[^.]*$")
        };
        (DomainType::Regex, value)
    } else {
        (DomainType::Substr, r.to_owned())
    };
    Ok(DomainRule {
        value: Some(domain_rule::Value::Custom(Domain {
            r#type: ty as i32,
            value,
            attribute: Vec::new(),
        })),
    })
}

/// Convert operator-entered IP strings into xray `IpRule`s, mirroring
/// `parseCustomIPRule`: a CIDR (or bare IP, treated as /32 or /128) with an
/// optional leading `!` toggling reverse-match. When `allow_geo` is set,
/// `geoip:CODE` becomes a `GeoIpRule` reference (routing rules); otherwise
/// geoip/ext are rejected (sniffing exclusions have no .dat).
pub(super) fn build_ip_rules(ips: &[String], allow_geo: bool) -> anyhow::Result<Vec<IpRule>> {
    ips.iter()
        .map(|s| build_one_ip_rule(s, allow_geo))
        .collect()
}

/// Strip leading `!`s, returning the rest and whether their count was odd —
/// xray's `cutReversePrefix` (`common/geodata/rule_parser.go`), which it applies
/// both to the whole entry and again to a `geoip:` code.
fn cut_reverse_prefix(mut s: &str) -> (&str, bool) {
    let mut reverse = false;
    while let Some(rest) = s.strip_prefix('!') {
        reverse = !reverse;
        s = rest;
    }
    (s, reverse)
}

pub(super) fn build_one_ip_rule(raw: &str, allow_geo: bool) -> anyhow::Result<IpRule> {
    let trimmed = raw.trim();
    anyhow::ensure!(!trimmed.is_empty(), "empty ip rule");
    let (s, mut reverse) = cut_reverse_prefix(trimmed);
    // Same shorthand as the domain side: xray rewrites `geoip:CODE` to
    // `ext:geoip.dat:CODE` before parsing, so both spellings build the same
    // rule here and a matcher pointing at a second dat file (`geoip_RU.dat`,
    // shipped by several rules repositories) works on the hot-apply path too,
    // not only through the JSON bootstrap.
    let ext_spec = s
        .strip_prefix("geoip:")
        .map(|code| format!("{DEFAULT_GEOIP_DAT}:{code}"))
        .or_else(|| {
            ["ext:", "ext-ip:"]
                .iter()
                .find_map(|p| s.strip_prefix(p))
                .map(str::to_owned)
        });
    if let Some(spec) = ext_spec {
        anyhow::ensure!(allow_geo, "geoip/ext ip rules aren't supported here: {raw}");
        let (file, code) = spec
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("geo ip rule needs file:code — {raw}"))?;
        anyhow::ensure!(!file.is_empty(), "empty geo file: {raw}");
        // xray applies cutReversePrefix a second time to the code (`geoip:!cn`).
        let (code, inner_rev) = cut_reverse_prefix(code);
        reverse ^= inner_rev;
        anyhow::ensure!(!code.is_empty(), "empty geoip code: {raw}");
        return Ok(IpRule {
            value: Some(ip_rule::Value::Geoip(GeoIpRule {
                file: file.to_owned(),
                code: code.to_uppercase(),
                reverse_match: reverse,
            })),
        });
    }
    Ok(IpRule {
        value: Some(ip_rule::Value::Custom(CidrRule {
            cidr: Some(parse_cidr(s)?),
            reverse_match: reverse,
        })),
    })
}

pub(super) fn parse_cidr(s: &str) -> anyhow::Result<Cidr> {
    let (ip_str, prefix_str) = s.split_once('/').map_or((s, None), |(i, p)| (i, Some(p)));
    let ip: std::net::IpAddr = ip_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid IP address: {ip_str}"))?;
    let (bytes, max_prefix) = match ip {
        std::net::IpAddr::V4(v4) => (v4.octets().to_vec(), 32_u32),
        std::net::IpAddr::V6(v6) => (v6.octets().to_vec(), 128_u32),
    };
    let prefix = match prefix_str {
        None => max_prefix,
        Some(p) => {
            let parsed: u32 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid CIDR prefix length: {p}"))?;
            anyhow::ensure!(
                parsed <= max_prefix,
                "CIDR prefix length {parsed} exceeds max {max_prefix}"
            );
            parsed
        }
    };
    Ok(Cidr { ip: bytes, prefix })
}

/// Validate the sniffing exclusion lists without building the whole handler
/// config. The API layer calls this BEFORE writing the inbound row so a bad
/// entry (e.g. a malformed CIDR) is rejected with a 4xx up front, instead of
/// passing the INSERT and only failing later at `AddInbound` — which would
/// leave a half-created inbound in the DB that breaks every reconcile. Runs
/// exactly the same conversion `inbound_to_handler_config` does.
pub fn validate_sniffing(sniffing: &Sniffing) -> anyhow::Result<()> {
    build_domain_rules(&sniffing.domains_excluded, false)?;
    build_ip_rules(&sniffing.ips_excluded, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Orchestrator `inbound_to_handler_config` coverage: the sniffing
    //! `route_only` flag threading into xray's `ReceiverConfig.SniffingConfig`,
    //! hysteria outbound building, and the TLS-certificate build gate (an
    //! un-buildable config must fail so create/update reject it pre-commit).
    use super::*;
    use crate::models::{HysteriaOutbound, OutboundMux, Sniffing};
    use crate::protocols::ProtocolConfig;
    use crate::protocols::hysteria::HysteriaProtocol;
    use crate::protocols::vless::{VlessEncryptionMode, VlessFlow, VlessProtocol};
    use crate::security::tls::{TlsCertSource, TlsCertUsage, TlsCertificate, TlsSecurity};
    use crate::security::{NoneSecurity, SecurityConfig};
    use crate::transports::TransportConfig;
    use crate::transports::finalmask::FinalMask;
    use crate::transports::hysteria::{HysteriaMasquerade, HysteriaTransport};
    use crate::transports::sockopt::SocketOpt;
    use crate::transports::tcp::TcpTransport;
    use prost::Message as _;

    fn client() -> Client {
        Client {
            id: "cid".into(),
            inbound_id: "id-x".into(),
            email: "u@test".into(),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            auth: None,
            flow: None,
            reverse_tag: None,
            enabled: true,
            note: None,
            traffic_limit_bytes: None,
            disabled_reason: None,
            expires_at: None,
            sub_token: "0000000000000000000000000000000a".into(),
            wg_private_key: None,
            wg_public_key: None,
            wg_address: None,
            wg_preshared_key: None,
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    fn inbound_with_sniffing(sniffing: Sniffing) -> Inbound {
        Inbound {
            id: "id-x".into(),
            tag: "t".into(),
            enabled: true,
            listen: "0.0.0.0".into(),
            port: 8443,
            protocol: ProtocolConfig::Vless(VlessProtocol {
                flow: VlessFlow::None,
                encryption_mode: VlessEncryptionMode::None,
                ..VlessProtocol::default()
            }),
            transport: TransportConfig::Tcp(TcpTransport {}),
            security: SecurityConfig::None(NoneSecurity {}),
            sniffing,
            finalmask: FinalMask::None,
            sockopt: SocketOpt::default(),
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    /// Decode the `ReceiverConfig` back out of the handler config and
    /// return its `SniffingConfig`.
    fn decoded_sniffing(inb: &Inbound) -> SniffingConfig {
        let cfg = inbound_to_handler_config(inb, &[client()]).unwrap();
        let msg = cfg.receiver_settings.unwrap();
        let receiver = ReceiverConfig::decode(&msg.value[..]).unwrap();
        receiver.sniffing_settings.unwrap()
    }

    #[test]
    fn sniffing_options_reach_receiver_config() {
        let sniff = decoded_sniffing(&inbound_with_sniffing(Sniffing {
            enabled: true,
            dest_override: vec!["tls".to_owned()],
            route_only: true,
            metadata_only: true,
            domains_excluded: vec!["dest.example.com".to_owned()],
            ips_excluded: vec!["10.0.0.0/8".to_owned()],
        }));
        assert!(sniff.enabled);
        assert!(
            sniff.route_only,
            "route_only must propagate into xray's SniffingConfig"
        );
        assert!(
            sniff.metadata_only,
            "metadata_only must propagate into xray's SniffingConfig"
        );
        // Bare domain → a custom Substr (keyword) rule.
        assert_eq!(sniff.domains_excluded.len(), 1);
        let Some(domain_rule::Value::Custom(d)) = &sniff.domains_excluded[0].value else {
            panic!("expected a custom domain rule");
        };
        assert_eq!(d.value, "dest.example.com");
        assert_eq!(d.r#type, DomainType::Substr as i32);
        // CIDR → a custom CidrRule with 4-byte IP + prefix, reverse off.
        assert_eq!(sniff.ips_excluded.len(), 1);
        let Some(ip_rule::Value::Custom(c)) = &sniff.ips_excluded[0].value else {
            panic!("expected a custom ip rule");
        };
        let cidr = c.cidr.as_ref().expect("cidr present");
        assert_eq!(cidr.ip, vec![10, 0, 0, 0]);
        assert_eq!(cidr.prefix, 8);
        assert!(!c.reverse_match);
    }

    #[test]
    fn domain_rule_prefixes_map_to_xray_types() {
        let cases = [
            ("full:api.example.com", DomainType::Full, "api.example.com"),
            ("domain:example.com", DomainType::Domain, "example.com"),
            ("regexp:^x.*$", DomainType::Regex, "^x.*$"),
            ("keyword:track", DomainType::Substr, "track"),
            ("plain.example", DomainType::Substr, "plain.example"),
        ];
        for (input, want_ty, want_val) in cases {
            let rule = build_one_domain_rule(input, false).unwrap();
            let Some(domain_rule::Value::Custom(d)) = rule.value else {
                panic!("expected custom rule for {input}");
            };
            assert_eq!(d.r#type, want_ty as i32, "type for {input}");
            assert_eq!(d.value, want_val, "value for {input}");
        }
        // geosite/ext are rejected; dotless without a dot becomes a regex.
        assert!(build_one_domain_rule("geosite:google", false).is_err());
        let Some(domain_rule::Value::Custom(d)) =
            build_one_domain_rule("dotless:cn", false).unwrap().value
        else {
            panic!("expected custom dotless rule");
        };
        assert_eq!(d.r#type, DomainType::Regex as i32);
        assert_eq!(d.value, "^[^.]*cn[^.]*$");
    }

    #[test]
    fn ip_rule_parses_cidr_and_reverse() {
        // IPv6 /64.
        let Some(ip_rule::Value::Custom(c)) =
            build_one_ip_rule("2001:db8::/64", false).unwrap().value
        else {
            panic!("expected custom ipv6 rule");
        };
        assert_eq!(c.cidr.as_ref().unwrap().prefix, 64);
        assert_eq!(c.cidr.as_ref().unwrap().ip.len(), 16);
        // Leading `!` flips reverse-match; bare IP defaults to /32.
        let Some(ip_rule::Value::Custom(c)) =
            build_one_ip_rule("!192.168.1.1", false).unwrap().value
        else {
            panic!("expected custom reverse rule");
        };
        assert!(c.reverse_match);
        assert_eq!(c.cidr.as_ref().unwrap().prefix, 32);
        // Garbage and geoip are rejected.
        assert!(build_one_ip_rule("not-an-ip", false).is_err());
        assert!(build_one_ip_rule("10.0.0.0/40", false).is_err());
        assert!(build_one_ip_rule("geoip:cn", false).is_err());
    }

    #[test]
    fn sniffing_options_default_off() {
        let sniff = decoded_sniffing(&inbound_with_sniffing(Sniffing::default()));
        assert!(
            !sniff.route_only && !sniff.metadata_only,
            "default Sniffing keeps route_only/metadata_only off (behaviour-preserving)"
        );
        assert!(sniff.domains_excluded.is_empty() && sniff.ips_excluded.is_empty());
    }

    fn hysteria_outbound() -> CustomOutbound {
        CustomOutbound {
            id: "ob1".into(),
            tag: "hy".into(),
            enabled: true,
            protocol: OutboundProtocolConfig::Hysteria(HysteriaOutbound {
                address: "example.com".into(),
                port: 443,
            }),
            transport: TransportConfig::Hysteria(HysteriaTransport {
                auth: Some("secret".into()),
                udp_idle_timeout: None,
                masquerade: HysteriaMasquerade::default(),
                quic_params: None,
                udp_hop: None,
            }),
            security: SecurityConfig::None(NoneSecurity {}),
            finalmask: FinalMask::None,
            mux: OutboundMux::default(),
            send_through: String::new(),
            proxy_tag: String::new(),
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    #[test]
    fn hysteria_outbound_builds_client_config_and_transport() {
        let cfg = outbound_to_handler_config(&hysteria_outbound()).unwrap();

        // Protocol settings = xray's hysteria ClientConfig: just the endpoint
        // (`server` at field 1), NO user — the password rides on the transport.
        // The fork's ClientConfig has no `version` field; encoding one would
        // shift `server` and xray would reject it with "no target server found".
        let proxy = cfg.proxy_settings.expect("proxy settings");
        assert_eq!(proxy.r#type, "xray.proxy.hysteria.ClientConfig");
        let client = HysteriaClientConfig::decode(&proxy.value[..]).unwrap();
        let server = client.server.expect("server endpoint");
        assert_eq!(server.port, 443);
        assert!(
            server.user.is_none(),
            "hysteria auth lives on the transport, not the protocol user"
        );

        // The stream rides the hysteria transport.
        let sender = SenderConfig::decode(&cfg.sender_settings.unwrap().value[..]).unwrap();
        let stream = sender.stream_settings.expect("stream settings");
        assert_eq!(stream.protocol_name, "hysteria");
        assert!(stream.udpmasks.is_empty(), "no mask, no hopping");
    }

    /// Hopping is pushed as the LAST UDP mask, after the outbound's own mask:
    /// the core reverses the list and wants the socket-owning mask first.
    #[test]
    fn hysteria_outbound_puts_port_hopping_last() {
        use crate::transports::finalmask::SalamanderParams;
        use crate::transports::udphop::{UdpHop, UdpHopRemote};
        let mut ob = hysteria_outbound();
        ob.finalmask = FinalMask::Salamander(SalamanderParams {
            password: "pw".into(),
        });
        if let TransportConfig::Hysteria(h) = &mut ob.transport {
            h.udp_hop = Some(UdpHop {
                remote: UdpHopRemote::Interval,
                ports: "20000-20001".into(),
                ..UdpHop::default()
            });
        }
        let cfg = outbound_to_handler_config(&ob).unwrap();
        let sender = SenderConfig::decode(&cfg.sender_settings.unwrap().value[..]).unwrap();
        let types: Vec<_> = sender
            .stream_settings
            .unwrap()
            .udpmasks
            .into_iter()
            .map(|m| m.r#type)
            .collect();
        assert_eq!(
            types,
            vec![
                "xray.transport.internet.finalmask.salamander.Config",
                "xray.transport.internet.finalmask.udphop.Config",
            ]
        );
    }

    // === TLS cert presence gates the build (create → 400, not a phantom row) ==
    fn hysteria2_tls_inbound(certificates: Vec<TlsCertificate>) -> Inbound {
        Inbound {
            id: "id-hy".into(),
            tag: "hy".into(),
            enabled: true,
            listen: "0.0.0.0".into(),
            port: 8443,
            protocol: ProtocolConfig::Hysteria2(HysteriaProtocol {}),
            transport: TransportConfig::Hysteria(HysteriaTransport::default()),
            security: SecurityConfig::Tls(TlsSecurity {
                certificates,
                ..TlsSecurity::default()
            }),
            sniffing: Sniffing::default(),
            finalmask: FinalMask::None,
            sockopt: SocketOpt::default(),
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    /// The gRPC path against a real core, end to end.
    ///
    /// Builds a Hysteria inbound that fills in exactly the messages the last
    /// two releases renumbered — `QuicParams`, which moved in both v26.9.8 and
    /// v26.9.9, and the hysteria string masquerade, which moved in v26.9.8 —
    /// and pushes it into a running xray with `AddInbound`.
    ///
    /// This is the test the renumbering needed and did not have. Nothing on
    /// the wire announces a numbering mismatch: the core either fails to decode
    /// the message or reads the same bytes as a different setting, and only the
    /// core can tell us which. Building the proto locally cannot — both sides
    /// of that comparison come from the same generated code.
    ///
    /// Gated like `xray_accepts_generated_config`, plus a certificate, because
    /// hysteria refuses to build without TLS and xray parses the PEM at push
    /// time. Self-skips when the vars are unset.
    ///
    /// Stop the panel before running it. The core it spawns wants the same API
    /// port 62789 the panel's own core is already holding, so with the panel up
    /// this test's xray dies at startup and the push lands on the RUNNING core
    /// instead — which, if that one is older, fails with the very wire-format
    /// error this test exists to detect. Confusing in exactly the wrong
    /// direction: it reads as the bug being back.
    #[tokio::test]
    async fn xray_accepts_a_pushed_hysteria_inbound() {
        let (Ok(bin), Ok(cert_path), Ok(key_path)) = (
            std::env::var("XRAY_TEST_BIN"),
            std::env::var("XRAY_TEST_CERT"),
            std::env::var("XRAY_TEST_KEY"),
        ) else {
            eprintln!(
                "skipping xray_accepts_a_pushed_hysteria_inbound: \
                 set XRAY_TEST_BIN, XRAY_TEST_CERT and XRAY_TEST_KEY to run"
            );
            return;
        };
        let cert = std::fs::read_to_string(&cert_path).expect("read cert");
        let key = std::fs::read_to_string(&key_path).expect("read key");

        // The same bootstrap the panel writes at boot: all this test needs from
        // it is the dokodemo-door that exposes HandlerService.
        let boot = crate::xray::config_gen::build_bootstrap_config(
            &crate::xray::config_gen::BootstrapSettings {
                freedom_strategy: "AsIs".into(),
                routing_strategy: "AsIs".into(),
                block_bittorrent: false,
                blocked_ips: Vec::new(),
                blocked_domains: Vec::new(),
                direct_ips: Vec::new(),
                direct_domains: Vec::new(),
                ipv4_domains: Vec::new(),
                dns: crate::xray::config_gen::DnsSettings::default(),
                dns_serve_clients: false,
                has_reverse_bridge: false,
                freedom_allow_private: Vec::new(),
                freedom_block_delay: String::new(),
                custom_rules: Vec::new(),
                rule_order: Vec::new(),
            },
        );
        let cfg_path = std::env::temp_dir().join("rxui_push_test_bootstrap.json");
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&boot).unwrap()).unwrap();

        let mut child = std::process::Command::new(&bin)
            .args(["run", "-format", "json", "-config"])
            .arg(&cfg_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn xray");

        // The API listener comes up a moment after the process does; the panel
        // has the same race at boot and solves it by retrying the first call.
        let client = crate::xray::grpc::XrayClient::new(crate::xray::grpc::DEFAULT_ENDPOINT);
        let inbound = inbound_to_handler_config(&hysteria_push_fixture(cert, key), &[])
            .expect("the fixture must build");
        let mut last = None;
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            match client.add_inbound(inbound.clone()).await {
                Ok(()) => {
                    last = None;
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let _ = child.kill();
        let _ = child.wait();

        // A core older than v26.9.9 mis-reads this inbound: every QuicParams
        // field from 6 up moved down one number in that release, so the values
        // land in their neighbours' slots. That is the whole point of the test
        // — the message names the binary so the reason is obvious when it is
        // simply the wrong core.
        assert!(
            last.is_none(),
            "{bin} refused the pushed hysteria inbound: {}",
            last.map_or_default(|e| e.to_string())
        );
    }

    /// A hysteria inbound carrying every field the v26.9.8 and v26.9.9
    /// renumberings touched: every `QuicParams` field the panel models, and a
    /// string masquerade with its headers and status code.
    #[cfg(test)]
    fn hysteria_push_fixture(cert: String, key: String) -> Inbound {
        use crate::transports::quic::QuicParams;
        let mut inb = hysteria2_tls_inbound(vec![TlsCertificate {
            source: TlsCertSource::Inline,
            cert,
            key,
            usage: TlsCertUsage::Encipherment,
            ocsp_stapling: 0,
            build_chain: false,
            one_time_loading: false,
        }]);
        inb.tag = "hy-push-test".into();
        inb.transport = TransportConfig::Hysteria(HysteriaTransport {
            auth: Some("secret".into()),
            udp_idle_timeout: Some(30),
            masquerade: crate::transports::hysteria::HysteriaMasquerade::String {
                content: "hello".into(),
                headers: std::iter::once(("X-Test".to_owned(), "1".to_owned())).collect(),
                status_code: 404,
            },
            quic_params: Some(QuicParams {
                congestion: None,
                bbr_profile: None,
                brutal_up_mbps: None,
                brutal_down_mbps: None,
                init_stream_receive_window: Some(1 << 20),
                max_stream_receive_window: Some(1 << 22),
                init_conn_receive_window: Some(1 << 20),
                max_conn_receive_window: Some(1 << 22),
                max_idle_timeout_secs: Some(30),
                keep_alive_period_secs: Some(10),
                disable_path_mtu_discovery: true,
                max_incoming_streams: Some(64),
                disable_chrome_parrot: true,
                disable_gso: true,
                disable_stateless_reset: true,
                brutal_disable_loss_compensation: false,
            }),
            udp_hop: None,
        });
        inb
    }

    fn inline_cert() -> TlsCertificate {
        TlsCertificate {
            source: TlsCertSource::Inline,
            cert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            key: "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----".into(),
            usage: TlsCertUsage::Encipherment,
            ocsp_stapling: 0,
            build_chain: false,
            one_time_loading: false,
        }
    }

    #[test]
    fn tls_inbound_without_cert_fails_to_build() {
        // `security=tls` with an empty certificate list must fail
        // `inbound_to_handler_config` so the create handler rejects it with a
        // 400 BEFORE the DB insert. Otherwise the committed row survives while
        // xray never loads the inbound — a phantom enabled inbound in the list
        // (the reconcile loop skips un-buildable rows with only a warn-level log).
        let err = inbound_to_handler_config(&hysteria2_tls_inbound(vec![]), &[])
            .expect_err("TLS with no certificate must not build");
        assert!(
            err.to_string().contains("certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn tls_inbound_with_cert_builds() {
        // The fix must not over-reject: one certificate is enough to build.
        assert!(
            inbound_to_handler_config(&hysteria2_tls_inbound(vec![inline_cert()]), &[]).is_ok(),
            "TLS with one certificate should build"
        );
    }
    /// Chaining rides in `sockopt.dialerProxy`, and nowhere else.
    ///
    /// It used to be `SenderConfig.proxy_settings.tag`; xray v26.9.8 reserved
    /// that field number. Nothing failed loudly when the field went away —
    /// the tag simply stopped being sent — so the destination is pinned here.
    #[test]
    fn a_proxy_tag_reaches_the_core_as_dialer_proxy() {
        let mut ob = hysteria_outbound();
        ob.proxy_tag = "  upstream  ".into();
        let cfg = outbound_to_handler_config(&ob).unwrap();
        let sender: SenderConfig =
            prost::Message::decode(cfg.sender_settings.unwrap().value.as_slice()).unwrap();
        let sock = sender
            .stream_settings
            .expect("stream settings")
            .socket_settings
            .expect("a chained outbound must carry sockopt");
        assert_eq!(sock.dialer_proxy, "upstream", "tag must be trimmed");
    }

    /// The other half: no tag, no sockopt. An empty `dialerProxy` is not the
    /// same as an absent one — the core reads it as "chain through the
    /// outbound tagged with the empty string" and finds nothing.
    #[test]
    fn an_unchained_outbound_carries_no_sockopt() {
        let cfg = outbound_to_handler_config(&hysteria_outbound()).unwrap();
        let sender: SenderConfig =
            prost::Message::decode(cfg.sender_settings.unwrap().value.as_slice()).unwrap();
        assert!(
            sender
                .stream_settings
                .expect("stream settings")
                .socket_settings
                .is_none(),
            "an outbound with no proxy tag must not emit sockopt"
        );
    }

    /// Mux is a stream the far end has to speak, and a `WireGuard` peer speaks
    /// `WireGuard`. A value carried over from another protocol must not reach
    /// the handler: the tunnel would dial and then carry nothing.
    #[test]
    fn a_wireguard_outbound_carries_no_mux() {
        let ob = CustomOutbound {
            id: "ob-1".into(),
            tag: "wg-out".into(),
            enabled: true,
            protocol: OutboundProtocolConfig::Wireguard(crate::models::WireguardOutbound {
                secret_key: "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=".into(),
                address: vec!["10.2.0.2/32".into()],
                peer_public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
                endpoint: "peer.example.com:51820".into(),
                pre_shared_key: String::new(),
                domain_strategy: String::new(),
                reserved: Vec::new(),
                mtu: 1420,
                keep_alive: 0,
                remote_dns: Vec::new(),
                warp: false,
            }),
            transport: TransportConfig::Tcp(crate::transports::tcp::TcpTransport {}),
            security: SecurityConfig::None(NoneSecurity {}),
            finalmask: crate::transports::finalmask::FinalMask::None,
            // Left on by a previous protocol in the same form session.
            mux: OutboundMux {
                enabled: true,
                concurrency: 8,
            },
            send_through: String::new(),
            proxy_tag: String::new(),
            created_at: "now".into(),
            updated_at: "now".into(),
        };
        let cfg = outbound_to_handler_config(&ob).unwrap();
        let sender = cfg.sender_settings.unwrap();
        let sender: SenderConfig = prost::Message::decode(sender.value.as_slice()).unwrap();
        assert!(
            sender.multiplex_settings.is_none(),
            "mux reached a WireGuard outbound"
        );
    }

    fn vless_tcp_outbound(mux: OutboundMux) -> CustomOutbound {
        CustomOutbound {
            protocol: OutboundProtocolConfig::Vless(crate::models::VlessOutbound {
                address: "example.com".into(),
                port: 443,
                id: "66ad4540-b58c-4ad2-9926-ea63445a9b57".into(),
                flow: String::new(),
                reverse_tag: String::new(),
                encryption_mode: crate::protocols::vless::VlessEncryptionMode::None,
                encryption_xor_mode: None,
                encryption_client_key: None,
                encryption_padding: None,
            }),
            transport: TransportConfig::Tcp(crate::transports::tcp::TcpTransport {}),
            mux,
            ..hysteria_outbound()
        }
    }

    /// xray v26.12.22 renamed the TCP settings message, and a core handed a
    /// type it does not know refuses the whole inbound or outbound. The panel
    /// has nothing to set there, so it must name neither.
    #[test]
    fn tcp_sends_no_transport_settings() {
        let ob = vless_tcp_outbound(OutboundMux::default());
        let cfg = outbound_to_handler_config(&ob).unwrap();
        let sender: SenderConfig =
            prost::Message::decode(cfg.sender_settings.unwrap().value.as_slice()).unwrap();
        let stream = sender.stream_settings.expect("stream settings");
        assert_eq!(stream.protocol_name, "tcp");
        assert_eq!(stream.transport_settings, vec![]);
    }

    /// Both places mux has lived in, as each generation of cores reads it.
    #[test]
    fn mux_is_sent_where_old_and_new_cores_look() {
        let build = |enabled, concurrency| {
            let ob = vless_tcp_outbound(OutboundMux {
                enabled,
                concurrency,
            });
            let cfg = outbound_to_handler_config(&ob).unwrap();
            let sender: SenderConfig =
                prost::Message::decode(cfg.sender_settings.unwrap().value.as_slice()).unwrap();
            let vless: VlessOutboundConfig =
                prost::Message::decode(cfg.proxy_settings.unwrap().value.as_slice()).unwrap();
            (sender.multiplex_settings, vless.multiplex)
        };

        let (old, new) = build(true, 16);
        assert_eq!(old.expect("old field").concurrency, 16);
        let new = new.expect("new field");
        assert_eq!(new.max_inner_conns, 16);
        assert_eq!(new.max_reuse_times, 1024, "zero means unlimited over gRPC");
        assert_eq!(new.xudp_proxy_udp443, "allow", "empty means reject");

        assert_eq!(
            build(true, 0).1.expect("0 is the default").max_inner_conns,
            8
        );
        assert!(build(true, -1).1.is_none(), "negative turns mux off");
        let (old, new) = build(false, 16);
        assert!(old.is_none() && new.is_none());
    }

    /// The spellings are xray's own (`infra/conf/wireguard.go`), so a value
    /// copied out of a working xray config keeps working here — and anything
    /// else is refused at build time rather than silently becoming `ForceIP`.
    #[test]
    fn wireguard_domain_strategy_matches_xrays_own_spellings() {
        use crate::xray::proto::xray::proxy::wireguard::device_config::DomainStrategy;
        for (input, want) in [
            ("", DomainStrategy::ForceIp),
            ("ForceIP", DomainStrategy::ForceIp),
            ("forceipv4", DomainStrategy::ForceIp4),
            ("ForceIPv6", DomainStrategy::ForceIp6),
            ("ForceIPv4v6", DomainStrategy::ForceIp46),
            ("  ForceIPv6v4  ", DomainStrategy::ForceIp64),
        ] {
            assert_eq!(
                wireguard_domain_strategy(input).unwrap(),
                want as i32,
                "input: {input}"
            );
        }
        assert!(wireguard_domain_strategy("prefer-ipv4").is_err());
    }
}
