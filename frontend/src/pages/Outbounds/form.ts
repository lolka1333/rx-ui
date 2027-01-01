//! Flat form-value shape for the outbound editor + adapters to/from the typed
//! `CustomOutbound`. Mirrors the inbound `form/` split but far smaller: two
//! protocols (VLESS and Hysteria 2), client-side security (no certs / keypair),
//! no users/sniffing. The transport/security objects are built to the same
//! `TransportConfig` / `SecurityConfig` shapes the backend reuses — only the
//! client-relevant fields are populated; the rest stay null/empty.

import type {
  CustomOutbound,
  QuicCongestion,
  QuicParams,
  SecurityConfig,
  TransportConfig,
  VlessEncryptionMode,
  VlessXorMode,
  XhttpMode,
} from '@/api/types';
import type { FinalMaskTransport } from '@/api/finalmaskSupport';
// Reuse the inbound form's header collapser + finalmask builder so ws/xhttp
// headers and the FinalMask cipher serialize identically on both sides.
import { uuid } from '@/lib/id';
import { formToHop, HOP_DEFAULTS, hopToForm, type HopFormFields } from '@/lib/udpHop';
import {
  buildFinalMask,
  collapseHeaders,
  hydrateFinalMask,
  type FinalMaskFormFields,
  orNull,
} from '@/pages/Inbounds/form/adapters';
import { DEFAULTS as INB_DEFAULTS } from '@/pages/Inbounds/form/defaults';
import type { FormValues as InbFormValues } from '@/pages/Inbounds/form/types';

/** {name,value} header pair — the shape `HeaderListField` reads/writes. */
interface HeaderPair {
  name: string;
  value: string;
}

export type OutboundProtocol = 'vless' | 'hysteria' | 'wireguard' | 'masque';
export type OutboundNetwork = 'tcp' | 'ws' | 'xhttp';
export type OutboundSecurity = 'none' | 'tls' | 'reality';

export interface OutboundFormValues extends FinalMaskFormFields, HopFormFields {
  tag: string;
  enabled: boolean;
  /** Outbound protocol — VLESS or Hysteria 2. Drives which protocol/transport
   *  blocks the form builds. */
  protocol_kind: OutboundProtocol;
  // Endpoint — the remote server address/port (shared by VLESS and Hysteria 2).
  address: string;
  port: number;
  uuid: string;
  flow: string; // '' | 'xtls-rprx-vision'
  // VLESS Reverse Proxy bridge tag. Non-empty makes this outbound a reverse
  // bridge: it dials the portal (the remote server whose VLESS client carries
  // the same tag) with the reverse command and offers itself as a tunnel.
  // Empty ≡ a normal relay outbound.
  reverse_tag: string;
  // VLESS application-layer encryption — must MATCH the upstream server.
  encryption_mode: VlessEncryptionMode;
  encryption_xor_mode: VlessXorMode;
  encryption_client_key: string; // server's public client_key
  encryption_padding: string;
  // Hysteria 2 password. Stored on the transport in the model, but the form
  // surfaces it as a protocol-level credential (it IS the connection secret).
  hysteria_auth: string;
  // Hysteria 2 QUIC tuning — the knobs a client actually needs: Brutal
  // bandwidth caps (hysteria2's congestion-control feature) and the QUIC
  // keepalive/idle timers. '' congestion = xray default. All ride on the
  // hysteria transport's `quic_params`.
  hy_congestion: '' | QuicCongestion;
  hy_bbr_profile: string;
  hy_brutal_up_mbps: number | null;
  hy_brutal_down_mbps: number | null;
  hy_keep_alive_secs: number | null;
  hy_max_idle_secs: number | null;
  // Receive windows, bytes (null = core default) — what bounds this client's
  // downloads. They take effect only with the Chrome imitation off.
  hy_init_stream_window: number | null;
  hy_max_stream_window: number | null;
  hy_init_conn_window: number | null;
  hy_max_conn_window: number | null;
  hy_disable_chrome_parrot: boolean;
  hy_disable_pmtud: boolean;
  hy_disable_gso: boolean;
  hy_disable_stateless_reset: boolean;
  hy_brutal_no_loss_comp: boolean;
  // Port hopping is the `hy_hop_*` block from `HopFormFields`.
  // transport
  network: OutboundNetwork;
  ws_path: string;
  ws_host: string;
  ws_headers: HeaderPair[];
  ws_heartbeat_period: number | null;
  xhttp_path: string;
  xhttp_host: string;
  xhttp_mode: XhttpMode;
  xhttp_headers: HeaderPair[];
  // XHTTP meta knobs that MUST match the server (else it 400s every request).
  xhttp_x_padding_bytes: string;
  xhttp_x_padding_obfs_mode: boolean;
  xhttp_x_padding_key: string;
  xhttp_x_padding_header: string;
  xhttp_x_padding_placement: string;
  xhttp_x_padding_method: string;
  xhttp_session_placement: string;
  xhttp_session_key: string;
  xhttp_session_id_table: string;
  xhttp_session_id_length: string;
  xhttp_seq_placement: string;
  xhttp_seq_key: string;
  xhttp_uplink_data_placement: string;
  xhttp_uplink_data_key: string;
  // security (client side)
  security: OutboundSecurity;
  tls_server_name: string;
  tls_alpn: string[];
  tls_fingerprint: string;
  tls_verify_peer_cert_by_name: string[];
  tls_pinned_peer_cert_sha256: string[];
  tls_ech_config_list: string;
  reality_server_name: string;
  reality_public_key: string;
  reality_short_id: string;
  reality_fingerprint: string;
  reality_spider_x: string;
  // mux
  mux_enabled: boolean;
  mux_concurrency: number;
  // advanced
  send_through: string;
  proxy_tag: string;
  // WireGuard. Keys as WireGuard itself writes them (base64); `wg_reserved` is
  // the comma-separated triple a WARP config carries and a plain peer leaves
  // empty. `wg_warp` is carried, never edited: it only says where the tunnel
  // came from.
  wg_secret_key: string;
  wg_peer_public_key: string;
  wg_endpoint: string;
  wg_address: string[];
  wg_reserved: string;
  wg_mtu: number | null;
  wg_keep_alive: number | null;
  // Optional second secret shared with the peer, and how the core should
  // resolve a peer named by domain. Both empty ≡ the core's own behaviour.
  wg_pre_shared_key: string;
  wg_domain_strategy: string;
  wg_remote_dns: string[];
  wg_warp: boolean;
  // WARP over MASQUE. The keys as the registration left them (base64 DER);
  // `ms_http2` picks HTTP/2 over TCP instead of HTTP/3 — same edge, same port.
  ms_private_key: string;
  ms_peer_public_key: string;
  ms_endpoint: string;
  ms_address: string[];
  ms_server_name: string;
  ms_http2: boolean;
  ms_remote_dns: string[];
}

/** The SNI the WARP app sends — what an empty server name stands for. */
export const MASQUE_DEFAULT_SNI = 'consumer-masque.cloudflareclient.com';

/** WireGuard and MASQUE build their own stream layer, so the generic
 *  transport, security, masks and mux are neither offered nor sent. */
function isSelfContained(kind: OutboundProtocol): boolean {
  return kind === 'wireguard' || kind === 'masque';
}

/** The transport whose masks this outbound may carry, or `undefined` while
 *  there is nothing to judge: the form's fields have not registered yet, or the
 *  protocol carries no mask at all. Never a stand-in value — judged as `tcp`, a
 *  Hysteria outbound had its noise, salamander or xicmp mask switched off just
 *  by being opened, and the next save dropped it for good. */
export function finalMaskTransport(
  protocol: OutboundProtocol | undefined,
  network: OutboundNetwork | undefined,
): FinalMaskTransport | undefined {
  if (protocol === 'hysteria') return 'hysteria';
  return protocol === 'vless' ? network : undefined;
}

export const OUTBOUND_DEFAULTS: OutboundFormValues = {
  ...HOP_DEFAULTS,
  tag: '',
  enabled: true,
  protocol_kind: 'vless',
  address: '',
  port: 443,
  uuid: '',
  flow: '',
  reverse_tag: '',
  encryption_mode: 'none',
  encryption_xor_mode: 'native',
  encryption_client_key: '',
  encryption_padding: '',
  hysteria_auth: '',
  hy_congestion: '',
  hy_brutal_up_mbps: null,
  hy_brutal_down_mbps: null,
  hy_keep_alive_secs: null,
  hy_max_idle_secs: null,
  hy_init_stream_window: null,
  hy_max_stream_window: null,
  hy_init_conn_window: null,
  hy_max_conn_window: null,
  hy_disable_chrome_parrot: false,
  hy_bbr_profile: '',
  hy_disable_pmtud: false,
  hy_disable_gso: false,
  hy_disable_stateless_reset: false,
  hy_brutal_no_loss_comp: false,
  network: 'tcp',
  ws_path: '/',
  ws_host: '',
  ws_headers: [],
  ws_heartbeat_period: null,
  xhttp_path: '/',
  xhttp_host: '',
  xhttp_mode: 'auto',
  xhttp_headers: [],
  xhttp_x_padding_bytes: '',
  xhttp_x_padding_obfs_mode: false,
  xhttp_x_padding_key: '',
  xhttp_x_padding_header: '',
  xhttp_x_padding_placement: '',
  xhttp_x_padding_method: '',
  xhttp_session_placement: '',
  xhttp_session_key: '',
  xhttp_session_id_table: '',
  xhttp_session_id_length: '',
  xhttp_seq_placement: '',
  xhttp_seq_key: '',
  xhttp_uplink_data_placement: '',
  xhttp_uplink_data_key: '',
  security: 'reality',
  tls_server_name: '',
  tls_alpn: [],
  tls_fingerprint: 'chrome',
  tls_verify_peer_cert_by_name: [],
  tls_pinned_peer_cert_sha256: [],
  tls_ech_config_list: '',
  reality_server_name: '',
  reality_public_key: '',
  reality_short_id: '',
  reality_fingerprint: 'chrome',
  reality_spider_x: '/',
  mux_enabled: false,
  mux_concurrency: 8,
  send_through: '',
  proxy_tag: '',
  wg_secret_key: '',
  wg_peer_public_key: '',
  wg_endpoint: '',
  wg_address: [],
  wg_reserved: '',
  wg_mtu: null,
  wg_keep_alive: null,
  wg_pre_shared_key: '',
  wg_domain_strategy: '',
  wg_remote_dns: [],
  wg_warp: false,
  ms_private_key: '',
  ms_peer_public_key: '',
  ms_endpoint: '',
  ms_address: [],
  ms_server_name: '',
  ms_http2: false,
  ms_remote_dns: [],
  // FinalMask defaults reused verbatim from the inbound form.
  finalmask_kind: INB_DEFAULTS.finalmask_kind,
  finalmask_sudoku_password: INB_DEFAULTS.finalmask_sudoku_password,
  finalmask_sudoku_ascii: INB_DEFAULTS.finalmask_sudoku_ascii,
  finalmask_sudoku_custom_tables: INB_DEFAULTS.finalmask_sudoku_custom_tables,
  finalmask_sudoku_padding_min: INB_DEFAULTS.finalmask_sudoku_padding_min,
  finalmask_sudoku_padding_max: INB_DEFAULTS.finalmask_sudoku_padding_max,
  finalmask_tsudoku_password: INB_DEFAULTS.finalmask_tsudoku_password,
  finalmask_tsudoku_padding_rate: INB_DEFAULTS.finalmask_tsudoku_padding_rate,
  finalmask_tsudoku_low_entropy: INB_DEFAULTS.finalmask_tsudoku_low_entropy,
  finalmask_fragment_packets_mode: INB_DEFAULTS.finalmask_fragment_packets_mode,
  finalmask_fragment_packets_from: INB_DEFAULTS.finalmask_fragment_packets_from,
  finalmask_fragment_packets_to: INB_DEFAULTS.finalmask_fragment_packets_to,
  finalmask_fragment_lengths: INB_DEFAULTS.finalmask_fragment_lengths,
  finalmask_fragment_delays: INB_DEFAULTS.finalmask_fragment_delays,
  // Clone the item objects so the two forms don't share array/object refs.
  finalmask_noise_items: INB_DEFAULTS.finalmask_noise_items.map((it) => ({ ...it })),
  finalmask_salamander_password: INB_DEFAULTS.finalmask_salamander_password,
  finalmask_xmc_hostname: INB_DEFAULTS.finalmask_xmc_hostname,
  finalmask_xmc_password: INB_DEFAULTS.finalmask_xmc_password,
  // Cloned for the same reason as the noise items above.
  finalmask_xmc_profiles: INB_DEFAULTS.finalmask_xmc_profiles.map((p) => ({ ...p })),
  finalmask_xicmp_allowed_client_ips: [...INB_DEFAULTS.finalmask_xicmp_allowed_client_ips],
  finalmask_xicmp_server_ips: [...INB_DEFAULTS.finalmask_xicmp_server_ips],
  finalmask_xicmp_dgram: INB_DEFAULTS.finalmask_xicmp_dgram,
};

/** The XHTTP knobs the outbound form does NOT expose — the tuning/sizing
 *  settings (xmux, sc_*, padding-sizing, quic) that ride as xray defaults.
 *  Spread first in the xhttp branch; everything connectivity-relevant
 *  (path/host/mode/headers/padding-obfs/session/seq/uplink) is set explicitly. */
const XHTTP_NULL = {
  // h2Params configures the XHTTP *listener*; a dialling outbound has no
  // listener, so there is nothing for it to set.
  h2_params: null,
  no_grpc_header: null,
  no_sse_header: null,
  sc_max_each_post_bytes: null,
  sc_min_posts_interval_ms: null,
  sc_max_buffered_posts: null,
  sc_stream_up_server_secs: null,
  xmux_max_concurrency: null,
  xmux_max_connections: null,
  xmux_c_max_reuse_times: null,
  xmux_h_max_request_times: null,
  xmux_h_max_reusable_secs: null,
  xmux_h_keep_alive_period: null,
  uplink_http_method: null,
  uplink_chunk_size: null,
  server_max_header_bytes: null,
  quic_params: null,
} as const;

function buildTransport(v: OutboundFormValues): TransportConfig {
  if (v.network === 'ws') {
    const h = collapseHeaders(v.ws_headers);
    return {
      kind: 'ws',
      path: orNull(v.ws_path),
      host: orNull(v.ws_host),
      headers: Object.keys(h).length > 0 ? h : null,
      // accept_proxy_protocol is a server-receive option — N/A on a client.
      accept_proxy_protocol: null,
      heartbeat_period: v.ws_heartbeat_period,
    };
  }
  if (v.network === 'xhttp') {
    const h = collapseHeaders(v.xhttp_headers);
    return {
      ...XHTTP_NULL,
      kind: 'xhttp',
      path: orNull(v.xhttp_path),
      host: orNull(v.xhttp_host),
      mode: v.xhttp_mode,
      headers: Object.keys(h).length > 0 ? h : null,
      x_padding_bytes: orNull(v.xhttp_x_padding_bytes),
      x_padding_obfs_mode: v.xhttp_x_padding_obfs_mode,
      x_padding_key: orNull(v.xhttp_x_padding_key),
      x_padding_header: orNull(v.xhttp_x_padding_header),
      x_padding_placement: orNull(v.xhttp_x_padding_placement),
      x_padding_method: orNull(v.xhttp_x_padding_method),
      session_id_placement: orNull(v.xhttp_session_placement),
      session_id_key: orNull(v.xhttp_session_key),
      session_id_table: orNull(v.xhttp_session_id_table),
      session_id_length: orNull(v.xhttp_session_id_length),
      seq_placement: orNull(v.xhttp_seq_placement),
      seq_key: orNull(v.xhttp_seq_key),
      uplink_data_placement: orNull(v.xhttp_uplink_data_placement),
      uplink_data_key: orNull(v.xhttp_uplink_data_key),
    };
  }
  return { kind: 'tcp' };
}

function buildSecurity(v: OutboundFormValues): SecurityConfig {
  if (v.security === 'tls') {
    return {
      kind: 'tls',
      certificates: [],
      server_name: orNull(v.tls_server_name),
      alpn: v.tls_alpn.length > 0 ? v.tls_alpn : null,
      min_version: null,
      max_version: null,
      cipher_suites: null,
      enable_session_resumption: null,
      reject_unknown_sni: null,
      master_key_log: null,
      ech_server_keys: null,
      ech_config_list: orNull(v.tls_ech_config_list),
      curve_preferences: null,
      fingerprint: orNull(v.tls_fingerprint),
      verify_peer_cert_by_name:
        v.tls_verify_peer_cert_by_name.length > 0 ? v.tls_verify_peer_cert_by_name : null,
      pinned_peer_cert_sha256:
        v.tls_pinned_peer_cert_sha256.length > 0 ? v.tls_pinned_peer_cert_sha256 : null,
      // Inbound-only flag (share-link cert pinning) — irrelevant to an outbound relay.
      self_signed: null,
    };
  }
  if (v.security === 'reality') {
    return {
      kind: 'reality',
      dest: '',
      server_names: [v.reality_server_name.trim()],
      private_key: '',
      public_key: v.reality_public_key.trim(),
      short_ids: [v.reality_short_id.trim()],
      fingerprint: v.reality_fingerprint.trim() || 'chrome',
      // Server-side gates on an inbound; an outbound relay is the client here,
      // so it has no version window of its own to declare.
      min_client_ver: '',
      max_client_ver: '',
      xver: 0,
      spider_x: v.reality_spider_x.trim() || '/',
    };
  }
  return { kind: 'none' };
}

/** Build the typed `CustomOutbound` the API stores. `existing` preserves the
 *  id + created_at on edit; a fresh row mints both. Timestamps are ISO-8601
 *  (the backend stores the array verbatim — no server-side stamping). */
/** The hysteria client's QUIC knobs, or null when the operator set none.
 *  Only the fields a client cares about are surfaced (Brutal caps, keepalive
 *  /idle, receive windows, the Chrome switch); everything else stays at
 *  xray's defaults. */
function buildHyQuic(
  v: OutboundFormValues,
  existing: CustomOutbound | null,
): QuicParams | null {
  const congestion = v.hy_congestion === '' ? null : v.hy_congestion;
  // Not in the form (it bounds streams the SERVER opens, which a client never
  // sees), so whatever an API write stored is carried rather than reset.
  const storedQuic =
    existing?.transport.kind === 'hysteria' ? existing.transport.quic_params : null;
  const maxIncomingStreams = storedQuic?.max_incoming_streams ?? null;
  const anySet =
    congestion !== null ||
    v.hy_bbr_profile !== '' ||
    v.hy_brutal_up_mbps !== null ||
    v.hy_brutal_down_mbps !== null ||
    v.hy_keep_alive_secs !== null ||
    v.hy_max_idle_secs !== null ||
    v.hy_init_stream_window !== null ||
    v.hy_max_stream_window !== null ||
    v.hy_init_conn_window !== null ||
    v.hy_max_conn_window !== null ||
    maxIncomingStreams !== null ||
    v.hy_disable_chrome_parrot ||
    v.hy_disable_pmtud ||
    v.hy_disable_gso ||
    v.hy_disable_stateless_reset ||
    v.hy_brutal_no_loss_comp;
  if (!anySet) return null;
  return {
    congestion,
    bbr_profile: orNull(v.hy_bbr_profile),
    brutal_up_mbps: v.hy_brutal_up_mbps,
    brutal_down_mbps: v.hy_brutal_down_mbps,
    init_stream_receive_window: v.hy_init_stream_window,
    max_stream_receive_window: v.hy_max_stream_window,
    init_conn_receive_window: v.hy_init_conn_window,
    max_conn_receive_window: v.hy_max_conn_window,
    max_incoming_streams: maxIncomingStreams,
    max_idle_timeout_secs: v.hy_max_idle_secs,
    keep_alive_period_secs: v.hy_keep_alive_secs,
    disable_path_mtu_discovery: v.hy_disable_pmtud,
    disable_chrome_parrot: v.hy_disable_chrome_parrot,
    disable_gso: v.hy_disable_gso,
    disable_stateless_reset: v.hy_disable_stateless_reset,
    brutal_disable_loss_compensation: v.hy_brutal_no_loss_comp,
  };
}

/** The protocol block for the two tunnels that carry their own stream layer,
 *  or null for a relay protocol. */
function buildTunnelProtocol(v: OutboundFormValues): CustomOutbound['protocol'] | null {
  if (v.protocol_kind === 'masque') {
    return {
      kind: 'masque',
      private_key: v.ms_private_key.trim(),
      peer_public_key: v.ms_peer_public_key.trim(),
      endpoint: v.ms_endpoint.trim(),
      address: v.ms_address.map((a) => a.trim()).filter(Boolean),
      server_name: v.ms_server_name.trim(),
      http2: v.ms_http2,
      remote_dns: v.ms_remote_dns.map((s) => s.trim()).filter(Boolean),
    };
  }
  return null;
}

export function formToOutbound(
  v: OutboundFormValues,
  existing: CustomOutbound | null,
): CustomOutbound {
  const now = new Date().toISOString();
  const selfContained = isSelfContained(v.protocol_kind);
  return {
    id: existing?.id ?? uuid(),
    tag: v.tag.trim(),
    enabled: v.enabled,
    protocol:
      buildTunnelProtocol(v) ??
      (v.protocol_kind === 'wireguard'
        ? {
            kind: 'wireguard',
            secret_key: v.wg_secret_key.trim(),
            peer_public_key: v.wg_peer_public_key.trim(),
            endpoint: v.wg_endpoint.trim(),
            address: v.wg_address.map((a) => a.trim()).filter(Boolean),
            reserved: parseReserved(v.wg_reserved),
            mtu: v.wg_mtu ?? 0,
            keep_alive: v.wg_keep_alive ?? 0,
            pre_shared_key: v.wg_pre_shared_key.trim(),
            domain_strategy: v.wg_domain_strategy.trim(),
            remote_dns: v.wg_remote_dns.map((s) => s.trim()).filter(Boolean),
            // Carried, not edited: a registered tunnel stays a registered one.
            warp: v.wg_warp,
          }
        : v.protocol_kind === 'hysteria'
          ? { kind: 'hysteria', address: v.address.trim(), port: v.port }
          : {
            kind: 'vless',
            address: v.address.trim(),
            port: v.port,
            id: v.uuid.trim(),
            flow: v.flow,
            reverse_tag: v.reverse_tag.trim(),
            encryption_mode: v.encryption_mode,
            // null out the cipher detail when not using native encryption.
            encryption_xor_mode: v.encryption_mode === 'none' ? null : v.encryption_xor_mode,
            encryption_client_key:
              v.encryption_mode === 'none' ? null : orNull(v.encryption_client_key),
              encryption_padding:
                v.encryption_mode === 'none' ? null : orNull(v.encryption_padding),
            }),
    // Hysteria 2 IS its transport: the password rides on the hysteria transport
    // (where xray's dialer reads it), masquerade is server-only so a client
    // leaves it at the no-op `notfound`, and the QUIC knobs stay at defaults.
    transport:
      v.protocol_kind === 'hysteria'
        ? {
            kind: 'hysteria',
            auth: orNull(v.hysteria_auth),
            udp_idle_timeout: null,
            masquerade: { kind: 'notfound' },
            quic_params: buildHyQuic(v, existing),
            udp_hop: formToHop(v),
          }
        : selfContained
          ? { kind: 'tcp' }
          : buildTransport(v),
    // A WireGuard tunnel dials UDP itself and a MASQUE one builds its own
    // transport and TLS, so the stream layer, its security and the masks are
    // never consulted — the same reason the backend pins them for a
    // registered WARP tunnel. The form shows none of these controls for them
    // either, so what is left here is the VLESS defaults: sending them would
    // store a Reality block with no key on a tunnel that cannot use one, and
    // the save is refused.
    security: selfContained ? { kind: 'none' } : buildSecurity(v),
    // `buildFinalMask` reads only the finalmask_* fields, which OutboundFormValues
    // carries via FinalMaskFormFields — the cast just bridges the wider param type.
    finalmask: selfContained ? { kind: 'none' } : buildFinalMask(v as unknown as InbFormValues),
    // Mux belongs to the same group as the three above: neither tunnel's far
    // end knows what it is, and the form does not offer the switch there —
    // what is left in the field is whatever the previous protocol had.
    mux: selfContained
      ? { enabled: false, concurrency: 0 }
      : { enabled: v.mux_enabled, concurrency: v.mux_concurrency },
    send_through: v.send_through.trim(),
    proxy_tag: v.proxy_tag.trim(),
    created_at: existing?.created_at ?? now,
    updated_at: now,
  };
}

/** Hydrate the flat form from a stored outbound (edit path). */
/** WARP's client id as typed: `1, 2, 3`. Anything that is not three bytes is
 *  passed on as-is for the backend to refuse — silently dropping a stray value
 *  would hide the typo rather than report it. */
function parseReserved(text: string): number[] {
  return text
    .split(/[,\s]+/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => Number(p))
    .filter((n) => Number.isFinite(n));
}

export function outboundToForm(ob: CustomOutbound): OutboundFormValues {
  const d: OutboundFormValues = { ...OUTBOUND_DEFAULTS };
  d.tag = ob.tag;
  d.enabled = ob.enabled;

  if (ob.protocol.kind === 'vless') {
    const p = ob.protocol;
    d.protocol_kind = 'vless';
    d.address = p.address;
    d.port = p.port;
    d.uuid = p.id;
    d.flow = p.flow;
    d.reverse_tag = p.reverse_tag;
    d.encryption_mode = p.encryption_mode;
    d.encryption_xor_mode = p.encryption_xor_mode ?? 'native';
    d.encryption_client_key = p.encryption_client_key ?? '';
    d.encryption_padding = p.encryption_padding ?? '';
  } else if (ob.protocol.kind === 'hysteria') {
    d.protocol_kind = 'hysteria';
    d.address = ob.protocol.address;
    d.port = ob.protocol.port;
  } else if (ob.protocol.kind === 'masque') {
    const p = ob.protocol;
    d.protocol_kind = 'masque';
    d.ms_private_key = p.private_key;
    d.ms_peer_public_key = p.peer_public_key;
    d.ms_endpoint = p.endpoint;
    d.ms_address = p.address;
    d.ms_server_name = p.server_name;
    d.ms_http2 = p.http2;
    d.ms_remote_dns = p.remote_dns;
  } else {
    const p = ob.protocol;
    d.protocol_kind = 'wireguard';
    d.wg_secret_key = p.secret_key;
    d.wg_peer_public_key = p.peer_public_key;
    d.wg_endpoint = p.endpoint;
    d.wg_address = p.address;
    d.wg_reserved = p.reserved.join(', ');
    d.wg_mtu = p.mtu || null;
    d.wg_keep_alive = p.keep_alive || null;
    d.wg_pre_shared_key = p.pre_shared_key;
    d.wg_domain_strategy = p.domain_strategy;
    d.wg_remote_dns = p.remote_dns ?? [];
    d.wg_warp = p.warp;
  }

  const tr = ob.transport;
  // A hysteria transport pairs only with the hysteria protocol; its `network`
  // field has no slot in the VLESS-style transport selector, so map it to tcp
  // and pull the password out into the hysteria-specific field below.
  d.network = tr.kind === 'hysteria' ? 'tcp' : tr.kind;
  if (tr.kind === 'hysteria') {
    d.hysteria_auth = tr.auth ?? '';
    const q = tr.quic_params;
    if (q) {
      d.hy_congestion = q.congestion ?? '';
      d.hy_bbr_profile = q.bbr_profile ?? '';
      d.hy_brutal_up_mbps = q.brutal_up_mbps;
      d.hy_brutal_down_mbps = q.brutal_down_mbps;
      d.hy_keep_alive_secs = q.keep_alive_period_secs;
      d.hy_max_idle_secs = q.max_idle_timeout_secs;
      d.hy_init_stream_window = q.init_stream_receive_window;
      d.hy_max_stream_window = q.max_stream_receive_window;
      d.hy_init_conn_window = q.init_conn_receive_window;
      d.hy_max_conn_window = q.max_conn_receive_window;
      d.hy_disable_chrome_parrot = q.disable_chrome_parrot ?? false;
      d.hy_disable_pmtud = q.disable_path_mtu_discovery;
      d.hy_disable_gso = q.disable_gso ?? false;
      d.hy_disable_stateless_reset = q.disable_stateless_reset ?? false;
      d.hy_brutal_no_loss_comp = q.brutal_disable_loss_compensation ?? false;
    }
    Object.assign(d, hopToForm(tr.udp_hop));
  }
  const toPairs = (h: { [k: string]: string } | null): HeaderPair[] =>
    h ? Object.entries(h).map(([name, value]) => ({ name, value })) : [];
  if (tr.kind === 'ws') {
    d.ws_path = tr.path ?? '/';
    d.ws_host = tr.host ?? '';
    d.ws_headers = toPairs(tr.headers);
    d.ws_heartbeat_period = tr.heartbeat_period ?? null;
  } else if (tr.kind === 'xhttp') {
    d.xhttp_path = tr.path ?? '/';
    d.xhttp_host = tr.host ?? '';
    d.xhttp_mode = tr.mode ?? 'auto';
    d.xhttp_headers = toPairs(tr.headers);
    d.xhttp_x_padding_bytes = tr.x_padding_bytes ?? '';
    d.xhttp_x_padding_obfs_mode = tr.x_padding_obfs_mode ?? false;
    d.xhttp_x_padding_key = tr.x_padding_key ?? '';
    d.xhttp_x_padding_header = tr.x_padding_header ?? '';
    d.xhttp_x_padding_placement = tr.x_padding_placement ?? '';
    d.xhttp_x_padding_method = tr.x_padding_method ?? '';
    d.xhttp_session_placement = tr.session_id_placement ?? '';
    d.xhttp_session_key = tr.session_id_key ?? '';
    d.xhttp_session_id_table = tr.session_id_table ?? '';
    d.xhttp_session_id_length = tr.session_id_length ?? '';
    d.xhttp_seq_placement = tr.seq_placement ?? '';
    d.xhttp_seq_key = tr.seq_key ?? '';
    d.xhttp_uplink_data_placement = tr.uplink_data_placement ?? '';
    d.xhttp_uplink_data_key = tr.uplink_data_key ?? '';
  }

  const s = ob.security;
  d.security = s.kind;
  if (s.kind === 'tls') {
    d.tls_server_name = s.server_name ?? '';
    d.tls_alpn = s.alpn ?? [];
    d.tls_fingerprint = s.fingerprint ?? 'chrome';
    d.tls_verify_peer_cert_by_name = s.verify_peer_cert_by_name ?? [];
    d.tls_pinned_peer_cert_sha256 = s.pinned_peer_cert_sha256 ?? [];
    d.tls_ech_config_list = s.ech_config_list ?? '';
  } else if (s.kind === 'reality') {
    d.reality_server_name = s.server_names[0] ?? '';
    d.reality_public_key = s.public_key;
    d.reality_short_id = s.short_ids[0] ?? '';
    d.reality_fingerprint = s.fingerprint;
    d.reality_spider_x = s.spider_x || '/';
  }

  d.mux_enabled = ob.mux.enabled;
  d.mux_concurrency = ob.mux.concurrency;
  d.send_through = ob.send_through;
  d.proxy_tag = ob.proxy_tag;

  // FinalMask hydration — shares the inbound adapter's mapper.
  hydrateFinalMask(d, ob.finalmask);
  return d;
}
