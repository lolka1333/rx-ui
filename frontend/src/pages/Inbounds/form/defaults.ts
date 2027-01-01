//! Default values for the inbound-form's state store. Used both by
//! Antd's `Form.useForm({ initialValues })` and by the `inboundToForm`
//! adapter — every field a form might touch has an explicit baseline
//! here so the form never sees `undefined`.

import { HOP_DEFAULTS } from '@/lib/udpHop';
import type { FormValues } from './types';

export const DEFAULTS: FormValues = {
  ...HOP_DEFAULTS,
  tag: '',
  port: 443,
  listen: '0.0.0.0',
  // VLESS is the historical default — Hysteria 2 is opt-in for operators
  // who specifically want QUIC obfuscation. Picking it requires real-cert
  // TLS, which most newcomers don't have on hand.
  protocol_kind: 'vless',
  network: 'tcp',
  // Hysteria defaults: empty server-wide auth (per-user auth is the norm),
  // upstream-default UDP idle (None → xray's built-in 60s), and `notfound`
  // masquerade so unauthenticated traffic gets a clean 404 instead of
  // accidentally exposing a directory listing.
  hysteria_auth: '',
  hysteria_udp_idle_timeout: null,
  hysteria_masq_kind: 'notfound',
  hysteria_masq_file_root: '',
  hysteria_masq_proxy_url: '',
  hysteria_masq_proxy_rewrite_host: false,
  hysteria_masq_proxy_insecure: false,
  hysteria_masq_proxy_x_forwarded: false,
  hysteria_masq_string_content: '',
  hysteria_masq_string_status_code: 200,
  // WireGuard: keys stay empty so the backend generates the device pair on
  // create. The subnet mirrors the backend's own default — a /24 out of the
  // private range that rarely collides with a home network.
  wg_secret_key: '',
  wg_public_key: '',
  wg_subnet: '10.66.66.0/24',
  wg_mtu: 1420,
  wg_dns: '1.1.1.1',
  // Full tunnel, minus the v6 default route: the tunnel hands out IPv4 only,
  // so promising `::/0` would send a client's IPv6 traffic nowhere.
  wg_client_allowed_ips: '0.0.0.0/0',
  wg_client_keepalive: 25,
  // WireGuard itself treats a pre-shared key as optional; the panel writes both
  // sides of every config it hands out, so issuing one costs nothing and the
  // default is on.
  wg_issue_preshared_key: true,
  quic_congestion: 'default',
  quic_bbr_profile: '',
  quic_brutal_up_mbps: null,
  quic_brutal_down_mbps: null,
  quic_max_idle_timeout_secs: null,
  quic_keep_alive_period_secs: null,
  quic_init_stream_receive_window: null,
  quic_max_stream_receive_window: null,
  quic_init_conn_receive_window: null,
  quic_max_conn_receive_window: null,
  quic_disable_path_mtu_discovery: false,
  quic_max_incoming_streams: null,
  quic_disable_chrome_parrot: false,
  quic_disable_gso: false,
  quic_disable_stateless_reset: false,
  quic_brutal_disable_loss_compensation: false,
  // Base mode: no flow. XTLS Vision is the recommended add-on for VLESS+Reality
  // but it's still an extra layer the user opts into — match xray's own default
  // (empty flow) so newcomers get a working baseline they can extend.
  vless_flow: 'none',
  security: 'reality',
  // VLESS Encryption defaults: off. When operator enables, defaults to
  // post-quantum ML-KEM-768 + native XOR + 600s session — sensible
  // "just turn it on" baseline.
  vless_encryption_mode: 'none',
  vless_encryption_auth: 'mlkem768',
  vless_encryption_xor_mode: 'native',
  vless_encryption_seconds_from: 600,
  vless_encryption_seconds_to: null,
  vless_encryption_padding: '',
  vless_encryption_server_key: '',
  vless_encryption_client_key: '',
  vless_fallbacks: [],
  reality_dest: 'www.cloudflare.com:443',
  reality_server_names: ['www.cloudflare.com'],
  reality_short_ids: [],
  reality_fingerprint: 'chrome',
  reality_spider_x: '/',
  reality_min_client_ver: '',
  reality_max_client_ver: '',
  reality_xver: 0,
  reality_private_key: '',
  reality_public_key: '',
  ws_path: '/',
  ws_host: '',
  ws_headers: [],
  ws_accept_proxy_protocol: false,
  ws_heartbeat_period: null,
  // No certs by default — the operator adds at least one before flipping
  // security to "tls". The form validation enforces that the array is
  // non-empty when security=tls (backend would otherwise reject the save).
  tls_certificates: [],
  tls_server_name: '',
  // Default ALPN = http/1.1 only. h2 must come BEFORE http/1.1 in the
  // negotiation order or it's never used; but `h2` over WebSocket is
  // impossible (WS upgrade is HTTP/1.1-only), so defaulting to ["h2","http/1.1"]
  // would silently break WS+TLS. Operators using XHTTP add `h2` explicitly.
  tls_alpn: ['http/1.1'],
  tls_fingerprint: 'chrome',
  tls_min_version: '',
  tls_max_version: '',
  tls_cipher_suites: [],
  tls_enable_session_resumption: false,
  tls_reject_unknown_sni: false,
  tls_self_signed: false,
  tls_master_key_log: '',
  tls_ech_server_keys: '',
  tls_ech_config_list: '',
  tls_curve_preferences: [],
  xhttp_path: '/upload',
  xhttp_host: '',
  xhttp_mode: 'auto',
  xhttp_headers: [],
  xhttp_x_padding_bytes: '',
  xhttp_no_grpc_header: false,
  xhttp_no_sse_header: false,
  xhttp_sc_max_each_post_bytes: '',
  xhttp_sc_min_posts_interval_ms: '',
  xhttp_sc_max_buffered_posts: null,
  xhttp_sc_stream_up_server_secs: '',
  xhttp_xmux_max_concurrency: '',
  xhttp_xmux_max_connections: '',
  xhttp_xmux_c_max_reuse_times: '',
  xhttp_xmux_h_max_request_times: '',
  xhttp_xmux_h_max_reusable_secs: '',
  xhttp_xmux_h_keep_alive_period: null,
  xhttp_x_padding_obfs_mode: false,
  xhttp_x_padding_key: '',
  xhttp_x_padding_header: '',
  xhttp_x_padding_placement: '',
  xhttp_x_padding_method: '',
  xhttp_uplink_http_method: '',
  xhttp_session_placement: '',
  xhttp_session_key: '',
  xhttp_session_id_table: '',
  xhttp_session_id_length: '',
  xhttp_seq_placement: '',
  xhttp_seq_key: '',
  xhttp_uplink_data_placement: '',
  xhttp_uplink_data_key: '',
  xhttp_uplink_chunk_size: '',
  xhttp_server_max_header_bytes: null,
  xhttp_h2_params: '',
  // Base mode: sniffing off (matches xray's own default). The
  // dest_override preset stays as a sane starting point for the moment
  // the operator decides to enable sniffing for domain-based routing.
  sniffing_enabled: false,
  sniffing_dest_override: ['http', 'tls', 'fakedns'],
  sniffing_route_only: false,
  sniffing_metadata_only: false,
  sniffing_domains_excluded: [],
  sniffing_ips_excluded: [],
  // FinalMask off by default — adding obfuscation only makes sense
  // when the operator has a concrete reason (active DPI, censorship).
  // The sudoku sub-fields are pre-filled with xray's documented
  // defaults so flipping `kind` works without extra clicks beyond
  // setting the password.
  finalmask_kind: 'none',
  finalmask_sudoku_password: '',
  finalmask_sudoku_ascii: 'prefer_entropy',
  finalmask_sudoku_custom_tables: [],
  finalmask_sudoku_padding_min: null,
  finalmask_sudoku_padding_max: null,
  // The password is minted when the mask is picked: every inbound needs its own.
  finalmask_tsudoku_password: '',
  finalmask_tsudoku_padding_rate: 0.2,
  finalmask_tsudoku_low_entropy: false,
  // Fragment / noise sub-fields pre-filled with safe-default ranges
  // (length 100..200 is the documented xray sensible-default; rand 5..10
  // bytes for noise is enough to break common QUIC-fingerprint rules).
  // Operator can override; empty (null) means "use xray's own default".
  // tlshello is the sensible default: fragmenting the ClientHello is what
  // defeats handshake-severing DPI; it maps to packets=(0,1) on the wire.
  finalmask_fragment_packets_mode: 'tlshello',
  finalmask_fragment_packets_from: null,
  finalmask_fragment_packets_to: null,
  finalmask_fragment_lengths: '100-200',
  finalmask_fragment_delays: '',
  // One seeded noise item — the common "5..10 random bytes per datagram"
  // pattern that masks QUIC long-header detection. Operator can add more
  // items (each a literal prefix or a random range, with an optional delay).
  finalmask_noise_items: [
    { packet_hex: '', rand_min: 5, rand_max: 10, delay_min: null, delay_max: null },
  ],
  finalmask_salamander_password: '',
  finalmask_xmc_hostname: '',
  finalmask_xmc_password: '',
  // One blank row so the list editor never renders empty — the operator types
  // a nickname into it and presses resolve.
  finalmask_xmc_profiles: [
    { username: '', uuid: '', textures_value: '', textures_signature: '' },
  ],
  finalmask_xicmp_allowed_client_ips: [],
  finalmask_xicmp_server_ips: [],
  finalmask_xicmp_dgram: false,
  // Sockopt off by default — empty trusted list + null keepalive + no
  // mptcp means `buildSockopt` returns an all-empty SocketOpt, the
  // backend's `is_active` skips it, and xray gets no sockopt block.
  sockopt_trusted_x_forwarded_for: [],
  sockopt_tcp_keep_alive_interval: null,
  sockopt_tcp_keep_alive_idle: null,
  sockopt_tcp_mptcp: false,
  sockopt_accept_proxy_protocol: false,
  sockopt_tcp_fast_open: null,
  sockopt_v6only: false,
};
