//! `FinalMask` — xray's last-stage wire-level obfuscation that wraps
//! socket bytes AFTER the TLS/Reality handshake completes. The chosen
//! variant lands in `StreamConfig.tcpmasks` and/or `.udpmasks`; the
//! orchestrator picks slots from `to_typed_message`'s returned scope.
//!
//! **Symmetric configuration is mandatory.** The variants do a stateful
//! handshake (sudoku derives lookup tables from the password; mismatch
//! → server drops the connection). The matching settings ship to the
//! client via the share-link's `fm=` parameter so v2rayN / Hiddify /
//! sing-box pick them up automatically when importing a subscription.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::xray::proto::xray::common::serial::TypedMessage;

/// Tagged-enum operator-facing `FinalMask` configuration. `None` is the
/// "no obfuscation" default — the column is non-nullable but its
/// default JSON blob always decodes to `Self::None`.
///
/// Per-variant transport scope (xray dispatches on the actual socket
/// type at handshake time):
///   * `Sudoku`   — both TCP and UDP. Same Config goes into both
///     `tcpmasks` and `udpmasks`.
///   * `Tsudoku`  — both, the same way. The two never meet in one core; see
///     [`core_has_kind`].
///   * `Fragment` — TCP, but CLIENT-ONLY. It's asymmetric (the client
///     fragments its own `ClientHello`; the server just reassembles over
///     TCP), so the orchestrator deliberately does NOT add it to the
///     server's `tcpmasks` — it only rides the share-link's `fm=`. A
///     server-side fragment wrapper would be pointless and, under Reality,
///     panics xray (`fragmentConn is not reality.CloseWriteConn`).
///   * `Noise`    — UDP only. Populates only `udpmasks`; ignored for
///     vless/reality TCP inbounds. Most useful for QUIC/Hysteria
///     where a noise prefix breaks fingerprinting.
///   * `Xicmp`    — UDP only, and the one variant whose two ends are told
///     different things: xray's single `IPs` field means "clients let in" on
///     the server and "addresses to ping" on the client, so the params keep
///     a list for each (see [`XicmpParams`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "lowercase")]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub enum FinalMask {
    /// No obfuscation — `streamSettings.finalmask` is omitted in the
    /// xray config and the share-link gets no `fm=` parameter.
    #[default]
    None,
    /// Sudoku finalmask (`xray.transport.internet.finalmask.sudoku`).
    /// Derives a lookup table from `password` and obfuscates payload
    /// with optional ASCII-entropy preference + variable padding.
    Sudoku(SudokuParams),
    /// Tsudoku finalmask (`xray.transport.internet.finalmask.tsudoku`), which
    /// replaced sudoku in xray v26.12.31 and does not talk to it. Keyed by a
    /// UUID; the opening bytes go out as printable ASCII, the rest under tables
    /// that differ per connection and direction.
    Tsudoku(TsudokuParams),
    /// Fragment finalmask (`xray.transport.internet.finalmask.fragment`).
    /// Splits TCP payloads into random-sized chunks with small inter-
    /// chunk delays — defeats simple SNI-watching DPI that needs the
    /// whole `ClientHello` in one segment to match a rule.
    Fragment(FragmentParams),
    /// Noise finalmask (`xray.transport.internet.finalmask.noise`).
    /// Prepends short random byte sequences to UDP datagrams — masks
    /// QUIC fingerprints (well-known long-header byte patterns) as a
    /// cheap pass over surface DPI.
    Noise(NoiseParams),
    /// Salamander finalmask (`xray.transport.internet.finalmask.salamander`) —
    /// Hysteria 2's native password-keyed UDP obfuscation. UDP-only, so it
    /// applies to Hysteria/QUIC inbounds. Unlike the others it rides the
    /// hysteria2 share-link as the STANDARD `obfs=salamander&obfs-password=…`
    /// (not `fm=`), so non-xray clients (sing-box, `NekoBox`, official hysteria)
    /// pick it up too.
    Salamander(SalamanderParams),
    /// XMC finalmask (`xray.transport.internet.finalmask.xmc`) — masquerade as
    /// vanilla Minecraft. The client performs a real MC login in the clear,
    /// both sides switch to AES-CFB8, and the tunnel is then sliced into
    /// `xmc:data` custom-payload packets with padding shaped like a genuine
    /// 26.1.2 session. TCP only, and symmetric: unlike Fragment it MUST be on
    /// the server too, or nothing lines up.
    Xmc(XmcParams),
    /// XICMP finalmask (`xray.transport.internet.finalmask.xicmp`) — carry the
    /// UDP transport inside ICMP Echo, so on the wire it is ping traffic. The
    /// client sends Echo Requests whose payload opens with a random 8-byte
    /// client id; the server answers with Echo Replies reusing the request's
    /// id and seq. Both wrappers throw away the UDP socket they are handed and
    /// open an ICMP one instead — raw on the server, always, which needs
    /// `CAP_NET_RAW`. UDP only.
    Xicmp(XicmpParams),
}

/// One Minecraft account the mask can present. These are real session-server
/// values: an invented profile still connects (the server checks nothing), but
/// the disguise stops being convincing — the signature won't verify against
/// Mojang's key, which is exactly what someone probing the port would check.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct XmcProfile {
    /// Minecraft username. xray validates `^[A-Za-z0-9_]{3,16}$`.
    pub username: String,
    /// Account UUID, canonical hyphenated form.
    pub uuid: String,
    /// `value` of the signed `textures` property.
    pub textures_value: String,
    /// `signature` of that property. Both halves are required.
    pub textures_signature: String,
}

/// XMC knobs. `hostname` and `password` are operator-facing; the keypair is
/// derived from the password and filled in on save.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct XmcParams {
    /// Server address the fake handshake announces. Empty ≡ the real host the
    /// client dialled, which is what a genuine client would send anyway.
    #[serde(default)]
    pub hostname: String,
    /// Shared secret. Also the seed of the RSA keypair, so changing it
    /// invalidates every client that has the old one. xray encrypts
    /// `verifyToken + password` under a 1024-bit key with PKCS#1 v1.5
    /// padding, which caps this at 113 bytes.
    pub password: String,
    /// At least one; the client picks one at random per connection.
    #[serde(default)]
    pub profiles: Vec<XmcProfile>,
    /// PKCS#1 DER of the password-derived private key, base64. DERIVED, not
    /// operator input: `xray::xmc::derive_keypair` fills both of these on
    /// save, and every save re-derives, so a changed password can't leave a
    /// stale key behind. `#[ts(skip)]` keeps them out of the generated TS
    /// type so the form neither renders nor round-trips them — note that this
    /// affects the TYPE only: the same serde impl writes the DB blob and the
    /// API response, so the response does carry them. That costs nothing here,
    /// since the password they are derived from is on the same screen.
    ///
    /// They have to be stored because xray's runtime does not derive: it
    /// fails the connection outright on an empty key, and only xray's JSON
    /// parser (which the panel bypasses, pushing protobuf over gRPC) knows
    /// how to compute one.
    #[serde(default)]
    #[ts(skip)]
    pub rsa_private_key: String,
    /// PKIX DER of the matching public key, base64. Same provenance.
    #[serde(default)]
    #[ts(skip)]
    pub rsa_public_key: String,
}

/// Knobs surfaced to the operator. Mirrors the upstream proto field
/// names (`snake_case` Rust ↔ camelCase JSON) so the JSON round-trips
/// cleanly into xray's parser when we build the share-link payload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct SudokuParams {
    /// Shared secret. Required; empty string is treated as "disabled"
    /// downstream by the orchestrator (we just don't emit the mask).
    pub password: String,
    /// `prefer_entropy` (default) or `prefer_ascii`. Empty ≡ default.
    pub ascii: String,
    /// Optional custom lookup table override (advanced — leave empty
    /// for the built-in default).
    pub custom_table: String,
    /// Min padding bytes per packet. Empty ≡ xray default.
    #[ts(type = "number | null")]
    pub padding_min: Option<u32>,
    /// Max padding bytes per packet. Empty ≡ xray default.
    #[ts(type = "number | null")]
    pub padding_max: Option<u32>,
    /// Optional list of additional lookup tables (advanced).
    pub custom_tables: Vec<String>,
}

/// Tsudoku finalmask knobs (xray-core v26.12.31).
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct TsudokuParams {
    /// Shared secret, and it must be a UUID: its 16 bytes ARE the key.
    pub password: String,
    /// Padding symbols per data symbol, 0 to 1. Traffic grows to about
    /// 1.25 × (1 + rate) of what it was.
    pub padding_rate: f64,
    /// The layout with fewer set bits per byte instead of the dense one.
    pub low_entropy: bool,
}

impl TsudokuParams {
    /// The key, or `None` when the password is not a UUID. Read the way xray's
    /// own conf parser reads it (`google/uuid`), because that is what parses
    /// the same string out of a share link on the client.
    pub fn uuid(&self) -> Option<uuid::Uuid> {
        uuid::Uuid::parse_str(self.password.trim()).ok()
    }

    /// `Tsudoku.Build` in `infra/conf/transport_finalmask.go`, which a config
    /// pushed over gRPC never passes through.
    pub fn validate(&self) -> Result<(), String> {
        if self.uuid().is_none() {
            return Err("tsudoku: the password must be a UUID".to_owned());
        }
        if !(0.0..=1.0).contains(&self.padding_rate) {
            return Err("tsudoku: the padding rate must be between 0 and 1".to_owned());
        }
        Ok(())
    }

    fn proto_bytes(&self) -> Vec<u8> {
        use crate::xray::proto::xray::transport::internet::finalmask::tsudoku::Config;
        use prost::Message as _;
        let config = Config {
            key: self.uuid().map_or_default(|u| u.as_bytes().to_vec()),
            padding_rate: self.padding_rate,
            low_entropy: self.low_entropy,
        };
        config.encode_to_vec()
    }
}

/// Fragment finalmask knobs (xray-core v26.6.22 #6334). `lengths`/`delays`
/// are PER-SEGMENT parallel arrays: segment `i` is `lengths_min[i]..
/// lengths_max[i]` bytes long and is followed by a `delays_min[i]..
/// delays_max[i]` ms pause; the last entry repeats for all further segments.
/// `packets` selects which packets to fragment (0/1 ≡ the `tlshello`
/// shortcut). Empty arrays ≡ "use xray's default". xray rejects a final
/// `lengths` entry whose min is 0, so the active form keeps a positive last
/// min.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct FragmentParams {
    #[ts(type = "number | null")]
    pub packets_from: Option<i64>,
    #[ts(type = "number | null")]
    pub packets_to: Option<i64>,
    /// Per-segment chunk-length range, min side. Paired index-for-index with
    /// `lengths_max`.
    #[ts(type = "number[]")]
    pub lengths_min: Vec<i64>,
    #[ts(type = "number[]")]
    pub lengths_max: Vec<i64>,
    /// Per-segment inter-chunk delay range in ms, min side. Paired with
    /// `delays_max`.
    #[ts(type = "number[]")]
    pub delays_min: Vec<i64>,
    #[ts(type = "number[]")]
    pub delays_max: Vec<i64>,
    #[ts(type = "number | null")]
    pub max_split_min: Option<i64>,
    #[ts(type = "number | null")]
    pub max_split_max: Option<i64>,
}

/// One noise item. xray builds a datagram prefix from EITHER a literal
/// `packet` (hex) OR `rand_min..rand_max` random bytes — never both on the
/// same item (xray's conf parser errors on `len(packet) > 0 && rand.To > 0`).
/// `rand_range_min/max` (the byte-value range) is pinned to xray's 0..255
/// conf default at build time. `delay_min..delay_max` is an optional per-item
/// pause (ms) before the item is emitted; `0..0` ≡ no delay.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct NoiseItem {
    /// Hex-encoded literal prefix bytes. Empty ≡ random-bytes mode.
    #[serde(default)]
    pub packet_hex: String,
    /// Random byte count appended when there's no literal prefix.
    #[serde(default)]
    #[ts(type = "number | null")]
    pub rand_min: Option<i64>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub rand_max: Option<i64>,
    /// Per-item send delay (ms). `0..0` ≡ no delay.
    #[serde(default)]
    #[ts(type = "number | null")]
    pub delay_min: Option<i64>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub delay_max: Option<i64>,
}

impl NoiseItem {
    /// True when the item contributes a prefix — a literal packet or a
    /// positive random count. Blank rows (empty packet, no/zero rand) are
    /// dropped at build time so an unfinished UI row is a no-op.
    pub(crate) fn is_active(&self) -> bool {
        !self.packet_hex.trim().is_empty()
            || self.rand_min.is_some_and(|v| v > 0)
            || self.rand_max.is_some_and(|v| v > 0)
    }

    /// A literal packet and a random count are mutually exclusive; the
    /// literal wins so server (proto) and client (`fm=` conf) agree.
    pub(crate) fn has_literal(&self) -> bool {
        !self.packet_hex.trim().is_empty()
    }

    /// Random-length range `(lo, hi)`, clamped to `0..=NOISE_MAX_BYTES` and
    /// sorted. A literal item contributes no random bytes → `(0, 0)`.
    ///
    /// The clamp is the build-time safety net: `validate_noise` rejects
    /// out-of-range values on write, but a legacy row hand-crafted BEFORE that
    /// validation existed is rebuilt on every reconcile without re-validation —
    /// clamping here means such residue can never reach xray as a negative
    /// length (`make([]byte, RandBetween(neg))` panics the shared process) or a
    /// multi-GB allocation. The sort mirrors xray's client `Int32Range`
    /// `ensureOrder` so a partially-filled pair yields the SAME range on the
    /// server proto and in the client `fm=`. (`crypto.RandBetween` itself swaps
    /// inverted bounds, so the sort is for symmetry, not to avoid a panic.)
    pub(crate) fn rand_range(&self) -> (i64, i64) {
        if self.has_literal() {
            return (0, 0);
        }
        clamped_range(self.rand_min, self.rand_max, NOISE_MAX_BYTES)
    }

    /// Per-item send-delay range `(lo, hi)` in ms, clamped to `0..=NOISE_MAX_TIME`
    /// and sorted (see [`Self::rand_range`] — the clamp keeps a legacy huge/negative
    /// delay from overflowing xray's `time.Duration`).
    pub(crate) fn delay_range(&self) -> (i64, i64) {
        clamped_range(self.delay_min, self.delay_max, NOISE_MAX_TIME)
    }

    /// Canonical lowercase, even-length hex of the literal prefix — the SAME
    /// bytes [`decode_hex_relaxed`] feeds into the server proto, re-encoded.
    /// The operator may type `0x`, colons, commas or whitespace (the UI regex
    /// and tooltip invite it), but xray's client parses `fm=` `packet` via a
    /// STRICT `hex.DecodeString` that rejects all of those and odd lengths — so
    /// the share-link must ship clean hex or the client fails to load the node.
    pub(crate) fn packet_hex_canonical(&self) -> String {
        use std::fmt::Write as _;
        let bytes = decode_hex_relaxed(&self.packet_hex);
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            // Infallible: writing to a String never errors.
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

/// Noise finalmask knobs. xray's wire shape is a list of `Item`s plus a
/// reset interval (rotates which item is used between datagrams). We expose
/// the full item list with per-item random-length and delay ranges — covers
/// both the common "N random bytes per datagram" QUIC-masking case and
/// multi-item sequences (e.g. a literal fake-handshake item followed by a
/// random-filler item, each with its own delay).
///
/// Older rows stored a single item inline (`packet_hex`/`rand_min`/`rand_max`
/// at the top level). The hand-written [`Deserialize`] (below) folds that
/// legacy shape into `items` DURING deserialization via [`NoiseParamsRepr`],
/// so EVERY read path (API GET, config-gen reconcile, share-link, and request
/// bodies) sees one shape with no per-call-site `normalize()` to forget — no
/// data migration needed, and the serialized form is always the new `items[]`
/// layout.
#[derive(Debug, Clone, Default, Serialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct NoiseParams {
    /// Ordered list of noise items applied per datagram.
    pub items: Vec<NoiseItem>,
    /// Datagram count after which xray rotates noise state. `0..0` ≡ xray
    /// default. Not surfaced in the UI (pinned null → 0).
    #[ts(type = "number | null")]
    pub reset_min: Option<i64>,
    #[ts(type = "number | null")]
    pub reset_max: Option<i64>,
}

/// Deserialize-only wire form accepting BOTH the current `items[]` layout and
/// the legacy single-item inline shape (`packet_hex`/`rand_min`/`rand_max` at
/// the top level). Converted to [`NoiseParams`] via `From`, which folds a
/// legacy inline item into `items`. Not `TS`-exported and never serialized —
/// [`NoiseParams`] itself owns the (clean) output shape.
#[derive(Deserialize)]
struct NoiseParamsRepr {
    #[serde(default)]
    items: Vec<NoiseItem>,
    #[serde(default)]
    reset_min: Option<i64>,
    #[serde(default)]
    reset_max: Option<i64>,
    // legacy single-item inline fields
    #[serde(default)]
    packet_hex: Option<String>,
    #[serde(default)]
    rand_min: Option<i64>,
    #[serde(default)]
    rand_max: Option<i64>,
}

impl From<NoiseParamsRepr> for NoiseParams {
    fn from(r: NoiseParamsRepr) -> Self {
        let mut items = r.items;
        // Fold a legacy inline item into the list only when the new `items[]`
        // field is absent/empty, so a genuine new-shape blob is never
        // double-counted. A fully-blank legacy draft (all None) folds to no
        // item — harmless.
        if items.is_empty()
            && (r.packet_hex.is_some() || r.rand_min.is_some() || r.rand_max.is_some())
        {
            let packet_hex = r.packet_hex.unwrap_or_default();
            // The old UI seeded a random count ALONGSIDE a literal packet, but
            // the semantics are "packet wins". Drop the now-ignored rand as we
            // fold so the row self-heals to the clean single-meaning shape (and
            // the form no longer shows a misleading random range for a literal).
            let has_literal = !packet_hex.trim().is_empty();
            items.push(NoiseItem {
                rand_min: if has_literal { None } else { r.rand_min },
                rand_max: if has_literal { None } else { r.rand_max },
                packet_hex,
                delay_min: None,
                delay_max: None,
            });
        }
        Self {
            items,
            reset_min: r.reset_min,
            reset_max: r.reset_max,
        }
    }
}

impl NoiseParams {
    /// Reset interval `(lo, hi)` in seconds, clamped to `0..=NOISE_MAX_TIME` and
    /// sorted (see [`NoiseItem::rand_range`]). Not exposed in the UI (always
    /// `(0, 0)` from the panel); the clamp neutralizes a legacy hand-crafted
    /// blob whose huge reset would overflow xray's `time.Duration` (turning
    /// noise into per-datagram spam), and keeps the proto and `fm=` identical.
    pub(crate) fn reset_range(&self) -> (i64, i64) {
        clamped_range(self.reset_min, self.reset_max, NOISE_MAX_TIME)
    }
}

impl<'de> Deserialize<'de> for NoiseParams {
    /// Deserialize via [`NoiseParamsRepr`] so a legacy single-item blob folds
    /// into `items` on EVERY read path. Hand-written rather than
    /// `#[serde(from = "NoiseParamsRepr")]` so `#[derive(TS)]`'s serde-compat
    /// parser doesn't emit "failed to parse serde attribute" on a container
    /// attribute it can't read.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        NoiseParamsRepr::deserialize(deserializer).map(Self::from)
    }
}

/// Max bytes for a noise random-length or literal packet — the IPv4 UDP
/// payload ceiling (65535 − 20 IP − 8 UDP). Beyond this the junk datagram
/// can't be sent and the client's int32 range would wrap.
const NOISE_MAX_BYTES: i64 = 65_507;
/// Max for a per-item delay (ms) or the reset interval (seconds) — a generous
/// ceiling that keeps xray's `time.Duration` math from overflowing.
const NOISE_MAX_TIME: i64 = 65_535;

impl FinalMask {
    /// XICMP address lists must hold IP addresses and nothing else. This is
    /// not cosmetic: inbounds reach xray over gRPC, which skips the JSON
    /// parser's `netip.ParseAddr` check, and the server then reads the list
    /// with `netip.MustParseAddr` (`finalmask/xicmp/server_oob.go`) — one typo
    /// panics the whole process. A no-op for every other variant.
    pub fn validate_xicmp(&self) -> Result<(), String> {
        let Self::Xicmp(p) = self else {
            return Ok(());
        };
        for (side, list) in [
            ("allowed client", &p.allowed_client_ips),
            ("server", &p.server_ips),
        ] {
            for raw in list {
                let addr = raw.trim();
                if !addr.is_empty() && addr.parse::<std::net::IpAddr>().is_err() {
                    return Err(format!(
                        "XICMP {side} address '{addr}' is not an IP address: ICMP has no ports and no host names"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Per-item Noise invariants that BOTH the inbound and outbound write paths
    /// must enforce before the config reaches xray — the two paths feed the
    /// SAME process, and a bad value panics or crash-loops it (`make([]byte,
    /// RandBetween(neg))`, a giant allocation, or a `time.Duration` overflow
    /// that turns noise into per-datagram spam). Returns a human-readable
    /// message the caller wraps in its own error type; a no-op for non-Noise.
    ///
    /// The UI clamps these (`InputNumber` `min=0`, a hex regex), so this mainly
    /// guards a hand-crafted API body — but it lives here, not in one handler,
    /// precisely so neither path can skip it.
    pub fn validate_noise(&self) -> Result<(), String> {
        let Self::Noise(p) = self else {
            return Ok(());
        };
        // Reset is SECONDS in xray (`Duration(reset) * time.Second`); a huge or
        // negative value overflows the duration → noise rotates every datagram.
        for v in [p.reset_min, p.reset_max].into_iter().flatten() {
            if !(0..=NOISE_MAX_TIME).contains(&v) {
                return Err(format!(
                    "Noise reset interval must be between 0 and {NOISE_MAX_TIME} seconds."
                ));
            }
        }
        for (i, it) in p.items.iter().enumerate() {
            let n = i + 1;
            // A literal packet and a random count are mutually exclusive in
            // xray, and the panel resolves that with "packet wins" EVERYWHERE
            // (the build accessors zero rand for a literal item, the `fm=`
            // encoder emits only the packet, share-link import nulls rand, and
            // the UI tooltip says rand is ignored). So we do NOT reject the
            // combination — that would 400 both the old UI's normal output
            // (which seeded rand alongside a literal) on any later edit and the
            // default literal flow. We just validate each field on its own.
            let has_literal = !it.packet_hex.trim().is_empty();
            // A non-empty literal must decode to ≥1 byte of even-length valid
            // hex; otherwise the relaxed build-time decoder would ship an empty
            // (no-op) or silently-truncated packet — and xray's client hex
            // decoder is strict.
            if has_literal {
                let Some(bytes) = decode_hex_strict(&it.packet_hex) else {
                    return Err(format!(
                        "Noise item {n}: the literal packet must be an even number of \
                         hex digits (0-9a-f)."
                    ));
                };
                if bytes.is_empty() {
                    return Err(format!(
                        "Noise item {n}: the literal packet has no hex bytes."
                    ));
                }
                if !matches!(i64::try_from(bytes.len()), Ok(len) if len <= NOISE_MAX_BYTES) {
                    return Err(format!(
                        "Noise item {n}: the literal packet is too long (max {NOISE_MAX_BYTES} bytes)."
                    ));
                }
            }
            for v in [it.rand_min, it.rand_max].into_iter().flatten() {
                if !(0..=NOISE_MAX_BYTES).contains(&v) {
                    return Err(format!(
                        "Noise item {n}: random length must be between 0 and {NOISE_MAX_BYTES}."
                    ));
                }
            }
            for v in [it.delay_min, it.delay_max].into_iter().flatten() {
                if !(0..=NOISE_MAX_TIME).contains(&v) {
                    return Err(format!(
                        "Noise item {n}: delay must be between 0 and {NOISE_MAX_TIME} ms."
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Salamander finalmask knobs. Hysteria 2's obfs is a single shared
/// password; the packet-size window (Gecko variant) is left at xray's
/// default for v1.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct SalamanderParams {
    /// Shared obfuscation password. Required; empty ≡ disabled (the
    /// orchestrator emits no mask, and the share-link omits `obfs=`).
    pub password: String,
}

/// XICMP finalmask knobs.
///
/// xray reads one `IPs` field on both sides and means opposite things by it,
/// which is why there are two lists here rather than one. Read in
/// `finalmask/xicmp`: the server checks the SOURCE address of every Echo
/// Request against it (an allowlist of clients), while the client picks the
/// address it pings from it. Shipping the server's list in the share link
/// would have clients pinging one another.
#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/finalmask.ts")]
pub struct XicmpParams {
    /// Server side: only Echo Requests from these addresses are served. Empty
    /// lets anyone in — the usual choice, since clients sit on dynamic IPs.
    #[serde(default)]
    pub allowed_client_ips: Vec<String>,
    /// Client side: the server's own addresses, which the client pings. ICMP
    /// has neither ports nor names, so a share link that points at a domain
    /// needs these; one that points at an IP can leave them empty.
    #[serde(default)]
    pub server_ips: Vec<String>,
    /// Client side: an unprivileged ping socket instead of a raw one. Only
    /// Linux and Darwin have those (`golang.org/x/net/icmp`); a Windows client
    /// has to stay raw, which means running elevated. The server ignores it.
    #[serde(default)]
    pub dgram: bool,
}

impl XicmpParams {
    /// The addresses a client pings, trimmed the way xray parses them. The
    /// only one of the two lists that may leave the panel.
    pub fn client_ips(&self) -> Vec<String> {
        trimmed_addresses(&self.server_ips)
    }

    /// The `ips` a share link should carry for a link that connects to
    /// `link_host`, or `None` to leave the key out.
    ///
    /// With no `ips` the xray client pings the address it dials — the link
    /// host, already resolved if it is a domain (`xicmp/client.go` `WriteTo`
    /// takes the IP of the `UDPAddr`). So the list only says something when
    /// the link points at an IP literal that is not in it. Everywhere else it
    /// is dropped, and not just for brevity: `V2Box` (iOS) rewrites a present
    /// `ips` array into a string and the core then refuses the whole config.
    pub fn share_ips(&self, link_host: &str) -> Option<Vec<String>> {
        let ips = self.client_ips();
        let host: std::net::IpAddr = link_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()?;
        let listed = ips
            .iter()
            .any(|ip| ip.parse::<std::net::IpAddr>().is_ok_and(|ip| ip == host));
        (!ips.is_empty() && !listed).then_some(ips)
    }

    /// The XICMP proto for one end of the connection — see the struct docs for
    /// why the two ends read different lists.
    fn proto_bytes(&self, client_side: bool) -> Vec<u8> {
        use crate::xray::proto::xray::transport::internet::finalmask as fm;
        use prost::Message as _;
        let config = if client_side {
            fm::xicmp::Config {
                dgram: self.dgram,
                i_ps: self.client_ips(),
            }
        } else {
            // The server always listens raw; DGRAM is a client-only switch.
            fm::xicmp::Config {
                dgram: false,
                i_ps: trimmed_addresses(&self.allowed_client_ips),
            }
        };
        config.encode_to_vec()
    }
}

/// Which socket-side(s) a variant applies to.
///
/// The TCP case splits in two because the two TCP masks want opposite things.
/// Fragment is asymmetric — the client chops up its own `ClientHello` and the
/// server just reads a normal stream — so putting it server-side would be
/// pointless (and, under Reality, fatal). XMC is a handshake both ends have to
/// perform. One flag could not express both, and conflating them is how a
/// symmetric mask silently ends up on the client only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalMaskScope {
    /// TCP, client side only.
    TcpClientOnly,
    /// TCP, both sides.
    Tcp,
    Udp,
    Both,
}

impl FinalMask {
    /// Stable variant tag used both as the `kind` discriminator
    /// (serde tag, share-link JSON `"type"`) and as the leaf of the
    /// xray proto type-URL (`xray.transport.internet.finalmask.<kind>.Config`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sudoku(_) => "sudoku",
            Self::Tsudoku(_) => "tsudoku",
            Self::Fragment(_) => "fragment",
            Self::Noise(_) => "noise",
            Self::Salamander(_) => "salamander",
            Self::Xmc(_) => "xmc",
            Self::Xicmp(_) => "xicmp",
        }
    }

    /// "The operator picked this mask", judged only by what a form can send.
    ///
    /// Differs from [`Self::is_active`] for XMC alone, and the difference is
    /// load-bearing: XMC's keys are derived server-side, so on the create path
    /// they do not exist yet when the request is validated. A gate written
    /// against `is_active` is therefore dead for XMC — it let a QUIC inbound
    /// save a TCP-only mask that would never run, which is the exact failure
    /// the matrix exists to prevent. Anything that decides "should this be
    /// checked" must ask this; anything that decides "can this be built" must
    /// ask `is_active`.
    pub fn is_configured(&self) -> bool {
        match self {
            Self::Xmc(p) => !p.password.trim().is_empty() && !p.profiles.is_empty(),
            other => other.is_active(),
        }
    }

    /// True when this variant has everything it needs to become a mask in the
    /// running config — operator input AND server-derived material.
    pub fn is_active(&self) -> bool {
        match self {
            Self::None => false,
            Self::Sudoku(p) => !p.password.trim().is_empty(),
            // Without a key the core refuses every connection.
            Self::Tsudoku(p) => p.uuid().is_some(),
            // Fragment is active once a positive chunk length is configured;
            // a packets-only form has no chunk size to split to and xray
            // rejects a zero final length anyway.
            Self::Fragment(p) => p.lengths_min.iter().chain(&p.lengths_max).any(|&v| v > 0),
            // Noise is active when at least one item contributes a prefix
            // (literal packet or a non-zero random byte count).
            Self::Noise(p) => p.items.iter().any(NoiseItem::is_active),
            // Salamander is active once a password is set.
            Self::Salamander(p) => !p.password.trim().is_empty(),
            // XICMP has nothing mandatory: both lists may be empty (anyone in,
            // ping the address the link already carries) and `dgram` defaults.
            Self::Xicmp(_) => true,
            // XMC needs all three: a password, someone to log in as, and the
            // keypair derived from that password. The keys are checked too so
            // a half-written row can never reach xray — it would not fail
            // loudly, it would hand out an inbound whose every handshake dies.
            Self::Xmc(p) => {
                !p.password.trim().is_empty()
                    && !p.profiles.is_empty()
                    && !p.rsa_private_key.is_empty()
                    && !p.rsa_public_key.is_empty()
            }
        }
    }

    /// Which socket(s) this mask is wrapped around, i.e. which of xray's two
    /// registries it is loaded from. A property of the variant alone, so it
    /// can be asked before the mask is filled in — the ALPN gate in
    /// `api::inbounds` needs exactly that.
    pub const fn scope(&self) -> FinalMaskScope {
        match self {
            Self::Sudoku(_) | Self::Tsudoku(_) => FinalMaskScope::Both,
            Self::Fragment(_) => FinalMaskScope::TcpClientOnly,
            Self::Xmc(_) => FinalMaskScope::Tcp,
            // `None` has no socket to wrap; the value is never read for it
            // (`to_typed_message` bails on inactive masks first).
            Self::Noise(_) | Self::Salamander(_) | Self::Xicmp(_) | Self::None => {
                FinalMaskScope::Udp
            }
        }
    }

    /// Wire-level `TypedMessage` for `StreamConfig.tcpmasks` / `.udpmasks`
    /// paired with the scope the orchestrator should route it to, built for
    /// one end of the connection. Every mask but XICMP builds the same message
    /// either way; XICMP reads a different list depending on which end it is
    /// (see [`XicmpParams`]). Returns `None` for inactive variants — the
    /// caller drops both slots.
    pub fn to_typed_message(&self, client_side: bool) -> Option<(TypedMessage, FinalMaskScope)> {
        use crate::xray::proto::xray::transport::internet::finalmask as fm;
        use prost::Message as _;
        if !self.is_active() {
            return None;
        }
        // `is_active` filtered out `Self::None` and the blank-form variants,
        // so by here we have a populated Sudoku / Fragment / Noise.
        let bytes = match self {
            Self::Sudoku(p) => {
                let proto = fm::sudoku::Config {
                    password: p.password.clone(),
                    ascii: p.ascii.clone(),
                    custom_table: p.custom_table.clone(),
                    padding_min: p.padding_min.unwrap_or(0),
                    padding_max: p.padding_max.unwrap_or(0),
                    custom_tables: p.custom_tables.clone(),
                };
                proto.encode_to_vec()
            }
            Self::Tsudoku(p) => p.proto_bytes(),
            Self::Fragment(p) => {
                let proto = fm::fragment::Config {
                    packets_from: p.packets_from.unwrap_or(0),
                    packets_to: p.packets_to.unwrap_or(0),
                    lengths_min: p.lengths_min.clone(),
                    lengths_max: p.lengths_max.clone(),
                    delays_min: p.delays_min.clone(),
                    delays_max: p.delays_max.clone(),
                    max_split_min: p.max_split_min.unwrap_or(0),
                    max_split_max: p.max_split_max.unwrap_or(0),
                };
                proto.encode_to_vec()
            }
            Self::Noise(p) => {
                // One proto Item per active operator row. A literal packet and
                // a random count are mutually exclusive (xray rejects an item
                // with both), so a literal item zeroes rand and vice-versa —
                // this keeps the server (proto) and client (`fm=` conf) in sync.
                // Invalid hex collapses to empty bytes; validation runs at
                // form-submit time, so we never bury errors inside a 200.
                let items = p
                    .items
                    .iter()
                    .filter(|it| it.is_active())
                    .map(|it| {
                        let literal = it.has_literal();
                        // `rand_range` / `delay_range` are the single source of
                        // truth shared with the `fm=` builder (sorted, literal
                        // zeroes rand) so the server proto and the client conf
                        // never diverge.
                        let (rand_min, rand_max) = it.rand_range();
                        let (delay_min, delay_max) = it.delay_range();
                        fm::noise::Item {
                            rand_min,
                            rand_max,
                            // Byte-value range for the random prefix. Mirror
                            // xray's conf default (`randRange` → 0..255); the
                            // proto default (0..0) would make the server emit an
                            // all-zero "random" prefix — itself a fingerprint,
                            // and asymmetric with the client (whose `fm=` conf
                            // defaults to 0..255).
                            rand_range_min: 0,
                            rand_range_max: 255,
                            packet: if literal {
                                decode_hex_relaxed(&it.packet_hex)
                            } else {
                                Vec::new()
                            },
                            delay_min,
                            delay_max,
                        }
                    })
                    .collect();
                let (reset_min, reset_max) = p.reset_range();
                let proto = fm::noise::Config {
                    reset_min,
                    reset_max,
                    items,
                };
                proto.encode_to_vec()
            }
            Self::Xmc(p) => {
                use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
                // The keypair was derived and stored on save. Undecodable
                // base64 here would mean a hand-edited row; an empty key makes
                // xray refuse the connection with "empty rsa private key",
                // which is at least a loud failure rather than a silent one.
                let proto = fm::xmc::Config {
                    password: p.password.clone(),
                    rsa_private_key: B64.decode(&p.rsa_private_key).unwrap_or_default(),
                    rsa_public_key: B64.decode(&p.rsa_public_key).unwrap_or_default(),
                    hostname: p.hostname.clone(),
                    profiles: p
                        .profiles
                        .iter()
                        .map(|pr| fm::xmc::Profile {
                            username: pr.username.clone(),
                            // Raw 16 bytes, not the hyphenated text: the proto
                            // field is `bytes`. A profile that failed to parse
                            // is dropped rather than sent as garbage — the API
                            // rejects those on save, so reaching this is a bug.
                            uuid: parse_uuid_bytes(&pr.uuid).unwrap_or_default(),
                            textures_value: pr.textures_value.clone(),
                            textures_signature: pr.textures_signature.clone(),
                        })
                        .collect(),
                };
                proto.encode_to_vec()
            }
            Self::Salamander(p) => {
                let proto = fm::salamander::Config {
                    password: p.password.clone(),
                };
                proto.encode_to_vec()
            }
            Self::Xicmp(p) => p.proto_bytes(client_side),
            Self::None => unreachable!("filtered by is_active above"),
        };
        Some((
            TypedMessage {
                r#type: format!("xray.transport.internet.finalmask.{}.Config", self.kind()),
                value: bytes,
            },
            self.scope(),
        ))
    }

    /// Resolve into the `(tcpmasks, udpmasks)` pair a `StreamConfig` carries.
    /// `client_side` flips the asymmetric Fragment scope:
    ///
    /// * Sudoku and Tsudoku (Both) are symmetric — they fill both slots
    ///   either way.
    /// * Noise (Udp) → the UDP slot.
    /// * XICMP (Udp) → the UDP slot, built from the list for this end.
    /// * Fragment (`TcpClientOnly`) → the TCP slot ON THE CLIENT (the dialer
    ///   fragments its own `ClientHello`), but NEITHER slot on the server: a
    ///   server-side fragment wrapper is pointless and, under Reality, panics
    ///   (`*fragment.fragmentConn is not reality.CloseWriteConn`).
    /// * XMC (Tcp) → the TCP slot on BOTH sides. It is a handshake, not a
    ///   transform: a client that speaks it to a server that doesn't gets
    ///   nothing but a stalled Minecraft login.
    pub fn masks(&self, client_side: bool) -> (Vec<TypedMessage>, Vec<TypedMessage>) {
        match self.to_typed_message(client_side) {
            Some((m, FinalMaskScope::Both)) => (vec![m.clone()], vec![m]),
            Some((m, FinalMaskScope::Udp)) => (Vec::new(), vec![m]),
            Some((m, FinalMaskScope::Tcp)) => (vec![m], Vec::new()),
            Some((m, FinalMaskScope::TcpClientOnly)) if client_side => (vec![m], Vec::new()),
            Some((_, FinalMaskScope::TcpClientOnly)) | None => (Vec::new(), Vec::new()),
        }
    }
}

impl XmcParams {
    /// Repeat xray's own checks so a bad profile is a 400 with a readable
    /// message instead of an inbound that starts and then refuses every
    /// connection. Mirrors `XMC.Build` / `XMCProfile.Build` in
    /// `infra/conf/transport_finalmask.go`.
    pub fn validate(&self) -> Result<(), String> {
        // xray encrypts `verifyToken || password` under a 1024-bit key with
        // PKCS#1 v1.5 padding: 128 bytes of block, 11 of padding, 4 of token.
        // A longer password fails at handshake time, not at config time.
        const MAX_PASSWORD: usize = 113;

        if self.password.trim().is_empty() {
            return Err("XMC needs a password".to_owned());
        }
        if self.password.len() > MAX_PASSWORD {
            return Err(format!(
                "XMC password is {} bytes; the RSA-1024 handshake fits at most {MAX_PASSWORD}",
                self.password.len()
            ));
        }
        if self.profiles.is_empty() {
            return Err("XMC needs at least one Minecraft profile".to_owned());
        }
        for (i, p) in self.profiles.iter().enumerate() {
            let at = i + 1;
            if !is_valid_mc_username(&p.username) {
                return Err(format!(
                    "profile {at}: username must be 3-16 characters of A-Z, a-z, 0-9 or _"
                ));
            }
            if parse_uuid_bytes(&p.uuid).is_none() {
                return Err(format!("profile {at}: '{}' is not a UUID", p.uuid));
            }
            if p.textures_value.trim().is_empty() || p.textures_signature.trim().is_empty() {
                return Err(format!(
                    "profile {at}: both the textures value and its signature are required"
                ));
            }
        }
        Ok(())
    }
}

/// Which masks actually do something for a given transport + security.
///
/// Not a matter of taste: xray keeps two separate mask registries and two
/// separate managers, and a transport only ever consults one of them.
/// `TcpmaskManager` is wired into tcp, websocket, httpupgrade, grpc and
/// splithttp; `UdpmaskManager` into kcp, hysteria, udp and splithttp's HTTP/3
/// path. A mask offered on the wrong side does not error — it is built into
/// the config, the inbound starts, and nothing ever calls it. That silence is
/// the reason this list exists: without it the form offers five masks for
/// every combination and four of them quietly do nothing.
///
/// Registries (`infra/conf/transport_finalmask.go`):
///   TCP — header-custom, fragment, sudoku / tsudoku, xmc
///   UDP — header-custom, mkcp-legacy, noise, salamander, sudoku / tsudoku,
///         xdns, xicmp, realm
/// Of those the panel exposes sudoku, tsudoku, fragment, noise, salamander, xmc
/// and xicmp. Which of the two sudokus exists is up to the core's version, not
/// to this table: see [`core_has_kind`].
///
/// XHTTP is listed as TCP here. It can run over HTTP/3, where it takes the UDP
/// path instead, but that needs ALPN pinned to exactly `h3`; the API rejects
/// that combination for TCP masks rather than letting the form present a
/// transport whose masks depend on a field three tabs away.
/// Masks a `WireGuard` inbound can carry.
///
/// The list is short because a `WireGuard` peer is not ours: whatever wraps the
/// server socket, the far end is a stock `WireGuard` client that knows nothing
/// about it, and the config the panel hands out has no field that could tell it.
///
/// `noise` survives that. Its server side only injects extra datagrams before
/// the real ones and never rewrites a packet — there is no read-side transform
/// in `finalmask/noise/conn.go` at all — so the client drops the junk as
/// malformed and reads everything else unchanged.
///
/// `sudoku` and `salamander` re-encode every datagram on both sides
/// (`sudoku/conn_udp.go`, `salamander/conn.go`), which a `WireGuard` client
/// cannot do, and `xicmp` moves the whole exchange into ICMP, which a stock
/// client cannot speak at all. `fragment` and `xmc` live in the TCP registry, which the
/// `WireGuard` server never consults — they would save and do nothing.
pub fn wireguard_supported_kinds() -> Vec<&'static str> {
    vec!["noise"]
}

/// The core that dropped `sudoku` and brought `tsudoku` in its place. The two
/// are different wire formats, so nothing can be translated on the way.
const TSUDOKU_SINCE: (u32, u32, u32) = (26, 12, 31);

/// Whether a core of this version has the mask compiled in.
///
/// Worth asking before every push, because the core does not refuse a mask it
/// does not know: it resolves the type with `common.Must2` while building the
/// stream config, so `AddInbound` / `AddOutbound` takes the whole process down
/// — `panic: proto: not found` — along with every inbound already running.
/// That holds both ways: sudoku sent to a new core, tsudoku to an old one.
pub fn core_has_kind(version: (u32, u32, u32), kind: &str) -> bool {
    match kind {
        "sudoku" => version < TSUDOKU_SINCE,
        "tsudoku" => version >= TSUDOKU_SINCE,
        _ => true,
    }
}

pub fn supported_kinds(
    transport: crate::transports::TransportKind,
    security: crate::security::SecurityKind,
) -> Vec<&'static str> {
    use crate::security::SecurityKind;
    use crate::transports::TransportKind;

    let mut kinds: Vec<&'static str> = match transport {
        // TCP-family transports: the TCP registry, minus nothing.
        TransportKind::Tcp | TransportKind::Ws | TransportKind::Xhttp => {
            vec!["sudoku", "tsudoku", "fragment", "xmc"]
        }
        // Hysteria is QUIC: only the UDP registry is ever consulted.
        TransportKind::Hysteria => vec!["sudoku", "tsudoku", "noise", "salamander", "xicmp"],
    };

    // Reality type-asserts its underlying conn to `CloseWriteConn` without
    // checking (xtls/reality `tls.go:186`), so a mask that wraps the socket
    // server-side and lacks `CloseWrite` panics the accept goroutine and kills
    // the process. Measured, not deduced: reality + XMC died on the first
    // connection; reality + sudoku survived repeated ones, because
    // `sudoku.wrappedConn` implements the method, and so does tsudoku's conn.
    // Fragment never runs server-side, so it never meets Reality at all.
    if security == SecurityKind::Reality {
        kinds.retain(|k| *k != "xmc");
    }

    kinds
}

/// Address list as xray will parse it: trimmed, blanks dropped. Go's
/// `netip.ParseAddr` rejects surrounding whitespace, so a stray space from the
/// form would otherwise fail on the client or, on the server, never match.
fn trimmed_addresses(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The shape xray enforces on a Minecraft username (`^[A-Za-z0-9_]{3,16}$`).
///
/// Lives here rather than in each caller because the profile validator and the
/// Mojang lookup both need it, and two copies of a character class are two
/// copies that can disagree — the lookup would then accept a name the save
/// rejects, which reads as "the panel found the account and then refused it".
pub fn is_valid_mc_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=16).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Parse a canonical UUID into the 16 raw bytes xray's proto field wants.
///
/// Accepts the hyphenated form and the bare 32-hex form; anything else is
/// `None`. Deliberately hand-rolled: this is the only place the panel needs a
/// UUID parsed, and it is four lines against a dependency.
pub fn parse_uuid_bytes(text: &str) -> Option<Vec<u8>> {
    let hex: Vec<u8> = text.bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    hex.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strip the operator-friendly separators the UI/tooltip allow (leading `0x`,
/// whitespace, `:` and `,`) from a hex string, leaving only the raw nibbles.
fn strip_hex_separators(s: &str) -> impl Iterator<Item = u8> + '_ {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':' && *b != b',')
}

/// Loose hex-decoder for the noise `packet_hex` operator input. Strips
/// whitespace, `:` / `,` separators, and a leading `0x`; a trailing odd nibble
/// is silently dropped, and any invalid nibble collapses to an empty Vec so the
/// orchestrator stays infallible. Build-time only — `validate_noise` rejects
/// odd/invalid input up front, so by the time this runs the input is clean.
fn decode_hex_relaxed(s: &str) -> Vec<u8> {
    let mut nibbles = strip_hex_separators(s);
    let mut out = Vec::with_capacity(s.len() / 2);
    while let (Some(hi), Some(lo)) = (nibbles.next(), nibbles.next()) {
        let (Some(h), Some(l)) = (nibble(hi), nibble(lo)) else {
            return Vec::new();
        };
        out.push((h << 4) | l);
    }
    out
}

/// Strict hex-decoder for VALIDATION. Returns `None` when the input (after
/// separator stripping) has an odd nibble count or any non-hex character — so
/// the operator gets an error instead of a silently-truncated or empty
/// (no-op) noise packet. `Some(vec![])` means the input was genuinely empty.
fn decode_hex_strict(s: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = strip_hex_separators(s).collect();
    if !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// Clamp a possibly-partial `(min, max)` pair to `0..=ceiling` (a missing
/// bound ≡ 0), then sort. The clamp is a build-time safety net that coerces any
/// out-of-range DB residue (a legacy blob written before `validate_noise`
/// existed, rebuilt on reconcile without re-validation) into an xray-safe range
/// — so it can never reach the proto as a negative length or an oversized
/// allocation. The sort mirrors xray's client `Int32Range.ensureOrder` so the
/// server proto and the client `fm=` see the SAME `(lo, hi)`; `crypto.RandBetween`
/// itself swaps inverted bounds, so the sort is for symmetry, not anti-panic.
fn clamped_range(min: Option<i64>, max: Option<i64>, ceiling: i64) -> (i64, i64) {
    let lo = min.unwrap_or(0).clamp(0, ceiling);
    let hi = max.unwrap_or(0).clamp(0, ceiling);
    (lo.min(hi), lo.max(hi))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xray::proto::xray::transport::internet::finalmask as fm;
    use prost::Message as _;

    /// Which socket each mask is wrapped around is the whole point of the
    /// variant, and getting it wrong is silent: the mask builds, the inbound
    /// starts, and nothing ever calls it. `scope()` was lifted out of
    /// `to_typed_message`, so this pins the mapping and the `masks()` routing
    /// that reads it — server side and client side.
    #[test]
    fn every_variant_lands_on_the_socket_it_belongs_to() {
        let sudoku = FinalMask::Sudoku(SudokuParams {
            password: "p".to_owned(),
            ..SudokuParams::default()
        });
        let fragment = FinalMask::Fragment(FragmentParams {
            packets_from: Some(0),
            packets_to: Some(1),
            lengths_min: vec![40],
            lengths_max: vec![80],
            ..FragmentParams::default()
        });
        let noise = FinalMask::Noise(NoiseParams {
            items: vec![NoiseItem {
                rand_min: Some(1),
                rand_max: Some(2),
                ..NoiseItem::default()
            }],
            ..NoiseParams::default()
        });
        let salamander = FinalMask::Salamander(SalamanderParams {
            password: "p".to_owned(),
        });
        let xmc = FinalMask::Xmc(XmcParams {
            hostname: "mc.example.com".to_owned(),
            password: "p".to_owned(),
            profiles: vec![XmcProfile {
                username: "Notch".to_owned(),
                uuid: "069a79f4-44e9-4726-a5be-fca90e38aaf5".to_owned(),
                textures_value: "dmFsdWU=".to_owned(),
                textures_signature: "c2ln".to_owned(),
            }],
            rsa_private_key: "AA==".to_owned(),
            rsa_public_key: "AA==".to_owned(),
        });
        let xicmp = FinalMask::Xicmp(XicmpParams::default());
        let tsudoku = tsudoku_fixture();

        // (mask, scope, server-side (tcp, udp), client-side (tcp, udp))
        let table = [
            (&sudoku, FinalMaskScope::Both, (1, 1), (1, 1)),
            (&tsudoku, FinalMaskScope::Both, (1, 1), (1, 1)),
            (&fragment, FinalMaskScope::TcpClientOnly, (0, 0), (1, 0)),
            (&noise, FinalMaskScope::Udp, (0, 1), (0, 1)),
            (&salamander, FinalMaskScope::Udp, (0, 1), (0, 1)),
            (&xmc, FinalMaskScope::Tcp, (1, 0), (1, 0)),
            (&xicmp, FinalMaskScope::Udp, (0, 1), (0, 1)),
        ];
        for (mask, scope, server, client) in table {
            let kind = mask.kind();
            assert!(mask.is_active(), "{kind} fixture must be active");
            assert_eq!(mask.scope(), scope, "{kind} scope");
            let (tcp, udp) = mask.masks(false);
            assert_eq!((tcp.len(), udp.len()), server, "{kind} server-side slots");
            let (tcp, udp) = mask.masks(true);
            assert_eq!((tcp.len(), udp.len()), client, "{kind} client-side slots");
        }

        // No mask at all fills neither slot, whatever `scope()` reports for it.
        assert_eq!(FinalMask::None.masks(false), (Vec::new(), Vec::new()));
        assert_eq!(FinalMask::None.masks(true), (Vec::new(), Vec::new()));
    }

    fn tsudoku_fixture() -> FinalMask {
        FinalMask::Tsudoku(TsudokuParams {
            password: "069a79f4-44e9-4726-a5be-fca90e38aaf5".to_owned(),
            padding_rate: 0.2,
            low_entropy: true,
        })
    }

    /// The key is the UUID's 16 bytes, not its text: both would be accepted by
    /// the core, and only one matches what the client derives from the link.
    #[test]
    fn tsudoku_key_is_the_uuid_itself() {
        let (msg, _) = tsudoku_fixture()
            .to_typed_message(false)
            .expect("tsudoku is active");
        assert_eq!(
            msg.r#type,
            "xray.transport.internet.finalmask.tsudoku.Config"
        );
        let cfg = fm::tsudoku::Config::decode(msg.value.as_slice()).expect("decodes");
        assert_eq!(
            cfg.key,
            [
                0x06, 0x9a, 0x79, 0xf4, 0x44, 0xe9, 0x47, 0x26, 0xa5, 0xbe, 0xfc, 0xa9, 0x0e, 0x38,
                0xaa, 0xf5
            ]
        );
        assert!((cfg.padding_rate - 0.2).abs() < f64::EPSILON);
        assert!(cfg.low_entropy);
    }

    /// The same two rules xray's conf parser has. The gRPC push skips it, so
    /// without them a link would be handed out that no client can load.
    #[test]
    fn tsudoku_refuses_what_a_client_could_not_load() {
        let with = |password: &str, padding_rate: f64| {
            TsudokuParams {
                password: password.to_owned(),
                padding_rate,
                low_entropy: false,
            }
            .validate()
        };
        let id = "069a79f4-44e9-4726-a5be-fca90e38aaf5";
        for rate in [0.0, 0.2, 1.0] {
            assert!(with(id, rate).is_ok(), "{rate}");
        }
        for rate in [-0.1, 1.01, f64::NAN, f64::INFINITY] {
            assert!(with(id, rate).is_err(), "{rate}");
        }
        for bad in ["", "   ", "secret", "069a79f4-44e9-4726-a5be-fca90e38aaf"] {
            assert!(with(bad, 0.2).is_err(), "{bad:?}");
        }
    }

    fn xicmp_fixture() -> FinalMask {
        FinalMask::Xicmp(XicmpParams {
            allowed_client_ips: vec!["198.51.100.7".to_owned()],
            server_ips: vec!["203.0.113.9".to_owned(), "2001:db8::9".to_owned()],
            dgram: true,
        })
    }

    fn decode_xicmp(mask: &FinalMask, client_side: bool) -> fm::xicmp::Config {
        let (msg, scope) = mask.to_typed_message(client_side).expect("xicmp is active");
        assert_eq!(scope, FinalMaskScope::Udp);
        assert_eq!(msg.r#type, "xray.transport.internet.finalmask.xicmp.Config");
        fm::xicmp::Config::decode(msg.value.as_slice()).expect("decodes")
    }

    /// The reason the params carry two lists. xray reads one `IPs` field on
    /// both ends: the server matches it against the SOURCE of each Echo
    /// Request, the client picks the address to ping from it. Each end must
    /// get its own list, and the server must not be handed `DGRAM` — it is a
    /// client-only switch and the server always listens raw.
    #[test]
    fn xicmp_hands_each_end_its_own_list() {
        let mask = xicmp_fixture();

        let server = decode_xicmp(&mask, false);
        assert_eq!(
            server.i_ps,
            ["198.51.100.7"],
            "server gets the client allowlist"
        );
        assert!(!server.dgram, "the server always listens raw");

        let client = decode_xicmp(&mask, true);
        assert_eq!(
            client.i_ps,
            ["203.0.113.9", "2001:db8::9"],
            "client gets the addresses to ping"
        );
        assert!(client.dgram, "the client keeps its socket choice");
    }

    /// Nothing about XICMP is mandatory: no allowlist lets anyone in, and no
    /// ping list means the client pings the address its link already names.
    #[test]
    fn xicmp_with_nothing_filled_in_is_still_a_working_mask() {
        let mask = FinalMask::Xicmp(XicmpParams::default());
        assert!(mask.is_configured() && mask.is_active());
        assert_eq!(decode_xicmp(&mask, false).i_ps, Vec::<String>::new());
        assert_eq!(decode_xicmp(&mask, true).i_ps, Vec::<String>::new());
    }

    /// Go's `netip.ParseAddr` rejects surrounding whitespace, so what the
    /// form sends has to be trimmed before it reaches xray, and a blank row
    /// must not turn into an empty string the parser chokes on.
    #[test]
    fn xicmp_addresses_reach_xray_trimmed_and_without_blanks() {
        let mask = FinalMask::Xicmp(XicmpParams {
            allowed_client_ips: vec!["  198.51.100.7 ".to_owned(), "   ".to_owned()],
            server_ips: vec![String::new(), " 203.0.113.9".to_owned()],
            dgram: false,
        });
        assert_eq!(decode_xicmp(&mask, false).i_ps, ["198.51.100.7"]);
        assert_eq!(decode_xicmp(&mask, true).i_ps, ["203.0.113.9"]);
    }

    /// Not a nicety. Inbounds go to xray over gRPC, past the JSON parser's
    /// `netip.ParseAddr`, and the server reads the list with
    /// `netip.MustParseAddr` — a bad entry is a panic, not an error.
    #[test]
    fn xicmp_refuses_anything_that_is_not_an_ip_address() {
        let with = |allowed: &str, server: &str| {
            FinalMask::Xicmp(XicmpParams {
                allowed_client_ips: vec![allowed.to_owned()],
                server_ips: vec![server.to_owned()],
                dgram: false,
            })
            .validate_xicmp()
        };

        assert!(with("198.51.100.7", "2001:db8::9").is_ok());
        assert!(
            with(" 198.51.100.7 ", "").is_ok(),
            "trimmed and blank are fine"
        );

        for bad in [
            "example.com",
            "203.0.113.9:443",
            "203.0.113.0/24",
            "1.2.3",
            "nope",
        ] {
            let err = with("", bad).expect_err(bad);
            assert!(err.contains("server") && err.contains(bad), "{err}");
            let err = with(bad, "").expect_err(bad);
            assert!(err.contains("allowed client") && err.contains(bad), "{err}");
        }

        // Every other variant passes straight through.
        assert!(FinalMask::None.validate_xicmp().is_ok());
    }

    /// ICMP only exists on the UDP path, and only where the far end is xray.
    /// A TCP transport never consults the UDP registry, and a stock
    /// `WireGuard` client cannot speak ICMP at all, so neither may offer it.
    #[test]
    fn xicmp_is_offered_only_where_it_can_carry_traffic() {
        use crate::security::SecurityKind;
        use crate::transports::TransportKind;

        assert!(supported_kinds(TransportKind::Hysteria, SecurityKind::None).contains(&"xicmp"));
        for tcp in [TransportKind::Tcp, TransportKind::Ws, TransportKind::Xhttp] {
            assert!(
                !supported_kinds(tcp, SecurityKind::None).contains(&"xicmp"),
                "{tcp:?} must not offer xicmp"
            );
        }
        assert!(!wireguard_supported_kinds().contains(&"xicmp"));
    }

    /// The server-side noise proto must carry the full 0..255 byte-value
    /// range (xray's conf default), not the proto's 0..0 — otherwise the
    /// server's "random" prefix is all zeros, which is both a fingerprint
    /// and asymmetric with the client (whose `fm=` conf defaults to 0..255).
    #[test]
    fn noise_server_uses_full_rand_range() {
        let (msg, scope) = FinalMask::Noise(NoiseParams {
            items: vec![NoiseItem {
                rand_min: Some(1),
                rand_max: Some(10),
                ..NoiseItem::default()
            }],
            ..NoiseParams::default()
        })
        .to_typed_message(false)
        .expect("noise with a non-zero rand count is active");
        assert_eq!(scope, FinalMaskScope::Udp);
        let cfg = fm::noise::Config::decode(msg.value.as_slice()).expect("decode noise config");
        assert_eq!(cfg.items.len(), 1);
        assert_eq!(cfg.items[0].rand_range_min, 0);
        assert_eq!(cfg.items[0].rand_range_max, 255);
    }

    /// A multi-item noise config emits one proto Item per active row, drops
    /// blank rows, keeps order, carries per-item delay, and enforces the
    /// literal-XOR-random rule (a literal item zeroes its random count).
    #[test]
    fn noise_multi_item_emits_ordered_items() {
        let (msg, _) = FinalMask::Noise(NoiseParams {
            items: vec![
                NoiseItem {
                    packet_hex: "deadbeef".into(),
                    // rand set alongside a literal must be dropped in favour
                    // of the literal (xray rejects an item with both).
                    rand_min: Some(9),
                    rand_max: Some(9),
                    delay_min: Some(1),
                    delay_max: Some(2),
                },
                // Blank row — no packet, no rand — must be dropped.
                NoiseItem::default(),
                NoiseItem {
                    rand_min: Some(4),
                    rand_max: Some(8),
                    ..NoiseItem::default()
                },
            ],
            ..NoiseParams::default()
        })
        .to_typed_message(false)
        .expect("noise with an active item is active");
        let cfg = fm::noise::Config::decode(msg.value.as_slice()).expect("decode noise config");
        assert_eq!(
            cfg.items.len(),
            2,
            "blank row dropped, two active items kept"
        );
        // Item 0: literal wins → packet set, rand zeroed, delay carried.
        assert_eq!(cfg.items[0].packet, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(cfg.items[0].rand_min, 0);
        assert_eq!(cfg.items[0].rand_max, 0);
        assert_eq!(cfg.items[0].delay_min, 1);
        assert_eq!(cfg.items[0].delay_max, 2);
        // Item 1: random mode → no packet, rand carried.
        assert_eq!(cfg.items[1].packet, b"");
        assert_eq!(cfg.items[1].rand_min, 4);
        assert_eq!(cfg.items[1].rand_max, 8);
    }

    /// A legacy single-item blob (pre-`items[]` schema) must still load and
    /// fold into one item PURELY ON DESERIALIZE (no explicit normalize call),
    /// so existing stored inbounds keep working on every read path.
    #[test]
    fn noise_legacy_blob_folds_into_items() {
        let fm: FinalMask = serde_json::from_str(
            r#"{"kind":"noise","packet_hex":"","rand_min":5,"rand_max":10,"reset_min":null,"reset_max":null}"#,
        )
        .expect("legacy noise blob deserializes");
        let FinalMask::Noise(p) = &fm else {
            panic!("expected noise variant");
        };
        assert_eq!(p.items.len(), 1, "legacy inline item folded into items[]");
        assert_eq!(p.items[0].rand_min, Some(5));
        assert_eq!(p.items[0].rand_max, Some(10));
        // Re-serialize: the output is the clean `items[]` layout — the legacy
        // top-level keys never round-trip back.
        let json = serde_json::to_string(&fm).expect("serialize");
        assert!(
            json.contains("\"items\""),
            "serializes with items[]: {json}"
        );
        let reparsed: FinalMask = serde_json::from_str(&json).expect("re-parse");
        let FinalMask::Noise(p2) = &reparsed else {
            panic!("expected noise variant");
        };
        assert_eq!(p2.items.len(), 1, "round-trips as a single item");
    }

    /// The old UI stored a random count ALONGSIDE a literal packet; the fold
    /// drops the now-ignored rand ("packet wins") so the row self-heals to a
    /// clean packet-only item and later edits don't hit stale rand fields.
    #[test]
    fn noise_legacy_literal_folds_without_rand() {
        let fm: FinalMask = serde_json::from_str(
            r#"{"kind":"noise","packet_hex":"deadbeef","rand_min":5,"rand_max":10}"#,
        )
        .expect("legacy literal blob deserializes");
        let FinalMask::Noise(p) = &fm else {
            panic!("expected noise variant");
        };
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].packet_hex, "deadbeef");
        assert_eq!(p.items[0].rand_min, None, "literal → ignored rand dropped");
        assert_eq!(p.items[0].rand_max, None);
    }

    /// Regression: a legacy blob deserialized on the config-gen reconcile path
    /// (`api::inbounds::row_to_inbound`, which the boot reconciler shares and
    /// which also goes through `serde_json::from_str`) must be ACTIVE and emit
    /// a UDP mask — otherwise a
    /// pre-upgrade noise inbound would be silently pushed to xray with no mask
    /// on every boot/restart. Folding lives in `Deserialize`, so this holds on
    /// every read path without a per-call-site `normalize()`.
    #[test]
    fn noise_legacy_blob_stays_active_and_emits_mask() {
        let fm: FinalMask =
            serde_json::from_str(r#"{"kind":"noise","packet_hex":"","rand_min":5,"rand_max":10}"#)
                .expect("legacy noise blob deserializes");
        assert!(fm.is_active(), "legacy noise must stay active after fold");
        let (tcp, udp) = fm.masks(false);
        assert!(tcp.is_empty(), "noise is UDP-only");
        assert_eq!(udp.len(), 1, "server-side udp mask emitted for legacy blob");
    }

    /// A NEW-shape blob that ALSO carries stray legacy top-level keys must NOT
    /// double-count: the populated `items[]` wins and the legacy keys are
    /// ignored.
    #[test]
    fn noise_new_shape_ignores_stray_legacy_keys() {
        let fm: FinalMask = serde_json::from_str(
            r#"{"kind":"noise","items":[{"packet_hex":"","rand_min":3,"rand_max":6,"delay_min":null,"delay_max":null}],"rand_min":99,"rand_max":99}"#,
        )
        .expect("deserializes");
        let FinalMask::Noise(p) = &fm else {
            panic!("expected noise variant");
        };
        assert_eq!(p.items.len(), 1, "items[] wins, no fold");
        assert_eq!(p.items[0].rand_max, Some(6));
    }

    /// A partially-filled random range (min set, max blank → 0) is sorted in
    /// the SERVER proto too, so it matches the client `fm=` (which xray sorts
    /// via `ensureOrder`) instead of the server emitting a 0-byte datagram.
    #[test]
    fn noise_partial_rand_range_proto_is_sorted() {
        let (msg, _) = FinalMask::Noise(NoiseParams {
            items: vec![NoiseItem {
                rand_min: Some(5),
                rand_max: None,
                ..NoiseItem::default()
            }],
            ..NoiseParams::default()
        })
        .to_typed_message(false)
        .expect("active");
        let cfg = fm::noise::Config::decode(msg.value.as_slice()).expect("decode");
        assert_eq!(cfg.items[0].rand_min, 0, "sorted lo");
        assert_eq!(cfg.items[0].rand_max, 5, "sorted hi");
    }

    /// The shared `validate_noise` helper (used by BOTH the inbound and outbound
    /// write paths) enforces every per-item invariant.
    #[test]
    fn validate_noise_covers_all_item_invariants() {
        let chk = |items: Vec<NoiseItem>| {
            FinalMask::Noise(NoiseParams {
                items,
                ..NoiseParams::default()
            })
            .validate_noise()
        };
        // Valid: a plain random item, and a literal with operator separators.
        chk(vec![NoiseItem {
            rand_min: Some(5),
            rand_max: Some(10),
            ..NoiseItem::default()
        }])
        .unwrap();
        chk(vec![NoiseItem {
            packet_hex: "de:ad be,ef".into(),
            ..NoiseItem::default()
        }])
        .unwrap();
        // Negative rand → would panic xray's make([]byte, RandBetween(neg)).
        assert!(
            chk(vec![NoiseItem {
                rand_min: Some(-1),
                rand_max: Some(4),
                ..NoiseItem::default()
            }])
            .is_err()
        );
        // Oversized rand / delay beyond the UDP / duration ceilings.
        assert!(
            chk(vec![NoiseItem {
                rand_max: Some(70_000),
                ..NoiseItem::default()
            }])
            .is_err()
        );
        assert!(
            chk(vec![NoiseItem {
                rand_max: Some(5),
                delay_max: Some(70_000),
                ..NoiseItem::default()
            }])
            .is_err()
        );
        // Literal + a stray rand is ACCEPTED (packet wins — see the build
        // accessors and the tooltip); it is NOT rejected.
        chk(vec![NoiseItem {
            packet_hex: "dead".into(),
            rand_min: Some(3),
            ..NoiseItem::default()
        }])
        .unwrap();
        // Odd-length and separators-only literals decode to junk/empty.
        assert!(
            chk(vec![NoiseItem {
                packet_hex: "abc".into(),
                ..NoiseItem::default()
            }])
            .is_err()
        );
        assert!(
            chk(vec![NoiseItem {
                packet_hex: ":,".into(),
                ..NoiseItem::default()
            }])
            .is_err()
        );
    }

    /// `reset` (seconds) is bounded on write and clamped+sorted on build, so a
    /// hand-crafted body can't overflow xray's `time.Duration` math.
    #[test]
    fn validate_noise_bounds_reset() {
        let mk = |lo, hi| NoiseParams {
            items: vec![NoiseItem {
                rand_max: Some(5),
                ..NoiseItem::default()
            }],
            reset_min: lo,
            reset_max: hi,
        };
        FinalMask::Noise(mk(Some(0), Some(600)))
            .validate_noise()
            .unwrap();
        assert!(
            FinalMask::Noise(mk(Some(-1), Some(5)))
                .validate_noise()
                .is_err(),
            "negative"
        );
        assert!(
            FinalMask::Noise(mk(Some(0), Some(100_000)))
                .validate_noise()
                .is_err(),
            "oversized"
        );
        // Inverted reset is sorted at build time (no RandBetween panic).
        assert_eq!(mk(Some(7), Some(3)).reset_range(), (3, 7));
    }

    /// Build-time safety net: a legacy DB blob with an out-of-range rand —
    /// storable before `validate_noise` existed and rebuilt on reconcile
    /// WITHOUT re-validation — is CLAMPED into an xray-safe range instead of
    /// shipping a negative length (`make([]byte, RandBetween(neg))` panic) or a
    /// multi-GB allocation.
    #[test]
    fn noise_legacy_poison_rand_is_clamped_at_build() {
        let fm: FinalMask = serde_json::from_str(
            r#"{"kind":"noise","packet_hex":"","rand_min":-5,"rand_max":5000000000}"#,
        )
        .expect("legacy poison blob deserializes");
        let (msg, _) = fm.to_typed_message(false).expect("active");
        let cfg = fm::noise::Config::decode(msg.value.as_slice()).expect("decode");
        assert_eq!(cfg.items.len(), 1);
        assert_eq!(cfg.items[0].rand_min, 0, "negative clamped to 0");
        assert_eq!(
            cfg.items[0].rand_max, 65_507,
            "oversized clamped to ceiling"
        );
    }
}
