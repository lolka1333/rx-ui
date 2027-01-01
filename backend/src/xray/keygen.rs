//! Reality keypair + `short_id` generation.
//!
//! Server-side: when the operator creates an inbound without supplying a
//! private key, we generate one via x25519 and derive the public key. Both
//! are stored as **base64-url, no padding** (43 chars) — exactly the format
//! `xray x25519` prints to stdout, so operators can paste the `public_key`
//! into client share-links / QR codes without any re-encoding.
//!
//! `short_id` is 0–8 random bytes; we emit a fresh 8-byte one (16 hex chars)
//! as the default. The empty `short_id` `""` is also valid in Reality and
//! means "no shortId requirement"; we leave that as an opt-in (operator
//! types it explicitly), not a default.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
// OS entropy via `rand`'s `SysRng` — the same OS-CSPRNG source the JWT secret
// and subscription tokens draw from. We fill raw bytes and hand them to
// `StaticSecret::from`, which stores them verbatim (x25519 clamps at DH time),
// so this is byte-for-byte equivalent to x25519-dalek's own `random_from_rng`
// while staying decoupled from that crate's internal rand_core version.
use rand::TryRng as _;
use x25519_dalek::{PublicKey, StaticSecret};

/// A freshly-generated Reality keypair, both halves encoded as base64-url
/// without padding (43-char strings, like `xray x25519` output).
///
/// Body-carried like `VlessEncryptionKeypair`: the frontend pre-generates a
/// pair via `POST /api/keygen/reality-keypair` so the operator sees the
/// `public_key` the moment they pick Reality on the create form, holds both
/// halves in form state, and sends them back with the inbound. On save the
/// server re-derives the public from the private, so a hand-crafted request
/// can't slip in a mismatched pair.
#[derive(serde::Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub struct RealityKeypair {
    /// Server's private half. SECRET — never log.
    pub private_key: String,
    pub public_key: String,
}

/// Fill an `N`-byte array from the OS CSPRNG. A failure means the OS entropy
/// source is unavailable — unrecoverable for a server whose security rests on
/// unpredictable keys, so we panic rather than emit guessable bytes (exactly
/// what x25519-dalek's own `StaticSecret::random()` does internally).
pub fn os_random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS RNG unavailable");
    bytes
}

/// Generate a fresh x25519 keypair for Reality.
///
/// Uses the OS-level CSPRNG — Reality's security model rests on the
/// `private_key` being unknown to the client, so this must come from a
/// cryptographically secure source.
pub fn generate_reality_keypair() -> RealityKeypair {
    let secret = StaticSecret::from(os_random_bytes::<32>());
    let public = PublicKey::from(&secret);
    RealityKeypair {
        private_key: URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        public_key: URL_SAFE_NO_PAD.encode(public.to_bytes()),
    }
}

/// Derive the x25519 public key from a base64-url (no-pad) private key.
///
/// Lets the server guarantee the public half matches the private one the
/// frontend sent with a body-carried keypair: a hand-crafted API request that
/// pastes a mismatched `public_key` would otherwise make Reality silently
/// reject every client. Returns Err if the private key isn't a valid 32-byte
/// x25519 scalar.
pub fn derive_reality_public_key(private_key: &str) -> anyhow::Result<String> {
    let bytes = decode_x25519_key(private_key)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("x25519 private key must be 32 bytes"))?;
    let public = PublicKey::from(&StaticSecret::from(arr));
    Ok(URL_SAFE_NO_PAD.encode(public.to_bytes()))
}

/// A VLESS Encryption keypair (post-quantum or X25519 variant of
/// `mlkem768x25519plus`). Both halves are base64-url no-pad strings,
/// directly usable as the trailing `<key>` segment of the
/// `mlkem768x25519plus.<mode>.<seconds>[.<padding>].<key>` wire format
/// — that's the canonical encoding `xray vlessenc` emits.
#[derive(serde::Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/protocol.ts")]
pub struct VlessEncryptionKeypair {
    /// Server's private half. SECRET — never log.
    pub server_key: String,
    /// Client's public half. Embedded in every share-link.
    pub client_key: String,
}

/// Generate a VLESS Encryption keypair by shelling out to `xray vlessenc`.
///
/// Why subprocess instead of pure Rust: `xray vlessenc` always prints
/// *both* an X25519 pair and an ML-KEM-768 pair in one shot, formatted
/// inside ready-to-use `mlkem768x25519plus.<mode>.<secs>.<key>` strings.
/// Reproducing this in Rust would require pulling in `ml-kem` (a freshly-
/// standardised FIPS-203 implementation) and tracking xray's exact
/// canonical encoding by hand. The xray binary is already shipped under
/// `data/xray/` (the installer puts it there on first run), so calling
/// it gives us bit-for-bit compatibility for free.
///
/// The output is parsed to extract the trailing `<key>` segment of the
/// `"decryption"` and `"encryption"` lines for the requested auth mode.
/// We discard everything else (the prefix, the mode, the seconds) —
/// the panel assembles its own wire string from operator-chosen
/// `xor_mode/seconds/padding` at proto-build time.
pub async fn generate_vless_encryption_keypair(
    xray_binary: &std::path::Path,
    auth: crate::protocols::vless::VlessEncryptionAuth,
) -> anyhow::Result<VlessEncryptionKeypair> {
    use crate::protocols::vless::VlessEncryptionAuth;

    let stdout = crate::xray::cli::run(xray_binary, vec!["vlessenc".to_owned()]).await?;
    let stdout = String::from_utf8_lossy(&stdout);

    // The output has two blocks — one X25519, one ML-KEM-768. We find
    // the right block by its "Authentication:" header line, then pluck
    // the `"decryption": "..."` and `"encryption": "..."` lines from
    // the next two lines.
    //
    // Sample:
    //   Authentication: X25519, not Post-Quantum
    //   "decryption": "mlkem768x25519plus.native.600s.<32-byte-key>"
    //   "encryption": "mlkem768x25519plus.native.0rtt.<32-byte-key>"
    //
    //   Authentication: ML-KEM-768, Post-Quantum
    //   "decryption": "mlkem768x25519plus.native.600s.<64-byte-seed>"
    //   "encryption": "mlkem768x25519plus.native.0rtt.<1184-byte-client>"
    let block_header = match auth {
        VlessEncryptionAuth::X25519 => "Authentication: X25519",
        VlessEncryptionAuth::Mlkem768 => "Authentication: ML-KEM-768",
    };
    let lines: Vec<&str> = stdout.lines().collect();
    let header_idx = lines
        .iter()
        .position(|l| l.starts_with(block_header))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "`xray vlessenc` output missing header `{block_header}` — \
                 xray version may be too old (need post-mlkem support)"
            )
        })?;
    // The decryption line is at +1, encryption at +2 from the header.
    let server_str = lines
        .get(header_idx + 1)
        .ok_or_else(|| anyhow::anyhow!("vlessenc output truncated after header"))?;
    let client_str = lines
        .get(header_idx + 2)
        .ok_or_else(|| anyhow::anyhow!("vlessenc output truncated after decryption line"))?;

    Ok(VlessEncryptionKeypair {
        server_key: extract_trailing_key(server_str, "decryption")?,
        client_key: extract_trailing_key(client_str, "encryption")?,
    })
}

/// Pluck the base64 key from a `"<label>": "mlkem768x25519plus.<mode>.<secs>.<key>"`
/// line. We ignore mode/secs because those come from the operator's form
/// settings at runtime — we only need the raw key half.
fn extract_trailing_key(line: &str, label: &str) -> anyhow::Result<String> {
    // Find the `"` after `:` to get the quoted value
    let prefix = format!("\"{label}\":");
    let after_label = line
        .find(&prefix)
        .map(|i| &line[i + prefix.len()..])
        .ok_or_else(|| anyhow::anyhow!("`{label}` field not found in line: {line:?}"))?;
    let quoted = after_label
        .trim()
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| anyhow::anyhow!("`{label}` value not quoted in: {line:?}"))?;
    // The value format is `mlkem768x25519plus.<mode>.<secs>.<key>`.
    // The key is everything after the last dot.
    let key = quoted
        .rsplit('.')
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty value for `{label}`"))?;
    if key.is_empty() {
        anyhow::bail!("extracted `{label}` key is empty");
    }
    Ok(key.to_owned())
}

/// Generate a fresh 8-byte `short_id`, returned as a 16-character lowercase
/// hex string.
pub fn generate_short_id() -> String {
    hex_lower(&os_random_bytes::<8>())
}

/// Encode bytes as a lowercase hex string. Uses a single allocation +
/// `write!` instead of `bytes.iter().map(format!).collect()`, which
/// allocates one `String` per byte. Writing to a `String` is infallible,
/// so the `write!` results can't fail.
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A freshly-generated ECH (Encrypted Client Hello) key bundle. Both halves
/// are `base64.StdEncoding` strings — exactly what `xray tls ech` prints and
/// what the `tls::Config.ech_server_keys` / `ech_config_list` fields expect.
///
/// * `ech_server_keys` — secret. Goes into the inbound's TLS settings; the
///   panel sends this byte-stream (after base64-decode) to xray as
///   `ech_server_keys` in the proto. **Never log.**
/// * `ech_config_list` — public. Clients embed this in their TLS Client
///   Hello to negotiate ECH. We currently surface it for the operator to
///   copy into client config; the panel doesn't persist it because xray
///   derives it from `ech_server_keys` on boot.
#[derive(serde::Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub struct EchKeyBundle {
    pub ech_server_keys: String,
    pub ech_config_list: String,
}

/// Generate a fresh ECH keypair by shelling out to `xray tls ech`.
///
/// Why subprocess (same rationale as `generate_vless_encryption_keypair`):
/// the ECH wire format is a non-trivial concatenation of HPKE public-key,
/// AEAD/KDF lists, `MaxNameLength`, `PublicName`, and extension blob, all
/// length-prefixed per RFC. xray's CLI gets this right by construction;
/// duplicating the format in Rust would mean tracking the spec by hand and
/// would risk drift between what we generate and what xray accepts at
/// handshake time. The xray binary is already installed under `data/xray/`
/// — calling it is the cheap, correct path.
///
/// `server_name` is the public `ECHConfig` `public_name` — clients fall back
/// to this hostname when ECH-rejected (handshake without encrypted SNI).
/// Defaults to `cloudflare-ech.com` to match xray's own default, which
/// blends in with the largest public ECH-using bucket.
pub async fn generate_ech_server_keys(
    xray_binary: &std::path::Path,
    server_name: Option<&str>,
) -> anyhow::Result<EchKeyBundle> {
    let server_name = server_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cloudflare-ech.com");

    let stdout = crate::xray::cli::run(
        xray_binary,
        vec![
            "tls".to_owned(),
            "ech".to_owned(),
            "--serverName".to_owned(),
            server_name.to_owned(),
        ],
    )
    .await?;
    let stdout = String::from_utf8_lossy(&stdout);

    // Output shape:
    //   ECH config list:
    //   <base64.StdEncoding>
    //   ECH server keys:
    //   <base64.StdEncoding>
    //
    // We pull the values by walking the lines once and grabbing the line
    // after each header marker. Trim() the value defensively in case xray
    // ever adds trailing whitespace.
    let mut iter = stdout.lines();
    let mut config_list = None;
    let mut server_keys = None;
    while let Some(line) = iter.next() {
        let line = line.trim();
        if line.starts_with("ECH config list") {
            config_list = iter.next().map(|s| s.trim().to_owned());
        } else if line.starts_with("ECH server keys") {
            server_keys = iter.next().map(|s| s.trim().to_owned());
        }
    }

    let ech_server_keys = server_keys
        .ok_or_else(|| anyhow::anyhow!("`xray tls ech` output missing `ECH server keys` block"))?;
    let ech_config_list = config_list
        .ok_or_else(|| anyhow::anyhow!("`xray tls ech` output missing `ECH config list` block"))?;
    if ech_server_keys.is_empty() {
        anyhow::bail!("`xray tls ech` returned empty ECH server keys");
    }

    Ok(EchKeyBundle {
        ech_server_keys,
        ech_config_list,
    })
}

/// A self-signed certificate for a TLS inbound, as the form's "Generate"
/// button receives it: both halves in PEM, plus the certificate's SHA-256 —
/// the pin the inbound's share links will carry (`pinSHA256` / `pcs`), shown in
/// the form for an outbound on another server that has to pin it by hand.
#[derive(serde::Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub struct SelfSignedCert {
    pub certificate: String,
    /// PKCS#8 private key. SECRET — never log.
    pub key: String,
    /// Lowercase hex, the same value `TlsSecurity::cert_pin_sha256` derives.
    pub pin_sha256: String,
}

/// How long a generated certificate lasts. A client that pins it accepts the
/// matching leaf without checking dates (xray returns before any chain or
/// expiry check), so a short life would only force a re-issue — and with it a
/// new pin for every client — for nothing.
const SELF_SIGNED_YEARS: i32 = 10;

/// Issue a self-signed ECDSA P-256 server certificate for `name` (a hostname,
/// optionally `*.`, or an IP). The name goes into both the subject CN and the
/// SAN, as on any real server certificate, so a prober that sends that SNI sees
/// an ordinary leaf rather than a tool's default subject.
pub fn generate_self_signed_cert(name: &str) -> anyhow::Result<SelfSignedCert> {
    use chrono::Datelike as _;
    use rcgen::{
        CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, date_time_ymd,
    };
    use sha2::{Digest as _, Sha256};

    let name = cert_subject_name(name)?;
    let mut params = CertificateParams::new(vec![name.clone()])?;
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, name);
    params.distinguished_name = subject;
    // Valid from yesterday, so a client whose clock runs behind is not refused.
    let from = chrono::Utc::now().date_naive() - chrono::Days::new(1);
    let (month, day) = (u8::try_from(from.month())?, u8::try_from(from.day())?);
    params.not_before = date_time_ymd(from.year(), month, day);
    // Day capped at 28: the same date has to exist ten years on (29 February).
    params.not_after = date_time_ymd(from.year() + SELF_SIGNED_YEARS, month, day.min(28));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    Ok(SelfSignedCert {
        certificate: cert.pem(),
        key: key.serialize_pem(),
        pin_sha256: hex_lower(&Sha256::digest(cert.der())),
    })
}

/// The name a certificate is issued for: an IP (IPv6 brackets dropped) or a DNS
/// name made of letters, digits and inner hyphens, with an optional leading
/// `*.`. rcgen on its own takes any ASCII, spaces included, and a certificate
/// for a name no client can send fails far from here with nothing pointing back.
pub fn cert_subject_name(raw: &str) -> anyhow::Result<String> {
    let name = raw.trim();
    let unbracketed = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return Ok(unbracketed.to_owned());
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let host = name.strip_prefix("*.").unwrap_or(name);
    anyhow::ensure!(
        name.len() <= 253 && host.split('.').all(label_ok),
        "{name:?} is not a hostname or IP address"
    );
    Ok(name.to_ascii_lowercase())
}

/// Decode a base64-url (no-pad) x25519 key back into raw 32 bytes for proto
/// serialization.
pub fn decode_x25519_key(encoded: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid base64-url x25519 key: {e}"))?;
    if bytes.len() != 32 {
        anyhow::bail!("x25519 key must decode to 32 bytes, got {}", bytes.len());
    }
    Ok(bytes)
}

/// A `WireGuard` keypair, encoded the way `WireGuard` itself prints keys:
/// standard base64 with padding, 44 characters.
///
/// Serialised because the create form asks for a pair up front (`POST
/// /api/keygen/wireguard-keypair`) the same way Reality does: the operator sees
/// the public key the clients will carry before the inbound exists, instead of
/// staring at an empty field until the first save.
#[derive(serde::Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/protocol.ts")]
pub struct WireguardKeypair {
    pub private_key: String,
    pub public_key: String,
}

/// Generate a `WireGuard` pre-shared key: 32 random bytes in the same base64
/// `wg genpsk` prints. Unlike the keypair this one has no public half — both
/// sides hold the identical string, so it is generated once per peer and
/// written into that peer's config and into the server's peer entry.
pub fn generate_preshared_key() -> String {
    STANDARD.encode(os_random_bytes::<32>())
}

/// Generate a `WireGuard` keypair. Same curve as Reality's, different clothes —
/// `WireGuard` tooling and Cloudflare both speak standard base64, and a key in
/// Reality's url-safe form is rejected by the far end without explanation.
pub fn generate_wireguard_keypair() -> WireguardKeypair {
    let secret = StaticSecret::from(os_random_bytes::<32>());
    let public = PublicKey::from(&secret);
    WireguardKeypair {
        private_key: STANDARD.encode(secret.to_bytes()),
        public_key: STANDARD.encode(public.to_bytes()),
    }
}

/// Derive the public half of a `WireGuard` keypair from its private half.
///
/// The mirror of `derive_reality_public_key` for the other key format: it takes
/// whatever spelling the private key arrived in and answers in the one
/// `WireGuard` prints, so the value can go straight into a client's config.
pub fn derive_wireguard_public_key(private_key: &str) -> anyhow::Result<String> {
    let hex = parse_wireguard_key(private_key)?;
    let raw = (0..32)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|e| anyhow::anyhow!("private key is not hex after parsing: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("wireguard private key must be 32 bytes"))?;
    let public = PublicKey::from(&StaticSecret::from(arr));
    Ok(STANDARD.encode(public.to_bytes()))
}

/// Normalise a `WireGuard` key to the hex form the core's proto carries.
///
/// A mirror of `ParseWireGuardKey` (`infra/conf/wireguard.go`): 64 hex chars
/// pass through, anything else is base64 — standard alphabet when it contains
/// `+` or `/`, url-safe otherwise, padding optional. `WireGuard` tools and
/// Cloudflare both hand out standard base64, which is why this cannot reuse
/// `decode_x25519_key` (Reality's url-safe-only decoder).
///
/// The conversion has to happen somewhere: the panel stores keys as `WireGuard`
/// writes them, and the core's `DeviceConfig.secret_key` is written straight
/// into wireguard-go's UAPI, which reads hex.
pub fn parse_wireguard_key(key: &str) -> anyhow::Result<String> {
    let key = key.trim();
    anyhow::ensure!(!key.is_empty(), "wireguard key must not be empty");
    if key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(key.to_ascii_lowercase());
    }
    let stripped = key.trim_end_matches('=');
    let raw = if stripped.contains('+') || stripped.contains('/') {
        STANDARD_NO_PAD.decode(stripped.as_bytes())
    } else {
        URL_SAFE_NO_PAD.decode(stripped.as_bytes())
    }
    .map_err(|e| anyhow::anyhow!("wireguard key is neither hex nor base64: {e}"))?;
    anyhow::ensure!(
        raw.len() == 32,
        "wireguard key must decode to 32 bytes, got {}",
        raw.len()
    );
    Ok(hex_lower(&raw))
}

/// Decode a hex-encoded `short_id` (0–16 chars) into **exactly 8 bytes**,
/// zero-padded on the right. A shorter id like `"324a8e7c"` becomes
/// `0x324a8e7c` followed by four zero bytes; the empty string becomes all
/// zeros.
///
/// The fixed 8-byte width is mandatory, not cosmetic: xray's runtime Reality
/// config (`reality/config.go`) builds its shortId set with
/// `*(*[8]byte)(shortId)`, which reinterprets the slice's backing array as a
/// fixed `[8]byte`. If the slice is shorter than 8 bytes that read runs past
/// the allocation and the Go runtime **panics**, killing the whole xray
/// process the moment the inbound is added over gRPC. xray's own JSON config
/// path pads identically (`make([]byte, 8)` then `hex.Decode`), so emitting 8
/// bytes here keeps the two paths byte-for-byte equivalent.
pub fn decode_short_id(hex_str: &str) -> anyhow::Result<Vec<u8>> {
    if hex_str.len() > 16 || !hex_str.len().is_multiple_of(2) {
        anyhow::bail!(
            "short_id must be 0–16 hex chars (got {} chars)",
            hex_str.len()
        );
    }
    let mut out = vec![0u8; 8];
    for (i, chunk) in hex_str.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| anyhow::anyhow!("non-utf8 short_id"))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|e| anyhow::anyhow!("invalid hex in short_id: {e}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{hex_lower, os_random_bytes};

    /// Both callers of these helpers pick their width through a const generic,
    /// which compiles at any size — so the widths that matter are pinned here.
    /// The JWT secret in particular is checked at startup against a `MIN_LEN` of
    /// 32 measured on the HEX string, so a mistaken `::<16>()` would produce
    /// exactly 32 chars, pass that guard, and silently halve the entropy.
    #[test]
    fn helper_widths_are_what_the_callers_expect() {
        assert_eq!(
            hex_lower(&os_random_bytes::<16>()).len(),
            32,
            "subscription token"
        );
        assert_eq!(hex_lower(&os_random_bytes::<32>()).len(), 64, "jwt secret");
        assert!(hex_lower(&[0x0a, 0xff]).chars().all(|c| !c.is_uppercase()));
        assert_eq!(hex_lower(&[0x0a, 0xff]), "0aff");
    }

    use super::*;

    // === generate_reality_keypair =========================================
    #[test]
    fn keypair_has_correct_base64url_length() {
        // x25519 keys are 32 raw bytes → base64-url-no-pad = 43 chars.
        let kp = generate_reality_keypair();
        assert_eq!(kp.private_key.len(), 43, "private: {}", kp.private_key);
        assert_eq!(kp.public_key.len(), 43, "public: {}", kp.public_key);
    }

    #[test]
    fn keypair_uses_url_safe_alphabet() {
        // No `+`, `/`, or `=` — those would break URL-embedded share links.
        let kp = generate_reality_keypair();
        for ch in kp.private_key.chars().chain(kp.public_key.chars()) {
            assert!(
                ch.is_ascii_alphanumeric() || ch == '-' || ch == '_',
                "non-url-safe char {ch:?}"
            );
        }
    }

    #[test]
    fn keypair_is_distinct_between_calls() {
        // OS RNG: two consecutive calls must not collide.
        let a = generate_reality_keypair();
        let b = generate_reality_keypair();
        assert_ne!(a.private_key, b.private_key);
    }

    #[test]
    fn keypair_roundtrips_through_decode_x25519_key() {
        let kp = generate_reality_keypair();
        assert_eq!(decode_x25519_key(&kp.private_key).unwrap().len(), 32);
        assert_eq!(decode_x25519_key(&kp.public_key).unwrap().len(), 32);
    }

    // === generate_short_id ================================================
    #[test]
    fn short_id_is_16_lowercase_hex() {
        let s = generate_short_id();
        assert_eq!(s.len(), 16);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn short_id_distinct_between_calls() {
        let a = generate_short_id();
        let b = generate_short_id();
        assert_ne!(a, b);
    }

    // === decode_x25519_key ================================================
    #[test]
    fn decode_x25519_rejects_non_base64() {
        assert!(decode_x25519_key("not valid base64!!").is_err());
    }

    #[test]
    fn decode_x25519_rejects_wrong_length() {
        // 16 bytes of zeros in base64-url
        let too_short = URL_SAFE_NO_PAD.encode([0u8; 16]);
        let err = decode_x25519_key(&too_short).unwrap_err().to_string();
        assert!(err.contains("32 bytes"), "got: {err}");
    }

    // === decode_short_id ==================================================
    #[test]
    fn decode_short_id_empty_is_valid() {
        // "" is valid and pads to the all-zero 8-byte shortId (matches xray's
        // JSON path, which also yields 8 zero bytes for an empty string).
        assert_eq!(decode_short_id("").unwrap(), vec![0u8; 8]);
    }

    #[test]
    fn decode_short_id_full_8_bytes() {
        let bytes = decode_short_id("324a8e7cebaec7c2").unwrap();
        assert_eq!(bytes, vec![0x32, 0x4a, 0x8e, 0x7c, 0xeb, 0xae, 0xc7, 0xc2]);
    }

    #[test]
    fn decode_short_id_partial_is_zero_padded_to_8() {
        // Shorter short_ids are valid, but MUST be right-padded to 8 bytes —
        // xray's runtime Reality config does `*(*[8]byte)(shortId)` and panics
        // (taking the whole process down) on anything shorter. Regression test
        // for the gRPC AddInbound crash.
        assert_eq!(
            decode_short_id("01ab23cd").unwrap(),
            vec![0x01, 0xab, 0x23, 0xcd, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn decode_short_id_rejects_odd_length() {
        let err = decode_short_id("abc").unwrap_err().to_string();
        assert!(err.contains("hex chars"), "got: {err}");
    }

    #[test]
    fn decode_short_id_rejects_too_long() {
        // 18 hex chars = 9 bytes — Reality caps at 8.
        assert!(decode_short_id("324a8e7cebaec7c2ff").is_err());
    }

    #[test]
    fn decode_short_id_rejects_non_hex_chars() {
        assert!(decode_short_id("zzzzzzzz").is_err());
    }

    #[test]
    fn decode_short_id_roundtrips_with_generator() {
        let s = generate_short_id();
        assert_eq!(decode_short_id(&s).unwrap().len(), 8);
    }
}

#[cfg(test)]
mod wireguard_tests {
    use super::*;

    /// A generated pair must round-trip: the public half derived from the
    /// private one has to match what generation returned, or every client
    /// config this panel writes would name a key the server does not hold.
    #[test]
    fn a_generated_pair_derives_back_to_itself() {
        let kp = generate_wireguard_keypair();
        assert_eq!(
            derive_wireguard_public_key(&kp.private_key).unwrap(),
            kp.public_key
        );
        // WireGuard prints 44-character base64, padding included.
        assert_eq!(kp.private_key.len(), 44);
        assert_eq!(kp.public_key.len(), 44);
    }

    /// The key a peer's config carries is whichever spelling the far end used;
    /// the proto wants hex either way.
    #[test]
    fn every_spelling_of_a_key_lands_on_the_same_hex() {
        let kp = generate_wireguard_keypair();
        let hex = parse_wireguard_key(&kp.private_key).unwrap();
        assert_eq!(hex.len(), 64);
        assert_eq!(parse_wireguard_key(&hex).unwrap(), hex);
        // Deriving from the hex form gives the same public key as from base64.
        assert_eq!(
            derive_wireguard_public_key(&hex).unwrap(),
            derive_wireguard_public_key(&kp.private_key).unwrap()
        );
    }

    #[test]
    fn a_key_that_is_not_a_key_is_refused() {
        for bad in ["", "hunter2", "not base64 at all!!", "deadbeef"] {
            assert!(parse_wireguard_key(bad).is_err(), "{bad} should be refused");
        }
    }
}

#[cfg(test)]
mod self_signed_tests {
    use super::*;
    use crate::security::tls::{
        TlsCertSource, TlsCertUsage, TlsCertificate, TlsSecurity, pem_pin_sha256,
    };
    use rcgen::PublicKeyData as _;

    fn inbound_tls(cert: &SelfSignedCert) -> TlsSecurity {
        TlsSecurity {
            certificates: vec![TlsCertificate {
                source: TlsCertSource::Inline,
                cert: cert.certificate.clone(),
                key: cert.key.clone(),
                usage: TlsCertUsage::Encipherment,
                ocsp_stapling: 0,
                build_chain: false,
                one_time_loading: true,
            }],
            self_signed: Some(true),
            ..TlsSecurity::default()
        }
    }

    /// The pin the button shows has to be the one the share links will carry,
    /// or an outbound set from it never connects.
    #[test]
    fn the_shown_pin_is_the_one_links_carry() {
        let cert = generate_self_signed_cert("hy.example.com").unwrap();
        assert_eq!(
            inbound_tls(&cert).cert_pin_sha256().as_deref(),
            Some(cert.pin_sha256.as_str())
        );
    }

    /// The form asks for the pin of whatever PEM is in its field: a chain is
    /// pinned by its leaf, and text with no certificate in it has no pin.
    #[test]
    fn a_pasted_chain_is_pinned_by_its_leaf() {
        let leaf = generate_self_signed_cert("hy.example.com").unwrap();
        let other = generate_self_signed_cert("ca.example.com").unwrap();
        let chain = format!("{}\r\n{}", leaf.certificate, other.certificate);
        assert_eq!(pem_pin_sha256(&chain), Some(leaf.pin_sha256));
        for none in ["", "/etc/ssl/fullchain.pem", other.key.as_str()] {
            assert_eq!(pem_pin_sha256(none), None, "{none:.20}");
        }
    }

    /// The key is the one the certificate was issued for, in the PKCS#8 form
    /// any tool reads, and the name sits in the certificate.
    #[test]
    fn key_and_name_belong_to_the_certificate() {
        let cert = generate_self_signed_cert("Hy.Example.com").unwrap();
        assert!(
            cert.key.starts_with("-----BEGIN PRIVATE KEY-----"),
            "{}",
            &cert.key[..40]
        );
        let key = rcgen::KeyPair::from_pem(&cert.key).unwrap();
        let der = pem_first_der(&cert.certificate);
        let spki = key.subject_public_key_info();
        assert!(der.windows(spki.len()).any(|w| w == spki.as_slice()));
        let name = b"hy.example.com";
        assert!(der.windows(name.len()).any(|w| w == name));
        // A second press gives a different certificate.
        assert_ne!(
            generate_self_signed_cert("hy.example.com")
                .unwrap()
                .pin_sha256,
            generate_self_signed_cert("hy.example.com")
                .unwrap()
                .pin_sha256
        );
    }

    #[test]
    fn hostnames_ips_and_wildcards_pass_everything_else_does_not() {
        for ok in [
            "hy.example.com",
            "*.example.com",
            "localhost",
            "1.2.3.4",
            "[2001:db8::1]",
        ] {
            assert!(cert_subject_name(ok).is_ok(), "{ok} should pass");
        }
        assert_eq!(cert_subject_name("[2001:db8::1]").unwrap(), "2001:db8::1");
        for bad in [
            "",
            "a b.com",
            "-x.com",
            "x..com",
            "x.com.",
            "https://x.com",
            "привет.рф",
        ] {
            assert!(cert_subject_name(bad).is_err(), "{bad:?} should be refused");
        }
    }

    fn pem_first_der(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        STANDARD.decode(body).unwrap()
    }
}
