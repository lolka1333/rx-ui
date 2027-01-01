//! Standard TLS — operator-provided cert chain + key, optional ALPN,
//! min/max version, cipher suites, session resumption, ECH, master-key-log.
//! Cert material lives as inline PEM (stored in the panel DB), as files on the
//! server, or as a certificate the panel gets from Let's Encrypt itself. The
//! last two reach the core with their paths as well, and it re-reads those
//! every hour.

use super::{Security, SecurityKind};
use crate::xray::keygen::hex_lower;
use crate::xray::proto::xray::common::serial::TypedMessage;
use crate::xray::proto::xray::transport::internet::tls::{
    Certificate as XrayCertificate, Config as XrayTlsConfig, certificate::Usage as XrayCertUsage,
};
use anyhow::Context as _;
use base64::Engine as _;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use ts_rs::TS;

const TYPE_TLS_CONFIG: &str = "xray.transport.internet.tls.Config";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub enum TlsCertSource {
    Inline,
    Path,
    /// Issued and renewed by the panel (see [`crate::acme`]); the certificate's
    /// `cert` field holds the domain, `key` is unused.
    Acme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, Default)]
#[serde(rename_all = "lowercase")]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub enum TlsCertUsage {
    #[default]
    Encipherment,
    Verify,
    Issue,
}

const fn default_true_bool() -> bool {
    true
}

/// Extract the first `CERTIFICATE` PEM block from a bundle and decode it to
/// DER. Tolerates surrounding text, multiple blocks and CRLF. `None` when
/// there's no well-formed certificate block.
fn pem_first_certificate_der(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let body_start = pem.find(BEGIN)? + BEGIN.len();
    let rest = &pem[body_start..];
    let body_end = rest.find(END)?;
    let b64: String = rest[..body_end].split_whitespace().collect();
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// SHA-256 of the first certificate in a PEM blob, in lowercase hex — the
/// format both xray's `pinnedPeerCertSha256` and the hysteria2 `pinSHA256` URI
/// param accept for a fingerprint. `None` when there is no certificate to read.
pub fn pem_pin_sha256(pem: &str) -> Option<String> {
    Some(hex_lower(&Sha256::digest(pem_first_certificate_der(pem)?)))
}

/// What the core is handed for one certificate: the PEM pair, and the files it
/// came from when it came from files.
#[derive(Default)]
struct Material {
    cert: Vec<u8>,
    key: Vec<u8>,
    cert_path: String,
    key_path: String,
}

impl Material {
    /// Contents and paths both. The core re-reads the paths later but starts
    /// from the contents: given paths alone it serves no certificate at all.
    fn from_files(cert: &Path, key: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            cert: read_pem(cert, "CERTIFICATE")?,
            key: read_pem(key, "PRIVATE KEY")?,
            cert_path: cert.to_string_lossy().into_owned(),
            key_path: key.to_string_lossy().into_owned(),
        })
    }
}

/// A PEM file of the kind asked for. The core drops anything else without a
/// word, and the inbound then refuses every client.
fn read_pem(path: &Path, label: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        path.is_absolute(),
        "{} is not a full path to a file",
        path.display()
    );
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    anyhow::ensure!(
        text.contains("-----BEGIN ") && text.contains(&format!("{label}-----")),
        "{} holds no PEM {}",
        path.display(),
        label.to_lowercase()
    );
    Ok(bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize, TS, PartialEq, Eq)]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub struct TlsCertificate {
    pub source: TlsCertSource,
    /// PEM blob (Inline), filesystem path (Path) or domain (Acme).
    pub cert: String,
    pub key: String,
    #[serde(default)]
    pub usage: TlsCertUsage,
    #[serde(default)]
    #[ts(type = "number")]
    pub ocsp_stapling: i64,
    #[serde(default)]
    pub build_chain: bool,
    #[serde(default = "default_true_bool")]
    pub one_time_loading: bool,
}

impl TlsCertificate {
    /// SHA-256 of the leaf, the operator's own certificate being PEM or a file.
    /// `None` when it cannot be read.
    pub fn pin_sha256(&self) -> Option<String> {
        match self.source {
            TlsCertSource::Inline => pem_pin_sha256(&self.cert),
            TlsCertSource::Path => {
                let pem = read_pem(Path::new(self.cert.trim()), "CERTIFICATE").ok()?;
                pem_pin_sha256(&String::from_utf8_lossy(&pem))
            }
            TlsCertSource::Acme => None,
        }
    }

    fn material(&self) -> anyhow::Result<Material> {
        let (cert, key) = (self.cert.trim(), self.key.trim());
        anyhow::ensure!(!cert.is_empty(), "certificate has empty 'cert'");
        anyhow::ensure!(
            !key.is_empty() || self.source == TlsCertSource::Acme,
            "certificate has empty 'key'"
        );
        match self.source {
            TlsCertSource::Inline => Ok(Material {
                cert: cert.as_bytes().to_vec(),
                key: key.as_bytes().to_vec(),
                ..Material::default()
            }),
            TlsCertSource::Path => Material::from_files(Path::new(cert), Path::new(key)),
            TlsCertSource::Acme => {
                let files = crate::acme::files(cert)?;
                Material::from_files(&files.cert, &files.key).with_context(|| {
                    format!("there is no Let's Encrypt certificate for {cert} on this server")
                })
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = "../../frontend/src/api/types/security.ts")]
pub struct TlsSecurity {
    /// At least one entry required when actually using TLS. Empty
    /// vector is valid for "configured TLS but not enabled" pre-stage.
    pub certificates: Vec<TlsCertificate>,
    pub server_name: Option<String>,
    /// `["h2","http/1.1"]` — order is significant, first wins ALPN
    /// negotiation. Default behaviour (None) = `["http/1.1"]` only
    /// (WS-compatible).
    pub alpn: Option<Vec<String>>,
    /// "1.2" / "1.3" / "" (xray default = "1.2")
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub cipher_suites: Option<String>,
    pub enable_session_resumption: Option<bool>,
    pub reject_unknown_sni: Option<bool>,
    /// NSS-keylog file path. Debug only — exposes session keys.
    pub master_key_log: Option<String>,
    /// base64-encoded ECH server key bundle (PRIVATE — never leaves
    /// the panel except as part of the inbound config xray reads).
    pub ech_server_keys: Option<String>,
    /// base64-encoded ECH config list (PUBLIC — clients embed this in
    /// the TLS Client Hello). Derived from `ech_server_keys` by xray
    /// at keygen time. Persisted so the share-link builder can embed
    /// it as the `ech=` URL param without re-running keygen.
    pub ech_config_list: Option<String>,
    /// TLS 1.3 curves list. None = xray default.
    pub curve_preferences: Option<Vec<String>>,
    /// uTLS `ClientHello` fingerprint the client emulates ("chrome",
    /// "firefox", "randomized", a version-pinned `hello*`, …). On an inbound
    /// this travels in the share-link as `fp=` (the server doesn't emulate);
    /// on an OUTBOUND it IS emitted into the TLS proto (`fingerprint`, field
    /// 11) so the relay's dialer emulates it. `None`/empty defaults to
    /// "chrome".
    pub fingerprint: Option<String>,
    /// CLIENT-side (outbound relay) only — verify the upstream server's
    /// certificate against these names instead of the dial address. The
    /// sanctioned replacement for the removed `allowInsecure` when relaying
    /// to a server whose cert SAN doesn't match the address it's dialed by.
    /// Ignored on inbounds (the server build never reads it).
    #[serde(default)]
    pub verify_peer_cert_by_name: Option<Vec<String>>,
    /// CLIENT-side only — pin the upstream's certificate by SHA-256 (hex,
    /// optionally colon-separated, or base64). The strict alternative to
    /// `verify_peer_cert_by_name`. Ignored on inbounds.
    #[serde(default)]
    pub pinned_peer_cert_sha256: Option<Vec<String>>,
    /// Operator flag: this inbound serves a SELF-SIGNED (not publicly trusted)
    /// certificate. When set, share links distribute the leaf cert's SHA-256 —
    /// `pinSHA256=` in hysteria2 links, `pcs=` in vless ones — so clients pin
    /// it instead of failing chain validation. This is the fork's replacement for the removed
    /// `allowInsecure`/`insecure=1` on self-signed inbounds — leave it off for
    /// a real CA cert (pinning would break clients on the next renewal).
    #[serde(default)]
    pub self_signed: Option<bool>,
}

impl TlsSecurity {
    /// SNI a remote client should send: explicit `server_name` when set,
    /// otherwise the caller's fallback (transport-level host, or the
    /// share-link host for protocols without their own host field).
    pub fn effective_sni<'a>(&'a self, fallback: &'a str) -> &'a str {
        self.server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback)
    }

    /// uTLS fingerprint the client emulates, defaulting to "chrome" (the safest
    /// blanket value behind CDNs/inspectors) when unset or blank. Mirrors
    /// `RealitySecurity::effective_fingerprint`.
    fn effective_fingerprint(&self) -> &str {
        self.fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("chrome")
    }

    /// SHA-256 (lowercase hex) of the first certificate's leaf DER. `None` when
    /// there is no certificate to read.
    pub fn cert_pin_sha256(&self) -> Option<String> {
        self.certificates.first()?.pin_sha256()
    }

    /// The pin share links give out — `pinSHA256=` (hysteria2), `pcs=` (vless)
    /// — when the certificate is marked self-signed. `None` when clients check
    /// it the ordinary way, which they always do for one from Let's Encrypt: a
    /// pin there would cut every client off at the next renewal.
    ///
    /// A pin that cannot be worked out is an error: the link would be unusable
    /// (nothing vouches for the certificate), and silently so.
    pub fn link_pin(&self) -> anyhow::Result<Option<String>> {
        let from_ca = |c: &TlsCertificate| c.source == TlsCertSource::Acme;
        if self.self_signed != Some(true) || self.certificates.first().is_some_and(from_ca) {
            return Ok(None);
        }
        self.cert_pin_sha256().map(Some).context(
            "the certificate is marked self-signed, but it cannot be read to take its \
             fingerprint for the link",
        )
    }

    /// The domains whose certificates this inbound takes from [`crate::acme`].
    pub fn acme_domains(&self) -> Vec<String> {
        self.certificates
            .iter()
            .filter(|c| c.source == TlsCertSource::Acme)
            .map(|c| c.cert.trim().to_owned())
            .collect()
    }

    fn build_one_certificate(spec: &TlsCertificate) -> anyhow::Result<XrayCertificate> {
        let material = spec.material()?;
        let usage = match spec.usage {
            TlsCertUsage::Encipherment => XrayCertUsage::Encipherment,
            TlsCertUsage::Verify => XrayCertUsage::AuthorityVerify,
            TlsCertUsage::Issue => XrayCertUsage::AuthorityIssue,
        };
        #[allow(clippy::cast_sign_loss)]
        let ocsp = spec.ocsp_stapling.max(0) as u64;
        let one_time_loading = match spec.source {
            TlsCertSource::Inline => true,
            TlsCertSource::Path => spec.one_time_loading,
            // How a renewal reaches the core.
            TlsCertSource::Acme => false,
        };
        Ok(XrayCertificate {
            certificate: material.cert,
            key: material.key,
            usage: usage as i32,
            ocsp_stapling: ocsp,
            certificate_path: material.cert_path,
            key_path: material.key_path,
            one_time_loading,
            build_chain: spec.build_chain,
        })
    }
}

impl Security for TlsSecurity {
    fn kind(&self) -> SecurityKind {
        SecurityKind::Tls
    }
    fn xray_type_url(&self) -> &'static str {
        TYPE_TLS_CONFIG
    }
    fn share_link_params(&self, fallback_host: &str) -> Vec<(String, String)> {
        let sni = self.effective_sni(fallback_host);
        let mut params = vec![("security".to_owned(), "tls".to_owned())];
        if !sni.is_empty() {
            params.push(("sni".to_owned(), sni.to_owned()));
        }
        if let Some(alpn) = &self.alpn
            && !alpn.is_empty()
        {
            params.push(("alpn".to_owned(), alpn.join(",")));
        }
        // uTLS fingerprint the client emulates (defaults to chrome when unset).
        params.push(("fp".to_owned(), self.effective_fingerprint().to_owned()));
        // Public ECH config list. xray-compatible clients (NekoBox,
        // v2rayN, Stash, sing-box) read `ech=` from the URL and feed
        // it into TLS Client Hello — no out-of-band copy-paste.
        if let Some(ech) = &self.ech_config_list
            && !ech.is_empty()
        {
            params.push(("ech".to_owned(), ech.clone()));
        }
        params
    }

    fn build_settings(&self) -> anyhow::Result<Option<TypedMessage>> {
        if self.certificates.is_empty() {
            anyhow::bail!("security=tls requires at least one certificate");
        }

        let certificates: anyhow::Result<Vec<XrayCertificate>> = self
            .certificates
            .iter()
            .map(Self::build_one_certificate)
            .collect();
        let certificate = certificates?;

        let alpn = self
            .alpn
            .clone()
            .unwrap_or_else(|| vec!["http/1.1".to_owned()]);
        let min_version = self
            .min_version
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "1.2".to_owned());
        let max_version = self.max_version.clone().unwrap_or_default();
        let cipher_suites = self.cipher_suites.clone().unwrap_or_default();
        let master_key_log = self.master_key_log.clone().unwrap_or_default();

        let ech_server_keys = self
            .ech_server_keys
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(|e| anyhow::anyhow!("ech_server_keys: invalid base64: {e}"))
            })
            .transpose()?
            .unwrap_or_default();

        let curve_preferences = self.curve_preferences.clone().unwrap_or_default();

        let cfg = XrayTlsConfig {
            certificate,
            server_name: self.server_name.clone().unwrap_or_default(),
            next_protocol: alpn,
            min_version,
            max_version,
            cipher_suites,
            enable_session_resumption: self.enable_session_resumption.unwrap_or(false),
            master_key_log,
            ech_server_keys,
            curve_preferences,
            reject_unknown_sni: self.reject_unknown_sni.unwrap_or(false),
            ..XrayTlsConfig::default()
        };
        Ok(Some(TypedMessage {
            r#type: TYPE_TLS_CONFIG.to_owned(),
            value: cfg.encode_to_vec(),
        }))
    }

    fn build_client_settings(&self) -> anyhow::Result<Option<TypedMessage>> {
        // Outbound/client TLS: NO certificates (the client validates the
        // upstream server's chain) — SNI + ALPN + version knobs, PLUS the
        // client-only fields a relay needs: the uTLS `fingerprint` (proto
        // field 11, read by the TCP dialer), and the `allowInsecure`
        // replacements `verify_peer_cert_by_name` / `pinned_peer_cert_sha256`
        // for self-signed upstreams (allowInsecure itself hard-errors in this
        // xray version).
        let alpn = self
            .alpn
            .clone()
            .unwrap_or_else(|| vec!["http/1.1".to_owned()]);
        let min_version = self
            .min_version
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "1.2".to_owned());
        // Match the share-link default so the relay's emulated ClientHello
        // lines up with what the operator advertises to clients.
        let fingerprint = self.effective_fingerprint().to_owned();
        let pinned_peer_cert_sha256 = self
            .pinned_peer_cert_sha256
            .clone()
            .unwrap_or_default()
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| decode_cert_sha256(s))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let cfg = XrayTlsConfig {
            certificate: Vec::new(),
            server_name: self.server_name.clone().unwrap_or_default(),
            next_protocol: alpn,
            min_version,
            max_version: self.max_version.clone().unwrap_or_default(),
            cipher_suites: self.cipher_suites.clone().unwrap_or_default(),
            fingerprint,
            verify_peer_cert_by_name: self
                .verify_peer_cert_by_name
                .clone()
                .unwrap_or_default()
                .into_iter()
                .filter(|s| !s.trim().is_empty())
                .collect(),
            pinned_peer_cert_sha256,
            // The ECH config the relay encrypts its ClientHello with — base64,
            // or a DNS query spec, as xray's `ApplyECH` reads either.
            ech_config_list: self
                .ech_config_list
                .as_deref()
                .map_or("", str::trim)
                .to_owned(),
            ..XrayTlsConfig::default()
        };
        Ok(Some(TypedMessage {
            r#type: TYPE_TLS_CONFIG.to_owned(),
            value: cfg.encode_to_vec(),
        }))
    }
}

/// Decode an operator-supplied SHA-256 cert hash (hex, optionally
/// colon/space-separated, or base64) into the 32 raw bytes xray pins against.
fn decode_cert_sha256(s: &str) -> anyhow::Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    // SHA-256 = 32 bytes = 64 hex chars; otherwise treat as base64.
    let bytes = if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|e| anyhow::anyhow!("pinned_peer_cert_sha256: invalid hex: {e}"))?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .map_err(|e| anyhow::anyhow!("pinned_peer_cert_sha256: invalid hex/base64: {e}"))?
    };
    if bytes.len() != 32 {
        anyhow::bail!(
            "pinned_peer_cert_sha256 must be a 32-byte SHA-256 (got {} bytes)",
            bytes.len()
        );
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_proto(tls: &TlsSecurity) -> XrayTlsConfig {
        let msg = tls.build_client_settings().unwrap().unwrap();
        XrayTlsConfig::decode(msg.value.as_slice()).unwrap()
    }

    fn cert(source: TlsCertSource, cert: &str, key: &str) -> TlsCertificate {
        TlsCertificate {
            source,
            cert: cert.into(),
            key: key.into(),
            usage: TlsCertUsage::Encipherment,
            ocsp_stapling: 0,
            build_chain: false,
            one_time_loading: false,
        }
    }

    fn server_proto(cert: TlsCertificate) -> anyhow::Result<XrayCertificate> {
        let tls = TlsSecurity {
            certificates: vec![cert],
            ..TlsSecurity::default()
        };
        let msg = tls.build_settings()?.unwrap();
        let mut cfg = XrayTlsConfig::decode(msg.value.as_slice())?;
        Ok(cfg.certificate.remove(0))
    }

    /// The core gets the contents with the paths: from paths alone it serves
    /// nothing. Without a readable pair the inbound is refused here.
    #[test]
    fn a_certificate_in_files_is_sent_with_its_contents() {
        let pair = crate::xray::keygen::generate_self_signed_cert("a.example.com").unwrap();
        let dir = std::env::temp_dir().join(format!("rxui-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
        let (crt, key, other) = (path("full.pem"), path("key.pem"), path("other.pem"));
        std::fs::write(&crt, &pair.certificate).unwrap();
        std::fs::write(&key, &pair.key).unwrap();
        std::fs::write(&other, "not a pem").unwrap();

        let sent = server_proto(cert(TlsCertSource::Path, &crt, &key)).unwrap();
        assert_eq!(sent.certificate, pair.certificate.as_bytes());
        assert_eq!(sent.key, pair.key.as_bytes());
        assert_eq!((&sent.certificate_path, &sent.key_path), (&crt, &key));
        assert!(!sent.one_time_loading, "re-read by the core");
        assert_eq!(
            cert(TlsCertSource::Path, &crt, "").pin_sha256(),
            Some(pair.pin_sha256)
        );

        let why = |crt: &str, key: &str| {
            let refused = server_proto(cert(TlsCertSource::Path, crt, key));
            format!("{:#}", refused.unwrap_err())
        };
        assert!(why(&path("gone.pem"), &key).contains("cannot read"));
        assert!(why(&other, &key).contains("no PEM certificate"));
        assert!(why(&crt, &crt).contains("no PEM private key"));
        assert!(why("full.pem", &key).contains("not a full path"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lets_encrypt_certificate_is_looked_up_by_domain_and_never_pinned() {
        let missing = cert(TlsCertSource::Acme, "nowhere.example.com", "");
        let why = format!("{:#}", server_proto(missing.clone()).unwrap_err());
        assert!(why.contains("no Let's Encrypt certificate for nowhere.example.com"));
        // A name from a hand-made request must not walk out of the directory.
        assert!(server_proto(cert(TlsCertSource::Acme, "../../etc", "")).is_err());

        let tls = TlsSecurity {
            certificates: vec![missing],
            self_signed: Some(true),
            ..TlsSecurity::default()
        };
        assert_eq!(tls.link_pin().unwrap(), None);
        assert_eq!(tls.acme_domains(), ["nowhere.example.com"]);
    }

    /// A relay with an ECH config list hands it to the core; without one the
    /// field stays empty, which xray reads as "no ECH".
    #[test]
    fn client_tls_carries_the_ech_config_list() {
        let tls = TlsSecurity {
            ech_config_list: Some(" AGn+DQBl ".into()),
            ..TlsSecurity::default()
        };
        assert_eq!(client_proto(&tls).ech_config_list, "AGn+DQBl");
        assert_eq!(client_proto(&TlsSecurity::default()).ech_config_list, "");
    }
}
