//! Reading certificates: what a PEM holds, and what the Root CAs page shows of
//! each one.

use base64::Engine as _;
use serde::Serialize;
use sha2::{Digest, Sha256};
use ts_rs::TS;
use x509_parser::{
    certificate::X509Certificate,
    pem::Pem,
    public_key::PublicKey,
    x509::{AttributeTypeAndValue, SubjectPublicKeyInfo},
};

/// One certificate as the Root CAs page shows it.
#[derive(Debug, Clone, Serialize, TS, PartialEq, Eq)]
#[ts(export, export_to = "../../frontend/src/api/types/trust.ts")]
pub struct CertInfo {
    /// SHA-256 of the DER as upper-case hex pairs joined by `:` — the form
    /// browsers and `openssl x509 -fingerprint -sha256` print, so an operator
    /// can hold the two side by side.
    pub fingerprint: String,
    /// Common name, else organisation, else organisational unit, else the
    /// whole subject.
    pub name: String,
    pub organization: Option<String>,
    /// The whole subject, `CN=…, O=…` style.
    pub subject: String,
    pub issuer: String,
    /// Subject and issuer are the same name.
    pub self_signed: bool,
    /// Basic constraints say CA. An old root without the extension counts when
    /// it signs itself: several in the Mozilla set are like that.
    pub is_ca: bool,
    /// `RSA 2048`, `EC P-256`, `Ed25519`; empty when the key is of a kind not
    /// named here.
    pub key: String,
    /// Unix seconds.
    #[ts(type = "number")]
    pub not_before: i64,
    #[ts(type = "number")]
    pub not_after: i64,
}

/// A certificate read out of a PEM: what the page shows, plus the DER itself.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub info: CertInfo,
    pub der: Vec<u8>,
}

impl Parsed {
    pub fn from_der(der: Vec<u8>) -> Option<Self> {
        let info = info(&der)?;
        Some(Self { info, der })
    }

    pub fn pem(&self) -> String {
        to_pem(&self.der)
    }
}

/// Every certificate in a bundle, skipping whatever does not read as one.
///
/// For files the panel did not write — the image's own bundle and the
/// directories beside it — where a stray block must not hide the rest.
pub fn read_lenient(bytes: &[u8]) -> Vec<Parsed> {
    Pem::iter_from_buffer(bytes)
        .filter_map(Result::ok)
        .filter(|pem| pem.label == "CERTIFICATE")
        .filter_map(|pem| Parsed::from_der(pem.contents))
        .collect()
}

/// What an operator pasted or dropped, read strictly: every certificate in it,
/// or the reason there are none worth keeping.
///
/// A private key is refused outright rather than skipped. It has no business
/// in a trust store, and the paste most likely came from the wrong file — a
/// server's key — which the operator should hear about, not have dropped
/// quietly.
pub fn read_strict(text: &str) -> Result<Vec<Parsed>, String> {
    let mut certs = Vec::new();
    for (i, block) in Pem::iter_from_buffer(text.as_bytes()).enumerate() {
        let n = i + 1;
        let pem = block.map_err(|e| format!("PEM block {n} is damaged: {e}"))?;
        if pem.label.contains("PRIVATE KEY") {
            return Err(
                "this PEM holds a private key; paste only certificates (the key stays on its server)"
                    .to_owned(),
            );
        }
        if pem.label != "CERTIFICATE" {
            return Err(format!(
                "PEM block {n} is a {}, not a certificate",
                pem.label.to_lowercase()
            ));
        }
        let parsed = Parsed::from_der(pem.contents)
            .ok_or_else(|| format!("certificate {n} could not be read"))?;
        certs.push(parsed);
    }
    if certs.is_empty() {
        return Err("no certificate found (expected -----BEGIN CERTIFICATE-----)".to_owned());
    }
    Ok(certs)
}

/// The DER as a PEM block, 64 characters a line.
pub fn to_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 64);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        // Base64 output is ASCII, so every chunk is a valid string.
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// `AB:CD:…` — see [`CertInfo::fingerprint`].
pub fn fingerprint(der: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 3);
    for (i, b) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Whether `s` has the shape [`fingerprint`] produces.
pub fn is_fingerprint(s: &str) -> bool {
    s.len() == 95
        && s.split(':').count() == 32
        && s.split(':').all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        })
}

fn info(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let subject = cert.subject();
    let cn = first_str(subject.iter_common_name());
    let organization = first_str(subject.iter_organization());
    let unit = first_str(subject.iter_organizational_unit());
    let self_signed = subject.as_raw() == cert.issuer().as_raw();
    Some(CertInfo {
        fingerprint: fingerprint(der),
        name: cn
            .or_else(|| organization.clone())
            .or(unit)
            .unwrap_or_else(|| subject.to_string()),
        organization,
        subject: subject.to_string(),
        issuer: cert.issuer().to_string(),
        self_signed,
        is_ca: is_ca(&cert, self_signed),
        key: key_label(cert.public_key()),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
    })
}

fn first_str<'a, 'b: 'a>(
    mut it: impl Iterator<Item = &'a AttributeTypeAndValue<'b>>,
) -> Option<String> {
    it.find_map(|a| a.as_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn is_ca(cert: &X509Certificate<'_>, self_signed: bool) -> bool {
    match cert.basic_constraints() {
        Ok(Some(bc)) => bc.value.ca,
        Ok(None) => self_signed,
        Err(_) => false,
    }
}

fn key_label(spki: &SubjectPublicKeyInfo<'_>) -> String {
    match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.3.101.112" => return "Ed25519".to_owned(),
        "1.3.101.113" => return "Ed448".to_owned(),
        _ => {}
    }
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| x509_parser::der_parser::oid::Oid::try_from(p).ok())
                .map(|o| o.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => "EC P-256",
                Some("1.3.132.0.34") => "EC P-384",
                Some("1.3.132.0.35") => "EC P-521",
                _ => "EC",
            }
            .to_owned()
        }
        _ => String::new(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    struct Ca {
        cert: rcgen::Certificate,
        key: rcgen::KeyPair,
        params: rcgen::CertificateParams,
    }

    pub fn ca_pem(name: &str) -> String {
        ca(name).cert.pem()
    }

    fn ca(name: &str) -> Ca {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test Org");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("self-sign");
        Ca { cert, key, params }
    }

    pub fn leaf_pem() -> String {
        let root = ca("Leaf Issuer");
        leaf(&root).pem()
    }

    fn leaf(root: &Ca) -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(vec!["leaf.test".to_owned()]).expect("params");
        let issuer = rcgen::Issuer::from_params(&root.params, &root.key);
        params.signed_by(&key, &issuer).expect("sign")
    }

    #[test]
    fn reads_a_root() {
        let Ca { cert: root, .. } = ca("Test Root");
        let certs = read_strict(&root.pem()).expect("read");
        assert_eq!(certs.len(), 1);
        let info = &certs[0].info;
        assert_eq!(info.name, "Test Root");
        assert_eq!(info.organization.as_deref(), Some("Test Org"));
        assert!(info.self_signed);
        assert!(info.is_ca);
        assert_eq!(info.key, "EC P-256");
        assert!(info.not_after > info.not_before);
        assert_eq!(info.fingerprint, fingerprint(root.der()));
        assert!(is_fingerprint(&info.fingerprint));
    }

    #[test]
    fn a_server_certificate_is_not_a_ca() {
        let root = ca("Test Root");
        let leaf = leaf(&root);
        let certs = read_strict(&format!("{}{}", leaf.pem(), root.cert.pem())).expect("read");
        assert_eq!(certs.len(), 2);
        assert!(!certs[0].info.is_ca);
        assert!(!certs[0].info.self_signed);
        assert_eq!(certs[0].info.issuer, certs[1].info.subject);
        assert!(certs[1].info.is_ca);
    }

    #[test]
    fn refuses_a_private_key() {
        let root = ca("Test Root");
        let text = format!("{}{}", root.cert.pem(), root.key.serialize_pem());
        let err = read_strict(&text).unwrap_err();
        assert!(err.contains("private key"), "{err}");
    }

    #[test]
    fn refuses_text_without_certificates() {
        assert!(read_strict("hello").is_err());
        assert!(read_strict("").is_err());
    }

    #[test]
    fn survives_windows_line_endings_and_comments() {
        let text = format!(
            "# a comment\r\n{}",
            ca_pem("Test Root").replace('\n', "\r\n")
        );
        assert_eq!(read_strict(&text).expect("read").len(), 1);
    }

    #[test]
    fn lenient_read_skips_junk() {
        let text = format!(
            "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{}",
            ca_pem("A"),
            ca_pem("B")
        );
        let names: Vec<_> = read_lenient(text.as_bytes())
            .into_iter()
            .map(|c| c.info.name)
            .collect();
        assert_eq!(names, ["A", "B"]);
    }

    #[test]
    fn pem_round_trips() {
        let root = ca("Test Root");
        let parsed = &read_strict(&root.cert.pem()).expect("read")[0];
        let again = &read_strict(&parsed.pem()).expect("read again")[0];
        assert_eq!(again.der, root.cert.der().to_vec());
    }

    #[test]
    fn fingerprint_shape() {
        assert!(!is_fingerprint("ab:cd"));
        assert!(!is_fingerprint(&fingerprint(b"x").to_lowercase()));
        assert!(is_fingerprint(&fingerprint(b"x")));
    }
}
