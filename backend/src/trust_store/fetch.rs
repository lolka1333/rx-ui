//! "Fetch from server": open a TLS connection and keep the chain the server
//! presents, without judging it.
//!
//! Nothing is verified here on purpose — the point is to look at a chain the
//! panel does not trust yet. Nothing is sent either: the handshake finishes
//! and the connection is dropped. The operator decides what to trust from the
//! fingerprints the page shows.

use std::{
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

const TIMEOUT: Duration = Duration::from_secs(8);

/// The certificates `address` presents, leaf first, as DER.
///
/// `address` is `host`, `host:port` or `[v6]:port`; the port defaults to 443.
/// A host name is also sent as SNI; an IP address is not (TLS forbids it).
pub async fn chain(address: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let (host, port) = split_address(address)?;
    tokio::task::spawn_blocking(move || chain_blocking(&host, port))
        .await
        .map_err(|e| anyhow::anyhow!("fetch task failed: {e}"))?
}

fn chain_blocking(host: &str, port: u16) -> anyhow::Result<Vec<Vec<u8>>> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("cannot resolve {host}: {e}"))?
        .collect();
    let mut sock = None;
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, TIMEOUT) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut sock = sock.ok_or_else(|| {
        last_err.map_or_else(
            || anyhow::anyhow!("{host} has no address"),
            |e| anyhow::anyhow!("cannot connect to {host}:{port}: {e}"),
        )
    })?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.set_write_timeout(Some(TIMEOUT))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(KeepAnyChain(provider)))
        .with_no_client_auth();
    // What a browser offers. A proxy front-end that routes on ALPN still
    // answers the handshake with its certificate either way.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| anyhow::anyhow!("{host} is not a valid host name"))?;
    let mut conn = ClientConnection::new(Arc::new(config), name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .map_err(|e| anyhow::anyhow!("TLS handshake with {host}:{port} failed: {e}"))?;
    }
    let chain = conn.peer_certificates().map_or_else(Vec::new, |certs| {
        certs.iter().map(|c| c.as_ref().to_vec()).collect()
    });
    // Polite close; the result is already in hand, so how it goes is moot.
    conn.send_close_notify();
    let _ = conn.write_tls(&mut sock);
    if chain.is_empty() {
        anyhow::bail!("{host}:{port} sent no certificate");
    }
    Ok(chain)
}

/// `host[:port]` → `(host, port)`; brackets around an IPv6 literal are
/// required when a port follows it.
fn split_address(address: &str) -> anyhow::Result<(String, u16)> {
    let s = address.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("tls://"))
        .unwrap_or(s)
        .trim_end_matches('/');
    if s.is_empty() {
        anyhow::bail!("address is empty");
    }
    let port_of = |p: &str| {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| anyhow::anyhow!("'{p}' is not a port"))
    };
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed '[' in {address}"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => port_of(p)?,
            None if tail.is_empty() => 443,
            None => anyhow::bail!("unexpected '{tail}' after the address"),
        };
        return Ok((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        // A bare IPv6 literal has colons of its own and no port.
        Some((host, _)) if host.contains(':') => Ok((s.to_owned(), 443)),
        Some((host, port)) => Ok((host.to_owned(), port_of(port)?)),
        None => Ok((s.to_owned(), 443)),
    }
}

/// Accepts whatever chain arrives, while still checking the handshake
/// signatures — the server must hold the key of the certificate it shows.
#[derive(Debug)]
struct KeepAnyChain(Arc<CryptoProvider>);

impl ServerCertVerifier for KeepAnyChain {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::split_address;

    #[test]
    fn splits_addresses() {
        let ok = |s: &str| split_address(s).expect(s);
        assert_eq!(ok("example.com"), ("example.com".into(), 443));
        assert_eq!(ok("example.com:8443"), ("example.com".into(), 8443));
        assert_eq!(
            ok(" https://example.com:8443/ "),
            ("example.com".into(), 8443)
        );
        assert_eq!(ok("1.2.3.4:24444"), ("1.2.3.4".into(), 24444));
        assert_eq!(ok("[2001:db8::1]:443"), ("2001:db8::1".into(), 443));
        assert_eq!(ok("[2001:db8::1]"), ("2001:db8::1".into(), 443));
        assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), 443));
        assert!(split_address("").is_err());
        assert!(split_address("host:0").is_err());
        assert!(split_address("host:http").is_err());
        assert!(split_address("[::1").is_err());
    }
}
