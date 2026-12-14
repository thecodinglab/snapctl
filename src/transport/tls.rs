//! TLS: SPKI pinning and the certificate description (protocol §3.1).
//!
//! The scanner's leaf certificate has no SAN, comes from a private CA, and the
//! scanner's clock is unreliable, so WebPKI validation can't work. Instead:
//!
//! - [`PinnedVerifier`] accepts exactly one SubjectPublicKeyInfo (SHA-256 of the
//!   DER SPKI) and ignores SAN, dates and chain. It **still verifies the handshake
//!   signature** with the provider's `verify_tls12_signature` /
//!   `verify_tls13_signature`, so the server proves it holds the pinned key.
//! - In capture mode (`snapctl cert`) it accepts any key but records the
//!   presented leaf so the caller can show and store it.
//! - A mismatch becomes `Error::PinMismatch`; nothing is ever re-pinned
//!   automatically.
//!
//! A verifier belongs to one connection (it records that handshake's
//! outcome); connections share only the [`PinPolicy`]. Crypto provider:
//! `rustls::crypto::ring`. ALPN `http/1.1` only (the scanner refuses `h2`).

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde::Serialize;
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521,
    OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519,
};
use x509_parser::prelude::X509Certificate;

use crate::error::{Error, Result};
use crate::types::Sha256;

/// The ring crypto provider. rustls deprecates ring's `default_provider`
/// because ring has no post-quantum key exchange; the scanner only offers
/// X25519 and the P-curves anyway, and aws-lc-rs would need cmake to build. So
/// this is the one place that allows the deprecation.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// What `snapctl cert` shows and what the pin store needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// e.g. "ECDSA P-384".
    pub key_algorithm: String,
    pub has_san: bool,
    /// The pin: SHA-256 of the DER SubjectPublicKeyInfo.
    pub spki_sha256: Sha256,
    /// SHA-256 of the whole DER certificate (display only).
    pub cert_sha256: Sha256,
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| Error::malformed("certificate", e.to_string()))?;
    if !rest.is_empty() {
        tracing::debug!("{} trailing bytes after the certificate", rest.len());
    }
    Ok(cert)
}

/// An ASN.1 time as RFC 3339 UTC (`2044-12-10T00:00:00Z`).
fn format_time(t: &x509_parser::time::ASN1Time) -> String {
    jiff::Timestamp::from_second(t.timestamp())
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| t.to_string())
}

fn key_algorithm(cert: &X509Certificate<'_>) -> String {
    let spki = cert.public_key();
    let alg = &spki.algorithm.algorithm;
    if *alg == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok());
        let name = match curve {
            Some(c) if c == OID_EC_P256 => "P-256".to_string(),
            Some(c) if c == OID_NIST_EC_P384 => "P-384".to_string(),
            Some(c) if c == OID_NIST_EC_P521 => "P-521".to_string(),
            Some(c) => c.to_id_string(),
            None => "unknown curve".to_string(),
        };
        format!("ECDSA {name}")
    } else if *alg == OID_PKCS1_RSAENCRYPTION {
        match spki.parsed() {
            Ok(k) => format!("RSA {}", k.key_size()),
            Err(_) => "RSA".to_string(),
        }
    } else if *alg == OID_SIG_ED25519 {
        "Ed25519".to_string()
    } else {
        alg.to_id_string()
    }
}

/// Parses a DER certificate with `x509-parser`.
pub fn describe_cert(der: &[u8]) -> Result<CertInfo> {
    let cert = parse_cert(der)?;
    let validity = cert.validity();
    let has_san = cert
        .subject_alternative_name()
        .map_err(|e| Error::malformed("certificate", format!("subjectAltName: {e}")))?
        .is_some();
    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: format_time(&validity.not_before),
        not_after: format_time(&validity.not_after),
        key_algorithm: key_algorithm(&cert),
        has_san,
        spki_sha256: Sha256::digest(cert.public_key().raw),
        cert_sha256: Sha256::digest(der),
    })
}

/// SHA-256 over the DER SubjectPublicKeyInfo of a DER certificate.
pub fn spki_sha256(der: &[u8]) -> Result<Sha256> {
    let cert = parse_cert(der)?;
    Ok(Sha256::digest(cert.public_key().raw))
}

/// What the verifier accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinPolicy {
    /// Only this SPKI hash.
    Pinned(Sha256),
    /// Any key (handshake signature still checked); the leaf is recorded.
    Capture,
}

/// A rustls `ServerCertVerifier` implementing [`PinPolicy`] for one connection.
#[derive(Debug)]
pub struct PinnedVerifier {
    policy: PinPolicy,
    provider: Arc<rustls::crypto::CryptoProvider>,
    presented: Mutex<Option<CertificateDer<'static>>>,
    /// `(pinned, presented)` if the handshake was rejected for its key.
    mismatch: Mutex<Option<(Sha256, Sha256)>>,
}

impl PinnedVerifier {
    pub fn new(policy: PinPolicy) -> Self {
        PinnedVerifier {
            policy,
            provider: crypto_provider(),
            presented: Mutex::new(None),
            mismatch: Mutex::new(None),
        }
    }

    pub fn policy(&self) -> PinPolicy {
        self.policy
    }

    /// The leaf presented in the handshake, if any.
    pub fn presented(&self) -> Option<CertificateDer<'static>> {
        self.presented.lock().unwrap().clone()
    }

    /// If the handshake failed because of the pin: `Some((pinned, presented))`.
    pub fn mismatch(&self) -> Option<(Sha256, Sha256)> {
        *self.mismatch.lock().unwrap()
    }
}

impl ServerCertVerifier for PinnedVerifier {
    /// The SPKI pin only: SAN, server name, dates, chain and OCSP are ignored
    /// (protocol §3.1). The leaf is recorded either way.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        *self.presented.lock().unwrap() = Some(end_entity.clone().into_owned());
        *self.mismatch.lock().unwrap() = None;
        let presented = spki_sha256(end_entity.as_ref()).map_err(|e| {
            tracing::debug!("unparseable server certificate: {e}");
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        match self.policy {
            PinPolicy::Capture => Ok(ServerCertVerified::assertion()),
            PinPolicy::Pinned(pinned) if pinned == presented => Ok(ServerCertVerified::assertion()),
            PinPolicy::Pinned(pinned) => {
                *self.mismatch.lock().unwrap() = Some((pinned, presented));
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ))
            }
        }
    }

    /// Verified with the provider's algorithms against the (pinned) leaf's key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Verified with the provider's algorithms against the (pinned) leaf's key.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client config using `verifier`, the ring provider, TLS 1.2 + 1.3, ALPN
/// `http/1.1`, no client auth.
pub fn client_config(verifier: Arc<PinnedVerifier>) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("the ring provider supports TLS 1.2 and 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // The device ignores SNI, and rustls never sends it for IP addresses anyway.
    config.enable_sni = false;
    Arc::new(config)
}
/// Opens TCP to `addr` within `timeout`. A failure is `Error::Connect`: the
/// request was not sent.
pub(crate) fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| Error::Connect {
        scanner: addr.ip().to_string(),
        detail: e.to_string(),
    })?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

/// A new client connection to `addr` (the server name is the IP).
pub(crate) fn client_connection(
    addr: SocketAddr,
    verifier: &Arc<PinnedVerifier>,
) -> Result<rustls::ClientConnection> {
    let name = ServerName::IpAddress(addr.ip().into());
    Ok(rustls::ClientConnection::new(
        client_config(verifier.clone()),
        name,
    )?)
}

/// The rustls error inside an I/O error, if there is one.
fn rustls_error(e: std::io::Error) -> std::result::Result<rustls::Error, std::io::Error> {
    if e.kind() == ErrorKind::InvalidData
        && e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>())
    {
        let inner = e.into_inner().expect("checked above");
        return Ok(*inner.downcast::<rustls::Error>().expect("checked above"));
    }
    Err(e)
}

/// Drives the handshake to completion. Failures mean the request was not
/// sent: a rejected key is `Error::PinMismatch`, another TLS failure
/// `Error::Tls`, a socket failure or timeout `Error::Connect`.
pub(crate) fn handshake(
    conn: &mut rustls::ClientConnection,
    tcp: &mut (impl std::io::Read + std::io::Write),
    addr: SocketAddr,
    verifier: &PinnedVerifier,
) -> Result<()> {
    let connect_error = |detail: String| Error::Connect {
        scanner: addr.ip().to_string(),
        detail,
    };
    while conn.is_handshaking() {
        match conn.complete_io(tcp) {
            Ok((0, 0)) if conn.is_handshaking() => {
                return Err(connect_error(
                    "the connection was closed during the TLS handshake".into(),
                ));
            }
            Ok(_) => {}
            Err(e) => {
                if let Some((pinned, presented)) = verifier.mismatch() {
                    return Err(Error::PinMismatch {
                        scanner: addr.ip().to_string(),
                        pinned,
                        presented,
                    });
                }
                return Err(match rustls_error(e) {
                    Ok(tls) => Error::Tls(tls),
                    Err(e) => connect_error(format!("TLS handshake: {e}")),
                });
            }
        }
    }
    Ok(())
}

/// A failure after the handshake, while the request or response is on the
/// way: the request may have been sent.
pub(crate) fn exchange_error(e: std::io::Error) -> Error {
    match rustls_error(e) {
        Ok(tls) => Error::Http(format!("TLS: {tls}")),
        Err(e) => super::http1::read_error(e),
    }
}

/// A handshake only (no HTTP request), accepting any key, returning the
/// presented leaf's description. For `snapctl cert`.
pub fn fetch_certificate(addr: SocketAddr, timeout: Duration) -> Result<CertInfo> {
    let mut tcp = connect_tcp(addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let verifier = Arc::new(PinnedVerifier::new(PinPolicy::Capture));
    let mut conn = client_connection(addr, &verifier)?;
    handshake(&mut conn, &mut tcp, addr, &verifier)?;
    let leaf = verifier
        .presented()
        .ok_or_else(|| Error::Unexpected(format!("{addr} presented no certificate")))?;
    // Close the TLS session politely; errors here don't matter.
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
    describe_cert(leaf.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p384_cert_without_san() -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, "JP");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test Org");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ScanSnap");
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    #[test]
    fn describes_p384_cert_without_san() {
        let (der, _) = p384_cert_without_san();
        let info = describe_cert(&der).unwrap();
        assert_eq!(info.subject, "C=JP, O=Test Org, CN=ScanSnap");
        assert_eq!(info.issuer, info.subject);
        assert_eq!(info.key_algorithm, "ECDSA P-384");
        assert!(!info.has_san);
        assert_eq!(info.cert_sha256, Sha256::digest(&der));
        assert_eq!(info.spki_sha256, spki_sha256(&der).unwrap());
        assert_ne!(info.spki_sha256, info.cert_sha256);
        assert!(info.not_before.ends_with('Z'), "{}", info.not_before);
    }

    #[test]
    fn garbage_is_malformed() {
        assert!(matches!(
            describe_cert(b"not a certificate"),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn verifier_pins_spki_and_records_leaf() {
        let (der, _) = p384_cert_without_san();
        let leaf = CertificateDer::from(der.clone());
        let pin = spki_sha256(&der).unwrap();
        let name = ServerName::try_from("192.0.2.1").unwrap();
        let now = UnixTime::now();

        let ok = PinnedVerifier::new(PinPolicy::Pinned(pin));
        assert!(ok.verify_server_cert(&leaf, &[], &name, &[], now).is_ok());
        assert_eq!(ok.mismatch(), None);
        assert_eq!(ok.presented().unwrap().as_ref(), der.as_slice());

        let other = Sha256([7; 32]);
        let bad = PinnedVerifier::new(PinPolicy::Pinned(other));
        assert!(bad.verify_server_cert(&leaf, &[], &name, &[], now).is_err());
        assert_eq!(bad.mismatch(), Some((other, pin)));

        let capture = PinnedVerifier::new(PinPolicy::Capture);
        assert!(
            capture
                .verify_server_cert(&leaf, &[], &name, &[], now)
                .is_ok()
        );
        assert!(capture.presented().is_some());
    }

    #[test]
    fn client_config_offers_http11_only() {
        let cfg = client_config(Arc::new(PinnedVerifier::new(PinPolicy::Capture)));
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(!cfg.enable_sni);
    }
}
