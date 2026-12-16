//! TLS for the ZenTrust control channel.
//!
//! * The controller has a self-signed certificate. Devices do not trust any
//!   certificate authority for it: they pin the SHA-256 hash of its public
//!   key ([`pin_of`]), learned out of band at enrolment.
//! * Each device presents a self-signed certificate for its Ed25519 identity
//!   key ([`device_identity`]). The TLS 1.3 handshake proves the device holds
//!   the key; the controller then looks the key up ([`ed25519_key_of`]).
//!
//! Only TLS 1.3 is offered, with rustls on ring. The device channel uses
//! only the hybrid post-quantum X25519MLKEM768 key exchange ([`pq`]).

pub mod pq;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zt_wire::Key32;

pub use rustls;

/// The crypto provider every ZenTrust TLS endpoint uses.
///
/// ring for everything except key exchange, which prefers the hybrid
/// post-quantum X25519MLKEM768 group ([`pq`]) and falls back to X25519 for
/// peers without it (identity providers, SIEM collectors). Between
/// ZenTrust's own components the hybrid group is always chosen.
///
/// rustls marks the ring provider deprecated only because ring lacks
/// ML-KEM, which [`pq`] supplies.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups = vec![pq::X25519MLKEM768, rustls::crypto::ring::kx_group::X25519];
    Arc::new(p)
}

/// Like [`provider`], but only the hybrid group: for connections between
/// ZenTrust components, where a downgrade to classical key exchange must
/// not be possible.
#[allow(deprecated)]
pub fn pq_only_provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups = vec![pq::X25519MLKEM768];
    Arc::new(p)
}

fn algs() -> WebPkiSupportedAlgorithms {
    provider().signature_verification_algorithms
}

/// The pin of a certificate: `sha256/` and the base64 SHA-256 of its
/// SubjectPublicKeyInfo. `None` if the certificate does not parse.
pub fn pin_of(cert: &CertificateDer<'_>) -> Option<String> {
    let ee = webpki::EndEntityCert::try_from(cert).ok()?;
    let spki = ee.subject_public_key_info();
    Some(format!(
        "sha256/{}",
        STANDARD.encode(Sha256::digest(spki.as_ref()))
    ))
}

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The Ed25519 public key of a certificate, if it has one.
pub fn ed25519_key_of(cert: &CertificateDer<'_>) -> Option<Key32> {
    let ee = webpki::EndEntityCert::try_from(cert).ok()?;
    let spki = ee.subject_public_key_info();
    let b = spki.as_ref();
    if b.len() != 44 || b[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    Some(Key32(b[12..].try_into().ok()?))
}

/// PKCS#8 v1 encoding of an Ed25519 private key (RFC 8410).
fn ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    v.extend_from_slice(seed);
    v
}

/// A self-signed certificate for a device's Ed25519 identity key.
pub fn device_identity(
    seed: &[u8; 32],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
    let der = PrivatePkcs8KeyDer::from(ed25519_pkcs8(seed));
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ED25519)?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "zentrust device");
    let cert = params.self_signed(&kp)?;
    Ok((cert.der().clone(), PrivateKeyDer::Pkcs8(der)))
}

/// A new self-signed ECDSA P-256 certificate for the controller, valid for
/// the given names. Returns the certificate and PKCS#8 key, both PEM.
pub fn controller_identity(names: Vec<String>) -> Result<(String, String), rcgen::Error> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(names)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "zentrust controller");
    // Pinning, not expiry, is what authenticates this certificate. A long
    // validity keeps devices working; rotation is an explicit operation.
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2046, 1, 1);
    let cert = params.self_signed(&kp)?;
    Ok((cert.pem(), kp.serialize_pem()))
}

/// Accepts exactly the server certificate whose key matches the pin.
#[derive(Debug)]
pub struct PinnedServer {
    pin: String,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedServer {
    /// A verifier for `pin` (as [`pin_of`] formats it).
    pub fn new(pin: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            pin: pin.into(),
            algs: algs(),
        })
    }
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match pin_of(end_entity) {
            // the pin is public, so a plain comparison leaks nothing
            Some(p) if p == self.pin => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "controller certificate does not match the pinned key".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Asks every client for a certificate but does not require one, and accepts
/// any Ed25519 certificate whose handshake signature verifies. Which keys may
/// do what is the application's decision ([`ed25519_key_of`]).
#[derive(Debug)]
pub struct AnyDeviceCert {
    algs: WebPkiSupportedAlgorithms,
}

impl AnyDeviceCert {
    /// The verifier.
    pub fn new() -> Arc<Self> {
        Arc::new(Self { algs: algs() })
    }
}

impl ClientCertVerifier for AnyDeviceCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if ed25519_key_of(end_entity).is_some() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "device certificates must carry an Ed25519 key".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Client configuration for a device: pinned controller, device identity.
pub fn device_client_config(
    pin: &str,
    identity_seed: &[u8; 32],
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = device_identity(identity_seed)?;
    let cfg = rustls::ClientConfig::builder_with_provider(pq_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(PinnedServer::new(pin))
        .with_client_auth_cert(vec![cert], key)?;
    Ok(cfg)
}

/// Server configuration for the device listener. Hybrid post-quantum key
/// exchange only: a device that cannot do it is refused.
pub fn device_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(pq_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(AnyDeviceCert::new())
        .with_single_cert(cert_chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Server configuration for the admin listener (browsers; no client certs).
pub fn admin_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    #[test]
    fn device_cert_carries_the_identity_key() {
        let seed = [7u8; 32];
        let (cert, _) = device_identity(&seed).unwrap();
        let sk = ed25519_dalek_pub(&seed);
        assert_eq!(ed25519_key_of(&cert), Some(sk));
    }

    // the public key as ring derives it from the same seed
    fn ed25519_dalek_pub(seed: &[u8; 32]) -> Key32 {
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(ed25519_pkcs8(seed)),
            &rcgen::PKCS_ED25519,
        )
        .unwrap();
        Key32(kp.public_key_raw().try_into().unwrap())
    }

    #[test]
    fn controller_pin_is_stable_and_not_ed25519() {
        let (pem, key_pem) = controller_identity(vec!["ctrl.example".into()]).unwrap();
        let cert = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let pin = pin_of(&cert).unwrap();
        assert!(pin.starts_with("sha256/") && pin.len() == 7 + 44);
        assert_eq!(pin_of(&cert), Some(pin));
        assert_eq!(ed25519_key_of(&cert), None);
        assert!(PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).is_ok());
    }

    fn handshake(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error> {
        let mut c =
            rustls::ClientConnection::new(Arc::new(client), "ctrl.example".try_into().unwrap())?;
        let mut s = rustls::ServerConnection::new(Arc::new(server))?;
        for _ in 0..10 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
            }
            s.process_new_packets()?;
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
            }
            c.process_new_packets()?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok((c, s));
            }
        }
        panic!("handshake did not finish");
    }

    fn controller() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String) {
        let (pem, key_pem) = controller_identity(vec!["ctrl.example".into()]).unwrap();
        let cert = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let pin = pin_of(&cert).unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        (vec![cert], key, pin)
    }

    #[test]
    fn device_channel_uses_hybrid_post_quantum_key_exchange() {
        let (chain, key, pin) = controller();
        let client = device_client_config(&pin, &[3u8; 32]).unwrap();
        let server = device_server_config(chain, key).unwrap();
        let (c, s) = handshake(client, server).unwrap();
        for g in [
            c.negotiated_key_exchange_group(),
            s.negotiated_key_exchange_group(),
        ] {
            assert_eq!(g.unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
        }
        assert!(s.peer_certificates().is_some());
    }

    #[test]
    #[allow(deprecated)]
    fn device_channel_refuses_classical_only_clients() {
        let (chain, key, pin) = controller();
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        // rebuild the client with a classical-only provider
        let (cert, k) = device_identity(&[3u8; 32]).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServer::new(&pin))
            .with_client_auth_cert(vec![cert], k)
            .unwrap();
        let server = device_server_config(chain, key).unwrap();
        assert!(handshake(client, server).is_err());
    }

    #[test]
    #[allow(deprecated)]
    fn admin_listener_still_serves_classical_browsers() {
        let (chain, key, _) = controller();
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServer::new(pin_of(&chain[0]).unwrap()))
            .with_no_client_auth();
        let server = admin_server_config(chain, key).unwrap();
        let (c, _) = handshake(client, server).unwrap();
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519
        );
    }
}
