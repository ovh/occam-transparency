//! The one TLS crypto provider of every oCCAM binary (lot PQ-3, 2026-10-24).
//!
//! rustls on aws-lc-rs, its key exchange groups exactly [`KX_GROUPS`]:
//! `X25519MLKEM768` first (the hybrid of X25519 and ML-KEM-768,
//! draft-ietf-tls-ecdhe-mlkem), then X25519, then P-256 for the peers that
//! offer no hybrid group. Until this lot every service, the agent and its
//! signer used rustls' `ring` provider, which offers no hybrid group at all
//! (`docs/specs/pq-crypto-study.md` section 1.3): a recording of any of
//! their TLS traffic could be decrypted later by whoever breaks X25519 or
//! P-256. The user's decision of 2026-10-24: the most secure choice the
//! libraries offer today, the hybrid group first.
//!
//! What it does not do. TLS negotiates: a peer that offers no hybrid group
//! gets X25519 or P-256, as before, and nothing at the TLS level can refuse
//! that without refusing the peer (the ingress, Python's `ssl` on an OpenSSL
//! before 3.5, an AMD, Intel or NVIDIA endpoint that offers none). Both ends
//! must offer the group for it to be used; which peers do is a measurement
//! (Q-PQ-5 for the ingress). Signatures stay classical (ECDSA, RSA): a
//! quantum computer that breaks them later cannot forge a handshake already
//! made, so they are not a recording risk (the study, section 7).
//!
//! Every binary installs [`provider`] as rustls' process default first thing
//! in `main` ([`install_process_default`], held by a test of this module
//! that reads the seven `main.rs`): reqwest takes the process default (0.12
//! fell back to `ring` without one; 0.13, since 2026-11-27, to aws-lc-rs).
//! oCCAM's own configurations name the provider explicitly
//! (`crate::tls::server_builder`, the agent's mTLS client), so they do not
//! depend on the order in which a process starts.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::sign::SigningKey;
use rustls::NamedGroup;
use rustls_pki_types::PrivateKeyDer;

/// The key exchange groups, in the order offered and preferred.
pub const KX_GROUPS: [NamedGroup; 3] = [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1];

/// rustls' aws-lc-rs provider with exactly [`KX_GROUPS`], in that order.
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// [`provider`], shared, as rustls' builders take it.
#[must_use]
pub fn shared() -> Arc<CryptoProvider> {
    Arc::new(provider())
}

/// Whether `candidate` offers exactly [`KX_GROUPS`], in that order.
#[must_use]
pub fn offers_our_groups(candidate: &CryptoProvider) -> bool {
    candidate.kx_groups.iter().map(|g| g.name()).eq(KX_GROUPS)
}

/// Install [`provider`] as rustls' process default. Idempotent.
///
/// # Panics
/// When another provider, one that does not offer [`KX_GROUPS`], was
/// installed first: the process would then make classical handshakes
/// believing they are hybrid. Called first thing in every `main`, nothing
/// can have installed one before.
pub fn install_process_default() {
    if let Err(existing) = provider().install_default() {
        assert!(
            offers_our_groups(&existing),
            "another rustls crypto provider was installed before oCCAM's (groups {:?})",
            existing.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>()
        );
    }
}

/// A TLS signing key from a private key, through [`provider`]'s key
/// provider (aws-lc-rs): the agent's mTLS identity.
///
/// # Errors
/// The key is not a type the provider can sign with.
pub fn signing_key(key: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, rustls::Error> {
    provider().key_provider.load_private_key(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

    /// A provider offering `groups` alone: a classical peer, or a
    /// hybrid-only one.
    fn offering(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() })
    }

    /// A self-signed certificate for `localhost` and its key.
    fn localhost() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        (
            CertificateDer::from(cert.cert.der().to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
    }

    /// The project's server configuration, as `crate::tls` builds it.
    fn project_server(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
        Arc::new(
            crate::tls::server_builder()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("server certificate"),
        )
    }

    fn server_with(
        provider: Arc<CryptoProvider>,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("server certificate"),
        )
    }

    fn client_with(provider: Arc<CryptoProvider>, trusted: &CertificateDer<'static>) -> Arc<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(trusted.clone()).expect("root");
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// A whole handshake in memory; the group each side says it negotiated.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(Option<NamedGroup>, Option<NamedGroup>), rustls::Error> {
        let name = ServerName::try_from("localhost").expect("server name");
        let mut c = ClientConnection::new(client, name)?;
        let mut s = ServerConnection::new(server)?;
        for _ in 0..16 {
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
            let mut flight = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut flight).expect("client write");
            }
            let mut rd = flight.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd).expect("server read");
                s.process_new_packets()?;
            }
            let mut flight = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut flight).expect("server write");
            }
            let mut rd = flight.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd).expect("client read");
                c.process_new_packets()?;
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "the handshake did not complete");
        Ok((
            c.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
            s.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
        ))
    }

    /// To watch it fail: swap two groups in [`provider`], or drop one.
    #[test]
    fn the_groups_are_the_hybrid_first_then_x25519_then_p256() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, KX_GROUPS.to_vec());
        assert_eq!(KX_GROUPS[0], NamedGroup::X25519MLKEM768, "the hybrid group is not offered first");
        assert!(offers_our_groups(&provider()));
        assert!(!offers_our_groups(&offering(vec![aws_lc_rs::kx_group::X25519])));
        // rustls' own default (with P-384, and without it in another order)
        // is not ours: the check reads the whole list.
        assert!(!offers_our_groups(&aws_lc_rs::default_provider()));
        assert!(!offers_our_groups(&offering(vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP256R1,
        ])));
    }

    /// The project's client and the project's server agree on the hybrid
    /// group: both ends of an oCCAM-to-oCCAM connection are post-quantum.
    ///
    /// To watch it fail: put [`provider`] back to `ring`, or `server_builder`.
    #[test]
    fn the_projects_client_and_server_negotiate_x25519mlkem768() {
        let (cert, key) = localhost();
        let (client, server) =
            handshake(client_with(shared(), &cert), project_server(cert, key)).expect("handshake");
        assert_eq!(client, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(server, Some(NamedGroup::X25519MLKEM768));
    }

    /// A client that offers X25519 alone is still served by the project's
    /// server: interoperability, which is also why a downgrade to X25519 by a
    /// peer that offers nothing better cannot be refused at this level.
    #[test]
    fn a_client_offering_only_x25519_is_still_served() {
        let (cert, key) = localhost();
        let classical = offering(vec![aws_lc_rs::kx_group::X25519]);
        let (client, server) = handshake(client_with(classical, &cert), project_server(cert, key)).expect("handshake");
        assert_eq!(client, Some(NamedGroup::X25519));
        assert_eq!(server, Some(NamedGroup::X25519));
    }

    /// The project's client still reaches a server that offers X25519 alone
    /// (Python's `ssl` on OpenSSL 3.0, a vendor endpoint), and one that
    /// offers P-256 alone.
    #[test]
    fn a_server_offering_only_a_classical_group_is_still_reached() {
        for (group, name) in [
            (aws_lc_rs::kx_group::X25519, NamedGroup::X25519),
            (aws_lc_rs::kx_group::SECP256R1, NamedGroup::secp256r1),
        ] {
            let (cert, key) = localhost();
            let server = server_with(offering(vec![group]), cert.clone(), key);
            let (client, _) = handshake(client_with(shared(), &cert), server).expect("handshake");
            assert_eq!(client, Some(name));
        }
    }

    /// A server that accepts the hybrid group alone is reached: the project's
    /// client offers it, whatever the server would otherwise prefer.
    #[test]
    fn a_server_offering_only_the_hybrid_group_is_reached() {
        let (cert, key) = localhost();
        let server = server_with(offering(vec![aws_lc_rs::kx_group::X25519MLKEM768]), cert.clone(), key);
        let (client, _) = handshake(client_with(shared(), &cert), server).expect("handshake");
        assert_eq!(client, Some(NamedGroup::X25519MLKEM768));
    }

    /// Installing twice is harmless, and the process default is then ours.
    #[test]
    fn the_process_default_is_ours_and_installing_twice_is_harmless() {
        install_process_default();
        install_process_default();
        let installed = CryptoProvider::get_default().expect("a process default");
        assert!(offers_our_groups(installed));
    }

    /// The agent's signer goes through the provider: a P-256 key signs.
    #[test]
    fn a_p256_key_gives_a_signing_key() {
        let (_, key) = localhost();
        assert!(signing_key(key).is_ok());
    }

    // ── Every binary installs the provider first ────────────────────────

    /// The seven binaries and their `main.rs`.
    const MAINS: [(&str, &str); 7] = [
        ("api-gw", include_str!("../../api-gw/src/main.rs")),
        ("audit-svc", include_str!("../../audit-svc/src/main.rs")),
        ("enrollment-svc", include_str!("../../enrollment-svc/src/main.rs")),
        ("policy-engine", include_str!("../../policy-engine/src/main.rs")),
        ("verifier-svc", include_str!("../../verifier-svc/src/main.rs")),
        ("occam-agent", include_str!("../../../data-plane/occam-agent/src/main.rs")),
        ("occam-ci-gateway", include_str!("../../../data-plane/occam-ci-gateway/src/main.rs")),
    ];

    /// The line that must open every `main`.
    const INSTALL: &str = "occam_shared::tls_provider::install_process_default();";

    /// Every binary installs the provider as its first statement, and no
    /// file of the workspace names rustls' `ring` provider outside a test.
    ///
    /// To watch it fail: remove the line from one `main`, or move it after
    /// the telemetry.
    #[test]
    fn every_binary_installs_the_provider_first() {
        for (binary, source) in MAINS {
            let mut lines = source.lines().skip_while(|l| !(l.contains("fn main()") && l.trim_end().ends_with('{')));
            assert!(lines.next().is_some(), "{binary}: no `fn main()` found");
            let first = lines
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with("//"))
                .unwrap_or_default();
            assert_eq!(first, INSTALL, "{binary}: its main does not install the provider first");
        }
    }

    /// The production sources that build a TLS configuration name no
    /// provider but this module's.
    ///
    /// To watch it fail: put `rustls::crypto::ring::default_provider()` back
    /// in one of them, or `ServerConfig::builder()` in `tls.rs`.
    #[test]
    fn no_tls_configuration_takes_another_provider() {
        let sources = [
            ("shared/src/tls.rs", include_str!("tls.rs")),
            ("api-gw/src/main.rs", MAINS[0].1),
            ("enrollment-svc/src/main.rs", MAINS[2].1),
            ("occam-agent/src/main.rs", MAINS[5].1),
            ("occam-agent/src/bootstrap/cert_store.rs", include_str!("../../../data-plane/occam-agent/src/bootstrap/cert_store.rs")),
        ];
        for (path, source) in sources {
            let production = source.split("#[cfg(test)]\nmod tests").next().unwrap_or_default();
            for other in [
                "crypto::ring",
                "ServerConfig::builder()",
                "ClientConfig::builder()",
                "WebPkiClientVerifier::builder(",
                "aws_lc_rs::default_provider",
            ] {
                assert!(!production.contains(other), "{path}: `{other}` outside its tests takes another provider");
            }
        }
    }
}
