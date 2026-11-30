//! TLS for intra-cluster HTTPS.
//!
//! ## What was broken
//!
//! Every service generated an ephemeral self-signed certificate whose only
//! SANs were `localhost` and `127.0.0.1`, while its callers reached it by
//! Kubernetes service DNS name and validated normally. So every
//! service-to-service call failed - and *no probe noticed*, because kubelet
//! skips verification. The pods went `Ready`, the deploy script printed
//! "deployment complete!", and nothing worked. A failure invisible to the
//! health checks is worse than a loud one.
//!
//! ## What it does now
//!
//! [`rustls_config`] loads a certificate and key from
//! `OCCAM_TLS_CERT_PATH` / `OCCAM_TLS_KEY_PATH` when both are set. Who
//! issued them is a deployment concern - the chart mounts a Secret today,
//! cert-manager can write the same two files tomorrow without a code change.
//!
//! Without them it falls back to a self-signed certificate that now at least
//! carries the names in `OCCAM_SERVICE_DNS_NAMES`, and says at `error!` level
//! that inter-service calls will fail. The fallback exists so a developer can
//! run a single service locally, not so a cluster can start without
//! certificates and look healthy.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsAcceptor;
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tracing::info;

/// The subject common name of the client certificate the TLS peer presented
/// and the server verified, attached to every request of the connection.
///
/// Since 2026-10-03 (audit H5): the decision-plane guests saw the ingress as
/// 192.168.100.1, the SNP host's bridge address, because flannel masquerades
/// pod traffic leaving 10.42.0.0/16 - measured on the reference host that day. Any
/// process on the host, and any pod of the cluster, reached the guest from
/// that same address and could send `ssl-client-verify: SUCCESS` with any
/// agent's subject: an address was the whole of what made those headers
/// believable. The ingress now authenticates itself with a client certificate
/// of its own, and [`proxy_headers_trusted`] requires it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyPeer(pub Option<String>);

/// The name `OCCAM_TRUSTED_PROXY_CN` gives, if any: the subject CN the
/// trusted proxy's client certificate must carry. Unset, a peer address in
/// `OCCAM_TRUSTED_PROXIES` is enough, as before.
#[must_use]
pub fn required_proxy_cn() -> Option<String> {
    std::env::var("OCCAM_TRUSTED_PROXY_CN").ok().filter(|v| !v.trim().is_empty())
}

/// Whether the client-certificate headers of a request may be believed.
///
/// The peer address must be a trusted proxy, and - when a proxy CN is
/// required - the connection must have presented a certificate, verified
/// against the internal CA, whose subject CN is exactly that name.
#[must_use]
pub fn proxy_headers_trusted(required_cn: Option<&str>, presented_cn: Option<&str>, peer_ip_trusted: bool) -> bool {
    peer_ip_trusted && required_cn.is_none_or(|cn| presented_cn == Some(cn))
}

/// The subject CN of a DER certificate, if it has one.
#[must_use]
pub fn subject_cn(der: &[u8]) -> Option<String> {
    use x509_cert::der::{Decode as _, Tag, Tagged as _};
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    // 2.5.4.3 is id-at-commonName (RFC 4519).
    let atv = cert
        .tbs_certificate()
        .subject()
        .iter()
        .find(|atv| atv.oid.to_string() == "2.5.4.3")?;
    match atv.value.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            std::str::from_utf8(atv.value.value()).ok().map(str::to_owned)
        }
        _ => None,
    }
}

/// The rustls acceptor of axum-server, plus the verified client certificate's
/// subject CN put on every request of the connection as a [`ProxyPeer`].
#[derive(Clone)]
pub struct PeerAcceptor {
    inner: RustlsAcceptor,
}

impl<I, S> Accept<I, S> for PeerAcceptor
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = tokio_rustls::server::TlsStream<I>;
    type Service = WithProxyPeer<axum_server::tls::TlsService<S>>;
    type Future = Pin<Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (stream, service) = inner.accept(stream, service).await?;
            let cn = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .and_then(|leaf| subject_cn(leaf.as_ref()));
            Ok((stream, WithProxyPeer { inner: service, peer: ProxyPeer(cn) }))
        })
    }
}

/// The connection's service, with its [`ProxyPeer`] inserted into every
/// request it serves.
#[derive(Clone)]
pub struct WithProxyPeer<S> {
    inner: S,
    peer: ProxyPeer,
}

impl<S, B> tower_service::Service<axum::http::Request<B>> for WithProxyPeer<S>
where
    S: tower_service::Service<axum::http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: axum::http::Request<B>) -> Self::Future {
        request.extensions_mut().insert(self.peer.clone());
        self.inner.call(request)
    }
}

/// The builder of every server configuration of this module.
///
/// On oCCAM's one provider, named here rather than taken from the process
/// default (`crate::tls_provider`: rustls on aws-lc-rs, X25519MLKEM768 first;
/// until lot PQ-3, 2026-10-24, the `ring` provider, which offers no hybrid
/// group).
///
/// # Errors
/// The provider offers no protocol version (never, for this provider).
pub fn server_builder() -> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(crate::tls_provider::shared()).with_safe_default_protocol_versions()
}

/// Split a PEM document into `(label, der)` pairs.
///
/// Written here rather than taken from a crate: `rustls-pemfile` is flagged
/// unmaintained by `cargo audit` and deliberately not ignored, and the PEM
/// helpers on `rustls-pki-types` are not in the version this workspace
/// resolves. Twenty-five lines with no version risk is the better trade for
/// two file formats that have not changed since RFC 7468.
fn pem_blocks(pem: &str) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;

    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();

    for line in pem.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = rest.strip_suffix("-----").map(str::to_owned);
            body.clear();
        } else if line.starts_with("-----END ") {
            if let Some(name) = label.take() {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&body) {
                    out.push((name, der));
                }
            }
            body.clear();
        } else if label.is_some() {
            body.push_str(line);
        }
    }
    out
}

/// The first private key in a PEM document, whatever encoding it uses.
///
/// Accepts PKCS#8, PKCS#1 and SEC1, because a certificate mounted from a
/// Secret can be any of the three depending on what produced it.
fn private_key_from_pem(pem: &str) -> Option<PrivateKeyDer<'static>> {
    use rustls_pki_types::{PrivatePkcs1KeyDer, PrivateSec1KeyDer};

    pem_blocks(pem)
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => None,
        })
}

/// The DNS names this service answers to, from `OCCAM_SERVICE_DNS_NAMES`.
///
/// Comma-separated. `localhost` and `127.0.0.1` are always appended so the
/// kubelet probes keep working whatever else is configured.
fn subject_alt_names() -> Vec<String> {
    let mut names: Vec<String> = std::env::var("OCCAM_SERVICE_DNS_NAMES")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    names.push("localhost".to_owned());
    names.push("127.0.0.1".to_owned());
    names
}

/// Build the server TLS configuration.
///
/// Prefers a certificate mounted at `OCCAM_TLS_CERT_PATH` /
/// `OCCAM_TLS_KEY_PATH`. Falls back to a self-signed certificate carrying
/// this service's DNS names, and says loudly that callers will refuse it.
///
/// # Errors
/// Returns an error if the mounted files cannot be read or parsed, or if the
/// rustls handshake configuration fails.
pub fn rustls_config() -> anyhow::Result<ServerConfig> {
    if let (Ok(cert_path), Ok(key_path)) = (
        std::env::var("OCCAM_TLS_CERT_PATH"),
        std::env::var("OCCAM_TLS_KEY_PATH"),
    ) {
        let cert_pem = std::fs::read_to_string(&cert_path)
            .map_err(|e| anyhow::anyhow!("cannot read {cert_path}: {e}"))?;
        let chain: Vec<CertificateDer<'static>> = pem_blocks(&cert_pem)
            .into_iter()
            .filter(|(label, _)| label == "CERTIFICATE")
            .map(|(_, der)| CertificateDer::from(der))
            .collect();
        if chain.is_empty() {
            anyhow::bail!("{cert_path} contains no CERTIFICATE block");
        }

        let key_pem = std::fs::read_to_string(&key_path)
            .map_err(|e| anyhow::anyhow!("cannot read {key_path}: {e}"))?;
        let key = private_key_from_pem(&key_pem)
            .ok_or_else(|| anyhow::anyhow!("{key_path} contains no private key"))?;

        info!(
            certificates = chain.len(),
            "Serving HTTPS with the mounted certificate"
        );
        // A trusted proxy that must prove itself: ask every peer for a
        // client certificate, verified against the internal CA when one is
        // presented, and let the request carry its CN (audit H5). Optional
        // at the handshake: kubelet probes and in-cluster callers present
        // none, and only the agent headers depend on it.
        if let Some(cn) = required_proxy_cn() {
            let ca_path = std::env::var("OCCAM_INTERNAL_CA_CERT").map_err(|_| {
                anyhow::anyhow!("OCCAM_TRUSTED_PROXY_CN={cn} needs OCCAM_INTERNAL_CA_CERT to verify the proxy's certificate")
            })?;
            let ca_pem = std::fs::read_to_string(&ca_path)
                .map_err(|e| anyhow::anyhow!("cannot read {ca_path}: {e}"))?;
            let mut roots = rustls::RootCertStore::empty();
            for (label, der) in pem_blocks(&ca_pem) {
                if label == "CERTIFICATE" {
                    roots.add(CertificateDer::from(der))?;
                }
            }
            if roots.is_empty() {
                anyhow::bail!("{ca_path} contains no CERTIFICATE block");
            }
            let verifier =
                rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::tls_provider::shared())
                .allow_unauthenticated()
                .build()?;
            info!(proxy_cn = %cn, "agent headers are believed only from a peer presenting this client certificate");
            return Ok(server_builder()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)?);
        }
        Ok(server_builder()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?)
    } else {
        let names = subject_alt_names();
        tracing::error!(
            names = ?names,
            "OCCAM_TLS_CERT_PATH / OCCAM_TLS_KEY_PATH are not set. Serving a self-signed \
             certificate: kubelet probes will pass because they skip verification, and every \
             service-to-service call will fail because no caller can validate it. This is a \
             local-development fallback."
        );
        let cert = generate_simple_self_signed(names)?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        Ok(server_builder()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?)
    }
}

/// Deprecated name kept so the five services keep compiling; forwards to
/// [`rustls_config`].
///
/// # Errors
/// See [`rustls_config`].
pub fn self_signed_rustls_config() -> anyhow::Result<ServerConfig> {
    rustls_config()
}

/// Bind `router` on `addr` over HTTPS using a self-signed certificate and
/// serve until shutdown.
///
/// Uses `into_make_service_with_connect_info` so handlers and middleware can
/// extract the transport-level peer address (required by the rate limiter to
/// resolve the real client IP without trusting `X-Forwarded-For`, and by the
/// auth middleware to decide whether the client-certificate headers may be
/// believed).
///
/// # Errors
/// Returns an error if the certificate cannot be generated or the address
/// cannot be bound.
pub async fn serve_tls(addr: SocketAddr, router: Router) -> anyhow::Result<()> {
    let rustls_config = self_signed_rustls_config()?;
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(rustls_config));
    let acceptor = PeerAcceptor {
        inner: RustlsAcceptor::new(tls_config),
    };

    let handle = axum_server::Handle::<SocketAddr>::new();
    tokio::spawn(drain_on_signal(handle.clone(), shutdown_signal()));

    info!(%addr, "HTTPS server starting");
    axum_server::bind(addr)
        .acceptor(acceptor)
        .handle(handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    info!("HTTPS server stopped");
    Ok(())
}

/// How long a stopping service lets the requests it holds finish.
///
/// Q-SHUTDOWN, 2026-11-13: under the pods' 30 s
/// `terminationGracePeriodSeconds` (Kubernetes' default, the chart sets
/// none), so that a request in flight ends before the kubelet's SIGKILL. An
/// attestation is bounded by api-gw's 10 s on the verifier; a release by
/// the KMS client's own timeouts.
pub const DRAIN_SECS: u64 = 20;

// Q-SHUTDOWN: the drain ends before Kubernetes' default grace period.
const _: () = assert!(DRAIN_SECS < 30);

/// SIGTERM (the kubelet's, systemd's) or Ctrl-C, whichever comes first.
/// A signal handler that cannot be installed is logged and never fires:
/// the service then stops as it did before, at once.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}

/// On `signal`, stop accepting connections and let those in flight end, at
/// most [`DRAIN_SECS`] (Q-SHUTDOWN). Until that day the five services had
/// no handle: a deploy's SIGTERM ended the process at once and every
/// attestation or release in flight was cut, its caller seeing a reset.
async fn drain_on_signal(handle: axum_server::Handle<SocketAddr>, signal: impl std::future::Future<Output = ()>) {
    signal.await;
    info!(drain_secs = DRAIN_SECS, connections = handle.connection_count(), "stopping: no new connection, draining those in flight");
    handle.graceful_shutdown(Some(std::time::Duration::from_secs(DRAIN_SECS)));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Q-SHUTDOWN: a request in flight when the signal comes is answered,
    /// and the server then stops, within the drain. Plain HTTP over the same
    /// handle and the same `drain_on_signal` the TLS server uses.
    #[tokio::test]
    async fn a_request_in_flight_ends_before_the_server_stops() {
        use axum::routing::get;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered = std::sync::Mutex::new(Some(entered_tx));
        let entered = Arc::new(entered);
        let router = Router::new().route(
            "/slow",
            get(move || {
                let entered = entered.clone();
                async move {
                    let tx = entered.lock().unwrap().take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    "done"
                }
            }),
        );
        let handle = axum_server::Handle::<SocketAddr>::new();
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(drain_on_signal(handle.clone(), async move {
            let _ = signal_rx.await;
        }));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let addr = listener.local_addr().expect("its address");
        listener.set_nonblocking(true).expect("non-blocking");
        let server = tokio::spawn(
            axum_server::from_tcp(listener).expect("a server").handle(handle).serve(router.into_make_service()),
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connected");
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await
            .expect("sent");
        entered_rx.await.expect("the handler started");
        signal_tx.send(()).expect("the signal");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("the answer read");
        assert!(answer.starts_with("HTTP/1.1 200"), "the request in flight was cut: {answer:?}");
        assert!(answer.ends_with("done"), "{answer:?}");
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the server stopped after the drain")
            .expect("its task")
            .expect("served without error");
    }

    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
AQID
-----END CERTIFICATE-----
";

    #[test]
    fn a_pem_block_yields_its_label_and_bytes() {
        let blocks = pem_blocks(CERT_PEM);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "CERTIFICATE");
        assert_eq!(blocks[0].1, vec![1, 2, 3]);
    }

    #[test]
    fn a_bundle_yields_every_block_in_order() {
        let bundle = format!("{CERT_PEM}{CERT_PEM}");
        assert_eq!(pem_blocks(&bundle).len(), 2);
    }

    #[test]
    fn the_three_private_key_encodings_are_all_accepted() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let pem = format!(
                "-----BEGIN {label}-----
AQID
-----END {label}-----
"
            );
            assert!(
                private_key_from_pem(&pem).is_some(),
                "{label} must be recognised: a mounted Secret can hold any of the three"
            );
        }
    }

    #[test]
    fn a_certificate_is_not_mistaken_for_a_key() {
        assert!(private_key_from_pem(CERT_PEM).is_none());
    }

    #[test]
    fn garbage_yields_nothing_rather_than_panicking() {
        { let left = &pem_blocks("not a pem at all"); assert!(left.is_empty(), "not empty: {left:?}"); }
        assert!(pem_blocks(
            "-----BEGIN CERTIFICATE-----
!!!!
-----END CERTIFICATE-----"
        )
        .is_empty(), "a block of garbage between the markers read as a certificate");
    }

    #[test]
    fn the_probe_names_are_always_present() {
        let names = subject_alt_names();
        assert!(names.contains(&"localhost".to_owned()));
        assert!(names.contains(&"127.0.0.1".to_owned()));
    }
}

#[cfg(test)]
mod proxy_peer_tests {
    //! Audit H5, 2026-10-03: agent headers believed only from the proxy that
    //! presents its certificate.
    use super::*;

    #[test]
    fn the_cn_of_a_certificate_is_read() {
        let mut params = rcgen::CertificateParams::new(vec!["x".to_owned()]).expect("params");
        params.distinguished_name.push(rcgen::DnType::CommonName, "occam-ingress-proxy");
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("cert");
        assert_eq!(subject_cn(cert.der().as_ref()).as_deref(), Some("occam-ingress-proxy"));
        assert_eq!(subject_cn(b"not a certificate"), None);
    }

    #[test]
    fn headers_need_the_proxy_certificate_when_one_is_required() {
        let cn = Some("occam-ingress-proxy");
        // The H5 attack: the right address, no certificate, or another one.
        assert!(!proxy_headers_trusted(cn, None, true));
        assert!(!proxy_headers_trusted(cn, Some("occam-api-gw"), true));
        // The proxy itself.
        assert!(proxy_headers_trusted(cn, Some("occam-ingress-proxy"), true));
        // A certificate never replaces the address check.
        assert!(!proxy_headers_trusted(cn, Some("occam-ingress-proxy"), false));
        // Unset: the address alone, as before.
        assert!(proxy_headers_trusted(None, None, true));
        assert!(!proxy_headers_trusted(None, None, false));
    }
}
