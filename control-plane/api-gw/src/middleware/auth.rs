//! Authentication middleware - mTLS + JWT Bearer.
//!
//! Two authentication schemes are supported:
//!
//! * **mTLS** - Agents present a client certificate whose CN encodes
//!   `<enclave_id>.<tenant_id>`. The TLS termination proxy (Traefik since
//!   2026-11-03, through its ingress-nginx provider; ingress-nginx before)
//!   forwards what it verified as `ssl-client-verify`,
//!   `ssl-client-subject-dn` and `ssl-client-cert`, and `ssl-client-verify:
//!   SUCCESS` is the only client-certificate assertion api-gw believes (see
//!   `try_mtls`). `X-Client-Cert-CN` authenticates nothing since the Fable
//!   audit of 2026-11-01: behind a proxy that set no `ssl-client-verify`, a
//!   client-written `<enclave>.<tenant>` was believed as an identity. The
//!   serial comes from the certificate in `ssl-client-cert`, below. Until 2026-09-24 this paragraph named an `X-Client-Cert-Serial`
//!   header, which nothing sets or reads.
//!
//!   **SECURITY:** that header asserts an identity, so it is believed only
//!   when the immediate transport peer is listed in
//!   `OCCAM_TRUSTED_PROXIES` - the same allowlist the rate limiter uses to
//!   decide whether `X-Forwarded-For` can be trusted. When the variable is
//!   unset no peer is trusted and this scheme is closed. A request that
//!   carries the header from an untrusted peer is refused outright rather
//!   than falling through to JWT, so an attacker cannot probe schemes.
//!
//!   A deployment enabling this path must also configure the ingress to
//!   verify client certificates and to strip any inbound copy of the
//!   header; forwarding an unverified header is equivalent to no
//!   authentication.
//!
//!   An identity that parses is then checked against
//!   [`crate::middleware::revocation`], because a certificate says who the
//!   agent is and never that it is still welcome. That check fails closed
//!   and is cached; see its module documentation for the window that buys.
//!
//!   Two things are checked, not one: the **enclave**, and the **certificate**
//!   by its serial. They are different questions - re-enrolment re-issues
//!   unconditionally, so an enclave can hold a superseded certificate and its
//!   replacement at once and both name the same enclave. The serial is read
//!   out of the certificate the ingress forwards as `ssl-client-cert`, which
//!   requires `auth-tls-pass-certificate-to-upstream: "true"` on the agent
//!   Ingress. That annotation is therefore **security configuration**, not an
//!   optimisation: without it there is no serial, and an agent with no serial
//!   is refused.
//!
//! * **JWT Bearer (RS256)** - Dashboard users authenticated via Keycloak.
//!   Token is verified against Keycloak's JWKS endpoint.
//!
//!   A machine client (`occam-automation`, a customer's `occam-<tenant>`)
//!   holds a Keycloak token too, obtained with `client_credentials`.
//!
//! The ES256 "OKMS machine token" branch is gone since 2026-10-28 (audit of
//! that day, L-1): it accepted a JWT signed by `REGION_<r>_JWT_SIGN`, a key
//! production never used to mint a bearer (only tests did), so whoever could
//! sign with that OKMS key could act as any tenant, beside Keycloak. An ES256
//! bearer is now refused like any other unsupported algorithm (`401`).
//!
//! # Where the proxy's client-certificate headers are believed
//!
//! Only on the agent routes, `main.rs`'s `agent_endpoints`, the group the
//! agent Ingress lists route for route (held by
//! `rest::tests::the_agent_ingress_lists_exactly_the_authenticated_agent_routes`):
//! that group is layered with [`authenticate_agent`]. Every other
//! authenticated route (`/api/v1`) is layered with [`authenticate`], which
//! removes every `ssl-client-*` and `x-client-cert-cn` header before
//! anything reads the request (audit of 2026-10-28, P-4): a public route
//! does not verify a client certificate, so those headers there are the
//! client's own, and a request riding a connection the agent location opened
//! to api-gw (one keepalive pool per upstream address) would otherwise be
//! believed as an agent.
//!
//! **SECURITY:** Error messages are always minimal - never reveal which
//! scheme was attempted, certificate details, or JWT internals.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use tracing::{debug, warn};
use uuid::Uuid;

use occam_shared::ActorType;

use crate::AppState;

/// Authenticated identity placed into request extensions for downstream
/// middleware and handlers.
#[derive(Debug, Clone)]
pub struct AuthIdentity {
    /// Tenant owning this identity.
    pub tenant_id: Uuid,
    /// The actor kind: agent (mTLS) or human (JWT).
    pub actor: ActorKind,
    /// Whether this identity has admin (cross-tenant) visibility.
    pub is_admin: bool,
}

/// Distinguishes agent connections (mTLS) from human / RP connections (JWT).
#[derive(Debug, Clone)]
pub enum ActorKind {
    /// An enrolled agent identified by its enclave id.
    Agent {
        /// The enclave identifier extracted from the client certificate CN.
        enclave_id: Uuid,
    },
    /// A bearer token: a human operator, a tenant's machine client or a
    /// Relying Party.
    Human {
        /// Subject identifier from the JWT (`sub` claim).
        subject: String,
        /// Whether the token is a machine client's rather than a person's:
        /// a Keycloak service-account token (`client_credentials`, see
        /// [`is_client_token`]). It decides
        /// the audit actor type only ([`AuthIdentity::audit_actor_type`]) and
        /// grants nothing.
        client: bool,
    },
}

/// Whether verified Keycloak claims are a service account's, i.e. a token
/// obtained with `client_credentials` by a confidential client such as
/// `occam-automation`, rather than a person's.
///
/// Keycloak writes the client id of a service-account session as a claim -
/// `client_id` since Keycloak 20, `clientId` before - and names the
/// service-account user `service-account-<client id>`, a prefix it reserves.
/// Any of the three says "client". The answer is descriptive: it picks the
/// audit actor type and no authorisation reads it.
#[must_use]
pub fn is_client_token(claims: &serde_json::Value) -> bool {
    let has_str = |name: &str| claims.get(name).and_then(serde_json::Value::as_str).is_some();
    has_str("client_id")
        || has_str("clientId")
        || claims
            .get("preferred_username")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|u| u.starts_with("service-account-"))
}

impl AuthIdentity {
    /// The audit actor **type** of this caller - the one place it is chosen.
    ///
    /// Until 2026-10-05 every handler in `rest/` wrote `ActorType::Admin`
    /// whoever called it, so a tenant user's or a tenant client's action read
    /// as an administrator's in the trail (audit of 2026-10-03, low). Now:
    /// an agent is `agent`; a token carrying the `occam-admin` realm role is
    /// `admin`; a machine client's token is `client`; any other person is
    /// `user`. The id beside it is still [`ActorKind::audit_id`].
    #[must_use]
    pub const fn audit_actor_type(&self) -> ActorType {
        match &self.actor {
            ActorKind::Agent { .. } => ActorType::Agent,
            ActorKind::Human { .. } if self.is_admin => ActorType::Admin,
            ActorKind::Human { client: true, .. } => ActorType::Client,
            ActorKind::Human { client: false, .. } => ActorType::User,
        }
    }
}

/// The audit actor type of a request that may carry no [`AuthIdentity`].
///
/// Without one - a handler mounted outside the authentication layer, which
/// none of the audited ones is - nothing says the caller is an administrator,
/// a client or an agent, so it is recorded as the least privileged kind of
/// caller, `user`, beside [`audit_actor_id`]'s tenant.
#[must_use]
pub fn audit_actor_type(identity: Option<&AuthIdentity>) -> ActorType {
    identity.map_or(ActorType::User, AuthIdentity::audit_actor_type)
}

/// Who an audit entry names, type and id read together from one identity,
/// for the helpers that write an entry away from the handler that holds the
/// identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditActor {
    /// `AuditEntry::actor`, from [`audit_actor_type`].
    pub kind: ActorType,
    /// `AuditEntry::actor_id`, from [`audit_actor_id`].
    pub id: String,
}

/// The [`AuditActor`] of a request: [`audit_actor_type`] and
/// [`audit_actor_id`] of the same identity.
#[must_use]
pub fn audit_actor(identity: Option<&AuthIdentity>, own_tenant: Uuid) -> AuditActor {
    AuditActor {
        kind: audit_actor_type(identity),
        id: audit_actor_id(identity, own_tenant),
    }
}

impl ActorKind {
    /// The identifier an audit entry names this caller by.
    ///
    /// A human or machine JWT - a Keycloak operator, the `occam-automation`
    /// client - is its `sub`; an agent is its enclave
    /// id. This is the one place that choice is written: `rest::auth`, the
    /// certificate revocation and the enclave revocation all read it here,
    /// and until 2026-09-24 the last one wrote the literal `"dashboard"` for
    /// every caller, which is not an identity.
    #[must_use]
    pub fn audit_id(&self) -> String {
        match self {
            Self::Human { subject, .. } => subject.clone(),
            Self::Agent { enclave_id } => enclave_id.to_string(),
        }
    }
}

/// The audit actor of a request that may carry no [`AuthIdentity`].
///
/// Without one - a handler mounted outside the authentication layer, which
/// none of the audited ones is - the caller's tenant is what is known, and it
/// is named rather than an invented label.
#[must_use]
pub fn audit_actor_id(identity: Option<&AuthIdentity>, own_tenant: Uuid) -> String {
    identity.map_or_else(|| own_tenant.to_string(), |i| i.actor.audit_id())
}

/// Whether a layer believes the proxy's client-certificate headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyIdentity {
    /// The agent routes: the headers are read, behind the trusted-proxy gate.
    Believed,
    /// Every other authenticated route: the headers are removed unread.
    Ignored,
}

/// Every header through which a proxy asserts a client certificate: what
/// [`authenticate`] removes on a route that is not an agent's (P-4).
const CLIENT_CERTIFICATE_HEADERS: [&str; 5] = [
    CLIENT_VERIFY_HEADER,
    CLIENT_SUBJECT_DN_HEADER,
    CLIENT_ISSUER_DN_HEADER,
    CLIENT_CERT_HEADER,
    CLIENT_CERT_CN_HEADER,
];

/// Remove every [`CLIENT_CERTIFICATE_HEADERS`] header from `headers`.
fn strip_client_certificate_headers(headers: &mut HeaderMap) {
    for name in CLIENT_CERTIFICATE_HEADERS {
        headers.remove(name);
    }
}

/// Authenticate a request on a route that is **not** an agent's: a bearer
/// token only.
///
/// The proxy's client-certificate headers are removed before anything reads
/// them (audit of 2026-10-28, P-4): no ingress verifies a client certificate
/// on these routes, so whatever such a header says was written by the client,
/// and a request on a connection the agent location opened to this gateway
/// would carry the proxy's own certificate beside it. Removed rather than
/// refused, since a stray header is no reason to refuse a valid bearer.
///
/// Then a JWT Bearer (RS256 against Keycloak). If it does not verify, the
/// request is rejected with `401 Unauthorized` - unless the token could not
/// be *checked* because Keycloak's keys were unobtainable, which is `503`
/// (see [`BearerRefusal`]).
pub async fn authenticate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    authenticate_as(&state, ProxyIdentity::Ignored, request, next).await
}

/// Authenticate a request on an **agent** route (`main.rs`'s
/// `agent_endpoints`, the routes the agent Ingress lists): the proxy's
/// client-certificate headers first, behind the trusted-proxy gate, then a
/// bearer token as [`authenticate`] reads it.
pub async fn authenticate_agent(State(state): State<AppState>, request: Request, next: Next) -> Response {
    authenticate_as(&state, ProxyIdentity::Believed, request, next).await
}

/// The authentication both layers share; `proxy` says whether this route
/// may read the proxy's client-certificate headers.
async fn authenticate_as(state: &AppState, proxy: ProxyIdentity, mut request: Request, next: Next) -> Response {
    if proxy == ProxyIdentity::Ignored {
        strip_client_certificate_headers(request.headers_mut());
    }
    // Transport-level peer, resolved before any proxy-supplied header is
    // read. `None` means the server was not built with
    // `into_make_service_with_connect_info`, in which case no peer can be
    // established and the client-certificate header can never be believed.
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    // ── Try mTLS (proxy-terminated) ─────────────────────────────────────
    //
    // SECURITY: `X-Client-Cert-CN` asserts an identity, so it is only
    // meaningful when a TLS-terminating proxy we trust wrote it. A request
    // carrying it from any other peer is a spoofing attempt: it is refused
    // outright rather than allowed to fall through to another scheme,
    // because falling through would let an attacker probe until one
    // succeeds.
    //
    // With `OCCAM_TRUSTED_PROXIES` unset no peer is trusted and this path
    // is closed entirely - the fail-safe default. Deployments that
    // terminate agent mTLS at the ingress must set it to the ingress CIDR
    // *and* configure that ingress to verify client certificates and to
    // strip any inbound copy of this header.
    if asserts_client_certificate(request.headers()) {
        // The address, and since 2026-10-03 the proxy's own certificate when
        // OCCAM_TRUSTED_PROXY_CN asks for one (audit H5): an address alone was
        // shared by every process and pod behind the SNP host's bridge.
        let presented = request
            .extensions()
            .get::<occam_shared::tls::ProxyPeer>()
            .and_then(|p| p.0.clone());
        let required = occam_shared::tls::required_proxy_cn();
        let ip_trusted = peer_ip.is_some_and(crate::middleware::rate_limit::is_trusted_proxy);
        if !occam_shared::tls::proxy_headers_trusted(required.as_deref(), presented.as_deref(), ip_trusted) {
            // 503, not 401 (audit H4, 2026-10-03): the peer is a spoofer or,
            // far more often, an ingress whose address changed under a stale
            // OCCAM_TRUSTED_PROXIES. Neither is a verdict on the agent's
            // certificate, and a 401 told every agent behind that ingress its
            // identity was gone. A spoofer gains nothing from the difference.
            tracing::error!(
                header = CLIENT_CERT_CN_HEADER,
                peer = ?peer_ip,
                "refused client-certificate header from a peer outside OCCAM_TRUSTED_PROXIES \
                 (a spoofing attempt, or a stale proxy list); answered 503"
            );
            return authentication_unavailable();
        }

        if let Some(identity) = try_mtls(request.headers()) {
            // SECURITY: a certificate proves who the agent is, never that it
            // is still welcome. Revoking an enclave used to change a row and
            // publish an event while the revoked agent went on authenticating
            // for the rest of its certificate's life - four hours, per
            // `occam_shared::cert_lifetime`. The admission decision lives in
            // `middleware::revocation`, fails closed, and answers the same
            // opaque 401 as every other failure here so a revoked agent cannot
            // tell its revocation apart from a malformed header.
            if let ActorKind::Agent { enclave_id } = &identity.actor {
                match crate::middleware::revocation::agent_is_admitted(&state.db, *enclave_id).await {
                    crate::middleware::revocation::Admission::Admitted => {}
                    crate::middleware::revocation::Admission::Refused => return unauthorized(),
                    crate::middleware::revocation::Admission::Unavailable => {
                        return authentication_unavailable()
                    }
                }

                // And then the certificate, which is a different question. The
                // enclave check cannot tell a superseded certificate from its
                // replacement - both carry the same enclave id - so without
                // this, re-enrolment leaves the old one usable for the rest of
                // its TTL and nothing can cut it short.
                //
                // A missing or unparseable serial is refused here rather than
                // waved through. The serial is absent exactly when the Ingress
                // is not passing the certificate upstream, which is a
                // deployment that cannot enforce certificate revocation at all -
                // and "cannot check" must not be served as "not revoked".
                // Its issuer is checked too since 2026-10-06 (a tenant CA
                // rotation): see `middleware::revocation`.
                let Some((presented, not_after)) = verified_certificate(request.headers()) else {
                    warn!(
                        %enclave_id,
                        "refused an agent request: no usable client certificate \
                         serial. Set auth-tls-pass-certificate-to-upstream=true \
                         on the agent Ingress."
                    );
                    return unauthorized();
                };
                match crate::middleware::revocation::certificate_is_admitted(
                    &state.db,
                    &presented,
                    *enclave_id,
                )
                .await
                {
                    crate::middleware::revocation::Admission::Admitted => {}
                    crate::middleware::revocation::Admission::Refused => return unauthorized(),
                    crate::middleware::revocation::Admission::Unavailable => {
                        return authentication_unavailable()
                    }
                }
                if let Some(expiry) = not_after {
                    request.extensions_mut().insert(expiry);
                }
            }

            debug!(
                tenant_id = %identity.tenant_id,
                "authenticated via mTLS"
            );
            request.extensions_mut().insert(identity);
            return next.run(request).await;
        }

        // Present, from a trusted proxy, but unparseable. The proxy is
        // misconfigured; do not silently downgrade to another scheme.
        warn!(
            header = CLIENT_CERT_CN_HEADER,
            "malformed client-certificate header from a trusted proxy"
        );
        return unauthorized();
    }

    // ── Try JWT Bearer ───────────────────────────────────────────────────
    match try_jwt_bearer(request.headers(), state).await {
        // An agent route admits an enrolled agent's certificate and nothing
        // else (Fable audit of 2026-11-01): a bearer token admitted here
        // reached `POST /v1/secrets/{name}/release` with no tenant context,
        // so a deleted tenant's machine client, which `/api/v1` refuses at
        // its status gate, could still release that tenant's secrets. No
        // client of this service sends a bearer to `/v1/*`: the SDK, the
        // share releaser, the dashboard and the Kubernetes tools call
        // `/api/v1`, where the same handlers sit behind the status gate.
        Ok(_) if !bearer_admitted(proxy, &request) => bearer_on_agent_route(),
        Ok((identity, expiry)) => {
            debug!(
                tenant_id = %identity.tenant_id,
                is_admin = identity.is_admin,
                "authenticated via JWT Bearer"
            );
            request.extensions_mut().insert(identity);
            request.extensions_mut().insert(expiry);
            next.run(request).await
        }
        Err(refusal) => {
            match refusal {
                BearerRefusal::Invalid => {
                    warn!("authentication failed: no valid credentials");
                }
                BearerRefusal::KeysUnavailable => {
                    warn!(
                        "authentication unavailable: the token's issuer keys could not be \
                         obtained, so it was neither accepted nor refused"
                    );
                }
            }
            refusal_response(refusal)
        }
    }
}

/// Why a bearer token produced no identity.
///
/// Two answers, because they are two different facts. Until 2026-09-28 both
/// were `None` and both answered 401: a Keycloak outage with nothing cached
/// told every operator "your credentials are wrong", and a client that
/// reacts to 401 by discarding its token and logging in again - which is
/// what a 401 asks of it - did so against the Keycloak that was down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BearerRefusal {
    /// No bearer token, or one that does not verify against the keys this
    /// gateway holds: `401`. Signature, `kid`, issuer, audience, expiry and
    /// tenant failures are all this.
    Invalid,
    /// The keys that would verify the token could not be obtained - Keycloak's
    /// JWKS - so nothing was concluded about it: `503`.
    KeysUnavailable,
}

/// The response for a [`BearerRefusal`]: 401 or 503.
fn refusal_response(refusal: BearerRefusal) -> Response {
    match refusal {
        BearerRefusal::Invalid => unauthorized(),
        BearerRefusal::KeysUnavailable => authentication_unavailable(),
    }
}

/// The single 503 response shape: authentication could not be performed.
///
/// SECURITY: says nothing about the token - it is answered before any
/// signature is checked - and the same for both issuers, so it does not say
/// which scheme was attempted either. `KmsUnavailable` is the closest code
/// the API has ("key service unavailable, transient"); Keycloak's JWKS is a
/// key service in that sense, and a retry is what the caller should do.
/// `Retry-After` is [`JWKS_REFETCH_MIN`], the soonest this gateway asks again
/// once it holds a set.
fn authentication_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(
            axum::http::header::RETRY_AFTER,
            JWKS_REFETCH_MIN.as_secs().to_string(),
        )],
        axum::Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::KmsUnavailable,
            message: "Authentication temporarily unavailable".to_string(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// The single 401 response shape.
///
/// SECURITY: identical for every failure reason - never reveal which
/// scheme was attempted, nor why it failed.
/// What an agent route answers a bearer token: 401, saying where it goes.
pub const BEARER_ON_AGENT_ROUTE: &str = "This route takes an enrolled agent's client certificate, \
     not a bearer token: a tenant's or an administrator's call goes to /api/v1";

/// Whether a verified bearer token is admitted on a route of this layer:
/// never on an agent route (Fable audit of 2026-11-01), always elsewhere.
fn bearer_admitted(proxy: ProxyIdentity, request: &Request) -> bool {
    if proxy == ProxyIdentity::Ignored {
        return true;
    }
    admitted_for_a_test(request)
}

/// A request a test marks [`AdmitBearerOnAgentRoute`] has its bearer
/// admitted on an agent route, so that a test can reach an agent route's
/// handler through `build_router` without an ingress (no test can set
/// `OCCAM_TRUSTED_PROXIES`, read once per process). A request extension,
/// never global state: the tests that hold the refusal run beside it. Not
/// compiled outside the tests.
#[cfg(test)]
fn admitted_for_a_test(request: &Request) -> bool {
    request.extensions().get::<AdmitBearerOnAgentRoute>().is_some()
}

/// Outside the tests, nothing admits a bearer on an agent route.
#[cfg(not(test))]
const fn admitted_for_a_test(_request: &Request) -> bool {
    false
}

/// Test-only: see [`admitted_for_a_test`].
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub struct AdmitBearerOnAgentRoute;

/// The 401 of [`BEARER_ON_AGENT_ROUTE`].
fn bearer_on_agent_route() -> Response {
    warn!("a bearer token on an agent route, refused: agent routes take a client certificate");
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::CertExpiredOrRevoked,
            message: BEARER_ON_AGENT_ROUTE.to_owned(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(occam_shared::ErrorResponse {
            error_code: occam_shared::OccamErrorCode::CertExpiredOrRevoked,
            message: "Authentication required".to_string(),
            request_id: Uuid::new_v4(),
        }),
    )
        .into_response()
}

/// A header some proxies use to forward a client certificate's common name,
/// in the form `<enclave_id>.<tenant_id>`.
///
/// **Believed by nothing since the Fable audit of 2026-11-01.** It was read
/// when no `ssl-client-verify` arrived, so behind a proxy that sets no
/// verdict it was the client's own header, believed as an identity (no
/// `ingress-nginx` emits it: that needs a `configuration-snippet`, refused by
/// default since 1.9). Named now so that a request carrying it is put behind
/// the trusted-proxy gate and refused there (never authenticated, never
/// downgraded to another scheme), and so that a route that is not an agent's
/// removes it unread.
const CLIENT_CERT_CN_HEADER: &str = "x-client-cert-cn";

/// The ingress (Traefik's ingress-nginx provider, as ingress-nginx did),
/// with `auth-tls-verify-client` enabled, sets this to
/// `SUCCESS`, `NONE`, or `FAILED:<reason>`.
///
/// The three are not interchangeable. `NONE` means the client was asked for a
/// certificate and did not send one - a browser reaching the dashboard, an
/// agent downloading its own package before it has any identity. That is not
/// a failed mTLS attempt, it is no attempt, and it must fall through to the
/// other schemes. `FAILED:*` means a certificate was presented and did not
/// validate, which is a refusal.
///
/// This distinction is load-bearing because the annotation must be
/// `optional`, not `on`: nginx's `ssl_verify_client` is a server directive,
/// so `on` applies to every path on the host - including the ones that must
/// stay open.
const CLIENT_VERIFY_HEADER: &str = "ssl-client-verify";

/// The ingress sets this to the client certificate's subject DN.
///
/// nginx renders it RFC 2253, which **reverses** attribute order, so an
/// agent certificate issued as `CN=<enclave>,O=<tenant>` arrives as
/// `O=<tenant>,CN=<enclave>`. Parsed by attribute name for that reason;
/// reading it positionally works on a developer's machine and swaps the two
/// identifiers in production.
const CLIENT_SUBJECT_DN_HEADER: &str = "ssl-client-subject-dn";

/// The ingress sets this to the client certificate's issuer DN. api-gw
/// reads the issuer out of `ssl-client-cert` instead, and names this header
/// only to remove it on the routes that are not an agent's (P-4).
const CLIENT_ISSUER_DN_HEADER: &str = "ssl-client-issuer-dn";

/// The ingress sets this to the client certificate, PEM, percent-escaped,
/// when `auth-tls-pass-certificate-to-upstream` is `"true"`.
///
/// # Why the certificate and not a serial header
///
/// nginx has `$ssl_client_serial`, and it would be a fifteen-byte header
/// instead of a two-kilobyte one. ingress-nginx, the ingress this was written
/// for (Traefik's provider since 2026-11-03), did not emit it: its template
/// sets `ssl-client-verify`, `ssl-client-subject-dn`, `ssl-client-issuer-dn`
/// and - only under this annotation - `ssl-client-cert`, and nothing else.
/// Adding one means a `configuration-snippet` annotation, which ingress-nginx
/// has refused to honour by default since 1.9 (`allow-snippet-annotations:
/// false`). Turning that on is a cluster-wide change that lets any Ingress in
/// any namespace inject arbitrary nginx configuration - a much larger grant
/// than the header is worth.
///
/// So: the certificate is passed, and the serial is read out of it here. The
/// costs, stated: about 1.5 KB of header on every agent request, one DER parse
/// per request before the cache is consulted, and `proxy-buffer-size` on that
/// Ingress has to be large enough to hold it (the chart sets `8k`; the
/// ingress-nginx default of `4k` is not reliably enough once the rest of the
/// request headers are counted).
const CLIENT_CERT_HEADER: &str = "ssl-client-cert";

/// The serial of the client certificate the proxy verified, exactly as DER
/// carries it.
///
/// SECURITY: the verify header is read **first**, for the same reason
/// [`try_mtls`] reads it before the subject DN - nginx sets
/// `$ssl_client_escaped_cert` for a certificate that *failed* validation too.
/// A certificate that did not validate must contribute nothing, not even a
/// serial, or an attacker presenting any self-signed certificate would choose
/// which row this lookup finds.
///
/// `None` means "no serial could be established", and every caller must treat
/// that as a refusal. The three ways to get it are: the proxy did not say
/// SUCCESS, the certificate was not forwarded, and the forwarded bytes did not
/// parse.
#[cfg(test)]
fn client_certificate_serial(headers: &HeaderMap) -> Option<Vec<u8>> {
    client_certificate(headers).map(|presented| presented.serial)
}

/// The client certificate the proxy verified, as the admission check reads
/// it: its serial and, since 2026-10-06, its issuer.
///
/// The issuer is what tells a certificate of the tenant's live CA from one a
/// retired CA's key signed (a tenant CA rotation): the ingress verifies both
/// against the same regional root, so api-gw compares the issuer with the CA
/// recorded as having issued the serial
/// (`occam_shared::ca_rotation::issuer_is`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCertificate {
    /// The serial exactly as DER carries it: big-endian, leading zero
    /// octets stripped - what `agent_certificates.serial` holds.
    pub serial: Vec<u8>,
    /// The issuer `Name`, DER.
    pub issuer: Vec<u8>,
}

/// When the credential that authenticated a request stops being valid: a
/// bearer token's `exp`, an agent certificate's `notAfter`.
///
/// Inserted into the request's extensions beside [`AuthIdentity`] by both
/// layers, when it is known. The revocation stream reads it to close a
/// stream when the credential that opened it expires (audit of 2026-10-28,
/// M-5): a stream outlived its token until then. It grants nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialExpiry(pub chrono::DateTime<chrono::Utc>);

/// The certificate the proxy verified, or `None` - see
/// `client_certificate_serial` for the three ways to get `None`, each of
/// which every caller refuses. A certificate whose issuer cannot be
/// re-encoded is a fourth. The production path reads
/// [`verified_certificate`], which also gives the certificate's `notAfter`.
#[cfg(test)]
fn client_certificate(headers: &HeaderMap) -> Option<PresentedCertificate> {
    verified_certificate(headers).map(|(presented, _)| presented)
}

/// [`client_certificate`] and the certificate's `notAfter`, from one parse.
fn verified_certificate(headers: &HeaderMap) -> Option<(PresentedCertificate, Option<CredentialExpiry>)> {
    let verify = headers
        .get(CLIENT_VERIFY_HEADER)
        .and_then(|v| v.to_str().ok())?;
    if !verify.eq_ignore_ascii_case("SUCCESS") {
        return None;
    }

    let escaped = headers
        .get(CLIENT_CERT_HEADER)
        .and_then(|v| v.to_str().ok())?;
    let pem = percent_decode(escaped)?;
    let cert = <x509_cert::Certificate as x509_cert::der::DecodePem>::from_pem(&pem).ok()?;

    // `as_bytes()` on a decoded SerialNumber is the INTEGER's content octets:
    // big-endian, leading zeros stripped. That is the same value
    // enrollment-svc recorded - it read it back off the certificate it had
    // just assembled, with this same decoder - and the same value OpenSSL
    // prints. One number, one spelling, three readers.
    let serial = cert.tbs_certificate().serial_number().as_bytes().to_vec();
    if serial.is_empty() {
        return None;
    }
    let issuer = x509_cert::der::Encode::to_der(cert.tbs_certificate().issuer()).ok()?;
    let not_after = i64::try_from(cert.tbs_certificate().validity().not_after.to_unix_duration().as_secs())
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(CredentialExpiry);
    Some((PresentedCertificate { serial, issuer }, not_after))
}

/// Undo nginx's `$ssl_client_escaped_cert` escaping.
///
/// nginx percent-escapes the PEM so it survives as one header line; newlines
/// arrive as `%0A`. A value with no `%` in it comes back unchanged.
///
/// That passthrough is a property of this function, **not** a supported
/// deployment: a PEM still containing its newlines cannot be an HTTP header
/// value at all, because a header value may not contain CR or LF. A test
/// asserting otherwise could not even build the header - it failed with
/// `InvalidHeaderValue` on the first real compile, 2026-09-19. The sentence
/// here used to claim "a proxy that forwards the PEM unescaped also works",
/// which no proxy can do and which is why the test was written.
///
/// `None` for a truncated or non-hex escape, which is a refusal rather than a
/// best-effort decode: a certificate that arrived damaged is not a certificate
/// to authenticate from.
fn percent_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes.get(i + 1).copied().map(char::from)?.to_digit(16)?;
            let lo = bytes.get(i + 2).copied().map(char::from)?.to_digit(16)?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// True when the request carries any proxy-asserted client identity.
///
/// Used to decide whether the trusted-proxy gate applies at all: a request
/// with none of these headers is not attempting mTLS and falls through to
/// the other schemes.
fn asserts_client_certificate(headers: &HeaderMap) -> bool {
    // `ssl-client-verify: NONE` is not an assertion. With the annotation set
    // to `optional` - which it must be, because nginx applies
    // `ssl_verify_client` to the whole server - every request on the host
    // carries this header, dashboard and package downloads included. Treating
    // its presence as an mTLS attempt would refuse all of them with a 401,
    // since the gate rejects a client-certificate assertion it cannot parse.
    if headers
        .get(CLIENT_VERIFY_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("NONE"))
    {
        // Unless something else in the request does assert one.
        return headers.contains_key(CLIENT_CERT_CN_HEADER);
    }

    headers.contains_key(CLIENT_CERT_CN_HEADER)
        || headers.contains_key(CLIENT_SUBJECT_DN_HEADER)
        || headers.contains_key(CLIENT_VERIFY_HEADER)
}

/// Attempt mTLS authentication via headers set by the TLS termination proxy.
///
/// SECURITY: the caller has already established that the immediate peer is a
/// trusted proxy. This function only decides what the proxy said, never
/// whether to believe it.
///
/// One shape is accepted: `ssl-client-verify: SUCCESS` together with
/// `ssl-client-subject-dn` holding `CN=<enclave_id>` and `O=<tenant_id>` in
/// either order.
///
/// A subject DN is refused unless the verify header says `SUCCESS`: nginx
/// sends the DN it *read* even when the chain failed to validate, so taking
/// the DN alone would accept any certificate a client cares to present.
///
/// `X-Client-Cert-CN: <enclave_id>.<tenant_id>` was a second shape, read
/// when no `ssl-client-verify` arrived, until the Fable audit of 2026-11-01:
/// behind a proxy that sets no verdict it was the client's own header.
/// Without `ssl-client-verify: SUCCESS` nothing authenticates.
fn try_mtls(headers: &HeaderMap) -> Option<AuthIdentity> {
    // SECURITY: order matters, and not for taste.
    //
    // A proxy that verifies client certificates announces the outcome in
    // `ssl-client-verify` and sets `ssl-client-subject-dn` itself, with
    // `proxy_set_header` - so a client cannot forge either. It does NOT set
    // `x-client-cert-cn`, which therefore arrives exactly as the client wrote
    // it. Reading that header first would mean an agent holding a perfectly
    // valid certificate for tenant A could send
    // `X-Client-Cert-CN: <enclave>.<tenant-B>` and be believed, because the
    // peer is the trusted proxy and the certificate it actually presented
    // would never be consulted.
    //
    // So: when the proxy has spoken, the proxy is the authority, and the
    // client-supplied header is ignored entirely.
    //
    // And when the proxy has NOT spoken, nobody has: no verdict means no
    // certificate was verified, whatever else the request carries (Fable
    // audit of 2026-11-01).
    let verify = headers
        .get(CLIENT_VERIFY_HEADER)
        .and_then(|v| v.to_str().ok())?;
    if !verify.eq_ignore_ascii_case("SUCCESS") {
        return None;
    }
    let dn = headers
        .get(CLIENT_SUBJECT_DN_HEADER)
        .and_then(|v| v.to_str().ok())?;
    identity_from_subject_dn(dn)
}

/// Read an agent identity out of a certificate subject DN.
///
/// `CN` carries the enclave id and `O` the tenant id, which is how
/// `PkiManager::issue_agent_cert` builds the subject. Attributes are matched
/// by name and both must parse as UUIDs - which is also what rejects a DN
/// from any certificate that is not one of ours, even one signed by the same
/// CA.
fn identity_from_subject_dn(dn: &str) -> Option<AuthIdentity> {
    let mut enclave_id = None;
    let mut tenant_id = None;

    for part in dn.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "CN" => enclave_id = Uuid::parse_str(value).ok(),
            "O" => tenant_id = Uuid::parse_str(value).ok(),
            _ => {}
        }
    }

    Some(AuthIdentity {
        tenant_id: tenant_id?,
        actor: ActorKind::Agent {
            enclave_id: enclave_id?,
        },
        is_admin: false,
    })
}

/// Attempt JWT Bearer authentication.
///
/// RS256 against Keycloak's JWKS, for people and machine clients alike; any
/// other `alg` is refused.
///
/// No `authorization` header returns at once, before any key is fetched.
async fn try_jwt_bearer(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(AuthIdentity, CredentialExpiry), BearerRefusal> {
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Err(BearerRefusal::Invalid);
    };

    let header = decode_header(token).map_err(|_| {
        warn!("JWT verification: malformed header");
        BearerRefusal::Invalid
    })?;

    // RS256 only. ES256 reached `try_okms_jwt` until 2026-10-28 (audit L-1):
    // a bearer signed by `REGION_<r>_JWT_SIGN`, which production never
    // minted, accepted for any tenant it named.
    match header.alg {
        Algorithm::RS256 => try_keycloak_jwt(token, state).await,
        alg => {
            warn!(?alg, "JWT verification: unsupported algorithm");
            Err(BearerRefusal::Invalid)
        }
    }
}

/// Keycloak's JWKS, cached.
///
/// It was fetched on every bearer request until 2026-09-27: a slow or
/// restarting Keycloak made every API call wait up to the client timeout and
/// then answer 401, although verifying a token needs no live Keycloak. Now
/// fetched at most every [`JWKS_REFETCH_MIN`], again after [`JWKS_TTL`] or on
/// an unknown kid, and a failed fetch falls back to the set already held.
static KEYCLOAK_JWKS: std::sync::Mutex<Option<(Instant, JwkSet)>> = std::sync::Mutex::new(None);

/// How long a fetched JWKS is used before it is fetched again.
const JWKS_TTL: Duration = Duration::from_secs(300);

/// The shortest interval between two fetches, whatever the tokens ask for: a
/// stream of made-up kids must not become a stream of requests to Keycloak.
const JWKS_REFETCH_MIN: Duration = Duration::from_secs(10);

/// The age a stale set is given back after a failed fetch: old enough to be
/// refetched once [`JWKS_REFETCH_MIN`] has passed, `JWKS_TTL - JWKS_REFETCH_MIN`.
const JWKS_RETRY_AGE: Duration = Duration::from_secs(290);

/// What to do for a token whose kid is or is not in the cached set.
#[derive(Debug, PartialEq, Eq)]
enum JwksStep {
    /// Use the cached set.
    Cached,
    /// Fetch, then use what came back (or the cached set if the fetch fails).
    Fetch,
}

fn jwks_step(age: Option<Duration>, has_kid: bool) -> JwksStep {
    match age {
        Some(a) if has_kid && a < JWKS_TTL => JwksStep::Cached,
        Some(a) if a < JWKS_REFETCH_MIN => JwksStep::Cached,
        _ => JwksStep::Fetch,
    }
}

/// Whether a Keycloak token's `kid` can be checked with the keys at hand.
#[derive(Debug, PartialEq, Eq)]
enum KeyAvailability {
    /// The set holds the `kid`: verify against it.
    Present,
    /// A set is held, it is current, and the `kid` is not in it: the token
    /// names a key the realm does not have, `401`.
    Absent,
    /// No set could be obtained, or the held one lacks the `kid` and the
    /// attempt to refresh it has just failed - so the `kid` may be a key the
    /// realm rotated in and this gateway could not learn of. Nothing can be
    /// concluded about the token: `503`.
    Unobtainable,
}

/// The one decision between [`BearerRefusal::Invalid`] and
/// [`BearerRefusal::KeysUnavailable`] on the Keycloak path.
///
/// `held` is the set [`keycloak_jwks`] returned and `refresh_failed` whether
/// it tried to fetch one and could not.
fn key_availability(held: Option<&JwkSet>, kid: &str, refresh_failed: bool) -> KeyAvailability {
    match held {
        None => KeyAvailability::Unobtainable,
        Some(set) if set.find(kid).is_some() => KeyAvailability::Present,
        Some(_) if refresh_failed => KeyAvailability::Unobtainable,
        Some(_) => KeyAvailability::Absent,
    }
}

/// Keycloak's JWKS for `kid`, and whether a fetch was attempted and failed.
///
/// The set is the fetched one, or on a failed fetch the one already held,
/// or `None` when there is neither. The flag is what lets
/// [`key_availability`] tell "this key does not exist" from "this gateway
/// could not find out".
async fn keycloak_jwks(state: &AppState, kid: &str) -> (Option<JwkSet>, bool) {
    let cached = KEYCLOAK_JWKS
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|(at, set)| (at.elapsed(), set.clone())));
    let step = jwks_step(
        cached.as_ref().map(|(age, _)| *age),
        cached.as_ref().is_some_and(|(_, set)| set.find(kid).is_some()),
    );
    if step == JwksStep::Cached {
        return (cached.map(|(_, set)| set), false);
    }

    // Keycloak's own client, never the internal one (S-JWKSTOKEN): see
    // `keycloak_jwks_client`.
    let fetched = fetch_keycloak_jwks(&state.keycloak_http, &state.keycloak_jwks_url).await;

    if let Some(set) = fetched {
        if let Ok(mut g) = KEYCLOAK_JWKS.lock() {
            *g = Some((Instant::now(), set.clone()));
        }
        return (Some(set), false);
    }
    // Keep the set already held, and do not ask again at once.
    if let (Ok(mut g), Some((_, set))) = (KEYCLOAK_JWKS.lock(), cached.as_ref()) {
        let aged = Instant::now()
            .checked_sub(JWKS_RETRY_AGE)
            .unwrap_or_else(Instant::now);
        *g = Some((aged, set.clone()));
    }
    (cached.map(|(_, set)| set), true)
}

/// The client this gateway fetches Keycloak's JWKS with (S-JWKSTOKEN,
/// 2026-11-10).
///
/// Never `AppState::http_client`: that one is built by
/// `occam_shared::http::build_internal_http_client`, whose default header is
/// `Authorization: Bearer $OCCAM_INTERNAL_TOKEN`, the one secret the five
/// services admit each other with, and the chart points
/// `KEYCLOAK_JWKS_URL` at Keycloak in plain HTTP. Until that day every
/// refresh of the JWKS handed the inter-service token to Keycloak, and to
/// anything on the path to it. This client sends no credential at all (a
/// JWKS is public), follows no redirect, and has the internal client's 10 s
/// bound; its TLS, for an `https` URL, is rustls on the process default
/// `main` installs first (`occam_shared::tls_provider`).
///
/// # Panics
///
/// When reqwest cannot build a client, which only a broken TLS backend
/// does: the gateway cannot start without one.
#[must_use]
pub fn keycloak_jwks_client() -> reqwest::Client {
    occam_shared::http::with_bundled_roots(reqwest::Client::builder())
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest Keycloak JWKS client build")
}

/// Fetch and parse the JWKS at `url` with `http`, `None` on any failure
/// (logged). `http` is [`keycloak_jwks_client`]'s in production.
async fn fetch_keycloak_jwks(http: &reqwest::Client, url: &str) -> Option<JwkSet> {
    let text = http
        .get(url)
        .send()
        .await
        .map_err(|e| warn!(error = %e, "JWT verification: failed to fetch Keycloak JWKS"))
        .ok()?
        .text()
        .await
        .ok()?;
    serde_json::from_str::<JwkSet>(&text)
        .map_err(|e| warn!(error = %e, "JWT verification: failed to parse Keycloak JWKS"))
        .ok()
}

/// Verify a Keycloak RS256 JWT.
///
/// A Keycloak bearer judged exactly as [`authenticate`] judges one (its
/// signature against the realm's keys, `kid`, issuer, audience, expiry,
/// tenant), for the proof of a client api-gw just made
/// (`rest::api_clients`, lot API-ACCESS): the identity it would be, or why
/// it would be refused.
///
/// # Errors
///
/// The refusal's sentence: a 401's or a 503's.
pub async fn verify_keycloak_bearer(token: &str, state: &AppState) -> Result<AuthIdentity, &'static str> {
    try_keycloak_jwt(token, state).await.map(|(identity, _)| identity).map_err(|refusal| match refusal {
        BearerRefusal::Invalid => "api-gw's token verification refuses it (401)",
        BearerRefusal::KeysUnavailable => "Keycloak's keys could not be obtained to verify it (503)",
    })
}

/// Fetches Keycloak's JWKS on demand and verifies the signature.
/// On success, returns an admin `AuthIdentity` scoped to the first
/// active tenant (dashboard has cross-tenant visibility).
async fn try_keycloak_jwt(
    token: &str,
    state: &AppState,
) -> Result<(AuthIdentity, CredentialExpiry), BearerRefusal> {
    // SECURITY: no fallback to `jwks.keys.first()`. A token whose `kid` is
    // absent or unknown is refused, rather than verified against whichever
    // key happens to be first in the set. The fallback would have failed
    // the signature check in practice, but it made key rotation ambiguous
    // and hid a misconfigured realm behind a generic 401.
    //
    // Read before any fetch: a token with no kid costs nothing.
    let header = decode_header(token).map_err(|_| BearerRefusal::Invalid)?;
    let Some(kid) = header.kid.as_deref() else {
        warn!("JWT verification: token has no kid");
        return Err(BearerRefusal::Invalid);
    };

    let (jwks, refresh_failed) = keycloak_jwks(state, kid).await;
    match key_availability(jwks.as_ref(), kid, refresh_failed) {
        KeyAvailability::Present => {}
        KeyAvailability::Absent => {
            warn!(kid, "JWT verification: no JWKS key matches this kid");
            return Err(BearerRefusal::Invalid);
        }
        KeyAvailability::Unobtainable => {
            warn!(
                kid,
                held = jwks.is_some(),
                "JWT verification: Keycloak's JWKS could not be obtained for this kid"
            );
            return Err(BearerRefusal::KeysUnavailable);
        }
    }
    let Some(jwk) = jwks.as_ref().and_then(|set| set.find(kid)) else {
        // `Present` means found; this arm is unreachable and refuses anyway.
        return Err(BearerRefusal::Invalid);
    };
    keycloak_identity(token, jwk, state).ok_or(BearerRefusal::Invalid)
}

/// Verify `token` against `jwk` and read its identity: every check after the
/// key has been found, all of which are the token's fault when they fail.
fn keycloak_identity(
    token: &str,
    jwk: &jsonwebtoken::jwk::Jwk,
    state: &AppState,
) -> Option<(AuthIdentity, CredentialExpiry)> {
    let decoding_key = DecodingKey::from_jwk(jwk)
        .map_err(|e| warn!(error = %e, "JWT verification: failed to build decoding key from JWK"))
        .ok()?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&state.keycloak_issuer]);
    // SECURITY: validate audience explicitly. Without this any token signed
    // by the realm - including tokens issued for unrelated clients - would
    // be accepted, enabling cross-client privilege escalation.
    validation.set_audience(&state.keycloak_audiences);
    validation.validate_aud = true;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let token_data = decode::<serde_json::Value>(token, &decoding_key, &validation)
        .map_err(|e| warn!(error = %e, "JWT verification: Keycloak RS256 verification failed"))
        .ok()?;

    let claims = &token_data.claims;

    // jsonwebtoken validates exp; no need to re-check. Read for the
    // revocation stream, which closes when it passes (M-5): `exp` is a
    // required claim above, so a token without one never gets here.
    let expiry = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(CredentialExpiry)?;

    let subject = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    // SECURITY: admin status is derived ONLY from a verified realm role
    // claim, never from claim absence. Previously, any token lacking a
    // `tenant_id` claim was auto-promoted to admin - trivial escalation.
    let is_admin = claims
        .get("realm_access")
        .and_then(|v| v.get("roles"))
        .and_then(|v| v.as_array())
        .is_some_and(|roles| {
            roles
                .iter()
                .filter_map(|r| r.as_str())
                .any(|r| r == "occam-admin")
        });

    let tenant_id = if let Some(tid) = claims
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        tid
    } else if is_admin {
        // Admin without explicit tenant: scope to the system tenant. Handlers
        // that need to enumerate across tenants must check `is_admin` and use
        // explicit cross-tenant queries; they MUST NOT trust tenant_id alone.
        state.system_tenant_id
    } else {
        warn!(
            sub = %subject,
            "JWT verification: non-admin token missing tenant_id claim"
        );
        return None;
    };

    Some((
        AuthIdentity {
            tenant_id,
            actor: ActorKind::Human {
                subject,
                client: is_client_token(claims),
            },
            is_admin,
        },
        expiry,
    ))
}

#[cfg(test)]
mod mtls_tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    fn hdr(pairs: &[(&'static str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_static(k),
                HeaderValue::from_str(v).expect("test header value"),
            );
        }
        h
    }

    fn agent_of(identity: &AuthIdentity) -> Uuid {
        match identity.actor {
            ActorKind::Agent { enclave_id } => enclave_id,
            ActorKind::Human { .. } => panic!("a client certificate is never a human identity"),
        }
    }

    /// nginx renders the DN RFC 2253, which reverses attribute order.
    ///
    /// `PkiManager::issue_agent_cert` builds `CN=<enclave>,O=<tenant>`; what
    /// arrives is `O=<tenant>,CN=<enclave>`. Reading the DN positionally
    /// works on a developer's machine and swaps enclave and tenant in
    /// production - which authenticates an agent into another tenant.
    #[test]
    fn a_subject_dn_is_read_by_attribute_name_in_either_order() {
        let enclave = Uuid::new_v4();
        let tenant = Uuid::new_v4();

        for dn in [
            format!("CN={enclave},O={tenant}"),
            format!("O={tenant},CN={enclave}"),
            format!("O={tenant}, CN={enclave}"),
            format!("cn={enclave},o={tenant}"),
        ] {
            let h = hdr(&[
                ("ssl-client-verify", "SUCCESS".to_string()),
                ("ssl-client-subject-dn", dn.clone()),
            ]);
            let id = try_mtls(&h).unwrap_or_else(|| panic!("{dn} must authenticate"));
            assert_eq!(id.tenant_id, tenant, "tenant, from O, in {dn}");
            assert_eq!(agent_of(&id), enclave, "enclave, from CN, in {dn}");
            assert!(!id.is_admin, "a client certificate never confers admin");
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // The client certificate's serial - the one that matters
    // ═══════════════════════════════════════════════════════════════════════
    //
    // Two fixtures, generated with OpenSSL and checked against
    // `openssl x509 -noout -serial`, so the expectations below come from an
    // independent implementation rather than from this module's own reading.
    //
    //   A: serial 0x7F11…2233 - twenty octets, top bit already clear.
    //   B: serial 0x0011…8899 - DER drops the leading zero octet, so this one
    //      is NINETEEN octets and starts 0x11. OpenSSL prints it as
    //      `11223344556677889900112233445566778899`, without the 00.
    //
    // B is the reason `agent_certificates.serial` stores what a decoder reads
    // rather than the twenty bytes `build_and_sign` drew: one certificate in
    // 128 masks to a leading zero, and a service that recorded the draw would
    // look up a serial the certificate does not carry - for those, and only
    // those, revocation would silently never match.

    /// Serial 7F11…2233, twenty octets.
    const CERT_TOP_BIT_CLEAR: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIICDzCCAbegAwIBAgIUfxEiM0RVZneImaq7zN3u/wARIjMwCgYIKoZIzj0EAwIw\n\
XjEtMCsGA1UEAwwkOWYxYjBjN2EtMDAwMC03MDAwLTgwMDAtMDAwMDAwMDAwMDAx\n\
MS0wKwYDVQQKDCQzZTJkMWMwYi0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIw\n\
HhcNMjYwOTE5MTYzNjE4WhcNMzYwOTE2MTYzNjE4WjBeMS0wKwYDVQQDDCQ5ZjFi\n\
MGM3YS0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMDAwMDExLTArBgNVBAoMJDNlMmQx\n\
YzBiLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMjBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABEkplwq/WJurLAaL9j9Bc9DfefoUR3meVnaysm03lxGCC5mqs27m\n\
0KJOYxvUEhMSQMD3SrOSD+2Txge6VTk685CjUzBRMB0GA1UdDgQWBBRoiZC6vhWz\n\
p6qrU37IQUcef/1yoDAfBgNVHSMEGDAWgBRoiZC6vhWzp6qrU37IQUcef/1yoDAP\n\
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0YAMEMCH3j/xyWAOnrtwKOrvJNa\n\
KCpXuGnaV3LtwdFJU9FgNbMCIHo6U+7SvIPK98fJ7YKO6dU+asFgH9jsYcsFTgJY\n\
fSw3\n\
-----END CERTIFICATE-----\n\
";

    /// Serial 0011…8899 as requested; nineteen octets as encoded.
    const CERT_LEADING_ZERO: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIICETCCAbagAwIBAgITESIzRFVmd4iZABEiM0RVZneImTAKBggqhkjOPQQDAjBe\n\
MS0wKwYDVQQDDCQ5ZjFiMGM3YS0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMDAwMDEx\n\
LTArBgNVBAoMJDNlMmQxYzBiLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMjAe\n\
Fw0yNjA5MTkxNjM2MThaFw0zNjA5MTYxNjM2MThaMF4xLTArBgNVBAMMJDlmMWIw\n\
YzdhLTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMTEtMCsGA1UECgwkM2UyZDFj\n\
MGItMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAyMFkwEwYHKoZIzj0CAQYIKoZI\n\
zj0DAQcDQgAESSmXCr9Ym6ssBov2P0Fz0N95+hRHeZ5WdrKybTeXEYILmaqzbubQ\n\
ok5jG9QSExJAwPdKs5IP7ZPGB7pVOTrzkKNTMFEwHQYDVR0OBBYEFGiJkLq+FbOn\n\
qqtTfshBRx5//XKgMB8GA1UdIwQYMBaAFGiJkLq+FbOnqqtTfshBRx5//XKgMA8G\n\
A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAJ+rc4UdFIpv64NhYpnt\n\
gKGh6yNYoBzkEJ2E9vNExEBKAiEAqixjMquSeCqlk3IWTu/2xhUKAFN5039uTi6K\n\
WfCF5O4=\n\
-----END CERTIFICATE-----\n\
";

    /// Headers as the ingress sets them for a verified peer.
    fn mtls_headers(cert: &str) -> HeaderMap {
        hdr(&[
            ("ssl-client-verify", "SUCCESS".to_string()),
            ("ssl-client-cert", nginx_escape(cert)),
        ])
    }

    /// What `$ssl_client_escaped_cert` does to a PEM: percent-escape it so it
    /// survives as one header line.
    fn nginx_escape(pem: &str) -> String {
        pem.chars()
            .map(|c| match c {
                '\n' => "%0A".to_string(),
                ' ' => "%20".to_string(),
                '+' => "%2B".to_string(),
                '/' => "%2F".to_string(),
                '=' => "%3D".to_string(),
                other => other.to_string(),
            })
            .collect()
    }

    #[test]
    fn the_serial_is_read_out_of_the_forwarded_certificate() {
        let serial = client_certificate_serial(&mtls_headers(CERT_TOP_BIT_CLEAR))
            .expect("a verified, forwarded certificate yields a serial");
        assert_eq!(
            hex::encode_upper(&serial),
            "7F112233445566778899AABBCCDDEEFF00112233",
            "this is what `openssl x509 -noout -serial` prints for this fixture"
        );
        assert_eq!(serial.len(), 20);
    }

    /// The issuer is read out of the forwarded certificate (2026-10-06): a
    /// leaf built as the PKI builds one under a tenant's second CA - the same
    /// `occam_shared::x509` functions, signed through the KMS double - names
    /// that CA, and neither the first nor its own subject. That issuer is
    /// what the admission compares with the CA recorded for the serial.
    #[tokio::test]
    async fn the_issuer_is_read_out_of_the_forwarded_certificate() {
        use occam_shared::ca_rotation::{issuer_is, tenant_ca_subject_dn};
        use occam_shared::kms_client::{KmsClient as _, MockKmsClient};
        use occam_shared::types::KeyRef;
        use occam_shared::x509;
        use x509_cert::der::{Decode as _, EncodePem as _};

        let tenant = Uuid::from_u128(0x7e);
        let enclave = Uuid::from_u128(0xe1);
        let subject = format!("CN={enclave},O={tenant}");
        let kms = MockKmsClient::new();
        let leaf_key = kms
            .get_public_key(&KeyRef::from_name("leaf".to_owned()))
            .await
            .expect("a P-256 point");
        let now = chrono::Utc::now();
        let params = x509::CertParams {
            issuer: x509::parse_dn(&tenant_ca_subject_dn(tenant, 2)).expect("a name"),
            subject: x509::parse_dn(&subject).expect("a name"),
            subject_public_key: x509::spki_from_sec1(&leaf_key).expect("a key"),
            not_before: now,
            not_after: now + chrono::Duration::hours(4),
            profile: x509::Profile::AgentLeaf {
                san_dns: format!("{enclave}.{tenant}"),
            },
            issuer_key_id: Some(vec![0x22; 20]),
        };
        let tbs = x509::build_tbs(&params, &[0x5a; 20]).expect("a TBS");
        let signature = kms
            .sign(&KeyRef::pki_ca_at(tenant, "eu-west-gra", 2), &tbs)
            .await
            .expect("signed");
        let der = x509::assemble(&tbs, &signature).expect("a certificate");
        let pem = x509_cert::Certificate::from_der(&der)
            .expect("parses")
            .to_pem(x509_cert::der::pem::LineEnding::LF)
            .expect("PEM");

        let presented =
            client_certificate(&mtls_headers(&pem)).expect("a verified, forwarded certificate");
        assert!(issuer_is(&presented.issuer, &tenant_ca_subject_dn(tenant, 2)));
        assert!(
            !issuer_is(&presented.issuer, &tenant_ca_subject_dn(tenant, 1)),
            "a leaf of the second CA read as the first's"
        );
        assert!(!issuer_is(&presented.issuer, &subject), "the subject read as the issuer");
        assert_eq!(presented.serial.first(), Some(&0x5a));
    }

    /// The one-in-128 case, pinned.
    ///
    /// A serial whose leading octet is zero is nineteen octets once DER has
    /// encoded it minimally. Recording twenty bytes here and looking up
    /// nineteen - or the reverse - is a revocation that never matches, for
    /// 0.8% of certificates, discoverable only by revoking one and watching
    /// nothing happen.
    #[test]
    fn a_leading_zero_octet_is_not_part_of_the_serial() {
        let serial = client_certificate_serial(&mtls_headers(CERT_LEADING_ZERO))
            .expect("the fixture parses");
        assert_eq!(
            hex::encode_upper(&serial),
            "11223344556677889900112233445566778899",
            "DER encodes the INTEGER minimally and OpenSSL prints it that way"
        );
        assert_eq!(serial.len(), 19, "nineteen octets, not twenty");
    }

    /// A PEM that was not escaped still works, so a proxy that forwards it
    /// verbatim is not silently refused.
    #[test]
    fn percent_decode_passes_through_a_value_with_no_escapes() {
        // Exercised on `percent_decode` and not through a HeaderMap, because
        // a PEM that still has its newlines cannot be a header value: HTTP
        // forbids CR and LF there, and `HeaderValue::from_str` refuses it.
        // This test used to build that header and died on
        // `InvalidHeaderValue` - it was asserting a case the transport makes
        // impossible.
        //
        // What is left is the real property: input with no `%` comes back
        // byte for byte, so the decoder never mangles what it does not need
        // to touch.
        let decoded = percent_decode(CERT_TOP_BIT_CLEAR).expect("no escapes to get wrong");
        assert_eq!(decoded, CERT_TOP_BIT_CLEAR.as_bytes());
    }

    /// An unescaped PEM cannot reach this code, and that is the transport's
    /// doing rather than ours.
    ///
    /// Recorded as a test so the claim is checked rather than asserted in a
    /// comment - the comment above `percent_decode` said the opposite for a
    /// while, and a comment is how that survived.
    #[test]
    fn a_pem_with_newlines_is_not_a_legal_header_value() {
        assert!(
            HeaderValue::from_str(CERT_TOP_BIT_CLEAR).is_err(),
            "if this ever succeeds, http has changed and the escaping \
             assumption above it needs re-reading"
        );
    }

    /// SECURITY: nginx forwards the certificate it *read*, validated or not.
    ///
    /// The same trap as the subject DN, on a second header. Reading the
    /// certificate without checking the verdict would let anybody present a
    /// self-signed certificate and choose which `agent_certificates` row this
    /// lookup finds.
    #[test]
    fn a_certificate_is_ignored_unless_the_proxy_says_success() {
        for verify in ["FAILED:self signed certificate", "NONE", "", "success-ish"] {
            let h = hdr(&[
                ("ssl-client-verify", verify.to_string()),
                ("ssl-client-cert", nginx_escape(CERT_TOP_BIT_CLEAR)),
            ]);
            assert!(
                client_certificate_serial(&h).is_none(),
                "ssl-client-verify: {verify:?} must yield no serial"
            );
        }
    }

    /// No verdict header at all, only a dotted CN header. There is no
    /// certificate to read, so there is no serial, and the caller refuses. Explicit, because "this deployment cannot check"
    /// must not be served as "not revoked".
    #[test]
    fn no_verify_header_means_no_serial() {
        let h = hdr(&[(
            "x-client-cert-cn",
            format!("{}.{}", Uuid::nil(), Uuid::nil()),
        )]);
        assert!(client_certificate_serial(&h).is_none());
    }

    /// SUCCESS with no certificate forwarded: the Ingress is not passing it
    /// upstream. Refused, and the log line in `authenticate` says which
    /// annotation is missing.
    #[test]
    fn a_verified_peer_whose_certificate_was_not_forwarded_has_no_serial() {
        let h = hdr(&[("ssl-client-verify", "SUCCESS".to_string())]);
        assert!(client_certificate_serial(&h).is_none());
    }

    #[test]
    fn a_certificate_that_does_not_parse_yields_no_serial() {
        for body in [
            "not a certificate at all",
            "-----BEGIN CERTIFICATE-----%0Anot-base64%0A-----END CERTIFICATE-----%0A",
            "",
        ] {
            let h = hdr(&[
                ("ssl-client-verify", "SUCCESS".to_string()),
                ("ssl-client-cert", body.to_string()),
            ]);
            assert!(
                client_certificate_serial(&h).is_none(),
                "{body:?} must not authenticate"
            );
        }
    }

    #[test]
    fn percent_decoding_round_trips_and_refuses_damage() {
        assert_eq!(percent_decode("abc"), Some(b"abc".to_vec()));
        assert_eq!(percent_decode("a%20b"), Some(b"a b".to_vec()));
        assert_eq!(percent_decode("%0A"), Some(b"\n".to_vec()));
        assert_eq!(percent_decode("%0a"), Some(b"\n".to_vec()));
        assert_eq!(percent_decode(""), Some(Vec::new()));
        // Truncated and non-hex escapes are a refusal, not a best effort.
        assert_eq!(percent_decode("%0"), None);
        assert_eq!(percent_decode("%"), None);
        assert_eq!(percent_decode("%zz"), None);
        assert_eq!(percent_decode("ok%2"), None);
    }

    /// nginx sends `ssl-client-subject-dn` for the certificate it *read*,
    /// even when validation failed - `ssl-client-verify` is the only thing
    /// that says the chain checked out. Accepting the DN without it would
    /// authenticate any certificate a client cares to present, including a
    /// self-signed one naming somebody else's enclave.
    #[test]
    fn a_subject_dn_is_refused_unless_the_proxy_says_success() {
        let dn = format!("CN={},O={}", Uuid::new_v4(), Uuid::new_v4());

        for verify in ["NONE", "FAILED:self signed certificate", "", "success-ish"] {
            let h = hdr(&[
                ("ssl-client-verify", verify.to_string()),
                ("ssl-client-subject-dn", dn.clone()),
            ]);
            assert!(
                try_mtls(&h).is_none(),
                "ssl-client-verify: {verify:?} must not authenticate"
            );
        }

        // And with no verify header at all.
        let h = hdr(&[("ssl-client-subject-dn", dn)]);
        assert!(try_mtls(&h).is_none(), "a DN alone must not authenticate");
    }

    /// Anything that is not one of our certificates is refused, even from a
    /// certificate the proxy validated against the same CA.
    #[test]
    fn a_subject_dn_that_is_not_ours_is_refused() {
        for dn in [
            "CN=kubernetes-admin,O=system:masters",
            "CN=not-a-uuid,O=00000000-0000-0000-0000-000000000001",
            "O=00000000-0000-0000-0000-000000000001",
            "CN=00000000-0000-0000-0000-000000000001",
            "",
            "garbage",
        ] {
            let h = hdr(&[
                ("ssl-client-verify", "SUCCESS".to_string()),
                ("ssl-client-subject-dn", dn.to_string()),
            ]);
            assert!(try_mtls(&h).is_none(), "{dn:?} must not authenticate");
        }
    }

    /// `NONE` is not a failed attempt, it is no attempt.
    ///
    /// The ingress annotation has to be `optional`, because nginx applies
    /// `ssl_verify_client` to the whole server block - `on` answered
    /// "400 No required SSL certificate was sent" for the dashboard and for
    /// the agent's own package download, from an Ingress naming neither
    /// (measured 2026-09-15). With `optional`, every request on the host
    /// carries `ssl-client-verify: NONE` unless a certificate was sent, so
    /// treating that as a client-certificate assertion would 401 the entire
    /// dashboard.
    #[test]
    fn no_certificate_offered_is_not_an_mtls_attempt() {
        let h = hdr(&[("ssl-client-verify", "NONE".to_string())]);
        assert!(
            !asserts_client_certificate(&h),
            "a browser that sent no certificate must fall through to JWT"
        );
        assert!(try_mtls(&h).is_none());

        // A presented certificate that failed to validate is a different
        // thing, and stays behind the gate so it is refused rather than
        // downgraded to another scheme.
        let failed = hdr(&[(
            "ssl-client-verify",
            "FAILED:unable to get local issuer certificate".to_string(),
        )]);
        assert!(
            asserts_client_certificate(&failed),
            "a rejected certificate must not fall through to JWT"
        );
        assert!(try_mtls(&failed).is_none());

        // And SUCCESS is still an assertion, obviously.
        assert!(asserts_client_certificate(&hdr(&[(
            "ssl-client-verify",
            "SUCCESS".to_string()
        )])));
    }

    /// A verified certificate must not be overridden by a client header.
    ///
    /// nginx sets `ssl-client-verify` and `ssl-client-subject-dn` itself and a
    /// client cannot forge them. It does not set `x-client-cert-cn`, which
    /// therefore arrives as written by whoever sent the request. An agent
    /// holding a valid certificate for its own tenant must not be able to add
    /// that header and be authenticated into another one.
    #[test]
    fn a_client_supplied_header_cannot_override_the_verified_certificate() {
        let real_enclave = Uuid::new_v4();
        let real_tenant = Uuid::new_v4();
        let other_tenant = Uuid::new_v4();

        let h = hdr(&[
            ("ssl-client-verify", "SUCCESS".to_string()),
            (
                "ssl-client-subject-dn",
                format!("CN={real_enclave},O={real_tenant}"),
            ),
            ("x-client-cert-cn", format!("{real_enclave}.{other_tenant}")),
        ]);

        let id = try_mtls(&h).expect("the verified certificate authenticates");
        assert_eq!(
            id.tenant_id, real_tenant,
            "the tenant must come from the certificate the proxy verified"
        );
        assert_ne!(id.tenant_id, other_tenant, "not from a client header");
    }

    /// And a failed verification is not rescued by the client header either.
    #[test]
    fn a_client_header_does_not_rescue_a_failed_verification() {
        let h = hdr(&[
            (
                "ssl-client-verify",
                "FAILED:unable to get issuer".to_string(),
            ),
            (
                "x-client-cert-cn",
                format!("{}.{}", Uuid::new_v4(), Uuid::new_v4()),
            ),
        ]);
        assert!(
            try_mtls(&h).is_none(),
            "once the proxy has spoken, only the proxy is heard"
        );
    }

    /// FABLE-LOT8: the dotted CN header alone authenticates nothing (Fable
    /// audit of 2026-11-01). Behind a proxy that sets no `ssl-client-verify`
    /// it is the client's own header, and it was believed as
    /// `<enclave>.<tenant>`. It still puts the request behind the
    /// trusted-proxy gate, so it is refused there (401 from a trusted proxy,
    /// 503 from any other peer), never handed to another scheme.
    #[test]
    fn the_dotted_cn_header_alone_authenticates_nothing() {
        let enclave = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        let dotted = format!("{enclave}.{tenant}");
        let h = hdr(&[("x-client-cert-cn", dotted.clone())]);
        assert!(try_mtls(&h).is_none(), "a client-written dotted CN is no identity");
        assert!(asserts_client_certificate(&h), "refused behind the gate, never downgraded");
        // Nor beside a subject DN the proxy never vouched for.
        let with_dn = hdr(&[
            ("x-client-cert-cn", dotted.clone()),
            ("ssl-client-subject-dn", format!("CN={enclave},O={tenant}")),
        ]);
        assert!(try_mtls(&with_dn).is_none(), "no verdict, no identity");
        // Nor beside `ssl-client-verify: NONE` (no certificate offered).
        let none = hdr(&[("ssl-client-verify", "NONE".to_string()), ("x-client-cert-cn", dotted)]);
        assert!(try_mtls(&none).is_none());
        assert!(asserts_client_certificate(&none), "a dotted CN beside NONE is still gated");
        // The one shape that authenticates, for contrast.
        let verified = hdr(&[
            ("ssl-client-verify", "SUCCESS".to_string()),
            ("ssl-client-subject-dn", format!("CN={enclave},O={tenant}")),
        ]);
        let id = try_mtls(&verified).expect("a verified certificate authenticates");
        assert_eq!((id.tenant_id, agent_of(&id)), (tenant, enclave));
    }

    /// A request carrying none of these headers is not attempting mTLS, and
    /// must fall through to the other schemes rather than be refused.
    #[test]
    fn a_request_without_client_certificate_headers_is_not_gated() {
        assert!(!asserts_client_certificate(&HeaderMap::new()));
        assert!(!asserts_client_certificate(&hdr(&[(
            "authorization",
            "Bearer x".to_string()
        )])));

        for present in [
            "x-client-cert-cn",
            "ssl-client-verify",
            "ssl-client-subject-dn",
        ] {
            assert!(
                asserts_client_certificate(&hdr(&[(present, "whatever".to_string())])),
                "{present} must put the request behind the trusted-proxy gate"
            );
        }
    }
}

#[cfg(test)]
mod actor_id_tests {
    use super::*;

    fn identity(actor: ActorKind) -> AuthIdentity {
        AuthIdentity {
            tenant_id: Uuid::new_v4(),
            actor,
            is_admin: true,
        }
    }

    /// A human is named by the token's subject, never by a constant.
    ///
    /// The revocation handlers audited `"dashboard"` for every caller, so two
    /// administrators - or an administrator and the automation client -
    /// were one actor in the trail.
    #[test]
    fn a_human_is_audited_by_subject() {
        let who = identity(ActorKind::Human {
            subject: "f3b1c2d4-occam-automation".to_string(),
            client: true,
        });
        let tenant = Uuid::new_v4();
        assert_eq!(audit_actor_id(Some(&who), tenant), "f3b1c2d4-occam-automation");
        assert_ne!(audit_actor_id(Some(&who), tenant), "dashboard");
    }

    /// An agent is named by its enclave id.
    #[test]
    fn an_agent_is_audited_by_enclave_id() {
        let enclave = Uuid::new_v4();
        let who = identity(ActorKind::Agent { enclave_id: enclave });
        assert_eq!(
            audit_actor_id(Some(&who), Uuid::new_v4()),
            enclave.to_string()
        );
    }

    /// The audit actor TYPE is the caller's kind, read from the identity:
    /// until 2026-10-05 every handler wrote `admin`, so a tenant user's and a
    /// tenant client's actions read as an administrator's (audit 2026-10-03).
    #[test]
    fn the_actor_type_is_the_callers_kind() {
        let person = |is_admin, client| AuthIdentity {
            tenant_id: Uuid::new_v4(),
            actor: ActorKind::Human {
                subject: "s".to_owned(),
                client,
            },
            is_admin,
        };
        assert_eq!(person(true, false).audit_actor_type(), ActorType::Admin);
        assert_eq!(person(false, false).audit_actor_type(), ActorType::User);
        assert_eq!(person(false, true).audit_actor_type(), ActorType::Client);
        // The administrator role wins over the token's shape.
        assert_eq!(person(true, true).audit_actor_type(), ActorType::Admin);
        let agent = identity(ActorKind::Agent { enclave_id: Uuid::new_v4() });
        assert_eq!(agent.audit_actor_type(), ActorType::Agent);
        assert_eq!(audit_actor_type(None), ActorType::User);

        let tenant = Uuid::new_v4();
        let who = person(false, true);
        assert_eq!(
            audit_actor(Some(&who), tenant),
            AuditActor { kind: ActorType::Client, id: "s".to_owned() }
        );
        assert_eq!(audit_actor(None, tenant).id, tenant.to_string());
    }

    /// A Keycloak service-account token is a client's; a person's is not.
    #[test]
    fn a_service_account_token_is_a_client() {
        use serde_json::json;
        assert!(is_client_token(&json!({"sub": "u", "client_id": "occam-automation"})));
        assert!(is_client_token(&json!({"sub": "u", "clientId": "occam-automation"})));
        assert!(is_client_token(
            &json!({"sub": "u", "preferred_username": "service-account-occam-automation"})
        ));
        assert!(!is_client_token(
            &json!({"sub": "u", "preferred_username": "alice", "azp": "occam-dashboard"})
        ));
        assert!(!is_client_token(&json!({"sub": "u", "client_id": 7})), "not a string");
    }

    /// No identity names the tenant rather than inventing a label.
    #[test]
    fn no_identity_is_audited_as_the_tenant() {
        let tenant = Uuid::new_v4();
        assert_eq!(audit_actor_id(None, tenant), tenant.to_string());
    }
}

#[cfg(test)]
mod bearer_refusal_tests {
    use super::{key_availability, refusal_response, BearerRefusal, KeyAvailability};
    use axum::http::StatusCode;
    use jsonwebtoken::jwk::JwkSet;

    /// A JWKS holding one RSA key under `kid`. The modulus is not a real
    /// key's: `key_availability` looks the kid up and never uses the key.
    fn set_with(kid: &str) -> JwkSet {
        serde_json::from_value(serde_json::json!({
            "keys": [{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                      "n": "sXch", "e": "AQAB"}]
        }))
        .expect("a well-formed JWKS")
    }

    /// The outage the change is about: nothing cached, and the fetch failed.
    #[test]
    fn no_set_at_all_is_unobtainable_not_absent() {
        assert_eq!(
            key_availability(None, "k1", true),
            KeyAvailability::Unobtainable
        );
        // `None` cannot arise without a failed fetch, but it must not be read
        // as "the key does not exist" whichever way the flag says.
        assert_eq!(
            key_availability(None, "k1", false),
            KeyAvailability::Unobtainable
        );
    }

    /// A token checked against available keys stays the token's problem.
    #[test]
    fn a_kid_missing_from_a_current_set_is_absent() {
        let set = set_with("k1");
        assert_eq!(
            key_availability(Some(&set), "k2", false),
            KeyAvailability::Absent
        );
    }

    #[test]
    fn a_kid_in_the_set_is_present_even_when_the_refresh_failed() {
        let set = set_with("k1");
        assert_eq!(
            key_availability(Some(&set), "k1", false),
            KeyAvailability::Present
        );
        // A stale set still verifies the keys it holds: an outage must not
        // refuse a token that the keys at hand can check.
        assert_eq!(
            key_availability(Some(&set), "k1", true),
            KeyAvailability::Present
        );
    }

    /// A kid the held set lacks, when the refresh that would have learnt of a
    /// rotated key has just failed: the gateway cannot tell a forged kid from
    /// a new one, so it says so rather than calling the token invalid.
    #[test]
    fn a_kid_missing_from_a_set_that_could_not_be_refreshed_is_unobtainable() {
        let set = set_with("k1");
        assert_eq!(
            key_availability(Some(&set), "k2", true),
            KeyAvailability::Unobtainable
        );
    }

    /// An invalid token is 401; keys that could not be obtained are 503,
    /// with a `Retry-After`.
    #[test]
    fn an_invalid_token_is_401_and_unobtainable_keys_are_503() {
        let invalid = refusal_response(BearerRefusal::Invalid);
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        assert!(invalid
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .is_none());

        let unavailable = refusal_response(BearerRefusal::KeysUnavailable);
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unavailable
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("10")
        );
    }
}

/// S-JWKSTOKEN (2026-11-10): Keycloak's JWKS is fetched without the
/// inter-service token, by a client of its own.
#[cfg(test)]
mod jwks_token_tests {
    use super::{fetch_keycloak_jwks, keycloak_jwks_client};
    use std::sync::{Arc, Mutex};

    /// The request the production client sends for the JWKS, as a local
    /// listener records it: the set parses, and no `Authorization` header
    /// (nor any other credential) was sent.
    #[tokio::test]
    async fn the_jwks_request_carries_no_authorization_header() {
        let seen: Arc<Mutex<Vec<axum::http::HeaderMap>>> = Arc::default();
        let record = Arc::clone(&seen);
        let app = axum::Router::new().route(
            "/certs",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let record = Arc::clone(&record);
                async move {
                    record.lock().expect("the record").push(headers);
                    ([(axum::http::header::CONTENT_TYPE, "application/json")], r#"{"keys":[]}"#)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
        let addr = listener.local_addr().expect("its address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let set = fetch_keycloak_jwks(&keycloak_jwks_client(), &format!("http://{addr}/certs")).await;
        assert!(set.is_some_and(|s| s.keys.is_empty()), "the set fetched and parsed");
        let seen = std::mem::take(&mut *seen.lock().expect("the record"));
        assert_eq!(seen.len(), 1, "one request");
        for name in [
            axum::http::header::AUTHORIZATION,
            axum::http::header::COOKIE,
            axum::http::header::PROXY_AUTHORIZATION,
        ] {
            assert!(seen[0].get(&name).is_none(), "the JWKS request sent {name}");
        }
    }

    /// The body of the item that starts at `head` in `source`.
    fn item<'a>(source: &'a str, head: &str) -> &'a str {
        let at = &source[source.find(head).unwrap_or_else(|| panic!("{head} not found"))..];
        &at[..at.find("\n}\n").expect("its end")]
    }

    /// The JWKS goes through `keycloak_http`, which `main` builds with
    /// `keycloak_jwks_client`, a client that carries no credential; the
    /// internal client is built once, for the five services.
    #[test]
    fn the_jwks_is_fetched_with_keycloaks_own_client() {
        let auth = include_str!("auth.rs").replace("\r\n", "\n");
        let body = item(&auth, "async fn keycloak_jwks(");
        assert!(body.contains("fetch_keycloak_jwks(&state.keycloak_http, &state.keycloak_jwks_url)"));
        assert!(!body.contains("http_client"), "the internal client reaches Keycloak again");
        let fetch = item(&auth, "async fn fetch_keycloak_jwks(");
        for credential in ["bearer_auth", "basic_auth", "AUTHORIZATION", "default_headers"] {
            assert!(!fetch.contains(credential), "the JWKS fetch sends {credential}");
        }
        let client = item(&auth, "pub fn keycloak_jwks_client(");
        assert!(!client.contains("default_headers") && !client.contains("internal_token"));
        assert!(!client.contains("build_internal_http_client"));
        let main = include_str!("../main.rs").replace("\r\n", "\n");
        assert!(main.contains("let keycloak_http = crate::middleware::auth::keycloak_jwks_client();"));
        assert!(main.contains("        keycloak_http,\n"), "the state takes it");
        assert_eq!(main.matches("build_internal_http_client(").count(), 1, "the internal client is built once");
    }
}

#[cfg(test)]
mod jwks_cache_tests {
    use super::{jwks_step, JwksStep, JWKS_REFETCH_MIN, JWKS_TTL};
    use std::time::Duration;

    /// A known kid is served from the cache; an unknown one fetches, but not
    /// more often than the minimum interval; an old set is refetched.
    #[test]
    fn the_jwks_is_fetched_only_when_it_has_to_be() {
        assert_eq!(jwks_step(None, false), JwksStep::Fetch);
        assert_eq!(jwks_step(Some(Duration::from_secs(1)), true), JwksStep::Cached);
        assert_eq!(jwks_step(Some(Duration::from_secs(60)), true), JwksStep::Cached);
        assert_eq!(jwks_step(Some(Duration::from_secs(60)), false), JwksStep::Fetch);
        assert_eq!(jwks_step(Some(Duration::from_secs(1)), false), JwksStep::Cached);
        assert_eq!(jwks_step(Some(JWKS_REFETCH_MIN), false), JwksStep::Fetch);
        assert_eq!(jwks_step(Some(JWKS_TTL), true), JwksStep::Fetch);
    }
}

/// A Keycloak for the tests (2026-10-28, audit L-1): an RSA key made for
/// them only and its JWKS (`testdata/`), served on a loopback port, so that a
/// test reaching a handler through the authentication layer holds an RS256
/// bearer as a person or a machine client does. It replaced the OKMS-signed
/// ES256 bearer those tests minted, a branch production never used.
#[cfg(test)]
pub mod test_keycloak {
    use uuid::Uuid;

    /// The `kid` of the test key, in the JWKS and in every token.
    pub const KID: &str = "occam-test-keycloak";
    /// The issuer `serve` configures and `token` writes.
    pub const ISSUER: &str = "https://keycloak.test.invalid/realms/occam";
    /// The audience `serve` admits and `token` writes.
    pub const AUDIENCE: &str = "occam-api";
    const KEY_PEM: &str = include_str!("testdata/keycloak-test-rsa.pem");
    const JWKS: &str = include_str!("testdata/keycloak-test-jwks.json");

    /// Serve the JWKS on 127.0.0.1 and point `state` at it. Every test serves
    /// the same set under the same `kid`, so the process-wide JWKS cache
    /// holds it whichever test fetched first.
    pub async fn serve(state: &mut crate::AppState) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let addr = listener.local_addr().expect("its address");
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(|| async { ([(axum::http::header::CONTENT_TYPE, "application/json")], JWKS) }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        state.keycloak_jwks_url = format!("http://{addr}/jwks");
        state.keycloak_issuer = ISSUER.to_owned();
        state.keycloak_audiences = vec![AUDIENCE.to_owned()];
    }

    /// A bearer of `tenant` for `sub`, living `lifetime_secs` from now.
    pub fn token(tenant: Uuid, sub: &str, lifetime_secs: i64) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(KID.to_owned());
        let claims = serde_json::json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": sub,
            "exp": chrono::Utc::now().timestamp() + lifetime_secs,
            "tenant_id": tenant.to_string(),
        });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(KEY_PEM.as_bytes()).expect("the test key reads");
        jsonwebtoken::encode(&header, &claims, &key).expect("the test key signs")
    }
}

/// The proxy's client-certificate headers are believed on the agent routes
/// only (audit of 2026-10-28, P-4), and the ES256 bearer is refused (L-1),
/// each held through `crate::build_router` itself.
#[cfg(test)]
mod proxy_header_scope_tests {
    use super::{strip_client_certificate_headers, CLIENT_CERTIFICATE_HEADERS};
    use axum::body::Body;
    use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
    use tower::ServiceExt;
    use uuid::Uuid;

    /// A PATCH (no route declares one) to `path` with `headers`, through the
    /// whole router: 401 or 503 from the authentication layer; on an agent
    /// route 405 once a request has passed it; on `/api/v1` the tenant
    /// context's own 503 next (`without_database`), its message not the
    /// authentication's. Its status and its body's `message`.
    async fn patch(state: crate::AppState, path: &str, headers: &[(&'static str, String)]) -> (StatusCode, String) {
        let mut request = Request::builder().method(Method::PATCH).uri(path);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut request = request.body(Body::empty()).expect("request builds");
        // An address of its own, so that no other test shares its rate-limit
        // bucket; outside OCCAM_TRUSTED_PROXIES, which no test sets.
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 206], 40_006))));
        let response = crate::build_router(state).oneshot(request).await.expect("the router answers");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16).await.expect("a body");
        let message = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_owned))
            .unwrap_or_default();
        (status, message)
    }

    /// What a verifying ingress sets for an agent's certificate, here
    /// written by the client itself.
    fn forged_agent_headers() -> Vec<(&'static str, String)> {
        vec![
            ("ssl-client-verify", "SUCCESS".to_owned()),
            ("ssl-client-subject-dn", format!("O={},CN={}", Uuid::from_u128(7), Uuid::from_u128(8))),
            ("ssl-client-issuer-dn", "CN=occam-test-ca".to_owned()),
            ("ssl-client-cert", "-----BEGIN%20CERTIFICATE-----".to_owned()),
            ("x-client-cert-cn", format!("{}.{}", Uuid::from_u128(8), Uuid::from_u128(7))),
        ]
    }

    #[test]
    fn every_client_certificate_header_is_stripped() {
        let mut headers = HeaderMap::new();
        for name in CLIENT_CERTIFICATE_HEADERS {
            headers.insert(name, HeaderValue::from_static("x"));
        }
        headers.insert("authorization", HeaderValue::from_static("Bearer t"));
        strip_client_certificate_headers(&mut headers);
        assert_eq!(headers.len(), 1, "{headers:?}");
        assert!(headers.contains_key("authorization"));
        assert_eq!(
            CLIENT_CERTIFICATE_HEADERS,
            ["ssl-client-verify", "ssl-client-subject-dn", "ssl-client-issuer-dn", "ssl-client-cert", "x-client-cert-cn"]
        );
    }

    /// The agent side: the same headers on an agent route reach the gate,
    /// which refuses them from a peer outside `OCCAM_TRUSTED_PROXIES` (none
    /// here) with its 503. The public side: on `/api/v1` they are removed
    /// unread, so the request is a bearer request like any other, 401
    /// without one, admitted with one (and then answered by the tenant
    /// context, which reads a database there is none of).
    #[tokio::test]
    async fn the_proxy_headers_count_on_the_agent_routes_only() {
        let without_database = crate::rest::collateral_endpoints::tests::without_database;
        let forged = forged_agent_headers();
        assert_eq!(
            patch(without_database(), "/v1/heartbeat", &forged).await,
            (StatusCode::SERVICE_UNAVAILABLE, "Authentication temporarily unavailable".to_owned()),
            "an agent route no longer reads the proxy's headers"
        );
        assert_eq!(
            patch(without_database(), "/api/v1/enclaves", &forged).await.0,
            StatusCode::UNAUTHORIZED,
            "a route of /api/v1 read the proxy's headers"
        );
        let mut state = without_database();
        super::test_keycloak::serve(&mut state).await;
        let mut with_bearer = forged.clone();
        with_bearer.push((
            "authorization",
            format!("Bearer {}", super::test_keycloak::token(Uuid::from_u128(7), "p4-test", 600)),
        ));
        assert_eq!(
            patch(state, "/api/v1/enclaves", &with_bearer).await,
            (StatusCode::SERVICE_UNAVAILABLE, "Service temporarily unavailable".to_owned()),
            "a valid bearer beside stray proxy headers did not pass the authentication"
        );
    }

    /// L-1: an ES256 bearer, the shape of the OKMS machine token, is refused
    /// like any other algorithm but RS256, and a Keycloak bearer of the same
    /// claims is admitted on `/api/v1` (its tenant context then reads a
    /// database there is none of: 503). Since the Fable audit of 2026-11-01
    /// an agent route refuses even a valid bearer, saying where it goes.
    #[tokio::test]
    async fn an_es256_bearer_is_refused() {
        let mut state = crate::rest::collateral_endpoints::tests::without_database();
        super::test_keycloak::serve(&mut state).await;
        let header = occam_shared::crypto::base64url_encode(br#"{"alg":"ES256","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "iss": state.issuer,
            "aud": super::test_keycloak::AUDIENCE,
            "exp": chrono::Utc::now().timestamp() + 600,
            "tenant_id": Uuid::from_u128(5).to_string(),
            "sub": "l1-test",
        });
        let payload = occam_shared::crypto::base64url_encode(claims.to_string().as_bytes());
        let es256 = format!("{header}.{payload}.{}", occam_shared::crypto::base64url_encode(&[1_u8; 64]));
        assert_eq!(
            patch(state.clone(), "/v1/heartbeat", &[("authorization", format!("Bearer {es256}"))]).await.0,
            StatusCode::UNAUTHORIZED
        );
        let rs256 = super::test_keycloak::token(Uuid::from_u128(5), "l1-test", 600);
        assert_eq!(
            patch(state.clone(), "/api/v1/enclaves", &[("authorization", format!("Bearer {rs256}"))]).await,
            (StatusCode::SERVICE_UNAVAILABLE, "Service temporarily unavailable".to_owned()),
            "a valid RS256 bearer was not admitted on /api/v1"
        );
        assert_eq!(
            patch(state, "/v1/heartbeat", &[("authorization", format!("Bearer {rs256}"))]).await,
            (StatusCode::UNAUTHORIZED, super::BEARER_ON_AGENT_ROUTE.to_owned()),
        );
    }

    /// Fable audit of 2026-11-01: every agent route refuses a valid bearer
    /// token (a tenant's or an administrator's), so none is reached without
    /// an agent's certificate; the release among them was reached by a
    /// tenant's token, past the tenant-status gate of `/api/v1`.
    #[tokio::test]
    async fn an_agent_route_refuses_a_valid_bearer() {
        let mut state = crate::rest::collateral_endpoints::tests::without_database();
        super::test_keycloak::serve(&mut state).await;
        let token = super::test_keycloak::token(Uuid::from_u128(9), "agent-route-test", 600);
        for path in [
            "/v1/secrets/my-secret/release",
            "/v1/heartbeat",
            "/v1/attest",
            "/v1/events/revocations",
            "/v1/policy-set",
            "/v1/k8s/pod-secret-requests",
            "/v1/enroll/renew",
        ] {
            assert_eq!(
                patch(state.clone(), path, &[("authorization", format!("Bearer {token}"))]).await,
                (StatusCode::UNAUTHORIZED, super::BEARER_ON_AGENT_ROUTE.to_owned()),
                "{path}"
            );
        }
    }
}
