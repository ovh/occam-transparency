//! # oCCAM API Gateway
//!
//! Single entry point for REST (humans / Relying Parties) and gRPC (agents).
//! All traffic passes through rate-limiting, authentication, and tenant
//! context extraction before reaching route handlers.
//!
//! **Middleware order:**
//! 1. Rate limiting
//! 2. Auth (mTLS for agents, JWT Bearer for humans)
//! 3. `TenantCtx` injection
//! 4. `WHERE tenant_id = $n` written by hand in every query - not RLS,
//!    which the schema neutralises with `ALTER ROLE occam BYPASSRLS`
#![deny(clippy::all, clippy::pedantic)]
// Lint policy, matching occam-shared:
//
// `nursery` is warn, not deny. Clippy's own documentation calls the group
// lints "still under development" and its contents change between releases,
// so denying it turns every clippy upgrade into a build break unrelated to
// this crate.
//
// `doc_markdown` wants backticks around every identifier in prose. The doc
// comments here are prose dense with protocol names (HMAC-SHA256, SEV-SNP,
// MRENCLAVE, OKMS); it accounted for the majority of clippy's output in
// occam-shared and no reader benefits from the churn.
#![warn(clippy::nursery)]
#![allow(clippy::doc_markdown)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]
// Axum handlers require by-value extractors and must be async even when
// no .await is needed in the body; suppress false positives.
#![allow(clippy::unused_async)]
#![allow(clippy::needless_pass_by_value)]
// Axum SSE types are generic over the stream; the type is inferred.
#![allow(clippy::future_not_send)]
#![allow(dead_code)]

mod attestation_retention;
mod jwks;
mod jwt;
mod keycloak_onboard;
mod keycloak_purge;
mod middleware;
mod rest;
mod result_signer;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::broadcast;
use tracing::info;

use occam_shared::audit_client::AuditClient;
use occam_shared::kms_client::OvhKmsClient;
use occam_shared::RevocationReason;
use crate::middleware::rate_limit::LimitClass;

/// Shared application state available to every handler via Axum's `State`.
#[derive(Clone)]
pub struct AppState {
    /// PostgreSQL connection pool.
    pub db: sqlx::PgPool,
    /// KMS client for JWT signing and other crypto operations.
    pub kms: Arc<dyn occam_shared::kms_client::KmsClient>,
    /// Region identifier (e.g. `"eu-west-1"`).
    ///
    /// La region de CE service. Elle nomme les cles regionales, et **jamais**
    /// celles d'un tenant : voir [`AppState::tenant_regions`].
    pub region: String,
    /// La region d'origine de chaque tenant, mise en cache.
    ///
    /// Les cles d'un tenant portent la region du TENANT et non celle du
    /// service : deux services de regions differentes qui traitent le meme
    /// tenant doivent calculer le meme nom, sinon l'un scelle ce que l'autre
    /// ne peut pas ouvrir. C'est aussi ce qui a permis d'ajouter une region a
    /// ces noms sans casser la propriete qui les en avait prives.
    pub tenant_regions: Arc<occam_shared::tenant_region::TenantRegions>,
    /// Issuer URL for JWT `iss` claim.
    pub issuer: String,
    /// The revocation streams open on this replica, counted against their
    /// bounds (audit of 2026-10-28, M-5): see `rest::revocations::StreamSlots`.
    ///
    /// It replaced `jwt_key_ref`, the key `middleware::auth` verified an ES256
    /// "machine" bearer with until the same day (L-1). That key,
    /// `REGION_<r>_JWT_SIGN`, still signs Attestation Results in `okms` mode,
    /// through [`AppState::result_signer`].
    pub revocation_streams: Arc<rest::revocations::StreamSlots>,
    /// The key that signs Attestation Results: OKMS, or one only this TEE
    /// holds. See [`result_signer`].
    pub result_signer: Arc<result_signer::ResultSigner>,
    /// Broadcast channel for SSE revocation events.
    pub revocation_tx: broadcast::Sender<RevocationEvent>,
    /// Keycloak JWKS URI for RS256 token verification.
    pub keycloak_jwks_url: String,
    /// Keycloak issuer URL (for `iss` claim validation).
    pub keycloak_issuer: String,
    /// Allowed audience(s) for Keycloak-issued JWTs (`aud` claim).
    pub keycloak_audiences: Vec<String>,
    /// Audit client: every audited action stores its entry first (`require`)
    /// and does not happen without it (2026-09-28).
    pub audit_client: AuditClient,
    /// Generic HTTP client for in-cluster service calls. It carries the
    /// Control-Plane bearer token on every request: never point it at
    /// anything but audit-svc, policy-engine, verifier-svc or
    /// enrollment-svc (S-JWKSTOKEN).
    pub http_client: reqwest::Client,
    /// The client Keycloak's JWKS is fetched with: no credential, no
    /// redirect (S-JWKSTOKEN, 2026-11-10;
    /// `middleware::auth::keycloak_jwks_client`).
    pub keycloak_http: reqwest::Client,
    /// Base URL of the audit-svc (e.g. `http://occam-audit-svc.occam-system.svc:8447`).
    pub audit_svc_url: String,
    /// Base URL of the verifier-svc (e.g. `http://occam-verifier-svc.occam-system.svc:8444`).
    pub verifier_svc_url: String,
    /// Base URL of the policy-engine. The attestation path calls it, which is
    /// what stopped that service being orphaned.
    pub policy_engine_url: String,
    /// Audience of the Attestation Results this gateway issues.
    ///
    /// SECURITY: a result with an empty `aud` is valid against any verifier
    /// that will take it, so a result obtained for one relying party can be
    /// replayed at another. Configured through `OCCAM_ATTESTATION_AUDIENCE`,
    /// defaulting to the issuer itself.
    pub attestation_audience: Vec<String>,
    /// KMS endpoint URL (value of `KMS_ENDPOINT` env var), `None` in mock mode.
    pub kms_endpoint: Option<String>,
    /// Fixed UUID of the system pseudo-tenant (used for system-level audit entries).
    pub system_tenant_id: uuid::Uuid,
    /// The deployment's decision-plane bundle bucket, `OCCAM_DP_BUNDLE_URL_PREFIX`
    /// without its trailing `/`: every bundle record's URL is under it
    /// (Fable audit of 2026-11-01). `None`: nothing is recorded.
    pub dp_bundle_url_prefix: Option<String>,
}

/// A revocation event pushed over the SSE stream.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RevocationEvent {
    /// Tenant owning the revoked enclave.
    ///
    /// SECURITY: routing only. The broadcast channel is process-wide, so
    /// every subscriber sees every published event and must discard the
    /// ones that are not theirs - this field is what makes that possible.
    /// It is not serialised: a subscriber already knows its own tenant, and
    /// keeping it off the wire means the payload cannot become a way to
    /// enumerate tenants if a filtering bug ever recurs.
    #[serde(skip)]
    pub tenant_id: uuid::Uuid,
    /// Unique identifier of the revoked enclave.
    pub enclave_id: uuid::Uuid,
    /// Reason for revocation.
    pub reason: RevocationReason,
    /// Timestamp of the revocation.
    pub revoked_at: chrono::DateTime<chrono::Utc>,
}

/// Entrypoint - build the dual (REST) Axum server and bind it.
#[tokio::main]
// Over clippy's 100: 109 lines, 120 since the signer-evidence task was added
// on 2026-09-24. Startup wires the KMS, the database pool, the audit client,
// the middleware stack and the router in an order the rest of the service
// depends on; the order is the content.
#[allow(clippy::too_many_lines)]
async fn main() -> anyhow::Result<()> {
    occam_shared::tls_provider::install_process_default();

    // ── telemetry ───────────────────────────────────────────────────────
    occam_shared::telemetry::init_telemetry("occam_api_gw");

    // ── configuration (env) ─────────────────────────────────────────────
    // Its own role since S-DBROLES (2026-11-13): occam_shared::service_identity.
    let database_url = occam_shared::service_identity::database_url(occam_shared::service_identity::Service::ApiGw);
    let listen_addr: SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8446".to_string())
        .parse()?;
    // No default. It names every regional and tenant key, and a default of
    // "GRA" provisioned REGION_gra_* keys in OKMS on 2026-09-23. See
    // occam_shared::region.
    let region = occam_shared::region::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    let domain = std::env::var("OCCAM_DOMAIN").unwrap_or_else(|_| "localhost".to_string());
    let issuer = std::env::var("OCCAM_ISSUER").unwrap_or_else(|_| format!("https://{domain}/api"));
    let kms_endpoint = std::env::var("KMS_ENDPOINT").ok();
    let keycloak_url =
        std::env::var("KEYCLOAK_URL").unwrap_or_else(|_| format!("https://{domain}/auth"));
    let keycloak_realm = std::env::var("KEYCLOAK_REALM").unwrap_or_else(|_| "occam".to_string());
    let keycloak_issuer = format!("{keycloak_url}/realms/{keycloak_realm}");
    // KEYCLOAK_JWKS_URL can point to the internal Keycloak svc to avoid going
    // through the external ingress for JWKS fetching.
    let keycloak_jwks_url = std::env::var("KEYCLOAK_JWKS_URL")
        .unwrap_or_else(|_| format!("{keycloak_issuer}/protocol/openid-connect/certs"));
    // SECURITY: explicit audience allow-list for JWT `aud` validation.
    // Without this, any token signed by the realm (including for other
    // clients) would be accepted.
    let keycloak_audiences: Vec<String> = std::env::var("OCCAM_JWT_AUDIENCES")
        .unwrap_or_else(|_| "occam-dashboard,occam-api".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if keycloak_audiences.is_empty() {
        anyhow::bail!("OCCAM_JWT_AUDIENCES must specify at least one allowed audience");
    }

    // ── database ────────────────────────────────────────────────────────
    // The server is verified (S-DEPLOYPW, 2026-11-18): verify-full against
    // the CA file OCCAM_DB_CA_CERT names, whatever sslmode the URL carries,
    // and no pool without that file; see `occam_shared::db_session`.
    //
    // The search path is pinned at connection (2026-10-07, S-SPATH): the
    // application role owns the database and could put a schema of its own
    // ahead of `public`; see `occam_shared::db_session`.
    let connect_opts = occam_shared::db_session::connect_options(&database_url)?;
    info!(host = %connect_opts.get_host(), port = connect_opts.get_port(), "Connecting to database...");
    let db = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await?;
    info!("database pool ready");

    // ── KMS client ──────────────────────────────────────────────────────
    // SECURITY: no fallback. `REGION_<region>_JWT_SIGN` is the key the gateway
    // accepts as an API credential, and in `okms` mode it also signs the
    // attestation results; without OKMS both would be forgeable. In `tee`
    // mode OKMS is still needed - for that credential, the caches and the
    // tenant keys - and signs no result.
    let Some(ref ep) = kms_endpoint else {
        anyhow::bail!(occam_shared::kms_client::MISSING_KMS_MESSAGE);
    };
    let kms: Arc<dyn occam_shared::kms_client::KmsClient> =
        Arc::new(OvhKmsClient::new(ep, &region)?);

    // ── GPU route (B300-22) ─────────────────────────────────────────────
    // OCCAM_GPU_ROUTE, read by the one function verifier-svc reads it with:
    // the route the discovery document and EAT profile v3 publish. Any value
    // but nras or local stops the start.
    let gpu_route = occam_shared::gpu_appraisal::route_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    rest::well_known::set_gpu_route(gpu_route);
    info!(route = %gpu_route, "GPU route published (OCCAM_GPU_ROUTE)");
    // ── Unbound Relying Party nonces (S-NONCEROW) ───────────────────────
    // OCCAM_UNBOUND_RP_NONCE: accept (unset) or refuse a Relying Party nonce
    // the quote does not commit to (binding v1). Any other value stops the
    // start. Measured in the decision-plane guests.
    let unbound_rp_nonce =
        occam_shared::attest_binding::unbound_nonce_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    rest::well_known::set_unbound_rp_nonce(unbound_rp_nonce);
    info!(setting = unbound_rp_nonce.as_str(), "unbound Relying Party nonces (OCCAM_UNBOUND_RP_NONCE)");
    // The release log the discovery document names (2026-10-30, lot
    // TRANSPARENCY): https or unset, refused at start otherwise. In the
    // decision-plane guests it is measured.
    let release_log = rest::dp_bundle::release_log_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    info!(release_log = ?release_log, "release log published (OCCAM_RELEASE_LOG_URL)");
    // The bucket a decision-plane bundle record may name (Fable audit of
    // 2026-11-01): https or unset, refused at start otherwise. Measured in
    // the decision-plane guests; unset, no record is accepted.
    let dp_bundle_url_prefix = rest::dp_bundle::bundle_prefix_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    info!(dp_bundle_url_prefix = ?dp_bundle_url_prefix, "bundle bucket (OCCAM_DP_BUNDLE_URL_PREFIX)");

    // Attestation records' retention (G38): off unless
    // OCCAM_ATTESTATION_RETENTION_DAYS says a number of days; a value that is
    // not one stops the start.
    let attestation_retention =
        attestation_retention::retention_days_from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    info!(days = ?attestation_retention, "attestation record retention (OCCAM_ATTESTATION_RETENTION_DAYS)");

    // ── result signer ───────────────────────────────────────────────────
    // SECURITY: no fallback between the two modes. `tee` that cannot obtain
    // its report refuses to start rather than serve an OKMS key under a
    // discovery document that says the TEE signs. The reason is printed: it
    // is configfs's own and names the step that failed.
    let result_signer = Arc::new(
        result_signer::ResultSigner::from_env(Arc::clone(&kms), &region)
            .map_err(|e| anyhow::anyhow!("cannot build the result signer: {e}"))?,
    );
    info!(
        mode = result_signer.mode(),
        kid = result_signer.kid(),
        "Attestation Results will be signed by this key"
    );

    // ── bootstrap regional KMS keys ──────────────────────────────────
    {
        use occam_shared::kms_client::{ensure_key, listed_key_id};
        use occam_shared::types::{KeyRef, KeyType};

        // One listing of OKMS's keys for the whole start (G42, 2026-12-22):
        // `create_key` lists them all again each time, once per tenant until
        // then, at the moment a deploy relaunches every replica. Only a name
        // this listing does not show active goes through it. A listing that
        // failed asks for each key, as before.
        let listed = match kms.key_listing().await {
            Ok(listing) => Some(listing),
            Err(e) => {
                tracing::warn!(error = %e, "OKMS did not list its keys at start; each key is asked for on its own");
                None
            }
        };

        // Resolu avant la liste : voir le commentaire sur la racine PKI.
        let root_key_ref = occam_shared::kms_client::resolve_pki_root(kms.as_ref(), &region).await;

        let regional_keys = vec![
            (KeyRef::jwt_signing(&region), KeyType::EcP256, "JWT signing"),
            (
                KeyRef::pck_cache(&region),
                KeyType::Aes256,
                "PCK cache encryption",
            ),
            (
                KeyRef::rim_cache(&region),
                KeyType::Aes256,
                "RIM cache encryption",
            ),
            // La racine PKI regionale. Elle est CREEE par enrollment-svc, et
            // jusqu'au 2026-09-22 elle n'etait enregistree dans `kms_keys` par
            // personne : l'ancre qu'un Relying Party epingle etait absente de
            // tous les inventaires du produit, ce qui a fait compter 7 clefs
            // la ou OKMS en a 9.
            //
            // Presente ici et non dans enrollment-svc parce que c'est cette
            // boucle qui alimente la table. `create_key` est idempotent et rend
            // `Ok(false)` si la cle est deja la, donc l'appeler des deux cotes
            // ne la recree pas - et si api-gw demarre le premier sur une
            // installation neuve, il la cree du bon type, EC P-256, que
            // `PkiManager` retrouvera telle quelle.
            //
            // Par `resolve_pki_root` et non par `KeyRef::pki_root`, ce qui est
            // ici la difference entre un demarrage et une panne : sur une
            // installation anterieure au 2026-09-22 la racine s'appelle encore
            // `R_<region>_ROOT_PKI`, et CREER le nom canonique a cote ferait
            // basculer le resolveur dessus au prochain demarrage
            // d'enrollment-svc. Les AC de tenant seraient alors signees par une
            // racine dont le certificat stocke porte une autre cle publique, et
            // toutes les chaines d'agent cesseraient de se verifier - sans
            // qu'aucun composant ne signale d'erreur, chacun faisant exactement
            // ce qui est ecrit.
            (root_key_ref, KeyType::EcP256, "regional PKI root"),
        ];
        for (key_ref, key_type, desc) in &regional_keys {
            let okms_id = match ensure_key(kms.as_ref(), listed.as_ref(), key_ref, *key_type).await {
                Ok(key) => {
                    if key.created {
                        info!(key_ref = %key_ref, "Bootstrapped regional key: {desc}");
                    } else {
                        info!(key_ref = %key_ref, "Regional key already exists: {desc}");
                    }
                    key.okms_id
                }
                Err(e) => {
                    tracing::warn!(key_ref = %key_ref, error = %e, "Failed to bootstrap regional key: {desc} (will retry on use)");
                    None
                }
            };
            // Register the key reference in the DB so the UI can display it.
            let okms_type = match key_type {
                KeyType::EcP256 => "EC",
                KeyType::Aes256 | KeyType::HmacSha256 => "oct",
            };
            crate::rest::kms::log_registry_write(
                sqlx::query(
                    "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
                     VALUES ($1, $2, $3, 'region', NULL, $4) \
                     ON CONFLICT (name) DO UPDATE \
                       SET okms_id  = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), \
                           status   = 'active'",
                )
                .bind(key_ref.as_str())
                .bind(&okms_id)
                .bind(okms_type)
                .bind(&region)
                .execute(&db)
                .await,
                key_ref.as_str(),
            );
        }

        // ── la cle de chiffrement regionale de chaque tenant ────────────
        //
        // `tenant_crypto::seal` scelle TOUJOURS sous `T_<region>_<tid8>_ENC`,
        // et rien ne garantissait que cette cle existe. Un tenant cree avant
        // la bascule n'avait que `T_<tid8>_ENC` : chaque ecriture scellee
        // echouait, et l'audit de ce tenant n'ecrivait plus rien - 19 echecs
        // en 30 minutes, constates le 2026-09-23, sans qu'aucun controle ne
        // le signale. La lecture, elle, se repliait sur l'ancienne cle, ce qui
        // cachait le defaut.
        //
        // Creer la cle ici est sans risque : `create_key` est idempotent, et
        // `open` essaie la cle regionale puis l'historique, donc une cle neuve
        // et vide ne rend rien illisible. Ce qui change, c'est qu'un `seal`
        // ne peut plus viser une cle absente.
        //
        // `__system__` a son propre chemin, juste avant : ses deux cles, et
        // pas les quatre d'un tenant.
        provision_system_tenant(&db, kms.as_ref(), &region).await;

        for (tenant_id, home_region) in live_tenants(&db).await {
            let Ok(tenant_region) = occam_shared::region::validate(&home_region) else {
                tracing::error!(
                    tenant_id = %tenant_id,
                    home_region = %home_region,
                    "tenant home_region is not an OKMS region name; its regional encryption key is not provisioned and every seal for it will fail"
                );
                continue;
            };
            let enc_ref = KeyRef::tenant_encryption_in(tenant_id, &tenant_region);
            let okms_id = match ensure_key(kms.as_ref(), listed.as_ref(), &enc_ref, KeyType::Aes256).await {
                Ok(key) => {
                    if key.created {
                        info!(tenant_id = %tenant_id, key_ref = %enc_ref, "Provisioned the missing regional encryption key of an existing tenant");
                    }
                    key.okms_id
                }
                Err(e) => {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        key_ref = %enc_ref,
                        error = %e,
                        "could not provision the tenant's regional encryption key; every seal for this tenant will fail"
                    );
                    None
                }
            };
            crate::rest::kms::log_registry_write(
                sqlx::query(
                    "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
                     VALUES ($1, $2, 'oct', 'tenant', $3, $4) \
                     ON CONFLICT (name) DO UPDATE \
                       SET okms_id = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), status = 'active'",
                )
                .bind(enc_ref.as_str())
                .bind(&okms_id)
                .bind(tenant_id)
                .bind(&tenant_region)
                .execute(&db)
                .await,
                enc_ref.as_str(),
            );

            // The tenant's CA key, listed when OKMS holds it - never created
            // here: enrollment-svc creates the CA on first use. It is created
            // with the tenant, but its certificate only at the first
            // enrolment, and until 2026-09-24 the schema replay deleted the
            // inventory row of any `T_<region>_<tid8>_PKI` no certificate
            // used. A fresh install lost the row on its second deploy, with the
            // key alive in OKMS, and the deployment's verification failed on
            // it. The replay now spares rows with an `okms_id`; this puts back
            // a row already lost.
            let pki_ref = KeyRef::pki_ca(tenant_id, &tenant_region);
            if let Some(pki_okms_id) = listed_key_id(kms.as_ref(), listed.as_ref(), &pki_ref).await {
                crate::rest::kms::log_registry_write(
                    sqlx::query(
                        "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
                         VALUES ($1, $2, 'EC', 'tenant', $3, $4) \
                         ON CONFLICT (name) DO UPDATE \
                           SET okms_id = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), status = 'active'",
                    )
                    .bind(pki_ref.as_str())
                    .bind(&pki_okms_id)
                    .bind(tenant_id)
                    .bind(&tenant_region)
                    .execute(&db)
                    .await,
                    pki_ref.as_str(),
                );
            }
        }

        // ── les cles de liste blanche deja scellees ─────────────────────
        //
        // `load_or_create_key` inscrit la cle d'un tenant dans `kms_keys`,
        // mais seulement quand quelque chose touche la liste blanche - un
        // enrolement, une ecriture. Un agent deja enrole se contente
        // d'attester, et une attestation ne consulte pas la liste blanche :
        // la cle restait donc invisible jusqu'au prochain evenement, et un
        // ecran d'inventaire doit etre complet quand on le regarde, pas apres
        // avoir provoque le bon evenement. Signale depuis l'UI le 2026-09-22 :
        // « je ne vois toujours que 7 clefs sur 9 ».
        //
        // Une seule instruction : `whitelist_mac_keys` sait deja quelles cles
        // existent et pour quel tenant, la jointure va chercher la region, et
        // `ON CONFLICT DO NOTHING` rend le demarrage repetable.
        let backfilled = sqlx::query(WHITELIST_MAC_BACKFILL).execute(&db).await;

        match backfilled {
            Ok(r) if r.rows_affected() > 0 => {
                info!(
                    keys = r.rows_affected(),
                    "Registered whitelist MAC keys that were sealed before the inventory knew them"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "whitelist MAC key backfill failed; the Keys screen may under-count");
            }
        }
    }

    // ── revocation broadcast channel ────────────────────────────────────
    let (revocation_tx, _rx) = broadcast::channel::<RevocationEvent>(256);

    // ── internal HTTP client (connection-pooled, reused across handlers) ──
    //
    // SECURITY: the Control-Plane token is required to call audit-svc,
    // policy-engine and verifier-svc. Checked here so a misconfigured
    // gateway fails at startup rather than on its first proxied request.
    if occam_shared::internal_auth::internal_token().is_none() {
        anyhow::bail!(occam_shared::internal_auth::MISSING_TOKEN_MESSAGE);
    }

    // Built through the shared helper rather than by hand, so this client
    // gets the same TLS policy, the same redirect policy (SSRF), the same
    // OCCAM_INSECURE_TLS banner AND the Control-Plane bearer token as every
    // other internal caller. Constructing it locally is how it would have
    // missed the token.
    let http_client = occam_shared::http::build_internal_http_client(10);
    // Keycloak is not one of the services: its JWKS is fetched with a client
    // that carries no token (S-JWKSTOKEN, 2026-11-10).
    let keycloak_http = crate::middleware::auth::keycloak_jwks_client();

    let audit_svc_url = std::env::var("AUDIT_SVC_URL")
        .unwrap_or_else(|_| "https://occam-audit-svc.occam-system.svc:8447".to_string());

    let verifier_svc_url = std::env::var("VERIFIER_SVC_URL")
        .unwrap_or_else(|_| "https://occam-verifier-svc.occam-system.svc:8444".to_string());

    // 8445, which is what policy-engine binds and what its Service exposes.
    //
    // This said 8446 - api-gw's OWN port - so with POLICY_ENGINE_URL unset the
    // gateway called itself. And it was unset: the chart defined
    // OCCAM_POLICY_ENGINE, a name nothing in this workspace reads. Two
    // mistakes that hid each other, with no misconfiguration visible anywhere.
    //
    // The only symptom was `attest: policy-engine unreachable`, and only when
    // an attestation was evaluated against a policy - a path first taken on
    // 2026-09-16, because until the day before nothing wrote enclaves.policy_id
    // at all. Every policy this product can express would have failed closed.
    let policy_engine_url = std::env::var("POLICY_ENGINE_URL")
        .unwrap_or_else(|_| "https://occam-policy-engine.occam-system.svc:8445".to_string());

    // Say where this gateway will look for its peers.
    //
    // One line, and the defect above would have been visible on every start
    // instead of waiting for the first policy evaluation in the product's
    // history to reveal it.
    tracing::info!(
        verifier = %verifier_svc_url,
        policy_engine = %policy_engine_url,
        audit = %audit_svc_url,
        "Internal service endpoints resolved"
    );

    // The audience of every Attestation Result this gateway issues. Defaults
    // to the issuer: a result meant for nobody in particular is at least
    // meant for this control plane, rather than for everybody.
    let attestation_audience: Vec<String> = std::env::var("OCCAM_ATTESTATION_AUDIENCE")
        .ok()
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec![issuer.clone()]);

    // ── shared state ────────────────────────────────────────────────────
    let state = AppState {
        tenant_regions: Arc::new(occam_shared::tenant_region::TenantRegions::new(db.clone())),
        db,
        kms,
        region: region.clone(),
        issuer,
        revocation_streams: Arc::default(),
        result_signer,
        revocation_tx,
        keycloak_jwks_url,
        keycloak_issuer,
        keycloak_audiences,
        audit_client: AuditClient::in_cluster(),
        http_client,
        keycloak_http,
        audit_svc_url,
        verifier_svc_url,
        policy_engine_url,
        attestation_audience,
        kms_endpoint,
        system_tenant_id: SYSTEM_TENANT_ID,
        dp_bundle_url_prefix,
    };

    // ── liveness reaper ─────────────────────────────────────────────────
    // Nothing in this product marked an enclave stale on a lost heartbeat
    // until 2026-09-15, though two places described the status as meaning
    // exactly that. See `reap_stale_enclaves`.
    tokio::spawn(reap_stale_enclaves(state.db.clone()));

    // ── fleet gauges ────────────────────────────────────────────────────
    // Active enrolments, PCK cache expiries and CA expiry, read from the
    // database every minute: three `occam_*` metrics the shipped alerts and
    // dashboard read, which nothing set until 2026-09-28. Every replica
    // publishes the same value; see `occam_shared::metrics`.
    tokio::spawn(occam_shared::metrics::publish_fleet_gauges_forever(
        state.db.clone(),
    ));

    // ── signer evidence, for the other decision-plane guests ────────────
    // `tee` mode only; returns at once in `okms`. Each guest records its own
    // evidence at startup and every minute, so any guest behind the Service
    // can serve it and list the key. See `result_signer`, "one key per guest".
    tokio::spawn(result_signer::publish_evidence_forever(
        Arc::clone(&state.result_signer),
        state.db.clone(),
        state.http_client.clone(),
        state.verifier_svc_url.clone(),
    ));

    // ── the release's policy-set epoch floor ────────────────────────────
    // Raised from the floors recorded in the database before the first
    // request (2026-10-06), as policy-engine raises its own; every release
    // also reads the recorded floor. See `rest::secrets`.
    rest::secrets::seed_release_epoch_floor(&state.db).await;

    // ── the public demo's tenant (DEMO-5, 2026-10-14) ──────────────────
    // Read once, before the router: a value that is not a customer tenant's
    // UUID stops the start rather than serve another tenant than the one
    // measured. Unset, `/demo/v1/feed` answers 404 and reads nothing.
    if let Some(tenant) = rest::demo_feed::install_from_env()? {
        info!(%tenant, "public demo feed serves this tenant");
    } else {
        info!("no demo tenant: /demo/v1/feed answers 404");
    }

    // ── tenant purges (lot TENANT-PURGE, 2026-11-02) ────────────────────
    // Every replica runs the jobs, a step at a time, each step idempotent;
    // the Keycloak step waits for a replica holding the purge credential
    // (the pods). See `rest::tenant_purge`.
    if keycloak_purge::config().is_some() {
        info!("tenant purge worker: this replica holds the Keycloak purge credential");
    }
    tokio::spawn(rest::tenant_purge::run_forever(state.clone()));

    // ── the bulletin watch's lateness mail (TCB-POSTURE Q9c, 2026-12-01) ─
    // Every replica checks every ten minutes whether the watch is late
    // and, with mail settings in force, claims the episode's mail before
    // it sends it: one replica sends. See `rest::tcb_watch_mail`.
    tokio::spawn(rest::tcb_watch_mail::late_check_forever(state.clone()));

    // ── the attestation records' retention (G38, 2026-12-22) ────────────
    // Off by default. See `attestation_retention`.
    if let Some(days) = attestation_retention {
        tokio::spawn(attestation_retention::sweep_forever(state.db.clone(), state.audit_client.clone(), days));
    }

    // ── router ──────────────────────────────────────────────────────────
    let app = build_router(state);

    // ── serve (HTTPS) ────────────────────────────────────────────────────
    info!(addr = %listen_addr, "oCCAM API Gateway listening");
    occam_shared::tls::serve_tls(listen_addr, app).await?;

    Ok(())
}

/// Default body-size limit applied to every endpoint (256 KiB).
///
/// SECURITY: prevents abuse via oversized request bodies (memory exhaustion,
/// slow-loris-style attacks). Endpoints that legitimately need a larger
/// payload override it explicitly via [`LARGE_BODY_LIMIT`], and the policy
/// routes via their own, `rest::policies::POLICY_BODY_LIMIT` (K8S-5b: a
/// policy may carry a Kubernetes allowlist of up to 1 MiB).
const DEFAULT_BODY_LIMIT: usize = 256 * 1024;

/// Larger body-size limit (2 MiB) applied to attestation / enrollment
/// endpoints that may carry full TEE quotes plus PCK / VCEK collateral.
///
/// Unchanged for GPU evidence (decision D12, AI-NFR-04, B300-05): the
/// largest `co_attestation` the bounds of `occam_shared::gpu_evidence` admit,
/// 16 evidences of 12 288 and 9 216 bytes in base64url, is about 460 KB,
/// within it; the bounds are per field, checked before the evidence is
/// decoded. A test sends that set through [`attest_endpoint`].
const LARGE_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// `/v1/attest` and `/v1/nonce` with their body limit, [`LARGE_BODY_LIMIT`]:
/// a function so that the router and the tests compose the route the same
/// way (B300-05).
fn attest_endpoint() -> Router<AppState> {
    rest::attest::routes().layer(DefaultBodyLimit::max(LARGE_BODY_LIMIT))
}

/// The global body cap, [`DEFAULT_BODY_LIMIT`], over a whole router: every
/// route that has not opted into a larger limit keeps 256 KiB. A function so
/// that `build_router` and the test of the attest route's limit compose the
/// two layers the same way (B300-05): the route's own 2 MiB layer must stand
/// inside this one, and a test of the route alone cannot see it missing,
/// axum's own default being 2 MiB too.
fn with_global_body_cap(router: Router<AppState>) -> Router<AppState> {
    router.layer(DefaultBodyLimit::max(DEFAULT_BODY_LIMIT))
}

/// Build the complete Axum router with all middleware layers.
fn build_router(state: AppState) -> Router {
    // ── public routes (no auth) ─────────────────────────────────────────
    //
    // Served at the root, and again under the issuer's path when it has one.
    // Every token and the discovery document build their URLs from the
    // issuer - `https://<domain>/api` by default - while these were mounted
    // at the root only. Measured on 2026-09-15:
    // `/api/.well-known/jwks.json` answered 401 and `/.well-known/jwks.json`
    // answered the key set, so a relying party following the document could
    // not fetch the keys and no token this service issued could be verified
    // by anyone.
    let issuer_prefix = issuer_path_prefix(&state.issuer);
    let mut well_known = rest::well_known::routes();
    let mut jwks = jwks::routes();
    // The public revocation lookup belongs to this group for the same reason
    // the key set does: a Relying Party holds a token and no account. It is
    // mounted from `rest::revocations`, beside the authenticated views of the
    // same table, rather than from `jwks` where it used to live.
    let mut public_revocations = rest::revocations::public_routes();
    // The firmware launch measurements are computed against (2026-10-05):
    // public for the same reason, and under the issuer too, since every
    // `download_uri` the listing gives is built from it.
    let mut public_firmware = rest::firmware::public_routes();
    // Where the decision plane's launch bundle is (2026-10-30): public, and
    // under the issuer, which the discovery document names.
    let mut public_bundle = rest::dp_bundle::public_routes();
    if !issuer_prefix.is_empty() {
        well_known = well_known.merge(rest::well_known::routes_under(&issuer_prefix));
        jwks = jwks.merge(jwks::routes_under(&issuer_prefix));
        public_revocations =
            public_revocations.merge(rest::revocations::public_routes_under(&issuer_prefix));
        public_firmware =
            public_firmware.merge(rest::firmware::public_routes_under(&issuer_prefix));
        public_bundle = public_bundle.merge(rest::dp_bundle::public_routes_under(&issuer_prefix));
    }
    // The agent's package and installer (`/agent/*`): public reads too.
    let agent = rest::agent::routes();
    // Every public read behind ONE limit of its own class (S-PUBHDR,
    // 2026-11-07: they had none), by address, the anonymous pages' budget
    // apart: see `middleware::rate_limit`.
    let public_reads = well_known
        .merge(jwks)
        .merge(public_revocations)
        .merge(public_firmware)
        .merge(public_bundle)
        .merge(agent)
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::PublicRead,
            middleware::rate_limit::by_address,
        ));

    // ── public enrollment proxy (rate-limited, no auth) ─────────────────
    // SECURITY: 2 MiB override - enrollment carries a TEE quote + CSR.
    let enrollment = rest::enrollment_proxy::routes()
        .layer(DefaultBodyLimit::max(LARGE_BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::Enrolment,
            middleware::rate_limit::by_address,
        ));

    // ── attestation endpoint (mTLS) - large body for full quote payload ─
    let attest_endpoint = attest_endpoint();

    // ── authenticated agent endpoints (heartbeat + attest + SSE revocations) ───
    // SECURITY: these endpoints require agent mTLS authentication; without it
    // any caller could submit forged quotes or resurrect stale enclaves.
    // Secret release is here, and not only under /api/v1, because this is the
    // only group an enclave can reach: it is the one the ingress asks for a
    // client certificate on. The same handler serves both paths.
    // The renewal over mTLS (2026-10-05) is here, not with the public
    // enrolment proxy: the certificate it renews is its authentication.
    let agent_endpoints = rest::heartbeat::routes()
        .merge(attest_endpoint)
        .merge(rest::revocations::agent_sse_routes())
        .merge(rest::secrets::agent_routes())
        // The signed policy set a Kubernetes node's agent reads (K8S-5b).
        .merge(rest::policy_set_agent::agent_routes())
        // A pod's secret volume, recorded before a node's agent claims it
        // (K8S-7): the agent's certificate is its authentication.
        .merge(rest::k8s_pod_secrets::agent_routes())
        .merge(
            rest::enrollment_proxy::renewal_routes().layer(DefaultBodyLimit::max(LARGE_BODY_LIMIT)),
        )
        // Inside the authentication: one budget per enclave, so that the
        // nodes behind one address do not share one (S-CLIENTIP).
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::AgentIdentity,
            middleware::rate_limit::by_identity,
        ))
        // The one group whose layer believes the proxy's client-certificate
        // headers (audit of 2026-10-28, P-4): `/api/v1` below removes them.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth::authenticate_agent,
        ))
        // Outside it: by address, a table of the agents' routes alone, so
        // that no anonymous request to a public page spends an agent's
        // budget (S-CLIENTIP, 2026-11-07).
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::AgentAddress,
            middleware::rate_limit::by_address,
        ));

    // ── authenticated API routes ────────────────────────────────────────
    let api_v1 = rest::api_routes()
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::tenant_ctx::extract_tenant_ctx,
        ))
        // By the token's tenant and subject, once authenticated.
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::ApiIdentity,
            middleware::rate_limit::by_identity,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth::authenticate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            LimitClass::ApiAddress,
            middleware::rate_limit::by_address,
        ));

    let routes = Router::new()
        .route("/healthz", get(healthz))
        // SECURITY: no tenant id, enclave id or measurement on this route -
        // only counts and durations labelled by verdict and TEE type.
        .route("/metrics", get(occam_shared::metrics::metrics_handler))
        .route("/readyz", get(readyz))
        .merge(public_reads)
        // The public demo's read-only feed (DEMO-5): the public pages' limit,
        // root only (see `rest::demo_feed` for why not under the issuer).
        .merge(rest::demo_feed::routes(rest::demo_feed::installed_tenant()))
        // The public demo's page (DEMO-3): bytes compiled into this binary,
        // served with their Content-Security-Policy, behind the same limiter.
        .merge(rest::demo_page::routes())
        // The public transparency page (TRANSPARENCY-PAGE, 2026-10-31): what this
        // service publishes so that its decision plane can be checked, the same
        // model as the demo page, behind the same limiter.
        .merge(rest::transparency_page::routes())
        .merge(enrollment)
        .merge(agent_endpoints)
        .nest("/api/v1", api_v1);
    // SECURITY: global 256 KiB body cap - applies to every route that has
    // not already opted into a larger limit (attest, enroll, the policy
    // routes since K8S-5b). It wraps the entire router.
    with_global_body_cap(routes)
        // One log line per error answered, under the request id the caller
        // was given (S-REQLOG, 2026-10-11). Outermost, so that it sees every
        // error, the rate limiter's and the authentication's refusals
        // included. It reads no request body, so it sits beside the cap above
        // without changing it.
        .layer(axum::middleware::from_fn(middleware::error_log::log_error_responses))
        .with_state(state)
}

/// Liveness probe: the process is running and the router is serving.
///
/// Deliberately checks nothing else. A liveness probe that fails on a
/// dependency outage gets the pod killed and restarted, which does not fix
/// the dependency and removes the endpoint that would have reported it.
async fn healthz() -> impl IntoResponse {
    StatusCode::OK
}

/// How many times, how long each and how far apart a read of the start is
/// tried: under 12 s in all, well inside what the liveness probe allows.
const START_READ_ATTEMPTS: u32 = 3;
const START_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const START_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// `read`, tried [`START_READ_ATTEMPTS`] times; `None`, said in the log, when
/// every one failed.
async fn read_at_start<T, F, Fut>(what: &str, read: F) -> Option<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    for attempt in 1..=START_READ_ATTEMPTS {
        match tokio::time::timeout(START_READ_TIMEOUT, read()).await {
            Ok(Ok(value)) => return Some(value),
            Ok(Err(e)) => tracing::warn!(what, attempt, error = %e, "a read of the start failed"),
            Err(_) => tracing::warn!(what, attempt, timeout = ?START_READ_TIMEOUT, "a read of the start did not answer"),
        }
        if attempt < START_READ_ATTEMPTS {
            tokio::time::sleep(START_READ_WAIT).await;
        }
    }
    tracing::error!(what, attempts = START_READ_ATTEMPTS, "a read of the start failed every time: what depends on it is skipped until the next start");
    None
}

/// The tenants whose regional keys the start checks: every live one but the
/// system's.
///
/// None when the database refused every attempt, which is logged (G43,
/// 2026-12-22): until then one failed read was taken as "no tenants" without a
/// line, and a tenant lacking its encryption key kept failing its seals. The
/// start goes on, as after every other failure of this step: the repair is
/// rarely needed, and refusing to start would take a working replica away.
async fn live_tenants(db: &sqlx::PgPool) -> Vec<(uuid::Uuid, String)> {
    read_at_start("the live tenants, whose missing encryption keys are created", || {
        sqlx::query_as(
            "SELECT id, home_region FROM tenants WHERE name <> '__system__' AND status <> 'deleted'",
        )
        .fetch_all(db)
    })
    .await
    .unwrap_or_default()
}

/// Readiness probe: can this replica actually serve a request?
///
/// `/readyz` was routed to `healthz` until 2026-09, so it was a constant
/// 200: a replica whose database was unreachable declared itself ready and
/// was sent traffic, and `wait_for_all_services` in the deploy script
/// reported "All services are healthy" through outages that mattered.
///
/// Checks the database, because every route that does real work needs it.
/// The KMS is deliberately not probed on this path: it would turn an OKMS
/// blip into a fleet-wide removal from service, and the KMS-dependent
/// routes already fail closed on their own.
///
/// Bounded below the kubelet's own patience, so that the outage is logged
/// here (G44, [`occam_shared::db_session::database_ready`]).
async fn readyz(State(state): State<AppState>) -> StatusCode {
    if occam_shared::db_session::database_ready(&state.db).await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

// =============================================================================
// Liveness reaper
// =============================================================================

/// How long an enclave may go unheard from before it is marked `stale`.
///
/// The agent heartbeats every `OCCAM_HEARTBEAT_INTERVAL_SECS`, default 60, so
/// the default here is five missed beats. Generous on purpose: a false
/// `stale` is visible to an operator as a fleet that looks broken, and a
/// slightly late one costs nothing now that re-enrollment no longer depends
/// on this status.
fn stale_after_secs() -> i64 {
    parse_stale_after(
        std::env::var("OCCAM_HEARTBEAT_STALE_AFTER_SECS")
            .ok()
            .as_deref(),
    )
}

/// The threshold decision, with no environment in it.
///
/// Kept pure so the tests never touch process environment - two tests that
/// both set a variable are two tests that fail each other intermittently, and
/// this crate has no `EnvGuard`.
///
/// A malformed or non-positive value falls back to the default rather than
/// disabling the sweep: `OCCAM_HEARTBEAT_STALE_AFTER_SECS=0` is far more
/// likely to be a typo than a deliberate request to never mark anything
/// stale, and silently reverting to the state this change exists to fix is
/// the worse of the two failures.
const DEFAULT_STALE_AFTER_SECS: i64 = 300;

fn parse_stale_after(raw: Option<&str>) -> i64 {
    raw.and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|s| *s > 0)
        .unwrap_or(DEFAULT_STALE_AFTER_SECS)
}

/// Mark enclaves that have stopped heartbeating as `stale`.
///
/// # Why this exists
///
/// `EnclaveStatus::Stale` was written by exactly one place in the product -
/// a *failed* re-attestation - while `enrollment.rs` described it as
/// "heartbeat lost but not yet revoked" and `revocation_list` offers a
/// `stale_heartbeat` reason. Nothing produced either. A heartbeat updated
/// `enclaves.updated_at` and no code ever read that column, so an agent could
/// be gone for a week and still show as `verified` in the dashboard.
///
/// # What `updated_at` actually means here
///
/// It is the last time the row changed for any reason, not strictly the last
/// heartbeat: an admin action or an attestation bumps it too. Every one of
/// those means the control plane heard *something* about the enclave, so the
/// error is one-directional - this can be late in declaring an enclave stale,
/// never early. A dedicated `last_heartbeat_at` column would be exact and
/// needs a migration; that is worth doing and is not this change.
///
/// # Concurrency
///
/// Every api-gw replica runs this. The statement is idempotent and narrowed
/// by `status IN ('enrolled', 'verified')`, so replicas racing on the same
/// row converge on the same result; the count logged is per replica and will
/// be zero on all but one of them.
async fn reap_stale_enclaves(db: sqlx::PgPool) {
    let threshold = stale_after_secs();
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
    // The first tick fires immediately; skip it so a rolling restart does not
    // have every replica sweep at once.
    ticker.tick().await;

    loop {
        ticker.tick().await;

        let result = sqlx::query(
            "UPDATE enclaves SET status = 'stale', updated_at = NOW() \
             WHERE status IN ('enrolled', 'verified') \
               AND updated_at < NOW() - ($1::text || ' seconds')::interval",
        )
        .bind(threshold.to_string())
        .execute(&db)
        .await;

        match result {
            Ok(done) if done.rows_affected() > 0 => {
                tracing::warn!(
                    count = done.rows_affected(),
                    stale_after_secs = threshold,
                    "Enclaves marked stale - no heartbeat within the threshold"
                );
            }
            Ok(_) => {}
            Err(e) => {
                // Not fatal: the next tick retries. Logged at warn because a
                // reaper that has silently stopped working is how `stale`
                // became meaningless in the first place.
                tracing::warn!(error = %e, "Liveness reaper could not run this tick");
            }
        }
    }
}

#[cfg(test)]
mod reaper_tests {
    use super::{parse_stale_after, DEFAULT_STALE_AFTER_SECS};

    #[test]
    fn an_unset_or_unusable_threshold_falls_back_to_the_default() {
        for raw in [
            None,
            Some(""),
            Some("   "),
            Some("later"),
            Some("-1"),
            Some("0"),
        ] {
            assert_eq!(
                parse_stale_after(raw),
                DEFAULT_STALE_AFTER_SECS,
                "{raw:?} must not disable the sweep"
            );
        }
    }

    #[test]
    fn a_positive_threshold_is_honoured() {
        assert_eq!(parse_stale_after(Some("30")), 30);
        assert_eq!(parse_stale_after(Some(" 900 ")), 900);
    }
}

/// The system tenant, one per region: the owner of the audit entries that
/// concern no tenant - an administrator's session, the air-gap switch, a
/// regional key rotated or deleted.
const SYSTEM_TENANT_ID: uuid::Uuid = occam_shared::SYSTEM_TENANT_ID;

/// The two keys this region's system tenant needs, and only those.
///
/// `tenant_crypto::seal` seals an entry under `T_<region>_<tid8>_ENC`, and
/// audit-svc wraps the tenant's chain key under `T_<region>_<tid8>_HMAC`: the
/// names come from the same `KeyRef` functions audit-svc calls. Not the CA key
/// nor the whitelist key - nothing enrols under this tenant.
fn system_tenant_keys(
    region: &str,
) -> [(occam_shared::types::KeyRef, occam_shared::types::KeyType); 2] {
    use occam_shared::types::{KeyRef, KeyType};
    [
        (KeyRef::tenant_encryption_in(SYSTEM_TENANT_ID, region), KeyType::Aes256),
        (KeyRef::audit_hmac_in(SYSTEM_TENANT_ID, region), KeyType::HmacSha256),
    ]
}

/// Gives this region's system tenant its region and its two keys.
///
/// # Why this exists
///
/// Until 2026-09-28 the schema seeded it with `home_region = 'system'`, which
/// names no OKMS region, and this startup skipped it on purpose (48783bd), so
/// `T_system_00000000_ENC` never existed. Every entry filed under it failed
/// to seal - measured that day: an administrator's `POST /auth/session`
/// answered 204 and wrote nothing, audit-svc logging `Key not found`. None
/// had ever been written.
///
/// Only a row still at `'system'` takes this deployment's region, so a
/// replica or a decision-plane guest of the same region repeats a no-op. Each
/// region's control plane has its own system tenant, sealed under keys named
/// for that region.
async fn provision_system_tenant(
    db: &sqlx::PgPool,
    kms: &dyn occam_shared::kms_client::KmsClient,
    region: &str,
) {
    if let Err(e) = sqlx::query(
        "UPDATE tenants SET home_region = $1 WHERE id = $2 AND home_region = 'system'",
    )
    .bind(region)
    .bind(SYSTEM_TENANT_ID)
    .execute(db)
    .await
    {
        tracing::error!(error = %e, "the system tenant could not take this region; its audit entries will not seal");
        return;
    }
    for (key_ref, key_type) in system_tenant_keys(region) {
        match kms.create_key(&key_ref, key_type).await {
            Ok(true) => info!(key_ref = %key_ref, "Provisioned a key of the system tenant"),
            Ok(false) => {}
            Err(e) => {
                tracing::error!(key_ref = %key_ref, error = %e, "could not provision a key of the system tenant; its audit entries will not seal");
                continue;
            }
        }
        let okms_id = kms.get_key_id(&key_ref).await.ok().flatten();
        crate::rest::kms::log_registry_write(
            sqlx::query(
                "INSERT INTO kms_keys (name, okms_id, okms_type, scope, tenant_id, region) \
                 VALUES ($1, $2, 'oct', 'tenant', $3, $4) \
                 ON CONFLICT (name) DO UPDATE \
                   SET okms_id = COALESCE(EXCLUDED.okms_id, kms_keys.okms_id), status = 'active'",
            )
            .bind(key_ref.as_str())
            .bind(&okms_id)
            .bind(SYSTEM_TENANT_ID)
            .bind(region)
            .execute(db)
            .await,
            key_ref.as_str(),
        );
    }
}

#[cfg(test)]
mod start_and_readiness_tests {
    use super::{read_at_start, readyz, START_READ_ATTEMPTS};
    use axum::extract::State;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// G43: a read that fails once is read again, and one that fails every
    /// time gives nothing after a bounded number of attempts.
    #[tokio::test(start_paused = true)]
    async fn g43_a_failed_read_of_the_start_is_tried_again() {
        for (failures, want, reads) in [(0, Some(7), 1), (2, Some(7), 3), (99, None, START_READ_ATTEMPTS)] {
            let asked = AtomicU32::new(0);
            let got = read_at_start("a test", || {
                let n = asked.fetch_add(1, Ordering::SeqCst);
                async move { if n < failures { Err(sqlx::Error::PoolTimedOut) } else { Ok(7) } }
            })
            .await;
            assert_eq!((got, asked.load(Ordering::SeqCst)), (want, reads), "{failures} failures");
        }
        // One that never answers does not hold the start.
        let got: Option<()> = read_at_start("a test", std::future::pending).await;
        assert_eq!(got, None);
    }

    /// G44: the pool's own wait is 30 s here; the probe answers within its
    /// bound, or the kubelet gives up first and no line says why.
    #[tokio::test]
    async fn g44_readyz_answers_within_its_own_timeout() {
        let mut state = crate::rest::tests::test_state();
        state.db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        let started = std::time::Instant::now();
        assert_eq!(readyz(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "readyz waited {:?}", started.elapsed());
    }
}

#[cfg(test)]
mod system_tenant_tests {
    use super::{system_tenant_keys, SYSTEM_TENANT_ID};
    use occam_shared::types::KeyType;

    /// The two names audit-svc looks for, and nothing a tenant that enrols
    /// would need.
    #[test]
    fn the_system_tenant_gets_its_regions_encryption_and_audit_keys_only() {
        assert_eq!(
            SYSTEM_TENANT_ID.to_string(),
            "00000000-0000-0000-0000-000000000001",
            "the UUID the schema seeds"
        );
        let keys = system_tenant_keys("eu-west-gra");
        let names: Vec<&str> = keys.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            ["T_eu-west-gra_00000000_ENC", "T_eu-west-gra_00000000_HMAC"]
        );
        assert!(matches!(keys[0].1, KeyType::Aes256));
        assert!(matches!(keys[1].1, KeyType::HmacSha256));
    }
}

/// The path component of the issuer, or an empty string.
///
/// `https://host/api` gives `/api`; `https://host` and `https://host/` give
/// `""`. A trailing slash is dropped so the caller can concatenate without
/// producing a double one, which `matchit` treats as a distinct route.
fn issuer_path_prefix(issuer: &str) -> String {
    let after_scheme = issuer.split_once("://").map_or(issuer, |(_, rest)| rest);
    let path = after_scheme.find('/').map_or("", |i| &after_scheme[i..]);
    path.trim_end_matches('/').to_string()
}

#[cfg(test)]
mod issuer_prefix_tests {
    use super::issuer_path_prefix;

    #[test]
    fn the_prefix_is_the_issuers_path_and_nothing_else() {
        assert_eq!(issuer_path_prefix("https://occam.example/api"), "/api");
        assert_eq!(issuer_path_prefix("https://occam.example/api/"), "/api");
        assert_eq!(issuer_path_prefix("https://occam.example"), "");
        assert_eq!(issuer_path_prefix("https://occam.example/"), "");
        assert_eq!(
            issuer_path_prefix("https://occam.example/a/b"),
            "/a/b",
            "a deeper issuer path is still one prefix"
        );
    }

    /// An empty prefix must stay empty rather than becoming "/".
    ///
    /// The routes are registered at the root already; merging a second router
    /// whose paths differ only by a trailing slash would register the same
    /// endpoint twice, and axum panics on a route conflict at startup rather
    /// than at the first request.
    #[test]
    fn an_issuer_without_a_path_produces_no_second_mount() {
        { let left = &issuer_path_prefix("https://occam.example"); assert!(left.is_empty(), "not empty: {left:?}"); }
        { let left = &issuer_path_prefix("https://occam.example/"); assert!(left.is_empty(), "not empty: {left:?}"); }
    }
}

/// The release's epoch floor is raised from the floors recorded in the
/// database before the first request (2026-10-06). `main` runs nothing a
/// test can reach, so its text is held, as policy-engine holds its own; the
/// seeding itself is `occam_shared::policy_set_store::seed_epoch_floor`,
/// run against a database by policy-engine's
/// `the_recorded_floor_is_raised_into_memory_at_start`.
#[cfg(test)]
mod release_floor_tests {
    /// To watch it fail: drop the seeding from `main`, or move it after
    /// `serve_tls`.
    #[test]
    fn main_raises_the_release_floor_before_it_serves() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        let body = source
            .split("\nasync fn main() -> anyhow::Result<()> {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("main is in the file");
        let seeded = body
            .find("rest::secrets::seed_release_epoch_floor(&state.db).await;")
            .expect("main raises the release floor");
        let served = body.find("serve_tls(").expect("main serves");
        assert!(seeded < served, "main serves before it raises the release floor");
    }
}

/// The whitelist MAC keys sealed before the inventory knew them, registered
/// at start, **except a deleted tenant's** (KMS-DELETED, 2026-10-14): on
/// the reference host that day `clean-zombies.py --purge-okms-keys --apply` destroyed
/// six deleted tenants' keys in OKMS and deleted their rows, and the next
/// deploy put the rows back, this statement and the schema replay's among
/// the writers, for keys OKMS no longer held. The tenant loop above already
/// skipped them (`status <> 'deleted'`); this join did not.
const WHITELIST_MAC_BACKFILL: &str = "INSERT INTO kms_keys \
     (name, okms_type, scope, tenant_id, region, status) \
     SELECT w.key_ref, 'oct', 'tenant', w.tenant_id, t.home_region, 'active' \
     FROM whitelist_mac_keys w JOIN tenants t ON t.id = w.tenant_id \
     WHERE t.status <> 'deleted' \
     ON CONFLICT (name) DO NOTHING";

/// No startup registration and no migration writes a deleted tenant's
/// key into `kms_keys` (KMS-DELETED). `main` runs nothing a test can reach,
/// and no database runs here, so the statements' text is held: every
/// `INSERT INTO kms_keys` of the schema, the backfill, and the tenant loop's
/// SELECT. To watch it fail: drop one of the `status <> 'deleted'`.
#[cfg(test)]
mod deleted_tenant_inventory_tests {
    /// Every `INSERT INTO kms_keys` statement of `text`, up to its `;`.
    fn kms_inserts(text: &str) -> Vec<String> {
        text.split("INSERT INTO kms_keys")
            .skip(1)
            .map(|rest| rest.split(';').next().unwrap_or(rest).to_string())
            .collect()
    }

    #[test]
    fn the_whitelist_mac_backfill_skips_a_deleted_tenant() {
        let sql = super::WHITELIST_MAC_BACKFILL;
        assert!(sql.contains("JOIN tenants t ON t.id = w.tenant_id"), "{sql}");
        assert!(sql.contains("WHERE t.status <> 'deleted'"), "{sql}");
        assert!(sql.ends_with("ON CONFLICT (name) DO NOTHING"), "{sql}");
    }

    #[test]
    fn the_tenant_loop_reads_no_deleted_tenant() {
        let source = include_str!("main.rs").replace("\r\n", "\n");
        assert!(
            source.contains(
                "\"SELECT id, home_region FROM tenants WHERE name <> '__system__' AND status <> 'deleted'\""
            ),
            "the startup loop that registers each tenant's ENC and CA keys reads deleted tenants"
        );
        // The backfill goes through the constant, not a second literal.
        assert!(source.contains("sqlx::query(WHITELIST_MAC_BACKFILL)"));
    }

    /// The convergent schema backfilled three keys into the inventory (the
    /// CA's, the audit chain's, the whitelist MAC's), each skipping a deleted
    /// tenant; those backfills of live rows went with it on 2026-12-11, and
    /// a new database has no tenant whose key to register. Any insert a
    /// migration writes into the inventory is held to the same rule.
    #[test]
    fn every_schema_insert_into_the_inventory_skips_a_deleted_tenant() {
        let schema =
            occam_shared::schema_fixture::SCHEMA.replace("\r\n", "\n");
        let inserts = kms_inserts(&schema);
        assert!(inserts.is_empty(), "the migration seeds the inventory: {inserts:?}");
        for stmt in &inserts {
            assert!(
                stmt.contains("JOIN tenants t ON t.id = "),
                "a schema insert into kms_keys without the tenant: {stmt}"
            );
            assert!(
                stmt.contains("t.status <> 'deleted'"),
                "a schema insert into kms_keys puts back a deleted tenant's key: {stmt}"
            );
        }
    }
}

/// The regional key names this bootstrap creates.
#[cfg(test)]
mod regional_key_names_tests {
    use occam_shared::types::KeyRef;

    /// Moved from verifier-svc's `rim_cache.rs` on 2026-10-12 (B300-03),
    /// which removed the in-process RIM cache nothing reached: the key is
    /// still created by `main` above (`KeyRef::rim_cache`) and reserved for
    /// the phase-3 RIM cache in the database; nothing reads it since that
    /// day. `deployment/control-plane/06-deploy.sh` and `finish-key-migration.sh` expect this
    /// name.
    #[test]
    fn test_rim_cache_key_format() {
        assert_eq!(
            KeyRef::rim_cache("eu-west-gra").as_str(),
            "REGION_eu-west-gra_RIM_ENC"
        );
    }
}

/// S-DBROLES (2026-11-13): api-gw's own database role, `occam_api_gw`, runs
/// representative paths of the service on the schema's migrations applied in
/// a scratch database, and is refused what it is not granted.
/// `tools/check-db-roles.py --db` plans every statement of the service as
/// this role; this runs a sample for real, the triggers and the column grants
/// among them.
#[cfg(test)]
mod db_role_tests {
    use std::sync::Arc;

    use occam_shared::kms_client::{EncryptingMockKmsClient, KmsClient};
    use occam_shared::service_identity::Service;
    use occam_shared::service_roles_fixture::{is_permission_denied, test_url, ScratchDb};
    use uuid::Uuid;

    /// As `occam_api_gw`: the tenant's region and both gates' epochs and
    /// floors (`tenants`, the floors, `whitelist_keys`, `mrenclave_whitelist`,
    /// `whitelist_signatures`, `policy_set_signatures`), gate 1's key
    /// (`whitelist_mac_keys`, `kms_keys`), a key mode's lock and read, the
    /// revocation of an enclave (its two triggers into `revocation_list` and
    /// `node_revocations`), a credential revoked through its column grant,
    /// the purge worker's claim (`FOR UPDATE SKIP LOCKED`, UPDATE), the
    /// recent enclaves' count. Then refused: a revocation deleted, a write to
    /// the audit log or the PCK cache, a credential column only
    /// enrollment-svc counts, and the purge function (occam_purge's).
    ///
    /// To watch it fail: drop a privilege of `occam_api_gw` from the
    /// schema's service-roles block.
    #[tokio::test]
    #[ignore = "pg_integration: needs OCCAM_TEST_DATABASE_URL (a superuser)"]
    #[allow(clippy::too_many_lines, reason = "one role, a path per table group, in order")]
    async fn pg_integration_api_gw_runs_as_its_own_role() {
        let Some(url) = test_url() else { return };
        let db = ScratchDb::new(&url).await;
        let tenant = Uuid::new_v4();
        let s = tenant.simple().to_string();
        sqlx::query(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref) \
             VALUES ($1, $2, 'GRA', $3, $4)",
        )
        .bind(tenant)
        .bind(format!("t-{s}"))
        .bind(format!("T_{s}_ENC"))
        .bind(format!("T_{s}_PKI"))
        .execute(&db.admin)
        .await
        .expect("the tenant");
        let enclave = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enclaves (id, tenant_id, node_id, region, tee_type, status, cert_expires_at) \
             VALUES ($1, $2, 'node-gw', 'GRA', 'SEV_SNP', 'enrolled', NOW() + INTERVAL '1 hour')",
        )
        .bind(enclave)
        .bind(tenant)
        .execute(&db.admin)
        .await
        .expect("an enclave");
        let credential = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO enrolment_credentials (id, tenant_id, public_key, expires_at, tenant_signature, created_by) \
             VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4, 'test')",
        )
        .bind(credential)
        .bind(tenant)
        .bind(vec![0x04_u8; 65])
        .bind(vec![0x01_u8; 64])
        .execute(&db.admin)
        .await
        .expect("a credential");
        sqlx::query(
            "INSERT INTO tenant_purge_jobs (tenant_id, mode, state, step, requested_by) VALUES ($1, 'archive', 'running', 'start', 'test')",
        )
        .bind(tenant)
        .execute(&db.admin)
        .await
        .expect("a purge job");

        let pool = db.pool_as(Service::ApiGw).await;
        let kms: Arc<dyn KmsClient> = Arc::new(EncryptingMockKmsClient::new());

        assert_eq!(occam_shared::tenant_region::lookup(&pool, tenant).await.expect("region").as_deref(), Some("GRA"));
        assert!(occam_shared::whitelist_gate_two::read_tenant(&pool, tenant).await.expect("gate 2").is_some());
        let _ = occam_shared::whitelist_gate_two::read_set(&pool, tenant).await.expect("the set");
        occam_shared::whitelist_gate_two::raise_floor(&pool, tenant, 1).await.expect("the whitelist floor");
        let _ = occam_shared::policy_set_store::epoch_in_force(&pool, tenant).await.expect("the epoch");
        occam_shared::policy_set_store::raise_floor(&pool, tenant, 1).await.expect("the set floor");
        let loaded = occam_shared::policy_set_store::load_verified(&pool, &*kms, tenant, "GRA").await;
        assert!(
            !loaded.as_ref().is_err_and(occam_shared::policy_set_store::LoadError::is_database_unavailable),
            "the signed set's reads as occam_api_gw: {loaded:?}"
        );
        occam_shared::whitelist_integrity::load_or_create_key(&pool, &*kms, tenant)
            .await
            .expect("gate 1's key created as occam_api_gw");

        let mut tx = pool.begin().await.expect("a transaction");
        sqlx::query(crate::rest::key_mode::LOCK_SQL).bind(tenant).execute(&mut *tx).await.expect("the lock");
        let _: bool = sqlx::query_scalar(crate::rest::key_mode::IS_CUSTOMER_SQL)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *tx)
            .await
            .expect("the key mode read");
        tx.commit().await.expect("commit");

        let revoked = occam_shared::enclave_revocation::revoke(
            &pool,
            &occam_shared::enclave_revocation::EnclaveRevocation {
                enclave_id: enclave,
                owner: tenant,
                reason: occam_shared::types::RevocationReason::AdminRevoked,
                grounds: occam_shared::enclave_revocation::Grounds::Requested,
                revoked_by: "role-test",
                region: "GRA",
            },
        )
        .await
        .expect("a revocation as occam_api_gw, its triggers included");
        assert!(revoked.is_some());
        let listed: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM revocation_list WHERE enclave_id = $1), \
                    (SELECT count(*) FROM node_revocations WHERE enclave_id = $1)",
        )
        .bind(enclave)
        .fetch_one(&db.admin)
        .await
        .expect("counts");
        assert_eq!(listed, (1, 1), "the triggers did not write as occam_api_gw");

        sqlx::query(crate::rest::enrolment_credentials::CREDENTIAL_REVOKE_UPDATE)
            .bind(credential)
            .bind("role-test")
            .execute(&pool)
            .await
            .expect("a credential revoked through the column grant");
        // A replica that cannot run the job's step does not claim it (the
        // job stands at `start`); one that can does.
        let left = sqlx::query(crate::rest::tenant_purge::CLAIM_SQL)
            .bind(120_i64)
            .bind(vec!["start".to_owned()])
            .fetch_optional(&pool)
            .await
            .expect("the purge worker's claim as occam_api_gw, a step left out");
        assert!(left.is_none(), "a job claimed at a step this replica cannot run");
        let claimed = sqlx::query(crate::rest::tenant_purge::CLAIM_SQL)
            .bind(120_i64)
            .bind(Vec::<String>::new())
            .fetch_optional(&pool)
            .await
            .expect("the purge worker's claim as occam_api_gw");
        let claimed = claimed.expect("no job claimed");
        let _: bool = sqlx::Row::try_get(&claimed, "keys_lost_acknowledged")
            .expect("the claim returns keys_lost_acknowledged, which the job row reads");
        let _: i64 = sqlx::query_scalar(crate::rest::tenant_purge::RECENT_ENCLAVES_SQL)
            .bind(tenant)
            .bind(crate::rest::tenant_purge::RECENT_WINDOW_SECS)
            .fetch_one(&pool)
            .await
            .expect("the recent enclaves' count");

        for refused in [
            "DELETE FROM revocation_list".to_owned(),
            "INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, details_enc, details_size, prev_hmac, hmac, region) \
             VALUES (gen_random_uuid(), 'admin', 'a', 'x', '\\x00', 1, '\\x00', '\\x00', 'GRA')"
                .to_owned(),
            "DELETE FROM pck_cache".to_owned(),
            format!("UPDATE enrolment_credentials SET nodes_admitted = nodes_admitted + 1 WHERE id = '{credential}'"),
            format!("SELECT * FROM tenant_purge_rows('{tenant}')"),
            "SELECT 1 FROM system_settings LIMIT 1".to_owned(),
            "SELECT 1 FROM enrolment_nonces_spent LIMIT 1".to_owned(),
        ] {
            let r = sqlx::query(sqlx::AssertSqlSafe(&*refused)).execute(&pool).await;
            assert!(is_permission_denied(&r), "occam_api_gw ran `{refused}`: {r:?}");
        }
        pool.close().await;
        db.drop().await;
    }
}
