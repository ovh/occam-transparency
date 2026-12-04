//! The Keycloak identities of a purged tenant, deleted from api-gw (lot
//! TENANT-PURGE, 2026-11-02, the user's decision: api-gw gets a Keycloak
//! service account limited to the realm `occam`).
//!
//! # The credential
//!
//! The confidential client `occam-tenant-purge` of the realm `occam`,
//! `client_credentials` only, made by `deployment/control-plane/06-deploy.sh`
//! (`configure_keycloak_tenant_purge_client`). Since 2026-11-02 (the user's
//! decision: the ROLE narrows it) its service account holds one role of the
//! realm's `realm-management` client, `query-users`, and one Fine-Grained
//! Admin Permissions v2 permission (`tools/keycloak_purge_rights.py`): view
//! and manage the members of the group [`CUSTOMER_GROUP`], which holds the
//! dashboard users and the customer clients' service accounts
//! `tools/onboard-customer.py` makes, and nothing on clients, roles or the
//! realm. Keycloak itself refuses it every other client and user (observed
//! on Keycloak 26.8.1 by `tools/probe-keycloak-purge-rights.py`). Until then
//! it held `view-clients view-users manage-clients manage-users`
//! realm-wide, with which a stolen secret could change any client, an
//! `occam-admin` hardcoded-role mapper included. [`tenant_users`] and
//! [`tenant_service_accounts`], below, stay a second line: the only
//! selections this module deletes from. Its secret reaches the api-gw pods only (the Secret
//! `occam-tenant-purge-keycloak`, `OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET`); the
//! decision-plane guests carry none, so the purge's Keycloak step waits for
//! a pod ([`config`] answers `None` there).
//!
//! # What is deleted
//!
//! A person whose attribute `tenant_id` is exactly this tenant; and the
//! service account `service-account-occam-<slug>` of a customer client whose
//! `tenant_id` is exactly this tenant, never one of the deployment's own
//! (`occam-dashboard`, `occam-automation`, `occam-operator-cli`,
//! `occam-tenant-purge`, `occam-observe-*`). The client itself is not
//! deleted (the purge may not touch a client: with `manage` on one it could
//! add an `occam-admin` mapper to it): without its service account it gets
//! no token, one Keycloak makes again carries no `tenant_id` (api-gw
//! refuses it, 401), and the next deploy deletes it as the master
//! administrator.

use std::time::Duration;

use serde::Deserialize;
use uuid::Uuid;

/// The client id the deploy script makes, and the default here.
pub const PURGE_CLIENT_ID: &str = "occam-tenant-purge";

/// The realm-management roles the deploy script grants the service account,
/// held to the script by a test (`deployment/control-plane/06-deploy.sh`).
pub const PURGE_ROLES: [&str; 1] = ["query-users"];

/// The group whose members the purge client may view and manage, and nothing
/// else (`tools/keycloak_purge_rights.py`'s `GROUP`, held to it by a test).
pub const CUSTOMER_GROUP: &str = "occam-customer-users";

/// The prefix Keycloak gives a client's service-account user.
pub const SERVICE_ACCOUNT_PREFIX: &str = "service-account-";

/// The deployment's own clients, never deleted whatever their description.
pub const RESERVED_CLIENTS: [&str; 6] = [
    "occam-automation",
    "occam-dashboard",
    "occam-api",
    "occam-operator-cli",
    PURGE_CLIENT_ID,
    crate::keycloak_onboard::ONBOARD_CLIENT_ID,
];

/// The prefix of `tools/observe-refusals.py`'s throwaway clients.
pub const RESERVED_PREFIX: &str = "occam-observe-";

/// Where and as whom api-gw reaches Keycloak's admin API.
#[derive(Clone)]
pub struct Config {
    /// Keycloak's base URL, `.../auth` (`OCCAM_KEYCLOAK_ADMIN_URL`).
    pub base_url: String,
    /// The realm (`KEYCLOAK_REALM`, `occam`).
    pub realm: String,
    /// The client id (`OCCAM_KEYCLOAK_PURGE_CLIENT_ID`).
    pub client_id: String,
    /// Its secret (`OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET`), never logged.
    pub client_secret: zeroize::Zeroizing<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("base_url", &self.base_url)
            .field("realm", &self.realm)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

/// The configuration from the environment, `None` when this replica holds
/// no purge credential (a decision-plane guest, or a deploy that made none).
#[must_use]
pub fn config() -> Option<Config> {
    config_from(|k| std::env::var(k).ok())
}

/// [`config`] over any reader of variables, for the tests.
pub fn config_from(var: impl Fn(&str) -> Option<String>) -> Option<Config> {
    let secret = var("OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET").filter(|s| !s.trim().is_empty())?;
    let base_url = var("OCCAM_KEYCLOAK_ADMIN_URL").filter(|s| !s.trim().is_empty())?;
    Some(Config {
        base_url: base_url.trim().trim_end_matches('/').to_owned(),
        realm: var("KEYCLOAK_REALM").filter(|s| !s.is_empty()).unwrap_or_else(|| "occam".to_owned()),
        client_id: var("OCCAM_KEYCLOAK_PURGE_CLIENT_ID")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| PURGE_CLIENT_ID.to_owned()),
        client_secret: zeroize::Zeroizing::new(secret.trim().to_owned()),
    })
}

/// A user as the admin API lists it.
#[derive(Debug, Clone, Deserialize)]
pub struct KcUser {
    /// Keycloak's id of the user.
    pub id: String,
    /// The username.
    #[serde(default)]
    pub username: String,
    /// Attributes, each a list of values.
    #[serde(default)]
    pub attributes: Option<std::collections::HashMap<String, Vec<String>>>,
}

/// Whether `client_id` is `occam-<slug>` as onboard-customer.py names them.
fn customer_client_id(client_id: &str) -> bool {
    let Some(slug) = client_id.strip_prefix("occam-") else {
        return false;
    };
    !slug.is_empty()
        && slug.len() <= 63
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
}

/// Whether `u` is bound to exactly `tenant`.
fn bound_to(u: &KcUser, tenant: Uuid) -> bool {
    let bound = u
        .attributes
        .as_ref()
        .and_then(|a| a.get("tenant_id"))
        .map(Vec::as_slice)
        .unwrap_or_default();
    bound.len() == 1 && bound[0] == tenant.to_string()
}

/// The persons of `tenant` the purge deletes: the one selection.
#[must_use]
pub fn tenant_users(all: &[KcUser], tenant: Uuid) -> Vec<KcUser> {
    all.iter()
        .filter(|u| bound_to(u, tenant) && !u.username.starts_with(SERVICE_ACCOUNT_PREFIX))
        .cloned()
        .collect()
}

/// The client a customer client's service-account user belongs to, when it
/// is one `tools/onboard-customer.py` names (`occam-<slug>`, none of the
/// deployment's own).
#[must_use]
pub fn customer_client_of(u: &KcUser) -> Option<&str> {
    let client_id = u.username.strip_prefix(SERVICE_ACCOUNT_PREFIX)?;
    (customer_client_id(client_id)
        && !RESERVED_CLIENTS.contains(&client_id)
        && !client_id.starts_with(RESERVED_PREFIX))
    .then_some(client_id)
}

/// The service accounts of `tenant`'s customer clients the purge deletes:
/// the one selection.
#[must_use]
pub fn tenant_service_accounts(all: &[KcUser], tenant: Uuid) -> Vec<KcUser> {
    all.iter()
        .filter(|u| bound_to(u, tenant) && customer_client_of(u).is_some())
        .cloned()
        .collect()
}

/// Why a call to Keycloak failed. The message never carries the secret or a
/// token.
#[derive(Debug, thiserror::Error)]
pub enum KcError {
    /// Keycloak did not answer, or answered garbage.
    #[error("Keycloak did not answer: {0}")]
    Unavailable(String),
    /// Keycloak refused (the status).
    #[error("Keycloak refused {what}: HTTP {status}")]
    Refused {
        /// What was asked.
        what: &'static str,
        /// The status.
        status: u16,
    },
}

/// The token endpoint's answer, its one field read.
#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
}

/// A session on the admin API: a token of the purge client, or of
/// `occam-tenant-onboard` (`crate::keycloak_onboard`, the same transport).
pub struct Admin {
    http: reqwest::Client,
    cfg: Config,
    token: zeroize::Zeroizing<String>,
}

impl Admin {
    /// A token of the purge client (`client_credentials`).
    ///
    /// # Errors
    ///
    /// [`KcError`] when Keycloak refuses or does not answer.
    pub async fn connect(cfg: Config) -> Result<Self, KcError> {
        // Its own client: the internal one carries the Control-Plane bearer
        // token, which Keycloak must never see. No redirect.
        let http = occam_shared::http::with_bundled_roots(reqwest::Client::builder())
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| KcError::Unavailable(e.to_string()))?;
        let url = format!("{}/realms/{}/protocol/openid-connect/token", cfg.base_url, cfg.realm);
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
        ];
        let answer = http
            .post(&url)
            .form(&form)
            .send()
            .await
            .map_err(|e| KcError::Unavailable(e.without_url().to_string()))?;
        let status = answer.status().as_u16();
        if !answer.status().is_success() {
            return Err(KcError::Refused { what: "the admin client's token", status });
        }
        let token: TokenAnswer = answer.json().await.map_err(|e| KcError::Unavailable(e.to_string()))?;
        Ok(Self { http, cfg, token: zeroize::Zeroizing::new(token.access_token) })
    }

    fn admin_url(&self, path: &str) -> String {
        format!("{}/admin/realms/{}{path}", self.cfg.base_url, self.cfg.realm)
    }

    pub(crate) async fn get<T: serde::de::DeserializeOwned>(&self, path: &str, what: &'static str) -> Result<T, KcError> {
        let answer = self
            .http
            .get(self.admin_url(path))
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| KcError::Unavailable(e.without_url().to_string()))?;
        if !answer.status().is_success() {
            return Err(KcError::Refused { what, status: answer.status().as_u16() });
        }
        answer.json().await.map_err(|e| KcError::Unavailable(e.to_string()))
    }

    /// The users whose attribute `tenant_id` is `tenant` that Keycloak lets
    /// the purge client see (the members of [`CUSTOMER_GROUP`], persons and
    /// service accounts alike; Keycloak's `q` search), then
    /// [`tenant_users`] and [`tenant_service_accounts`] again on what it
    /// answered.
    ///
    /// # Errors
    ///
    /// [`KcError`].
    pub async fn users_of(&self, tenant: Uuid) -> Result<Vec<KcUser>, KcError> {
        let all: Vec<KcUser> = self
            .get(
                &format!("/users?q=tenant_id:{tenant}&briefRepresentation=false&first=0&max=5001"),
                "the user listing",
            )
            .await?;
        if all.len() > 5000 {
            return Err(KcError::Unavailable("more than 5000 users: not read in part".to_owned()));
        }
        Ok(all)
    }

    /// A POST or PUT of `body` (none: an empty body); the answer's JSON, or
    /// `None` when it has none (a 201 or a 204).
    ///
    /// # Errors
    ///
    /// [`KcError`]: `Refused` on any status but 2xx, with that status.
    pub(crate) async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
        what: &'static str,
    ) -> Result<Option<serde_json::Value>, KcError> {
        let mut request = self.http.request(method, self.admin_url(path)).bearer_auth(self.token.as_str());
        if let Some(body) = body {
            request = request.json(body);
        }
        let answer = request
            .send()
            .await
            .map_err(|e| KcError::Unavailable(e.without_url().to_string()))?;
        if !answer.status().is_success() {
            return Err(KcError::Refused { what, status: answer.status().as_u16() });
        }
        let bytes = answer.bytes().await.map_err(|e| KcError::Unavailable(e.to_string()))?;
        if bytes.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&bytes).map(Some).map_err(|e| KcError::Unavailable(e.to_string()))
    }

    /// A `client_credentials` token of another client of the realm, through
    /// the same token endpoint (the proof of a client `crate::keycloak_onboard`
    /// made). The token is the caller's, never logged.
    ///
    /// `public_issuer` is the issuer api-gw verifies (`KEYCLOAK_URL`'s realm,
    /// `https://<domain>/auth/realms/occam`). The request goes to the
    /// internal address (`OCCAM_KEYCLOAK_ADMIN_URL`, `http://...svc:8080`),
    /// and Keycloak's `KC_HOSTNAME` is a bare host name, with which hostname
    /// v2 takes the scheme and the port from the request: without the
    /// forwarded headers below (`KC_PROXY_HEADERS=xforwarded`) the token's
    /// `iss` is `http://<domain>:8080/auth/realms/occam`, and api-gw refuses
    /// the very token a customer gets through the public address. Seen on
    /// 2026-12-03, the first live "Create API access": every new client
    /// deleted again, "its token: api-gw's token verification refuses it
    /// (401)".
    ///
    /// # Errors
    ///
    /// [`KcError`] when Keycloak refuses or does not answer.
    pub(crate) async fn client_token(
        &self,
        client_id: &str,
        secret: &str,
        public_issuer: &str,
    ) -> Result<zeroize::Zeroizing<String>, KcError> {
        let url = format!("{}/realms/{}/protocol/openid-connect/token", self.cfg.base_url, self.cfg.realm);
        let form = [("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", secret)];
        let mut request = self.http.post(&url).form(&form);
        for (name, value) in forwarded_as(public_issuer) {
            request = request.header(name, value);
        }
        let answer = request
            .send()
            .await
            .map_err(|e| KcError::Unavailable(e.without_url().to_string()))?;
        let status = answer.status().as_u16();
        if !answer.status().is_success() {
            return Err(KcError::Refused { what: "the new client's token", status });
        }
        let token: TokenAnswer = answer.json().await.map_err(|e| KcError::Unavailable(e.to_string()))?;
        Ok(zeroize::Zeroizing::new(token.access_token))
    }

    pub(crate) async fn delete(&self, path: &str, what: &'static str) -> Result<(), KcError> {
        let answer = self
            .http
            .delete(self.admin_url(path))
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| KcError::Unavailable(e.without_url().to_string()))?;
        let status = answer.status().as_u16();
        // 404: deleted already (a resumed step).
        if answer.status().is_success() || status == 404 {
            Ok(())
        } else {
            Err(KcError::Refused { what, status })
        }
    }

    /// Deletes a user by Keycloak's id.
    ///
    /// # Errors
    ///
    /// [`KcError`]; a user gone already is no error.
    pub async fn delete_user(&self, id: &str) -> Result<(), KcError> {
        self.delete(&format!("/users/{id}"), "a user's deletion").await
    }
}

/// The `X-Forwarded-*` headers that make a request to the internal address
/// look, to Keycloak, as if it came through `public_issuer`'s address: its
/// scheme, its host and its port (the scheme's default when it names none).
/// None for an issuer that is not an http(s) URL with a host, so a
/// misconfigured issuer changes nothing and the proof then names the
/// mismatch.
#[must_use]
pub fn forwarded_as(public_issuer: &str) -> Vec<(&'static str, String)> {
    let Ok(url) = reqwest::Url::parse(public_issuer) else {
        return Vec::new();
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Vec::new();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Vec::new();
    }
    vec![
        ("x-forwarded-proto", url.scheme().to_owned()),
        ("x-forwarded-host", host.to_owned()),
        ("x-forwarded-port", port.to_string()),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_proof_token_is_requested_as_through_the_public_address() {
        assert_eq!(
            super::forwarded_as("https://occam.example.org/auth/realms/occam"),
            vec![
                ("x-forwarded-proto", "https".to_owned()),
                ("x-forwarded-host", "occam.example.org".to_owned()),
                ("x-forwarded-port", "443".to_owned()),
            ]
        );
        assert_eq!(
            super::forwarded_as("http://localhost:8080/auth/realms/occam")[2],
            ("x-forwarded-port", "8080".to_owned())
        );
        assert_eq!(super::forwarded_as("not a url"), Vec::new());
        assert_eq!(super::forwarded_as("ftp://occam.example.org/x"), Vec::new());
    }

    use super::*;

    const T: Uuid = Uuid::from_u128(0x1234_5678_0000_4000_8000_0000_0000_0001);

    fn user(name: &str, tenants: &[&str]) -> KcUser {
        KcUser {
            id: format!("u-{name}"),
            username: name.to_owned(),
            attributes: Some(std::collections::HashMap::from([(
                "tenant_id".to_owned(),
                tenants.iter().map(|s| (*s).to_owned()).collect(),
            )])),
        }
    }

    #[test]
    fn only_the_tenants_own_customer_service_accounts_are_selected() {
        let t = T.to_string();
        let other = Uuid::from_u128(9).to_string();
        let all = vec![
            user("service-account-occam-acme", &[&t]),
            user("service-account-occam-other", &[&other]),
            user("service-account-occam-dashboard", &[&t]),
            user("service-account-occam-automation", &[&t]),
            user("service-account-occam-tenant-purge", &[&t]),
            user("service-account-occam-operator-cli", &[&t]),
            user("service-account-occam-observe-r1", &[&t]),
            user("service-account-acme", &[&t]),
            user("service-account-occam-Acme", &[&t]),
            user("service-account-occam-twice", &[&t, &t]),
            user("alice@example.com", &[&t]),
        ];
        let picked: Vec<String> = tenant_service_accounts(&all, T).into_iter().map(|u| u.username).collect();
        assert_eq!(picked, vec!["service-account-occam-acme".to_owned()]);
        assert_eq!(customer_client_of(&all[0]), Some("occam-acme"));
    }

    #[test]
    fn only_the_tenants_own_people_are_selected() {
        let user = |name: &str, tenants: &[&str]| KcUser {
            id: format!("u-{name}"),
            username: name.to_owned(),
            attributes: Some(
                std::collections::HashMap::from([(
                    "tenant_id".to_owned(),
                    tenants.iter().map(|s| (*s).to_owned()).collect(),
                )]),
            ),
        };
        let t = T.to_string();
        let all = vec![
            user("alice@example.com", &[&t]),
            user("bob@example.com", &[&Uuid::from_u128(9).to_string()]),
            user("service-account-occam-acme", &[&t]),
            user("carol@example.com", &[&t, "other"]),
            KcUser { id: "u-dave".to_owned(), username: "dave".to_owned(), attributes: None },
        ];
        let picked: Vec<String> = tenant_users(&all, T).into_iter().map(|u| u.username).collect();
        assert_eq!(picked, vec!["alice@example.com".to_owned()]);
    }

    #[test]
    fn no_credential_is_no_configuration() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        assert!(config_from(env(&[("OCCAM_KEYCLOAK_ADMIN_URL", "http://kc:8080/auth")])).is_none());
        assert!(config_from(env(&[("OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET", "s")])).is_none());
        let cfg = config_from(env(&[
            ("OCCAM_KEYCLOAK_ADMIN_URL", "http://kc:8080/auth/"),
            ("OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET", " s "),
        ]))
        .expect("configured");
        assert_eq!(cfg.base_url, "http://kc:8080/auth");
        assert_eq!(cfg.client_id, PURGE_CLIENT_ID);
        assert_eq!(cfg.realm, "occam");
        assert!(!format!("{cfg:?}").contains(" s "), "the secret is printed");
    }

    /// The roles this module says the deploy script grants are the ones it
    /// grants, and no other realm-management role.
    #[test]
    fn the_deploy_script_grants_exactly_these_roles() {
        const SCRIPT: &str = include_str!("../../../deployment/control-plane/lib/deploy-keycloak.sh");
        let line = SCRIPT
            .lines()
            .find(|l| l.trim_start().starts_with("local purge_roles="))
            .expect("configure_keycloak_tenant_purge_client names its roles");
        let roles: Vec<&str> = line
            .split('"')
            .nth(1)
            .expect("a quoted list")
            .split_whitespace()
            .collect();
        assert_eq!(roles, PURGE_ROLES.to_vec());
        assert!(SCRIPT.contains(&format!("\"clientId\":\"{PURGE_CLIENT_ID}\"")));
        assert!(
            SCRIPT.contains("tools/keycloak_purge_rights.py\" converge"),
            "the deploy no longer converges the purge client's admin permission"
        );
    }

    /// What narrows the purge (2026-11-02): no realm-wide view or manage
    /// role, and one admin permission on the members of [`CUSTOMER_GROUP`],
    /// written by `tools/keycloak_purge_rights.py` alone.
    #[test]
    fn the_role_is_the_customer_groups_members_alone() {
        const RIGHTS: &str = include_str!("../../../tools/keycloak_purge_rights.py");
        assert!(
            !PURGE_ROLES.iter().any(|r| r.starts_with("manage-") || r.starts_with("view-")),
            "a realm-wide role: {PURGE_ROLES:?}"
        );
        let roles = PURGE_ROLES.iter().map(|r| format!("\"{r}\"")).collect::<Vec<_>>().join(", ");
        assert!(RIGHTS.contains(&format!("PURGE_ROLES = ({roles},)")), "the module grants other roles");
        assert!(RIGHTS.contains(&format!("GROUP = \"{CUSTOMER_GROUP}\"")), "another group");
        assert!(RIGHTS.contains("SCOPES = (\"view-members\", \"manage-members\")"), "other scopes");
        assert!(RIGHTS.contains("\"resourceType\": \"Groups\""), "a permission on another resource type");
        assert!(!RIGHTS.contains("\"resourceType\": \"Clients\""), "a permission on clients");
    }
}
