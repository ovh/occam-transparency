//! A customer's OAuth client, made by api-gw for the dashboard's "Create API
//! access" (lot API-ACCESS, 2026-11-29, the user's decision: the button, done
//! by api-gw in its PODS only, with a dedicated Keycloak client limited to
//! what it needs).
//!
//! # The credential
//!
//! The confidential client `occam-tenant-onboard` of the realm `occam`,
//! `client_credentials` only, made by `deployment/control-plane/06-deploy.sh`
//! (`configure_keycloak_tenant_onboard_client`): one realm-management role,
//! `query-groups`, and Fine-Grained Admin Permissions v2 converged by
//! `tools/keycloak_onboard_rights.py` (view and manage on the realm's clients
//! but a NEGATIVE permission on every client that is not a customer client;
//! joining a user to [`CUSTOMER_GROUP`] and managing its members, but a
//! NEGATIVE permission on every user that is not a customer identity).
//! Keycloak refuses it every protocol mapper (measured on 26.8.2 by
//! `tools/probe-keycloak-onboard-rights.py`): the customer client's two
//! mappers come with the realm scope [`CUSTOMER_SCOPE`] the deploy makes.
//! Its secret reaches the api-gw pods only (the Secret
//! `occam-tenant-onboard-keycloak`, `OCCAM_KEYCLOAK_ONBOARD_CLIENT_SECRET`);
//! the decision-plane guests carry none, so [`config`] answers `None` there
//! and the routes answer 503 (the ingress sends `/api/v1/api-clients` to the
//! pods: `rest::api_clients`).
//!
//! # One shape
//!
//! [`CLIENT_TEMPLATE`], [`CUSTOMER_SCOPE`], [`CUSTOMER_GROUP`], the two marks,
//! the reserved client ids, [`client_id_for`] and the onboarding document's
//! keys are held by this module's tests to
//! `control-plane/shared/tests/fixtures/keycloak_customer_client.json`, which
//! `tools/keycloak_admin.py`, `tools/keycloak_purge_rights.py` and
//! `tools/onboard-customer.py` are held to by `tools/test-onboard-customer.py`.

use serde::Serialize;
use unicode_normalization::UnicodeNormalization as _;
use uuid::Uuid;

use crate::keycloak_purge::{Admin, Config, KcError};

/// The client id the deploy script makes, and the default here.
pub const ONBOARD_CLIENT_ID: &str = "occam-tenant-onboard";

/// The realm-management roles the deploy script grants it, held to the
/// script by a test.
pub const ONBOARD_ROLES: [&str; 1] = ["query-groups"];

/// The realm client scope holding the customer client's two mappers.
pub const CUSTOMER_SCOPE: &str = "occam-customer-client";

/// The group a customer client's service account joins.
pub const CUSTOMER_GROUP: &str = crate::keycloak_purge::CUSTOMER_GROUP;

/// The start of a description `tools/onboard-customer.py` writes.
pub const TOOL_MARK: &str = "tools/onboard-customer.py:";

/// The start of a description this module writes.
pub const API_GW_MARK: &str = "api-gw:";

/// What follows a mark: then the tenant's id and a space.
const OWNER_INFIX: &str = " customer client of tenant ";

/// The confidential client every customer client is, before its id and
/// description: a service account, no flow a person signs in with.
#[must_use]
pub fn client_template() -> serde_json::Value {
    serde_json::json!({
        "publicClient": false,
        "serviceAccountsEnabled": true,
        "standardFlowEnabled": false,
        "directAccessGrantsEnabled": false,
        "implicitFlowEnabled": false,
        "protocol": "openid-connect",
    })
}

/// The keys of the onboarding document, in order (`onboarding.json`).
pub const ONBOARDING_KEYS: [&str; 12] = [
    "endpoint",
    "token_url",
    "tenant_id",
    "tenant_name",
    "region",
    "client_id",
    "client_secret_file",
    "dashboard",
    "dashboard_users",
    "account_console",
    "enrolment_credential_required",
    "updated_at",
];

/// The file name the dashboard downloads the secret as, and the document
/// names (`client_secret_file`).
pub const SECRET_FILE: &str = "client_secret";

/// The configuration from the environment, `None` when this replica holds no
/// onboarding credential (a decision-plane guest, or a deploy that made none).
#[must_use]
pub fn config() -> Option<Config> {
    config_from(|k| std::env::var(k).ok())
}

/// [`config`] over any reader of variables, for the tests.
pub fn config_from(var: impl Fn(&str) -> Option<String>) -> Option<Config> {
    let secret = var("OCCAM_KEYCLOAK_ONBOARD_CLIENT_SECRET").filter(|s| !s.trim().is_empty())?;
    let base_url = var("OCCAM_KEYCLOAK_ADMIN_URL").filter(|s| !s.trim().is_empty())?;
    Some(Config {
        base_url: base_url.trim().trim_end_matches('/').to_owned(),
        realm: var("KEYCLOAK_REALM").filter(|s| !s.is_empty()).unwrap_or_else(|| "occam".to_owned()),
        client_id: var("OCCAM_KEYCLOAK_ONBOARD_CLIENT_ID")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ONBOARD_CLIENT_ID.to_owned()),
        client_secret: zeroize::Zeroizing::new(secret.trim().to_owned()),
    })
}

// ── names ────────────────────────────────────────────────────────────────

/// `Société Générale` gives `societe-generale`: the NFKD form's ASCII, lower
/// case, every other run of characters one dash, 48 at most
/// (`tools/onboard-customer.py`'s `slug`).
#[must_use]
pub fn slug(name: &str) -> String {
    let plain: String = name.nfkd().filter(char::is_ascii).collect::<String>().to_ascii_lowercase();
    let mut out = String::new();
    let mut dash = false;
    for c in plain.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if dash && !out.is_empty() {
                out.push('-');
            }
            dash = false;
            out.push(c);
        } else {
            dash = true;
        }
    }
    let cut: String = out.chars().take(48).collect();
    cut.trim_end_matches('-').to_owned()
}

/// Whether `id` is `occam-` then 1 to 63 lower-case letters, digits and
/// dashes, the first and the last a letter or a digit.
fn well_formed(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("occam-") else {
        return false;
    };
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !rest.is_empty()
        && rest.len() <= 63
        && rest.bytes().all(|b| edge(b) || b == b'-')
        && rest.bytes().next().is_some_and(edge)
        && rest.bytes().last().is_some_and(edge)
}

/// The client id of a tenant's customer client, `occam-<slug>`; `None` when
/// the name gives none, or one of the deployment's own.
#[must_use]
pub fn client_id_for(tenant_name: &str) -> Option<String> {
    let s = slug(tenant_name);
    if s.is_empty() {
        return None;
    }
    let id = format!("occam-{s}");
    (well_formed(&id)
        && !crate::keycloak_purge::RESERVED_CLIENTS.contains(&id.as_str())
        && !id.starts_with(crate::keycloak_purge::RESERVED_PREFIX))
    .then_some(id)
}

/// The description api-gw gives the client: its mark, the tenant, its name
/// (100 characters at most).
#[must_use]
pub fn description(tenant: Uuid, name: &str) -> String {
    let name: String = name.chars().take(100).collect();
    format!("{API_GW_MARK}{OWNER_INFIX}{tenant} ({name}); client_credentials only")
}

/// Who made a client, read from its description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MadeBy {
    /// The dashboard's "Create API access" (this module).
    #[serde(rename = "api-gw")]
    ApiGw,
    /// `tools/onboard-customer.py`.
    #[serde(rename = "tools/onboard-customer.py")]
    Tool,
}

/// The tenant a description names and who wrote it, or `None` for a client
/// neither made (`tools/keycloak_purge_rights.py`'s `OWNER` pattern).
#[must_use]
pub fn owner_of(description: &str) -> Option<(Uuid, MadeBy)> {
    let (rest, by) = if let Some(r) = description.strip_prefix(API_GW_MARK) {
        (r, MadeBy::ApiGw)
    } else {
        (description.strip_prefix(TOOL_MARK)?, MadeBy::Tool)
    };
    let rest = rest.strip_prefix(OWNER_INFIX)?;
    let id = rest.get(..36)?;
    if !rest[36..].starts_with(' ') || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-') {
        return None;
    }
    Uuid::parse_str(id).ok().map(|u| (u, by))
}

// ── the proof ────────────────────────────────────────────────────────────

/// What makes a new client's token not a customer's of `tenant` at api-gw,
/// as `tools/onboard-customer.py`'s `token_problems` and its tenant listing
/// judge it: `claims` its token's (verified first by api-gw's own
/// verification, `admin` what that verification concluded), `listed` the
/// tenants `GET /api/v1/tenants` lists for that identity.
#[must_use]
pub fn proof_problems(claims: &serde_json::Value, admin: bool, tenant: Uuid, listed: &[Uuid]) -> Vec<String> {
    let mut wrong = Vec::new();
    let tid = claims.get("tenant_id").and_then(serde_json::Value::as_str);
    if tid != Some(tenant.to_string().as_str()) {
        wrong.push(format!("tenant_id {tid:?}, want {tenant}"));
    }
    let aud: Vec<&str> = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !aud.contains(&"occam-api") {
        wrong.push(format!("aud {aud:?}, want occam-api in it"));
    }
    let roles: Vec<&str> = claims
        .pointer("/realm_access/roles")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    if admin || roles.contains(&"occam-admin") {
        wrong.push("the realm role occam-admin: an administrator of every tenant".to_owned());
    }
    if listed != [tenant] {
        wrong.push(format!("GET /api/v1/tenants with its token lists {listed:?}, want [{tenant}]"));
    }
    wrong
}

/// A token's claims, NOT verified: read after api-gw's verification passed.
#[must_use]
pub fn unverified_claims(token: &str) -> serde_json::Value {
    token
        .split('.')
        .nth(1)
        .and_then(|p| occam_shared::crypto::base64url_decode(p.trim_end_matches('=')).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null)
}

// ── the document ─────────────────────────────────────────────────────────

/// What to hand over, `onboarding.json` as `tools/onboard-customer.py`
/// writes it (no secret in it); fields in [`ONBOARDING_KEYS`]' order.
#[derive(Debug, Clone, Serialize)]
pub struct Onboarding {
    /// The service's public address.
    pub endpoint: String,
    /// Where the client's token is asked.
    pub token_url: String,
    /// The tenant.
    pub tenant_id: Uuid,
    /// Its name.
    pub tenant_name: String,
    /// Its region.
    pub region: String,
    /// The client's id.
    pub client_id: String,
    /// The secret's file, as the dashboard downloads it.
    pub client_secret_file: String,
    /// The dashboard.
    pub dashboard: String,
    /// The dashboard users made with it: none here.
    pub dashboard_users: Vec<String>,
    /// Keycloak's account console.
    pub account_console: String,
    /// Whether an enrolment needs a credential.
    pub enrolment_credential_required: bool,
    /// When this document was written (RFC 3339, seconds).
    pub updated_at: String,
}

/// The document, the endpoint read from Keycloak's issuer
/// (`https://<domain>/auth/realms/occam`).
#[must_use]
pub fn onboarding(
    issuer: &str,
    tenant: (Uuid, &str, &str),
    client_id: &str,
    required: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Onboarding {
    let issuer = issuer.trim_end_matches('/');
    let endpoint = issuer.split("/auth/realms/").next().unwrap_or(issuer).to_owned();
    Onboarding {
        token_url: format!("{issuer}/protocol/openid-connect/token"),
        tenant_id: tenant.0,
        tenant_name: tenant.1.to_owned(),
        region: tenant.2.to_owned(),
        client_id: client_id.to_owned(),
        client_secret_file: SECRET_FILE.to_owned(),
        dashboard: format!("{endpoint}/"),
        dashboard_users: Vec::new(),
        account_console: format!("{issuer}/account"),
        enrolment_credential_required: required,
        updated_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        endpoint,
    }
}

// ── Keycloak ─────────────────────────────────────────────────────────────

/// A customer client of a tenant, as Keycloak lists it.
#[derive(Debug, Clone, Serialize)]
pub struct CustomerClient {
    /// Keycloak's id (never answered to a caller).
    #[serde(skip)]
    pub uuid: String,
    /// The client id.
    pub client_id: String,
    /// Who made it.
    pub made_by: MadeBy,
    /// Whether it is enabled.
    pub enabled: bool,
    /// When its current secret was made, when Keycloak says
    /// (`client.secret.creation.time`).
    pub secret_created_at: Option<String>,
}

/// The customer clients of `tenant`, and whether a client of id `wanted`
/// exists that is not one of them (made by hand, or another tenant's).
///
/// # Errors
///
/// [`KcError`].
pub async fn clients_of(admin: &Admin, tenant: Uuid, wanted: Option<&str>) -> Result<(Vec<CustomerClient>, bool), KcError> {
    let mut mine = Vec::new();
    let mut taken = false;
    let mut first = 0usize;
    loop {
        let page: Vec<serde_json::Value> = admin
            .get(&format!("/clients?clientId=occam-&search=true&first={first}&max=500"), "the client listing")
            .await?;
        for c in &page {
            let cid = c.get("clientId").and_then(serde_json::Value::as_str).unwrap_or_default();
            let desc = c.get("description").and_then(serde_json::Value::as_str).unwrap_or_default();
            match owner_of(desc) {
                Some((owner, made_by)) if owner == tenant => mine.push(CustomerClient {
                    uuid: c.get("id").and_then(serde_json::Value::as_str).unwrap_or_default().to_owned(),
                    client_id: cid.to_owned(),
                    made_by,
                    enabled: c.get("enabled").and_then(serde_json::Value::as_bool).unwrap_or(true),
                    secret_created_at: c
                        .pointer("/attributes/client.secret.creation.time")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|s| s.parse::<i64>().ok())
                        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                }),
                _ if Some(cid) == wanted => taken = true,
                _ => {}
            }
        }
        if page.len() < 500 {
            return Ok((mine, taken));
        }
        first += 500;
        if first >= 10_000 {
            return Err(KcError::Unavailable("more than 10000 clients: not read in part".to_owned()));
        }
    }
}

fn str_at<'a>(v: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    v.and_then(|v| v.get(key)).and_then(serde_json::Value::as_str)
}

/// The id of the one entry of a listing whose `name` is `name`.
fn named(list: &serde_json::Value, name: &str) -> Option<String> {
    list.as_array()?
        .iter()
        .find(|e| e.get("name").and_then(serde_json::Value::as_str) == Some(name))
        .and_then(|e| e.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
}

/// Why a client could not be made, and how far it got.
#[derive(Debug, thiserror::Error)]
pub enum MakeError {
    /// Keycloak refused or did not answer before the client existed.
    #[error("{0}")]
    Before(KcError),
    /// The realm lacks what the deploy makes.
    #[error("{0}: deploy again (deployment/control-plane/06-deploy.sh makes it)")]
    Realm(&'static str),
    /// The client exists (its Keycloak id), and a later step failed.
    #[error("{1}")]
    After(String, String),
    /// The creation was sent and the client's Keycloak id is not known: the
    /// POST did not answer or answered a 5xx (Keycloak may have committed
    /// it), or it succeeded and the lookup that follows failed or listed
    /// nothing. The client MAY exist, with a secret nobody holds: the caller
    /// looks it up again and deletes it ([`delete_unknown`]), so that the
    /// creation can be retried. Until 2026-12-05 this was `Before`: the
    /// client stayed, the next creation answered 409 and a regeneration
    /// failed its proof.
    #[error("{0}")]
    Unknown(String),
}

/// Whether a refused or unanswered `POST /clients` may have created the
/// client all the same: no answer (a timeout after Keycloak committed), or a
/// 5xx. A 4xx is Keycloak's refusal, with nothing made.
#[must_use]
pub const fn creation_uncertain(e: &KcError) -> bool {
    match e {
        KcError::Unavailable(_) => true,
        KcError::Refused { status, .. } => *status >= 500,
    }
}

/// In a listing of clients, Keycloak's id of the one this module made for
/// `tenant` under `client_id`: the id exactly, and the description api-gw
/// writes naming that tenant ([`owner_of`]). Never a client made by hand,
/// by the tool, or for another tenant.
#[must_use]
pub fn made_client(listing: &[serde_json::Value], client_id: &str, tenant: Uuid) -> Option<String> {
    listing
        .iter()
        .find(|c| {
            c.get("clientId").and_then(serde_json::Value::as_str) == Some(client_id)
                && c.get("description").and_then(serde_json::Value::as_str).and_then(owner_of)
                    == Some((tenant, MadeBy::ApiGw))
        })
        .and_then(|c| c.get("id"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

/// Keycloak's id of the client this module made for `tenant` under
/// `client_id`, or `None` when Keycloak lists none.
async fn find_made(admin: &Admin, client_id: &str, tenant: Uuid) -> Result<Option<String>, KcError> {
    let found: Vec<serde_json::Value> = admin.get(&format!("/clients?clientId={client_id}"), "the new client").await?;
    Ok(made_client(&found, client_id, tenant))
}

/// After [`MakeError::Unknown`]: looks the client up again and deletes it.
/// `true` when one was deleted, `false` when Keycloak lists none (the
/// creation did not happen).
///
/// # Errors
///
/// [`KcError`]: the client may still exist.
pub async fn delete_unknown(admin: &Admin, client_id: &str, tenant: Uuid) -> Result<bool, KcError> {
    match find_made(admin, client_id, tenant).await? {
        Some(uuid) => delete(admin, &uuid).await.map(|()| true),
        None => Ok(false),
    }
}

/// Makes the client: the template under `client_id` with api-gw's
/// description, the scope attached, its service account joined to the
/// group and bound to `tenant`. Its Keycloak id and its secret.
///
/// # Errors
///
/// [`MakeError`]; `After` names a client the caller must delete again,
/// `Unknown` one it must look up and delete ([`delete_unknown`]).
pub async fn make(
    admin: &Admin,
    client_id: &str,
    tenant: Uuid,
    tenant_name: &str,
) -> Result<(String, zeroize::Zeroizing<String>), MakeError> {
    use reqwest::Method;
    let scopes: serde_json::Value = admin.get("/client-scopes", "the client scopes").await.map_err(MakeError::Before)?;
    let scope = named(&scopes, CUSTOMER_SCOPE).ok_or(MakeError::Realm("no client scope occam-customer-client"))?;
    let groups: serde_json::Value = admin
        .get(
            &format!("/groups?search={CUSTOMER_GROUP}&exact=true&briefRepresentation=true"),
            "the group listing",
        )
        .await
        .map_err(MakeError::Before)?;
    let group = named(&groups, CUSTOMER_GROUP).ok_or(MakeError::Realm("no group occam-customer-users"))?;
    let mut body = client_template();
    body["clientId"] = serde_json::Value::String(client_id.to_owned());
    body["description"] = serde_json::Value::String(description(tenant, tenant_name));
    // From here the client may exist: no failure is `Before` any more,
    // but a 4xx of the creation itself.
    if let Err(e) = admin.send(Method::POST, "/clients", Some(&body), "the client's creation").await {
        return Err(if creation_uncertain(&e) { MakeError::Unknown(e.to_string()) } else { MakeError::Before(e) });
    }
    let uuid = match find_made(admin, client_id, tenant).await {
        Ok(Some(uuid)) => uuid,
        Ok(None) => return Err(MakeError::Unknown("Keycloak lists no client after creating it".to_owned())),
        Err(e) => return Err(MakeError::Unknown(e.to_string())),
    };
    let after = |e: KcError| MakeError::After(uuid.clone(), e.to_string());
    admin
        .send(Method::PUT, &format!("/clients/{uuid}/default-client-scopes/{scope}"), None, "the scope's attachment")
        .await
        .map_err(after)?;
    let sa: serde_json::Value = admin
        .get(&format!("/clients/{uuid}/service-account-user"), "its service account")
        .await
        .map_err(after)?;
    let sa = sa
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| MakeError::After(uuid.clone(), "its service account has no id".into()))?
        .to_owned();
    admin
        .send(Method::PUT, &format!("/users/{sa}/groups/{group}"), None, "the group's membership")
        .await
        .map_err(after)?;
    let bind = serde_json::json!({"attributes": {"tenant_id": [tenant.to_string()]}});
    admin.send(Method::PUT, &format!("/users/{sa}"), Some(&bind), "the tenant's binding").await.map_err(after)?;
    let secret = admin
        .send(Method::GET, &format!("/clients/{uuid}/client-secret"), None, "its secret")
        .await
        .map_err(after)?;
    let secret = str_at(secret.as_ref(), "value")
        .ok_or_else(|| MakeError::After(uuid.clone(), "Keycloak answered no secret".into()))?;
    Ok((uuid, zeroize::Zeroizing::new(secret.to_owned())))
}

/// A new secret for a client; the previous one stops working at once.
///
/// # Errors
///
/// [`KcError`].
pub async fn regenerate(admin: &Admin, uuid: &str) -> Result<zeroize::Zeroizing<String>, KcError> {
    let answer = admin
        .send(reqwest::Method::POST, &format!("/clients/{uuid}/client-secret"), None, "the secret's regeneration")
        .await?;
    str_at(answer.as_ref(), "value")
        .map(|s| zeroize::Zeroizing::new(s.to_owned()))
        .ok_or_else(|| KcError::Unavailable("Keycloak answered no secret".into()))
}

/// Deletes a client this module made and that failed its proof.
///
/// # Errors
///
/// [`KcError`].
pub async fn delete(admin: &Admin, uuid: &str) -> Result<(), KcError> {
    admin.delete(&format!("/clients/{uuid}"), "the client's deletion").await
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../shared/tests/fixtures/keycloak_customer_client.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("the fixture is JSON")
    }

    #[test]
    fn the_template_scope_group_and_marks_are_the_fixtures() {
        let f = fixture();
        assert_eq!(client_template(), f["template"]);
        assert_eq!(CUSTOMER_SCOPE, f["scope"]);
        assert_eq!(CUSTOMER_GROUP, f["group"]);
        assert_eq!(TOOL_MARK, f["marks"]["tool"]);
        assert_eq!(API_GW_MARK, f["marks"]["api_gw"]);
        let reserved: Vec<&str> = f["reserved"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(reserved, crate::keycloak_purge::RESERVED_CLIENTS.to_vec());
        assert_eq!(f["reserved_prefixes"][0], crate::keycloak_purge::RESERVED_PREFIX);
        let keys: Vec<&str> = f["onboarding_keys"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(keys, ONBOARDING_KEYS.to_vec());
    }

    #[test]
    fn the_client_id_of_every_name_is_the_fixtures() {
        for v in fixture()["client_ids"].as_array().unwrap() {
            let name = v["tenant_name"].as_str().unwrap();
            assert_eq!(client_id_for(name).as_deref(), v["client_id"].as_str(), "{name:?}");
        }
    }

    #[test]
    fn the_owner_is_read_from_either_mark_and_nothing_else() {
        let t = Uuid::from_u128(0xcccc_cccc_0000_4000_8000_0000_0000_000c);
        let pattern = fixture()["owner_pattern"].as_str().unwrap().to_owned();
        assert!(pattern.starts_with("^(?:tools/onboard-customer\\.py|api-gw): customer client of tenant "));
        assert_eq!(owner_of(&description(t, "acme")), Some((t, MadeBy::ApiGw)));
        let tool = format!("tools/onboard-customer.py: customer client of tenant {t} (acme); client_credentials only");
        assert_eq!(owner_of(&tool), Some((t, MadeBy::Tool)));
        for not in [
            String::new(),
            "made by hand".to_owned(),
            format!("api-gw: customer client of tenant {t}"),
            format!("api-gw: customer client of tenant {}x (acme)", &t.to_string()[..35]),
            format!("API-GW: customer client of tenant {t} (acme)"),
            format!(" api-gw: customer client of tenant {t} (acme)"),
        ] {
            assert_eq!(owner_of(&not), None, "{not:?}");
        }
        assert!(description(t, &"x".repeat(300)).contains(&"x".repeat(100)));
        assert!(!description(t, &"x".repeat(300)).contains(&"x".repeat(101)));
    }

    #[test]
    fn the_deploy_script_grants_exactly_these_roles_and_writes_this_secret() {
        const SCRIPT: &str = include_str!("../../../deployment/control-plane/lib/deploy-keycloak.sh");
        const RIGHTS: &str = include_str!("../../../tools/keycloak_onboard_rights.py");
        let line = SCRIPT
            .lines()
            .find(|l| l.trim_start().starts_with("local onboard_roles="))
            .expect("configure_keycloak_tenant_onboard_client names its roles");
        let roles: Vec<&str> = line.split('"').nth(1).expect("quoted").split_whitespace().collect();
        assert_eq!(roles, ONBOARD_ROLES.to_vec());
        assert!(SCRIPT.contains(&format!("\"clientId\":\"{ONBOARD_CLIENT_ID}\"")));
        assert!(SCRIPT.contains("tools/keycloak_onboard_rights.py\" converge"));
        assert!(SCRIPT.contains("apply_generic_secret occam-tenant-onboard-keycloak client_secret"));
        assert!(RIGHTS.contains(&format!("SCOPE = \"{CUSTOMER_SCOPE}\"")));
    }

    #[test]
    fn the_proof_refuses_each_thing_a_customers_token_must_not_be() {
        let t = Uuid::from_u128(7);
        let good = serde_json::json!({"tenant_id": t.to_string(), "aud": ["occam-api", "account"],
                                      "realm_access": {"roles": ["default-roles-occam"]}});
        assert_eq!(proof_problems(&good, false, t, &[t]), Vec::<String>::new());
        let one = serde_json::json!({"tenant_id": t.to_string(), "aud": "occam-api"});
        assert_eq!(proof_problems(&one, false, t, &[t]), Vec::<String>::new(), "aud as a string");
        let cases: [(serde_json::Value, bool, Vec<Uuid>, &str); 6] = [
            (serde_json::json!({"aud": "occam-api"}), false, vec![t], "tenant_id"),
            (serde_json::json!({"tenant_id": Uuid::from_u128(8).to_string(), "aud": "occam-api"}), false, vec![t], "tenant_id"),
            (serde_json::json!({"tenant_id": t.to_string(), "aud": "account"}), false, vec![t], "aud"),
            (serde_json::json!({"tenant_id": t.to_string(), "aud": "occam-api",
                                "realm_access": {"roles": ["occam-admin"]}}), false, vec![t], "occam-admin"),
            (good.clone(), true, vec![t], "occam-admin"),
            (good.clone(), false, vec![t, Uuid::from_u128(8)], "GET /api/v1/tenants"),
        ];
        for (claims, admin, listed, said) in cases {
            let wrong = proof_problems(&claims, admin, t, &listed);
            assert!(wrong.iter().any(|w| w.contains(said)), "{claims} {admin} {listed:?}: {wrong:?}");
        }
        assert!(!proof_problems(&good, false, t, &[]).is_empty(), "an empty listing");
    }

    #[test]
    fn the_document_is_onboard_customers_keys_in_order_and_holds_no_secret() {
        let t = Uuid::from_u128(7);
        let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let d = onboarding("https://occam.example.net/auth/realms/occam", (t, "Acme", "eu-west-gra"), "occam-acme", true, now);
        let v = serde_json::to_value(&d).unwrap();
        let text = serde_json::to_string(&d).unwrap();
        let mut at = 0;
        for key in ONBOARDING_KEYS {
            let i = text.find(&format!("\"{key}\":")).unwrap_or_else(|| panic!("{key} missing"));
            assert!(i >= at, "{key} out of order");
            at = i;
        }
        assert_eq!(v.as_object().unwrap().len(), ONBOARDING_KEYS.len());
        assert_eq!(v["endpoint"], "https://occam.example.net");
        assert_eq!(v["token_url"], "https://occam.example.net/auth/realms/occam/protocol/openid-connect/token");
        assert_eq!(v["account_console"], "https://occam.example.net/auth/realms/occam/account");
        assert_eq!(v["dashboard"], "https://occam.example.net/");
        assert_eq!(v["client_secret_file"], SECRET_FILE);
        assert_eq!(v["updated_at"], "2027-01-15T08:00:00Z");
    }

    #[test]
    fn no_credential_is_no_configuration() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        assert!(config_from(env(&[("OCCAM_KEYCLOAK_ADMIN_URL", "http://kc:8080/auth")])).is_none());
        assert!(config_from(env(&[("OCCAM_KEYCLOAK_PURGE_CLIENT_SECRET", "s"), ("OCCAM_KEYCLOAK_ADMIN_URL", "u")])).is_none());
        let cfg = config_from(env(&[
            ("OCCAM_KEYCLOAK_ADMIN_URL", "http://kc:8080/auth/"),
            ("OCCAM_KEYCLOAK_ONBOARD_CLIENT_SECRET", " s "),
        ]))
        .expect("configured");
        assert_eq!(cfg.client_id, ONBOARD_CLIENT_ID);
        assert_eq!(cfg.base_url, "http://kc:8080/auth");
        assert!(!format!("{cfg:?}").contains(" s "));
    }

    #[test]
    fn the_unverified_claims_are_the_tokens_payload() {
        let payload = occam_shared::crypto::base64url_encode(br#"{"tenant_id":"x"}"#);
        assert_eq!(unverified_claims(&format!("h.{payload}.s"))["tenant_id"], "x");
        assert_eq!(unverified_claims("garbage"), serde_json::Value::Null);
    }
}

/// `make` against a Keycloak of the test's own (an HTTP server on the
/// loopback, the admin API's paths this module calls): what happens to a
/// client whose creation was sent and whose id was never learnt.
#[cfg(test)]
mod creation_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::routing::{delete as http_delete, get, post};
    use axum::Json;

    /// What the fake holds: the clients created, the lookups to fail first,
    /// the status of the creation, the ids deleted.
    #[derive(Default)]
    struct Fake {
        clients: Mutex<Vec<serde_json::Value>>,
        lookups_to_fail: AtomicUsize,
        creation_status: AtomicUsize,
        deleted: Mutex<Vec<String>>,
    }

    async fn create_client(State(fake): State<Arc<Fake>>, Json(mut body): Json<serde_json::Value>) -> StatusCode {
        let status = fake.creation_status.load(Ordering::SeqCst);
        // 201: created. 500: created, and the answer lost. 409: not created.
        if status != 409 {
            body["id"] = serde_json::Value::String("kc-id-1".to_owned());
            fake.clients.lock().expect("lock").push(body);
        }
        StatusCode::from_u16(u16::try_from(status).unwrap_or(500)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    async fn list_clients(State(fake): State<Arc<Fake>>) -> Result<Json<Vec<serde_json::Value>>, StatusCode> {
        let fail = fake
            .lookups_to_fail
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if fail {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Ok(Json(fake.clients.lock().expect("lock").clone()))
    }

    async fn delete_client(State(fake): State<Arc<Fake>>, Path(id): Path<String>) -> StatusCode {
        fake.clients.lock().expect("lock").retain(|c| c["id"] != id.as_str());
        fake.deleted.lock().expect("lock").push(id);
        StatusCode::NO_CONTENT
    }

    /// The fake, listening, and a session on it.
    async fn session(creation_status: usize, lookups_to_fail: usize) -> (Arc<Fake>, Admin) {
        // The process default every `main` installs: reqwest takes it.
        occam_shared::tls_provider::install_process_default();
        let fake = Arc::new(Fake::default());
        fake.creation_status.store(creation_status, Ordering::SeqCst);
        fake.lookups_to_fail.store(lookups_to_fail, Ordering::SeqCst);
        let named = |name: &str| Json(serde_json::json!([{"id": format!("id-of-{name}"), "name": name}]));
        let app = axum::Router::new()
            .route(
                "/realms/occam/protocol/openid-connect/token",
                post(|| async { Json(serde_json::json!({"access_token": "t"})) }),
            )
            .route("/admin/realms/occam/client-scopes", get(move || async move { named(CUSTOMER_SCOPE) }))
            .route("/admin/realms/occam/groups", get(move || async move { named(CUSTOMER_GROUP) }))
            .route("/admin/realms/occam/clients", post(create_client).get(list_clients))
            .route("/admin/realms/occam/clients/{id}", http_delete(delete_client))
            .with_state(Arc::clone(&fake));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
        let address = listener.local_addr().expect("its address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let admin = Admin::connect(Config {
            base_url: format!("http://{address}"),
            realm: "occam".to_owned(),
            client_id: ONBOARD_CLIENT_ID.to_owned(),
            client_secret: zeroize::Zeroizing::new("s".to_owned()),
        })
        .await
        .expect("the fake answers a token");
        (fake, admin)
    }

    const TENANT: Uuid = Uuid::from_u128(7);

    /// The review of 2026-12-05: the creation succeeded and the lookup that
    /// follows failed. The client exists with a secret nobody holds: `make`
    /// says `Unknown` (never `Before`), `delete_unknown` finds it again and
    /// deletes it, and Keycloak holds no client: the creation is retryable.
    ///
    /// To watch it fail: map the lookup's failure to `MakeError::Before`
    /// again.
    #[tokio::test]
    async fn a_client_created_and_not_found_again_is_deleted() {
        let (fake, admin) = session(201, 1).await;
        let made = make(&admin, "occam-acme", TENANT, "acme").await;
        assert!(matches!(made, Err(MakeError::Unknown(_))), "{made:?}");
        assert_eq!(fake.clients.lock().expect("lock").len(), 1, "the client exists in Keycloak");
        assert_eq!(delete_unknown(&admin, "occam-acme", TENANT).await.ok(), Some(true));
        assert_eq!(*fake.deleted.lock().expect("lock"), ["kc-id-1"]);
        assert!(fake.clients.lock().expect("lock").is_empty(), "nothing is left to answer 409 to a retry");
    }

    /// A creation Keycloak answered 5xx may have been committed: `Unknown`,
    /// and deleted. A 4xx made nothing: `Before`, and nothing to delete.
    #[tokio::test]
    async fn a_creation_answered_5xx_is_looked_up_and_a_4xx_is_not() {
        let (fake, admin) = session(500, 0).await;
        let made = make(&admin, "occam-acme", TENANT, "acme").await;
        assert!(matches!(made, Err(MakeError::Unknown(_))), "{made:?}");
        assert_eq!(delete_unknown(&admin, "occam-acme", TENANT).await.ok(), Some(true));
        assert!(fake.clients.lock().expect("lock").is_empty());

        let (fake, admin) = session(409, 0).await;
        let made = make(&admin, "occam-acme", TENANT, "acme").await;
        assert!(matches!(made, Err(MakeError::Before(KcError::Refused { status: 409, .. }))), "{made:?}");
        assert_eq!(delete_unknown(&admin, "occam-acme", TENANT).await.ok(), Some(false));
        assert!(fake.deleted.lock().expect("lock").is_empty());
    }

    /// Only the client api-gw made for this tenant under this id is found
    /// again: never one made by hand, by the tool, for another tenant, or of
    /// another id.
    #[test]
    fn only_the_client_this_module_made_is_found_again() {
        let entry = |id: &str, client_id: &str, description: String| {
            serde_json::json!({"id": id, "clientId": client_id, "description": description})
        };
        let tool = format!("{TOOL_MARK}{OWNER_INFIX}{TENANT} (acme); client_credentials only");
        let listing = [
            entry("a", "occam-acme", "made by hand".to_owned()),
            entry("b", "occam-acme", tool),
            entry("c", "occam-acme", description(Uuid::from_u128(8), "acme")),
            entry("d", "occam-acme-2", description(TENANT, "acme")),
            entry("e", "occam-acme", description(TENANT, "acme")),
        ];
        assert_eq!(made_client(&listing, "occam-acme", TENANT).as_deref(), Some("e"));
        assert_eq!(made_client(&listing[..4], "occam-acme", TENANT), None);
        assert!(creation_uncertain(&KcError::Unavailable("timeout".to_owned())));
        assert!(creation_uncertain(&KcError::Refused { what: "x", status: 502 }));
        assert!(!creation_uncertain(&KcError::Refused { what: "x", status: 409 }));
    }
}
