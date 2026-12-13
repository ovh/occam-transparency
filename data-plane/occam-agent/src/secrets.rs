//! Claiming a secret, and recombining it when the service holds only a share.
//!
//! # The two legs
//!
//! ```text
//!   enclave ──EAT──> oCCAM            ──> held share, ECIES-wrapped to the
//!                                         key the enrolment quote committed to
//!   enclave ──EAT──> customer releaser ──> kept share
//!   enclave: secret = held XOR kept
//! ```
//!
//! The first leg is this product. The second is the customer's own service,
//! and it exists so that oCCAM cannot release a secret by itself.
//!
//! # Why the second leg is the point
//!
//! IONOS's argument against a host-operated attestation service is not that
//! their software is better: it is that they hold no key, so there is nothing
//! to compel, subpoena or steal from them. A feature list is no answer to
//! that. Splitting the secret is: oCCAM holds a share, the customer holds the
//! other, and a release from oCCAM alone yields bytes that are nothing.
//!
//! What oCCAM still does is the thing the customer cannot do for themselves -
//! decide whether the enclave is what it claims, and say so in an EAT anyone
//! can verify against a public JWKS. The customer hands over their share on
//! the strength of that verdict, which they check themselves. The host judges;
//! the customer releases.
//!
//! # What this module refuses
//!
//! **A secret released in the clear.** `ReleaseResponse` carries `wrapped` or
//! `value_b64`, and the second is the compatibility path for agents enrolled
//! before encryption keys existed. Every agent this code ships in registers
//! one, so `value_b64` here means something went wrong - a downgrade, or a
//! control plane that lost the key - and taking it would mean accepting a
//! secret that existed in plaintext on the wire. Refused rather than used.
//!
//! **A share without a releaser.** If the control plane says `is_share` and no
//! releaser is configured, this returns an error naming the missing setting
//! rather than a share that would be silently wrong. A share is
//! indistinguishable from a secret - uniformly random bytes of the same length -
//! so nothing downstream would notice.
//!
//! **A kept share released in the clear (2026-09-28).** The releaser's answer
//! must be `wrapped`, ECIES to the `recipient_pubkey_b64` this agent sends -
//! the key its quote committed to. An answer carrying `share_b64` is refused,
//! even beside a `wrapped`: the share then existed in plaintext on the wire and
//! in whatever terminated TLS in front of the releaser, which is where an
//! operator who holds the other share can reach. Until that day this took
//! `share_b64` and TLS was the only protection; `tools/share-releaser.py`
//! answers only `wrapped` since 2026-09-24, and refusing the plain form here
//! is what stops a customer's own releaser from reopening that path.
//!
//! **A value the tenant did not sign, where the image pins its key
//! (S-SPLITCOMMIT, 2026-12-13).** XOR carries no integrity: the operator, who
//! holds one share, can XOR a delta of its choice into it, and `combine`
//! hands back the changed value; it can also answer `is_share: false` with a
//! value of its own. With `OCCAM_SPLIT_SIGNER` measured (an image built with
//! `--split-signer`, a disk-bound node built with it), every value released
//! outside the key modes `okms` and `customer` (combined, or released whole)
//! goes through [`crate::split_value::Guard::admit`] before the commitment
//! check: unless its name is committed, is a Kubernetes join, network or pod
//! secret or the API key list (held to the tenant's signature in their own
//! format, `k8s_secret_signature`) or the image's weights key (held by its
//! pinned verity root), it must be `occam_shared::split_signature`'s envelope
//! signed by the pinned key for the name claimed, at an epoch not below the
//! last one this process took; the payload is what is written. Without the
//! variable nothing changes: images built before keep working, unsigned.
//!
//! # The releaser's nonce (2026-09-24)
//!
//! A result lives an hour, and a releaser that accepts any valid one accepts
//! it replayed. So when a releaser is configured the agent asks it for a
//! nonce first - [`SecretClient::releaser_nonce`], `GET <releaser>/nonce` -
//! and takes the attestation it claims with *for that nonce*
//! (`AttestRequest.nonce`, echoed by the control plane into `eat_nonce`). The
//! reference releaser spends it on the first token that passes, so each
//! claimed secret gets its own nonce and its own attestation: see
//! `claim_configured_secrets` in `main.rs`.
//!
//! # The customer's releaser alone (2026-10-30)
//!
//! With `OCCAM_SECRET_SOURCE=releaser` (the image key mode `customer`) the
//! first leg is gone: oCCAM stores no value, so the agent never asks it to
//! release one, and the releaser's answer is the whole value, wrapped to this
//! enclave's quote-bound key exactly as a kept share is (the same `POST
//! /share`, the same refusal of `share_b64`). oCCAM still attests: the
//! releaser verifies the result oCCAM's decision plane signed, for its own
//! nonce, and decides alone. Neither OKMS nor the operator holds anything a
//! release could come from.
//!
//! # The customer's OKMS (the key mode okms)
//!
//! With `OCCAM_SECRET_SOURCE=okms` the value comes from the customer's own
//! OKMS ([`crate::okms_source`]): the agent asks OKMS a nonce
//! ([`SecretClient::claim_nonce`]), attests for it, and presents the result
//! and the nonce with the blob the builder measured; OKMS answers the value
//! sealed with HPKE X-Wing to the key the result names. oCCAM is never asked
//! to release anything, and every value is held to its measured commitment,
//! a value no commitment names refused too ([`held_to_commitment_okms`]).

use occam_shared::AgentError;
use zeroize::Zeroizing;

/// What `POST /v1/secrets/{name}/release` returns.
///
/// Mirrors `api-gw`'s `ReleaseResponse`. Deliberately a separate declaration:
/// the agent is a client of that API and reads it off the wire, and sharing
/// the type would let a field be removed from the service without anything
/// noticing that a client depended on it.
#[derive(Debug, serde::Deserialize)]
struct ReleaseResponse {
    /// Wrapped to a key the enrolment quote committed to: v2 (HPKE with
    /// X-Wing) to the X-Wing key, v1 (ECIES) to the P-256 key (2026-10-24).
    wrapped: Option<occam_shared::secret_wrap::Wrapped>,
    /// The compatibility path. Refused here; see the module docs.
    value_b64: Option<String>,
    /// Whether what came back is one share of a split secret.
    #[serde(default)]
    is_share: bool,
}

/// What a customer's share releaser returns.
///
/// `wrapped`, and only `wrapped`: see [`kept_share`].
#[derive(Debug, serde::Deserialize)]
struct ShareResponse {
    /// The kept share, wrapped to this enclave's quote-bound key: v2 to its
    /// X-Wing key, v1 to its P-256 key.
    wrapped: Option<occam_shared::secret_wrap::Wrapped>,
    /// The kept share in the clear, base64url. Declared only so that an
    /// answer carrying it is recognised and refused by name, rather than
    /// ignored by serde and reported as "no wrapped form".
    share_b64: Option<String>,
}

/// The kept share out of a releaser's answer: the wrapped form, unwrapped
/// with this enclave's key, and nothing else.
///
/// # Errors
///
/// [`AgentError::BootstrapFailed`] for an answer carrying `share_b64` (with
/// or without `wrapped`), for one carrying neither, and for a `wrapped` that
/// does not unwrap to this enclave's key.
#[cfg(test)]
fn kept_share(
    parsed: &ShareResponse,
    name: &str,
    encryption_key_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    kept_share_keys(parsed, name, encryption_key_der, None, None)
}

/// [`kept_share`] with the enclave's X-Wing key beside the P-256 one
/// (2026-10-24, lot PQ-2) and its MLKEM1024-P384 key (2026-12-02, lot
/// PQ-4-KEM): a v3 share opens with the latter, a v2 share with the X-Wing
/// key, a v1 share with the P-256 key, through `secret_wrap::unwrap_any`.
fn kept_share_keys(
    parsed: &ShareResponse,
    name: &str,
    encryption_key_der: &[u8],
    xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
    mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    if parsed.share_b64.is_some() {
        return Err(AgentError::BootstrapFailed {
            reason: format!(
                "the share releaser answered the kept share of {name} in the \
                 clear (share_b64). This agent sent the key its quote \
                 committed to, so the wrapped form was available; the share \
                 existed in plaintext on the wire, and taking it would make \
                 that acceptable. The releaser must answer {{\"wrapped\": …}}, \
                 as tools/share-releaser.py does"
            ),
        });
    }
    let Some(wrapped) = parsed.wrapped.as_ref() else {
        return Err(AgentError::BootstrapFailed {
            reason: format!("the share releaser's answer for {name} carried no wrapped share"),
        });
    };
    let secret_key = enclave_secret_key(encryption_key_der)?;
    occam_shared::secret_wrap::unwrap_any(&secret_key, xwing, mlkem1024p384, wrapped).map_err(|e| {
        AgentError::BootstrapFailed {
            reason: format!(
                "the releaser's share of {name} did not unwrap to this enclave's key: {e}"
            ),
        }
    })
}

/// What a share releaser's `GET /nonce` returns. `expires_in` is ignored:
/// the nonce is used at once, and the releaser enforces its own lifetime.
#[derive(Debug, serde::Deserialize)]
struct ReleaserNonce {
    nonce: String,
}

/// The releaser's nonce, if it is one a result may carry.
///
/// Held to `occam_shared::relying_party_nonce`, the bound api-gw holds
/// `POST /v1/attest` to and the socket's (one function since 2026-10-06):
/// refusing it here costs nothing, and sending it would spend a control-plane
/// nonce and a quote on a submission the control plane refuses 400.
fn checked_releaser_nonce(parsed: ReleaserNonce) -> Result<String, AgentError> {
    occam_shared::relying_party_nonce::check(&parsed.nonce)
        .map(|()| parsed.nonce)
        .map_err(|refusal| AgentError::BootstrapFailed {
            reason: format!("the share releaser's nonce was refused: {refusal}"),
        })
}

/// Parse the enrolment encryption key into the form `secret_wrap` wants.
///
/// The key is carried as PKCS#8 DER everywhere else in this agent - that is
/// what `generate_ephemeral_keypair` produces and what the cert store holds -
/// and `secret_wrap::unwrap` takes a `SecretKey`. One conversion, called from
/// both places that unwrap, rather than the same four lines twice.
fn enclave_secret_key(pkcs8_der: &[u8]) -> Result<p256::SecretKey, AgentError> {
    use p256::pkcs8::DecodePrivateKey as _;
    p256::SecretKey::from_pkcs8_der(pkcs8_der).map_err(|e| AgentError::BootstrapFailed {
        reason: format!("this enclave's encryption key did not parse: {e}"),
    })
}

/// Claims secrets on behalf of this enclave.
pub struct SecretClient {
    /// The mTLS client built from the enrolment identity. The agent
    /// certificate is what gets it past the gateway's client-certificate
    /// verification on the `/v1` routes.
    http_client: reqwest::Client,
    /// Control Plane endpoint.
    cp_endpoint: String,
    /// The customer's releaser, if this deployment splits its secrets.
    share_releaser_url: Option<String>,
    /// Where a value comes from (2026-10-30): oCCAM, or the releaser alone.
    source: crate::config::SecretSource,
    /// The measured commitments (S-KEYCOMMIT, 2026-11-07): a value whose
    /// commitment differs is refused by [`Self::claim_keys`].
    commitments: occam_shared::key_commitment::Commitments,
    /// The customer's OKMS (the key mode okms), its own client: `None` when
    /// none is configured, `Some(Err)` when its client did not build (every
    /// claim under okms then refused, naming why).
    okms: Option<Result<crate::okms_source::OkmsClient, String>>,
    /// The tenant's signature on a value no commitment names
    /// (S-SPLITCOMMIT, 2026-12-13), on an image or node that pins the
    /// tenant's key: held by [`Self::claim_keys_with_nonce`] after the value
    /// is whole and before its commitment is checked.
    split_values: std::sync::Arc<crate::split_value::Guard>,
}

/// `value`, released for `name`, held to its measured commitment
/// (S-KEYCOMMIT, 2026-11-07): the one check every claim goes through, after
/// the value is whole (released whole, recombined from two shares, or the
/// customer's releaser's) and before anything writes it.
///
/// # Errors
///
/// [`AgentError::BootstrapFailed`] when a commitment names `name` and the
/// value is not the one it commits to.
fn held_to_commitment(
    commitments: &occam_shared::key_commitment::Commitments,
    name: &str,
    value: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    match commitments.check(name, &value) {
        Ok(occam_shared::key_commitment::Verdict::Matches) => {
            tracing::info!(secret = %name, "the released value is the one this image was built with (its commitment)");
            Ok(value)
        }
        Ok(occam_shared::key_commitment::Verdict::NotCommitted) => Ok(value),
        Err(e) => Err(AgentError::BootstrapFailed { reason: e.to_string() }),
    }
}

/// [`held_to_commitment`] under the okms source: a value no commitment names
/// is refused too (`commitment_missing`), since the builder commits every
/// value it has OKMS encrypt; a differing one is `commitment_differs`.
///
/// # Errors
///
/// [`AgentError::BootstrapFailed`] naming the refusal's code.
fn held_to_commitment_okms(
    commitments: &occam_shared::key_commitment::Commitments,
    name: &str,
    value: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    use crate::okms_source::Refusal;
    match commitments.check(name, &value) {
        Ok(occam_shared::key_commitment::Verdict::Matches) => {
            tracing::info!(secret = %name, "the released value is the one this image was built with (its commitment)");
            Ok(value)
        }
        Ok(occam_shared::key_commitment::Verdict::NotCommitted) => Err(Refusal::CommitmentMissing.error(name)),
        Err(_) => Err(Refusal::CommitmentDiffers.error(name)),
    }
}

impl SecretClient {
    /// Create a client over the agent's existing mTLS connection.
    #[must_use]
    pub fn new(
        http_client: reqwest::Client,
        cp_endpoint: &str,
        share_releaser_url: Option<&str>,
    ) -> Self {
        Self {
            http_client,
            cp_endpoint: cp_endpoint.to_string(),
            share_releaser_url: share_releaser_url.map(ToOwned::to_owned),
            source: crate::config::SecretSource::ControlPlane,
            commitments: occam_shared::key_commitment::Commitments::default(),
            okms: None,
            split_values: std::sync::Arc::default(),
        }
    }

    /// This client with the customer's OKMS (the key mode okms): its own
    /// HTTP client, never this one's mTLS identity. `None` changes nothing.
    #[must_use]
    pub fn with_okms(mut self, okms: Option<crate::config::OkmsConfig>) -> Self {
        self.okms = okms.map(|c| crate::okms_source::OkmsClient::new(c).map_err(|e| e.to_string()));
        self
    }

    /// The customer's OKMS client, or why there is none.
    fn okms_client(&self) -> Result<&crate::okms_source::OkmsClient, AgentError> {
        match &self.okms {
            Some(Ok(c)) => Ok(c),
            Some(Err(e)) => Err(AgentError::BootstrapFailed { reason: e.clone() }),
            None => Err(AgentError::BootstrapFailed {
                reason: "OCCAM_SECRET_SOURCE=okms and no OKMS is configured: set OCCAM_OKMS_URL, \
                         OCCAM_OKMS_KEY_ID and OCCAM_OKMS_BLOBS"
                    .to_owned(),
            }),
        }
    }

    /// The Relying Party nonce the claim of `name` is attested for: OKMS's
    /// under the okms source (always one), else the share releaser's
    /// ([`Self::releaser_nonce`], none without a releaser). Under okms a
    /// name the measured `OCCAM_OKMS_BLOBS` gives no blob (a pod secret) is
    /// refused here, from the configuration alone, before OKMS is asked a
    /// nonce and oCCAM an attestation for a refusal.
    ///
    /// # Errors
    ///
    /// As [`Self::releaser_nonce`], and under okms no blob for `name` or
    /// OKMS not giving a usable nonce.
    pub async fn claim_nonce(&self, name: &str) -> Result<Option<String>, AgentError> {
        if self.source == crate::config::SecretSource::Okms {
            let okms = self.okms_client()?;
            if !okms.has_blob(name) {
                return Err(crate::okms_source::Refusal::NoBlob.error(name));
            }
            return okms.nonce().await.map(Some);
        }
        self.releaser_nonce().await
    }

    /// This client with the measured commitments (S-KEYCOMMIT, 2026-11-07):
    /// every value [`Self::claim_keys`] returns is held to them.
    #[must_use]
    pub fn with_commitments(mut self, commitments: occam_shared::key_commitment::Commitments) -> Self {
        self.commitments = commitments;
        self
    }

    /// This client with the guard of the values no commitment names
    /// (S-SPLITCOMMIT, 2026-12-13): on an image or node that pins the
    /// tenant's key, every such value [`Self::claim_keys_with_nonce`] returns
    /// was signed by that key for its name.
    #[must_use]
    pub fn with_split_values(mut self, split_values: std::sync::Arc<crate::split_value::Guard>) -> Self {
        self.split_values = split_values;
        self
    }

    /// This client with `source` (2026-10-30): with
    /// [`crate::config::SecretSource::CustomerReleaser`] every claim asks the
    /// customer's releaser for the whole value and never oCCAM.
    #[must_use]
    pub const fn with_source(mut self, source: crate::config::SecretSource) -> Self {
        self.source = source;
        self
    }

    /// A Relying Party nonce from the share releaser, when one is configured.
    ///
    /// `Ok(None)` without a releaser: nobody then checks the result's nonce,
    /// and none is asked for. With one, failing to obtain a nonce fails the
    /// claim rather than attesting without it - a releaser that requires
    /// nonces would refuse that result anyway, one round trip later.
    ///
    /// # Errors
    ///
    /// [`AgentError::BootstrapFailed`] when the releaser does not answer,
    /// refuses (a releaser from before 2026-09-24 has no `GET /nonce` and
    /// answers 405), or answers something that is not a usable nonce.
    pub async fn releaser_nonce(&self) -> Result<Option<String>, AgentError> {
        let Some(releaser_url) = self.share_releaser_url.as_deref() else {
            return Ok(None);
        };
        let resp = self
            .http_client
            .get(format!("{}/nonce", releaser_url.trim_end_matches('/')))
            .send()
            .await
            .map_err(|_| AgentError::BootstrapFailed {
                reason: format!("the share releaser at {releaser_url} did not answer GET /nonce"),
            })?;
        if !resp.status().is_success() {
            return Err(AgentError::BootstrapFailed {
                reason: format!(
                    "the share releaser refused a nonce (HTTP {}). An older \
                     releaser has no GET /nonce; it must be updated \
                     before this agent can claim through it",
                    resp.status()
                ),
            });
        }
        let parsed: ReleaserNonce = crate::http_limits::json_capped(resp, crate::http_limits::NONCE_MAX).await.map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the share releaser's nonce was not usable: {e}"),
        })?;
        checked_releaser_nonce(parsed).map(Some)
    }

    /// Obtain `name`, recombining both shares if the service holds only one.
    ///
    /// # Errors
    ///
    /// [`AgentError::BootstrapFailed`] naming what went wrong: a refusal from
    /// the control plane, a secret offered in the clear, a share with no
    /// releaser configured, or shares that do not combine.
    #[cfg(test)]
    pub async fn claim(
        &self,
        name: &str,
        attestation_jwt: &str,
        encryption_key_der: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        self.claim_keys(name, attestation_jwt, encryption_key_der, None, None).await
    }

    /// [`Self::claim`] with the enclave's X-Wing key beside its P-256 key
    /// (2026-10-24, lot PQ-2): what the agent claims with since. A v2 wrap
    /// opens with the X-Wing key, a v1 wrap with the P-256 key; the share
    /// releaser is asked to wrap to the X-Wing key too.
    ///
    /// Since S-KEYCOMMIT (2026-11-07) the value, whole, is held to its
    /// measured commitment before it is returned ([`held_to_commitment`]):
    /// a value that unwraps to this enclave's key proves only that someone
    /// had its public key.
    ///
    /// # Errors
    ///
    /// As [`Self::claim`], and a value whose commitment differs.
    pub async fn claim_keys(
        &self,
        name: &str,
        attestation_jwt: &str,
        encryption_key_der: &[u8],
        xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
        mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        self.claim_keys_with_nonce(name, attestation_jwt, None, encryption_key_der, xwing, mlkem1024p384)
            .await
    }

    /// [`Self::claim_keys`] with the nonce the attestation was taken for
    /// ([`Self::claim_nonce`]): under the okms source OKMS's, which the
    /// decrypt presents beside the result, and without which the claim is
    /// refused; the other sources do not read it. Under okms a value no
    /// measured commitment names is refused too ([`held_to_commitment_okms`]).
    ///
    /// # Errors
    ///
    /// As [`Self::claim_keys`], and under okms a missing nonce, an OKMS
    /// refusal or a refusal of its answer.
    pub async fn claim_keys_with_nonce(
        &self,
        name: &str,
        attestation_jwt: &str,
        nonce: Option<&str>,
        encryption_key_der: &[u8],
        xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
        mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        let value = self
            .claim_unchecked(name, attestation_jwt, nonce, encryption_key_der, xwing, mlkem1024p384)
            .await?;
        if self.source == crate::config::SecretSource::Okms {
            return held_to_commitment_okms(&self.commitments, name, value);
        }
        // S-SPLITCOMMIT: a value no commitment names, recombined or released
        // whole, is taken only signed by the pinned tenant key on an image or
        // node that pins one; its payload alone goes on.
        let value = self
            .split_values
            .admit(name, self.commitments.contains(name), value)
            .map_err(|reason| AgentError::BootstrapFailed { reason })?;
        held_to_commitment(&self.commitments, name, value)
    }

    /// The value of `name`, whole, not yet held to its commitment.
    async fn claim_unchecked(
        &self,
        name: &str,
        attestation_jwt: &str,
        nonce: Option<&str>,
        encryption_key_der: &[u8],
        xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
        mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        if self.source == crate::config::SecretSource::Okms {
            let Some(nonce) = nonce else {
                return Err(AgentError::BootstrapFailed {
                    reason: format!(
                        "{name}: under OCCAM_SECRET_SOURCE=okms a claim presents the nonce OKMS issued, \
                         and none was given"
                    ),
                });
            };
            return self.okms_client()?.decrypt(name, attestation_jwt, nonce, xwing).await;
        }
        if self.source == crate::config::SecretSource::CustomerReleaser {
            return self
                .claim_from_customer_releaser(name, attestation_jwt, encryption_key_der, xwing, mlkem1024p384)
                .await;
        }
        let released = self
            .release_from_control_plane(name, attestation_jwt)
            .await?;

        let Some(wrapped) = released.wrapped.as_ref() else {
            // `value_b64` present, or neither. Both are refusals.
            return Err(AgentError::BootstrapFailed {
                reason: if released.value_b64.is_some() {
                    format!(
                        "the control plane released {name} in the clear. This \
                         agent registered an encryption key at enrolment, so \
                         the wrapped form was available and something chose \
                         not to use it - the plaintext existed on the wire, \
                         and taking it would make that acceptable"
                    )
                } else {
                    format!("the release of {name} carried neither form")
                },
            });
        };

        let secret_key = enclave_secret_key(encryption_key_der)?;
        let held = occam_shared::secret_wrap::unwrap_any(&secret_key, xwing, mlkem1024p384, wrapped).map_err(|e| {
            AgentError::BootstrapFailed {
                reason: format!(
                    "{name} did not unwrap to this enclave's key: {e}. The \
                     enrolment quote committed to that key, so this means the \
                     secret was wrapped to a different one"
                ),
            }
        })?;

        if !released.is_share {
            tracing::info!(secret = %name, bytes = held.len(), "secret released");
            return Ok(held);
        }

        // `releaser_url` rather than `releaser`: clippy's `similar_names`
        // refused the latter beside `released` above, and it was right for a
        // better reason than it gives - this is an address, not a service, and
        // the two words were one letter apart in a function that uses both.
        let Some(releaser_url) = self.share_releaser_url.as_deref() else {
            return Err(AgentError::BootstrapFailed {
                reason: format!(
                    "{name} is one share of a split secret and no releaser is \
                     configured. Set OCCAM_SHARE_RELEASER_URL to the service \
                     holding the other share. Proceeding would hand the \
                     workload uniformly random bytes of the right length, \
                     which nothing downstream could tell from the secret"
                ),
            });
        };

        tracing::info!(
            secret = %name,
            releaser = %releaser_url,
            "released share is one of two - asking the releaser for the other"
        );
        let kept = self
            .fetch_kept_share(releaser_url, name, attestation_jwt, encryption_key_der, xwing, mlkem1024p384)
            .await?;

        let secret = occam_shared::secret_split::combine(&held, &kept).map_err(|e| {
            AgentError::BootstrapFailed {
                reason: format!("the two shares of {name} do not combine: {e}"),
            }
        })?;
        tracing::info!(
            secret = %name,
            bytes = secret.len(),
            "secret recombined from both shares - neither holder could produce it alone"
        );
        Ok(secret)
    }

    /// The key mode `customer` (2026-10-30): the whole value from the
    /// customer's releaser, oCCAM never asked. The releaser's answer is read
    /// as a kept share is ([`kept_share_keys`]): wrapped to this enclave's
    /// key, never in the clear.
    async fn claim_from_customer_releaser(
        &self,
        name: &str,
        attestation_jwt: &str,
        encryption_key_der: &[u8],
        xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
        mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        let Some(releaser_url) = self.share_releaser_url.as_deref() else {
            return Err(AgentError::BootstrapFailed {
                reason: format!(
                    "{name} is held by the customer's releaser alone \
                     (OCCAM_SECRET_SOURCE=releaser) and no releaser is \
                     configured: set OCCAM_SHARE_RELEASER_URL"
                ),
            });
        };
        let secret = self
            .fetch_kept_share(releaser_url, name, attestation_jwt, encryption_key_der, xwing, mlkem1024p384)
            .await?;
        tracing::info!(
            secret = %name,
            releaser = %releaser_url,
            bytes = secret.len(),
            "secret released by the customer's releaser - oCCAM holds no value of it"
        );
        Ok(secret)
    }

    /// The first leg.
    async fn release_from_control_plane(
        &self,
        name: &str,
        attestation_jwt: &str,
    ) -> Result<ReleaseResponse, AgentError> {
        // The `/v1` mount, not `/api/v1`: that one is served by the browser
        // Ingress, which asks for no client certificate, and an Attestation
        // Result is deliberately not an API credential.
        let url = format!("{}/v1/secrets/{}/release", self.cp_endpoint, name);
        let resp = self
            .http_client
            .post(&url)
            .json(&serde_json::json!({ "attestation_jwt": attestation_jwt }))
            .send()
            .await
            .map_err(|_| AgentError::ControlPlaneUnreachable)?;

        if !resp.status().is_success() {
            // Every refusal is the same 403 and says nothing more, on purpose:
            // distinguishing the conditions would let a caller probe policies,
            // tenants and secret names one request at a time. Repeated as-is
            // rather than guessed at.
            return Err(AgentError::BootstrapFailed {
                reason: format!(
                    "the control plane refused to release {name} (HTTP {}). It \
                     does not say which condition failed, by design",
                    resp.status()
                ),
            });
        }

        crate::http_limits::json_capped(resp, crate::http_limits::RELEASE_MAX).await.map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the release of {name} was not usable: {e}"),
        })
    }

    /// The second leg.
    async fn fetch_kept_share(
        &self,
        releaser_url: &str,
        name: &str,
        attestation_jwt: &str,
        encryption_key_der: &[u8],
        xwing: Option<&occam_shared::secret_wrap::XWingSecretKey>,
        mlkem1024p384: Option<&occam_shared::secret_wrap::MlKem1024P384SecretKey>,
    ) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        // The key the releaser must wrap to: the one this enclave's quote
        // committed to. A releaser that answers in the clear is refused.
        let pubkey = crate::bootstrap::enrollment::encryption_public_point(encryption_key_der)
            .map_err(|e| AgentError::BootstrapFailed {
                reason: format!("could not derive this enclave's public key: {e}"),
            })?;

        // And, with an X-Wing key (2026-10-24), that key too: a releaser of
        // the SDK from that lot wraps to it with v2 (the key the result names
        // in `enclave_encryption_key_xwing`); an older one reads the P-256
        // key alone and wraps v1.
        let mut request = serde_json::json!({
            "name": name,
            "attestation_jwt": attestation_jwt,
            "recipient_pubkey_b64": occam_shared::crypto::base64url_encode(&pubkey),
        });
        if let Some(x) = xwing {
            request["recipient_pubkey_xwing_b64"] =
                serde_json::json!(occam_shared::crypto::base64url_encode(&x.public_key()));
        }
        // And the MLKEM1024-P384 key (2026-12-02, lot PQ-4-KEM): a releaser
        // of the SDK from that lot wraps to it with v3 (the key the result
        // names in `enclave_encryption_key_mlkem1024p384`).
        if let Some(k) = mlkem1024p384 {
            request["recipient_pubkey_mlkem1024p384_b64"] =
                serde_json::json!(occam_shared::crypto::base64url_encode(&k.public_key()));
        }
        let resp = self
            .http_client
            .post(format!("{}/share", releaser_url.trim_end_matches('/')))
            .json(&request)
            .send()
            .await
            .map_err(|_| AgentError::BootstrapFailed {
                reason: format!("the share releaser at {releaser_url} did not answer"),
            })?;

        if !resp.status().is_success() {
            return Err(AgentError::BootstrapFailed {
                reason: format!(
                    "the share releaser refused (HTTP {}). It verifies the EAT \
                     itself, so a refusal here is its verdict and not this \
                     control plane's",
                    resp.status()
                ),
            });
        }

        let parsed: ShareResponse = crate::http_limits::json_capped(resp, crate::http_limits::RELEASE_MAX).await.map_err(|e| AgentError::BootstrapFailed {
            reason: format!("the releaser's answer was not usable: {e}"),
        })?;

        kept_share_keys(&parsed, name, encryption_key_der, xwing, mlkem1024p384)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> Result<String, AgentError> {
        checked_releaser_nonce(serde_json::from_str(body).expect("the releaser's JSON shape"))
    }

    #[test]
    fn the_reference_releasers_answer_is_accepted() {
        // The shape tools/share-releaser.py writes: 32 bytes, base64url.
        let n = occam_shared::crypto::base64url_encode(&[0xA5; 32]);
        let body = format!(r#"{{"nonce":"{n}","expires_in":300}}"#);
        assert_eq!(parse(&body).expect("accepted"), n);
    }

    #[test]
    fn a_releaser_nonce_a_result_should_not_carry_is_refused_before_attesting() {
        assert!(parse(r#"{"nonce":""}"#).is_err());
        assert!(
            parse(r#"{"nonce":"c2hvcnQ"}"#).is_err(),
            "5 bytes is below RFC 9711's 8"
        );
        assert!(parse(r#"{"nonce":"has spaces and \"quotes\""}"#).is_err());
    }

    /// Every vector of the shared fixture: a releaser's nonce gets the
    /// verdict of `occam_shared::relying_party_nonce`, the bound api-gw holds
    /// `POST /v1/attest` to, and a refusal states the bound (2026-10-06).
    #[test]
    fn a_releasers_nonce_is_held_to_the_shared_bound() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../control-plane/shared/tests/fixtures/relying_party_nonce.json"
        ))
        .expect("the fixture is JSON");
        for case in fixture["vectors"].as_array().expect("vectors") {
            let nonce = case["nonce"].as_str().expect("a nonce");
            let body = serde_json::json!({ "nonce": nonce, "expires_in": 300 }).to_string();
            match parse(&body) {
                Ok(got) if case["refusal"].is_null() => assert_eq!(got, nonce),
                Err(AgentError::BootstrapFailed { reason }) if !case["refusal"].is_null() => {
                    assert!(reason.contains("11 to 86 characters"), "{reason}");
                }
                other => panic!("{nonce:?}: {other:?}"),
            }
        }
    }

    /// An enclave encryption key in the form the agent holds it (PKCS#8
    /// DER), and its public point as the releaser receives it.
    fn enclave_key(scalar: u8) -> (Vec<u8>, Vec<u8>) {
        use p256::pkcs8::EncodePrivateKey as _;
        let secret = p256::SecretKey::from_slice(&[scalar; 32]).expect("a valid P-256 scalar");
        let der = secret
            .to_pkcs8_der()
            .expect("PKCS#8 encoding")
            .as_bytes()
            .to_vec();
        let point = crate::bootstrap::enrollment::encryption_public_point(&der)
            .expect("the public point of a key just made");
        (der, point)
    }

    /// A releaser's answer, parsed from JSON the way `fetch_kept_share`
    /// parses the body, so the field names are exercised too.
    fn answer(body: &serde_json::Value) -> ShareResponse {
        serde_json::from_value(body.clone()).expect("the releaser's JSON shape")
    }

    /// The answer `tools/share-releaser.py` writes: `{"wrapped": …}`.
    #[test]
    fn a_wrapped_share_is_unwrapped_with_the_enclave_key() {
        let (der, point) = enclave_key(0x11);
        let wrapped = occam_shared::secret_wrap::wrap(&point, b"kept share").expect("wrap");
        let share = kept_share(
            &answer(&serde_json::json!({ "wrapped": wrapped })),
            "s",
            &der,
        )
        .expect("the wrapped form is accepted");
        assert_eq!(share.as_slice(), b"kept share");
    }

    /// PQ-2 (2026-10-24): a share wrapped with v2 to the X-Wing key opens
    /// with it; without the X-Wing key it does not. A v1 share beside the
    /// X-Wing key is a downgrade, refused since S-WRAPV1 (2026-11-07); it
    /// opens only for an enclave that holds no X-Wing key.
    #[test]
    fn a_v2_share_is_unwrapped_with_the_x_wing_key() {
        let (der, point) = enclave_key(0x11);
        let x = occam_shared::secret_wrap::XWingSecretKey::from_seed([0x44; 32]);
        let v2 = occam_shared::secret_wrap::wrap_v2(&x.public_key(), b"kept share").expect("wrap");
        let body = serde_json::json!({ "wrapped": v2 });
        let share = kept_share_keys(&answer(&body), "s", &der, Some(&x), None).expect("the v2 form opens");
        assert_eq!(share.as_slice(), b"kept share");
        assert!(kept_share_keys(&answer(&body), "s", &der, None, None).is_err(), "v2 without the X-Wing key");
        let v1 = occam_shared::secret_wrap::wrap(&point, b"kept share").expect("wrap");
        let v1 = answer(&serde_json::json!({ "wrapped": v1 }));
        let err = kept_share_keys(&v1, "s", &der, Some(&x), None).expect_err("a v1 form beside an X-Wing key");
        assert!(format!("{err:?}").contains("downgrade"), "{err:?}");
        let share = kept_share_keys(&v1, "s", &der, None, None).expect("v1 without an X-Wing key");
        assert_eq!(share.as_slice(), b"kept share");
    }

    /// PQ-4-KEM (2026-12-02): a v3 share opens with the MLKEM1024-P384 key;
    /// a v2 or v1 share to an enclave that holds one is a downgrade.
    #[test]
    fn a_v3_share_is_unwrapped_with_the_mlkem1024_p384_key() {
        let (der, point) = enclave_key(0x12);
        let x = occam_shared::secret_wrap::XWingSecretKey::from_seed([0x45; 32]);
        let k = occam_shared::secret_wrap::MlKem1024P384SecretKey::from_seed([0x46; 32]);
        let v3 = occam_shared::secret_wrap::wrap_v3(&k.public_key(), b"kept share").expect("wrap");
        let body = serde_json::json!({ "wrapped": v3 });
        let share = kept_share_keys(&answer(&body), "s", &der, Some(&x), Some(&k)).expect("the v3 form opens");
        assert_eq!(share.as_slice(), b"kept share");
        assert!(kept_share_keys(&answer(&body), "s", &der, Some(&x), None).is_err(), "v3 without its key");
        for weaker in [
            serde_json::json!({ "wrapped": occam_shared::secret_wrap::wrap_v2(&x.public_key(), b"kept share").expect("wrap") }),
            serde_json::json!({ "wrapped": occam_shared::secret_wrap::wrap(&point, b"kept share").expect("wrap") }),
        ] {
            let err = kept_share_keys(&answer(&weaker), "s", &der, Some(&x), Some(&k)).expect_err("a weaker form");
            assert!(format!("{err:?}").contains("downgrade"), "{err:?}");
        }
    }

    /// The path this refuses since 2026-09-28: a plain share, which this
    /// agent used to decode and use.
    #[test]
    fn a_share_released_in_the_clear_is_refused() {
        let (der, _) = enclave_key(0x11);
        let plain = occam_shared::crypto::base64url_encode(b"kept share");
        let err = kept_share(
            &answer(&serde_json::json!({ "share_b64": plain })),
            "s",
            &der,
        )
        .expect_err("a plain share must be refused");
        assert!(format!("{err:?}").contains("in the clear"), "{err:?}");
    }

    /// A `wrapped` beside a `share_b64` does not rescue it: the plaintext was
    /// on the wire all the same.
    #[test]
    fn a_plain_share_beside_a_wrapped_one_is_still_refused() {
        let (der, point) = enclave_key(0x11);
        let wrapped = occam_shared::secret_wrap::wrap(&point, b"kept share").expect("wrap");
        let plain = occam_shared::crypto::base64url_encode(b"kept share");
        let body = serde_json::json!({ "wrapped": wrapped, "share_b64": plain });
        assert!(kept_share(&answer(&body), "s", &der).is_err());
    }

    #[test]
    fn an_answer_with_no_wrapped_share_is_refused() {
        let (der, _) = enclave_key(0x11);
        assert!(kept_share(&answer(&serde_json::json!({})), "s", &der).is_err());
    }

    /// Wrapped, but to somebody else's key: refused, not returned as bytes.
    #[test]
    fn a_share_wrapped_to_another_key_is_refused() {
        let (der, _) = enclave_key(0x11);
        let (_, other_point) = enclave_key(0x22);
        let wrapped = occam_shared::secret_wrap::wrap(&other_point, b"kept share").expect("wrap");
        let body = serde_json::json!({ "wrapped": wrapped });
        assert!(kept_share(&answer(&body), "s", &der).is_err());
    }

    /// The key mode `customer` (2026-10-30): the value comes from the
    /// releaser whole, wrapped to the enclave's key, and the control plane
    /// is never asked to release anything.
    #[tokio::test]
    async fn the_customer_releaser_alone_gives_the_whole_value() {
        let (der, point) = enclave_key(0x11);
        let wrapped = occam_shared::secret_wrap::wrap(&point, b"the whole key").expect("wrap");
        let releaser = crate::test_http::serve(vec![(
            "/share",
            "200 OK",
            serde_json::json!({ "wrapped": wrapped }).to_string(),
        )])
        .await;
        let cp = crate::test_http::serve(vec![(
            "/v1/secrets/",
            "200 OK",
            serde_json::json!({ "wrapped": wrapped, "is_share": false }).to_string(),
        )])
        .await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
            .with_source(crate::config::SecretSource::CustomerReleaser);
        let secret = client.claim("img-root", "eat", &der).await.expect("released");
        assert_eq!(secret.as_slice(), b"the whole key");
        assert_eq!(releaser.asked(), vec!["/share".to_owned()]);
        assert!(cp.asked().is_empty(), "oCCAM asked to release: {:?}", cp.asked());
        let body = releaser.body_of("/share").expect("the request");
        assert_eq!(body["name"], "img-root");
        assert_eq!(
            body["recipient_pubkey_b64"],
            occam_shared::crypto::base64url_encode(&point)
        );
    }

    /// The customer mode refuses the releaser's value in the clear, as a
    /// kept share is refused, and does not fall back to oCCAM.
    #[tokio::test]
    async fn the_customer_releaser_answering_in_the_clear_is_refused() {
        let (der, _) = enclave_key(0x11);
        let releaser = crate::test_http::serve(vec![(
            "/share",
            "200 OK",
            serde_json::json!({ "share_b64": occam_shared::crypto::base64url_encode(b"k") })
                .to_string(),
        )])
        .await;
        let cp = crate::test_http::serve(vec![]).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
            .with_source(crate::config::SecretSource::CustomerReleaser);
        let err = client.claim("img-root", "eat", &der).await.expect_err("refused");
        assert!(format!("{err:?}").contains("in the clear"), "{err:?}");
        { let left = &cp.asked(); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    /// Without a releaser the customer mode names the setting; nothing is
    /// asked of oCCAM.
    #[tokio::test]
    async fn the_customer_mode_without_a_releaser_is_refused() {
        let (der, _) = enclave_key(0x11);
        let cp = crate::test_http::serve(vec![]).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, None)
            .with_source(crate::config::SecretSource::CustomerReleaser);
        let err = client.claim("img-root", "eat", &der).await.expect_err("refused");
        assert!(format!("{err:?}").contains("OCCAM_SHARE_RELEASER_URL"), "{err:?}");
        { let left = &cp.asked(); assert!(left.is_empty(), "not empty: {left:?}"); }
    }

    fn committed(name: &str, value: &[u8]) -> occam_shared::key_commitment::Commitments {
        let c = occam_shared::key_commitment::commitment(name, value).expect("short");
        occam_shared::key_commitment::Commitments::parse(&format!(
            "{name}={}",
            occam_shared::key_commitment::to_hex(&c)
        ))
        .expect("list")
    }

    /// S-KEYCOMMIT: the customer's releaser (or a host in its place) answers
    /// a value wrapped to this enclave's public key: anyone can. A value whose
    /// commitment is not the measured one is refused; the committed one passes.
    #[tokio::test]
    async fn keycommit_a_substituted_customer_value_is_refused() {
        let (der, point) = enclave_key(0x11);
        let forged = occam_shared::secret_wrap::wrap(&point, b"the host's key").expect("wrap");
        let releaser = crate::test_http::serve(vec![(
            "/share",
            "200 OK",
            serde_json::json!({ "wrapped": forged }).to_string(),
        )])
        .await;
        let cp = crate::test_http::serve(vec![]).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
            .with_source(crate::config::SecretSource::CustomerReleaser)
            .with_commitments(committed("img-data", b"the builder's key"));
        let err = client.claim("img-data", "eat", &der).await.expect_err("refused");
        assert!(format!("{err:?}").contains("not the one this image was built with"), "{err:?}");

        let genuine = occam_shared::secret_wrap::wrap(&point, b"the builder's key").expect("wrap");
        let releaser = crate::test_http::serve(vec![(
            "/share",
            "200 OK",
            serde_json::json!({ "wrapped": genuine }).to_string(),
        )])
        .await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
            .with_source(crate::config::SecretSource::CustomerReleaser)
            .with_commitments(committed("img-data", b"the builder's key"));
        let secret = client.claim("img-data", "eat", &der).await.expect("the committed value");
        assert_eq!(secret.as_slice(), b"the builder's key");
    }

    /// S-KEYCOMMIT: a split value is held to its commitment once recombined:
    /// a kept share the host chose makes another value, refused.
    #[tokio::test]
    async fn keycommit_a_substituted_kept_share_is_refused() {
        let (der, point) = enclave_key(0x11);
        let held = [0x0fu8; 8];
        let kept = [0xf0u8; 8];
        let whole: Vec<u8> = held.iter().zip(kept).map(|(a, b)| a ^ b).collect();
        let wrapped_held = occam_shared::secret_wrap::wrap(&point, &held).expect("wrap");
        let cp = crate::test_http::serve(vec![(
            "/v1/secrets/",
            "200 OK",
            serde_json::json!({ "wrapped": wrapped_held, "is_share": true }).to_string(),
        )])
        .await;
        for (share, ok) in [([0xf0u8; 8], true), ([0xaau8; 8], false)] {
            let wrapped_kept = occam_shared::secret_wrap::wrap(&point, &share).expect("wrap");
            let releaser = crate::test_http::serve(vec![(
                "/share",
                "200 OK",
                serde_json::json!({ "wrapped": wrapped_kept }).to_string(),
            )])
            .await;
            let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
                .with_commitments(committed("img-data", &whole));
            let got = client.claim("img-data", "eat", &der).await;
            assert_eq!(got.is_ok(), ok, "{got:?}");
        }
    }

    const SPLIT_FIXTURE: &str = include_str!("../../../control-plane/shared/tests/fixtures/split_signature.json");

    /// The split guard of an image that pins the fixture's tenant key, and
    /// the fixture's first signed value: its stored name, envelope, payload.
    fn split_pinned() -> (std::sync::Arc<crate::split_value::Guard>, String, Vec<u8>, Vec<u8>) {
        let v: serde_json::Value = serde_json::from_str(SPLIT_FIXTURE).expect("JSON");
        let signer = v["pinned_thumbprint"].as_str().expect("thumbprint").to_owned();
        let guard = crate::split_value::Guard::from_vars(
            |k| (k == occam_shared::split_signature::SIGNER_VAR).then(|| signer.clone()),
            None,
        )
        .expect("a pin");
        let c = &v["accepted"][0];
        let hex = c["payload_hex"].as_str().expect("hex");
        let payload = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect();
        (
            std::sync::Arc::new(guard),
            c["stored_name"].as_str().expect("name").to_owned(),
            c["envelope"].as_str().expect("envelope").as_bytes().to_vec(),
            payload,
        )
    }

    /// The control plane answering `held` (wrapped to `point`, `is_share`),
    /// the releaser answering `kept`.
    async fn split_servers(
        point: &[u8],
        held: &[u8],
        kept: &[u8],
        is_share: bool,
    ) -> (crate::test_http::Stub, crate::test_http::Stub) {
        let cp = crate::test_http::serve(vec![(
            "/v1/secrets/",
            "200 OK",
            serde_json::json!({ "wrapped": occam_shared::secret_wrap::wrap(point, held).expect("wrap"), "is_share": is_share })
                .to_string(),
        )])
        .await;
        let releaser = crate::test_http::serve(vec![(
            "/share",
            "200 OK",
            serde_json::json!({ "wrapped": occam_shared::secret_wrap::wrap(point, kept).expect("wrap") }).to_string(),
        )])
        .await;
        (cp, releaser)
    }

    /// S-SPLITCOMMIT: on an image that pins the tenant's key, a split value
    /// no commitment names is recombined, verified, and its payload alone
    /// returned.
    #[tokio::test]
    async fn split_signed_a_signed_split_value_gives_its_payload() {
        let (der, point) = enclave_key(0x11);
        let (guard, name, env, payload) = split_pinned();
        let shares = occam_shared::secret_split::split(&env).expect("splits");
        let (cp, releaser) = split_servers(&point, &shares.held, &shares.kept, true).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url)).with_split_values(guard);
        let got = client.claim(&name, "eat", &der).await.expect("signed");
        assert_eq!(got.as_slice(), payload.as_slice());
    }

    /// S-SPLITCOMMIT, finding X-a31fbb6838: the operator wraps its share XOR
    /// a delta to the enclave's public key, so the enclave recombines the
    /// value XOR that delta. Taken unchanged on an image that pins no key
    /// (built before), refused on one that does.
    #[tokio::test]
    async fn split_signed_the_operators_xor_delta_is_refused() {
        let (der, point) = enclave_key(0x11);
        let (guard, name, env, _) = split_pinned();
        let shares = occam_shared::secret_split::split(&env).expect("splits");
        let at = env.windows(8).position(|w| w == b"payload=").expect("a payload line") + 8 + 3;
        let mut held = shares.held.to_vec();
        held[at] ^= env[at] ^ if env[at] == b'A' { b'B' } else { b'A' };
        let (cp, releaser) = split_servers(&point, &held, &shares.kept, true).await;
        let before = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url));
        let changed = before.claim(&name, "eat", &der).await.expect("an image built before takes it");
        assert_ne!(changed.as_slice(), env.as_slice());
        let (cp, releaser) = split_servers(&point, &held, &shares.kept, true).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url)).with_split_values(guard);
        let err = client.claim(&name, "eat", &der).await.expect_err("refused");
        assert!(format!("{err:?}").contains("S-SPLITCOMMIT"), "{err:?}");
    }

    /// S-SPLITCOMMIT: the operator answering `is_share: false` with a value
    /// of its own skips the recombination; refused all the same.
    #[tokio::test]
    async fn split_signed_a_whole_value_the_operator_chose_is_refused() {
        let (der, point) = enclave_key(0x11);
        let (guard, name, _, _) = split_pinned();
        let (cp, releaser) = split_servers(&point, b"api-token=the-operator's\n", b"x", false).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url)).with_split_values(guard);
        let err = client.claim(&name, "eat", &der).await.expect_err("refused");
        assert!(format!("{err:?}").contains("unsigned value"), "{err:?}");
    }

    /// S-SPLITCOMMIT: a committed name keeps its commitment check, its value
    /// raw (the builder commits to the value, never to an envelope).
    #[tokio::test]
    async fn split_signed_a_committed_name_keeps_its_commitment() {
        let (der, point) = enclave_key(0x11);
        let (guard, _, _, _) = split_pinned();
        let shares = occam_shared::secret_split::split(b"the builder's key").expect("splits");
        let (cp, releaser) = split_servers(&point, &shares.held, &shares.kept, true).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, Some(&releaser.url))
            .with_split_values(guard)
            .with_commitments(committed("img-data", b"the builder's key"));
        let got = client.claim("img-data", "eat", &der).await.expect("committed");
        assert_eq!(got.as_slice(), b"the builder's key");
    }

    /// S-KEYCOMMIT: a name no commitment carries is claimed as before (a pod
    /// secret, an uncommitted application secret).
    #[test]
    fn keycommit_an_uncommitted_name_passes_unchanged() {
        let list = committed("img-data", b"k");
        let v = held_to_commitment(&list, "img-pod-x", Zeroizing::new(b"anything".to_vec())).expect("passes");
        assert_eq!(v.as_slice(), b"anything");
        assert!(held_to_commitment(&list, "img-data", Zeroizing::new(b"j".to_vec())).is_err());
        assert!(held_to_commitment(&list, "img-data", Zeroizing::new(b"k".to_vec())).is_ok());
    }

    // ---- the key mode okms (docs/specs/okms-attested-release.html) ----------

    use crate::okms_source::{test_fixture, test_recipient, test_unhex};

    fn okms_config(url: &str, key_id: &str, blobs: &[(&str, &str)]) -> crate::config::OkmsConfig {
        crate::config::OkmsConfig {
            url: url.to_owned(),
            key_id: key_id.to_owned(),
            blobs: blobs.iter().map(|(n, b)| ((*n).to_owned(), (*b).to_owned())).collect(),
            ca: Vec::new(),
        }
    }

    fn commitments_of(name: &str, commitment: &serde_json::Value) -> occam_shared::key_commitment::Commitments {
        commitment.as_str().map_or_else(occam_shared::key_commitment::Commitments::default, |c| {
            occam_shared::key_commitment::Commitments::parse(&format!("{name}={c}")).expect("list")
        })
    }

    /// An OKMS stub answering one nonce and one decrypt for `vector`.
    async fn okms_stub(vector: &serde_json::Value) -> crate::test_http::Stub {
        let kid = vector["key_id"].as_str().expect("key_id");
        crate::test_http::serve(vec![
            (
                Box::leak(format!("/v1/servicekey/{kid}/nonce").into_boxed_str()),
                "200 OK",
                serde_json::json!({ "nonce": vector["nonce"], "expires_in": 300 }).to_string(),
            ),
            (
                Box::leak(format!("/v1/servicekey/{kid}/decrypt").into_boxed_str()),
                "200 OK",
                vector["answer"].to_string(),
            ),
        ])
        .await
    }

    /// The claim of `vector` through a stub, as the agent makes it: the
    /// nonce asked of OKMS, then the decrypt with it.
    async fn okms_claim(vector: &serde_json::Value) -> (Result<Zeroizing<Vec<u8>>, AgentError>, crate::test_http::Stub) {
        let f = test_fixture();
        let (der, _) = enclave_key(0x11);
        let key = test_recipient(&f, vector["recipient"].as_str().expect("recipient"));
        let name = vector["secret_name"].as_str().expect("secret_name");
        let okms = okms_stub(vector).await;
        let cp = crate::test_http::serve(vec![]).await;
        let client = SecretClient::new(reqwest::Client::new(), &cp.url, None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, vector["key_id"].as_str().expect("kid"), &[(name, "fakeokms1.blob")])))
            .with_commitments(commitments_of(name, &vector["commitment"]));
        let nonce = client.claim_nonce(name).await.expect("a nonce").expect("OKMS gives one");
        assert_eq!(nonce, vector["nonce"].as_str().expect("nonce"), "the nonce OKMS issued");
        let got = client.claim_keys_with_nonce(name, "the.result.jwt", Some(&nonce), &der, Some(&key), None).await;
        assert!(cp.asked().is_empty(), "oCCAM asked to release under okms: {:?}", cp.asked());
        (got, okms)
    }

    #[tokio::test]
    async fn okms_key_every_accepted_vector_is_claimed_whole() {
        let f = test_fixture();
        for a in f["accepted"].as_array().expect("accepted") {
            let (got, okms) = okms_claim(a).await;
            let value = got.unwrap_or_else(|e| panic!("{}: {e:?}", a["name"]));
            assert_eq!(value.to_vec(), test_unhex(a["plaintext_hex"].as_str().expect("pt")), "{}", a["name"]);
            // The decrypt body is SKR-OKMS-03's, nothing more: the blob, the
            // result, the nonce OKMS issued; no recipient key.
            let kid = a["key_id"].as_str().expect("kid");
            let body = okms.body_of(&format!("/v1/servicekey/{kid}/decrypt")).expect("the decrypt body");
            assert_eq!(
                body,
                serde_json::json!({
                    "ciphertext": "fakeokms1.blob",
                    "recipient": { "attestation": "the.result.jwt", "nonce": a["nonce"] },
                }),
                "{}",
                a["name"]
            );
            assert_eq!(okms.body_of(&format!("/v1/servicekey/{kid}/nonce")), Some(serde_json::json!({})));
            assert_eq!(
                okms.asked(),
                vec![format!("/v1/servicekey/{kid}/nonce"), format!("/v1/servicekey/{kid}/decrypt")]
            );
        }
    }

    #[tokio::test]
    async fn okms_key_every_refused_vector_is_refused_with_its_code() {
        let f = test_fixture();
        for r in f["refused"].as_array().expect("refused") {
            let (got, _) = okms_claim(r).await;
            let code = r["refusal"].as_str().expect("refusal");
            let err = got.expect_err(&format!("{} admitted", r["name"]));
            assert!(format!("{err:?}").contains(&format!("({code})")), "{}: {err:?}", r["name"]);
        }
    }

    /// OKMS's refusals are surfaced with their status and code; a 503 and a
    /// port nothing listens on are failures of the claim as the releaser's
    /// are (never read as oCCAM unreachable), which --claim-once exits 75 on.
    #[tokio::test]
    async fn okms_key_okms_refusals_and_outages_are_surfaced() {
        let f = test_fixture();
        let a = &f["accepted"][0];
        let kid = a["key_id"].as_str().expect("kid");
        let name = a["secret_name"].as_str().expect("name");
        let (der, _) = enclave_key(0x11);
        let key = test_recipient(&f, a["recipient"].as_str().expect("recipient"));
        for (status, code) in [
            ("403 Forbidden", "policy_not_satisfied"),
            ("403 Forbidden", "nonce_spent"),
            ("403 Forbidden", "attested_recipient_required"),
            ("503 Service Unavailable", "unavailable"),
        ] {
            let okms = crate::test_http::serve(vec![(
                Box::leak(format!("/v1/servicekey/{kid}/decrypt").into_boxed_str()),
                status,
                serde_json::json!({ "error": code, "message": "refused" }).to_string(),
            )])
            .await;
            let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
                .with_source(crate::config::SecretSource::Okms)
                .with_okms(Some(okms_config(&okms.url, kid, &[(name, "b")])))
                .with_commitments(commitments_of(name, &a["commitment"]));
            let err = client
                .claim_keys_with_nonce(name, "jwt", a["nonce"].as_str(), &der, Some(&key), None)
                .await
                .expect_err("refused");
            let shown = format!("{err:?}");
            assert!(matches!(err, AgentError::BootstrapFailed { .. }), "{shown}");
            assert!(shown.contains(&status[..3]) && shown.contains(code), "{shown}");
        }
        // Nothing listening: the nonce fails, as the releaser's does.
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config("http://127.0.0.1:9", kid, &[(name, "b")])));
        assert!(matches!(client.claim_nonce(name).await, Err(AgentError::BootstrapFailed { .. })));
        let okms = crate::test_http::serve(vec![(
            Box::leak(format!("/v1/servicekey/{kid}/nonce").into_boxed_str()),
            "503 Service Unavailable",
            "{}".to_owned(),
        )])
        .await;
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, kid, &[(name, "b")])));
        assert!(matches!(client.claim_nonce(name).await, Err(AgentError::BootstrapFailed { .. })));
        // A nonce a result may not carry is refused before any attestation.
        let okms = crate::test_http::serve(vec![(
            Box::leak(format!("/v1/servicekey/{kid}/nonce").into_boxed_str()),
            "200 OK",
            r#"{"nonce":"c2hvcnQ","expires_in":300}"#.to_owned(),
        )])
        .await;
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, kid, &[(name, "b")])));
        assert!(client.claim_nonce(name).await.is_err());
    }

    /// OKMS's client follows no redirect: a 307 to another host is a refusal
    /// naming its status, and the other host is never asked. And an answer
    /// longer than its bound is refused before it is buffered whole.
    #[tokio::test]
    async fn okms_key_no_redirect_is_followed_and_answers_are_bounded() {
        let f = test_fixture();
        let a = &f["accepted"][0];
        let kid = a["key_id"].as_str().expect("kid");
        let name = a["secret_name"].as_str().expect("name");
        let (der, _) = enclave_key(0x11);
        let key = test_recipient(&f, a["recipient"].as_str().expect("recipient"));
        let elsewhere = crate::test_http::serve(vec![(
            "/",
            "200 OK",
            serde_json::json!({ "nonce": a["nonce"], "expires_in": 300 }).to_string(),
        )])
        .await;
        let moved: &'static str = Box::leak(
            format!("307 Temporary Redirect
location: {}/v1/servicekey/{kid}/somewhere", elsewhere.url).into_boxed_str(),
        );
        let okms = crate::test_http::serve(vec![("/v1/servicekey/", moved, "{}".to_owned())]).await;
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, kid, &[(name, "b")])))
            .with_commitments(commitments_of(name, &a["commitment"]));
        let err = client.claim_nonce(name).await.expect_err("a redirect followed");
        assert!(format!("{err:?}").contains("HTTP 307"), "{err:?}");
        let err = client
            .claim_keys_with_nonce(name, "jwt", a["nonce"].as_str(), &der, Some(&key), None)
            .await
            .expect_err("a redirect followed");
        assert!(format!("{err:?}").contains("HTTP 307"), "{err:?}");
        assert!(elsewhere.asked().is_empty(), "the redirect's target asked: {:?}", elsewhere.asked());
        // An answer one byte over its bound: refused, never parsed.
        let pad = |n: usize| format!("{{\"pad\":\"{}\"}}", "a".repeat(n - 10));
        let over = pad(crate::okms_source::ANSWER_MAX + 1);
        assert_eq!(over.len(), crate::okms_source::ANSWER_MAX + 1);
        let nonce_over = pad(crate::okms_source::NONCE_ANSWER_MAX + 1);
        let okms = crate::test_http::serve(vec![
            (Box::leak(format!("/v1/servicekey/{kid}/nonce").into_boxed_str()), "200 OK", nonce_over),
            (Box::leak(format!("/v1/servicekey/{kid}/decrypt").into_boxed_str()), "200 OK", over),
        ])
        .await;
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, kid, &[(name, "b")])))
            .with_commitments(commitments_of(name, &a["commitment"]));
        let err = client.claim_nonce(name).await.expect_err("an unbounded nonce answer");
        assert!(format!("{err:?}").contains("TooLong"), "{err:?}");
        let err = client
            .claim_keys_with_nonce(name, "jwt", a["nonce"].as_str(), &der, Some(&key), None)
            .await
            .expect_err("an unbounded answer");
        assert!(format!("{err:?}").contains("TooLong"), "{err:?}");
    }

    /// A pod secret has no blob, a claim without its nonce or without an
    /// X-Wing key is refused before OKMS is asked anything.
    #[tokio::test]
    async fn okms_key_a_claim_okms_cannot_answer_is_refused_before_asking() {
        let f = test_fixture();
        let key = test_recipient(&f, f["accepted"][0]["recipient"].as_str().expect("recipient"));
        let (der, _) = enclave_key(0x11);
        let okms = crate::test_http::serve(vec![]).await;
        let client = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&okms.url, "6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7", &[("img-root", "b")])));
        let err = client.claim_keys_with_nonce("img-pod-x", "jwt", Some("bm9uY2Utbm9uY2U"), &der, Some(&key), None).await;
        assert!(format!("{err:?}").contains("no OKMS blob for img-pod-x"), "{err:?}");
        let err = client.claim_keys("img-root", "jwt", &der, Some(&key), None).await;
        assert!(format!("{err:?}").contains("nonce OKMS issued"), "{err:?}");
        let err = client.claim_keys_with_nonce("img-root", "jwt", Some("bm9uY2Utbm9uY2U"), &der, None, None).await;
        assert!(format!("{err:?}").contains("no_xwing_key"), "{err:?}");
        // A pod secret's nonce is refused from the configuration alone: OKMS
        // is not asked a nonce, so oCCAM is not asked an attestation.
        let err = client.claim_nonce("img-pod-x").await;
        assert!(format!("{err:?}").contains("no OKMS blob for img-pod-x (no_blob)"), "{err:?}");
        assert!(okms.asked().is_empty(), "OKMS asked: {:?}", okms.asked());
        // An okms source without any OKMS configured is refused too.
        let bare = SecretClient::new(reqwest::Client::new(), "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms);
        assert!(bare.claim_nonce("img-root").await.is_err());
    }

    /// Under okms a value no commitment names is refused; under the other
    /// sources it passes as before (`keycommit_an_uncommitted_name_passes_unchanged`).
    #[test]
    fn okms_key_an_uncommitted_value_is_refused_under_okms_only() {
        let list = committed("img-data", b"k");
        let err = held_to_commitment_okms(&list, "img-app", Zeroizing::new(b"v".to_vec())).expect_err("refused");
        assert!(format!("{err:?}").contains("(commitment_missing)"), "{err:?}");
        let err = held_to_commitment_okms(&list, "img-data", Zeroizing::new(b"j".to_vec())).expect_err("refused");
        assert!(format!("{err:?}").contains("(commitment_differs)"), "{err:?}");
        assert!(held_to_commitment_okms(&list, "img-data", Zeroizing::new(b"k".to_vec())).is_ok());
        assert!(held_to_commitment(&list, "img-app", Zeroizing::new(b"v".to_vec())).is_ok());
    }

    /// The bytes OKMS receives, read off the socket: the agent's mTLS client
    /// (here a client carrying a marker header) is never the one that asks
    /// OKMS, and no identity header goes out.
    #[tokio::test]
    async fn okms_key_okms_is_asked_with_its_own_client() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let f = test_fixture();
        let a = f["accepted"][0].clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = std::sync::Arc::clone(&heads);
        let answer = a["answer"].to_string();
        let nonce_body = serde_json::json!({ "nonce": a["nonce"], "expires_in": 300 }).to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let mut buf = vec![0u8; 65536];
                let mut got = Vec::new();
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                            .unwrap_or(0);
                        if got.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&got).into_owned();
                let body = if text.contains("/nonce ") { nonce_body.clone() } else { answer.clone() };
                seen.lock().expect("lock").push(text);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let mut marker = reqwest::header::HeaderMap::new();
        marker.insert("x-occam-mtls-client", reqwest::header::HeaderValue::from_static("yes"));
        let mtls = reqwest::Client::builder().default_headers(marker).build().expect("client");
        let name = a["secret_name"].as_str().expect("name");
        let (der, point) = enclave_key(0x11);
        let key = test_recipient(&f, a["recipient"].as_str().expect("recipient"));
        let client = SecretClient::new(mtls, "http://127.0.0.1:9", None)
            .with_source(crate::config::SecretSource::Okms)
            .with_okms(Some(okms_config(&url, a["key_id"].as_str().expect("kid"), &[(name, "fakeokms1.blob")])))
            .with_commitments(commitments_of(name, &a["commitment"]));
        let nonce = client.claim_nonce(name).await.expect("nonce").expect("some");
        client.claim_keys_with_nonce(name, "the.result.jwt", Some(&nonce), &der, Some(&key), None).await.expect("claimed");
        let heads = heads.lock().expect("lock").clone();
        assert_eq!(heads.len(), 2, "{heads:?}");
        let pubkey = occam_shared::crypto::base64url_encode(&point);
        let xwing = occam_shared::crypto::base64url_encode(&key.public_key());
        for h in &heads {
            let lower = h.to_ascii_lowercase();
            assert!(!lower.contains("x-occam-mtls-client"), "the mTLS client asked OKMS: {h}");
            for identity in ["x-client-cert", "ssl-client", "authorization", "recipient_pubkey"] {
                assert!(!lower.contains(identity), "{identity} sent to OKMS: {h}");
            }
            assert!(!h.contains(&pubkey) && !h.contains(&xwing), "a recipient key sent to OKMS: {h}");
        }
    }

    #[tokio::test]
    async fn no_releaser_means_no_nonce_is_asked_for() {
        let client = SecretClient::new(reqwest::Client::new(), "https://cp.invalid", None);
        assert!(client
            .releaser_nonce()
            .await
            .expect("no network touched")
            .is_none());
    }
}
