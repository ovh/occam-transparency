//! The tenant's gate-2 key, as the chain of its registrations (audit H2,
//! 2026-10-03).
//!
//! Gate 2 and the signed policy set are verified under the tenant's public
//! key. Until 2026-10-03 that key was read from `tenants.whitelist_pubkey`, a
//! column the application's database role may UPDATE, and the rule that a new
//! key must be signed by the outgoing one lived in the handler alone: whoever
//! held that role wrote a key of their own into the column, signed a policy
//! set and a whitelist with it, and everything verified.
//!
//! The key is now the last link of `whitelist_keys`, a table the application
//! may only INSERT into: the first link is the tenant's first registration
//! (unsigned - initial trust is the authenticated channel's, as it always
//! was), and every later link must carry a rotation signed by the key before
//! it ([`crate::whitelist_integrity::verify_key_rotation`]) at a strictly
//! greater epoch. A writer of the database can add a link and cannot sign it,
//! so the chain fails rather than move. `tenants.whitelist_pubkey` stays as a
//! cache for listings and is held to the chain: a column that disagrees is a
//! refusal, never a key.
//!
//! One function for every reader - policy-engine, the gate-2 check at
//! enrolment, api-gw's handlers - because two readings of where the key is
//! are how this came to be.

use uuid::Uuid;

/// One registration: the key, its epoch, and the outgoing key's signature
/// over the rotation (none for the first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLink {
    /// Strictly increasing along the chain.
    pub key_epoch: i64,
    /// SEC1 uncompressed P-256 point.
    pub pubkey: Vec<u8>,
    /// `None` only for the first link.
    pub rotation_signature: Option<Vec<u8>>,
}

/// Why the chain does not give a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The first link carries a rotation signature: there was no key before
    /// it to sign anything.
    #[error("the first whitelist key (epoch {0}) carries a rotation signature: nothing preceded it")]
    FirstLinkSigned(i64),
    /// A later link carries no rotation signature.
    #[error("whitelist key epoch {0} replaces a key and carries no rotation signature")]
    UnsignedRotation(i64),
    /// Epochs do not increase.
    #[error("whitelist key epoch {0} does not follow the epoch before it")]
    EpochNotIncreasing(i64),
    /// The rotation does not verify under the outgoing key.
    #[error("whitelist key epoch {0} is not signed by the key before it")]
    BadRotation(i64),
    /// `tenants.whitelist_pubkey` is not the chain's key.
    #[error("tenants.whitelist_pubkey is not the key its signed chain ends with")]
    ColumnDiffers,
}

/// The key in force and its epoch, or `None` when the tenant has registered
/// none. `links` in any order; they are sorted by epoch here.
///
/// # Errors
///
/// [`ChainError`]: the chain does not hold, and no key is given.
pub fn current_key(tenant_id: Uuid, links: &[KeyLink]) -> Result<Option<(Vec<u8>, i64)>, ChainError> {
    let mut sorted: Vec<&KeyLink> = links.iter().collect();
    sorted.sort_by_key(|l| l.key_epoch);
    let mut current: Option<&KeyLink> = None;
    for link in sorted {
        match current {
            None => {
                if link.rotation_signature.is_some() {
                    return Err(ChainError::FirstLinkSigned(link.key_epoch));
                }
            }
            Some(prev) => {
                if link.key_epoch <= prev.key_epoch {
                    return Err(ChainError::EpochNotIncreasing(link.key_epoch));
                }
                let sig = link
                    .rotation_signature
                    .as_deref()
                    .ok_or(ChainError::UnsignedRotation(link.key_epoch))?;
                crate::whitelist_integrity::verify_key_rotation(
                    &prev.pubkey,
                    &link.pubkey,
                    tenant_id,
                    link.key_epoch,
                    sig,
                )
                .map_err(|_| ChainError::BadRotation(link.key_epoch))?;
            }
        }
        current = Some(link);
    }
    Ok(current.map(|l| (l.pubkey.clone(), l.key_epoch)))
}

/// [`current_key`], held to the column a reader also has in hand: a column
/// that names a key the chain does not end with is refused.
///
/// # Errors
///
/// [`ChainError`].
pub fn trusted_key(
    tenant_id: Uuid,
    links: &[KeyLink],
    column: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, i64)>, ChainError> {
    let chained = current_key(tenant_id, links)?;
    // Both ways: a column set to NULL under a registered chain would make a
    // reader that asks only "has this tenant a key?" treat it as unsigned.
    match (&chained, column) {
        (Some((key, _)), Some(col)) if key.as_slice() == col => Ok(chained),
        (None, None) => Ok(None),
        _ => Err(ChainError::ColumnDiffers),
    }
}

/// The query every reader runs, so there is one.
pub const LINKS_QUERY: &str =
    "SELECT key_epoch, pubkey, rotation_signature FROM whitelist_keys WHERE tenant_id = $1 ORDER BY key_epoch";

/// The tenant's links, read.
///
/// # Errors
///
/// The database's.
pub async fn read_links(pool: &sqlx::PgPool, tenant_id: Uuid) -> Result<Vec<KeyLink>, sqlx::Error> {
    let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> =
        sqlx::query_as(LINKS_QUERY).bind(tenant_id).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(key_epoch, pubkey, rotation_signature)| KeyLink {
            key_epoch,
            pubkey,
            rotation_signature,
        })
        .collect())
}

/// Why [`read_trusted_key`] gives no key: its query failed, or the chain it
/// read does not hold (2026-10-07).
///
/// Two answers that mean opposite things to a caller. A query that failed -
/// the pool timed out, the connection dropped, PostgreSQL refused the
/// statement - decides nothing about the tenant's key: a transient fault, a
/// 503 for a caller to retry. A chain that was read and does not hold is the
/// verdict this module exists for. Until this type both were one `String`,
/// so a blip on the chain's query read as a chain that does not hold: through
/// `policy_set_store` a signing tenant's attestations became `pass: false` and
/// its enclaves `stale`, where every other read of that load was already a
/// transient fault (review of lot S-FLOOR, 2026-10-06).
///
/// The text is the one the `String` carried, for either cause, so every log
/// line and every message built from it reads the same.
#[derive(Debug, thiserror::Error)]
pub enum KeyReadError {
    /// The links could not be read; nothing was decided about the chain.
    #[error("whitelist_keys: {0}")]
    Query(#[source] sqlx::Error),
    /// The links were read, and they do not give a key.
    #[error(transparent)]
    Chain(#[from] ChainError),
}

impl KeyReadError {
    /// Whether the read failed without judging the chain: a transient fault,
    /// never a refusal.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Query(_))
    }
}

/// Read the chain and judge it against `column`, as every reader must.
///
/// # Errors
///
/// [`KeyReadError::Query`] when the links could not be read,
/// [`KeyReadError::Chain`] when they do not give a key.
pub async fn read_trusted_key(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    column: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, i64)>, KeyReadError> {
    let links = read_links(pool, tenant_id).await.map_err(KeyReadError::Query)?;
    trusted_key(tenant_id, &links, column).map_err(|e| {
        tracing::error!(%tenant_id, error = %e, "the tenant's whitelist key chain does not hold; refusing");
        KeyReadError::Chain(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).expect("a scalar")
    }

    fn sec1(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn rotate(tenant: Uuid, from: &SigningKey, to: &SigningKey, epoch: i64) -> Vec<u8> {
        let msg = crate::whitelist_integrity::key_rotation_signing_input(tenant, epoch, &sec1(from), &sec1(to));
        let sig: Signature = from.sign(&msg);
        sig.to_bytes().to_vec()
    }

    fn chain(tenant: Uuid) -> (Vec<KeyLink>, SigningKey, SigningKey) {
        let (a, b) = (key(7), key(9));
        let links = vec![
            KeyLink { key_epoch: 1, pubkey: sec1(&a), rotation_signature: None },
            KeyLink { key_epoch: 2, pubkey: sec1(&b), rotation_signature: Some(rotate(tenant, &a, &b, 2)) },
        ];
        (links, a, b)
    }

    #[test]
    fn the_last_signed_link_is_the_key() {
        let t = Uuid::new_v4();
        let (links, _, b) = chain(t);
        assert_eq!(current_key(t, &links), Ok(Some((sec1(&b), 2))));
        assert_eq!(current_key(t, &[]), Ok(None));
    }

    #[test]
    fn a_link_added_without_the_outgoing_key_is_refused() {
        // A writer of the database inserts a key of their own at a greater
        // epoch and signs the rotation with it: the chain fails, not moves.
        let t = Uuid::new_v4();
        let (mut links, _, b) = chain(t);
        let mallory = key(13);
        links.push(KeyLink {
            key_epoch: 3,
            pubkey: sec1(&mallory),
            rotation_signature: Some(rotate(t, &mallory, &mallory, 3)),
        });
        assert_eq!(current_key(t, &links), Err(ChainError::BadRotation(3)));
        let _ = b;
    }

    #[test]
    fn an_unsigned_rotation_is_refused() {
        let t = Uuid::new_v4();
        let (mut links, _, _) = chain(t);
        links.push(KeyLink { key_epoch: 3, pubkey: sec1(&key(13)), rotation_signature: None });
        assert_eq!(current_key(t, &links), Err(ChainError::UnsignedRotation(3)));
    }

    #[test]
    fn a_rotation_signed_for_another_tenant_is_refused() {
        let t = Uuid::new_v4();
        let (a, b) = (key(7), key(9));
        let links = vec![
            KeyLink { key_epoch: 1, pubkey: sec1(&a), rotation_signature: None },
            KeyLink { key_epoch: 2, pubkey: sec1(&b), rotation_signature: Some(rotate(Uuid::new_v4(), &a, &b, 2)) },
        ];
        assert_eq!(current_key(t, &links), Err(ChainError::BadRotation(2)));
    }

    #[test]
    fn a_signed_first_link_is_refused() {
        let t = Uuid::new_v4();
        let a = key(7);
        let links = vec![KeyLink { key_epoch: 1, pubkey: sec1(&a), rotation_signature: Some(vec![1; 64]) }];
        assert_eq!(current_key(t, &links), Err(ChainError::FirstLinkSigned(1)));
    }

    #[test]
    fn a_column_other_than_the_chains_key_is_refused() {
        // The attack of audit H2: the column rewritten to another key.
        let t = Uuid::new_v4();
        let (links, a, b) = chain(t);
        assert_eq!(trusted_key(t, &links, Some(&sec1(&b))), Ok(Some((sec1(&b), 2))));
        assert_eq!(trusted_key(t, &links, Some(&sec1(&a))), Err(ChainError::ColumnDiffers));
        assert_eq!(trusted_key(t, &[], Some(&sec1(&a))), Err(ChainError::ColumnDiffers));
        // NULLed under a registered chain: refused, never read as "unsigned".
        assert_eq!(trusted_key(t, &links, None), Err(ChainError::ColumnDiffers));
        assert_eq!(trusted_key(t, &[], None), Ok(None));
    }

    /// The two causes keep the text the `String` carried, and only the query
    /// is transient (2026-10-07).
    #[test]
    fn a_failed_query_and_a_chain_that_does_not_hold_are_told_apart() {
        let query = KeyReadError::Query(sqlx::Error::PoolTimedOut);
        assert!(query.is_transient());
        assert_eq!(query.to_string(), format!("whitelist_keys: {}", sqlx::Error::PoolTimedOut));
        for refused in [ChainError::ColumnDiffers, ChainError::BadRotation(3), ChainError::UnsignedRotation(2)] {
            let chain = KeyReadError::from(refused.clone());
            assert!(!chain.is_transient(), "{chain}");
            assert_eq!(chain.to_string(), refused.to_string());
        }
    }

    /// Over a database that does not answer, the read is a failed query -
    /// transient - and never a chain that does not hold. Until 2026-10-07
    /// both were one `String`, and the caller could not tell them apart.
    ///
    /// To watch it fail: map the failed read of the links to
    /// `KeyReadError::Chain` in `read_trusted_key`.
    #[tokio::test]
    async fn a_database_that_does_not_answer_is_a_failed_query_not_a_refusal() {
        // `connect_lazy` opens nothing at construction; the first query dials
        // 127.0.0.1:1 and is refused until `acquire_timeout`.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        let refused = read_trusted_key(&pool, Uuid::new_v4(), None)
            .await
            .expect_err("no database answered");
        assert!(matches!(refused, KeyReadError::Query(_)), "{refused:?}");
        assert!(refused.is_transient());
    }
}
