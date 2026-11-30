//! Gate 2's read: the signed whitelist set, read and verified in one place.
//!
//! # Why this module exists
//!
//! Gate 2 - the set of approved measurements the **tenant** signs with a key
//! oCCAM never holds - was checked in three places, each with its own copy
//! of the same three SQL reads around the one shared verification
//! ([`crate::whitelist_integrity::verify_set_signature`] over
//! [`crate::whitelist_integrity::set_message`]):
//!
//! - enrollment-svc's `gate_two`, which decides an enrolment;
//! - api-gw's `GET /whitelist/signature`, which tells an operator whether the
//!   signature still matches the rows before they demand it;
//! - api-gw's `GET /tenants/:id/hardening`, which reports it.
//!
//! The verification was shared and the reads were not, so "the set the
//! tenant signed" was three queries that happened to agree. A fourth reader,
//! or a change to how a row is read (its length, 2026-09-28), had three
//! places to be made in. The reads are here now, with the verdict, and the
//! three callers keep only what differs between them: what each does with a
//! refusal.
//!
//! # What is pure and what is not
//!
//! [`parse_set`] and [`judge`] take bytes and decide; they are the tested
//! part. [`read_tenant`], [`read_set`] and [`verify_signed_set`] are the
//! three SQL reads, in the order every caller made them: the tenant row, the
//! whitelist rows, then the signature at the epoch in force. A malformed row
//! is decided **before** the signature is read, as all three callers did.
//!
//! # The recorded floor (2026-10-07, written, not built)
//!
//! A signature proves the tenant signed a set; it does not prove the set is
//! the newest. `tenants.whitelist_epoch` is the application's to write, so a
//! writer of the database could put an older epoch back with the rows that
//! set covered - a measurement since withdrawn among them - and gate 2
//! admitted it again: the older signature verifies over the older set. The
//! twin of the policy-set floor of `crate::policy_set_store`, for the other
//! set the tenant signs.
//!
//! The floor is recorded in `whitelist_epoch_floor`, which the application's
//! role may only append to (`SELECT, INSERT`). [`read_tenant`] reads it in the
//! statement that reads the epoch in force, so the two are one snapshot, and
//! [`verify_signed_set`] answers [`SetVerdict::Rollback`] for an epoch below
//! it before any row is read. [`put_in_force`], the transaction of
//! `POST /whitelist/signature`, records an epoch with the statement that puts
//! it in force and moves the epoch only forward - above the epoch in force
//! and above the floor; [`verify_signed_set`] records an epoch it found
//! holding above the floor, which an older build put in force without one.
//! The floor is never derived from `whitelist_signatures`: a signature stored
//! at an epoch never put in force would be a floor above the tenant's own set.
//!
//! # Fail closed
//!
//! Nothing here answers "admit". A missing signature, a row that is not a
//! measurement, a signature that does not verify and an epoch below the floor
//! are each a [`SetVerdict`] that is not [`SetVerdict::Holds`]; a failed read
//! is a [`ReadError`]. What a caller does with either - refuse an enrolment,
//! report `false`, answer 503 - is its own decision.

use sqlx::PgPool;
use uuid::Uuid;

use crate::policy_set_store::PutInForce;
use crate::whitelist_integrity::{set_message, verify_set_signature};
use crate::whitelist_key_chain::KeyReadError;
use crate::Measurement;

/// Gate 2's columns on the tenant row, and the floor recorded beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantGateTwo {
    /// `tenants.require_signed_whitelist`: whether an enrolment must satisfy
    /// gate 2.
    pub required: bool,
    /// The tenant's SEC1 P-256 point, from its signed key chain
    /// (`whitelist_key_chain`), if one is registered.
    pub public_key: Option<Vec<u8>>,
    /// The key's epoch: the chain's, or `tenants.whitelist_key_epoch` while
    /// the tenant has registered none - what a registration must exceed.
    pub key_epoch: i64,
    /// `tenants.whitelist_epoch`: the epoch of the signature in force, 0 when
    /// there is none.
    pub epoch: i64,
    /// The highest epoch recorded in `whitelist_epoch_floor` for the tenant,
    /// read in the statement that read `epoch`; `None` when none was
    /// (2026-10-07).
    pub floor: Option<i64>,
}

impl TenantGateTwo {
    /// The epoch in force with its floor, as [`verify_signed_set`] judges
    /// them.
    #[must_use]
    pub const fn in_force(&self) -> EpochInForce {
        EpochInForce {
            epoch: self.epoch,
            floor: self.floor,
        }
    }
}

/// The epoch in force and the floor recorded beside it, read in one
/// statement by [`read_tenant`] (2026-10-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochInForce {
    /// `tenants.whitelist_epoch`.
    pub epoch: i64,
    /// The highest epoch of `whitelist_epoch_floor` for the tenant, `None`
    /// when none was recorded.
    pub floor: Option<i64>,
}

impl EpochInForce {
    /// Whether the epoch in force is below the recorded floor: an older
    /// signed whitelist was put back, and every verification refuses it.
    #[must_use]
    pub const fn below_floor(self) -> bool {
        matches!(self.floor, Some(floor) if self.epoch < floor)
    }

    /// The epoch a submission must be above: the epoch in force, or the
    /// floor when it is higher.
    #[must_use]
    pub const fn bar(self) -> i64 {
        match self.floor {
            Some(floor) if floor > self.epoch => floor,
            _ => self.epoch,
        }
    }

    /// [`SetVerdict::Rollback`] when the epoch in force is below the
    /// recorded floor, `None` otherwise.
    #[must_use]
    pub const fn rollback(self) -> Option<SetVerdict> {
        match self.floor {
            Some(floor) if self.epoch < floor => Some(SetVerdict::Rollback {
                floor,
                epoch: self.epoch,
            }),
            _ => None,
        }
    }
}

/// A gate 2 read that failed, naming the table.
#[derive(Debug)]
pub enum ReadError {
    /// `SELECT … FROM tenants` failed.
    Tenant(sqlx::Error),
    /// `SELECT mrenclave FROM mrenclave_whitelist` failed.
    Whitelist(sqlx::Error),
    /// `SELECT signature FROM whitelist_signatures` failed.
    Signature(sqlx::Error),
    /// The tenant's key chain could not be read, or does not hold
    /// ([`crate::whitelist_key_chain`], audit H2, 2026-10-03). Which of the
    /// two since 2026-10-07: [`KeyReadError`].
    KeyChain(KeyReadError),
}

impl ReadError {
    /// Whether the read failed without deciding anything about the tenant -
    /// a query that did not complete - rather than finding a key chain that
    /// does not hold (2026-10-07).
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        match self {
            Self::Tenant(_) | Self::Whitelist(_) | Self::Signature(_) => true,
            Self::KeyChain(e) => e.is_transient(),
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The spellings api-gw's hardening report logged before this module
        // existed, so its log lines read the same.
        match self {
            Self::Tenant(e) => write!(f, "SELECT tenants: {e}"),
            Self::Whitelist(e) => write!(f, "SELECT mrenclave_whitelist: {e}"),
            Self::Signature(e) => write!(f, "SELECT whitelist_signatures: {e}"),
            Self::KeyChain(e) => write!(f, "whitelist key chain: {e}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tenant(e) | Self::Whitelist(e) | Self::Signature(e) => Some(e),
            Self::KeyChain(e) => Some(e),
        }
    }
}

/// What the signature on record says about the whitelist as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetVerdict {
    /// The signature verifies over exactly these rows.
    Holds(Vec<Measurement>),
    /// A row is neither 32 nor 48 bytes. The schema's length CHECK refuses
    /// such a row, so one here means the constraint was removed; the set it
    /// belongs to is not the set anyone signed.
    MalformedRow,
    /// No signature is on record for this tenant at this epoch.
    NoSignature,
    /// A signature is on record and does not verify over the rows: a
    /// measurement was added or withdrawn without the tenant re-signing, or
    /// the stored signature or key is not what the tenant registered.
    DoesNotVerify,
    /// The epoch in force is below the floor recorded for the tenant: an
    /// older signed whitelist was put back, with the rows it covered, and is
    /// refused before anything is read (2026-10-07). [`rollback_reason`]
    /// names it.
    Rollback {
        /// The highest epoch already put in force for the tenant.
        floor: i64,
        /// The epoch in force, below it.
        epoch: i64,
    },
}

impl SetVerdict {
    /// Whether the signature holds over the current rows.
    #[must_use]
    pub const fn holds(&self) -> bool {
        matches!(self, Self::Holds(_))
    }

    /// Whether the signature holds **and** `measurement` is in the signed
    /// set - the question an enrolment asks.
    ///
    /// Both halves, because the signature covers the set: verifying only the
    /// signature would admit a measurement outside it, and checking only
    /// membership would prove nothing about who chose the set.
    #[must_use]
    pub fn admits(&self, measurement: &Measurement) -> bool {
        match self {
            Self::Holds(set) => set.contains(measurement),
            Self::MalformedRow | Self::NoSignature | Self::DoesNotVerify | Self::Rollback { .. } => false,
        }
    }
}

/// The sentence of a [`SetVerdict::Rollback`]: both epochs, and what they
/// mean.
#[must_use]
pub fn rollback_reason(floor: i64, epoch: i64) -> String {
    format!(
        "whitelist epoch {epoch} is older than epoch {floor}, already put in force for this tenant: \
         an older signed whitelist is being replayed"
    )
}

/// Every whitelist row as a [`Measurement`], at its stored length, or `None`
/// if any row is not 32 or 48 bytes.
///
/// `None` rather than the rows that parse: dropping a malformed row would
/// verify a signature over a set that is not the set in the table.
#[must_use]
pub fn parse_set<'a>(rows: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<Measurement>> {
    rows.into_iter()
        .map(|row| Measurement::from_bytes(row).ok())
        .collect()
}

/// The verdict on `set`, given the signature on record (if any), under the
/// tenant's `public_key` at `epoch`.
#[must_use]
pub fn judge(
    public_key: &[u8],
    tenant_id: Uuid,
    epoch: i64,
    set: Vec<Measurement>,
    signature: Option<&[u8]>,
) -> SetVerdict {
    let Some(signature) = signature else {
        return SetVerdict::NoSignature;
    };
    if verify_set_signature(public_key, &set_message(tenant_id, epoch, &set), signature).is_ok() {
        SetVerdict::Holds(set)
    } else {
        SetVerdict::DoesNotVerify
    }
}

/// The floor recorded for the tenant `t` of the enclosing statement: the
/// highest epoch of `whitelist_epoch_floor`, NULL when none was recorded. One
/// expression, read in the statement that reads or moves the epoch it judges
/// ([`TENANT_SQL`], `PUT_IN_FORCE_UPDATE`).
macro_rules! recorded_floor {
    () => {
        "(SELECT max(f.epoch) FROM whitelist_epoch_floor f WHERE f.tenant_id = t.id)"
    };
}

/// The statement [`read_tenant`] runs: gate 2's columns and the recorded
/// floor, one snapshot.
pub const TENANT_SQL: &str = concat!(
    "SELECT t.require_signed_whitelist, t.whitelist_pubkey, t.whitelist_key_epoch, t.whitelist_epoch, ",
    recorded_floor!(),
    " AS epoch_floor FROM tenants t WHERE t.id = $1"
);

/// One row of [`TENANT_SQL`].
type TenantRow = (bool, Option<Vec<u8>>, i64, i64, Option<i64>);

/// Gate 2's columns for `tenant_id`, with the recorded floor, or `None` when
/// there is no such tenant.
///
/// The key and its epoch come from the tenant's signed chain (audit H2); the
/// floor from `whitelist_epoch_floor`, in the statement that reads the epoch
/// in force (2026-10-07).
///
/// # Errors
///
/// [`ReadError::Tenant`] when the read fails; [`ReadError::KeyChain`] when
/// the key chain could not be read or does not hold.
pub async fn read_tenant(pool: &PgPool, tenant_id: Uuid) -> Result<Option<TenantGateTwo>, ReadError> {
    let row: Option<TenantRow> = sqlx::query_as(TENANT_SQL)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .map_err(ReadError::Tenant)?;
    let Some((required, column, column_key_epoch, epoch, floor)) = row else {
        return Ok(None);
    };
    // The key from its signed chain (audit H2, 2026-10-03).
    let chained = crate::whitelist_key_chain::read_trusted_key(pool, tenant_id, column.as_deref())
        .await
        .map_err(ReadError::KeyChain)?;
    let (public_key, key_epoch) = match chained {
        Some((key, key_epoch)) => (Some(key), key_epoch),
        None => (None, column_key_epoch),
    };
    Ok(Some(TenantGateTwo {
        required,
        public_key,
        key_epoch,
        epoch,
        floor,
    }))
}

/// The tenant's whitelist as gate 2 signs it: every row at its full length,
/// 32 or 48 bytes, or `Ok(None)` when a row is neither (see [`parse_set`]).
///
/// # Errors
///
/// [`ReadError::Whitelist`] when the read fails.
pub async fn read_set(pool: &PgPool, tenant_id: Uuid) -> Result<Option<Vec<Measurement>>, ReadError> {
    let rows: Vec<(Vec<u8>,)> =
        sqlx::query_as("SELECT mrenclave FROM mrenclave_whitelist WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(ReadError::Whitelist)?;
    Ok(parse_set(rows.iter().map(|(m,)| m.as_slice())))
}

/// Read the whitelist and the signature at the epoch in force, and judge them
/// under `public_key`.
///
/// An epoch in force below the recorded floor is [`SetVerdict::Rollback`],
/// before anything is read (2026-10-07). Then the whitelist first and the
/// signature second, and a malformed row is answered before the signature is
/// read - the order every caller used. A set that holds above the floor
/// raises it, in a statement of its own after the verification: an epoch an
/// older build put in force without its floor is recorded at its first
/// verification.
///
/// # Errors
///
/// [`ReadError::Whitelist`] or [`ReadError::Signature`] when a read fails.
pub async fn verify_signed_set(
    pool: &PgPool,
    tenant_id: Uuid,
    public_key: &[u8],
    in_force: EpochInForce,
) -> Result<SetVerdict, ReadError> {
    if let Some(rollback) = in_force.rollback() {
        return Ok(rollback);
    }
    let Some(set) = read_set(pool, tenant_id).await? else {
        return Ok(SetVerdict::MalformedRow);
    };
    let signature: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT signature FROM whitelist_signatures WHERE tenant_id = $1 AND epoch = $2",
    )
    .bind(tenant_id)
    .bind(in_force.epoch)
    .fetch_optional(pool)
    .await
    .map_err(ReadError::Signature)?;
    let verdict = judge(
        public_key,
        tenant_id,
        in_force.epoch,
        set,
        signature.as_ref().map(|(s,)| s.as_slice()),
    );
    if verdict.holds() && in_force.floor.is_none_or(|recorded| recorded < in_force.epoch) {
        record_verified_epoch(pool, tenant_id, in_force.epoch).await;
    }
    Ok(verdict)
}

/// The one statement that raises a tenant's recorded whitelist floor
/// (2026-10-07).
///
/// An INSERT, and `ON CONFLICT DO NOTHING` for an epoch already recorded,
/// which needs the INSERT privilege alone. The table is append-only by grant
/// (`SELECT, INSERT` for `occam`): an upsert needs UPDATE and would be refused
/// live (CLAUDE.md, 2026-09-27), and no statement anywhere lowers a floor.
pub const EPOCH_FLOOR_INSERT: &str = concat!(
    "INSERT INTO whitelist_epoch_floor (tenant_id, epoch) VALUES ($1, $2) ",
    "ON CONFLICT (tenant_id, epoch) DO NOTHING"
);

/// Record that `epoch` was put in force for `tenant_id`: the floor becomes at
/// least `epoch`. On a pool, or inside the transaction that puts the epoch in
/// force ([`put_in_force`]).
///
/// # Errors
///
/// The database's.
pub async fn raise_floor<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    tenant_id: Uuid,
    epoch: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(EPOCH_FLOOR_INSERT)
        .bind(tenant_id)
        .bind(epoch)
        .execute(executor)
        .await?;
    Ok(())
}

/// Raise the recorded floor to an epoch [`verify_signed_set`] has just found
/// holding above it.
///
/// Logged, never a refusal: the submission records the floor in its own
/// transaction ([`put_in_force`]), and this is the backstop for what an older
/// build did not record. A failure leaves the floor where it was, which still
/// refuses everything below it.
async fn record_verified_epoch(pool: &PgPool, tenant_id: Uuid, epoch: i64) {
    if let Err(e) = raise_floor(pool, tenant_id, epoch).await {
        tracing::error!(
            %tenant_id,
            epoch,
            error = %e,
            "the whitelist epoch floor was not raised to an epoch just verified"
        );
    }
}

/// The signature row of `POST /whitelist/signature`, at an epoch not yet in
/// force.
///
/// A plain INSERT: the table is append-only by grant (`SELECT, INSERT`), and
/// `ON CONFLICT DO UPDATE` needs UPDATE even when nothing conflicts - it
/// refused every submission from the deploy of 2026-09-27 until it was put
/// back. A conflict reaches the route as an error, which it answers 409.
/// api-gw's until 2026-10-07, when the transaction moved here.
pub const WHITELIST_SIGNATURE_INSERT: &str = concat!(
    "INSERT INTO whitelist_signatures (tenant_id, epoch, signature, measurement_count) ",
    "VALUES ($1, $2, $3, $4)"
);

/// The statement [`put_in_force`] moves the epoch with: only forward.
///
/// Above the epoch in force, and above the recorded floor, in the statement
/// itself: two submissions of one tenant that read the same epoch in force
/// race to it, and the slower one, at the lower epoch, would otherwise put
/// the epoch back below the floor the faster one recorded - every enrolment
/// would then be refused as a rollback. The row lock of this UPDATE orders
/// them, and the second re-reads the row the first committed.
const PUT_IN_FORCE_UPDATE: &str = concat!(
    "UPDATE tenants t SET whitelist_epoch = $1 WHERE t.id = $2 ",
    "AND t.whitelist_epoch < $1 ",
    "AND $1 > COALESCE(",
    recorded_floor!(),
    ", 0)"
);

/// Store a whitelist signature and put its epoch in force with its floor, in
/// one transaction (2026-10-07).
///
/// The transaction of `POST /whitelist/signature`, here so that its database
/// test runs the very statements the route runs, under the application role's
/// grants. The signature row ([`WHITELIST_SIGNATURE_INSERT`]), the epoch moved
/// only forward (`PUT_IN_FORCE_UPDATE`), and the floor ([`raise_floor`]): all
/// three, or none. The caller has verified the signature and written its
/// audit entry first.
///
/// # Errors
///
/// The database's. A signature already stored at `epoch` is a unique
/// violation, which the route answers 409: the row of a submission at the
/// same epoch that committed first, or one never put in force, left by a
/// build before 2026-09-27. The route tells the two apart from the state it
/// reads afterwards.
pub async fn put_in_force(
    pool: &PgPool,
    tenant_id: Uuid,
    epoch: i64,
    signature: &[u8],
    measurement_count: i32,
) -> Result<PutInForce, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(WHITELIST_SIGNATURE_INSERT)
        .bind(tenant_id)
        .bind(epoch)
        .bind(signature)
        .bind(measurement_count)
        .execute(&mut *tx)
        .await?;
    let moved = sqlx::query(PUT_IN_FORCE_UPDATE)
        .bind(epoch)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if moved != 1 {
        tx.rollback().await?;
        return Ok(PutInForce::Overtaken);
    }
    raise_floor(&mut *tx, tenant_id, epoch).await?;
    tx.commit().await?;
    Ok(PutInForce::InForce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whitelist_integrity::set_signing_input;
    use p256::ecdsa::signature::Signer;

    const T: Uuid = Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);

    fn m(fill: u8, len: usize) -> Measurement {
        Measurement::from_bytes(&vec![fill; len]).expect("32 or 48 bytes")
    }

    fn signing_pair() -> (p256::ecdsa::SigningKey, Vec<u8>) {
        let sk = p256::ecdsa::SigningKey::from_bytes(&[0x3Cu8; 32].into()).expect("a valid scalar");
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        (sk, pk)
    }

    fn sign(sk: &p256::ecdsa::SigningKey, epoch: i64, set: &[Measurement]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = sk.sign(&set_signing_input(T, epoch, set));
        sig.to_bytes().to_vec()
    }

    #[test]
    fn a_set_of_32_and_48_byte_rows_parses_whole() {
        let a = [1u8; 32];
        let b = [2u8; 48];
        let set = parse_set([a.as_slice(), b.as_slice()]).expect("both are measurements");
        assert_eq!(set, vec![m(1, 32), m(2, 48)]);
        assert_eq!(parse_set(std::iter::empty()), Some(vec![]));
    }

    /// One bad row makes the whole set unreadable: dropping it would verify a
    /// signature over a set that is not the table.
    #[test]
    fn one_malformed_row_makes_the_set_unreadable() {
        let good = [1u8; 48];
        for bad_len in [0_usize, 31, 33, 47, 49, 64] {
            let bad = vec![9u8; bad_len];
            assert_eq!(parse_set([good.as_slice(), bad.as_slice()]), None, "{bad_len} bytes");
        }
    }

    #[test]
    fn a_signature_over_the_rows_holds_and_admits_only_its_members() {
        let (sk, pk) = signing_pair();
        let set = vec![m(1, 48), m(2, 32)];
        let sig = sign(&sk, 4, &set);

        let verdict = judge(&pk, T, 4, set, Some(sig.as_slice()));
        assert!(verdict.holds());
        assert!(verdict.admits(&m(1, 48)));
        assert!(verdict.admits(&m(2, 32)));
        assert!(!verdict.admits(&m(3, 48)), "a measurement outside the signed set");
        // The 32-byte prefix of a 48-byte member is another measurement.
        assert!(!verdict.admits(&m(1, 32)));
    }

    #[test]
    fn a_row_added_without_re_signing_does_not_verify() {
        let (sk, pk) = signing_pair();
        let sig = sign(&sk, 4, &[m(1, 48)]);
        let verdict = judge(&pk, T, 4, vec![m(1, 48), m(2, 48)], Some(sig.as_slice()));
        assert_eq!(verdict, SetVerdict::DoesNotVerify);
        assert!(!verdict.admits(&m(1, 48)), "an unverified set admits nothing");
    }

    #[test]
    fn a_signature_at_another_epoch_does_not_verify() {
        let (sk, pk) = signing_pair();
        let set = vec![m(1, 48)];
        let sig = sign(&sk, 3, &set);
        assert_eq!(judge(&pk, T, 4, set, Some(sig.as_slice())), SetVerdict::DoesNotVerify);
    }

    #[test]
    fn no_signature_is_its_own_verdict_and_admits_nothing() {
        let (_, pk) = signing_pair();
        let verdict = judge(&pk, T, 4, vec![m(1, 48)], None);
        assert_eq!(verdict, SetVerdict::NoSignature);
        assert!(!verdict.holds());
        assert!(!verdict.admits(&m(1, 48)));
        assert!(!SetVerdict::MalformedRow.holds());
        assert!(!SetVerdict::MalformedRow.admits(&m(1, 48)));
    }

    #[test]
    fn a_read_error_names_its_table() {
        let e = ReadError::Signature(sqlx::Error::RowNotFound);
        assert!(e.to_string().starts_with("SELECT whitelist_signatures: "), "{e}");
        let e = ReadError::Tenant(sqlx::Error::RowNotFound);
        assert!(e.to_string().starts_with("SELECT tenants: "), "{e}");
        let e = ReadError::Whitelist(sqlx::Error::RowNotFound);
        assert!(e.to_string().starts_with("SELECT mrenclave_whitelist: "), "{e}");
    }

    /// The key chain's two causes keep the spellings the text carried, and
    /// only a failed query is transient (2026-10-07): a chain that does not
    /// hold is the refusal it always was.
    #[test]
    fn a_key_chain_read_error_keeps_its_spelling_and_tells_a_fault_from_a_refusal() {
        use crate::whitelist_key_chain::ChainError;
        let fault = ReadError::KeyChain(KeyReadError::Query(sqlx::Error::PoolTimedOut));
        assert_eq!(fault.to_string(), format!("whitelist key chain: whitelist_keys: {}", sqlx::Error::PoolTimedOut));
        assert!(fault.is_transient());
        let refused = ReadError::KeyChain(KeyReadError::Chain(ChainError::ColumnDiffers));
        assert_eq!(refused.to_string(), format!("whitelist key chain: {}", ChainError::ColumnDiffers));
        assert!(!refused.is_transient());
        assert!(ReadError::Tenant(sqlx::Error::PoolTimedOut).is_transient());
    }

    /// The defect of S-WLFLOOR, without the database: an epoch in force below
    /// the recorded floor is the rollback - refused whatever the rows say,
    /// named, and admitting nothing - and at or above it, or with no floor,
    /// nothing changes.
    ///
    /// To watch it fail: drop the floor test from `EpochInForce::rollback`.
    #[test]
    fn an_epoch_below_the_recorded_floor_is_a_rollback() {
        let rolled_back = EpochInForce { epoch: 3, floor: Some(5) };
        assert!(rolled_back.below_floor());
        assert_eq!(rolled_back.rollback(), Some(SetVerdict::Rollback { floor: 5, epoch: 3 }));
        for fine in [
            EpochInForce { epoch: 5, floor: Some(5) },
            EpochInForce { epoch: 6, floor: Some(5) },
            EpochInForce { epoch: 6, floor: None },
            EpochInForce { epoch: 0, floor: None },
        ] {
            assert!(!fine.below_floor(), "{fine:?}");
            assert_eq!(fine.rollback(), None, "{fine:?}");
        }
        let verdict = SetVerdict::Rollback { floor: 5, epoch: 3 };
        assert!(!verdict.holds());
        assert!(!verdict.admits(&m(1, 48)), "a rolled-back set admits a measurement");
        let reason = rollback_reason(5, 3);
        assert!(reason.contains("whitelist epoch 3 is older than epoch 5"), "{reason}");
        assert!(reason.contains("an older signed whitelist is being replayed"), "{reason}");
    }

    /// A submission must sign above the epoch in force and above the floor:
    /// the bar is the higher of the two.
    ///
    /// To watch it fail: make `bar` the epoch in force alone.
    #[test]
    fn a_submission_must_sign_above_the_floor_and_the_epoch_in_force() {
        assert_eq!(EpochInForce { epoch: 7, floor: Some(7) }.bar(), 7);
        assert_eq!(EpochInForce { epoch: 7, floor: None }.bar(), 7);
        assert_eq!(EpochInForce { epoch: 5, floor: Some(9) }.bar(), 9, "rolled back below the floor");
        assert_eq!(EpochInForce { epoch: 9, floor: Some(5) }.bar(), 9, "an epoch put in force by an older build");
        let gate = TenantGateTwo { required: true, public_key: None, key_epoch: 1, epoch: 5, floor: Some(9) };
        assert_eq!(gate.in_force(), EpochInForce { epoch: 5, floor: Some(9) });
    }

    const SCHEMA: &str = include_str!("../../database/occam_database.sql");

    /// The table is append-only for the application's role: exactly these
    /// grant lines, the REVOKE that converges a database where more was ever
    /// granted, granted after it is created (a fresh initdb stops on a GRANT
    /// before its table), and the one statement that writes it needs INSERT
    /// alone - an upsert would need UPDATE and be refused live.
    ///
    /// To watch it fail: grant UPDATE on the table in the schema, or make the
    /// statement `DO UPDATE`.
    #[test]
    fn the_whitelist_floor_is_append_only_and_its_statement_needs_no_more() {
        let lines: Vec<&str> = SCHEMA
            .lines()
            .map(str::trim)
            .filter(|l| (l.starts_with("GRANT") || l.starts_with("REVOKE")) && l.contains(" whitelist_epoch_floor "))
            .collect();
        assert_eq!(
            lines,
            [
                "GRANT SELECT, INSERT ON whitelist_epoch_floor TO occam;",
                "REVOKE UPDATE, DELETE, TRUNCATE ON whitelist_epoch_floor FROM occam;",
                // S-DBROLES: the two services that raise it, the same two
                // privileges each; the block revokes everything first.
                "GRANT SELECT, INSERT ON whitelist_epoch_floor TO occam_api_gw;",
                "GRANT SELECT, INSERT ON whitelist_epoch_floor TO occam_enrollment;",
            ]
        );
        let created = SCHEMA
            .find("CREATE TABLE IF NOT EXISTS whitelist_epoch_floor (")
            .expect("the table is created");
        let granted = SCHEMA
            .find("GRANT SELECT, INSERT ON whitelist_epoch_floor TO occam;")
            .expect("the table is granted");
        assert!(created < granted, "granted before it is created");
        // After the column it seeds from, which a convergence block adds.
        let column = SCHEMA
            .find("ADD COLUMN IF NOT EXISTS whitelist_epoch BIGINT NOT NULL DEFAULT 0;")
            .expect("the column the seed reads");
        assert!(column < created, "the seed would read a column not added yet");
        assert!(EPOCH_FLOOR_INSERT.starts_with("INSERT INTO whitelist_epoch_floor (tenant_id, epoch) VALUES"));
        assert!(EPOCH_FLOOR_INSERT.contains("DO NOTHING"), "{EPOCH_FLOOR_INSERT}");
        assert!(!EPOCH_FLOOR_INSERT.contains("UPDATE"), "{EPOCH_FLOOR_INSERT}");
    }

    /// Append-only by grant: the signature's statement needs INSERT and
    /// nothing more, and a conflict reaches the route, which answers 409.
    /// api-gw's until 2026-10-07.
    ///
    /// To watch it fail: add `ON CONFLICT … DO NOTHING` to the statement.
    #[test]
    fn a_whitelist_signature_is_inserted_never_upserted_or_dropped() {
        assert!(!WHITELIST_SIGNATURE_INSERT.contains("ON CONFLICT"), "{WHITELIST_SIGNATURE_INSERT}");
        assert!(WHITELIST_SIGNATURE_INSERT.starts_with("INSERT INTO whitelist_signatures "));
        // The schema aligns this GRANT with spaces; compared word for word.
        let flat = SCHEMA.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("GRANT SELECT, INSERT ON whitelist_signatures TO occam;"));
    }

    /// The submission moves the epoch only forward, in the statement that
    /// moves it: above the epoch in force, and above the recorded floor -
    /// read by the one expression every reader reads it with.
    /// `pg_integration` runs the statement.
    ///
    /// To watch it fail: drop either condition from `PUT_IN_FORCE_UPDATE`.
    #[test]
    fn the_whitelist_epoch_is_put_in_force_only_forward() {
        assert!(PUT_IN_FORCE_UPDATE.starts_with("UPDATE tenants t SET whitelist_epoch = $1 WHERE t.id = $2 "));
        assert!(PUT_IN_FORCE_UPDATE.contains(" AND t.whitelist_epoch < $1 "), "{PUT_IN_FORCE_UPDATE}");
        let above_the_floor = concat!(" AND $1 > COALESCE(", recorded_floor!(), ", 0)");
        assert!(PUT_IN_FORCE_UPDATE.ends_with(above_the_floor), "{PUT_IN_FORCE_UPDATE}");
        assert!(TENANT_SQL.contains(concat!(recorded_floor!(), " AS epoch_floor")), "{TENANT_SQL}");
    }

    /// Over a database that does not answer, the tenant read is a transient
    /// fault - never a tenant read as "no such tenant", nor a key chain that
    /// does not hold.
    #[tokio::test]
    async fn a_database_that_does_not_answer_is_a_transient_read_error() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("a connection string that is never reached");
        let refused = read_tenant(&pool, Uuid::new_v4()).await.expect_err("no database answered");
        assert!(matches!(refused, ReadError::Tenant(_)), "{refused}");
        assert!(refused.is_transient());
        // A rollback is decided before any row is read.
        let rolled = verify_signed_set(&pool, Uuid::new_v4(), &[0x04; 65], EpochInForce { epoch: 2, floor: Some(4) })
            .await
            .expect("decided without the database");
        assert_eq!(rolled, SetVerdict::Rollback { floor: 4, epoch: 2 });
    }
}

/// Gate 2's floor against a real PostgreSQL (2026-10-07): an older signed
/// whitelist put back is refused after a restart, a submission moves the
/// epoch only forward, the floor is raised and never lowered under the
/// application role's grants alone, and a signature never put in force is no
/// floor.
///
/// # Running them
///
/// ```sh
/// OCCAM_TEST_DATABASE_URL=postgres://postgres:PASSWORD@localhost:5432/occam \
///     cargo test -p occam-shared --lib -- --ignored pg_integration
/// ```
///
/// The arrangement of `policy_set_store`'s `pg_integration`: a fresh schema
/// per test, the reference DDL's `CREATE TABLE` and `CREATE INDEX` statements
/// applied into it, plus the `ALTER`s that add gate 2's columns to `tenants`
/// (no `CREATE TABLE` declares them), dropped afterwards. Every test is
/// `#[ignore]`, and `it_actually_ran` fails when no database is configured.
/// The test under the grants needs a superuser: it creates a role, and drops
/// it.
#[cfg(test)]
mod pg_integration {
    use super::{
        put_in_force, raise_floor, read_tenant, verify_signed_set, SetVerdict, WHITELIST_SIGNATURE_INSERT,
    };
    use crate::policy_set_store::PutInForce;
    use crate::whitelist_integrity::set_signing_input;
    use crate::Measurement;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::PgPool;
    use uuid::Uuid;

    const ENV_URL: &str = "OCCAM_TEST_DATABASE_URL";
    const SCHEMA: &str = include_str!("../../database/occam_database.sql");
    const REGION: &str = "eu-west-gra";
    /// The columns of `tenants` gate 2 reads, which only a convergence
    /// block adds: the one schema split replays them (`schema_fixture`,
    /// b462af5), and [`the_fixture_is_the_schemas_own_text`] holds it to
    /// these four.
    const COLUMNS: [&str; 4] = [
        "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS whitelist_pubkey BYTEA",
        "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS whitelist_epoch BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS require_signed_whitelist BOOLEAN NOT NULL DEFAULT false",
        "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS whitelist_key_epoch BIGINT NOT NULL DEFAULT 0",
    ];
    /// The tables a verification and a submission touch: the role under test
    /// holds the schema's GRANT lines on these, and nothing else.
    const GRANTED_TABLES: [&str; 5] =
        ["tenants", "mrenclave_whitelist", "whitelist_keys", "whitelist_signatures", "whitelist_epoch_floor"];

    fn url() -> Option<String> {
        match std::env::var(ENV_URL) {
            Ok(u) if !u.trim().is_empty() => Some(u),
            _ => {
                println!("SKIPPED: {ENV_URL} is not set, so this test executed no SQL at all.");
                None
            }
        }
    }

    /// The reference schema as every database test applies it
    /// (`crate::schema_fixture`): its tables, indexes and the columns its
    /// convergence blocks add, [`COLUMNS`] among them.
    fn ddl() -> Vec<String> {
        crate::schema_fixture::ddl(SCHEMA)
    }

    async fn fixture(url: &str) -> (PgPool, String) {
        let schema = format!("occam_wl_{}", Uuid::new_v4().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(url)
            .await
            .expect("the database accepts a connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("creating a schema");
        crate::schema_fixture::ensure_uuid_ossp(&admin).await;
        admin.close().await;

        let on_connect = schema.clone();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let schema = on_connect.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET search_path TO {schema}, public")))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection");
        let current: (String,) = sqlx::query_as("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .expect("current_schema()");
        assert_eq!(current.0, schema, "search_path did not take - refusing to apply DDL");
        for stmt in &ddl() {
            sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("applying `{}...`: {e}", &stmt[..60.min(stmt.len())]));
        }
        (pool, schema)
    }

    async fn teardown(pool: PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA IF EXISTS {schema} CASCADE")))
            .execute(&pool)
            .await
            .expect("dropping the schema");
        pool.close().await;
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x43; 32]).expect("a scalar")
    }

    fn sec1(key: &SigningKey) -> Vec<u8> {
        key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    fn measurement(byte: u8) -> Measurement {
        Measurement::from([byte; 48])
    }

    /// A tenant that has registered `key` (the first link of its chain, and
    /// the column held to it), at whitelist epoch 0, requiring gate 2.
    async fn a_signing_tenant(pool: &PgPool, key: &SigningKey) -> Uuid {
        let id = Uuid::new_v4();
        let suffix = id.simple().to_string();
        let public = sec1(key);
        sqlx::query(concat!(
            "INSERT INTO tenants (id, name, home_region, encryption_key_ref, pki_ca_key_ref, ",
            "whitelist_pubkey, whitelist_key_epoch, require_signed_whitelist) ",
            "VALUES ($1, $2, $3, $4, $5, $6, 1, true)"
        ))
        .bind(id)
        .bind(format!("t-{suffix}"))
        .bind(REGION)
        .bind(format!("T_{suffix}_ENC"))
        .bind(format!("T_{suffix}_CA_PKI"))
        .bind(&public)
        .execute(pool)
        .await
        .expect("the tenants INSERT matches the tenants table");
        sqlx::query("INSERT INTO whitelist_keys (tenant_id, key_epoch, pubkey) VALUES ($1, 1, $2)")
            .bind(id)
            .bind(&public)
            .execute(pool)
            .await
            .expect("the first link of the key chain");
        id
    }

    /// Put `byte` on the tenant's whitelist.
    async fn add_measurement(pool: &PgPool, tenant: Uuid, byte: u8) -> Result<(), String> {
        sqlx::query("INSERT INTO mrenclave_whitelist (tenant_id, mrenclave) VALUES ($1, $2)")
            .bind(tenant)
            .bind(measurement(byte).as_bytes())
            .execute(pool)
            .await
            .map(drop)
            .map_err(|e| format!("adding a measurement: {e}"))
    }

    /// Withdraw `byte` from the tenant's whitelist.
    async fn withdraw_measurement(pool: &PgPool, tenant: Uuid, byte: u8) -> Result<(), String> {
        sqlx::query("DELETE FROM mrenclave_whitelist WHERE tenant_id = $1 AND mrenclave = $2")
            .bind(tenant)
            .bind(measurement(byte).as_bytes())
            .execute(pool)
            .await
            .map(drop)
            .map_err(|e| format!("withdrawing a measurement: {e}"))
    }

    /// The tenant's whitelist as stored, signed at `epoch` with `key`.
    async fn signed_at(pool: &PgPool, key: &SigningKey, tenant: Uuid, epoch: i64) -> Result<(Vec<u8>, i32), String> {
        let set = super::read_set(pool, tenant)
            .await
            .map_err(|e| format!("reading the set: {e}"))?
            .ok_or_else(|| "a malformed row".to_owned())?;
        let signature: Signature = key.sign(&set_signing_input(tenant, epoch, &set));
        Ok((signature.to_bytes().to_vec(), i32::try_from(set.len()).unwrap_or(i32::MAX)))
    }

    /// Sign the stored set at `epoch` and submit it as `POST
    /// /whitelist/signature` does: through [`put_in_force`].
    async fn submit(pool: &PgPool, key: &SigningKey, tenant: Uuid, epoch: i64) -> Result<PutInForce, String> {
        let (signature, count) = signed_at(pool, key, tenant, epoch).await?;
        put_in_force(pool, tenant, epoch, &signature, count)
            .await
            .map_err(|e| format!("submitting {epoch}: {e}"))
    }

    /// Put `epoch` in force as a build before 2026-10-07 did: the signature
    /// and the epoch in one transaction, with no floor and no forward-only
    /// condition - the older statements, copied on purpose.
    async fn put_in_force_as_before(pool: &PgPool, key: &SigningKey, tenant: Uuid, epoch: i64) -> Result<(), String> {
        let (signature, count) = signed_at(pool, key, tenant, epoch).await?;
        let mut tx = pool.begin().await.map_err(|e| format!("a transaction: {e}"))?;
        sqlx::query(WHITELIST_SIGNATURE_INSERT)
            .bind(tenant)
            .bind(epoch)
            .bind(&signature)
            .bind(count)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("storing the signature at {epoch}: {e}"))?;
        sqlx::query("UPDATE tenants SET whitelist_epoch = $1 WHERE id = $2")
            .bind(epoch)
            .bind(tenant)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("putting {epoch} in force: {e}"))?;
        tx.commit().await.map_err(|e| format!("committing {epoch}: {e}"))
    }

    /// Write the epoch in force back, as a writer of the database does.
    async fn write_epoch(pool: &PgPool, tenant: Uuid, epoch: i64) -> Result<(), String> {
        sqlx::query("UPDATE tenants SET whitelist_epoch = $1 WHERE id = $2")
            .bind(epoch)
            .bind(tenant)
            .execute(pool)
            .await
            .map(drop)
            .map_err(|e| format!("writing the epoch back to {epoch}: {e}"))
    }

    async fn floor_of(pool: &PgPool, tenant: Uuid) -> Result<Option<i64>, String> {
        sqlx::query_scalar("SELECT max(epoch) FROM whitelist_epoch_floor WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("reading the floor: {e}"))
    }

    async fn stored_epoch(pool: &PgPool, tenant: Uuid) -> Result<i64, String> {
        sqlx::query_scalar("SELECT whitelist_epoch FROM tenants WHERE id = $1")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("reading the epoch in force: {e}"))
    }

    async fn signatures_at(pool: &PgPool, tenant: Uuid, epoch: i64) -> Result<i64, String> {
        sqlx::query_scalar("SELECT count(*) FROM whitelist_signatures WHERE tenant_id = $1 AND epoch = $2")
            .bind(tenant)
            .bind(epoch)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("counting the signatures at {epoch}: {e}"))
    }

    /// Gate 2's verdict as an enrolment reads it from a process just
    /// started: the tenant row with its floor, then the verification.
    async fn gate_two(pool: &PgPool, tenant: Uuid) -> Result<SetVerdict, String> {
        let gate = read_tenant(pool, tenant)
            .await
            .map_err(|e| format!("reading the tenant: {e}"))?
            .ok_or_else(|| "no tenant".to_owned())?;
        let key = gate.public_key.clone().ok_or_else(|| "no key".to_owned())?;
        verify_signed_set(pool, tenant, &key, gate.in_force())
            .await
            .map_err(|e| format!("verifying: {e}"))
    }

    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn it_actually_ran() {
        assert!(
            std::env::var(ENV_URL).is_ok_and(|u| !u.trim().is_empty()),
            "{ENV_URL} is not set: every other test in this module passes without executing SQL"
        );
    }

    /// The fixture applies the four `tenants` columns gate 2 reads, as the
    /// schema's convergence block writes them, and its seed reads the epoch
    /// in force. Runs without a database.
    #[test]
    fn the_fixture_is_the_schemas_own_text() {
        let applied = ddl();
        for alter in COLUMNS {
            assert!(applied.iter().any(|s| s == alter), "the fixture does not apply {alter}");
        }
        assert!(seed_statement().contains("SELECT t.id, t.whitelist_epoch"), "{}", seed_statement());
        assert!(grant_lines().contains(&"GRANT SELECT, INSERT ON whitelist_epoch_floor TO occam;"));
    }

    /// The schema's seed of the floor, as the replay runs it.
    fn seed_statement() -> String {
        let start = SCHEMA
            .find("INSERT INTO whitelist_epoch_floor (tenant_id, epoch)")
            .expect("the schema seeds the floor");
        let end = SCHEMA[start..].find(';').expect("the seed is one statement") + start;
        SCHEMA[start..end].to_owned()
    }

    /// The schema's GRANT lines on [`GRANTED_TABLES`], as written for `occam`.
    fn grant_lines() -> Vec<&'static str> {
        GRANTED_TABLES
            .iter()
            .flat_map(|table| {
                let suffix = format!(" ON {table} TO occam;");
                let lines: Vec<&'static str> = SCHEMA
                    .lines()
                    .map(str::trim)
                    .filter(|l| l.starts_with("GRANT") && l.ends_with(&suffix))
                    .collect();
                assert!(!lines.is_empty(), "the schema grants nothing on {table}");
                lines
            })
            .collect()
    }

    /// The defect of S-WLFLOOR. Measurements A and B signed at epoch 1, then
    /// B withdrawn and the set re-signed at 2, each through the route's own
    /// statements. A writer of the database then puts B back and writes the
    /// epoch back to 1: the signature stored at 1 verifies over that set
    /// again, and until 2026-10-07 gate 2 admitted B. Every call here reads
    /// the tenant afresh - a process just started - and the floor recorded at
    /// 2 refuses it, naming the rollback.
    ///
    /// To watch it fail: drop the floor test from `verify_signed_set`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn an_older_signed_whitelist_put_back_is_refused_after_a_restart() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        add_measurement(&pool, tenant, 0xa1).await.expect("A");
        add_measurement(&pool, tenant, 0xb2).await.expect("B");
        assert_eq!(submit(&pool, &key, tenant, 1).await.expect("epoch 1"), PutInForce::InForce);
        assert!(gate_two(&pool, tenant).await.expect("verified").admits(&measurement(0xb2)), "B at epoch 1");

        withdraw_measurement(&pool, tenant, 0xb2).await.expect("B withdrawn");
        assert_eq!(submit(&pool, &key, tenant, 2).await.expect("epoch 2"), PutInForce::InForce);
        assert_eq!(floor_of(&pool, tenant).await.expect("the floor"), Some(2));

        add_measurement(&pool, tenant, 0xb2).await.expect("B put back");
        write_epoch(&pool, tenant, 1).await.expect("the writer's rollback");
        let refused = gate_two(&pool, tenant).await.expect("decided");
        assert_eq!(refused, SetVerdict::Rollback { floor: 2, epoch: 1 }, "a withdrawn measurement was admitted again");

        teardown(pool, &schema).await;
    }

    /// A submission moves the epoch only forward, in its own transaction:
    /// epoch 3 put in force by an older build with no floor, a submission at
    /// 2 is overtaken and writes nothing; a floor at 6 above the epoch in
    /// force, a submission at 5 is overtaken too; at 7 the submission is put
    /// in force with its floor.
    ///
    /// To watch it fail: drop either condition from `PUT_IN_FORCE_UPDATE`.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_whitelist_submission_moves_the_epoch_only_forward() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        add_measurement(&pool, tenant, 0xc3).await.expect("a measurement");
        put_in_force_as_before(&pool, &key, tenant, 3).await.expect("epoch 3, as an older build left it");

        assert_eq!(submit(&pool, &key, tenant, 2).await.expect("runs"), PutInForce::Overtaken);
        assert_eq!(signatures_at(&pool, tenant, 2).await.expect("count"), 0, "a signature left at 2");
        assert_eq!(stored_epoch(&pool, tenant).await.expect("epoch"), 3);
        assert_eq!(floor_of(&pool, tenant).await.expect("floor"), None);

        raise_floor(&pool, tenant, 6).await.expect("a floor above the epoch in force");
        assert_eq!(submit(&pool, &key, tenant, 5).await.expect("runs"), PutInForce::Overtaken);
        assert_eq!(signatures_at(&pool, tenant, 5).await.expect("count"), 0, "a signature left at 5");

        assert_eq!(submit(&pool, &key, tenant, 7).await.expect("runs"), PutInForce::InForce);
        assert_eq!(stored_epoch(&pool, tenant).await.expect("epoch"), 7);
        assert_eq!(floor_of(&pool, tenant).await.expect("floor"), Some(7));
        assert!(gate_two(&pool, tenant).await.expect("verified").admits(&measurement(0xc3)));

        teardown(pool, &schema).await;
    }

    /// A role holding the schema's grants on [`GRANTED_TABLES`] and nothing
    /// else.
    async fn a_role_with_the_grants(pool: &PgPool, schema: &str) -> String {
        let role = format!("{schema}_app");
        let mut statements = vec![
            format!("CREATE ROLE {role} NOLOGIN"),
            format!("GRANT USAGE ON SCHEMA {schema} TO {role}"),
        ];
        statements.extend(grant_lines().into_iter().map(|g| g.replace("TO occam;", &format!("TO {role}"))));
        for statement in &statements {
            sqlx::query(sqlx::AssertSqlSafe(statement.as_str()))
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        role
    }

    /// A pool on `schema` whose every connection acts as `role`.
    async fn pool_as(url: &str, schema: &str, role: &str) -> PgPool {
        let setup = [format!("SET search_path TO {schema}, public"), format!("SET ROLE {role}")];
        PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let setup = setup.clone();
                Box::pin(async move {
                    for statement in &setup {
                        sqlx::query(sqlx::AssertSqlSafe(statement.as_str())).execute(&mut *conn).await?;
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("the database accepts a connection")
    }

    async fn teardown_role(pool: PgPool, schema: &str, role: &str) {
        for statement in [
            format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
            format!("DROP OWNED BY {role}"),
            format!("DROP ROLE {role}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("{statement}: {e}"));
        }
        pool.close().await;
    }

    /// The floor under the application role's grants alone: a test run as the
    /// superuser cannot see a grant (CLAUDE.md, 2026-09-27). A role holding
    /// exactly the schema's GRANT lines submits epoch 1 through `put_in_force`
    /// (signature, epoch and floor), then puts epoch 2 in force the way a
    /// build before 2026-10-07 did, with no floor, and the next verification
    /// records it. The role cannot lower the floor: UPDATE, DELETE and
    /// TRUNCATE are refused by the grants. It can write the epoch in force
    /// back (the column is the application's), and the verification refuses
    /// that.
    ///
    /// To watch it fail: drop the floor raise from `verify_signed_set`, and
    /// the floor stays at 1 once epoch 2 is verified.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL superuser: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn the_whitelist_floor_is_raised_and_never_lowered_under_the_grants() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        let role = a_role_with_the_grants(&pool, &schema).await;
        let app = pool_as(&url, &schema, &role).await;
        let outcome = exercise_the_floor(&app, &key, tenant, &role).await;
        app.close().await;
        teardown_role(pool, &schema, &role).await;
        outcome.expect("the floor was raised, and never lowered, under the grants alone");
    }

    /// The steps of the test under the grants, run as `role`; `Err` names the
    /// step that went wrong, so the role is dropped whatever happens.
    async fn exercise_the_floor(app: &PgPool, key: &SigningKey, tenant: Uuid, role: &str) -> Result<(), String> {
        let acting: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(app)
            .await
            .map_err(|e| format!("current_user: {e}"))?;
        if acting != role {
            return Err(format!("the statements ran as {acting}, not as {role}"));
        }
        add_measurement(app, tenant, 0xd4).await?;
        add_measurement(app, tenant, 0xe5).await?;
        if submit(app, key, tenant, 1).await? != PutInForce::InForce {
            return Err("the submission at 1 was not put in force under the grants".to_owned());
        }
        withdraw_measurement(app, tenant, 0xe5).await?;
        put_in_force_as_before(app, key, tenant, 2).await?;
        if floor_of(app, tenant).await? != Some(1) {
            return Err("epoch 2 was put in force without a floor, and one was recorded".to_owned());
        }
        if !gate_two(app, tenant).await?.admits(&measurement(0xd4)) {
            return Err("epoch 2 did not verify".to_owned());
        }
        let after = floor_of(app, tenant).await?;
        if after != Some(2) {
            return Err(format!("floor {after:?}: the verification did not record 2"));
        }
        for forbidden in [
            "UPDATE whitelist_epoch_floor SET epoch = 0",
            "DELETE FROM whitelist_epoch_floor",
            "TRUNCATE whitelist_epoch_floor",
        ] {
            match sqlx::query(forbidden).execute(app).await {
                Err(e) if e.to_string().contains("permission denied") => {}
                other => return Err(format!("{forbidden}: {other:?}, not a permission error")),
            }
        }
        add_measurement(app, tenant, 0xe5).await?;
        write_epoch(app, tenant, 1).await?;
        match gate_two(app, tenant).await? {
            SetVerdict::Rollback { floor: 2, epoch: 1 } => Ok(()),
            other => Err(format!("the whitelist put back at 1 was judged {other:?}")),
        }
    }

    /// A signature stored at an epoch never put in force is no floor. Epoch 1
    /// is in force, put there before the floor existed, and a stray signature
    /// sits at 2. The schema's seed, run as the replay runs it, records the
    /// epoch in force and never the stray one, twice over, and the tenant's
    /// own set still verifies.
    ///
    /// To watch it fail: make the seed record the epoch above the one in
    /// force.
    #[tokio::test]
    #[ignore = "needs a PostgreSQL: set OCCAM_TEST_DATABASE_URL, see the module docs"]
    async fn a_whitelist_signature_never_put_in_force_is_no_floor() {
        let Some(url) = url() else { return };
        let (pool, schema) = fixture(&url).await;
        let key = signing_key();
        let tenant = a_signing_tenant(&pool, &key).await;
        add_measurement(&pool, tenant, 0xf6).await.expect("a measurement");
        put_in_force_as_before(&pool, &key, tenant, 1).await.expect("epoch 1, as an older build left it");
        let (stray, count) = signed_at(&pool, &key, tenant, 2).await.expect("a signature at 2");
        sqlx::query(WHITELIST_SIGNATURE_INSERT)
            .bind(tenant)
            .bind(2_i64)
            .bind(&stray)
            .bind(count)
            .execute(&pool)
            .await
            .expect("the signature never put in force");

        for run in ["first", "second"] {
            sqlx::query(sqlx::AssertSqlSafe(&*seed_statement()))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("the {run} seed: {e}"));
            assert_eq!(floor_of(&pool, tenant).await.expect("floor"), Some(1), "the {run} seed");
        }
        assert!(gate_two(&pool, tenant).await.expect("verified").admits(&measurement(0xf6)), "the set in force was refused");

        teardown(pool, &schema).await;
    }
}
