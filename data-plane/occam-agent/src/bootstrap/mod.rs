//! Bootstrap module - enrollment and certificate management.
//!
//! The bootstrap flow:
//! 1. Generate ephemeral keypair (in-memory only)
//! 2. Build CSR from keypair + `node_id`
//! 3. Generate self-quote: `user_data = SHA256(csr)`
//! 4. `POST /enroll { quote, node_id, tee_type, csr }` (tenant auto-provisioned by CP)
//! 5. Store cert in memory (`MtlsIdentity` with `ZeroizeOnDrop`)
//! 6. All subsequent communications via mTLS with this cert

pub mod attestation;
pub mod cert_store;
// The tenant's enrolment credential, read from its file (2026-10-05).
pub mod credential;
pub mod enrollment;
