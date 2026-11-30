//! PCK certificate cache module.
//!
//! Caches Platform Certification Key (PCK) certificates locally to avoid
//! hitting the Intel PCS (Provisioning Certificate Service) on every
//! attestation. Certificates are encrypted at rest and have a 7-day TTL.

pub mod cache;
