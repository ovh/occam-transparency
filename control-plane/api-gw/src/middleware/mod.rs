//! Middleware layers for the oCCAM API Gateway.
//!
//! Applied in order:
//! 1. [`rate_limit`] - a fixed window per key, one table per class of route
//!    (S-CLIENTIP, 2026-11-07): by address outside the authentication, by
//!    enclave or token subject inside it
//! 2. [`auth`] - mTLS (agents) + JWT Bearer (humans / RP)
//! 3. [`tenant_ctx`] - extract `tenant_id` and set RLS context
//!
//! [`revocation`] is not a layer of its own. It is the admission decision
//! [`auth`] makes about an mTLS identity - kept in its own module because it
//! owns process-wide state and because "is this enclave revoked" must have
//! exactly one implementation on the authentication path.
//!
//! [`error_log`] wraps them all, outermost: one log line per error answered,
//! under the `request_id` the caller was given (S-REQLOG, 2026-10-11).

pub mod auth;
pub mod error_log;
pub mod rate_limit;
pub mod revocation;
pub mod tenant_ctx;
