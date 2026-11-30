//! Heartbeat module - periodic re-attestation and revocation monitoring.
//!
//! The heartbeat loop:
//! 1. Check cert expiry: if < 2h, re-enroll
//! 2. Send heartbeat to Control Plane
//! 3. Sleep for `response.next_attest_in_secs`
//! 4. On CP unreachable: exponential backoff (max 5min)

pub mod loop_task;
pub mod revocation_watcher;
