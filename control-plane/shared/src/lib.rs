//! # oCCAM Shared Library
//!
//! Types, erreurs, traits et utilitaires communs a tous les services oCCAM.
//! Ce crate est la fondation du Control Plane et du Data Plane.
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
// `nursery` is warn, not deny. Clippy's own documentation describes the
// group as lints "that are still under development", and its contents
// change between releases - so denying it makes every clippy upgrade a
// build break unrelated to any change in this crate. Kept as `warn` so the
// signal is not lost.
#![warn(clippy::nursery)]
// `doc_markdown` wants every identifier in prose wrapped in backticks. The
// doc comments in this crate are French prose dense with protocol names
// (HMAC-SHA256, SEV-SNP, MRENCLAVE, OKMS), and 26 of the 48 clippy errors
// in this crate were this single lint. Turning it off is the honest trade;
// the alternative is backtick churn that no reader benefits from.
#![allow(clippy::doc_markdown)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(rust_2018_idioms)]
#![allow(dead_code)]

pub mod audit_client;
// The audit chain's MAC and its scheme marker. Here rather than in
// audit-svc because the write side and the verify side have to agree on the
// bytes, and this repository's recurring defect is exactly two ends that do
// not - see CLAUDE.md, "Where two sides have to agree, there is one
// function".
pub mod audit_mac;
pub mod crypto;
pub mod attest_binding;
// The CPU-GPU binding (B300-04, 2026-10-13): the GPU nonce, the evidence digest
// and the composite user_data; one function, its independent half in the SDK
// (occam.gpu_binding), vectors computed outside both.
pub mod gpu_binding;
// GPU evidence on POST /v1/attest (B300-05, 2026-10-13): the wire type the
// agent sends and api-gw reads, its bounds (D12, D13) and the one check before
// the evidence is bound; vectors computed outside the Rust.
pub mod gpu_evidence;
// The GPUs of a composite attestation as the verifier accepted them (B300-09,
// 2026-10-14): the one wire type verifier-svc writes in its `/verify` answer
// and api-gw reads to build a composite result's `gpu_claims`.
pub mod gpu_appraisal;
// The two bindings of confidential Kubernetes, model A (K8S-BIND, 2026-10-16):
// the pod nonce a pod's EAT carries and the WireGuard peer nonce, keyed by the
// cluster id (the SHA-256 of the pinned cluster CA's DER); sha2 and std only in
// its production code; its independent half is the SDK's occam.k8s_binding,
// vectors computed outside both. No caller yet (K8S-6, K8S-10).
pub mod k8s_binding;
// The binding of confidential inference (CI-2a, 2026-10-22): the nonce a
// gateway's EAT carries to vouch for its OHTTP key configuration (RFC 9458),
// its not_after and a client's nonce; sha2, std and the Relying Party nonce's
// rule in its production code; its independent half is the SDK's
// occam.inference_binding, vectors computed outside both. No caller yet
// (CI-2b, CI-3a).
pub mod inference_binding;
// A released key's commitment (S-KEYCOMMIT, 2026-11-07): the hash of each
// key and secret the image builder knows, written in the measured
// environment, which the agent and the initramfs hold a released value to.
// The builder and the initramfs are its other readers, all three held to
// vectors computed outside them.
pub mod key_commitment;
// A confidential Kubernetes node's join and network secrets, signed by the
// tenant's policy key (K8S-SIGNED, 2026-11-08): the envelope, the signing
// input, the node's verification under its pinned key and the anti-rollback
// rule. Its independent half is the SDK's occam.k8s_secret_signature, both
// held to vectors computed outside them.
pub mod k8s_secret_signature;
// A split secret's whole value, signed by the tenant's policy key
// (S-SPLITCOMMIT, 2026-12-13): the envelope, the signing input (bound to the
// stored name) and the verification under the key the image or node pins.
// It reuses k8s_secret_signature's field readers and floor; its independent
// half is the SDK's occam.split_signature, both held to vectors computed
// outside them.
pub mod split_signature;
// A pod's secret volume between a node's agent and api-gw (K8S-7,
// 2026-10-18): the stored name `<image id>-pod-<NAME>`, the request the agent
// records before it claims, and its rules. Its independent half is the SDK's
// occam.k8s.pod_secret_name, vectors computed outside both.
pub mod k8s_pod_secret;
// What an enclave is, as the listings show it (ENC-ROLE, 2026-10-21): derived
// from the node id's hostname and the tenant's k8s join secrets, never
// attested, in no signed result.
pub mod enclave_role;
// Rotating a tenant CA (2026-10-06): the internal route, the headers and the
// answer api-gw relays from enrollment-svc, which alone holds the PKI.
pub mod ca_rotation;
pub mod cert_lifetime;
// How every service opens its database sessions (2026-10-07): the search
// path pinned to `public` at connection, so a schema the application role
// owns can shadow no table the services name without one.
pub mod db_session;
pub mod enrolment_binding;
// The server nonce an enrolment quote commits to (2026-09-29): issued without
// storing anything, checked by the tag the issuer wrote. enrollment-svc issues
// and checks; the agent only carries it, through `enrolment_binding` v2.
pub mod enrolment_nonce;
// The credential a tenant issues to admit an enrolment into it (2026-10-05):
// its string format, the tenant's signature input, the agent's proof of
// possession over the enrolment binding v2, and the one answer to "is a
// credential required?". The SDK's `occam.enrolment_credential` is the
// independent customer half.
pub mod enrolment_credential;
// The recovery of an admitted node whose certificate expired (R-AGENTRECOVER,
// 2026-12-21): its last certificate and a signature with that certificate's
// key over the enrolment binding, presented on the public route instead of a
// credential. enrollment-svc verifies, the agent proves.
pub mod enrolment_recovery;
pub mod errors;
// The stable code of an attestation refusal (F-CODES, 2026-10-06): one table
// of the sentences the policy engine, the shared types and api-gw record as
// `fail_reason`, read by the API's attestation routes and their filter.
pub mod fail_code;
// A measurement at its full length, 32 or 48 bytes, and the one encoding every
// signed or MACed message uses for it (2026-09-28). See
// `docs/architecture/measurement-length.md`.
pub mod measurement;
pub mod policy_rules;
pub mod policy_whitelist;
pub mod policy_set;
pub mod policy_set_store;
// A tenant's signed policy set as a node's agent receives it, the wire form
// of `GET /v1/policy-set` (K8S-5b, 2026-10-17): api-gw writes it, the agent
// reads it and verifies it under the key it pins.
pub mod policy_set_wire;
// The shape of a Kubernetes allowlist signed into a policy (K8S-5b): api-gw's
// write and the agent's decision check it; the NRI plugin is the parser.
pub mod k8s_allowlist;
// A retired policy (2026-10-05) and the one refusal every path gives under
// it: evaluation, enrolment and renewal, secret release and storage.
pub mod policy_retirement;
// The TEE types this service refuses to enrol or attest (B300-03b,
// 2026-10-13): AMD_MI300X, and the two composites until B300-13
// (2026-10-14) admitted them with GPU evidence NRAS verified. One sentence
// for verifier-svc's dispatch, enrollment-svc, api-gw's attestation route
// and its discovery document.
pub mod tee_type_refusal;
// The TCB verdict of a GPU (B300-12, 2026-10-13): one pure function for
// NRAS's claims (route A) and the service's own OCSP and RIMs (route B),
// an `Unknown` status refused before any policy, `permissive` included
// (Q-14). Called by verifier-svc's route A since B300-13.
pub mod gpu_tcb;
// The refusals of NRAS's answer itself (B300-13, 2026-10-14): a token that
// does not verify carries no fact about any GPU, so these are route A's
// sentences, never one of gpu_tcb's four prefixes.
pub mod nras_refusal;
// The TCB posture (TCB-POSTURE, 2026-11-30): the bulletin baseline embedded
// at build, a level's posture against it, the platform id, and the one
// parser of OCCAM_SNP_MIN_TCB. Warn only: refuses nothing.
pub mod tcb_baseline;
pub mod snp_platform;
// Why the platform's TCB was refused, OCCAM_ERR_008 (2026-12-08): the status,
// its cause and Intel's level, written by verifier-svc, answered to the agent
// by enrollment-svc and recorded by api-gw, with the one sentence the
// customer reads.
pub mod tcb_refusal;
// A policy's TCB posture requirement (TCB-POSTURE P8, the spec's section
// 4.2): the one reading of its two columns and the one refusal, signed as
// the trailer `0xFE 0x07` of `policy_set`.
pub mod tcb_posture_requirement;
pub mod whitelist_integrity;
pub mod whitelist_gate_two;
pub mod whitelist_key_chain;
// The `roothash=` token of a measured command line, and the verdict of a
// policy that requires a measured root. One module, because the service that
// checks the token at registration, the evaluator that requires it and the
// guest's init that reads it have to agree on one spelling.
pub mod measured_root;
// The revocation stream's wire format - event name, keep-alive and idle
// timeout, frame encoding - which api-gw writes and the agent reads.
pub mod revocation_stream;
// Revoking an enclave (2026-10-06): the one UPDATE, blacklist and counter
// behind api-gw's routes and enrollment-svc's sweep of the enclaves a tenant
// asked to have revoked when left stale too long, and that setting's bounds.
pub mod enclave_revocation;
pub mod secret_split;
pub mod secret_wrap;
pub mod result_signer_binding;
// The signed release receipt (DEMO-RECEIPT, 2026-10-17): what the decision
// plane signs, with its result key, when it releases a secret; the SDK and
// the demo page verify it.
pub mod release_receipt;
// What a TDX whitelist value stands for: MRTD and RTMR0-2 in one 48-byte
// digest (2026-10-02).
pub mod tdx_td_measurement;
// A TD's MRTD and RTMR0-2 computed from the image it is launched from, so a
// TDX whitelist row can be `source = build` (2026-10-02). Standalone (sha2
// and std); tools/tdx-measure.py is the reference it was ported from.
pub mod tdx_launch;
pub mod tsm_report;
pub mod quote_report_data;
pub mod region;
// Rotating the regional PKI root (S-ROOTROT, 2026-11-12): the routes, the
// request and answer shapes, the root's name and the refusals api-gw and
// enrollment-svc share.
pub mod root_rotation;
// The Relying Party nonce a result may carry as `eat_nonce` (2026-10-06):
// api-gw refuses any other at `POST /v1/attest`, and the agent before it asks
// the control plane for anything. It decodes with `crypto`, so it is not one
// of the modules `tools/typecheck-no-linker.sh` can check alone.
pub mod relying_party_nonce;
// Computing an expected SEV-SNP measurement from an image, so that
// `mrenclaves.source = build` can be checked rather than believed: the
// firmware's GUIDed table and SEV metadata, the kernel-hashes table, the
// SHA-384 accumulator over PAGE_INFO, the VMSA page, and the assembly that
// turns those four into one number.
//
// The assembly is `snp_measurement`, and it is the one that can be wrong
// while every part is right: the digest is a hash chain, so the order pages
// are folded in *is* the result, and every way of getting it wrong yields a
// well-formed 48-byte value for no guest that exists.
//
// None of this has met real firmware. Until `snp_measurement`'s transcript
// has been compared line by line against `tools/snp-digest-steps.py` on a
// machine with a genuine OVMF, a value produced here is unverified in the
// sense this repository means - and the comparison has to be step by step,
// because a single final number that disagrees says nothing about where.
pub mod ovmf_table;
pub mod sev_hash_table;
pub mod snp_launch_digest;
pub mod snp_measurement;
pub mod snp_vmsa;
pub mod http;
pub mod internal_auth;
// Each control-plane service's database role and internal callers, and the
// URL it opens its pool with (S-DBROLES, 2026-11-13).
pub mod service_identity;
pub mod kms_client;
pub mod kms_envelope;
// A sealed column bound to its column and its row by associated data
// (S-DBAD, 2026-12-11).
pub mod column_binding;
pub mod metrics;
pub mod telemetry;
pub mod tenant_crypto;
pub mod tenant_quota;
pub mod tenant_key_migration;
pub mod tenant_region;
pub mod tls;
// The one TLS crypto provider (lot PQ-3, 2026-10-24): rustls on aws-lc-rs,
// X25519MLKEM768 first, then X25519 and P-256.
pub mod tls_provider;
pub mod types;
pub mod x509;
// The reference schema as the database tests apply it (2026-10-07):
// test-only, one copy for the three crates whose fixtures each split the
// schema their own way and broke the same way.
#[cfg(any(test, feature = "test-mocks"))]
pub mod schema_fixture;
// A scratch database with the migrations applied and a pool as one
// service's own role (S-DBROLES, 2026-11-13): test-only.
#[cfg(any(test, feature = "test-mocks"))]
pub mod service_roles_fixture;

pub use errors::*;
pub use measurement::{Measurement, MeasurementError};
pub use types::*;
