//! `dns-dnssec`: DNSSEC validation and signing core — Blueprint Section
//! 15 Phase 6 (plus the underlying Section 9 protocol mechanics).
//!
//! Real cryptography throughout (`ring` for RSA/ECDSA verification,
//! `ed25519-dalek` for Ed25519 verify + sign), not hand-rolled primitives.
//! `chain::validate_chain` implements Section 9's six-step chain-of-trust
//! algorithm as a bottom-up iterative loop, verified in this crate's own
//! tests against a fully self-contained, freshly-keyed 3-level synthetic
//! chain (no dependency on live DNSSEC data or memorized key material).

pub mod algorithm;
pub mod chain;
pub mod dnskey;
pub mod ds;
pub mod error;
pub mod nsec;
pub mod nsec3;
pub mod rollover;
pub mod rrsig;
pub mod trust_anchor;

pub use chain::{validate_chain, KeyRecord, RrsigInfo, TrustLookup, ValidationState};
pub use error::DnssecError;
pub use rrsig::RrsigFields;
pub use trust_anchor::TrustAnchor;
