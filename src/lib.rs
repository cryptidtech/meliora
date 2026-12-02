// SPDX-License-Identifier: MIT OR Apache-2.0
//! # Meliora — pluggable cryptography abstraction
//!
//! Meliora ("better things") defines a small, dyn-safe trait surface for
//! cryptographic operations so that applications depend on the *contract*
//! rather than on any particular implementation:
//!
//! - [`Kem`](kem::Kem) — key encapsulation, the unifying shape for key
//!   establishment. Post-quantum KEMs satisfy it natively; classical
//!   Diffie-Hellman satisfies it via the DHKEM construction (RFC 9180) and
//!   RSA via key transport. There is no post-quantum Diffie-Hellman, so the
//!   KEM shape — not the KEX shape — is the common denominator.
//! - [`Dsa`](dsa::Dsa) — digital signatures with first-class context strings
//!   (FIPS 204/205) and an always-present RNG parameter so that randomized
//!   (RSA-PSS, hedged ML-DSA) and deterministic (Ed25519) schemes share one
//!   signature shape.
//! - [`Provider`](provider::Provider) — runtime discovery and construction of
//!   algorithms by identifier, so an application can select its cryptography
//!   from configuration and an alternative implementation can be swapped in
//!   by implementing these traits.
//!
//! Every concrete scheme lives behind a cargo feature (`ed25519`, `x25519`,
//! `frodokem`, …) and the core crate compiles with no scheme dependencies at
//! all. Algorithm metadata ([`KemInfo`](alg::KemInfo), [`DsaInfo`](alg::DsaInfo))
//! carries claimed NIST security levels and security notions as queryable data
//! so callers can enforce policy (for example "SUF-CMA signatures only").
//!
//! This crate is intentionally self-contained — it depends on nothing else in
//! the repository that hosts it — so that it can be audited, versioned, and
//! replaced independently.

#![forbid(unsafe_code)]
#![warn(missing_docs, unused_qualifications)]

pub mod alg;
pub mod dsa;
pub mod error;
pub mod kem;
pub mod key;
pub mod nike;
pub mod policy;
pub mod provider;
pub mod schemes;
pub mod threshold;

#[cfg(any(feature = "frost", feature = "fn-dsa"))]
pub(crate) mod rng06;

pub use alg::{AlgorithmId, DsaInfo, KemInfo};
pub use dsa::{ContextDsa, Dsa, DsaPrehash, MAX_CONTEXT_LEN, PrehashInfo, StatefulDsa};
pub use error::Error;
pub use kem::{Kem, KemDerand};
pub use key::{KeyPair, PublicKey, SecretKey, SharedSecret};
pub use nike::{Nike, NikeInfo};
pub use policy::Policy;
pub use provider::{Provider, SoftwareProvider};

/// Convenience alias for fallible Meliora operations.
pub type Result<T> = core::result::Result<T, Error>;
