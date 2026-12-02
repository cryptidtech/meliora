// SPDX-License-Identifier: MIT OR Apache-2.0
//! Non-Interactive Key Exchange (NIKE): classical Diffie-Hellman agreement.
//!
//! A NIKE lets two parties with long-term keypairs compute a shared secret
//! from (own secret, peer public) without exchanging messages. This is the
//! primitive ECIES-style protocols need: the caller owns ephemeral-key
//! handling, wire format, and KDF policy; [`Nike::agree`] returns the raw
//! agreement output.
//!
//! **Classical only.** No practical post-quantum NIKE exists; every adapter
//! behind this trait is pre-quantum. Post-quantum key establishment goes
//! through [`crate::Kem`] instead — that is why [`NikeInfo`] carries no
//! `claimed_nist_level` field at all.

use rand_core::CryptoRng;

use std::borrow::Cow;

use crate::Result;
use crate::alg::AlgorithmId;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Queryable metadata for a NIKE algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct NikeInfo {
    /// Algorithm identifier.
    pub id: AlgorithmId,
    /// The defining specification (RFC or SEC document).
    pub standard: Cow<'static, str>,
    /// Public key length in bytes.
    pub public_key_len: usize,
    /// Secret key length in bytes.
    pub secret_key_len: usize,
    /// Shared secret (raw agreement output) length in bytes.
    pub shared_secret_len: usize,
}

/// A Non-Interactive Key Exchange scheme.
///
/// Implementations are stateless handles; keys are held by the caller as
/// byte-backed [`SecretKey`]/[`PublicKey`] values tagged with the algorithm
/// id. The trait is dyn-safe: `Arc<dyn Nike>` values come from provider
/// registries.
pub trait Nike: Send + Sync {
    /// Metadata for this algorithm.
    fn info(&self) -> NikeInfo;

    /// Generate a fresh keypair.
    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair>;

    /// Derive the public key from a secret key.
    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey>;

    /// Compute the shared secret between `secret` and `peer`.
    ///
    /// Returns the raw agreement output (Montgomery u-coordinate or
    /// Weierstrass x-coordinate); the caller is responsible for running it
    /// through a KDF before use as key material. Montgomery adapters reject
    /// the all-zero DH output produced by low-order peer points
    /// ([`crate::Error::NonContributory`]); this does not make the exchange
    /// contributory (non-canonical u-coordinate encodings are still accepted,
    /// matching dalek).
    fn agree(&self, secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret>;
}
