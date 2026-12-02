// SPDX-License-Identifier: MIT OR Apache-2.0
//! Digital signature algorithm trait.

use rand_core::CryptoRng;

use crate::Result;
use crate::alg::DsaInfo;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// A digital signature algorithm.
///
/// One signature shape covers deterministic schemes (Ed25519, RFC 6979
/// ECDSA) and randomized schemes (RSA-PSS, hedged ML-DSA): `rng` is always
/// present; deterministic schemes ignore it.
///
/// Context strings are deliberately absent here. Schemes that define them
/// (ML-DSA, SLH-DSA, Ed448) additionally implement [`ContextDsa`]; for those
/// schemes, this trait's `sign`/`verify` use the empty context — the default
/// their specifications prescribe. Domain separation is therefore impossible
/// to request from a scheme that doesn't define it.
pub trait Dsa: Send + Sync {
    /// Metadata for this algorithm: lengths, security claims, specification.
    fn info(&self) -> DsaInfo;

    /// Generate a fresh keypair using the supplied RNG.
    ///
    /// # Errors
    /// Scheme-specific generation failures (rare).
    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair>;

    /// Sign `message` under `key`.
    ///
    /// # Errors
    /// Key-mismatch and encoding errors.
    fn sign(&self, key: &SecretKey, message: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>>;

    /// Verify `signature` over `message` under `key`.
    ///
    /// # Errors
    /// [`crate::Error::VerificationFailed`] if the signature does not verify;
    /// key-mismatch and encoding errors as for [`Self::sign`].
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()>;

    /// Derive the public (verifying) key from a secret key, for schemes
    /// whose secret encoding embeds or determines it.
    ///
    /// # Errors
    /// [`crate::Error::UnsupportedAlgorithm`] where derivation is not
    /// possible; key-mismatch and decoding errors otherwise.
    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let _ = key;
        Err(crate::Error::UnsupportedAlgorithm(self.info().id))
    }
}

/// Maximum context-string length shared by every context-supporting scheme
/// (FIPS 204 §5.2, FIPS 205 §10.2, RFC 8032 §5.2): 255 bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A signature scheme whose specification defines a context string
/// (ML-DSA, SLH-DSA, Ed448).
///
/// The context is fixed at construction: [`ContextDsa::new`] binds the
/// domain-separation string into the scheme instance, and the inherited
/// [`Dsa`] `sign`/`verify` then use it — no extra signing methods. A
/// `Default` instance uses the empty context, the default every relevant
/// specification prescribes.
pub trait ContextDsa: Dsa {
    /// Construct this scheme bound to `context` (≤ 255 bytes).
    ///
    /// # Errors
    /// [`crate::Error::InvalidLength`] if `context` exceeds
    /// [`MAX_CONTEXT_LEN`].
    fn new(context: &[u8]) -> Result<Self>
    where
        Self: Sized;

    /// The context bound at construction.
    fn context(&self) -> &[u8];
}

/// Validate a context string against [`MAX_CONTEXT_LEN`].
///
/// # Errors
/// [`crate::Error::InvalidLength`] on overflow.
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "ed448"))]
pub(crate) fn check_context(context: &[u8]) -> Result<()> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(crate::Error::InvalidLength {
            field: "context",
            expected: MAX_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    Ok(())
}

/// A stateful (one-time or few-time) signature scheme: Lamport, XMSS, XMSS-MT.
///
/// Signing **consumes key state**. The caller receives the advanced state
/// back and MUST atomically persist it before releasing the signature —
/// reusing an earlier state is a catastrophic break for these schemes (two
/// Lamport signatures under one key, or two XMSS signatures under one leaf
/// index, forfeit unforgeability). This is why `sign` takes the key by value
/// and why these schemes do not implement [`Dsa`].
///
/// Context strings are not part of these schemes' definitions, so there is
/// no `context` parameter.
pub trait StatefulDsa: Send + Sync {
    /// Metadata for this algorithm.
    fn info(&self) -> DsaInfo;

    /// Total number of signatures a fresh key supports (1 for Lamport).
    fn capacity(&self) -> u64;

    /// Generate a fresh keypair using the supplied RNG.
    ///
    /// # Errors
    /// Scheme-specific generation failures.
    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair>;

    /// Sign `message`, consuming the key state.
    ///
    /// Returns the signature and the advanced key state, or `None` when the
    /// key is exhausted. Persist the returned state before using the
    /// signature.
    ///
    /// # Errors
    /// Exhausted or already-used key state, key mismatch, encoding errors.
    fn sign(&self, key: SecretKey, message: &[u8]) -> Result<(Vec<u8>, Option<SecretKey>)>;

    /// Verify `signature` over `message` under `key`.
    ///
    /// # Errors
    /// [`crate::Error::VerificationFailed`] and encoding errors.
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()>;

    /// Derive the public (verifying) key from a secret key state, for
    /// schemes whose secret encoding embeds or determines it.
    ///
    /// # Errors
    /// [`crate::Error::UnsupportedAlgorithm`] where derivation is not
    /// possible; key-mismatch and decoding errors otherwise.
    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let _ = key;
        Err(crate::Error::UnsupportedAlgorithm(self.info().id))
    }
}

/// Queryable requirements for a scheme's pre-hash signing mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PrehashInfo {
    /// The digest the caller must apply to the message (e.g. `SHA-512`,
    /// `SHAKE256-64`).
    pub digest: std::borrow::Cow<'static, str>,
    /// Required digest length in bytes.
    pub digest_len: usize,
}

/// Pre-hash signing: sign a caller-computed digest instead of the message,
/// for streaming and large-document workflows.
///
/// The caller hashes the message with exactly the digest named by
/// [`DsaPrehash::prehash_info`] and passes the output. Semantics differ by
/// family and are part of each adapter's contract:
///
/// - **ECDSA / RSA-PSS**: pre-hash *is* the normal signing mode — a
///   signature over `digest(M)` verifies with the plain [`Dsa`] methods on
///   `M` and vice versa.
/// - **EdDSA (Ed25519ph / Ed448ph)**: RFC 8032's pre-hash variants are
///   domain-separated — pre-hash signatures do NOT verify as pure EdDSA
///   signatures or vice versa.
///
/// HashML-DSA / HashSLH-DSA (FIPS 204/205 §5.4) are not yet exposed because
/// the backend crates do not implement them.
pub trait DsaPrehash: Dsa {
    /// The digest requirement for this scheme's pre-hash mode.
    fn prehash_info(&self) -> PrehashInfo;

    /// Sign a pre-computed message digest.
    ///
    /// # Errors
    /// Invalid key material, wrong digest length, or backend failure.
    fn sign_prehash(
        &self,
        key: &SecretKey,
        digest: &[u8],
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<u8>>;

    /// Verify a signature over a pre-computed message digest.
    ///
    /// # Errors
    /// [`crate::Error::VerificationFailed`] or decode errors.
    fn verify_prehash(&self, key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<()>;
}
