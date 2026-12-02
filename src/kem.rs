// SPDX-License-Identifier: MIT OR Apache-2.0
//! Key encapsulation mechanism traits.

use rand_core::CryptoRng;

use crate::Result;
use crate::alg::KemInfo;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// A key encapsulation mechanism.
///
/// This is the unifying shape for key establishment: post-quantum KEMs
/// (ML-KEM, FrodoKEM, …) implement it natively, classical Diffie-Hellman
/// implements it via the DHKEM construction (RFC 9180 §4.1), and RSA via key
/// transport. Implementations are object-safe so applications can select an
/// algorithm at runtime from configuration.
pub trait Kem: Send + Sync {
    /// Metadata for this algorithm: lengths, security claims, specification.
    fn info(&self) -> KemInfo;

    /// Generate a fresh keypair using the supplied RNG.
    ///
    /// # Errors
    /// Returns an error if the underlying scheme rejects the generated
    /// material (rare; scheme-specific).
    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair>;

    /// Encapsulate a fresh shared secret to `recipient`, returning the
    /// ciphertext (encapsulated key) and the shared secret.
    ///
    /// # Errors
    /// Returns an error if `recipient` fails validation or belongs to a
    /// different algorithm.
    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)>;

    /// Derive the public (encapsulation) key from a secret key, for schemes
    /// whose secret-key encoding embeds or determines it.
    ///
    /// # Errors
    /// [`crate::Error::UnsupportedAlgorithm`] for schemes whose secret
    /// encoding cannot yield the public key; key-mismatch and decoding
    /// errors otherwise.
    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let _ = secret;
        Err(crate::Error::UnsupportedAlgorithm(self.info().id))
    }

    /// Decapsulate `ciphertext` with `secret`, recovering the shared secret.
    ///
    /// Error behavior is algorithm-defined: implicit-rejection KEMs (ML-KEM)
    /// return a pseudorandom secret for malformed ciphertexts instead of an
    /// error; explicit-rejection schemes (RSA key transport) return
    /// [`crate::Error::DecapsulationFailed`]. Callers must not treat a
    /// returned secret as proof the ciphertext was well-formed.
    ///
    /// # Errors
    /// See above; also key-mismatch and length errors.
    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret>;
}

/// Derandomized KEM operations for known-answer testing.
///
/// FIPS 140-3 / ACVP validation requires deterministic test vectors, and
/// encapsulation is inherently randomized — this trait is the seam that makes
/// KATs possible. Production code must never call these with non-test seeds.
pub trait KemDerand: Kem {
    /// Length in bytes of the seed accepted by [`Self::generate_from_seed`].
    fn keypair_seed_len(&self) -> usize;

    /// Length in bytes of the seed accepted by [`Self::encapsulate_derand`].
    fn encapsulation_seed_len(&self) -> usize;

    /// Deterministically generate a keypair from `seed`.
    ///
    /// # Errors
    /// Length and scheme-specific validation errors.
    fn generate_from_seed(&self, seed: &[u8]) -> Result<KeyPair>;

    /// Deterministically encapsulate to `recipient` using `seed` in place of
    /// fresh randomness.
    ///
    /// # Errors
    /// Length and scheme-specific validation errors.
    fn encapsulate_derand(
        &self,
        recipient: &PublicKey,
        seed: &[u8],
    ) -> Result<(Vec<u8>, SharedSecret)>;
}
