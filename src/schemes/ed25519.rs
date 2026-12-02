// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed25519 (RFC 8032) signatures via `ed25519-dalek`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{Dsa, DsaPrehash, PrehashInfo};
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for Ed25519.
pub const ED25519: AlgorithmId = AlgorithmId::new("Ed25519");

const SECRET_LEN: usize = 32;
const PUBLIC_LEN: usize = 32;
const SIG_LEN: usize = 64;

/// Ed25519 signature scheme.
///
/// Deterministic (the RNG parameter is used only for key generation) and
/// context-free: a non-empty context string is rejected because RFC 8032's
/// plain Ed25519 defines none.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519;

impl Ed25519 {
    fn signing_key(key: &SecretKey) -> Result<SigningKey> {
        let bytes = key.bytes_for(ED25519)?;
        let seed: Zeroizing<[u8; SECRET_LEN]> =
            Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                field: "secret key",
                expected: SECRET_LEN,
                actual: bytes.len(),
            })?);
        Ok(SigningKey::from_bytes(&seed))
    }

    fn verifying_key(key: &PublicKey) -> Result<VerifyingKey> {
        let bytes = key.bytes_for(ED25519)?;
        let encoded: [u8; PUBLIC_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength {
            field: "public key",
            expected: PUBLIC_LEN,
            actual: bytes.len(),
        })?;
        VerifyingKey::from_bytes(&encoded).map_err(|e| Error::InvalidKey(e.to_string()))
    }
}

impl Dsa for Ed25519 {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: ED25519,
            claimed_nist_level: None,
            euf_cma: true,
            suf_cma: true,
            supports_context: false,
            standard: "RFC 8032".into(),
            public_key_len: PUBLIC_LEN,
            secret_key_len: SECRET_LEN,
            signature_len: SIG_LEN,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut seed = Zeroizing::new([0u8; SECRET_LEN]);
        rng.fill_bytes(seed.as_mut());
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        Ok(KeyPair {
            public: PublicKey::from_bytes(ED25519, vk.to_bytes().to_vec()),
            secret: SecretKey::from_bytes(ED25519, seed.to_vec()),
        })
    }

    fn sign(&self, key: &SecretKey, message: &[u8], _rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let sk = Self::signing_key(key)?;
        Ok(sk.sign(message).to_bytes().to_vec())
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let sk = Self::signing_key(key)?;
        Ok(PublicKey::from_bytes(
            ED25519,
            sk.verifying_key().to_bytes().to_vec(),
        ))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let vk = Self::verifying_key(key)?;
        let encoded: [u8; SIG_LEN] = signature.try_into().map_err(|_| Error::InvalidLength {
            field: "signature",
            expected: SIG_LEN,
            actual: signature.len(),
        })?;
        let sig = Signature::from_bytes(&encoded);
        // verify_strict rejects small-order/mixed-order components, which is
        // what backs the SUF-CMA claim in `info()`.
        vk.verify_strict(message, &sig)
            .map_err(|_| Error::VerificationFailed)
    }
}

/// Replays a caller-supplied 64-byte digest through the [`Digest`]
/// interface dalek's pre-hashed API requires. Updates are rejected by
/// construction: the value is fixed at creation.
#[derive(Clone)]
struct FixedDigest64([u8; 64]);

impl Default for FixedDigest64 {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl sha2::digest::HashMarker for FixedDigest64 {}

impl sha2::digest::Update for FixedDigest64 {
    fn update(&mut self, _data: &[u8]) {}
}

impl sha2::digest::OutputSizeUser for FixedDigest64 {
    type OutputSize = sha2::digest::consts::U64;
}

impl sha2::digest::FixedOutput for FixedDigest64 {
    fn finalize_into(self, out: &mut sha2::digest::Output<Self>) {
        out.copy_from_slice(&self.0);
    }
}

impl sha2::digest::Reset for FixedDigest64 {
    fn reset(&mut self) {}
}

impl sha2::digest::FixedOutputReset for FixedDigest64 {
    fn finalize_into_reset(&mut self, out: &mut sha2::digest::Output<Self>) {
        out.copy_from_slice(&self.0);
    }
}

impl DsaPrehash for Ed25519 {
    fn prehash_info(&self) -> PrehashInfo {
        PrehashInfo {
            digest: "SHA-512".into(),
            digest_len: 64,
        }
    }

    /// Ed25519ph (RFC 8032 §5.1) with an empty context. Pre-hash
    /// signatures are domain-separated from pure Ed25519 signatures.
    fn sign_prehash(
        &self,
        key: &SecretKey,
        digest: &[u8],
        _rng: &mut dyn CryptoRng,
    ) -> Result<Vec<u8>> {
        let ph: [u8; 64] = digest.try_into().map_err(|_| Error::InvalidLength {
            field: "message digest",
            expected: 64,
            actual: digest.len(),
        })?;
        let sk = Self::signing_key(key)?;
        let sig = sk
            .sign_prehashed(FixedDigest64(ph), None)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify_prehash(&self, key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<()> {
        let ph: [u8; 64] = digest.try_into().map_err(|_| Error::InvalidLength {
            field: "message digest",
            expected: 64,
            actual: digest.len(),
        })?;
        let vk = Self::verifying_key(key)?;
        let encoded: [u8; SIG_LEN] = signature.try_into().map_err(|_| Error::InvalidLength {
            field: "signature",
            expected: SIG_LEN,
            actual: signature.len(),
        })?;
        let sig = Signature::from_bytes(&encoded);
        vk.verify_prehashed(FixedDigest64(ph), None, &sig)
            .map_err(|_| Error::VerificationFailed)
    }
}
