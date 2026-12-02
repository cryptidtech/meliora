// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed448 (RFC 8032) via `ed448-goldilocks-plus`.
//!
//! Ed448 natively defines a context string (up to 255 bytes, empty by
//! default), so `supports_context` is true. Key generation draws the 57-byte
//! secret from the caller's RNG directly, decoupling Meliora from the
//! backend's `rand_core` generation.

use ed448_goldilocks_plus::{Signature, SigningKey, VerifyingKey};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{ContextDsa, Dsa, DsaPrehash, PrehashInfo};
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for Ed448.
pub const ED448: AlgorithmId = AlgorithmId::new("Ed448");

const SECRET_LEN: usize = 57;
const PUBLIC_LEN: usize = 57;
const SIG_LEN: usize = 114;

/// Ed448 signature scheme, optionally bound to a context string at
/// construction ([`ContextDsa::new`]).
#[derive(Debug, Default, Clone)]
pub struct Ed448 {
    context: Vec<u8>,
}

impl Dsa for Ed448 {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: ED448,
            claimed_nist_level: None,
            euf_cma: true,
            // Conservative: backend canonical-s enforcement not yet audited,
            // so no strong-unforgeability claim is made.
            suf_cma: false,
            supports_context: true,
            standard: "RFC 8032 (Ed448)".into(),
            public_key_len: PUBLIC_LEN,
            secret_key_len: SECRET_LEN,
            signature_len: SIG_LEN,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut seed = Zeroizing::new([0u8; SECRET_LEN]);
        rng.fill_bytes(seed.as_mut());
        let sk = SigningKey::from_bytes(&(*seed).into());
        let vk = sk.verifying_key();
        Ok(KeyPair {
            public: PublicKey::from_bytes(ED448, vk.to_bytes().as_slice().to_vec()),
            secret: SecretKey::from_bytes(ED448, seed.to_vec()),
        })
    }

    fn sign(&self, key: &SecretKey, message: &[u8], _rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let bytes = key.bytes_for(ED448)?;
        let seed: Zeroizing<[u8; SECRET_LEN]> =
            Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                field: "secret key",
                expected: SECRET_LEN,
                actual: bytes.len(),
            })?);
        let sk = SigningKey::from_bytes(&(*seed).into());
        let sig = sk
            .sign_ctx(&self.context, message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.to_bytes().to_vec())
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let bytes = key.bytes_for(ED448)?;
        let seed: Zeroizing<[u8; SECRET_LEN]> =
            Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                field: "secret key",
                expected: SECRET_LEN,
                actual: bytes.len(),
            })?);
        let sk = SigningKey::from_bytes(&(*seed).into());
        Ok(PublicKey::from_bytes(
            ED448,
            sk.verifying_key().to_bytes().as_slice().to_vec(),
        ))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(ED448)?;
        let encoded: [u8; PUBLIC_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength {
            field: "public key",
            expected: PUBLIC_LEN,
            actual: bytes.len(),
        })?;
        let vk =
            VerifyingKey::from_bytes(&encoded).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig_bytes: [u8; SIG_LEN] = signature.try_into().map_err(|_| Error::InvalidLength {
            field: "signature",
            expected: SIG_LEN,
            actual: signature.len(),
        })?;
        let sig =
            Signature::try_from(&sig_bytes[..]).map_err(|e| Error::InvalidKey(e.to_string()))?;
        vk.verify_ctx(&sig, &self.context, message)
            .map_err(|_| Error::VerificationFailed)
    }
}

impl ContextDsa for Ed448 {
    fn new(context: &[u8]) -> Result<Self> {
        crate::dsa::check_context(context)?;
        Ok(Self {
            context: context.to_vec(),
        })
    }

    fn context(&self) -> &[u8] {
        &self.context
    }
}

/// Replays a caller-supplied 64-byte digest through goldilocks'
/// [`ed448_goldilocks_plus::PreHash`] interface.
struct FixedPrehash64([u8; 64]);

impl ed448_goldilocks_plus::PreHash for FixedPrehash64 {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0);
    }
}

impl DsaPrehash for Ed448 {
    fn prehash_info(&self) -> PrehashInfo {
        PrehashInfo {
            digest: "SHAKE256-64".into(),
            digest_len: 64,
        }
    }

    /// Ed448ph (RFC 8032 §5.2) bound to this instance's context. Pre-hash
    /// signatures are domain-separated from pure Ed448 signatures.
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
        let bytes = key.bytes_for(ED448)?;
        let seed: Zeroizing<[u8; SECRET_LEN]> =
            Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                field: "secret key",
                expected: SECRET_LEN,
                actual: bytes.len(),
            })?);
        let sk = SigningKey::from_bytes(&(*seed).into());
        let ctx = (!self.context.is_empty()).then_some(self.context.as_slice());
        let sig = sk
            .sign_prehashed(ctx, FixedPrehash64(ph))
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify_prehash(&self, key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<()> {
        let ph: [u8; 64] = digest.try_into().map_err(|_| Error::InvalidLength {
            field: "message digest",
            expected: 64,
            actual: digest.len(),
        })?;
        let bytes = key.bytes_for(ED448)?;
        let encoded: [u8; PUBLIC_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength {
            field: "public key",
            expected: PUBLIC_LEN,
            actual: bytes.len(),
        })?;
        let vk =
            VerifyingKey::from_bytes(&encoded).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig = Signature::try_from(signature).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let ctx = (!self.context.is_empty()).then_some(self.context.as_slice());
        vk.verify_prehashed(&sig, ctx, FixedPrehash64(ph))
            .map_err(|_| Error::VerificationFailed)
    }
}
