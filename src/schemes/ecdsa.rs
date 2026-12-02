// SPDX-License-Identifier: MIT OR Apache-2.0
//! ECDSA over P-256, P-384, and secp256k1 via the RustCrypto curve crates.
//!
//! Signing is deterministic (RFC 6979), so the RNG parameter is used only
//! for key generation. Public keys are SEC1 compressed points; signatures
//! are fixed-size `r || s`. ECDSA is not strongly unforgeable
//! (`suf_cma: false`): a valid signature can be mauled into a second valid
//! signature for the same message.

use std::sync::Arc;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{Dsa, DsaPrehash, PrehashInfo};
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for ECDSA over P-256 with SHA-256.
#[cfg(feature = "p256")]
pub const ECDSA_P256: AlgorithmId = AlgorithmId::new("ECDSA-P256");
/// Identifier for ECDSA over P-384 with SHA-384.
#[cfg(feature = "p384")]
pub const ECDSA_P384: AlgorithmId = AlgorithmId::new("ECDSA-P384");
/// Identifier for ECDSA over secp256k1 with SHA-256.
#[cfg(feature = "k256")]
pub const ECDSA_SECP256K1: AlgorithmId = AlgorithmId::new("ECDSA-secp256k1");
/// Identifier for ECDSA over P-521 with SHA-512.
#[cfg(feature = "p521")]
pub const ECDSA_P521: AlgorithmId = AlgorithmId::new("ECDSA-P521");

/// All ECDSA curves enabled in this build.
#[must_use]
pub fn algorithms() -> Vec<AlgorithmId> {
    #[allow(unused_mut)]
    let mut ids = Vec::new();
    #[cfg(feature = "p256")]
    ids.extend([ECDSA_P256]);
    #[cfg(feature = "p384")]
    ids.extend([ECDSA_P384]);
    #[cfg(feature = "k256")]
    ids.extend([ECDSA_SECP256K1]);
    #[cfg(feature = "p521")]
    ids.extend([ECDSA_P521]);
    ids
}

/// Look up an ECDSA curve by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    #[cfg(feature = "p256")]
    if id == ECDSA_P256 {
        return Some(Arc::new(EcdsaP256));
    }
    #[cfg(feature = "p384")]
    if id == ECDSA_P384 {
        return Some(Arc::new(EcdsaP384));
    }
    #[cfg(feature = "k256")]
    if id == ECDSA_SECP256K1 {
        return Some(Arc::new(EcdsaSecp256k1));
    }
    #[cfg(feature = "p521")]
    if id == ECDSA_P521 {
        return Some(Arc::new(EcdsaP521));
    }
    let _ = id;
    None
}

macro_rules! define_ecdsa {
    ($(#[$doc:meta])* $adapter:ident, $curve:ident, $id:expr, $std:literal, $sk_len:literal, $pk_len:literal, $sig_len:literal, $top_mask:literal, $ph_name:literal, $ph_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Dsa for $adapter {
            fn info(&self) -> DsaInfo {
                DsaInfo {
                    id: $id,
                    claimed_nist_level: None,
                    euf_cma: true,
                    suf_cma: false,
                    supports_context: false,
                    standard: $std.into(),
                    public_key_len: $pk_len,
                    secret_key_len: $sk_len,
                    signature_len: $sig_len,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut bytes = Zeroizing::new([0u8; $sk_len]);
                // Rejection-sample until the bytes form a valid nonzero
                // scalar; failure probability per draw is negligible.
                for _ in 0..64 {
                    rng.fill_bytes(bytes.as_mut());
                    // Constrain the top byte to the curve's bit length so
                    // rejection sampling converges (matters for P-521).
                    bytes[0] &= $top_mask;
                    if let Ok(sk) = $curve::ecdsa::SigningKey::from_slice(bytes.as_ref()) {
                        let vk = $curve::ecdsa::VerifyingKey::from(&sk);
                        let sec1 = vk.to_sec1_point(true);
                        return Ok(KeyPair {
                            public: PublicKey::from_bytes($id, sec1.as_bytes().to_vec()),
                            secret: SecretKey::from_bytes($id, bytes.to_vec()),
                        });
                    }
                }
                Err(Error::Backend("scalar rejection sampling failed".into()))
            }

            fn sign(
                &self,
                key: &SecretKey,
                message: &[u8],
                _rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                let bytes = key.bytes_for($id)?;
                let sk = $curve::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                use $curve::ecdsa::signature::Signer;
                let sig: $curve::ecdsa::Signature = sk.sign(message);
                Ok(sig.to_bytes().to_vec())
            }

            fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
                let bytes = key.bytes_for($id)?;
                let sk = $curve::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let vk = $curve::ecdsa::VerifyingKey::from(&sk);
                Ok(PublicKey::from_bytes(
                    $id,
                    vk.to_sec1_point(true).as_bytes().to_vec(),
                ))
            }

            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let bytes = key.bytes_for($id)?;
                let vk = $curve::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig = $curve::ecdsa::Signature::from_slice(signature).map_err(|_| {
                    Error::InvalidLength {
                        field: "signature",
                        expected: $sig_len,
                        actual: signature.len(),
                    }
                })?;
                use $curve::ecdsa::signature::Verifier;
                vk.verify(message, &sig).map_err(|_| Error::VerificationFailed)
            }
        }

        impl DsaPrehash for $adapter {
            fn prehash_info(&self) -> PrehashInfo {
                PrehashInfo {
                    digest: $ph_name.into(),
                    digest_len: $ph_len,
                }
            }

            fn sign_prehash(
                &self,
                key: &SecretKey,
                digest: &[u8],
                _rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                use $curve::ecdsa::signature::hazmat::PrehashSigner;
                if digest.len() != $ph_len {
                    return Err(Error::InvalidLength {
                        field: "message digest",
                        expected: $ph_len,
                        actual: digest.len(),
                    });
                }
                let bytes = key.bytes_for($id)?;
                let sk = $curve::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig: $curve::ecdsa::Signature = sk
                    .sign_prehash(digest)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok(sig.to_bytes().to_vec())
            }

            fn verify_prehash(
                &self,
                key: &PublicKey,
                digest: &[u8],
                signature: &[u8],
            ) -> Result<()> {
                use $curve::ecdsa::signature::hazmat::PrehashVerifier;
                if digest.len() != $ph_len {
                    return Err(Error::InvalidLength {
                        field: "message digest",
                        expected: $ph_len,
                        actual: digest.len(),
                    });
                }
                let bytes = key.bytes_for($id)?;
                let vk = $curve::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig = $curve::ecdsa::Signature::from_slice(signature)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                vk.verify_prehash(digest, &sig)
                    .map_err(|_| Error::VerificationFailed)
            }
        }
    };
}

#[cfg(feature = "p256")]
define_ecdsa!(
    /// ECDSA over NIST P-256 (SHA-256, RFC 6979 deterministic).
    EcdsaP256, p256, ECDSA_P256, "FIPS 186-5 (P-256)", 32, 33, 64, 0xFF, "SHA-256", 32
);
#[cfg(feature = "p384")]
define_ecdsa!(
    /// ECDSA over NIST P-384 (SHA-384, RFC 6979 deterministic).
    EcdsaP384, p384, ECDSA_P384, "FIPS 186-5 (P-384)", 48, 49, 96, 0xFF, "SHA-384", 48
);
#[cfg(feature = "k256")]
define_ecdsa!(
    /// ECDSA over secp256k1 (SHA-256, RFC 6979 deterministic).
    EcdsaSecp256k1, k256, ECDSA_SECP256K1, "SEC 2 (secp256k1)", 32, 33, 64, 0xFF, "SHA-256", 32
);
#[cfg(feature = "p521")]
define_ecdsa!(
    /// ECDSA over NIST P-521 (SHA-512, RFC 6979 deterministic).
    EcdsaP521, p521, ECDSA_P521, "FIPS 186-5 (P-521)", 66, 67, 132, 0x01, "SHA-512", 64
);
