// SPDX-License-Identifier: MIT OR Apache-2.0
//! RSA via the RustCrypto `rsa` crate: OAEP key transport presented as a KEM,
//! and RSA-PSS signatures.
//!
//! - **KEM:** encapsulation generates a fresh 32-byte secret and encrypts it
//!   with RSA-OAEP-SHA256 (key transport). Decapsulation is
//!   explicit-rejection: a malformed ciphertext returns
//!   [`crate::Error::DecapsulationFailed`]. Implementations must take care to
//!   handle that failure without leaking timing to remote peers.
//!   This surface is available only through the `rsa-kem-hazmat` feature and
//!   MUST NOT be used where an attacker can observe operation timing; the
//!   backend remains affected by RUSTSEC-2023-0071.
//! - **DSA:** RSA-PSS with SHA-256, randomized salt (the RNG parameter is
//!   genuinely consumed). PSS is strongly unforgeable (`suf_cma: true`).
//!
//! Keys are DER-encoded: PKCS#8 for private keys, SPKI for public keys —
//! encodings are variable-length, so the key-length metadata is a nominal
//! maximum, not an exact size.

use std::sync::Arc;

use rand_core::CryptoRng;
#[cfg(feature = "rsa-kem-hazmat")]
use rsa::Oaep;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
#[cfg(feature = "rsa-kem-hazmat")]
use zeroize::Zeroizing;

use crate::Result;
#[cfg(feature = "rsa-kem-hazmat")]
use crate::alg::KemInfo;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{Dsa, DsaPrehash, PrehashInfo};
use crate::error::Error;
#[cfg(feature = "rsa-kem-hazmat")]
use crate::kem::Kem;
#[cfg(feature = "rsa-kem-hazmat")]
use crate::key::SharedSecret;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for the RSA-2048 OAEP-SHA256 key-transport KEM.
#[cfg(feature = "rsa-kem-hazmat")]
pub const RSA_2048_OAEP: AlgorithmId = AlgorithmId::new("RSA-2048-OAEP-SHA256");
/// Identifier for the RSA-3072 OAEP-SHA256 key-transport KEM.
#[cfg(feature = "rsa-kem-hazmat")]
pub const RSA_3072_OAEP: AlgorithmId = AlgorithmId::new("RSA-3072-OAEP-SHA256");
/// Identifier for the RSA-4096 OAEP-SHA256 key-transport KEM.
#[cfg(feature = "rsa-kem-hazmat")]
pub const RSA_4096_OAEP: AlgorithmId = AlgorithmId::new("RSA-4096-OAEP-SHA256");
/// Identifier for RSA-2048 PSS-SHA256 signatures.
pub const RSA_2048_PSS: AlgorithmId = AlgorithmId::new("RSA-2048-PSS-SHA256");
/// Identifier for RSA-3072 PSS-SHA256 signatures.
pub const RSA_3072_PSS: AlgorithmId = AlgorithmId::new("RSA-3072-PSS-SHA256");
/// Identifier for RSA-4096 PSS-SHA256 signatures.
pub const RSA_4096_PSS: AlgorithmId = AlgorithmId::new("RSA-4096-PSS-SHA256");

/// All RSA KEM (OAEP key transport) parameter sets.
#[cfg(feature = "rsa-kem-hazmat")]
pub const KEM_ALGORITHMS: [AlgorithmId; 3] = [RSA_2048_OAEP, RSA_3072_OAEP, RSA_4096_OAEP];
/// All RSA PSS signature parameter sets.
pub const DSA_ALGORITHMS: [AlgorithmId; 3] = [RSA_2048_PSS, RSA_3072_PSS, RSA_4096_PSS];

/// Shared-secret length for the OAEP key-transport KEM.
#[cfg(feature = "rsa-kem-hazmat")]
const SS_LEN: usize = 32;

fn generate_keypair(id: AlgorithmId, bits: usize, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
    let private = RsaPrivateKey::new(&mut rng, bits).map_err(|e| Error::Backend(e.to_string()))?;
    let public = RsaPublicKey::from(&private);
    let sk_der = private
        .to_pkcs8_der()
        .map_err(|e| Error::Backend(e.to_string()))?;
    let pk_der = public
        .to_public_key_der()
        .map_err(|e| Error::Backend(e.to_string()))?;
    Ok(KeyPair {
        public: PublicKey::from_bytes(id, pk_der.as_bytes().to_vec()),
        secret: SecretKey::from_bytes(id, sk_der.as_bytes().to_vec()),
    })
}

fn private_from(key: &SecretKey, id: AlgorithmId, expected_bits: usize) -> Result<RsaPrivateKey> {
    let bytes = key.bytes_for(id)?;
    let private =
        RsaPrivateKey::from_pkcs8_der(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
    validate_modulus_bits(private.n(), expected_bits)?;
    Ok(private)
}

fn public_from(key: &PublicKey, id: AlgorithmId, expected_bits: usize) -> Result<RsaPublicKey> {
    let bytes = key.bytes_for(id)?;
    let public =
        RsaPublicKey::from_public_key_der(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
    validate_modulus_bits(public.n(), expected_bits)?;
    Ok(public)
}

fn validate_modulus_bits(n: &BoxedUint, expected: usize) -> Result<()> {
    // The modulus bit width; `BoxedUint::bit_width` only exists from
    // crypto-bigint 0.7.11, and `bits` is deprecated there.
    let actual = n.bits_precision() - n.leading_zeros();
    if actual as usize != expected {
        return Err(Error::InvalidKey(format!(
            "RSA modulus has {actual} bits; algorithm requires exactly {expected} bits"
        )));
    }
    Ok(())
}

fn derive_public(key: &SecretKey, id: AlgorithmId, expected_bits: usize) -> Result<PublicKey> {
    let private = private_from(key, id, expected_bits)?;
    let der = RsaPublicKey::from(&private)
        .to_public_key_der()
        .map_err(|e| Error::Backend(e.to_string()))?;
    Ok(PublicKey::from_bytes(id, der.as_bytes().to_vec()))
}

#[cfg(feature = "rsa-kem-hazmat")]
macro_rules! define_rsa_oaep {
    ($(#[$doc:meta])* $adapter:ident, $id:expr, $bits:literal, $pk_len:literal, $sk_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Kem for $adapter {
            fn info(&self) -> KemInfo {
                KemInfo {
                    id: $id,
                    claimed_nist_level: None,
                    ind_cca: true,
                    standard: "RFC 8017 (RSAES-OAEP key transport)".into(),
                    public_key_len: $pk_len,
                    secret_key_len: $sk_len,
                    ciphertext_len: $bits / 8,
                    shared_secret_len: SS_LEN,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                generate_keypair($id, $bits, rng)
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                derive_public(secret, $id, $bits)
            }

            fn encapsulate(
                &self,
                recipient: &PublicKey,
                mut rng: &mut dyn CryptoRng,
            ) -> Result<(Vec<u8>, SharedSecret)> {
                let public = public_from(recipient, $id, $bits)?;
                let mut secret = Zeroizing::new([0u8; SS_LEN]);
                rng.fill_bytes(secret.as_mut());
                let ct = public
                    .encrypt(&mut rng, Oaep::<Sha256>::new(), secret.as_ref())
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok((ct, SharedSecret::new(secret.to_vec())))
            }

            fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
                let private = private_from(secret, $id, $bits)?;
                let plain = private
                    .decrypt(Oaep::<Sha256>::new(), ciphertext)
                    .map_err(|_| Error::DecapsulationFailed)?;
                Ok(SharedSecret::new(plain))
            }
        }
    };
}

macro_rules! define_rsa_pss {
    ($(#[$doc:meta])* $adapter:ident, $id:expr, $bits:literal, $pk_len:literal, $sk_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Dsa for $adapter {
            fn info(&self) -> DsaInfo {
                DsaInfo {
                    id: $id,
                    claimed_nist_level: None,
                    euf_cma: true,
                    suf_cma: true,
                    supports_context: false,
                    standard: "RFC 8017 (RSASSA-PSS, SHA-256)".into(),
                    public_key_len: $pk_len,
                    secret_key_len: $sk_len,
                    signature_len: $bits / 8,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                generate_keypair($id, $bits, rng)
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                derive_public(secret, $id, $bits)
            }

            fn sign(
                &self,
                key: &SecretKey,
                message: &[u8],
                mut rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                let private = private_from(key, $id, $bits)?;
                let sk = rsa::pss::SigningKey::<Sha256>::new(private);
                let sig = sk
                    .try_sign_with_rng(&mut rng, message)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok(sig.to_vec())
            }

            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let public = public_from(key, $id, $bits)?;
                let vk = rsa::pss::VerifyingKey::<Sha256>::new(public);
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                vk.verify(message, &sig).map_err(|_| Error::VerificationFailed)
            }
        }

        impl DsaPrehash for $adapter {
            fn prehash_info(&self) -> PrehashInfo {
                PrehashInfo {
                    digest: "SHA-256".into(),
                    digest_len: 32,
                }
            }

            fn sign_prehash(
                &self,
                key: &SecretKey,
                digest: &[u8],
                mut rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                use rsa::signature::SignatureEncoding;
                use rsa::signature::hazmat::RandomizedPrehashSigner;
                if digest.len() != 32 {
                    return Err(Error::InvalidLength {
                        field: "message digest",
                        expected: 32,
                        actual: digest.len(),
                    });
                }
                let private = private_from(key, $id, $bits)?;
                let sk = rsa::pss::SigningKey::<Sha256>::new(private);
                let sig = sk
                    .sign_prehash_with_rng(&mut rng, digest)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok(sig.to_bytes().to_vec())
            }

            fn verify_prehash(
                &self,
                key: &PublicKey,
                digest: &[u8],
                signature: &[u8],
            ) -> Result<()> {
                use rsa::signature::hazmat::PrehashVerifier;
                if digest.len() != 32 {
                    return Err(Error::InvalidLength {
                        field: "message digest",
                        expected: 32,
                        actual: digest.len(),
                    });
                }
                let public = public_from(key, $id, $bits)?;
                let vk = rsa::pss::VerifyingKey::<Sha256>::new(public);
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                vk.verify_prehash(digest, &sig)
                    .map_err(|_| Error::VerificationFailed)
            }
        }
    };
}

#[cfg(feature = "rsa-kem-hazmat")]
define_rsa_oaep!(
    /// RSA-2048 OAEP-SHA256 key-transport KEM.
    RsaOaep2048, RSA_2048_OAEP, 2048, 294, 1230
);
#[cfg(feature = "rsa-kem-hazmat")]
define_rsa_oaep!(
    /// RSA-3072 OAEP-SHA256 key-transport KEM.
    RsaOaep3072, RSA_3072_OAEP, 3072, 422, 1800
);
#[cfg(feature = "rsa-kem-hazmat")]
define_rsa_oaep!(
    /// RSA-4096 OAEP-SHA256 key-transport KEM.
    RsaOaep4096, RSA_4096_OAEP, 4096, 550, 2400
);
define_rsa_pss!(
    /// RSA-2048 PSS-SHA256 signatures.
    RsaPss2048, RSA_2048_PSS, 2048, 294, 1230
);
define_rsa_pss!(
    /// RSA-3072 PSS-SHA256 signatures.
    RsaPss3072, RSA_3072_PSS, 3072, 422, 1800
);
define_rsa_pss!(
    /// RSA-4096 PSS-SHA256 signatures.
    RsaPss4096, RSA_4096_PSS, 4096, 550, 2400
);

/// Look up an RSA OAEP key-transport KEM by identifier.
#[must_use]
#[cfg(feature = "rsa-kem-hazmat")]
pub fn kem_by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    match id {
        RSA_2048_OAEP => Some(Arc::new(RsaOaep2048)),
        RSA_3072_OAEP => Some(Arc::new(RsaOaep3072)),
        RSA_4096_OAEP => Some(Arc::new(RsaOaep4096)),
        _ => None,
    }
}

/// Look up an RSA PSS signature scheme by identifier.
#[must_use]
pub fn dsa_by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        RSA_2048_PSS => Some(Arc::new(RsaPss2048)),
        RSA_3072_PSS => Some(Arc::new(RsaPss3072)),
        RSA_4096_PSS => Some(Arc::new(RsaPss4096)),
        _ => None,
    }
}
