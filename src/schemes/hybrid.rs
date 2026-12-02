// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hybrid KEM combiner: two KEMs run in parallel, secrets bound together
//! with a labeled SHA3-256 over both shared secrets, both ciphertexts and
//! both public keys.
//!
//! Binding the ciphertexts is what makes the combiner IND-CCA robust — a
//! naive `ss1 || ss2` concatenation is not. The construction follows the
//! X-Wing pattern, hashing the recipient's public keys as well, so the
//! secret is bound to the key it was made for whatever each component does.
//! It uses its own label and binds both sides symmetrically; it is **not**
//! X-Wing wire-compatible. A vector-verified X-Wing instance can be added
//! once official test vectors are pinned.

use std::sync::Arc;

use rand_core::CryptoRng;
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for the DHKEM-X25519 + ML-KEM-768 hybrid.
pub const HYBRID_X25519_ML_KEM_768: AlgorithmId = AlgorithmId::new("HYBRID-X25519-ML-KEM-768");
/// Identifier for the DHKEM-P256 + ML-KEM-768 hybrid (the pairing TLS calls
/// SecP256r1MLKEM768 — same components, Meliora combiner, not TLS wire format).
#[cfg(feature = "p256")]
pub const HYBRID_P256_ML_KEM_768: AlgorithmId = AlgorithmId::new("HYBRID-P256-ML-KEM-768");
/// Identifier for the DHKEM-P384 + ML-KEM-1024 hybrid (the pairing TLS calls
/// SecP384r1MLKEM1024 — same components, Meliora combiner, not TLS wire format).
#[cfg(feature = "p384")]
pub const HYBRID_P384_ML_KEM_1024: AlgorithmId = AlgorithmId::new("HYBRID-P384-ML-KEM-1024");

/// v2 added the public keys to the hash (v1 hashed only secrets and
/// ciphertexts), so v1 and v2 never agree on a secret.
const LABEL: &[u8] = b"meliora-hybrid-v2";

/// What the combiner hashes besides the label: each component's shared
/// secret, ciphertext and recipient public key.
struct Parts<'a> {
    secrets: [&'a SharedSecret; 2],
    ciphertexts: [&'a [u8]; 2],
    public_keys: [&'a [u8]; 2],
}

/// A hybrid of two KEMs. Keys and ciphertexts are the concatenation
/// `first || second` (lengths fixed by each component's `info()`).
pub struct HybridKem {
    id: AlgorithmId,
    first: Arc<dyn Kem>,
    second: Arc<dyn Kem>,
}

impl HybridKem {
    /// Combine two KEMs under `id`. `first`'s encodings precede `second`'s.
    #[must_use]
    pub fn new(id: AlgorithmId, first: Arc<dyn Kem>, second: Arc<dyn Kem>) -> Self {
        Self { id, first, second }
    }

    /// The classical-plus-post-quantum default: DHKEM-X25519 + ML-KEM-768.
    #[cfg(all(feature = "x25519", feature = "ml-kem"))]
    #[must_use]
    pub fn x25519_ml_kem_768() -> Self {
        Self::new(
            HYBRID_X25519_ML_KEM_768,
            Arc::new(super::x25519::DhKemX25519),
            Arc::new(super::mlkem::MlKem768Scheme),
        )
    }

    /// NIST-curve level-3 hybrid: DHKEM-P256 + ML-KEM-768.
    #[cfg(all(feature = "p256", feature = "ml-kem"))]
    #[must_use]
    pub fn p256_ml_kem_768() -> Self {
        Self::new(
            HYBRID_P256_ML_KEM_768,
            Arc::new(super::p256kem::DhKemP256),
            Arc::new(super::mlkem::MlKem768Scheme),
        )
    }

    /// NIST-curve level-5 hybrid: DHKEM-P384 + ML-KEM-1024.
    #[cfg(all(feature = "p384", feature = "ml-kem"))]
    #[must_use]
    pub fn p384_ml_kem_1024() -> Self {
        Self::new(
            HYBRID_P384_ML_KEM_1024,
            Arc::new(super::p384kem::DhKemP384),
            Arc::new(super::mlkem::MlKem1024Scheme),
        )
    }

    /// Every part has a length fixed by its component's `info()`, so plain
    /// concatenation is unambiguous.
    fn combine(parts: &Parts<'_>) -> SharedSecret {
        let mut hasher = Sha3_256::new();
        hasher.update((LABEL.len() as u16).to_be_bytes());
        hasher.update(LABEL);
        for ss in parts.secrets {
            hasher.update(ss.as_bytes());
        }
        for bytes in parts.ciphertexts.iter().chain(&parts.public_keys) {
            hasher.update(bytes);
        }
        let mut digest = hasher.finalize();
        let ss = SharedSecret::new(digest.to_vec());
        digest[..].zeroize();
        ss
    }

    fn split<'a>(
        &self,
        bytes: &'a [u8],
        first_len: usize,
        field: &'static str,
        total: usize,
    ) -> Result<(&'a [u8], &'a [u8])> {
        if bytes.len() != total {
            return Err(Error::InvalidLength {
                field,
                expected: total,
                actual: bytes.len(),
            });
        }
        Ok(bytes.split_at(first_len))
    }
}

impl core::fmt::Debug for HybridKem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "HybridKem({} = {} + {})",
            self.id,
            self.first.info().id,
            self.second.info().id
        )
    }
}

impl Kem for HybridKem {
    fn info(&self) -> KemInfo {
        let a = self.first.info();
        let b = self.second.info();
        KemInfo {
            id: self.id,
            // A classical side (no claim) contributes no post-quantum
            // security, so the hybrid inherits the PQ side's level; if both
            // sides ever claim PQ levels, the hybrid is only as strong as
            // the weaker claim.
            claimed_nist_level: match (a.claimed_nist_level, b.claimed_nist_level) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            },
            ind_cca: a.ind_cca && b.ind_cca,
            standard: "Meliora hybrid combiner v2 (X-Wing pattern)".into(),
            public_key_len: a.public_key_len + b.public_key_len,
            secret_key_len: a.secret_key_len + b.secret_key_len,
            ciphertext_len: a.ciphertext_len + b.ciphertext_len,
            shared_secret_len: 32,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let (a, b) = (self.first.info(), self.second.info());
        let kp1 = self.first.generate(rng)?;
        let kp2 = self.second.generate(rng)?;
        let mut public = Vec::with_capacity(a.public_key_len + b.public_key_len);
        public.extend_from_slice(kp1.public.as_bytes());
        public.extend_from_slice(kp2.public.as_bytes());
        let mut secret = Zeroizing::new(Vec::with_capacity(a.secret_key_len + b.secret_key_len));
        secret.extend_from_slice(kp1.secret.bytes_for(a.id)?);
        secret.extend_from_slice(kp2.secret.bytes_for(b.id)?);
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id, public),
            secret: SecretKey::from_bytes(self.id, secret.to_vec()),
        })
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let (a, b) = (self.first.info(), self.second.info());
        let bytes = recipient.bytes_for(self.id)?;
        let (pk1, pk2) = self.split(
            bytes,
            a.public_key_len,
            "recipient public key",
            a.public_key_len + b.public_key_len,
        )?;
        let (ct1, ss1) = self
            .first
            .encapsulate(&PublicKey::from_bytes(a.id, pk1.to_vec()), rng)?;
        let (ct2, ss2) = self
            .second
            .encapsulate(&PublicKey::from_bytes(b.id, pk2.to_vec()), rng)?;
        let ss = Self::combine(&Parts {
            secrets: [&ss1, &ss2],
            ciphertexts: [&ct1, &ct2],
            public_keys: [pk1, pk2],
        });
        let mut ct = Vec::with_capacity(ct1.len() + ct2.len());
        ct.extend_from_slice(&ct1);
        ct.extend_from_slice(&ct2);
        Ok((ct, ss))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let (a, b) = (self.first.info(), self.second.info());
        let sk_bytes = secret.bytes_for(self.id)?;
        let (sk1, sk2) = self.split(
            sk_bytes,
            a.secret_key_len,
            "secret key",
            a.secret_key_len + b.secret_key_len,
        )?;
        let (ct1, ct2) = self.split(
            ciphertext,
            a.ciphertext_len,
            "ciphertext",
            a.ciphertext_len + b.ciphertext_len,
        )?;
        let (sk1, sk2) = (
            SecretKey::from_bytes(a.id, sk1.to_vec()),
            SecretKey::from_bytes(b.id, sk2.to_vec()),
        );
        let (pk1, pk2) = (self.first.public_key(&sk1)?, self.second.public_key(&sk2)?);
        let ss1 = self.first.decapsulate(&sk1, ct1)?;
        let ss2 = self.second.decapsulate(&sk2, ct2)?;
        Ok(Self::combine(&Parts {
            secrets: [&ss1, &ss2],
            ciphertexts: [ct1, ct2],
            public_keys: [pk1.bytes_for(a.id)?, pk2.bytes_for(b.id)?],
        }))
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let (a, b) = (self.first.info(), self.second.info());
        let (sk1, sk2) = self.split(
            secret.bytes_for(self.id)?,
            a.secret_key_len,
            "secret key",
            a.secret_key_len + b.secret_key_len,
        )?;
        let pk1 = self
            .first
            .public_key(&SecretKey::from_bytes(a.id, sk1.to_vec()))?;
        let pk2 = self
            .second
            .public_key(&SecretKey::from_bytes(b.id, sk2.to_vec()))?;
        Ok(PublicKey::from_bytes(
            self.id,
            [pk1.bytes_for(a.id)?, pk2.bytes_for(b.id)?].concat(),
        ))
    }
}

/// The classical-plus-post-quantum hybrids beyond ML-KEM: each pairs an
/// X25519, P-256 or P-384 DHKEM with an HQC, FrodoKEM or sntrup parameter
/// set of matching strength. Keys and secrets are the DHKEM's followed by
/// the post-quantum KEM's.
macro_rules! hybrids {
    ($(
        [$($feature:literal),+]
        $id:ident = $name:literal, $ctor:ident, $first:expr, $second:expr;
    )*) => {
        $(
            #[doc = concat!("Identifier for the `", $name, "` hybrid.")]
            #[cfg(all($(feature = $feature),+))]
            pub const $id: AlgorithmId = AlgorithmId::new($name);
        )*

        impl HybridKem {
            $(
                #[doc = concat!("The `", $name, "` hybrid.")]
                #[cfg(all($(feature = $feature),+))]
                #[must_use]
                pub fn $ctor() -> Self {
                    Self::new($id, Arc::new($first), Arc::new($second))
                }
            )*
        }

        /// Every hybrid in the table the enabled features provide, with its
        /// constructor.
        fn table() -> Vec<(AlgorithmId, fn() -> HybridKem)> {
            [$(
                {
                    #[cfg(all($(feature = $feature),+))]
                    let entry: Option<(AlgorithmId, fn() -> HybridKem)> =
                        Some(($id, HybridKem::$ctor));
                    #[cfg(not(all($(feature = $feature),+)))]
                    let entry: Option<(AlgorithmId, fn() -> HybridKem)> = None;
                    entry
                },
            )*]
            .into_iter()
            .flatten()
            .collect()
        }
    };
}

hybrids! {
    ["x25519", "hqc-kem"] HYBRID_X25519_HQC_128 = "HYBRID-X25519-HQC-128", x25519_hqc_128,
        super::x25519::DhKemX25519, super::hqc::Hqc128Scheme;
    ["x25519", "hqc-kem"] HYBRID_X25519_HQC_192 = "HYBRID-X25519-HQC-192", x25519_hqc_192,
        super::x25519::DhKemX25519, super::hqc::Hqc192Scheme;
    ["p256", "hqc-kem"] HYBRID_P256_HQC_128 = "HYBRID-P256-HQC-128", p256_hqc_128,
        super::p256kem::DhKemP256, super::hqc::Hqc128Scheme;
    ["p256", "hqc-kem"] HYBRID_P256_HQC_192 = "HYBRID-P256-HQC-192", p256_hqc_192,
        super::p256kem::DhKemP256, super::hqc::Hqc192Scheme;
    ["p384", "hqc-kem"] HYBRID_P384_HQC_256 = "HYBRID-P384-HQC-256", p384_hqc_256,
        super::p384kem::DhKemP384, super::hqc::Hqc256Scheme;

    ["x25519", "frodo-kem"] HYBRID_X25519_FRODOKEM_640_AES = "HYBRID-X25519-FrodoKEM-640-AES",
        x25519_frodokem_640_aes, super::x25519::DhKemX25519, super::frodokem::FRODO_640_AES;
    ["x25519", "frodo-kem"] HYBRID_X25519_FRODOKEM_640_SHAKE = "HYBRID-X25519-FrodoKEM-640-SHAKE",
        x25519_frodokem_640_shake, super::x25519::DhKemX25519, super::frodokem::FRODO_640_SHAKE;
    ["x25519", "frodo-kem"] HYBRID_X25519_FRODOKEM_976_AES = "HYBRID-X25519-FrodoKEM-976-AES",
        x25519_frodokem_976_aes, super::x25519::DhKemX25519, super::frodokem::FRODO_976_AES;
    ["x25519", "frodo-kem"] HYBRID_X25519_FRODOKEM_976_SHAKE = "HYBRID-X25519-FrodoKEM-976-SHAKE",
        x25519_frodokem_976_shake, super::x25519::DhKemX25519, super::frodokem::FRODO_976_SHAKE;
    ["p256", "frodo-kem"] HYBRID_P256_FRODOKEM_640_AES = "HYBRID-P256-FrodoKEM-640-AES",
        p256_frodokem_640_aes, super::p256kem::DhKemP256, super::frodokem::FRODO_640_AES;
    ["p256", "frodo-kem"] HYBRID_P256_FRODOKEM_976_SHAKE = "HYBRID-P256-FrodoKEM-976-SHAKE",
        p256_frodokem_976_shake, super::p256kem::DhKemP256, super::frodokem::FRODO_976_SHAKE;
    ["p384", "frodo-kem"] HYBRID_P384_FRODOKEM_1344_AES = "HYBRID-P384-FrodoKEM-1344-AES",
        p384_frodokem_1344_aes, super::p384kem::DhKemP384, super::frodokem::FRODO_1344_AES;
    ["p384", "frodo-kem"] HYBRID_P384_FRODOKEM_1344_SHAKE = "HYBRID-P384-FrodoKEM-1344-SHAKE",
        p384_frodokem_1344_shake, super::p384kem::DhKemP384, super::frodokem::FRODO_1344_SHAKE;

    ["x25519", "sntrup-kem"] HYBRID_X25519_SNTRUP_761 = "HYBRID-X25519-sntrup761", x25519_sntrup_761,
        super::x25519::DhKemX25519, super::sntrup::Sntrup761Scheme;
    ["x25519", "sntrup-kem"] HYBRID_X25519_SNTRUP_857 = "HYBRID-X25519-sntrup857", x25519_sntrup_857,
        super::x25519::DhKemX25519, super::sntrup::Sntrup857Scheme;
    ["p256", "sntrup-kem"] HYBRID_P256_SNTRUP_761 = "HYBRID-P256-sntrup761", p256_sntrup_761,
        super::p256kem::DhKemP256, super::sntrup::Sntrup761Scheme;
    ["p256", "sntrup-kem"] HYBRID_P256_SNTRUP_857 = "HYBRID-P256-sntrup857", p256_sntrup_857,
        super::p256kem::DhKemP256, super::sntrup::Sntrup857Scheme;
    ["p384", "sntrup-kem"] HYBRID_P384_SNTRUP_1277 = "HYBRID-P384-sntrup1277", p384_sntrup_1277,
        super::p384kem::DhKemP384, super::sntrup::Sntrup1277Scheme;
}

/// The ids of every table hybrid the enabled features provide.
#[must_use]
pub fn table_ids() -> Vec<AlgorithmId> {
    table().into_iter().map(|(id, _)| id).collect()
}

/// The table hybrid with this id, if the enabled features provide it.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<HybridKem> {
    table()
        .into_iter()
        .find(|(entry, _)| *entry == id)
        .map(|(_, ctor)| ctor())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_depends_on_each_public_key() {
        let (ss1, ss2) = (
            SharedSecret::new(vec![1; 32]),
            SharedSecret::new(vec![2; 32]),
        );
        let at = |pk1: &[u8], pk2: &[u8]| {
            HybridKem::combine(&Parts {
                secrets: [&ss1, &ss2],
                ciphertexts: [b"ct1", b"ct2"],
                public_keys: [pk1, pk2],
            })
        };
        let base = at(b"pk1", b"pk2");
        assert_ne!(base.as_bytes(), at(b"pkX", b"pk2").as_bytes());
        assert_ne!(base.as_bytes(), at(b"pk1", b"pkX").as_bytes());
        assert_eq!(base.as_bytes(), at(b"pk1", b"pk2").as_bytes());
    }
}
