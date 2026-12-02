// SPDX-License-Identifier: MIT OR Apache-2.0
//! FrodoKEM-640/976/1344 (AES and SHAKE variants) via `frodo-kem-rs`.
//!
//! `frodo-kem-rs` implements the updated (salted) FrodoKEM specification, so
//! ciphertexts are `ct || salt` and lengths come from the crate's own
//! [`AlgorithmParams`](frodo_kem_rs::AlgorithmParams) rather than the
//! original NIST-submission tables.

use std::sync::Arc;

use frodo_kem_rs::Algorithm;
use rand_core::CryptoRng;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for FrodoKEM-640-AES.
pub const FRODOKEM_640_AES: AlgorithmId = AlgorithmId::new("FrodoKEM-640-AES");
/// Identifier for FrodoKEM-976-AES.
pub const FRODOKEM_976_AES: AlgorithmId = AlgorithmId::new("FrodoKEM-976-AES");
/// Identifier for FrodoKEM-1344-AES.
pub const FRODOKEM_1344_AES: AlgorithmId = AlgorithmId::new("FrodoKEM-1344-AES");
/// Identifier for FrodoKEM-640-SHAKE.
pub const FRODOKEM_640_SHAKE: AlgorithmId = AlgorithmId::new("FrodoKEM-640-SHAKE");
/// Identifier for FrodoKEM-976-SHAKE.
pub const FRODOKEM_976_SHAKE: AlgorithmId = AlgorithmId::new("FrodoKEM-976-SHAKE");
/// Identifier for FrodoKEM-1344-SHAKE.
pub const FRODOKEM_1344_SHAKE: AlgorithmId = AlgorithmId::new("FrodoKEM-1344-SHAKE");

/// All FrodoKEM parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 6] = [
    FRODOKEM_640_AES,
    FRODOKEM_976_AES,
    FRODOKEM_1344_AES,
    FRODOKEM_640_SHAKE,
    FRODOKEM_976_SHAKE,
    FRODOKEM_1344_SHAKE,
];

/// A FrodoKEM parameter set.
#[derive(Debug, Clone, Copy)]
pub struct FrodoKem {
    id: AlgorithmId,
    alg: Algorithm,
}

/// FrodoKEM-640-AES (NIST level 1).
pub const FRODO_640_AES: FrodoKem = FrodoKem {
    id: FRODOKEM_640_AES,
    alg: Algorithm::FrodoKem640Aes,
};
/// FrodoKEM-976-AES (NIST level 3).
pub const FRODO_976_AES: FrodoKem = FrodoKem {
    id: FRODOKEM_976_AES,
    alg: Algorithm::FrodoKem976Aes,
};
/// FrodoKEM-1344-AES (NIST level 5).
pub const FRODO_1344_AES: FrodoKem = FrodoKem {
    id: FRODOKEM_1344_AES,
    alg: Algorithm::FrodoKem1344Aes,
};
/// FrodoKEM-640-SHAKE (NIST level 1).
pub const FRODO_640_SHAKE: FrodoKem = FrodoKem {
    id: FRODOKEM_640_SHAKE,
    alg: Algorithm::FrodoKem640Shake,
};
/// FrodoKEM-976-SHAKE (NIST level 3).
pub const FRODO_976_SHAKE: FrodoKem = FrodoKem {
    id: FRODOKEM_976_SHAKE,
    alg: Algorithm::FrodoKem976Shake,
};
/// FrodoKEM-1344-SHAKE (NIST level 5).
pub const FRODO_1344_SHAKE: FrodoKem = FrodoKem {
    id: FRODOKEM_1344_SHAKE,
    alg: Algorithm::FrodoKem1344Shake,
};

/// Look up a FrodoKEM parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    let kem = match id {
        FRODOKEM_640_AES => FRODO_640_AES,
        FRODOKEM_976_AES => FRODO_976_AES,
        FRODOKEM_1344_AES => FRODO_1344_AES,
        FRODOKEM_640_SHAKE => FRODO_640_SHAKE,
        FRODOKEM_976_SHAKE => FRODO_976_SHAKE,
        FRODOKEM_1344_SHAKE => FRODO_1344_SHAKE,
        _ => return None,
    };
    Some(Arc::new(kem))
}

impl Kem for FrodoKem {
    fn info(&self) -> KemInfo {
        let p = self.alg.params();
        KemInfo {
            id: self.id,
            claimed_nist_level: Some(p.claimed_nist_level as u8),
            ind_cca: true,
            standard: "FrodoKEM (ISO/IEC 18033-2 draft amendment)".into(),
            public_key_len: p.encryption_key_length,
            secret_key_len: p.decryption_key_length,
            ciphertext_len: p.ciphertext_length,
            shared_secret_len: p.shared_secret_length,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let (ek, dk) = self.alg.generate_keypair(&mut *rng);
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id, ek.as_ref().to_vec()),
            secret: SecretKey::from_bytes(self.id, dk.as_ref().to_vec()),
        })
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let ek_bytes = recipient.bytes_for(self.id)?;
        let ek = self
            .alg
            .encryption_key_from_bytes(ek_bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let (ct, ss) = self
            .alg
            .encapsulate_with_rng(&ek, &mut *rng)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok((
            ct.as_ref().to_vec(),
            SharedSecret::new(ss.as_ref().to_vec()),
        ))
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let dk_bytes = secret.bytes_for(self.id)?;
        let dk = self
            .alg
            .decryption_key_from_bytes(dk_bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let ek = self
            .alg
            .encryption_key_from_decryption_key(&dk)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(self.id, ek.as_ref().to_vec()))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let dk_bytes = secret.bytes_for(self.id)?;
        let dk = self
            .alg
            .decryption_key_from_bytes(dk_bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let ct = self
            .alg
            .ciphertext_from_bytes(ciphertext)
            .map_err(|_| Error::InvalidLength {
                field: "ciphertext",
                expected: self.alg.params().ciphertext_length,
                actual: ciphertext.len(),
            })?;
        let ss = self
            .alg
            .decapsulate_shared_secret(&dk, &ct)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(SharedSecret::new(ss.as_ref().to_vec()))
    }
}
