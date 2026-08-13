// SPDX-License-Identifier: Apache-2.0
//! Classic McEliece via `pq-mceliece` — every parameter set enabled in the
//! backend build, with metadata sourced from the crate's own `params()`.
//!
//! Secrets are stored as the keygen seed and the keypair is regenerated on
//! use - Classic McEliece decapsulation keys run to hundreds of kilobytes,
//! so seed storage is the only practical persistence format.
//!
//! Classic McEliece trades very large encapsulation keys (hundreds of
//! kilobytes to ~1.3 MB) for the most conservative security assumptions in
//! the post-quantum portfolio and tiny ciphertexts.

use std::sync::Arc;

use pq_mceliece::Algorithm;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// All Classic McEliece parameter sets enabled in the backend build.
#[must_use]
pub fn algorithms() -> Vec<AlgorithmId> {
    Algorithm::enabled_algorithms()
        .iter()
        .map(|a| AlgorithmId::new(a.name()))
        .collect()
}

/// A Classic McEliece parameter set.
#[derive(Debug, Clone, Copy)]
pub struct McEliece {
    alg: Algorithm,
}

/// Look up a Classic McEliece parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    Algorithm::enabled_algorithms()
        .iter()
        .find(|a| a.name() == id.as_str())
        .map(|a| Arc::new(McEliece { alg: *a }) as Arc<dyn Kem>)
}

impl McEliece {
    fn id(&self) -> AlgorithmId {
        AlgorithmId::new(self.alg.name())
    }
}

impl Kem for McEliece {
    fn info(&self) -> KemInfo {
        let p = self.alg.params();
        KemInfo {
            id: self.id(),
            claimed_nist_level: Some(p.claimed_nist_level as u8),
            ind_cca: true,
            standard: "Classic McEliece (NIST Round 4 / ISO)".into(),
            public_key_len: p.encapsulation_key_length,
            // Secrets are stored as the keygen seed; the expanded
            // decapsulation key is regenerated on use (McEliece keys are
            // hundreds of kilobytes).
            secret_key_len: p.seed_length,
            ciphertext_len: p.ciphertext_length,
            shared_secret_len: p.shared_secret_length,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut seed = Zeroizing::new(vec![0u8; self.alg.params().seed_length]);
        rng.fill_bytes(seed.as_mut());
        let (ek, _dk) = self
            .alg
            .generate_keypair_from_seed(seed.as_slice())
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id(), ek.as_ref().to_vec()),
            secret: SecretKey::from_bytes(self.id(), seed.to_vec()),
        })
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let seed = secret.bytes_for(self.id())?;
        let (ek, _dk) = self
            .alg
            .generate_keypair_from_seed(seed)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(self.id(), ek.as_ref().to_vec()))
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let bytes = recipient.bytes_for(self.id())?;
        let ek = self
            .alg
            .encapsulation_key_from_bytes(bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let (ct, ss) = ek
            .encapsulate(&mut *rng)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok((
            ct.as_ref().to_vec(),
            SharedSecret::new(ss.as_ref().to_vec()),
        ))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let seed = secret.bytes_for(self.id())?;
        let (_ek, dk) = self
            .alg
            .generate_keypair_from_seed(seed)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let ct = self
            .alg
            .ciphertext_from_bytes(ciphertext)
            .map_err(|_| Error::InvalidLength {
                field: "ciphertext",
                expected: self.alg.params().ciphertext_length,
                actual: ciphertext.len(),
            })?;
        let ss = dk
            .decapsulate(&ct)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(SharedSecret::new(ss.as_ref().to_vec()))
    }
}
