// SPDX-License-Identifier: MIT OR Apache-2.0
//! HQC-128/192/256 via the `hqc-kem` crate.

use std::sync::Arc;

use hqc_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, HqcKem};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for HQC-128.
pub const HQC_128: AlgorithmId = AlgorithmId::new("HQC-128");
/// Identifier for HQC-192.
pub const HQC_192: AlgorithmId = AlgorithmId::new("HQC-192");
/// Identifier for HQC-256.
pub const HQC_256: AlgorithmId = AlgorithmId::new("HQC-256");

/// All HQC parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 3] = [HQC_128, HQC_192, HQC_256];

macro_rules! define_hqc {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $level:literal, $pk:literal, $sk:literal, $ct:literal, $ss:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Kem for $adapter {
            fn info(&self) -> KemInfo {
                KemInfo {
                    id: $id,
                    claimed_nist_level: Some($level),
                    ind_cca: true,
                    standard: "HQC (FIPS 207 draft)".into(),
                    public_key_len: $pk,
                    secret_key_len: $sk,
                    ciphertext_len: $ct,
                    shared_secret_len: $ss,
                }
            }

            fn generate(&self, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let (ek, dk) = HqcKem::<$params>::generate_key(&mut rng);
                let dk_bytes = Zeroizing::new(dk.as_ref().to_vec());
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, ek.as_ref().to_vec()),
                    secret: SecretKey::from_bytes($id, dk_bytes.to_vec()),
                })
            }

            fn encapsulate(
                &self,
                recipient: &PublicKey,
                mut rng: &mut dyn CryptoRng,
            ) -> Result<(Vec<u8>, SharedSecret)> {
                let bytes = recipient.bytes_for($id)?;
                let ek = EncapsulationKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let (ct, ss) = ek.encapsulate(&mut rng);
                Ok((
                    ct.as_ref().to_vec(),
                    SharedSecret::new(ss.as_ref().to_vec()),
                ))
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                let bytes = secret.bytes_for($id)?;
                let dk = DecapsulationKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                Ok(PublicKey::from_bytes(
                    $id,
                    dk.encapsulation_key().as_ref().to_vec(),
                ))
            }

            fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
                let bytes = secret.bytes_for($id)?;
                let dk = DecapsulationKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let ct = Ciphertext::<$params>::try_from(ciphertext).map_err(|_| {
                    Error::InvalidLength {
                        field: "ciphertext",
                        expected: $ct,
                        actual: ciphertext.len(),
                    }
                })?;
                let ss = dk.decapsulate(&ct);
                Ok(SharedSecret::new(ss.as_ref().to_vec()))
            }
        }
    };
}

define_hqc!(
    /// HQC-128 (NIST level 1).
    Hqc128Scheme, hqc_kem::Hqc128Params, HQC_128, 1, 2241, 2321, 4433, 32
);
define_hqc!(
    /// HQC-192 (NIST level 3).
    Hqc192Scheme, hqc_kem::Hqc192Params, HQC_192, 3, 4514, 4602, 8978, 32
);
define_hqc!(
    /// HQC-256 (NIST level 5).
    Hqc256Scheme, hqc_kem::Hqc256Params, HQC_256, 5, 7237, 7333, 14421, 32
);

/// Look up an HQC parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    match id {
        HQC_128 => Some(Arc::new(Hqc128Scheme)),
        HQC_192 => Some(Arc::new(Hqc192Scheme)),
        HQC_256 => Some(Arc::new(Hqc256Scheme)),
        _ => None,
    }
}
