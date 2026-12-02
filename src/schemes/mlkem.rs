// SPDX-License-Identifier: MIT OR Apache-2.0
//! ML-KEM (FIPS 203) via the RustCrypto `ml-kem` crate.
//!
//! Secret keys are stored as the 64-byte `(d, z)` seed — the FIPS 203
//! recommended compact representation — and expanded on use. Decapsulation
//! uses implicit rejection: a malformed-but-well-sized ciphertext yields a
//! pseudorandom shared secret, never an error.

use std::sync::Arc;

use ml_kem::array::Array;
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem512, MlKem768,
    MlKem1024, Seed,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::{Kem, KemDerand};
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for ML-KEM-512.
pub const ML_KEM_512: AlgorithmId = AlgorithmId::new("ML-KEM-512");
/// Identifier for ML-KEM-768.
pub const ML_KEM_768: AlgorithmId = AlgorithmId::new("ML-KEM-768");
/// Identifier for ML-KEM-1024.
pub const ML_KEM_1024: AlgorithmId = AlgorithmId::new("ML-KEM-1024");

/// All ML-KEM parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 3] = [ML_KEM_512, ML_KEM_768, ML_KEM_1024];

/// Byte length of the `(d, z)` decapsulation-key seed.
const SEED_LEN: usize = 64;

macro_rules! define_ml_kem {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $level:literal, $ek_len:literal, $ct_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Kem for $adapter {
            fn info(&self) -> KemInfo {
                KemInfo {
                    id: $id,
                    claimed_nist_level: Some($level),
                    ind_cca: true,
                    standard: "FIPS 203".into(),
                    public_key_len: $ek_len,
                    secret_key_len: SEED_LEN,
                    ciphertext_len: $ct_len,
                    shared_secret_len: 32,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                rng.fill_bytes(seed.as_mut());
                let dk = DecapsulationKey::<$params>::from_seed(Seed::from(*seed));
                let ek = dk.encapsulation_key().to_bytes();
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, ek.as_slice().to_vec()),
                    secret: SecretKey::from_bytes($id, seed.to_vec()),
                })
            }

            fn encapsulate(
                &self,
                recipient: &PublicKey,
                rng: &mut dyn CryptoRng,
            ) -> Result<(Vec<u8>, SharedSecret)> {
                let bytes = recipient.bytes_for($id)?;
                let encoded = Array::try_from(bytes).map_err(|_| Error::InvalidLength {
                    field: "recipient public key",
                    expected: $ek_len,
                    actual: bytes.len(),
                })?;
                let ek = EncapsulationKey::<$params>::new(&encoded)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let (ct, ss) = ek.encapsulate_with_rng(&mut *rng);
                Ok((
                    ct.as_slice().to_vec(),
                    SharedSecret::new(ss.as_slice().to_vec()),
                ))
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                let bytes = secret.bytes_for($id)?;
                let seed: Zeroizing<[u8; SEED_LEN]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                        field: "secret key seed",
                        expected: SEED_LEN,
                        actual: bytes.len(),
                    })?);
                let dk = DecapsulationKey::<$params>::from_seed(Seed::from(*seed));
                Ok(PublicKey::from_bytes(
                    $id,
                    dk.encapsulation_key().to_bytes().as_slice().to_vec(),
                ))
            }

            fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
                let bytes = secret.bytes_for($id)?;
                let seed: Zeroizing<[u8; SEED_LEN]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                        field: "secret key seed",
                        expected: SEED_LEN,
                        actual: bytes.len(),
                    })?);
                let dk = DecapsulationKey::<$params>::from_seed(Seed::from(*seed));
                let ss = dk
                    .decapsulate_slice(ciphertext)
                    .map_err(|_| Error::InvalidLength {
                        field: "ciphertext",
                        expected: $ct_len,
                        actual: ciphertext.len(),
                    })?;
                Ok(SharedSecret::new(ss.as_slice().to_vec()))
            }
        }

        impl KemDerand for $adapter {
            fn keypair_seed_len(&self) -> usize {
                SEED_LEN
            }

            fn encapsulation_seed_len(&self) -> usize {
                32
            }

            fn generate_from_seed(&self, seed: &[u8]) -> Result<KeyPair> {
                let seed: Zeroizing<[u8; SEED_LEN]> =
                    Zeroizing::new(seed.try_into().map_err(|_| Error::InvalidLength {
                        field: "keypair seed",
                        expected: SEED_LEN,
                        actual: seed.len(),
                    })?);
                let dk = DecapsulationKey::<$params>::from_seed(Seed::from(*seed));
                let ek = dk.encapsulation_key().to_bytes();
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, ek.as_slice().to_vec()),
                    secret: SecretKey::from_bytes($id, seed.to_vec()),
                })
            }

            fn encapsulate_derand(
                &self,
                recipient: &PublicKey,
                seed: &[u8],
            ) -> Result<(Vec<u8>, SharedSecret)> {
                let bytes = recipient.bytes_for($id)?;
                let encoded = Array::try_from(bytes).map_err(|_| Error::InvalidLength {
                    field: "recipient public key",
                    expected: $ek_len,
                    actual: bytes.len(),
                })?;
                let ek = EncapsulationKey::<$params>::new(&encoded)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let m: [u8; 32] = seed.try_into().map_err(|_| Error::InvalidLength {
                    field: "encapsulation seed",
                    expected: 32,
                    actual: seed.len(),
                })?;
                let (ct, ss) = ek.encapsulate_deterministic(&Array::from(m));
                Ok((
                    ct.as_slice().to_vec(),
                    SharedSecret::new(ss.as_slice().to_vec()),
                ))
            }
        }
    };
}

define_ml_kem!(
    /// ML-KEM-512 (NIST level 1).
    MlKem512Scheme, MlKem512, ML_KEM_512, 1, 800, 768
);
define_ml_kem!(
    /// ML-KEM-768 (NIST level 3).
    MlKem768Scheme, MlKem768, ML_KEM_768, 3, 1184, 1088
);
define_ml_kem!(
    /// ML-KEM-1024 (NIST level 5).
    MlKem1024Scheme, MlKem1024, ML_KEM_1024, 5, 1568, 1568
);

/// Look up an ML-KEM parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    match id {
        ML_KEM_512 => Some(Arc::new(MlKem512Scheme)),
        ML_KEM_768 => Some(Arc::new(MlKem768Scheme)),
        ML_KEM_1024 => Some(Arc::new(MlKem1024Scheme)),
        _ => None,
    }
}
