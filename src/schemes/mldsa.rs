// SPDX-License-Identifier: Apache-2.0
//! ML-DSA (FIPS 204) via the RustCrypto `ml-dsa` crate.
//!
//! The first Meliora scheme with native context-string support
//! (`supports_context: true`): FIPS 204 defines a caller-chosen context of up
//! to 255 bytes, bound into the message representative. Signing is hedged
//! (randomized) per the FIPS default, so the RNG parameter is consumed.
//! Secret keys are stored as the 32-byte `ξ` seed and expanded on use.

use std::sync::Arc;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa44, MlDsa65, MlDsa87,
    Seed, Signature as MlDsaSignature, SigningKey, VerifyingKey,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{ContextDsa, Dsa};
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for ML-DSA-44.
pub const ML_DSA_44: AlgorithmId = AlgorithmId::new("ML-DSA-44");
/// Identifier for ML-DSA-65.
pub const ML_DSA_65: AlgorithmId = AlgorithmId::new("ML-DSA-65");
/// Identifier for ML-DSA-87.
pub const ML_DSA_87: AlgorithmId = AlgorithmId::new("ML-DSA-87");

/// All ML-DSA parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 3] = [ML_DSA_44, ML_DSA_65, ML_DSA_87];

/// Byte length of the `ξ` signing-key seed.
const SEED_LEN: usize = 32;

macro_rules! define_ml_dsa {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $level:literal, $vk_len:literal, $sig_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone)]
        pub struct $adapter {
            context: Vec<u8>,
        }

        impl $adapter {
            fn signing_key(key: &SecretKey) -> Result<ExpandedSigningKey<$params>> {
                let bytes = key.bytes_for($id)?;
                let seed: Zeroizing<[u8; SEED_LEN]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                        field: "secret key seed",
                        expected: SEED_LEN,
                        actual: bytes.len(),
                    })?);
                Ok(ExpandedSigningKey::<$params>::from_seed(&Seed::from(*seed)))
            }

        }

        impl ContextDsa for $adapter {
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

        impl Dsa for $adapter {
            fn info(&self) -> DsaInfo {
                DsaInfo {
                    id: $id,
                    claimed_nist_level: Some($level),
                    euf_cma: true,
                    suf_cma: true,
                    supports_context: true,
                    standard: "FIPS 204".into(),
                    public_key_len: $vk_len,
                    secret_key_len: SEED_LEN,
                    signature_len: $sig_len,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                rng.fill_bytes(seed.as_mut());
                let sk = SigningKey::<$params>::from_seed(&Seed::from(*seed));
                let vk = sk.verifying_key();
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, vk.encode().as_slice().to_vec()),
                    secret: SecretKey::from_bytes($id, seed.to_vec()),
                })
            }

            fn sign(
                &self,
                key: &SecretKey,
                message: &[u8],
                rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                let sk = Self::signing_key(key)?;
                let sig = sk
                    .sign_randomized(message, &self.context, &mut *rng)
                    .map_err(|e| Error::Backend(format!("{e:?}")))?;
                Ok(sig.encode().as_slice().to_vec())
            }

            fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
                let bytes = key.bytes_for($id)?;
                let seed: Zeroizing<[u8; SEED_LEN]> =
                    Zeroizing::new(bytes.try_into().map_err(|_| Error::InvalidLength {
                        field: "secret key seed",
                        expected: SEED_LEN,
                        actual: bytes.len(),
                    })?);
                let sk = SigningKey::<$params>::from_seed(&Seed::from(*seed));
                Ok(PublicKey::from_bytes(
                    $id,
                    sk.verifying_key().encode().as_slice().to_vec(),
                ))
            }

            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let bytes = key.bytes_for($id)?;
                let encoded = EncodedVerifyingKey::<$params>::try_from(bytes).map_err(|_| {
                    Error::InvalidLength {
                        field: "public key",
                        expected: $vk_len,
                        actual: bytes.len(),
                    }
                })?;
                let vk = VerifyingKey::<$params>::decode(&encoded);
                let sig_encoded = EncodedSignature::<$params>::try_from(signature).map_err(|_| {
                    Error::InvalidLength {
                        field: "signature",
                        expected: $sig_len,
                        actual: signature.len(),
                    }
                })?;
                let sig = MlDsaSignature::<$params>::decode(&sig_encoded)
                    .ok_or(Error::VerificationFailed)?;
                if vk.verify_with_context(message, &self.context, &sig) {
                    Ok(())
                } else {
                    Err(Error::VerificationFailed)
                }
            }
        }
    };
}

define_ml_dsa!(
    /// ML-DSA-44 (NIST level 2).
    MlDsa44Scheme, MlDsa44, ML_DSA_44, 2, 1312, 2420
);
define_ml_dsa!(
    /// ML-DSA-65 (NIST level 3).
    MlDsa65Scheme, MlDsa65, ML_DSA_65, 3, 1952, 3309
);
define_ml_dsa!(
    /// ML-DSA-87 (NIST level 5).
    MlDsa87Scheme, MlDsa87, ML_DSA_87, 5, 2592, 4627
);

/// Look up an ML-DSA parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        ML_DSA_44 => Some(Arc::new(MlDsa44Scheme::default())),
        ML_DSA_65 => Some(Arc::new(MlDsa65Scheme::default())),
        ML_DSA_87 => Some(Arc::new(MlDsa87Scheme::default())),
        _ => None,
    }
}

/// Look up an ML-DSA parameter set bound to `context`.
#[must_use]
pub fn by_id_with_context(id: AlgorithmId, context: &[u8]) -> Option<Result<Arc<dyn Dsa>>> {
    fn build<S: ContextDsa + 'static>(context: &[u8]) -> Result<Arc<dyn Dsa>> {
        Ok(Arc::new(S::new(context)?))
    }
    match id {
        ML_DSA_44 => Some(build::<MlDsa44Scheme>(context)),
        ML_DSA_65 => Some(build::<MlDsa65Scheme>(context)),
        ML_DSA_87 => Some(build::<MlDsa87Scheme>(context)),
        _ => None,
    }
}
