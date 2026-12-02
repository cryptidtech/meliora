// SPDX-License-Identifier: MIT OR Apache-2.0
//! SLH-DSA (FIPS 205, formerly SPHINCS+) via the RustCrypto `slh-dsa` crate.
//!
//! All twelve parameter sets. Context strings are native (FIPS 205, ≤255
//! bytes). Key generation derives from `3n` caller-drawn seed bytes
//! (`SK.seed`, `SK.prf`, `PK.seed`) per the FIPS keygen; signing is hedged
//! with `n` bytes of caller randomness.

use std::sync::Arc;

use rand_core::CryptoRng;
use slh_dsa::signature::Keypair;
use slh_dsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::{ContextDsa, Dsa};
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for SLH-DSA-SHA2-128s.
pub const SLH_DSA_SHA2_128S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-128s");
/// Identifier for SLH-DSA-SHA2-128f.
pub const SLH_DSA_SHA2_128F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-128f");
/// Identifier for SLH-DSA-SHA2-192s.
pub const SLH_DSA_SHA2_192S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-192s");
/// Identifier for SLH-DSA-SHA2-192f.
pub const SLH_DSA_SHA2_192F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-192f");
/// Identifier for SLH-DSA-SHA2-256s.
pub const SLH_DSA_SHA2_256S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-256s");
/// Identifier for SLH-DSA-SHA2-256f.
pub const SLH_DSA_SHA2_256F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHA2-256f");
/// Identifier for SLH-DSA-SHAKE-128s.
pub const SLH_DSA_SHAKE_128S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-128s");
/// Identifier for SLH-DSA-SHAKE-128f.
pub const SLH_DSA_SHAKE_128F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-128f");
/// Identifier for SLH-DSA-SHAKE-192s.
pub const SLH_DSA_SHAKE_192S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-192s");
/// Identifier for SLH-DSA-SHAKE-192f.
pub const SLH_DSA_SHAKE_192F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-192f");
/// Identifier for SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256S: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-256s");
/// Identifier for SLH-DSA-SHAKE-256f.
pub const SLH_DSA_SHAKE_256F: AlgorithmId = AlgorithmId::new("SLH-DSA-SHAKE-256f");

/// All SLH-DSA parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 12] = [
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F,
];

macro_rules! define_slh_dsa {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $level:literal, $n:literal, $sig_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone)]
        pub struct $adapter {
            context: Vec<u8>,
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
                    standard: "FIPS 205".into(),
                    public_key_len: 2 * $n,
                    secret_key_len: 4 * $n,
                    signature_len: $sig_len,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut seeds = Zeroizing::new([0u8; 3 * $n]);
                rng.fill_bytes(seeds.as_mut());
                let sk = SigningKey::<$params>::slh_keygen_internal(
                    &seeds[..$n],
                    &seeds[$n..2 * $n],
                    &seeds[2 * $n..],
                );
                let vk = sk.verifying_key();
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, vk.to_bytes().as_slice().to_vec()),
                    secret: SecretKey::from_bytes($id, sk.to_bytes().as_slice().to_vec()),
                })
            }

            fn sign(
                &self,
                key: &SecretKey,
                message: &[u8],
                rng: &mut dyn CryptoRng,
            ) -> Result<Vec<u8>> {
                let bytes = key.bytes_for($id)?;
                let sk = SigningKey::<$params>::try_from(bytes).map_err(|_| {
                    Error::InvalidLength {
                        field: "secret key",
                        expected: 4 * $n,
                        actual: bytes.len(),
                    }
                })?;
                // Hedged signing per the FIPS 205 default.
                let mut opt_rand = [0u8; $n];
                rng.fill_bytes(&mut opt_rand);
                let sig = sk
                    .try_sign_with_context(message, &self.context, Some(&opt_rand))
                    .map_err(|_| Error::Backend("slh-dsa signing failed".into()))?;
                Ok(sig.to_bytes().as_slice().to_vec())
            }

            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let bytes = key.bytes_for($id)?;
                let vk = VerifyingKey::<$params>::try_from(bytes).map_err(|_| {
                    Error::InvalidLength {
                        field: "public key",
                        expected: 2 * $n,
                        actual: bytes.len(),
                    }
                })?;
                let sig = Signature::<$params>::try_from(signature).map_err(|_| {
                    Error::InvalidLength {
                        field: "signature",
                        expected: $sig_len,
                        actual: signature.len(),
                    }
                })?;
                vk.try_verify_with_context(message, &self.context, &sig)
                    .map_err(|_| Error::VerificationFailed)
            }

            fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
                let bytes = key.bytes_for($id)?;
                let sk = SigningKey::<$params>::try_from(bytes).map_err(|_| {
                    Error::InvalidLength {
                        field: "secret key",
                        expected: 4 * $n,
                        actual: bytes.len(),
                    }
                })?;
                Ok(PublicKey::from_bytes(
                    $id,
                    sk.verifying_key().to_bytes().as_slice().to_vec(),
                ))
            }
        }
    };
}

define_slh_dsa!(
    /// SLH-DSA-SHA2-128s (NIST level 1, small signatures).
    SlhDsaSha2128s, slh_dsa::Sha2_128s, SLH_DSA_SHA2_128S, 1, 16, 7856
);
define_slh_dsa!(
    /// SLH-DSA-SHA2-128f (NIST level 1, fast signing).
    SlhDsaSha2128f, slh_dsa::Sha2_128f, SLH_DSA_SHA2_128F, 1, 16, 17088
);
define_slh_dsa!(
    /// SLH-DSA-SHA2-192s (NIST level 3, small signatures).
    SlhDsaSha2192s, slh_dsa::Sha2_192s, SLH_DSA_SHA2_192S, 3, 24, 16224
);
define_slh_dsa!(
    /// SLH-DSA-SHA2-192f (NIST level 3, fast signing).
    SlhDsaSha2192f, slh_dsa::Sha2_192f, SLH_DSA_SHA2_192F, 3, 24, 35664
);
define_slh_dsa!(
    /// SLH-DSA-SHA2-256s (NIST level 5, small signatures).
    SlhDsaSha2256s, slh_dsa::Sha2_256s, SLH_DSA_SHA2_256S, 5, 32, 29792
);
define_slh_dsa!(
    /// SLH-DSA-SHA2-256f (NIST level 5, fast signing).
    SlhDsaSha2256f, slh_dsa::Sha2_256f, SLH_DSA_SHA2_256F, 5, 32, 49856
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-128s (NIST level 1, small signatures).
    SlhDsaShake128s, slh_dsa::Shake128s, SLH_DSA_SHAKE_128S, 1, 16, 7856
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-128f (NIST level 1, fast signing).
    SlhDsaShake128f, slh_dsa::Shake128f, SLH_DSA_SHAKE_128F, 1, 16, 17088
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-192s (NIST level 3, small signatures).
    SlhDsaShake192s, slh_dsa::Shake192s, SLH_DSA_SHAKE_192S, 3, 24, 16224
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-192f (NIST level 3, fast signing).
    SlhDsaShake192f, slh_dsa::Shake192f, SLH_DSA_SHAKE_192F, 3, 24, 35664
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-256s (NIST level 5, small signatures).
    SlhDsaShake256s, slh_dsa::Shake256s, SLH_DSA_SHAKE_256S, 5, 32, 29792
);
define_slh_dsa!(
    /// SLH-DSA-SHAKE-256f (NIST level 5, fast signing).
    SlhDsaShake256f, slh_dsa::Shake256f, SLH_DSA_SHAKE_256F, 5, 32, 49856
);

/// Look up an SLH-DSA parameter set bound to `context`.
#[must_use]
pub fn by_id_with_context(id: AlgorithmId, context: &[u8]) -> Option<Result<Arc<dyn Dsa>>> {
    fn build<S: ContextDsa + 'static>(context: &[u8]) -> Result<Arc<dyn Dsa>> {
        Ok(Arc::new(S::new(context)?))
    }
    match id {
        SLH_DSA_SHA2_128S => Some(build::<SlhDsaSha2128s>(context)),
        SLH_DSA_SHA2_128F => Some(build::<SlhDsaSha2128f>(context)),
        SLH_DSA_SHA2_192S => Some(build::<SlhDsaSha2192s>(context)),
        SLH_DSA_SHA2_192F => Some(build::<SlhDsaSha2192f>(context)),
        SLH_DSA_SHA2_256S => Some(build::<SlhDsaSha2256s>(context)),
        SLH_DSA_SHA2_256F => Some(build::<SlhDsaSha2256f>(context)),
        SLH_DSA_SHAKE_128S => Some(build::<SlhDsaShake128s>(context)),
        SLH_DSA_SHAKE_128F => Some(build::<SlhDsaShake128f>(context)),
        SLH_DSA_SHAKE_192S => Some(build::<SlhDsaShake192s>(context)),
        SLH_DSA_SHAKE_192F => Some(build::<SlhDsaShake192f>(context)),
        SLH_DSA_SHAKE_256S => Some(build::<SlhDsaShake256s>(context)),
        SLH_DSA_SHAKE_256F => Some(build::<SlhDsaShake256f>(context)),
        _ => None,
    }
}

/// Look up an SLH-DSA parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        SLH_DSA_SHA2_128S => Some(Arc::new(SlhDsaSha2128s::default())),
        SLH_DSA_SHA2_128F => Some(Arc::new(SlhDsaSha2128f::default())),
        SLH_DSA_SHA2_192S => Some(Arc::new(SlhDsaSha2192s::default())),
        SLH_DSA_SHA2_192F => Some(Arc::new(SlhDsaSha2192f::default())),
        SLH_DSA_SHA2_256S => Some(Arc::new(SlhDsaSha2256s::default())),
        SLH_DSA_SHA2_256F => Some(Arc::new(SlhDsaSha2256f::default())),
        SLH_DSA_SHAKE_128S => Some(Arc::new(SlhDsaShake128s::default())),
        SLH_DSA_SHAKE_128F => Some(Arc::new(SlhDsaShake128f::default())),
        SLH_DSA_SHAKE_192S => Some(Arc::new(SlhDsaShake192s::default())),
        SLH_DSA_SHAKE_192F => Some(Arc::new(SlhDsaShake192f::default())),
        SLH_DSA_SHAKE_256S => Some(Arc::new(SlhDsaShake256s::default())),
        SLH_DSA_SHAKE_256F => Some(Arc::new(SlhDsaShake256f::default())),
        _ => None,
    }
}
