// SPDX-License-Identifier: MIT OR Apache-2.0
//! ML-DSA (FIPS 204) via the RustCrypto `ml-dsa` crate.
//!
//! The first Meliora scheme with native context-string support
//! (`supports_context: true`): FIPS 204 defines a caller-chosen context of up
//! to 255 bytes, bound into the message representative. Signing is hedged
//! (randomized) per the FIPS default, so the RNG parameter is consumed.
//! Secret keys are stored as the 32-byte `ξ` seed and expanded on use.

use std::sync::{Arc, Mutex, PoisonError};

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

/// Decoded verifying keys kept per parameter set.
///
/// Decoding expands the public matrix and is about three quarters of an
/// ML-DSA-87 verify, while one key usually signs many messages (every entry
/// of a signed log, say). Each decoded key is tens of KiB, so the cache
/// is small.
const VERIFYING_KEY_CACHE_LEN: usize = 16;

/// Recently decoded verifying keys, keyed by their full encoded bytes, most
/// recently used first. Public material only.
struct VerifyingKeyCache<K> {
    entries: Mutex<Vec<(Vec<u8>, Arc<K>)>>,
}

impl<K> VerifyingKeyCache<K> {
    const fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
        }
    }

    /// The decoded key for `encoded`, decoding it with `decode` on a miss.
    /// The lock is not held while decoding.
    fn get_or_decode(&self, encoded: &[u8], decode: impl FnOnce() -> K) -> Arc<K> {
        if let Some(key) = self.lookup(encoded) {
            return key;
        }
        let key = Arc::new(decode());
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.iter().any(|(bytes, _)| bytes.as_slice() == encoded) {
            entries.insert(0, (encoded.to_vec(), Arc::clone(&key)));
            entries.truncate(VERIFYING_KEY_CACHE_LEN);
        }
        key
    }

    fn lookup(&self, encoded: &[u8]) -> Option<Arc<K>> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let index = entries
            .iter()
            .position(|(bytes, _)| bytes.as_slice() == encoded)?;
        let entry = entries.remove(index);
        let key = Arc::clone(&entry.1);
        entries.insert(0, entry);
        Some(key)
    }
}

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
                static CACHE: VerifyingKeyCache<VerifyingKey<$params>> = VerifyingKeyCache::new();
                let vk = CACHE.get_or_decode(bytes, || VerifyingKey::<$params>::decode(&encoded));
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

#[cfg(test)]
mod tests {
    use super::*;
    use getrandom::{SysRng, rand_core::UnwrapErr};
    use std::cell::Cell;

    #[test]
    fn cache_hits_share_the_decoded_key_and_evict_the_oldest() {
        let cache = VerifyingKeyCache::<u32>::new();
        let decodes = Cell::new(0);
        let get = |bytes: &[u8]| {
            cache.get_or_decode(bytes, || {
                decodes.set(decodes.get() + 1);
                u32::from(bytes[0])
            })
        };

        let first = get(&[1]);
        assert!(
            Arc::ptr_eq(&first, &get(&[1])),
            "a hit returns the cached key"
        );
        assert_eq!(decodes.get(), 1);

        // fill past capacity while keeping [1] recently used
        for b in 2..=u8::try_from(VERIFYING_KEY_CACHE_LEN + 1).unwrap() {
            get(&[b]);
            get(&[1]);
        }
        let before = decodes.get();
        get(&[1]);
        assert_eq!(
            decodes.get(),
            before,
            "a recently used key survives eviction"
        );
        get(&[2]);
        assert_eq!(
            decodes.get(),
            before + 1,
            "the least recently used key was evicted"
        );
    }

    #[test]
    fn verify_with_a_warm_cache_still_binds_signatures_to_their_key() {
        let mut rng = UnwrapErr(SysRng);
        let dsa = MlDsa87Scheme::default();
        let (a, b) = (
            dsa.generate(&mut rng).unwrap(),
            dsa.generate(&mut rng).unwrap(),
        );
        let msg = b"signed log entry";
        let sig_a = dsa.sign(&a.secret, msg, &mut rng).unwrap();
        let sig_b = dsa.sign(&b.secret, msg, &mut rng).unwrap();

        for _ in 0..2 {
            dsa.verify(&a.public, msg, &sig_a).unwrap();
            dsa.verify(&b.public, msg, &sig_b).unwrap();
            assert!(dsa.verify(&a.public, msg, &sig_b).is_err());
            assert!(dsa.verify(&b.public, msg, &sig_a).is_err());
            assert!(dsa.verify(&a.public, b"another entry", &sig_a).is_err());
        }
    }
}
