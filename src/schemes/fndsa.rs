// SPDX-License-Identifier: MIT OR Apache-2.0
//! FN-DSA (Falcon, FIPS 206 draft) via Thomas Pornin's `fn-dsa` crate.
//!
//! Both parameter sets are exposed (FN-DSA-512 and FN-DSA-1024). Signing is
//! randomized (the RNG parameter is genuinely consumed); signatures are the
//! padded fixed-size encoding. The GPV framework underlying Falcon provides
//! strong unforgeability.

use std::sync::Arc;

use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator,
    KeyPairGeneratorStandard, SigningKey as FnSigningKey, SigningKeyStandard,
    VerifyingKey as FnVerifyingKey, VerifyingKeyStandard, sign_key_size, signature_size,
    vrfy_key_size,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::Dsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};
use crate::rng06::RngBridge;

/// Identifier for FN-DSA-512 (Falcon-512).
pub const FN_DSA_512: AlgorithmId = AlgorithmId::new("FN-DSA-512");
/// Identifier for FN-DSA-1024 (Falcon-1024).
pub const FN_DSA_1024: AlgorithmId = AlgorithmId::new("FN-DSA-1024");

/// All FN-DSA parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 2] = [FN_DSA_512, FN_DSA_1024];

/// An FN-DSA parameter set.
#[derive(Debug, Clone, Copy)]
pub struct FnDsa {
    id: AlgorithmId,
    logn: u32,
    level: u8,
}

/// FN-DSA-512 (NIST level 1).
pub const FN_DSA_512_SCHEME: FnDsa = FnDsa {
    id: FN_DSA_512,
    logn: FN_DSA_LOGN_512,
    level: 1,
};
/// FN-DSA-1024 (NIST level 5).
pub const FN_DSA_1024_SCHEME: FnDsa = FnDsa {
    id: FN_DSA_1024,
    logn: FN_DSA_LOGN_1024,
    level: 5,
};

/// Look up an FN-DSA parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        FN_DSA_512 => Some(Arc::new(FN_DSA_512_SCHEME)),
        FN_DSA_1024 => Some(Arc::new(FN_DSA_1024_SCHEME)),
        _ => None,
    }
}

impl Dsa for FnDsa {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: self.id,
            claimed_nist_level: Some(self.level),
            euf_cma: true,
            // GPV-framework signatures are strongly unforgeable.
            suf_cma: true,
            supports_context: false,
            standard: "FIPS 206 (draft) / Falcon".into(),
            public_key_len: vrfy_key_size(self.logn),
            secret_key_len: sign_key_size(self.logn),
            signature_len: signature_size(self.logn),
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut kg = KeyPairGeneratorStandard::default();
        let mut sign_key = Zeroizing::new(vec![0u8; sign_key_size(self.logn)]);
        let mut vrfy_key = vec![0u8; vrfy_key_size(self.logn)];
        kg.keygen(self.logn, &mut RngBridge(rng), &mut sign_key, &mut vrfy_key);
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id, vrfy_key),
            secret: SecretKey::from_bytes(self.id, sign_key.to_vec()),
        })
    }

    fn sign(&self, key: &SecretKey, message: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let bytes = key.bytes_for(self.id)?;
        let mut sk = SigningKeyStandard::decode(bytes)
            .ok_or_else(|| Error::InvalidKey("invalid FN-DSA signing key".into()))?;
        let mut sig = vec![0u8; signature_size(self.logn)];
        sk.sign(
            &mut RngBridge(rng),
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            message,
            &mut sig,
        );
        Ok(sig)
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let bytes = key.bytes_for(self.id)?;
        let sk = SigningKeyStandard::decode(bytes)
            .ok_or_else(|| Error::InvalidKey("invalid FN-DSA signing key".into()))?;
        let mut vrfy_key = vec![0u8; vrfy_key_size(self.logn)];
        sk.to_verifying_key(&mut vrfy_key);
        Ok(PublicKey::from_bytes(self.id, vrfy_key))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(self.id)?;
        let vk = VerifyingKeyStandard::decode(bytes)
            .ok_or_else(|| Error::InvalidKey("invalid FN-DSA verifying key".into()))?;
        if vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message) {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}
