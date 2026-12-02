// SPDX-License-Identifier: MIT OR Apache-2.0
//! MAYO multivariate signatures (NIST PQC signature on-ramp) via `pq-mayo`.
//!
//! All four parameter sets (MAYO-1/2/3/5) are exposed. Signing is
//! randomized (salted), so the RNG parameter is genuinely consumed.

use core::marker::PhantomData;
use std::sync::Arc;

use pq_mayo::{
    KeyPair as MayoKeyPair, Mayo1, Mayo2, Mayo3, Mayo5, MayoParameter, Signature as MayoSignature,
    SigningKey, VerifyingKey as MayoVerifyingKey,
};
use rand_core::CryptoRng;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::Dsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for MAYO-1 (NIST level 1).
pub const MAYO_1: AlgorithmId = AlgorithmId::new("MAYO_1");
/// Identifier for MAYO-2 (NIST level 1).
pub const MAYO_2: AlgorithmId = AlgorithmId::new("MAYO_2");
/// Identifier for MAYO-3 (NIST level 3).
pub const MAYO_3: AlgorithmId = AlgorithmId::new("MAYO_3");
/// Identifier for MAYO-5 (NIST level 5).
pub const MAYO_5: AlgorithmId = AlgorithmId::new("MAYO_5");

/// All MAYO parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 4] = [MAYO_1, MAYO_2, MAYO_3, MAYO_5];

/// A MAYO parameter set adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct Mayo<P: MayoParameter>(PhantomData<P>);

fn nist_level(name: &str) -> u8 {
    match name {
        "MAYO_3" => 3,
        "MAYO_5" => 5,
        _ => 1,
    }
}

/// Look up a MAYO parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        MAYO_1 => Some(Arc::new(Mayo::<Mayo1>(PhantomData))),
        MAYO_2 => Some(Arc::new(Mayo::<Mayo2>(PhantomData))),
        MAYO_3 => Some(Arc::new(Mayo::<Mayo3>(PhantomData))),
        MAYO_5 => Some(Arc::new(Mayo::<Mayo5>(PhantomData))),
        _ => None,
    }
}

impl<P: MayoParameter> Mayo<P> {
    fn id() -> AlgorithmId {
        AlgorithmId::new(P::NAME)
    }
}

impl<P: MayoParameter> Dsa for Mayo<P> {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: Self::id(),
            claimed_nist_level: Some(nist_level(P::NAME)),
            euf_cma: true,
            // MAYO's security analysis targets EUF-CMA; no SUF-CMA claim is
            // made here.
            suf_cma: false,
            supports_context: false,
            standard: "MAYO (NIST PQC signature on-ramp, round 2)".into(),
            public_key_len: P::CPK_BYTES,
            secret_key_len: P::CSK_BYTES,
            signature_len: P::SIG_BYTES,
        }
    }

    fn generate(&self, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let kp = MayoKeyPair::<P>::generate(&mut rng).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(KeyPair {
            public: PublicKey::from_bytes(Self::id(), kp.verifying_key().as_ref().to_vec()),
            secret: SecretKey::from_bytes(Self::id(), kp.signing_key().as_ref().to_vec()),
        })
    }

    fn sign(
        &self,
        key: &SecretKey,
        message: &[u8],
        mut rng: &mut dyn CryptoRng,
    ) -> Result<Vec<u8>> {
        let bytes = key.bytes_for(Self::id())?;
        let sk = SigningKey::<P>::try_from(bytes).map_err(|_| Error::InvalidLength {
            field: "secret key",
            expected: P::CSK_BYTES,
            actual: bytes.len(),
        })?;
        let sig = sk
            .sign_with_rng(&mut rng, message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.as_ref().to_vec())
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let bytes = key.bytes_for(Self::id())?;
        let kp =
            MayoKeyPair::<P>::from_seed(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(
            Self::id(),
            kp.verifying_key().as_ref().to_vec(),
        ))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(Self::id())?;
        let vk = MayoVerifyingKey::<P>::try_from(bytes).map_err(|_| Error::InvalidLength {
            field: "public key",
            expected: P::CPK_BYTES,
            actual: bytes.len(),
        })?;
        let sig = MayoSignature::<P>::try_from(signature).map_err(|_| Error::InvalidLength {
            field: "signature",
            expected: P::SIG_BYTES,
            actual: signature.len(),
        })?;
        let expanded = vk.expand();
        let mut ctx = expanded.context();
        ctx.verify(message, &sig)
            .map_err(|_| Error::VerificationFailed)
    }
}
