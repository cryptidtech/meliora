// SPDX-License-Identifier: Apache-2.0
//! BLS signatures over BLS12-381 via `blsful` (pure-Rust backend).
//!
//! Both instantiations are exposed: G1 signatures with G2 public keys
//! (min-sig) and G2 signatures with G1 public keys (min-pk). Signing uses
//! the message-augmentation scheme (the message is prefixed with the public
//! key) and is deterministic. BLS signatures are unique, hence SUF-CMA.
//!
//! Aggregation, multi-signatures, and threshold operations are deliberately
//! not surfaced here — they arrive with the threshold engine adapter.

use core::marker::PhantomData;
use std::sync::Arc;

use blsful::{
    Bls12381G1Impl, Bls12381G2Impl, BlsSignatureImpl, PublicKey as BlsPublicKey,
    SecretKey as BlsSecretKey, Signature as BlsSignature, SignatureSchemes,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::Dsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for BLS12-381 with signatures in G1 (min-sig, public keys in G2).
pub const BLS12381_G1: AlgorithmId = AlgorithmId::new("BLS12381G1");
/// Identifier for BLS12-381 with signatures in G2 (min-pk, public keys in G1).
pub const BLS12381_G2: AlgorithmId = AlgorithmId::new("BLS12381G2");

/// All BLS instantiations provided by this module.
pub const ALGORITHMS: [AlgorithmId; 2] = [BLS12381_G1, BLS12381_G2];

const SK_LEN: usize = 32;

/// A BLS12-381 signature scheme instantiation.
#[derive(Debug, Clone, Copy)]
pub struct Bls<C: BlsSignatureImpl> {
    id: AlgorithmId,
    public_key_len: usize,
    signature_len: usize,
    _curve: PhantomData<C>,
}

/// BLS12-381 min-sig (signatures in G1, public keys in G2).
#[must_use]
pub fn bls_g1() -> Bls<Bls12381G1Impl> {
    Bls {
        id: BLS12381_G1,
        public_key_len: 96,
        signature_len: 48,
        _curve: PhantomData,
    }
}

/// BLS12-381 min-pk (signatures in G2, public keys in G1).
#[must_use]
pub fn bls_g2() -> Bls<Bls12381G2Impl> {
    Bls {
        id: BLS12381_G2,
        public_key_len: 48,
        signature_len: 96,
        _curve: PhantomData,
    }
}

/// Look up a BLS instantiation by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        BLS12381_G1 => Some(Arc::new(bls_g1())),
        BLS12381_G2 => Some(Arc::new(bls_g2())),
        _ => None,
    }
}

impl<C: BlsSignatureImpl + Send + Sync> Bls<C> {
    fn secret_key(&self, key: &SecretKey) -> Result<BlsSecretKey<C>> {
        let bytes = key.bytes_for(self.id)?;
        let encoded: [u8; SK_LEN] = bytes.try_into().map_err(|_| Error::InvalidLength {
            field: "secret key",
            expected: SK_LEN,
            actual: bytes.len(),
        })?;
        Option::<BlsSecretKey<C>>::from(BlsSecretKey::from_be_bytes(&encoded))
            .ok_or_else(|| Error::InvalidKey("invalid BLS secret scalar".into()))
    }
}

impl<C: BlsSignatureImpl + Send + Sync> Dsa for Bls<C> {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: self.id,
            claimed_nist_level: None,
            euf_cma: true,
            // BLS signatures are unique for a given (key, message).
            suf_cma: true,
            supports_context: false,
            standard: "draft-irtf-cfrg-bls-signature (BLS12-381, message augmentation)".into(),
            public_key_len: self.public_key_len,
            secret_key_len: SK_LEN,
            signature_len: self.signature_len,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let sk = BlsSecretKey::<C>::random(rng);
        let pk = sk.public_key();
        let sk_bytes = Zeroizing::new(sk.to_be_bytes());
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id, Vec::from(&pk)),
            secret: SecretKey::from_bytes(self.id, sk_bytes.to_vec()),
        })
    }

    fn sign(&self, key: &SecretKey, message: &[u8], _rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let sk = self.secret_key(key)?;
        let sig = sk
            .sign(SignatureSchemes::MessageAugmentation, message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Vec::try_from(&sig).map_err(|e| Error::Backend(e.to_string()))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(self.id)?;
        let pk =
            BlsPublicKey::<C>::try_from(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig =
            BlsSignature::<C>::try_from(signature).map_err(|e| Error::InvalidKey(e.to_string()))?;
        sig.verify(&pk, message)
            .map_err(|_| Error::VerificationFailed)
    }
}
