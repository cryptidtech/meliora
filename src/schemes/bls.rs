// SPDX-License-Identifier: MIT OR Apache-2.0
//! BLS signatures over BLS12-381 via `blsful` (pure-Rust backend).
//!
//! Both instantiations are exposed — G1 signatures with G2 public keys
//! (min-sig) and G2 signatures with G1 public keys (min-pk) — each in the
//! three IETF schemes (basic, message augmentation, proof of possession).
//! The scheme is part of the algorithm identifier; the bare `BLS12381G1` /
//! `BLS12381G2` ids are the message-augmentation instantiations.
//!
//! Keys and signatures are raw compressed points (48/96 bytes); no scheme
//! tag is embedded in the bytes because the identifier carries it. Signing
//! is deterministic, and BLS signatures are unique, hence SUF-CMA.
//!
//! Aggregation, multi-signatures, and threshold operations are deliberately
//! not surfaced here — they arrive with the threshold engine adapter.

use core::marker::PhantomData;
use std::sync::Arc;

use blsful::inner_types::GroupEncoding;
use blsful::{
    Bls12381G1Impl, Bls12381G2Impl, BlsSignatureImpl, Pairing, PublicKey as BlsPublicKey,
    SecretKey as BlsSecretKey, Signature as BlsSignature, SignatureSchemes,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::Dsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for BLS12-381 min-sig with message augmentation (alias for the
/// scheme-qualified name; signatures in G1, public keys in G2).
pub const BLS12381_G1: AlgorithmId = AlgorithmId::new("BLS12381G1");
/// Identifier for BLS12-381 min-pk with message augmentation (alias for the
/// scheme-qualified name; signatures in G2, public keys in G1).
pub const BLS12381_G2: AlgorithmId = AlgorithmId::new("BLS12381G2");
/// Identifier for BLS12-381 min-sig with the basic scheme.
pub const BLS12381_G1_BASIC: AlgorithmId = AlgorithmId::new("BLS12381G1-Basic");
/// Identifier for BLS12-381 min-pk with the basic scheme.
pub const BLS12381_G2_BASIC: AlgorithmId = AlgorithmId::new("BLS12381G2-Basic");
/// Identifier for BLS12-381 min-sig with proof of possession.
pub const BLS12381_G1_POP: AlgorithmId = AlgorithmId::new("BLS12381G1-ProofOfPossession");
/// Identifier for BLS12-381 min-pk with proof of possession.
pub const BLS12381_G2_POP: AlgorithmId = AlgorithmId::new("BLS12381G2-ProofOfPossession");

/// All BLS instantiations provided by this module.
pub const ALGORITHMS: [AlgorithmId; 6] = [
    BLS12381_G1,
    BLS12381_G2,
    BLS12381_G1_BASIC,
    BLS12381_G2_BASIC,
    BLS12381_G1_POP,
    BLS12381_G2_POP,
];

const SK_LEN: usize = 32;

/// A BLS12-381 signature scheme instantiation.
#[derive(Debug, Clone, Copy)]
pub struct Bls<C: BlsSignatureImpl> {
    id: AlgorithmId,
    scheme: SignatureSchemes,
    public_key_len: usize,
    signature_len: usize,
    _curve: PhantomData<C>,
}

fn scheme_name(scheme: SignatureSchemes) -> &'static str {
    match scheme {
        SignatureSchemes::Basic => "basic",
        SignatureSchemes::MessageAugmentation => "message augmentation",
        SignatureSchemes::ProofOfPossession => "proof of possession",
    }
}

/// BLS12-381 min-sig (signatures in G1, public keys in G2) in `scheme`.
#[must_use]
pub fn bls_g1_scheme(id: AlgorithmId, scheme: SignatureSchemes) -> Bls<Bls12381G1Impl> {
    Bls {
        id,
        scheme,
        public_key_len: 96,
        signature_len: 48,
        _curve: PhantomData,
    }
}

/// BLS12-381 min-pk (signatures in G2, public keys in G1) in `scheme`.
#[must_use]
pub fn bls_g2_scheme(id: AlgorithmId, scheme: SignatureSchemes) -> Bls<Bls12381G2Impl> {
    Bls {
        id,
        scheme,
        public_key_len: 48,
        signature_len: 96,
        _curve: PhantomData,
    }
}

/// BLS12-381 min-sig with message augmentation.
#[must_use]
pub fn bls_g1() -> Bls<Bls12381G1Impl> {
    bls_g1_scheme(BLS12381_G1, SignatureSchemes::MessageAugmentation)
}

/// BLS12-381 min-pk with message augmentation.
#[must_use]
pub fn bls_g2() -> Bls<Bls12381G2Impl> {
    bls_g2_scheme(BLS12381_G2, SignatureSchemes::MessageAugmentation)
}

/// Look up a BLS instantiation by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
    match id {
        BLS12381_G1 => Some(Arc::new(bls_g1())),
        BLS12381_G2 => Some(Arc::new(bls_g2())),
        BLS12381_G1_BASIC => Some(Arc::new(bls_g1_scheme(id, SignatureSchemes::Basic))),
        BLS12381_G2_BASIC => Some(Arc::new(bls_g2_scheme(id, SignatureSchemes::Basic))),
        BLS12381_G1_POP => Some(Arc::new(bls_g1_scheme(
            id,
            SignatureSchemes::ProofOfPossession,
        ))),
        BLS12381_G2_POP => Some(Arc::new(bls_g2_scheme(
            id,
            SignatureSchemes::ProofOfPossession,
        ))),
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

    fn signature_point(&self, signature: &[u8]) -> Result<<C as Pairing>::Signature> {
        let mut repr = <<C as Pairing>::Signature as GroupEncoding>::Repr::default();
        if repr.as_ref().len() != signature.len() {
            return Err(Error::InvalidLength {
                field: "signature",
                expected: repr.as_ref().len(),
                actual: signature.len(),
            });
        }
        repr.as_mut().copy_from_slice(signature);
        Option::from(<<C as Pairing>::Signature as GroupEncoding>::from_bytes(
            &repr,
        ))
        .ok_or_else(|| Error::InvalidKey("invalid BLS signature point".into()))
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
            standard: format!(
                "draft-irtf-cfrg-bls-signature (BLS12-381, {})",
                scheme_name(self.scheme)
            )
            .into(),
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

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk = self.secret_key(secret)?;
        Ok(PublicKey::from_bytes(self.id, Vec::from(&sk.public_key())))
    }

    fn sign(&self, key: &SecretKey, message: &[u8], _rng: &mut dyn CryptoRng) -> Result<Vec<u8>> {
        let sk = self.secret_key(key)?;
        let sig = sk
            .sign(self.scheme, message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.as_raw_value().to_bytes().as_ref().to_vec())
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(self.id)?;
        let pk =
            BlsPublicKey::<C>::try_from(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let point = self.signature_point(signature)?;
        let sig = match self.scheme {
            SignatureSchemes::Basic => BlsSignature::<C>::Basic(point),
            SignatureSchemes::MessageAugmentation => BlsSignature::<C>::MessageAugmentation(point),
            SignatureSchemes::ProofOfPossession => BlsSignature::<C>::ProofOfPossession(point),
        };
        sig.verify(&pk, message)
            .map_err(|_| Error::VerificationFailed)
    }
}
