// SPDX-License-Identifier: Apache-2.0
//! Lamport one-time signatures (SHA-256) via `lamport_signature_plus`.
//!
//! A Lamport key signs exactly once: [`StatefulDsa::sign`] consumes the key
//! and returns `None` as the successor state. The backend also encodes a
//! used-flag into serialized signing keys, so re-loading an already-used key
//! and signing again fails rather than silently breaking security.

use lamport_signature_plus::{
    LamportFixedDigest, Signature, SignatureShare, SigningKey, SigningKeyShare, VerifyingKey,
};
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::StatefulDsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};
use crate::threshold::{KeyShare, OneShotThresholdDsa, PartialSignature};

/// Identifier for Lamport one-time signatures over SHA-256.
pub const LAMPORT_SHA256: AlgorithmId = AlgorithmId::new("Lamport-SHA-256");

type Digest = LamportFixedDigest<Sha256>;

/// Lamport one-time signature scheme (SHA-256).
#[derive(Debug, Default, Clone, Copy)]
pub struct LamportSha256;

impl StatefulDsa for LamportSha256 {
    fn info(&self) -> DsaInfo {
        DsaInfo {
            id: LAMPORT_SHA256,
            claimed_nist_level: None,
            euf_cma: true,
            suf_cma: false,
            supports_context: false,
            standard: "Lamport (1979) one-time signatures, SHA-256".into(),
            // Nominal: 2·256 preimages of 32 bytes each per key, 256·32-byte
            // signature; serialized forms carry a small header.
            public_key_len: 16384,
            secret_key_len: 16384,
            signature_len: 8192,
        }
    }

    fn capacity(&self) -> u64 {
        1
    }

    fn generate(&self, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let (sk, vk) = lamport_signature_plus::generate_keys::<Digest, _>(&mut rng);
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        Ok(KeyPair {
            public: PublicKey::from_bytes(LAMPORT_SHA256, vk.to_bytes()),
            secret: SecretKey::from_bytes(LAMPORT_SHA256, sk_bytes.to_vec()),
        })
    }

    fn sign(&self, key: SecretKey, message: &[u8]) -> Result<(Vec<u8>, Option<SecretKey>)> {
        let bytes = key.bytes_for(LAMPORT_SHA256)?;
        let mut sk = SigningKey::<Digest>::from_bytes(bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig = sk
            .sign(message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        // One-time: the key is spent; there is no successor state.
        Ok((sig.to_bytes(), None))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(LAMPORT_SHA256)?;
        let vk = VerifyingKey::<Digest>::from_bytes(bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig = Signature::<Digest>::from_bytes(signature)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        vk.verify(&sig, message)
            .map_err(|_| Error::VerificationFailed)
    }
}

/// Threshold Lamport one-time signatures (SHA-256): non-interactive
/// `t`-of-`n` signing whose combined output is an ordinary Lamport signature
/// under the dealt verifying key. Like the single-signer scheme, each share
/// signs exactly once.
#[derive(Debug, Default, Clone, Copy)]
pub struct LamportThresholdSha256;

impl OneShotThresholdDsa for LamportThresholdSha256 {
    fn info(&self) -> DsaInfo {
        StatefulDsa::info(&LamportSha256)
    }

    fn deal(
        &self,
        threshold: u16,
        shares: u16,
        mut rng: &mut dyn CryptoRng,
    ) -> Result<(PublicKey, Vec<KeyShare>)> {
        let key = SigningKey::<Digest>::random(&mut rng);
        let vk = VerifyingKey::from(&key);
        let key_shares = key
            .split(usize::from(threshold), usize::from(shares), &mut rng)
            .map_err(|e| Error::Backend(e.to_string()))?;
        let mut out = Vec::with_capacity(key_shares.len());
        for (participant, share) in (1u16..).zip(key_shares) {
            let bytes = Zeroizing::new(share.to_bytes());
            out.push(KeyShare {
                participant,
                share: SecretKey::from_bytes(LAMPORT_SHA256, bytes.to_vec()),
            });
        }
        Ok((PublicKey::from_bytes(LAMPORT_SHA256, vk.to_bytes()), out))
    }

    fn partial_sign(&self, share: KeyShare, message: &[u8]) -> Result<PartialSignature> {
        let bytes = share.share.bytes_for(LAMPORT_SHA256)?;
        let mut key_share = SigningKeyShare::<Digest>::from_bytes(bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig_share = key_share
            .sign(message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(PartialSignature {
            participant: share.participant,
            share: sig_share.to_bytes(),
        })
    }

    fn combine(&self, partials: &[PartialSignature]) -> Result<Vec<u8>> {
        let shares = partials
            .iter()
            .map(|p| {
                SignatureShare::<Digest>::from_bytes(&p.share)
                    .map_err(|e| Error::InvalidKey(e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        let sig = Signature::combine(&shares).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.to_bytes())
    }

    fn verify(&self, group_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        StatefulDsa::verify(&LamportSha256, group_key, message, signature)
    }
}
