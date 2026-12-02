// SPDX-License-Identifier: MIT OR Apache-2.0
//! Lamport one-time signatures via `lamport_signature_plus`, over eleven
//! digest backends (SHA3, SHA2, BLAKE2, BLAKE3, SHAKE).
//!
//! A Lamport key signs exactly once: [`StatefulDsa::sign`] consumes the key
//! and returns `None` as the successor state. The backend also encodes a
//! used-flag into serialized signing keys, so re-loading an already-used key
//! and signing again fails rather than silently breaking security.
//!
//! Every digest variant also offers non-interactive `t`-of-`n` threshold
//! signing ([`OneShotThresholdDsa`]) via GF(256) Shamir shares — the
//! combined output is an ordinary Lamport signature under the original
//! verifying key.

use core::marker::PhantomData;
use std::sync::Arc;

use blake2::{Blake2b512, Blake2s256};
use lamport_signature_plus::{
    LamportDigest, LamportExtendableDigest, LamportFixedDigest, Signature, SignatureShare,
    SigningKey, SigningKeyShare, VerifyingKey,
};
use rand_core::CryptoRng;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use shake::{Shake128, Shake256};
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::StatefulDsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};
use crate::threshold::{KeyShare, OneShotThresholdDsa, PartialSignature};

/// Identifier for Lamport over SHA2-256 (retains the original name).
pub const LAMPORT_SHA256: AlgorithmId = AlgorithmId::new("Lamport-SHA-256");
/// Identifier for Lamport over SHA2-384.
pub const LAMPORT_SHA2_384: AlgorithmId = AlgorithmId::new("Lamport-SHA2-384");
/// Identifier for Lamport over SHA2-512.
pub const LAMPORT_SHA2_512: AlgorithmId = AlgorithmId::new("Lamport-SHA2-512");
/// Identifier for Lamport over SHA3-256.
pub const LAMPORT_SHA3_256: AlgorithmId = AlgorithmId::new("Lamport-SHA3-256");
/// Identifier for Lamport over SHA3-384.
pub const LAMPORT_SHA3_384: AlgorithmId = AlgorithmId::new("Lamport-SHA3-384");
/// Identifier for Lamport over SHA3-512.
pub const LAMPORT_SHA3_512: AlgorithmId = AlgorithmId::new("Lamport-SHA3-512");
/// Identifier for Lamport over BLAKE2b-512.
pub const LAMPORT_BLAKE2B_512: AlgorithmId = AlgorithmId::new("Lamport-BLAKE2b-512");
/// Identifier for Lamport over BLAKE2s-256.
pub const LAMPORT_BLAKE2S_256: AlgorithmId = AlgorithmId::new("Lamport-BLAKE2s-256");
/// Identifier for Lamport over BLAKE3-256.
pub const LAMPORT_BLAKE3_256: AlgorithmId = AlgorithmId::new("Lamport-BLAKE3-256");
/// Identifier for Lamport over SHAKE128 (512-bit output).
pub const LAMPORT_SHAKE128: AlgorithmId = AlgorithmId::new("Lamport-SHAKE128");
/// Identifier for Lamport over SHAKE256 (512-bit output).
pub const LAMPORT_SHAKE256: AlgorithmId = AlgorithmId::new("Lamport-SHAKE256");

/// All Lamport digest variants provided by this module.
pub const ALGORITHMS: [AlgorithmId; 11] = [
    LAMPORT_SHA256,
    LAMPORT_SHA2_384,
    LAMPORT_SHA2_512,
    LAMPORT_SHA3_256,
    LAMPORT_SHA3_384,
    LAMPORT_SHA3_512,
    LAMPORT_BLAKE2B_512,
    LAMPORT_BLAKE2S_256,
    LAMPORT_BLAKE3_256,
    LAMPORT_SHAKE128,
    LAMPORT_SHAKE256,
];

/// Lamport digest backed by BLAKE3 with a 256-bit fixed output.
///
/// BLAKE3 lives outside RustCrypto/hashes, so instead of
/// [`LamportFixedDigest`] it implements [`LamportDigest`] directly over the
/// one-shot `blake3::hash`.
#[derive(Copy, Clone, Debug, Default)]
pub struct Blake3_256Digest;

impl LamportDigest for Blake3_256Digest {
    fn digest_size_in_bits() -> usize {
        256
    }

    fn digest(data: &[u8]) -> Vec<u8> {
        blake3::hash(data).as_bytes().to_vec()
    }
}

/// A Lamport one-time signature scheme over digest `T`.
#[derive(Debug, Clone, Copy)]
pub struct Lamport<T: LamportDigest> {
    id: AlgorithmId,
    _digest: PhantomData<T>,
}

/// Backwards-compatible alias for the SHA2-256 instantiation.
pub type LamportSha256 = Lamport<LamportFixedDigest<Sha256>>;
/// Backwards-compatible alias for the SHA2-256 threshold instantiation.
pub type LamportThresholdSha256 = Lamport<LamportFixedDigest<Sha256>>;

macro_rules! instances {
    ($($fn_name:ident, $digest:ty, $id:path;)+) => {
        $(
            /// Construct this Lamport digest variant.
            #[must_use]
            pub fn $fn_name() -> Lamport<$digest> {
                Lamport { id: $id, _digest: PhantomData }
            }
        )+

        /// Look up a Lamport variant as a stateful one-time scheme.
        #[must_use]
        pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn StatefulDsa>> {
            match id {
                $($id => Some(Arc::new($fn_name())),)+
                _ => None,
            }
        }

        /// Look up a Lamport variant as a one-shot threshold scheme.
        #[must_use]
        pub fn threshold_by_id(id: AlgorithmId) -> Option<Arc<dyn OneShotThresholdDsa>> {
            match id {
                $($id => Some(Arc::new($fn_name())),)+
                _ => None,
            }
        }
    };
}

instances! {
    lamport_sha2_256, LamportFixedDigest<Sha256>, LAMPORT_SHA256;
    lamport_sha2_384, LamportFixedDigest<Sha384>, LAMPORT_SHA2_384;
    lamport_sha2_512, LamportFixedDigest<Sha512>, LAMPORT_SHA2_512;
    lamport_sha3_256, LamportFixedDigest<Sha3_256>, LAMPORT_SHA3_256;
    lamport_sha3_384, LamportFixedDigest<Sha3_384>, LAMPORT_SHA3_384;
    lamport_sha3_512, LamportFixedDigest<Sha3_512>, LAMPORT_SHA3_512;
    lamport_blake2b_512, LamportFixedDigest<Blake2b512>, LAMPORT_BLAKE2B_512;
    lamport_blake2s_256, LamportFixedDigest<Blake2s256>, LAMPORT_BLAKE2S_256;
    lamport_blake3_256, Blake3_256Digest, LAMPORT_BLAKE3_256;
    lamport_shake_128, LamportExtendableDigest<Shake128>, LAMPORT_SHAKE128;
    lamport_shake_256, LamportExtendableDigest<Shake256>, LAMPORT_SHAKE256;
}

impl<T: LamportDigest + Send + Sync> StatefulDsa for Lamport<T> {
    fn info(&self) -> DsaInfo {
        let bits = T::digest_size_in_bits();
        let n = bits / 8;
        DsaInfo {
            id: self.id,
            claimed_nist_level: None,
            euf_cma: true,
            suf_cma: false,
            supports_context: false,
            standard: "Lamport (1979) one-time signatures".into(),
            // Nominal: 2·bits preimages of n bytes each per key, bits·n-byte
            // signature; serialized forms carry a small header.
            public_key_len: 2 * bits * n,
            secret_key_len: 2 * bits * n,
            signature_len: bits * n,
        }
    }

    fn capacity(&self) -> u64 {
        1
    }

    fn generate(&self, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let (sk, vk) = lamport_signature_plus::generate_keys::<T, _>(&mut rng);
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        Ok(KeyPair {
            public: PublicKey::from_bytes(self.id, vk.to_bytes()),
            secret: SecretKey::from_bytes(self.id, sk_bytes.to_vec()),
        })
    }

    fn sign(&self, key: SecretKey, message: &[u8]) -> Result<(Vec<u8>, Option<SecretKey>)> {
        let bytes = key.bytes_for(self.id)?;
        let mut sk =
            SigningKey::<T>::from_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig = sk
            .sign(message)
            .map_err(|e| Error::Backend(e.to_string()))?;
        // One-time: the key is spent; there is no successor state.
        Ok((sig.to_bytes(), None))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes = key.bytes_for(self.id)?;
        let vk =
            VerifyingKey::<T>::from_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sig =
            Signature::<T>::from_bytes(signature).map_err(|e| Error::InvalidKey(e.to_string()))?;
        vk.verify(&sig, message)
            .map_err(|_| Error::VerificationFailed)
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        let bytes = key.bytes_for(self.id)?;
        let sk =
            SigningKey::<T>::from_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(
            self.id,
            VerifyingKey::from(&sk).to_bytes(),
        ))
    }
}

impl<T: LamportDigest + Send + Sync> OneShotThresholdDsa for Lamport<T> {
    fn info(&self) -> DsaInfo {
        StatefulDsa::info(self)
    }

    fn deal(
        &self,
        threshold: u16,
        shares: u16,
        mut rng: &mut dyn CryptoRng,
    ) -> Result<(PublicKey, Vec<KeyShare>)> {
        let (sk, vk) = lamport_signature_plus::generate_keys::<T, _>(&mut rng);
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        let secret = SecretKey::from_bytes(self.id, sk_bytes.to_vec());
        let out = self.split(&secret, threshold, shares, rng)?;
        Ok((PublicKey::from_bytes(self.id, vk.to_bytes()), out))
    }

    fn split(
        &self,
        secret: &SecretKey,
        threshold: u16,
        shares: u16,
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<KeyShare>> {
        let bytes = secret.bytes_for(self.id)?;
        let key =
            SigningKey::<T>::from_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let key_shares = key
            .split(usize::from(threshold), usize::from(shares), rng)
            .map_err(|e| Error::Backend(e.to_string()))?;
        let mut out = Vec::with_capacity(key_shares.len());
        for (participant, share) in (1u16..).zip(key_shares) {
            let bytes = Zeroizing::new(share.to_bytes());
            out.push(KeyShare {
                participant,
                share: SecretKey::from_bytes(self.id, bytes.to_vec()),
            });
        }
        Ok(out)
    }

    fn partial_sign(&self, share: KeyShare, message: &[u8]) -> Result<PartialSignature> {
        let bytes = share.share.bytes_for(self.id)?;
        let mut key_share = SigningKeyShare::<T>::from_bytes(bytes)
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
                SignatureShare::<T>::from_bytes(&p.share)
                    .map_err(|e| Error::InvalidKey(e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        let sig = Signature::combine(&shares).map_err(|e| Error::Backend(e.to_string()))?;
        Ok(sig.to_bytes())
    }

    fn verify(&self, group_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        StatefulDsa::verify(self, group_key, message, signature)
    }
}
