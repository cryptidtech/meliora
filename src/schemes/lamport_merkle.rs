// SPDX-License-Identifier: MIT OR Apache-2.0
//! Merkle-tree Lamport signatures via `lamport_signature_plus`, over the
//! same eleven digest backends as [`super::lamport`].
//!
//! A key commits `2^depth` Lamport one-time keys (depth 1, 2 or 3: 2, 4 or 8
//! signatures) under one Merkle root. The public key is the depth and root;
//! each signature carries its leaf index, leaf public key, authentication
//! path and Lamport signature.
//!
//! The key is stateful. [`StatefulDsa::sign`] decodes the state, consumes
//! the next leaf (destroying its secret), and returns the advanced state as
//! `Some`. Persist that state before releasing the signature: signing again
//! from an older copy reuses a leaf and forfeits unforgeability. After the
//! last leaf the returned state is exhausted (it carries no secret
//! material), and signing with it fails with [`Error::KeyExhausted`].
//!
//! The depth bound at construction ([`MerkleDepth`]) governs
//! [`StatefulDsa::generate`], [`StatefulDsa::capacity`] and
//! [`StatefulDsa::info`]. Key and signature encodings carry their own depth,
//! so `sign`, `verify` and `public_key` accept any supported depth.

use core::marker::PhantomData;
use std::sync::Arc;

use blake2::{Blake2b512, Blake2s256};
use lamport_signature_plus::{
    LamportDigest, LamportError, LamportExtendableDigest, LamportFixedDigest, MtSignature,
    MtSigningKey, MtVerifyingKey,
};
use rand_core::CryptoRng;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use shake::{Shake128, Shake256};

use super::lamport::Blake3_256Digest;
use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::StatefulDsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for Merkle-tree Lamport over SHA2-256.
pub const LAMPORT_MERKLE_SHA2_256: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA2-256");
/// Identifier for Merkle-tree Lamport over SHA2-384.
pub const LAMPORT_MERKLE_SHA2_384: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA2-384");
/// Identifier for Merkle-tree Lamport over SHA2-512.
pub const LAMPORT_MERKLE_SHA2_512: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA2-512");
/// Identifier for Merkle-tree Lamport over SHA3-256.
pub const LAMPORT_MERKLE_SHA3_256: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA3-256");
/// Identifier for Merkle-tree Lamport over SHA3-384.
pub const LAMPORT_MERKLE_SHA3_384: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA3-384");
/// Identifier for Merkle-tree Lamport over SHA3-512.
pub const LAMPORT_MERKLE_SHA3_512: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHA3-512");
/// Identifier for Merkle-tree Lamport over BLAKE2b-512.
pub const LAMPORT_MERKLE_BLAKE2B_512: AlgorithmId = AlgorithmId::new("Lamport-Merkle-BLAKE2b-512");
/// Identifier for Merkle-tree Lamport over BLAKE2s-256.
pub const LAMPORT_MERKLE_BLAKE2S_256: AlgorithmId = AlgorithmId::new("Lamport-Merkle-BLAKE2s-256");
/// Identifier for Merkle-tree Lamport over BLAKE3-256.
pub const LAMPORT_MERKLE_BLAKE3_256: AlgorithmId = AlgorithmId::new("Lamport-Merkle-BLAKE3-256");
/// Identifier for Merkle-tree Lamport over SHAKE128 (512-bit output).
pub const LAMPORT_MERKLE_SHAKE128: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHAKE128");
/// Identifier for Merkle-tree Lamport over SHAKE256 (512-bit output).
pub const LAMPORT_MERKLE_SHAKE256: AlgorithmId = AlgorithmId::new("Lamport-Merkle-SHAKE256");

/// All Merkle-tree Lamport digest variants provided by this module.
pub const ALGORITHMS: [AlgorithmId; 11] = [
    LAMPORT_MERKLE_SHA2_256,
    LAMPORT_MERKLE_SHA2_384,
    LAMPORT_MERKLE_SHA2_512,
    LAMPORT_MERKLE_SHA3_256,
    LAMPORT_MERKLE_SHA3_384,
    LAMPORT_MERKLE_SHA3_512,
    LAMPORT_MERKLE_BLAKE2B_512,
    LAMPORT_MERKLE_BLAKE2S_256,
    LAMPORT_MERKLE_BLAKE3_256,
    LAMPORT_MERKLE_SHAKE128,
    LAMPORT_MERKLE_SHAKE256,
];

/// Merkle tree depth: the key signs `2^depth` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum MerkleDepth {
    /// Depth 1: two signatures.
    D1 = 1,
    /// Depth 2: four signatures.
    D2 = 2,
    /// Depth 3: eight signatures (the default).
    #[default]
    D3 = 3,
}

impl MerkleDepth {
    /// The depth as a number (1, 2 or 3).
    #[must_use]
    pub const fn get(self) -> u8 {
        self as u8
    }

    /// Number of signatures a fresh key of this depth supports.
    #[must_use]
    pub const fn capacity(self) -> u64 {
        1u64 << self.get()
    }
}

impl TryFrom<u8> for MerkleDepth {
    type Error = Error;

    fn try_from(depth: u8) -> Result<Self> {
        match depth {
            1 => Ok(Self::D1),
            2 => Ok(Self::D2),
            3 => Ok(Self::D3),
            _ => Err(Error::UnsupportedParameter {
                parameter: "Merkle tree depth",
                value: u64::from(depth),
            }),
        }
    }
}

impl From<MerkleDepth> for u8 {
    fn from(depth: MerkleDepth) -> Self {
        depth.get()
    }
}

/// Signing state decoded from a Merkle-tree Lamport secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MerkleKeyState {
    /// Tree depth of the key.
    pub depth: MerkleDepth,
    /// Leaf index the next signature will consume.
    pub next_index: u64,
    /// Number of unused leaves (0 once exhausted).
    pub remaining: u64,
}

impl MerkleKeyState {
    /// Total number of leaves (`2^depth`).
    #[must_use]
    pub const fn capacity(&self) -> u64 {
        self.depth.capacity()
    }
}

/// A stateful Merkle-tree signature scheme whose key state can be inspected.
pub trait MerkleStatefulDsa: StatefulDsa {
    /// Depth that [`StatefulDsa::generate`] uses for new keys.
    fn depth(&self) -> MerkleDepth;

    /// Decode and validate a secret key, returning its signing state.
    ///
    /// # Errors
    /// Key-mismatch and decoding errors.
    fn key_state(&self, key: &SecretKey) -> Result<MerkleKeyState>;

    /// Decode and validate a public key, returning its tree depth.
    ///
    /// # Errors
    /// Key-mismatch and decoding errors.
    fn public_depth(&self, key: &PublicKey) -> Result<MerkleDepth>;
}

/// A Merkle-tree Lamport signature scheme over digest `T`.
#[derive(Debug, Clone, Copy)]
pub struct LamportMerkle<T: LamportDigest> {
    id: AlgorithmId,
    depth: MerkleDepth,
    _digest: PhantomData<T>,
}

macro_rules! instances {
    ($($fn_name:ident, $digest:ty, $id:path;)+) => {
        $(
            /// Construct this Merkle-tree Lamport digest variant, generating
            /// keys of the given depth.
            #[must_use]
            pub fn $fn_name(depth: MerkleDepth) -> LamportMerkle<$digest> {
                LamportMerkle { id: $id, depth, _digest: PhantomData }
            }
        )+

        /// Look up a Merkle-tree Lamport variant that generates keys of the
        /// given depth.
        #[must_use]
        pub fn by_id(id: AlgorithmId, depth: MerkleDepth) -> Option<Arc<dyn MerkleStatefulDsa>> {
            match id {
                $($id => Some(Arc::new($fn_name(depth))),)+
                _ => None,
            }
        }
    };
}

instances! {
    lamport_merkle_sha2_256, LamportFixedDigest<Sha256>, LAMPORT_MERKLE_SHA2_256;
    lamport_merkle_sha2_384, LamportFixedDigest<Sha384>, LAMPORT_MERKLE_SHA2_384;
    lamport_merkle_sha2_512, LamportFixedDigest<Sha512>, LAMPORT_MERKLE_SHA2_512;
    lamport_merkle_sha3_256, LamportFixedDigest<Sha3_256>, LAMPORT_MERKLE_SHA3_256;
    lamport_merkle_sha3_384, LamportFixedDigest<Sha3_384>, LAMPORT_MERKLE_SHA3_384;
    lamport_merkle_sha3_512, LamportFixedDigest<Sha3_512>, LAMPORT_MERKLE_SHA3_512;
    lamport_merkle_blake2b_512, LamportFixedDigest<Blake2b512>, LAMPORT_MERKLE_BLAKE2B_512;
    lamport_merkle_blake2s_256, LamportFixedDigest<Blake2s256>, LAMPORT_MERKLE_BLAKE2S_256;
    lamport_merkle_blake3_256, Blake3_256Digest, LAMPORT_MERKLE_BLAKE3_256;
    lamport_merkle_shake_128, LamportExtendableDigest<Shake128>, LAMPORT_MERKLE_SHAKE128;
    lamport_merkle_shake_256, LamportExtendableDigest<Shake256>, LAMPORT_MERKLE_SHAKE256;
}

/// Provider lookup: the variant with the default depth ([`MerkleDepth::D3`]).
pub(crate) fn stateful_by_id(id: AlgorithmId) -> Option<Arc<dyn StatefulDsa>> {
    by_id(id, MerkleDepth::default()).map(|dsa| dsa as Arc<dyn StatefulDsa>)
}

fn invalid(e: LamportError) -> Error {
    Error::InvalidKey(e.to_string())
}

impl<T: LamportDigest> LamportMerkle<T> {
    fn signing_key(&self, key: &SecretKey) -> Result<MtSigningKey<T>> {
        MtSigningKey::<T>::from_bytes(key.bytes_for(self.id)?).map_err(invalid)
    }

    fn verifying_key(&self, key: &PublicKey) -> Result<MtVerifyingKey<T>> {
        MtVerifyingKey::<T>::from_bytes(key.bytes_for(self.id)?).map_err(invalid)
    }

    fn public(&self, sk: &MtSigningKey<T>) -> PublicKey {
        PublicKey::from_bytes(self.id, MtVerifyingKey::from(sk).to_bytes())
    }
}

impl<T: LamportDigest + Send + Sync> StatefulDsa for LamportMerkle<T> {
    fn info(&self) -> DsaInfo {
        let bits = T::digest_size_in_bits();
        let n = bits / 8;
        let depth = usize::from(self.depth.get());
        let leaves = 1usize << depth;
        let one_time_key = 2 * bits * n;
        DsaInfo {
            id: self.id,
            claimed_nist_level: None,
            euf_cma: true,
            suf_cma: false,
            supports_context: false,
            standard: "Merkle (1979) tree of Lamport one-time signatures".into(),
            // Depth byte plus root.
            public_key_len: 1 + n,
            // Fresh key: version, depth and index bytes, the leaf hashes,
            // then every leaf's one-time secret.
            secret_key_len: 3 + leaves * (n + one_time_key),
            // Depth and index bytes, leaf public key, authentication path,
            // Lamport signature.
            signature_len: 2 + one_time_key + depth * n + bits * n,
        }
    }

    fn capacity(&self) -> u64 {
        self.depth.capacity()
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let sk = MtSigningKey::<T>::random(self.depth.get(), rng)
            .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(KeyPair {
            public: self.public(&sk),
            secret: SecretKey::from_bytes(self.id, sk.to_bytes()),
        })
    }

    fn sign(&self, key: SecretKey, message: &[u8]) -> Result<(Vec<u8>, Option<SecretKey>)> {
        let mut sk = self.signing_key(&key)?;
        let sig = sk.sign(message).map_err(|e| match e {
            LamportError::NoUnusedSigningKeys => Error::KeyExhausted(self.id),
            other => Error::Backend(other.to_string()),
        })?;
        // The consumed leaf is gone from `sk`: this is the ONLY valid
        // successor state.
        Ok((
            sig.to_bytes(),
            Some(SecretKey::from_bytes(self.id, sk.to_bytes())),
        ))
    }

    fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
        let vk = self.verifying_key(key)?;
        let sig = MtSignature::<T>::from_bytes(signature).map_err(invalid)?;
        vk.verify(&sig, message)
            .map_err(|_| Error::VerificationFailed)
    }

    fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
        Ok(self.public(&self.signing_key(key)?))
    }
}

impl<T: LamportDigest + Send + Sync> MerkleStatefulDsa for LamportMerkle<T> {
    fn depth(&self) -> MerkleDepth {
        self.depth
    }

    fn key_state(&self, key: &SecretKey) -> Result<MerkleKeyState> {
        let sk = self.signing_key(key)?;
        Ok(MerkleKeyState {
            depth: MerkleDepth::try_from(sk.depth())?,
            next_index: sk.next_index() as u64,
            remaining: sk.remaining_signatures() as u64,
        })
    }

    fn public_depth(&self, key: &PublicKey) -> Result<MerkleDepth> {
        MerkleDepth::try_from(self.verifying_key(key)?.depth())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_conversions() {
        assert_eq!(MerkleDepth::default(), MerkleDepth::D3);
        for (raw, depth, capacity) in [
            (1u8, MerkleDepth::D1, 2u64),
            (2, MerkleDepth::D2, 4),
            (3, MerkleDepth::D3, 8),
        ] {
            assert_eq!(MerkleDepth::try_from(raw).unwrap(), depth);
            assert_eq!(u8::from(depth), raw);
            assert_eq!(depth.capacity(), capacity);
        }
        for raw in [0u8, 4, 255] {
            assert!(matches!(
                MerkleDepth::try_from(raw),
                Err(Error::UnsupportedParameter { value, .. }) if value == u64::from(raw)
            ));
        }
    }

    #[test]
    fn lookup_covers_every_algorithm() {
        for id in ALGORITHMS {
            let dsa = by_id(id, MerkleDepth::D1).unwrap();
            assert_eq!(dsa.info().id, id);
            assert_eq!(dsa.depth(), MerkleDepth::D1);
            assert_eq!(dsa.capacity(), 2);
            assert_eq!(stateful_by_id(id).unwrap().capacity(), 8);
        }
        assert!(by_id(super::super::lamport::LAMPORT_SHA256, MerkleDepth::D1).is_none());
        assert!(stateful_by_id(AlgorithmId::new("NoSuchMerkle")).is_none());
    }
}
