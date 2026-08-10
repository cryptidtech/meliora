// SPDX-License-Identifier: Apache-2.0
//! FROST threshold signing (RFC 9591) via ZcashFoundation `frost-core` 3 —
//! the first implementation of [`crate::threshold::ThresholdDsa`].
//!
//! Shares are the raw 32-byte scalars produced by the frost-dkg engine (or
//! by trusted-dealer [`ThresholdDsa::deal`]) — the two engines interoperate
//! on the same [`crate::threshold::KeyShare`] format. Wire types are the ZF
//! serializations: commitments are `SigningCommitments`, partial payloads
//! are `SignatureShare || VerifyingShare`, combined output is the standard
//! FROST Schnorr signature verifiable with [`ThresholdDsa::verify`].

use std::collections::BTreeMap;
use std::sync::Arc;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::error::Error;
use crate::key::{PublicKey, SecretKey};
use crate::rng06::RngBridge;
use crate::threshold::{KeyShare, PartialSignature, SigningCommitment, ThresholdDsa};

/// Identifier for FROST(P-256, SHA-256) threshold signatures.
pub const FROST_P256: AlgorithmId = AlgorithmId::new("FROST-P256-SHA256");
/// Identifier for FROST(secp256k1, SHA-256) threshold signatures.
pub const FROST_SECP256K1: AlgorithmId = AlgorithmId::new("FROST-secp256k1-SHA256");

/// All FROST signing instantiations provided by this module.
pub const ALGORITHMS: [AlgorithmId; 2] = [FROST_P256, FROST_SECP256K1];

macro_rules! define_frost_sign {
    ($(#[$doc:meta])* $engine:ident, $fr:ident, $curve:ident, $id:expr) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $engine;

        impl $engine {
            fn identifier(participant: u16) -> Result<$fr::Identifier> {
                $fr::Identifier::try_from(participant)
                    .map_err(|e| Error::Backend(e.to_string()))
            }

            /// Rebuild the ZF signing share and derived verifying share from
            /// a raw 32-byte scalar (the cross-engine share format).
            fn share_parts(
                share: &KeyShare,
            ) -> Result<($fr::keys::SigningShare, $fr::keys::VerifyingShare)> {
                let bytes = share.share.bytes_for($id)?;
                let signing = $fr::keys::SigningShare::deserialize(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidLength {
                    field: "key share",
                    expected: 32,
                    actual: bytes.len(),
                })?;
                let scalar = Option::<$curve::Scalar>::from(
                    <$curve::Scalar as $curve::elliptic_curve::PrimeField>::from_repr(arr.into()),
                )
                .ok_or_else(|| Error::InvalidKey("share is not a valid scalar".into()))?;
                let point = $curve::ProjectivePoint::GENERATOR * scalar;
                use $curve::elliptic_curve::sec1::ToSec1Point;
                let vs_bytes = point.to_affine().to_sec1_point(true);
                let verifying = $fr::keys::VerifyingShare::deserialize(vs_bytes.as_bytes())
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                Ok((signing, verifying))
            }

            fn signing_package(
                commitments: &[(u16, Vec<u8>)],
                message: &[u8],
            ) -> Result<$fr::SigningPackage> {
                let mut map = BTreeMap::new();
                for (participant, payload) in commitments {
                    let c = $fr::round1::SigningCommitments::deserialize(payload)
                        .map_err(|e| Error::Backend(e.to_string()))?;
                    map.insert(Self::identifier(*participant)?, c);
                }
                Ok($fr::SigningPackage::new(map, message))
            }
        }

        impl ThresholdDsa for $engine {
            fn info(&self) -> DsaInfo {
                DsaInfo {
                    id: $id,
                    claimed_nist_level: None,
                    euf_cma: true,
                    suf_cma: true,
                    supports_context: false,
                    standard: "RFC 9591 (FROST)".into(),
                    public_key_len: 33,
                    secret_key_len: 32,
                    signature_len: 65,
                }
            }

            fn deal(
                &self,
                threshold: u16,
                shares: u16,
                rng: &mut dyn CryptoRng,
            ) -> Result<(PublicKey, Vec<KeyShare>)> {
                let mut bridge = RngBridge(rng);
                let (secret_shares, pubkey_package) = $fr::keys::generate_with_dealer(
                    shares,
                    threshold,
                    $fr::keys::IdentifierList::Default,
                    &mut bridge,
                )
                .map_err(|e| Error::Backend(e.to_string()))?;
                let group = PublicKey::from_bytes(
                    $id,
                    pubkey_package
                        .verifying_key()
                        .serialize()
                        .map_err(|e| Error::Backend(e.to_string()))?,
                );
                let mut out = Vec::with_capacity(secret_shares.len());
                for (participant, (_, secret_share)) in (1u16..).zip(secret_shares.iter()) {
                    let raw = Zeroizing::new(secret_share.signing_share().serialize());
                    out.push(KeyShare {
                        participant,
                        share: SecretKey::from_bytes($id, raw.to_vec()),
                    });
                }
                Ok((group, out))
            }

            fn commit(
                &self,
                share: &KeyShare,
                rng: &mut dyn CryptoRng,
            ) -> Result<SigningCommitment> {
                let (signing, _) = Self::share_parts(share)?;
                let mut bridge = RngBridge(rng);
                let (nonces, commitments) = $fr::round1::commit(&signing, &mut bridge);
                let nonce_bytes = Zeroizing::new(
                    nonces
                        .serialize()
                        .map_err(|e| Error::Backend(e.to_string()))?,
                );
                Ok(SigningCommitment {
                    participant: share.participant,
                    commitment: commitments
                        .serialize()
                        .map_err(|e| Error::Backend(e.to_string()))?,
                    nonce: SecretKey::from_bytes($id, nonce_bytes.to_vec()),
                })
            }

            fn partial_sign(
                &self,
                share: &KeyShare,
                group_key: &PublicKey,
                nonce: SecretKey,
                commitments: &[(u16, Vec<u8>)],
                message: &[u8],
            ) -> Result<PartialSignature> {
                let (signing, verifying) = Self::share_parts(share)?;
                let nonce_bytes = nonce.bytes_for($id)?;
                let nonces = $fr::round1::SigningNonces::deserialize(nonce_bytes)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                let package = Self::signing_package(commitments, message)?;
                let verifying_key = $fr::VerifyingKey::deserialize(group_key.bytes_for($id)?)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let key_package = $fr::keys::KeyPackage::new(
                    Self::identifier(share.participant)?,
                    signing,
                    verifying.clone(),
                    verifying_key,
                    commitments.len() as u16,
                );
                let sig_share = $fr::round2::sign(&package, &nonces, &key_package)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                let mut payload = sig_share.serialize();
                payload.extend_from_slice(
                    &verifying
                        .serialize()
                        .map_err(|e| Error::Backend(e.to_string()))?,
                );
                Ok(PartialSignature {
                    participant: share.participant,
                    share: payload,
                })
            }

            fn combine(
                &self,
                group_key: &PublicKey,
                commitments: &[(u16, Vec<u8>)],
                partials: &[PartialSignature],
                message: &[u8],
            ) -> Result<Vec<u8>> {
                let package = Self::signing_package(commitments, message)?;
                let verifying_key = $fr::VerifyingKey::deserialize(group_key.bytes_for($id)?)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let mut sig_shares = BTreeMap::new();
                let mut verifying_shares = BTreeMap::new();
                for partial in partials {
                    let (sig_bytes, vs_bytes) = partial.share.split_at(32);
                    let ident = Self::identifier(partial.participant)?;
                    sig_shares.insert(
                        ident,
                        $fr::round2::SignatureShare::deserialize(sig_bytes)
                            .map_err(|e| Error::Backend(e.to_string()))?,
                    );
                    verifying_shares.insert(
                        ident,
                        $fr::keys::VerifyingShare::deserialize(vs_bytes)
                            .map_err(|e| Error::Backend(e.to_string()))?,
                    );
                }
                let pubkey_package = $fr::keys::PublicKeyPackage::new(
                    verifying_shares,
                    verifying_key,
                    Some(partials.len() as u16),
                );
                let signature = $fr::aggregate(&package, &sig_shares, &pubkey_package)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                signature
                    .serialize()
                    .map_err(|e| Error::Backend(e.to_string()))
            }

            fn verify(&self, group_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let verifying_key = $fr::VerifyingKey::deserialize(group_key.bytes_for($id)?)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig = $fr::Signature::deserialize(signature)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                verifying_key
                    .verify(message, &sig)
                    .map_err(|_| Error::VerificationFailed)
            }
        }
    };
}

define_frost_sign!(
    /// FROST(P-256, SHA-256).
    FrostP256, frost_p256, p256, FROST_P256
);
define_frost_sign!(
    /// FROST(secp256k1, SHA-256).
    FrostSecp256k1, frost_secp256k1, k256, FROST_SECP256K1
);

/// Look up a FROST signing instantiation by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn ThresholdDsa>> {
    match id {
        FROST_P256 => Some(Arc::new(FrostP256)),
        FROST_SECP256K1 => Some(Arc::new(FrostSecp256k1)),
        _ => None,
    }
}
