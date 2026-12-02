// SPDX-License-Identifier: MIT OR Apache-2.0
//! FROST threshold signing (RFC 9591) via ZcashFoundation `frost-core` 3 —
//! the first implementation of [`crate::threshold::ThresholdDsa`].
//!
//! Shares are the raw 32-byte scalars produced by the frost-dkg engine (or
//! by trusted-dealer [`ThresholdDsa::deal`]) — the two engines interoperate
//! on the same [`crate::threshold::KeyShare`] format. Wire types are the ZF
//! serializations: commitments are `SigningCommitments`, partial payloads
//! are `SignatureShare`, and the authenticated public package carries each
//! participant's `VerifyingShare`. Combined output is the standard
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
use crate::threshold::{
    KeyShare, PartialSignature, SigningCommitment, ThresholdDsa, ThresholdPublicKeyPackage,
    VerifyingShare,
};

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
                    if map.insert(Self::identifier(*participant)?, c).is_some() {
                        return Err(Error::InvalidKey(
                            "duplicate participant commitment".into(),
                        ));
                    }
                }
                Ok($fr::SigningPackage::new(map, message))
            }

            fn public_package(
                package: &ThresholdPublicKeyPackage,
            ) -> Result<$fr::keys::PublicKeyPackage> {
                let verifying_key = $fr::VerifyingKey::deserialize(
                    package.group_key().bytes_for($id)?,
                )
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let mut verifying_shares = BTreeMap::new();
                for share in package.verifying_shares() {
                    let verifying = $fr::keys::VerifyingShare::deserialize(&share.share)
                        .map_err(|e| Error::InvalidKey(e.to_string()))?;
                    if verifying_shares
                        .insert(Self::identifier(share.participant)?, verifying)
                        .is_some()
                    {
                        return Err(Error::InvalidKey(
                            "duplicate participant verifying share".into(),
                        ));
                    }
                }
                Ok($fr::keys::PublicKeyPackage::new(
                    verifying_shares,
                    verifying_key,
                    Some(package.threshold()),
                ))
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
            ) -> Result<(ThresholdPublicKeyPackage, Vec<KeyShare>)> {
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
                let verifying_shares = pubkey_package
                    .verifying_shares()
                    .values()
                    .enumerate()
                    .map(|(index, share)| {
                        Ok(VerifyingShare {
                            participant: u16::try_from(index + 1).map_err(|_| {
                                Error::InvalidKey("too many FROST participants".into())
                            })?,
                            share: share
                                .serialize()
                                .map_err(|e| Error::Backend(e.to_string()))?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let public_package =
                    ThresholdPublicKeyPackage::new(group, threshold, verifying_shares)?;
                let mut out = Vec::with_capacity(secret_shares.len());
                for (participant, (_, secret_share)) in (1u16..).zip(secret_shares.iter()) {
                    let raw = Zeroizing::new(secret_share.signing_share().serialize());
                    out.push(KeyShare {
                        participant,
                        share: SecretKey::from_bytes($id, raw.to_vec()),
                    });
                }
                Ok((public_package, out))
            }

            fn verifying_share(&self, share: &KeyShare) -> Result<VerifyingShare> {
                let (_, verifying) = Self::share_parts(share)?;
                Ok(VerifyingShare {
                    participant: share.participant,
                    share: verifying
                        .serialize()
                        .map_err(|e| Error::Backend(e.to_string()))?,
                })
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
                public_package: &ThresholdPublicKeyPackage,
                nonce: SecretKey,
                commitments: &[(u16, Vec<u8>)],
                message: &[u8],
            ) -> Result<PartialSignature> {
                let (signing, derived_verifying) = Self::share_parts(share)?;
                let nonce_bytes = nonce.bytes_for($id)?;
                let nonces = $fr::round1::SigningNonces::deserialize(nonce_bytes)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                let package_public = Self::public_package(public_package)?;
                if commitments.len() < usize::from(public_package.threshold()) {
                    return Err(Error::InvalidKey("too few signing commitments".into()));
                }
                for (participant, _) in commitments {
                    if !package_public
                        .verifying_shares()
                        .contains_key(&Self::identifier(*participant)?)
                    {
                        return Err(Error::InvalidKey(
                            "commitment participant missing from public package".into(),
                        ));
                    }
                }
                let package = Self::signing_package(commitments, message)?;
                let ident = Self::identifier(share.participant)?;
                if !package.signing_commitments().contains_key(&ident) {
                    return Err(Error::InvalidKey(
                        "signer's commitment is missing from signing package".into(),
                    ));
                }
                let verifying = package_public
                    .verifying_shares()
                    .get(&ident)
                    .ok_or_else(|| Error::InvalidKey("participant missing from public package".into()))?
                    .clone();
                if verifying != derived_verifying {
                    return Err(Error::InvalidKey(
                        "secret share does not match authenticated verifying share".into(),
                    ));
                }
                let key_package = $fr::keys::KeyPackage::new(
                    ident,
                    signing,
                    verifying,
                    *package_public.verifying_key(),
                    public_package.threshold(),
                );
                let sig_share = $fr::round2::sign(&package, &nonces, &key_package)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok(PartialSignature {
                    participant: share.participant,
                    share: sig_share.serialize(),
                })
            }

            fn combine(
                &self,
                public_package: &ThresholdPublicKeyPackage,
                commitments: &[(u16, Vec<u8>)],
                partials: &[PartialSignature],
                message: &[u8],
            ) -> Result<Vec<u8>> {
                let package = Self::signing_package(commitments, message)?;
                if partials.len() < usize::from(public_package.threshold()) {
                    return Err(Error::InvalidKey("too few partial signatures".into()));
                }
                let pubkey_package = Self::public_package(public_package)?;
                let mut sig_shares = BTreeMap::new();
                for partial in partials {
                    if partial.share.len() != 32 {
                        return Err(Error::InvalidLength {
                            field: "FROST partial signature",
                            expected: 32,
                            actual: partial.share.len(),
                        });
                    }
                    let ident = Self::identifier(partial.participant)?;
                    let signature = $fr::round2::SignatureShare::deserialize(&partial.share)
                        .map_err(|e| Error::Backend(e.to_string()))?;
                    if sig_shares.insert(ident, signature).is_some() {
                        return Err(Error::InvalidKey(
                            "duplicate participant partial signature".into(),
                        ));
                    }
                }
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
