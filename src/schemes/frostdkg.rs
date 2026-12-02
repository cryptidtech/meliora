// SPDX-License-Identifier: MIT OR Apache-2.0
//! FROST DKG engine via the `frost-dkg` crate — the first implementation of
//! the [`crate::threshold::Dkg`] abstraction.
//!
//! The abstraction is engine-agnostic (a Gennaro-style DKG fits the same
//! advance/receive loop); this module binds it to frost-dkg's two-round
//! protocol over P-256, P-384, and secp256k1. Broadcasts are expanded to
//! per-recipient messages by the engine, so every emitted [`DkgMessage`]
//! targets a single peer.
//!
//! Note: frost-dkg draws participant secrets from the operating-system RNG
//! internally; the `rng` parameter of [`Dkg::new_participant`] is ignored by
//! this engine.

use std::num::NonZeroUsize;
use std::sync::Arc;

use frost_dkg::elliptic_curve::PrimeField;
use frost_dkg::vsss_rs::IdentifierPrimeField;
use frost_dkg::{AdvanceResult, Parameters, SecretParticipant};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::AlgorithmId;
use crate::error::Error;
use crate::key::{PublicKey, SecretKey};
use crate::threshold::{Dkg, DkgDestination, DkgMessage, DkgParticipant, DkgStatus, KeyShare};

/// Identifier for FROST DKG over P-256.
pub const FROST_DKG_P256: AlgorithmId = AlgorithmId::new("FROST-DKG-P256");
/// Identifier for FROST DKG over P-384.
pub const FROST_DKG_P384: AlgorithmId = AlgorithmId::new("FROST-DKG-P384");
/// Identifier for FROST DKG over secp256k1.
pub const FROST_DKG_SECP256K1: AlgorithmId = AlgorithmId::new("FROST-DKG-secp256k1");

/// All FROST DKG instantiations provided by this module.
pub const ALGORITHMS: [AlgorithmId; 3] = [FROST_DKG_P256, FROST_DKG_P384, FROST_DKG_SECP256K1];

macro_rules! define_frost_dkg {
    ($(#[$doc:meta])* $engine:ident, $participant:ident, $group:ty, $id:expr) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $engine;

        struct $participant {
            id: u16,
            inner: SecretParticipant<$group>,
        }

        impl Dkg for $engine {
            fn algorithm(&self) -> AlgorithmId {
                $id
            }

            fn new_participant(
                &self,
                id: u16,
                threshold: u16,
                limit: u16,
                _rng: &mut dyn CryptoRng,
            ) -> Result<Box<dyn DkgParticipant>> {
                if threshold == 0 || threshold > limit || id == 0 || id > limit {
                    return Err(Error::Backend(format!(
                        "invalid DKG parameters: id {id}, {threshold}-of-{limit}"
                    )));
                }
                let t = NonZeroUsize::new(threshold as usize)
                    .ok_or_else(|| Error::Backend("zero threshold".into()))?;
                let n = NonZeroUsize::new(limit as usize)
                    .ok_or_else(|| Error::Backend("zero limit".into()))?;
                let params =
                    Parameters::new(t, n).map_err(|e| Error::Backend(e.to_string()))?;
                let scalar_id = IdentifierPrimeField(
                    <$group as frost_dkg::elliptic_curve::Group>::Scalar::from(u64::from(id)),
                );
                let inner = SecretParticipant::<$group>::new_secret(scalar_id, &params)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                Ok(Box::new($participant { id, inner }))
            }
        }

        impl DkgParticipant for $participant {
            fn id(&self) -> u16 {
                self.id
            }

            fn receive(&mut self, _from: u16, payload: &[u8]) -> Result<()> {
                self.inner
                    .receive(payload)
                    .map_err(|e| Error::Backend(e.to_string()))
            }

            fn advance(&mut self) -> Result<DkgStatus> {
                match self
                    .inner
                    .advance()
                    .map_err(|e| Error::Backend(e.to_string()))?
                {
                    AdvanceResult::Complete => Ok(DkgStatus::Complete),
                    AdvanceResult::Messages(out) => {
                        let messages = out
                            .into_per_recipient()
                            .into_iter()
                            .filter(|m| m.dst_ordinal as u16 + 1 != self.id)
                            .map(|m| DkgMessage {
                                to: DkgDestination::Peer(m.dst_ordinal as u16 + 1),
                                payload: m.data.as_bytes().to_vec(),
                            })
                            .collect();
                        Ok(DkgStatus::InProgress(messages))
                    }
                }
            }

            fn finish(self: Box<Self>) -> Result<(PublicKey, KeyShare)> {
                if !self.inner.completed() {
                    return Err(Error::Backend("DKG protocol not complete".into()));
                }
                let group_pk = self
                    .inner
                    .public_key()
                    .ok_or_else(|| Error::Backend("missing group public key".into()))?;
                let share = self
                    .inner
                    .secret_share()
                    .ok_or_else(|| Error::Backend("missing secret share".into()))?;
                let repr =
                    <$group as frost_dkg::elliptic_curve::group::GroupEncoding>::to_bytes(
                        &group_pk,
                    );
                let pk_bytes: Vec<u8> = AsRef::<[u8]>::as_ref(&repr).to_vec();
                let share_repr = Zeroizing::new(share.value.0.to_repr());
                let share_bytes: Vec<u8> = AsRef::<[u8]>::as_ref(&*share_repr).to_vec();
                Ok((
                    PublicKey::from_bytes($id, pk_bytes),
                    KeyShare {
                        participant: self.id,
                        share: SecretKey::from_bytes($id, share_bytes),
                    },
                ))
            }
        }
    };
}

define_frost_dkg!(
    /// FROST DKG over P-256.
    FrostDkgP256, FrostDkgP256Participant, p256::ProjectivePoint, FROST_DKG_P256
);
define_frost_dkg!(
    /// FROST DKG over P-384.
    FrostDkgP384, FrostDkgP384Participant, p384::ProjectivePoint, FROST_DKG_P384
);
define_frost_dkg!(
    /// FROST DKG over secp256k1.
    FrostDkgSecp256k1, FrostDkgSecp256k1Participant, k256::ProjectivePoint, FROST_DKG_SECP256K1
);

/// Look up a FROST DKG instantiation by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Dkg>> {
    match id {
        FROST_DKG_P256 => Some(Arc::new(FrostDkgP256)),
        FROST_DKG_P384 => Some(Arc::new(FrostDkgP384)),
        FROST_DKG_SECP256K1 => Some(Arc::new(FrostDkgSecp256k1)),
        _ => None,
    }
}
