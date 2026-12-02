// SPDX-License-Identifier: MIT OR Apache-2.0
//! Threshold-signature and distributed-key-generation capability traits.
//!
//! Threshold schemes (FROST over Ed25519/P-256/P-384/secp256k1/BLS12-381,
//! BLS threshold) are not DSA-shaped: signing is an interactive protocol
//! between share-holders, and key generation may be dealerless (DKG). This
//! module fixes the *contract* Meliora offers so that any threshold
//! engine can implement it. The built-in provider includes
//! FROST signing and DKG when the `frost` feature is enabled. The signing
//! structure mirrors RFC 9591: a commitment round, then a partial-signature
//! round, then combination.
//!
//! Design constraints encoded here:
//! - All wire types are opaque byte vectors: the engine defines encodings,
//!   Meliora defines the flow. This keeps the trait dyn-safe and lets HSM or
//!   plugin engines hold share material opaquely (same as [`SecretKey`]).
//! - Dealerless DKG is modeled as a round-agnostic participant state machine,
//!   allowing different engines to implement the same driver contract.

use rand_core::CryptoRng;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::key::{PublicKey, SecretKey};

/// Destination of a DKG protocol message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkgDestination {
    /// Deliver to every other participant.
    Broadcast,
    /// Deliver privately to one participant (1-based id). Share material
    /// travels here — the transport MUST be confidential and authenticated.
    Peer(u16),
}

/// One outbound DKG protocol message.
#[derive(Debug, Clone)]
pub struct DkgMessage {
    /// Where to deliver it.
    pub to: DkgDestination,
    /// Opaque engine-defined payload (round framing included).
    pub payload: Vec<u8>,
}

/// The result of advancing a DKG participant by one round.
#[derive(Debug)]
pub enum DkgStatus {
    /// Deliver these messages, feed the participant everyone else's
    /// messages via [`DkgParticipant::receive`], then advance again.
    InProgress(Vec<DkgMessage>),
    /// The protocol finished; call [`DkgParticipant::finish`].
    Complete,
}

/// One participant in an interactive, dealerless DKG.
///
/// The driver loop is round-count agnostic — FROST's two rounds and
/// Gennaro-style protocols with additional complaint rounds both fit:
/// `advance` until [`DkgStatus::Complete`], delivering every emitted message
/// and feeding received ones between advances.
pub trait DkgParticipant: Send {
    /// This participant's 1-based identifier.
    fn id(&self) -> u16;

    /// Ingest a message produced by participant `from`.
    ///
    /// # Errors
    /// Malformed or out-of-order protocol messages.
    fn receive(&mut self, from: u16, payload: &[u8]) -> Result<()>;

    /// Run the next protocol step.
    ///
    /// # Errors
    /// Missing prerequisite messages or protocol violations (the engine
    /// identifies misbehaving participants where it can).
    fn advance(&mut self) -> Result<DkgStatus>;

    /// Consume the completed participant, returning the group public key and
    /// this participant's key share.
    ///
    /// # Errors
    /// Called before the protocol completed.
    fn finish(self: Box<Self>) -> Result<(PublicKey, KeyShare)>;
}

/// Factory for DKG participants — the engine-swap point (frost-dkg today; a
/// Gennaro-style engine implements the same two traits).
pub trait Dkg: Send + Sync {
    /// Identifier of this DKG construction (e.g. `FROST-DKG-P256`).
    fn algorithm(&self) -> AlgorithmId;

    /// Create participant `id` (1-based) for a `threshold`-of-`limit` DKG.
    ///
    /// `rng` seeds the participant's secret where the engine accepts caller
    /// randomness; engines that draw internally document that they ignore it.
    ///
    /// # Errors
    /// Invalid parameters (`threshold == 0`, `threshold > limit`,
    /// `id == 0 || id > limit`).
    fn new_participant(
        &self,
        id: u16,
        threshold: u16,
        limit: u16,
        rng: &mut dyn CryptoRng,
    ) -> Result<Box<dyn DkgParticipant>>;
}

/// A participant's long-lived key share, tagged with its participant id.
#[derive(Debug)]
pub struct KeyShare {
    /// 1-based participant identifier.
    pub participant: u16,
    /// The share material (opaque; may be an HSM/plugin handle).
    pub share: SecretKey,
}

/// One participant's round-1 output: a nonce commitment to broadcast, and a
/// private nonce state to keep for round 2.
#[derive(Debug)]
pub struct SigningCommitment {
    /// 1-based participant identifier.
    pub participant: u16,
    /// Public commitment, broadcast to all signers.
    pub commitment: Vec<u8>,
    /// Private nonce state; MUST be used at most once, then discarded.
    pub nonce: SecretKey,
}

/// One participant's round-2 output.
#[derive(Debug)]
pub struct PartialSignature {
    /// 1-based participant identifier.
    pub participant: u16,
    /// The signature share.
    pub share: Vec<u8>,
}

/// One participant's authenticated public verifying share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingShare {
    /// 1-based participant identifier.
    pub participant: u16,
    /// Scheme-defined serialized verifying share.
    pub share: Vec<u8>,
}

/// Authenticated public information required for threshold signing.
///
/// This package must be distributed with integrity protection. In particular,
/// verifying shares supplied by signers during a signing session must never be
/// substituted for the values recorded here at key-generation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdPublicKeyPackage {
    group_key: PublicKey,
    threshold: u16,
    verifying_shares: Vec<VerifyingShare>,
}

impl ThresholdPublicKeyPackage {
    /// Construct and structurally validate a threshold public-key package.
    ///
    /// Scheme implementations perform the remaining encoding and group-key
    /// consistency checks when the package is used.
    pub fn new(
        group_key: PublicKey,
        threshold: u16,
        mut verifying_shares: Vec<VerifyingShare>,
    ) -> Result<Self> {
        verifying_shares.sort_by_key(|share| share.participant);
        let valid_threshold = threshold != 0 && usize::from(threshold) <= verifying_shares.len();
        let valid_participants = verifying_shares.iter().all(|share| share.participant != 0)
            && verifying_shares
                .windows(2)
                .all(|pair| pair[0].participant != pair[1].participant);
        if !valid_threshold || !valid_participants {
            return Err(crate::Error::InvalidKey(
                "invalid threshold public-key package".into(),
            ));
        }
        Ok(Self {
            group_key,
            threshold,
            verifying_shares,
        })
    }

    /// Joint public key for the threshold group.
    #[must_use]
    pub fn group_key(&self) -> &PublicKey {
        &self.group_key
    }

    /// Minimum number of signers required to produce a signature.
    #[must_use]
    pub const fn threshold(&self) -> u16 {
        self.threshold
    }

    /// Authenticated participant verifying shares.
    #[must_use]
    pub fn verifying_shares(&self) -> &[VerifyingShare] {
        &self.verifying_shares
    }
}

/// A `t`-of-`n` threshold signature scheme whose combined output verifies
/// under a plain [`crate::Dsa`] of the underlying algorithm.
pub trait ThresholdDsa: Send + Sync {
    /// Metadata for the *underlying* signature algorithm (what the combined
    /// signature verifies as).
    fn info(&self) -> DsaInfo;

    /// Split a fresh key into `n` shares with reconstruction threshold `t`
    /// (trusted-dealer generation). Returns an authenticated public package
    /// containing the group key, threshold, and participant verifying shares.
    ///
    /// # Errors
    /// Invalid parameters (`t == 0`, `t > n`) or scheme failures.
    fn deal(
        &self,
        threshold: u16,
        shares: u16,
        rng: &mut dyn CryptoRng,
    ) -> Result<(ThresholdPublicKeyPackage, Vec<KeyShare>)>;

    /// Derive the public verifying share corresponding to a secret key share.
    ///
    /// DKG participants use this to contribute their verifying share to an
    /// authenticated [`ThresholdPublicKeyPackage`].
    fn verifying_share(&self, share: &KeyShare) -> Result<VerifyingShare>;

    /// Round 1: produce a nonce commitment for one participant.
    ///
    /// # Errors
    /// Share decoding failures.
    fn commit(&self, share: &KeyShare, rng: &mut dyn CryptoRng) -> Result<SigningCommitment>;

    /// Round 2: produce a partial signature over `message` given the group
    /// public key and every participant's broadcast commitment. Consumes the
    /// private nonce.
    ///
    /// # Errors
    /// Unknown participants, nonce reuse, share decoding failures.
    fn partial_sign(
        &self,
        share: &KeyShare,
        public_package: &ThresholdPublicKeyPackage,
        nonce: SecretKey,
        commitments: &[(u16, Vec<u8>)],
        message: &[u8],
    ) -> Result<PartialSignature>;

    /// Combine at least `threshold` partial signatures into the scheme's
    /// standard signature.
    ///
    /// # Errors
    /// Too few shares, invalid partials (identifying the misbehaving
    /// participant where the engine supports it).
    fn combine(
        &self,
        public_package: &ThresholdPublicKeyPackage,
        commitments: &[(u16, Vec<u8>)],
        partials: &[PartialSignature],
        message: &[u8],
    ) -> Result<Vec<u8>>;

    /// Verify a combined signature under the group public key.
    ///
    /// # Errors
    /// [`crate::Error::VerificationFailed`] and encoding errors.
    fn verify(&self, group_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()>;
}

/// A non-interactive, one-time threshold signature scheme (threshold
/// Lamport).
///
/// Unlike [`ThresholdDsa`] there is no commitment round — each holder signs
/// directly and any `threshold` partials combine. Inheriting the underlying
/// scheme's one-time nature, `partial_sign` consumes the share **by value**:
/// a share signs exactly once, and signing two different messages with
/// shares from one dealing forfeits unforgeability. The combined signature
/// verifies as an ordinary signature of the underlying scheme.
pub trait OneShotThresholdDsa: Send + Sync {
    /// Metadata for the underlying signature algorithm.
    fn info(&self) -> DsaInfo;

    /// Split a fresh one-time key into `shares` shares with reconstruction
    /// threshold `threshold`. Returns the verifying key and the shares.
    ///
    /// # Errors
    /// Invalid parameters or scheme failures.
    fn deal(
        &self,
        threshold: u16,
        shares: u16,
        rng: &mut dyn CryptoRng,
    ) -> Result<(PublicKey, Vec<KeyShare>)>;

    /// Split an existing (unused) one-time key into `shares` shares with
    /// reconstruction threshold `threshold` — dealing by the current key
    /// holder rather than generating fresh material.
    ///
    /// # Errors
    /// Invalid parameters, used keys, or scheme failures.
    fn split(
        &self,
        secret: &SecretKey,
        threshold: u16,
        shares: u16,
        rng: &mut dyn CryptoRng,
    ) -> Result<Vec<KeyShare>>;

    /// Produce a partial signature over `message`, consuming the share.
    ///
    /// # Errors
    /// Already-used shares, share decoding failures.
    fn partial_sign(&self, share: KeyShare, message: &[u8]) -> Result<PartialSignature>;

    /// Combine at least `threshold` partials into the scheme's standard
    /// signature. All partials MUST be over the same message.
    ///
    /// # Errors
    /// Too few or inconsistent partials.
    fn combine(&self, partials: &[PartialSignature]) -> Result<Vec<u8>>;

    /// Verify a combined signature under the dealt verifying key.
    ///
    /// # Errors
    /// [`crate::Error::VerificationFailed`] and encoding errors.
    fn verify(&self, group_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()>;
}
