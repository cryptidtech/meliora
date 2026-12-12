// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime algorithm discovery and construction.

use std::sync::Arc;

use crate::alg::AlgorithmId;
use crate::dsa::Dsa;
use crate::kem::Kem;

/// A source of algorithm implementations.
///
/// This is the swap point: an application resolves algorithms through a
/// `Provider` chosen from configuration, and an alternative implementation
/// (FIPS-validated build, HSM bridge, plugin process) replaces the default by
/// implementing this trait.
pub trait Provider: Send + Sync {
    /// Human-readable provider name (for logs and configuration).
    fn name(&self) -> &'static str;

    /// KEM algorithms this provider can construct.
    fn kem_algorithms(&self) -> Vec<AlgorithmId>;

    /// Signature algorithms this provider can construct.
    fn dsa_algorithms(&self) -> Vec<AlgorithmId>;

    /// Construct the KEM identified by `id`, if supported.
    fn kem(&self, id: AlgorithmId) -> Option<Arc<dyn Kem>>;

    /// Construct the DSA identified by `id`, if supported.
    fn dsa(&self, id: AlgorithmId) -> Option<Arc<dyn Dsa>>;

    /// Construct the DSA identified by `id` bound to `context`.
    ///
    /// Only schemes whose specification defines context strings (those with
    /// [`crate::DsaInfo::supports_context`] set) return `Some`; the inner
    /// `Result` reports context validation failures (over 255 bytes).
    ///
    /// # Errors
    /// Inner [`crate::Error::InvalidLength`] for an oversized context.
    fn context_dsa(&self, id: AlgorithmId, context: &[u8]) -> Option<crate::Result<Arc<dyn Dsa>>> {
        let _ = (id, context);
        None
    }

    /// Stateful (one-time / few-time) signature algorithms this provider can
    /// construct.
    fn stateful_dsa_algorithms(&self) -> Vec<AlgorithmId> {
        Vec::new()
    }

    /// Construct the stateful DSA identified by `id`, if supported.
    fn stateful_dsa(&self, id: AlgorithmId) -> Option<Arc<dyn crate::StatefulDsa>> {
        let _ = id;
        None
    }

    /// KEM algorithms this provider offers that satisfy `policy`.
    fn kem_algorithms_permitted(&self, policy: &crate::Policy) -> Vec<AlgorithmId> {
        self.kem_algorithms()
            .into_iter()
            .filter(|id| self.kem(*id).is_some_and(|k| policy.permits_kem(&k.info())))
            .collect()
    }

    /// Signature algorithms this provider offers that satisfy `policy`.
    fn dsa_algorithms_permitted(&self, policy: &crate::Policy) -> Vec<AlgorithmId> {
        self.dsa_algorithms()
            .into_iter()
            .filter(|id| self.dsa(*id).is_some_and(|d| policy.permits_dsa(&d.info())))
            .collect()
    }

    /// Construct a KEM only when it is supported and satisfies `policy`.
    ///
    /// Unlike [`Provider::kem`], this is the policy-enforcing resolution path
    /// applications should use for configured or peer-selected algorithms.
    fn kem_permitted(
        &self,
        id: AlgorithmId,
        policy: &crate::Policy,
    ) -> crate::Result<Arc<dyn Kem>> {
        let kem = self.kem(id).ok_or(crate::Error::UnsupportedAlgorithm(id))?;
        if policy.permits_kem(&kem.info()) {
            Ok(kem)
        } else {
            Err(crate::Error::PolicyRejected(id))
        }
    }

    /// Construct a signature scheme only when it is supported and satisfies
    /// `policy`.
    ///
    /// Unlike [`Provider::dsa`], this is the policy-enforcing resolution path
    /// applications should use for configured or peer-selected algorithms.
    fn dsa_permitted(
        &self,
        id: AlgorithmId,
        policy: &crate::Policy,
    ) -> crate::Result<Arc<dyn Dsa>> {
        let dsa = self.dsa(id).ok_or(crate::Error::UnsupportedAlgorithm(id))?;
        if policy.permits_dsa(&dsa.info()) {
            Ok(dsa)
        } else {
            Err(crate::Error::PolicyRejected(id))
        }
    }

    /// Construct the pre-hash signing mode of `id`, if the scheme has one.
    fn dsa_prehash(&self, id: AlgorithmId) -> Option<Arc<dyn crate::DsaPrehash>> {
        let _ = id;
        None
    }

    /// NIKE (classical Diffie-Hellman) algorithms this provider can
    /// construct (empty by default).
    fn nike_algorithms(&self) -> Vec<AlgorithmId> {
        Vec::new()
    }

    /// Construct the NIKE identified by `id`, if supported.
    fn nike(&self, id: AlgorithmId) -> Option<Arc<dyn crate::nike::Nike>> {
        let _ = id;
        None
    }

    /// DKG constructions this provider can run.
    fn dkg_algorithms(&self) -> Vec<AlgorithmId> {
        Vec::new()
    }

    /// Construct the DKG identified by `id`, if supported.
    fn dkg(&self, id: AlgorithmId) -> Option<Arc<dyn crate::threshold::Dkg>> {
        let _ = id;
        None
    }

    /// Threshold signature schemes this provider can construct.
    fn threshold_dsa_algorithms(&self) -> Vec<AlgorithmId> {
        Vec::new()
    }

    /// Construct the threshold DSA identified by `id`, if supported.
    fn threshold_dsa(&self, id: AlgorithmId) -> Option<Arc<dyn crate::threshold::ThresholdDsa>> {
        let _ = id;
        None
    }

    /// Construct the one-shot (non-interactive, one-time) threshold DSA
    /// identified by `id`, if supported.
    fn one_shot_threshold_dsa(
        &self,
        id: AlgorithmId,
    ) -> Option<Arc<dyn crate::threshold::OneShotThresholdDsa>> {
        let _ = id;
        None
    }
}

/// The built-in software provider.
///
/// Exposes exactly the schemes enabled by this build's cargo features; with
/// no scheme features enabled it exposes nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareProvider;

impl SoftwareProvider {
    /// Create the software provider.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Provider for SoftwareProvider {
    fn name(&self) -> &'static str {
        "meliora-software"
    }

    fn kem_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "x25519")]
        ids.extend([crate::schemes::x25519::DHKEM_X25519_HKDF_SHA256]);
        #[cfg(feature = "frodo-kem")]
        ids.extend(crate::schemes::frodokem::ALGORITHMS);
        #[cfg(feature = "ml-kem")]
        ids.extend(crate::schemes::mlkem::ALGORITHMS);
        #[cfg(feature = "sntrup-kem")]
        ids.extend(crate::schemes::sntrup::ALGORITHMS);
        #[cfg(feature = "hqc-kem")]
        ids.extend(crate::schemes::hqc::ALGORITHMS);
        #[cfg(feature = "rsa-kem-hazmat")]
        ids.extend(crate::schemes::rsa::KEM_ALGORITHMS);
        #[cfg(feature = "p256")]
        ids.extend([crate::schemes::p256kem::DHKEM_P256_HKDF_SHA256]);
        #[cfg(feature = "p384")]
        ids.extend([crate::schemes::p384kem::DHKEM_P384_HKDF_SHA384]);
        #[cfg(feature = "hybrid")]
        ids.extend([crate::schemes::hybrid::HYBRID_X25519_ML_KEM_768]);
        #[cfg(feature = "hybrid")]
        ids.extend([crate::schemes::xwing::X_WING]);
        #[cfg(all(feature = "hybrid", feature = "p256"))]
        ids.extend([crate::schemes::hybrid::HYBRID_P256_ML_KEM_768]);
        #[cfg(all(feature = "hybrid", feature = "p384"))]
        ids.extend([crate::schemes::hybrid::HYBRID_P384_ML_KEM_1024]);
        #[cfg(feature = "hybrid")]
        ids.extend(crate::schemes::hybrid::table_ids());
        ids
    }

    fn dsa_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "ed25519")]
        ids.extend([crate::schemes::ed25519::ED25519]);
        #[cfg(feature = "mayo")]
        ids.extend(crate::schemes::mayo::ALGORITHMS);
        #[cfg(feature = "ml-dsa")]
        ids.extend(crate::schemes::mldsa::ALGORITHMS);
        #[cfg(any(feature = "p256", feature = "p384", feature = "k256", feature = "p521"))]
        ids.extend(crate::schemes::ecdsa::algorithms());
        #[cfg(feature = "slh-dsa")]
        ids.extend(crate::schemes::slhdsa::ALGORITHMS);
        #[cfg(feature = "ed448")]
        ids.extend([crate::schemes::ed448::ED448]);
        #[cfg(feature = "rsa")]
        ids.extend(crate::schemes::rsa::DSA_ALGORITHMS);
        #[cfg(feature = "bls")]
        ids.extend(crate::schemes::bls::ALGORITHMS);
        #[cfg(feature = "fn-dsa")]
        ids.extend(crate::schemes::fndsa::ALGORITHMS);
        ids
    }

    fn kem(&self, id: AlgorithmId) -> Option<Arc<dyn Kem>> {
        #[cfg(feature = "x25519")]
        if id == crate::schemes::x25519::DHKEM_X25519_HKDF_SHA256 {
            return Some(Arc::new(crate::schemes::x25519::DhKemX25519));
        }
        #[cfg(feature = "frodo-kem")]
        if let Some(kem) = crate::schemes::frodokem::by_id(id) {
            return Some(kem);
        }
        #[cfg(feature = "ml-kem")]
        if let Some(kem) = crate::schemes::mlkem::by_id(id) {
            return Some(kem);
        }
        #[cfg(feature = "sntrup-kem")]
        if let Some(kem) = crate::schemes::sntrup::by_id(id) {
            return Some(kem);
        }
        #[cfg(feature = "hqc-kem")]
        if let Some(kem) = crate::schemes::hqc::by_id(id) {
            return Some(kem);
        }
        #[cfg(feature = "rsa-kem-hazmat")]
        if let Some(kem) = crate::schemes::rsa::kem_by_id(id) {
            return Some(kem);
        }
        #[cfg(feature = "p256")]
        if id == crate::schemes::p256kem::DHKEM_P256_HKDF_SHA256 {
            return Some(Arc::new(crate::schemes::p256kem::DhKemP256));
        }
        #[cfg(feature = "p384")]
        if id == crate::schemes::p384kem::DHKEM_P384_HKDF_SHA384 {
            return Some(Arc::new(crate::schemes::p384kem::DhKemP384));
        }
        #[cfg(feature = "hybrid")]
        if id == crate::schemes::xwing::X_WING {
            return Some(Arc::new(crate::schemes::xwing::XWing));
        }
        #[cfg(feature = "hybrid")]
        if id == crate::schemes::hybrid::HYBRID_X25519_ML_KEM_768 {
            return Some(Arc::new(
                crate::schemes::hybrid::HybridKem::x25519_ml_kem_768(),
            ));
        }
        #[cfg(all(feature = "hybrid", feature = "p256"))]
        if id == crate::schemes::hybrid::HYBRID_P256_ML_KEM_768 {
            return Some(Arc::new(
                crate::schemes::hybrid::HybridKem::p256_ml_kem_768(),
            ));
        }
        #[cfg(all(feature = "hybrid", feature = "p384"))]
        if id == crate::schemes::hybrid::HYBRID_P384_ML_KEM_1024 {
            return Some(Arc::new(
                crate::schemes::hybrid::HybridKem::p384_ml_kem_1024(),
            ));
        }
        #[cfg(feature = "hybrid")]
        if let Some(kem) = crate::schemes::hybrid::by_id(id) {
            return Some(Arc::new(kem));
        }
        let _ = id;
        None
    }

    fn dsa(&self, id: AlgorithmId) -> Option<Arc<dyn Dsa>> {
        #[cfg(feature = "ed25519")]
        if id == crate::schemes::ed25519::ED25519 {
            return Some(Arc::new(crate::schemes::ed25519::Ed25519));
        }
        #[cfg(feature = "mayo")]
        if let Some(dsa) = crate::schemes::mayo::by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "ml-dsa")]
        if let Some(dsa) = crate::schemes::mldsa::by_id(id) {
            return Some(dsa);
        }
        #[cfg(any(feature = "p256", feature = "p384", feature = "k256", feature = "p521"))]
        if let Some(dsa) = crate::schemes::ecdsa::by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "slh-dsa")]
        if let Some(dsa) = crate::schemes::slhdsa::by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "ed448")]
        if id == crate::schemes::ed448::ED448 {
            return Some(Arc::new(crate::schemes::ed448::Ed448::default()));
        }
        #[cfg(feature = "rsa")]
        if let Some(dsa) = crate::schemes::rsa::dsa_by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "bls")]
        if let Some(dsa) = crate::schemes::bls::by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "fn-dsa")]
        if let Some(dsa) = crate::schemes::fndsa::by_id(id) {
            return Some(dsa);
        }
        let _ = id;
        None
    }

    fn stateful_dsa_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "lamport")]
        ids.extend(crate::schemes::lamport::ALGORITHMS);
        #[cfg(feature = "lamport")]
        ids.extend(crate::schemes::lamport_merkle::ALGORITHMS);
        #[cfg(feature = "xmss")]
        ids.extend(crate::schemes::xmss::ALGORITHMS);
        #[cfg(feature = "xmss-extra-depths")]
        ids.extend(crate::schemes::xmss::EXTRA_ALGORITHMS);
        ids
    }

    fn stateful_dsa(&self, id: AlgorithmId) -> Option<Arc<dyn crate::StatefulDsa>> {
        #[cfg(feature = "lamport")]
        if let Some(dsa) = crate::schemes::lamport::by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "lamport")]
        if let Some(dsa) = crate::schemes::lamport_merkle::stateful_by_id(id) {
            return Some(dsa);
        }
        #[cfg(feature = "xmss")]
        if let Some(dsa) = crate::schemes::xmss::by_id(id) {
            return Some(dsa);
        }
        let _ = id;
        None
    }

    fn dsa_prehash(&self, id: AlgorithmId) -> Option<Arc<dyn crate::DsaPrehash>> {
        #[cfg(feature = "ed25519")]
        if id == crate::schemes::ed25519::ED25519 {
            return Some(Arc::new(crate::schemes::ed25519::Ed25519));
        }
        #[cfg(feature = "ed448")]
        if id == crate::schemes::ed448::ED448 {
            return Some(Arc::new(crate::schemes::ed448::Ed448::default()));
        }
        #[cfg(any(feature = "p256", feature = "p384", feature = "k256", feature = "p521"))]
        {
            #[cfg(feature = "p256")]
            if id == crate::schemes::ecdsa::ECDSA_P256 {
                return Some(Arc::new(crate::schemes::ecdsa::EcdsaP256));
            }
            #[cfg(feature = "p384")]
            if id == crate::schemes::ecdsa::ECDSA_P384 {
                return Some(Arc::new(crate::schemes::ecdsa::EcdsaP384));
            }
            #[cfg(feature = "k256")]
            if id == crate::schemes::ecdsa::ECDSA_SECP256K1 {
                return Some(Arc::new(crate::schemes::ecdsa::EcdsaSecp256k1));
            }
            #[cfg(feature = "p521")]
            if id == crate::schemes::ecdsa::ECDSA_P521 {
                return Some(Arc::new(crate::schemes::ecdsa::EcdsaP521));
            }
        }
        #[cfg(feature = "rsa")]
        if let Some(_dsa) = crate::schemes::rsa::dsa_by_id(id) {
            if id == crate::schemes::rsa::RSA_2048_PSS {
                return Some(Arc::new(crate::schemes::rsa::RsaPss2048));
            }
            if id == crate::schemes::rsa::RSA_3072_PSS {
                return Some(Arc::new(crate::schemes::rsa::RsaPss3072));
            }
            if id == crate::schemes::rsa::RSA_4096_PSS {
                return Some(Arc::new(crate::schemes::rsa::RsaPss4096));
            }
        }
        let _ = id;
        None
    }

    fn nike_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "x25519")]
        ids.extend([crate::schemes::x25519::X25519]);
        #[cfg(feature = "x448")]
        ids.extend([crate::schemes::x448::X448]);
        #[cfg(any(feature = "p256", feature = "p384", feature = "p521", feature = "k256"))]
        ids.extend(crate::schemes::ecdh::algorithms());
        ids
    }

    fn nike(&self, id: AlgorithmId) -> Option<Arc<dyn crate::nike::Nike>> {
        #[cfg(feature = "x25519")]
        if let Some(n) = crate::schemes::x25519::nike_by_id(id) {
            return Some(n);
        }
        #[cfg(feature = "x448")]
        if let Some(n) = crate::schemes::x448::nike_by_id(id) {
            return Some(n);
        }
        #[cfg(any(feature = "p256", feature = "p384", feature = "p521", feature = "k256"))]
        if let Some(n) = crate::schemes::ecdh::by_id(id) {
            return Some(n);
        }
        let _ = id;
        None
    }

    fn dkg_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "frost")]
        ids.extend(crate::schemes::frostdkg::ALGORITHMS);
        ids
    }

    fn dkg(&self, id: AlgorithmId) -> Option<Arc<dyn crate::threshold::Dkg>> {
        #[cfg(feature = "frost")]
        if let Some(dkg) = crate::schemes::frostdkg::by_id(id) {
            return Some(dkg);
        }
        let _ = id;
        None
    }

    fn threshold_dsa_algorithms(&self) -> Vec<AlgorithmId> {
        #[allow(unused_mut)]
        let mut ids = Vec::new();
        #[cfg(feature = "frost")]
        ids.extend(crate::schemes::frostsign::ALGORITHMS);
        ids
    }

    fn threshold_dsa(&self, id: AlgorithmId) -> Option<Arc<dyn crate::threshold::ThresholdDsa>> {
        #[cfg(feature = "frost")]
        if let Some(t) = crate::schemes::frostsign::by_id(id) {
            return Some(t);
        }
        let _ = id;
        None
    }

    fn one_shot_threshold_dsa(
        &self,
        id: AlgorithmId,
    ) -> Option<Arc<dyn crate::threshold::OneShotThresholdDsa>> {
        #[cfg(feature = "lamport")]
        if let Some(t) = crate::schemes::lamport::threshold_by_id(id) {
            return Some(t);
        }
        let _ = id;
        None
    }

    fn context_dsa(&self, id: AlgorithmId, context: &[u8]) -> Option<crate::Result<Arc<dyn Dsa>>> {
        #[cfg(feature = "ml-dsa")]
        if let Some(built) = crate::schemes::mldsa::by_id_with_context(id, context) {
            return Some(built);
        }
        #[cfg(feature = "slh-dsa")]
        if let Some(built) = crate::schemes::slhdsa::by_id_with_context(id, context) {
            return Some(built);
        }
        #[cfg(feature = "ed448")]
        if id == crate::schemes::ed448::ED448 {
            return Some(
                <crate::schemes::ed448::Ed448 as crate::dsa::ContextDsa>::new(context)
                    .map(|d| Arc::new(d) as Arc<dyn Dsa>),
            );
        }
        let _ = (id, context);
        None
    }
}
