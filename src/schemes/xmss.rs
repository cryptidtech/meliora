// SPDX-License-Identifier: Apache-2.0
//! XMSS stateful hash-based signatures (RFC 8391) via the `xmss` crate.
//!
//! XMSS keys sign a bounded number of messages (2^h); every signature
//! consumes one leaf index. [`StatefulDsa::sign`] takes the key state by
//! value and returns the advanced state — the caller MUST persist it before
//! releasing the signature, and MUST never sign twice from the same state.

use std::sync::Arc;

use rand_core::CryptoRng;
use xmss::{DetachedSignature, KeyPair as XmssKeyPair, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::{AlgorithmId, DsaInfo};
use crate::dsa::StatefulDsa;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey};

/// Identifier for XMSS-SHA2_10_256 (2^10 signatures).
pub const XMSS_SHA2_10_256: AlgorithmId = AlgorithmId::new("XMSS-SHA2_10_256");
/// Identifier for XMSS-SHA2_16_256 (2^16 signatures).
pub const XMSS_SHA2_16_256: AlgorithmId = AlgorithmId::new("XMSS-SHA2_16_256");
/// Identifier for XMSS-SHA2_20_256 (2^20 signatures).
pub const XMSS_SHA2_20_256: AlgorithmId = AlgorithmId::new("XMSS-SHA2_20_256");

/// All XMSS parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 3] = [XMSS_SHA2_10_256, XMSS_SHA2_16_256, XMSS_SHA2_20_256];

macro_rules! define_xmss {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $h:literal, $sig_len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl StatefulDsa for $adapter {
            fn info(&self) -> DsaInfo {
                DsaInfo {
                    id: $id,
                    claimed_nist_level: None,
                    euf_cma: true,
                    suf_cma: true,
                    supports_context: false,
                    standard: "RFC 8391 (XMSS)".into(),
                    // Nominal RFC 8391 sizes; serialized forms may carry a
                    // small header.
                    public_key_len: 68,
                    secret_key_len: 1379,
                    signature_len: $sig_len,
                }
            }

            fn capacity(&self) -> u64 {
                1u64 << $h
            }

            fn generate(&self, mut rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut kp = XmssKeyPair::<$params>::generate(&mut rng)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                let vk_bytes = kp.verifying_key().as_ref().to_vec();
                let sk_bytes = Zeroizing::new(kp.signing_key().as_ref().to_vec());
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, vk_bytes),
                    secret: SecretKey::from_bytes($id, sk_bytes.to_vec()),
                })
            }

            fn sign(&self, key: SecretKey, message: &[u8]) -> Result<(Vec<u8>, Option<SecretKey>)> {
                let bytes = key.bytes_for($id)?;
                let mut sk = SigningKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig = sk
                    .sign_detached(message)
                    .map_err(|e| Error::Backend(e.to_string()))?;
                // The signing key advanced its leaf index: this is the ONLY
                // valid successor state.
                let next = Zeroizing::new(sk.as_ref().to_vec());
                Ok((
                    sig.as_ref().to_vec(),
                    Some(SecretKey::from_bytes($id, next.to_vec())),
                ))
            }

            fn public_key(&self, key: &SecretKey) -> Result<PublicKey> {
                let bytes = key.bytes_for($id)?;
                let sk = SigningKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                Ok(PublicKey::from_bytes(
                    $id,
                    VerifyingKey::<$params>::from(&sk).as_ref().to_vec(),
                ))
            }

            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<()> {
                let bytes = key.bytes_for($id)?;
                let vk = VerifyingKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sig = DetachedSignature::<$params>::try_from(signature)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                vk.verify_detached(&sig, message)
                    .map(|_| ())
                    .map_err(|_| Error::VerificationFailed)
            }
        }
    };
}

define_xmss!(
    /// XMSS-SHA2_10_256: 1,024 signatures per key.
    XmssSha2_10_256Scheme, xmss::XmssSha2_10_256, XMSS_SHA2_10_256, 10, 2500
);
define_xmss!(
    /// XMSS-SHA2_16_256: 65,536 signatures per key.
    XmssSha2_16_256Scheme, xmss::XmssSha2_16_256, XMSS_SHA2_16_256, 16, 2692
);
define_xmss!(
    /// XMSS-SHA2_20_256: 1,048,576 signatures per key.
    XmssSha2_20_256Scheme, xmss::XmssSha2_20_256, XMSS_SHA2_20_256, 20, 2820
);

/// Look up an XMSS parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn StatefulDsa>> {
    match id {
        XMSS_SHA2_10_256 => Some(Arc::new(XmssSha2_10_256Scheme)),
        XMSS_SHA2_16_256 => Some(Arc::new(XmssSha2_16_256Scheme)),
        XMSS_SHA2_20_256 => Some(Arc::new(XmssSha2_20_256Scheme)),
        _ => None,
    }
}
