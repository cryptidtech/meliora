// SPDX-License-Identifier: MIT OR Apache-2.0
//! XMSS stateful hash-based signatures (RFC 8391) via the `pq-xmss` crate.
//!
//! XMSS keys sign a bounded number of messages (2^h); every signature
//! consumes one leaf index. [`StatefulDsa::sign`] takes the key state by
//! value and returns the advanced state — the caller MUST persist it before
//! releasing the signature, and MUST never sign twice from the same state.

use std::sync::Arc;

use pq_xmss::{DetachedSignature, KeyPair as XmssKeyPair, SigningKey, VerifyingKey, XmssParameter};
use rand_core::CryptoRng;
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
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $id:expr, $h:literal, $standard:literal) => {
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
                    standard: $standard.into(),
                    public_key_len: <$params as XmssParameter>::VK_LEN,
                    secret_key_len: <$params as XmssParameter>::SK_LEN,
                    signature_len: <$params as XmssParameter>::SIG_LEN,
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
    XmssSha2_10_256Scheme,
    pq_xmss::XmssSha2_256<pq_xmss::H10>,
    XMSS_SHA2_10_256,
    10,
    "RFC 8391 (XMSS)"
);
define_xmss!(
    /// XMSS-SHA2_16_256: 65,536 signatures per key.
    XmssSha2_16_256Scheme,
    pq_xmss::XmssSha2_256<pq_xmss::H16>,
    XMSS_SHA2_16_256,
    16,
    "RFC 8391 (XMSS)"
);
define_xmss!(
    /// XMSS-SHA2_20_256: 1,048,576 signatures per key.
    XmssSha2_20_256Scheme,
    pq_xmss::XmssSha2_256<pq_xmss::H20>,
    XMSS_SHA2_20_256,
    20,
    "RFC 8391 (XMSS)"
);

#[cfg(feature = "xmss-extra-depths")]
macro_rules! define_extra_xmss {
    ($constant:ident, $adapter:ident, $depth:ident, $height:literal, $maximum:literal) => {
        #[doc = concat!("XMSS-SHA2-256 with a maximum of ", stringify!($maximum), " signatures.")]
        pub const $constant: AlgorithmId =
            AlgorithmId::new(concat!("XMSS-SHA2-256-MAX-", stringify!($maximum)));
        define_xmss!(
            #[doc = concat!("XMSS-SHA2-256 adapter with a maximum of ", stringify!($maximum), " signatures.")]
            $adapter,
            pq_xmss::XmssSha2_256<pq_xmss::$depth>,
            $constant,
            $height,
            "pq-xmss private-use XMSS parameter set"
        );
    };
}

#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_2, XmssSha2Max2Scheme, H1, 1, 2);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_4, XmssSha2Max4Scheme, H2, 2, 4);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_8, XmssSha2Max8Scheme, H3, 3, 8);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_16, XmssSha2Max16Scheme, H4, 4, 16);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_32, XmssSha2Max32Scheme, H5, 5, 32);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_64, XmssSha2Max64Scheme, H6, 6, 64);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_128, XmssSha2Max128Scheme, H7, 7, 128);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_256, XmssSha2Max256Scheme, H8, 8, 256);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_512, XmssSha2Max512Scheme, H9, 9, 512);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_2048, XmssSha2Max2048Scheme, H11, 11, 2048);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_4096, XmssSha2Max4096Scheme, H12, 12, 4096);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(XMSS_SHA2_256_MAX_8192, XmssSha2Max8192Scheme, H13, 13, 8192);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_16384,
    XmssSha2Max16384Scheme,
    H14,
    14,
    16384
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_32768,
    XmssSha2Max32768Scheme,
    H15,
    15,
    32768
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_131072,
    XmssSha2Max131072Scheme,
    H17,
    17,
    131072
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_262144,
    XmssSha2Max262144Scheme,
    H18,
    18,
    262144
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_524288,
    XmssSha2Max524288Scheme,
    H19,
    19,
    524288
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_2097152,
    XmssSha2Max2097152Scheme,
    H21,
    21,
    2097152
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_4194304,
    XmssSha2Max4194304Scheme,
    H22,
    22,
    4194304
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_8388608,
    XmssSha2Max8388608Scheme,
    H23,
    23,
    8388608
);
#[cfg(feature = "xmss-extra-depths")]
define_extra_xmss!(
    XMSS_SHA2_256_MAX_16777216,
    XmssSha2Max16777216Scheme,
    H24,
    24,
    16777216
);

/// Extra XMSS-SHA2-256 parameter sets, identified by maximum signatures.
#[cfg(feature = "xmss-extra-depths")]
pub const EXTRA_ALGORITHMS: [AlgorithmId; 21] = [
    XMSS_SHA2_256_MAX_2,
    XMSS_SHA2_256_MAX_4,
    XMSS_SHA2_256_MAX_8,
    XMSS_SHA2_256_MAX_16,
    XMSS_SHA2_256_MAX_32,
    XMSS_SHA2_256_MAX_64,
    XMSS_SHA2_256_MAX_128,
    XMSS_SHA2_256_MAX_256,
    XMSS_SHA2_256_MAX_512,
    XMSS_SHA2_256_MAX_2048,
    XMSS_SHA2_256_MAX_4096,
    XMSS_SHA2_256_MAX_8192,
    XMSS_SHA2_256_MAX_16384,
    XMSS_SHA2_256_MAX_32768,
    XMSS_SHA2_256_MAX_131072,
    XMSS_SHA2_256_MAX_262144,
    XMSS_SHA2_256_MAX_524288,
    XMSS_SHA2_256_MAX_2097152,
    XMSS_SHA2_256_MAX_4194304,
    XMSS_SHA2_256_MAX_8388608,
    XMSS_SHA2_256_MAX_16777216,
];

/// Look up an extra XMSS-SHA2-256 parameter set by its signature maximum.
#[cfg(feature = "xmss-extra-depths")]
#[must_use]
pub fn extra_by_max_signatures(maximum: u32) -> Option<Arc<dyn StatefulDsa>> {
    match maximum {
        2 => Some(Arc::new(XmssSha2Max2Scheme)),
        4 => Some(Arc::new(XmssSha2Max4Scheme)),
        8 => Some(Arc::new(XmssSha2Max8Scheme)),
        16 => Some(Arc::new(XmssSha2Max16Scheme)),
        32 => Some(Arc::new(XmssSha2Max32Scheme)),
        64 => Some(Arc::new(XmssSha2Max64Scheme)),
        128 => Some(Arc::new(XmssSha2Max128Scheme)),
        256 => Some(Arc::new(XmssSha2Max256Scheme)),
        512 => Some(Arc::new(XmssSha2Max512Scheme)),
        2048 => Some(Arc::new(XmssSha2Max2048Scheme)),
        4096 => Some(Arc::new(XmssSha2Max4096Scheme)),
        8192 => Some(Arc::new(XmssSha2Max8192Scheme)),
        16384 => Some(Arc::new(XmssSha2Max16384Scheme)),
        32768 => Some(Arc::new(XmssSha2Max32768Scheme)),
        131072 => Some(Arc::new(XmssSha2Max131072Scheme)),
        262144 => Some(Arc::new(XmssSha2Max262144Scheme)),
        524288 => Some(Arc::new(XmssSha2Max524288Scheme)),
        2097152 => Some(Arc::new(XmssSha2Max2097152Scheme)),
        4194304 => Some(Arc::new(XmssSha2Max4194304Scheme)),
        8388608 => Some(Arc::new(XmssSha2Max8388608Scheme)),
        16777216 => Some(Arc::new(XmssSha2Max16777216Scheme)),
        _ => None,
    }
}

#[cfg(feature = "xmss-extra-depths")]
fn extra_by_id(id: AlgorithmId) -> Option<Arc<dyn StatefulDsa>> {
    EXTRA_ALGORITHMS
        .iter()
        .position(|candidate| *candidate == id)
        .and_then(|position| {
            const MAXIMUMS: [u32; 21] = [
                2, 4, 8, 16, 32, 64, 128, 256, 512, 2048, 4096, 8192, 16384, 32768, 131072, 262144,
                524288, 2097152, 4194304, 8388608, 16777216,
            ];
            extra_by_max_signatures(MAXIMUMS[position])
        })
}

/// Look up an XMSS parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn StatefulDsa>> {
    #[cfg(feature = "xmss-extra-depths")]
    if let Some(dsa) = extra_by_id(id) {
        return Some(dsa);
    }
    match id {
        XMSS_SHA2_10_256 => Some(Arc::new(XmssSha2_10_256Scheme)),
        XMSS_SHA2_16_256 => Some(Arc::new(XmssSha2_16_256Scheme)),
        XMSS_SHA2_20_256 => Some(Arc::new(XmssSha2_20_256Scheme)),
        _ => None,
    }
}
