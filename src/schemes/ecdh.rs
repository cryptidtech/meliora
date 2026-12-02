// SPDX-License-Identifier: MIT OR Apache-2.0
//! Raw ECDH key agreement over the Weierstrass curves (SEC1 §3.3.1).
//!
//! Secret keys are raw big-endian scalars; public keys are compressed SEC1
//! points ([`Nike::agree`] accepts any valid SEC1 encoding, compressed or
//! not). The shared secret is the affine x-coordinate of the agreed point.

use std::sync::Arc;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::AlgorithmId;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};
use crate::nike::{Nike, NikeInfo};

/// Identifier for ECDH over P-256.
#[cfg(feature = "p256")]
pub const ECDH_P256: AlgorithmId = AlgorithmId::new("ECDH-P256");
/// Identifier for ECDH over P-384.
#[cfg(feature = "p384")]
pub const ECDH_P384: AlgorithmId = AlgorithmId::new("ECDH-P384");
/// Identifier for ECDH over P-521.
#[cfg(feature = "p521")]
pub const ECDH_P521: AlgorithmId = AlgorithmId::new("ECDH-P521");
/// Identifier for ECDH over secp256k1.
#[cfg(feature = "k256")]
pub const ECDH_SECP256K1: AlgorithmId = AlgorithmId::new("ECDH-secp256k1");

/// All ECDH curves enabled in this build.
#[must_use]
pub fn algorithms() -> Vec<AlgorithmId> {
    #[allow(unused_mut)]
    let mut ids = Vec::new();
    #[cfg(feature = "p256")]
    ids.extend([ECDH_P256]);
    #[cfg(feature = "p384")]
    ids.extend([ECDH_P384]);
    #[cfg(feature = "p521")]
    ids.extend([ECDH_P521]);
    #[cfg(feature = "k256")]
    ids.extend([ECDH_SECP256K1]);
    ids
}

/// Look up an ECDH curve by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Nike>> {
    #[cfg(feature = "p256")]
    if id == ECDH_P256 {
        return Some(Arc::new(EcdhP256));
    }
    #[cfg(feature = "p384")]
    if id == ECDH_P384 {
        return Some(Arc::new(EcdhP384));
    }
    #[cfg(feature = "p521")]
    if id == ECDH_P521 {
        return Some(Arc::new(EcdhP521));
    }
    #[cfg(feature = "k256")]
    if id == ECDH_SECP256K1 {
        return Some(Arc::new(EcdhSecp256k1));
    }
    let _ = id;
    None
}

macro_rules! define_ecdh {
    ($(#[$doc:meta])* $adapter:ident, $curve:ident, $id:expr, $std:literal, $sk_len:literal, $pk_len:literal, $ss_len:literal, $top_mask:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Nike for $adapter {
            fn info(&self) -> NikeInfo {
                NikeInfo {
                    id: $id,
                    standard: $std.into(),
                    public_key_len: $pk_len,
                    secret_key_len: $sk_len,
                    shared_secret_len: $ss_len,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                use $curve::elliptic_curve::sec1::ToSec1Point;
                let mut bytes = Zeroizing::new([0u8; $sk_len]);
                // Rejection-sample until the bytes form a valid nonzero
                // scalar; the top-byte mask keeps P-521 convergent.
                for _ in 0..64 {
                    rng.fill_bytes(bytes.as_mut());
                    bytes[0] &= $top_mask;
                    if let Ok(sk) = $curve::SecretKey::from_slice(bytes.as_ref()) {
                        let sec1 = sk.public_key().as_affine().to_sec1_point(true);
                        return Ok(KeyPair {
                            public: PublicKey::from_bytes($id, sec1.as_bytes().to_vec()),
                            secret: SecretKey::from_bytes($id, bytes.to_vec()),
                        });
                    }
                }
                Err(Error::Backend("scalar rejection sampling failed".into()))
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                use $curve::elliptic_curve::sec1::ToSec1Point;
                let bytes = secret.bytes_for($id)?;
                let sk = $curve::SecretKey::from_slice(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let sec1 = sk.public_key().as_affine().to_sec1_point(true);
                Ok(PublicKey::from_bytes($id, sec1.as_bytes().to_vec()))
            }

            fn agree(&self, secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
                let sk_bytes = secret.bytes_for($id)?;
                let sk = $curve::SecretKey::from_slice(sk_bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let pk = $curve::PublicKey::from_sec1_bytes(peer.bytes_for($id)?)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let shared =
                    $curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                Ok(SharedSecret::new(shared.raw_secret_bytes().to_vec()))
            }
        }
    };
}

#[cfg(feature = "p256")]
define_ecdh!(
    /// ECDH over P-256.
    EcdhP256, p256, ECDH_P256, "SEC1 / SP 800-56A (P-256)", 32, 33, 32, 0xff
);
#[cfg(feature = "p384")]
define_ecdh!(
    /// ECDH over P-384.
    EcdhP384, p384, ECDH_P384, "SEC1 / SP 800-56A (P-384)", 48, 49, 48, 0xff
);
#[cfg(feature = "p521")]
define_ecdh!(
    /// ECDH over P-521.
    EcdhP521, p521, ECDH_P521, "SEC1 / SP 800-56A (P-521)", 66, 67, 66, 0x01
);
#[cfg(feature = "k256")]
define_ecdh!(
    /// ECDH over secp256k1.
    EcdhSecp256k1, k256, ECDH_SECP256K1, "SEC1 / SEC2 (secp256k1)", 32, 33, 32, 0xff
);
