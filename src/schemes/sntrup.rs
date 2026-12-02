// SPDX-License-Identifier: MIT OR Apache-2.0
//! Streamlined NTRU Prime via the `sntrup` crate — all six parameter sets.
//!
//! sntrup761 is the parameter set deployed by OpenSSH. Decapsulation is
//! implicit-rejection: malformed-but-well-sized ciphertexts yield a
//! pseudorandom shared secret rather than an error.
//!
//! Secret keys are stored as the 32-byte keygen seed rather than the expanded
//! decapsulation key; the key pair is regenerated from the seed on use.

use std::sync::Arc;

use rand_core::CryptoRng;
use sntrup::{Ciphertext, EncapsulationKey, SntrupKem};
use zeroize::Zeroizing;

/// Length of the stored secret-key seed in bytes.
const SEED_LENGTH: usize = 32;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for sntrup653.
pub const SNTRUP_653: AlgorithmId = AlgorithmId::new("sntrup653");
/// Identifier for sntrup761 (the OpenSSH parameter set).
pub const SNTRUP_761: AlgorithmId = AlgorithmId::new("sntrup761");
/// Identifier for sntrup857.
pub const SNTRUP_857: AlgorithmId = AlgorithmId::new("sntrup857");
/// Identifier for sntrup953.
pub const SNTRUP_953: AlgorithmId = AlgorithmId::new("sntrup953");
/// Identifier for sntrup1013.
pub const SNTRUP_1013: AlgorithmId = AlgorithmId::new("sntrup1013");
/// Identifier for sntrup1277.
pub const SNTRUP_1277: AlgorithmId = AlgorithmId::new("sntrup1277");

/// All Streamlined NTRU Prime parameter sets provided by this module.
pub const ALGORITHMS: [AlgorithmId; 6] = [
    SNTRUP_653,
    SNTRUP_761,
    SNTRUP_857,
    SNTRUP_953,
    SNTRUP_1013,
    SNTRUP_1277,
];

macro_rules! define_sntrup {
    ($(#[$doc:meta])* $adapter:ident, $params:ty, $module:ident, $id:expr, $level:literal) => {
        $(#[$doc])*
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $adapter;

        impl Kem for $adapter {
            fn info(&self) -> KemInfo {
                KemInfo {
                    id: $id,
                    claimed_nist_level: Some($level),
                    ind_cca: true,
                    standard: "Streamlined NTRU Prime (NIST Round 3)".into(),
                    public_key_len: sntrup::$module::PUBLIC_KEY_SIZE,
                    secret_key_len: SEED_LENGTH,
                    ciphertext_len: sntrup::$module::CIPHERTEXT_SIZE,
                    shared_secret_len: sntrup::$module::SHARED_SECRET_SIZE,
                }
            }

            fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
                let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
                rng.fill_bytes(seed.as_mut());
                let (ek, _dk) = SntrupKem::<$params>::generate_key_deterministic(&seed);
                Ok(KeyPair {
                    public: PublicKey::from_bytes($id, ek.as_ref().to_vec()),
                    secret: SecretKey::from_bytes($id, seed.to_vec()),
                })
            }

            fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
                let seed = seed_for::<{ SEED_LENGTH }>(secret, $id)?;
                let (ek, _dk) = SntrupKem::<$params>::generate_key_deterministic(&seed);
                Ok(PublicKey::from_bytes($id, ek.as_ref().to_vec()))
            }

            fn encapsulate(
                &self,
                recipient: &PublicKey,
                mut rng: &mut dyn CryptoRng,
            ) -> Result<(Vec<u8>, SharedSecret)> {
                let bytes = recipient.bytes_for($id)?;
                let ek = EncapsulationKey::<$params>::try_from(bytes)
                    .map_err(|e| Error::InvalidKey(e.to_string()))?;
                let (ct, ss) = ek.encapsulate(&mut rng);
                Ok((
                    ct.as_ref().to_vec(),
                    SharedSecret::new(ss.as_ref().to_vec()),
                ))
            }

            fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
                let seed = seed_for::<{ SEED_LENGTH }>(secret, $id)?;
                let (_ek, dk) = SntrupKem::<$params>::generate_key_deterministic(&seed);
                let ct = Ciphertext::<$params>::try_from(ciphertext).map_err(|_| {
                    Error::InvalidLength {
                        field: "ciphertext",
                        expected: sntrup::$module::CIPHERTEXT_SIZE,
                        actual: ciphertext.len(),
                    }
                })?;
                let ss = dk.decapsulate(&ct);
                Ok(SharedSecret::new(ss.as_ref().to_vec()))
            }
        }
    };
}

define_sntrup!(
    /// sntrup653 (NIST level 1; lowest margin, prefer sntrup761+).
    Sntrup653Scheme, sntrup::Sntrup653Params, sntrup653, SNTRUP_653, 1
);
define_sntrup!(
    /// sntrup761 (NIST level 2; the OpenSSH parameter set).
    Sntrup761Scheme, sntrup::Sntrup761Params, sntrup761, SNTRUP_761, 2
);
define_sntrup!(
    /// sntrup857 (NIST level 3).
    Sntrup857Scheme, sntrup::Sntrup857Params, sntrup857, SNTRUP_857, 3
);
define_sntrup!(
    /// sntrup953 (NIST level 4).
    Sntrup953Scheme, sntrup::Sntrup953Params, sntrup953, SNTRUP_953, 4
);
define_sntrup!(
    /// sntrup1013 (NIST level 5).
    Sntrup1013Scheme, sntrup::Sntrup1013Params, sntrup1013, SNTRUP_1013, 5
);
define_sntrup!(
    /// sntrup1277 (NIST level 5).
    Sntrup1277Scheme, sntrup::Sntrup1277Params, sntrup1277, SNTRUP_1277, 5
);

/// Extract a fixed-length seed from a secret key.
fn seed_for<const N: usize>(secret: &SecretKey, id: AlgorithmId) -> Result<Zeroizing<[u8; N]>> {
    let bytes = secret.bytes_for(id)?;
    let seed: [u8; N] = bytes.try_into().map_err(|_| Error::InvalidLength {
        field: "secret key seed",
        expected: N,
        actual: bytes.len(),
    })?;
    Ok(Zeroizing::new(seed))
}

/// Look up a Streamlined NTRU Prime parameter set by identifier.
#[must_use]
pub fn by_id(id: AlgorithmId) -> Option<Arc<dyn Kem>> {
    match id {
        SNTRUP_653 => Some(Arc::new(Sntrup653Scheme)),
        SNTRUP_761 => Some(Arc::new(Sntrup761Scheme)),
        SNTRUP_857 => Some(Arc::new(Sntrup857Scheme)),
        SNTRUP_953 => Some(Arc::new(Sntrup953Scheme)),
        SNTRUP_1013 => Some(Arc::new(Sntrup1013Scheme)),
        SNTRUP_1277 => Some(Arc::new(Sntrup1277Scheme)),
        _ => None,
    }
}
