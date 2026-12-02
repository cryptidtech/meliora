// SPDX-License-Identifier: MIT OR Apache-2.0
//! Raw X448 key agreement (RFC 7748) via `ed448-goldilocks-plus`.

use std::sync::Arc;

use ed448_goldilocks_plus::x448::{PublicKey as XPublicKey, StaticSecret};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Result;
use crate::alg::AlgorithmId;
use crate::error::Error;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};
use crate::nike::{Nike, NikeInfo};

/// Identifier for raw X448 key agreement (RFC 7748).
pub const X448: AlgorithmId = AlgorithmId::new("X448");

const KEY_LEN: usize = 56;

/// Raw X448 non-interactive key exchange (RFC 7748).
#[derive(Debug, Default, Clone, Copy)]
pub struct X448Nike;

fn key_array(bytes: &[u8], field: &'static str) -> Result<[u8; KEY_LEN]> {
    bytes.try_into().map_err(|_| Error::InvalidLength {
        field,
        expected: KEY_LEN,
        actual: bytes.len(),
    })
}

impl Nike for X448Nike {
    fn info(&self) -> NikeInfo {
        NikeInfo {
            id: X448,
            standard: "RFC 7748".into(),
            public_key_len: KEY_LEN,
            secret_key_len: KEY_LEN,
            shared_secret_len: KEY_LEN,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut seed = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(seed.as_mut());
        let sk = StaticSecret::from(*seed);
        let pk = XPublicKey::from(&sk);
        Ok(KeyPair {
            public: PublicKey::from_bytes(X448, pk.as_bytes().to_vec()),
            secret: SecretKey::from_bytes(X448, seed.to_vec()),
        })
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk_bytes = key_array(secret.bytes_for(X448)?, "secret key")?;
        let sk = StaticSecret::from(sk_bytes);
        Ok(PublicKey::from_bytes(
            X448,
            XPublicKey::from(&sk).as_bytes().to_vec(),
        ))
    }

    fn agree(&self, secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
        let sk_bytes = key_array(secret.bytes_for(X448)?, "secret key")?;
        let pk_bytes = key_array(peer.bytes_for(X448)?, "public key")?;
        let dh = StaticSecret::from(sk_bytes).diffie_hellman(&XPublicKey::from(pk_bytes));
        if dh.as_bytes() == &[0u8; KEY_LEN] {
            return Err(Error::NonContributory);
        }
        Ok(SharedSecret::new(dh.as_bytes().to_vec()))
    }
}

/// Look up the X448 NIKE by identifier.
#[must_use]
pub fn nike_by_id(id: AlgorithmId) -> Option<Arc<dyn Nike>> {
    match id {
        X448 => Some(Arc::new(X448Nike)),
        _ => None,
    }
}
