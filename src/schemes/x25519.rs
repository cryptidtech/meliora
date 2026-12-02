// SPDX-License-Identifier: MIT OR Apache-2.0
//! DHKEM(X25519, HKDF-SHA256) — RFC 9180 §4.1 — via `x25519-dalek`.
//!
//! This is the construction that lifts classical Diffie-Hellman into the KEM
//! shape: the ciphertext is an ephemeral public key, and the shared secret is
//! derived from the DH result with HPKE's labeled HKDF.

use rand_core::CryptoRng;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::hpke::extract_and_expand;

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for DHKEM(X25519, HKDF-SHA256), HPKE KEM id 0x0020.
pub const DHKEM_X25519_HKDF_SHA256: AlgorithmId = AlgorithmId::new("DHKEM-X25519-HKDF-SHA256");

const KEY_LEN: usize = 32;
const SECRET_LEN: usize = 32;
/// RFC 9180 §4.1: suite_id = "KEM" || I2OSP(kem_id, 2), kem_id = 0x0020.
const SUITE_ID: &[u8] = b"KEM\x00\x20";

/// DHKEM(X25519, HKDF-SHA256).
#[derive(Debug, Default, Clone, Copy)]
pub struct DhKemX25519;

fn key_array(bytes: &[u8], field: &'static str) -> Result<[u8; KEY_LEN]> {
    bytes.try_into().map_err(|_| Error::InvalidLength {
        field,
        expected: KEY_LEN,
        actual: bytes.len(),
    })
}

fn derive(dh: &x25519_dalek::SharedSecret, enc: &[u8], recipient: &[u8]) -> Result<SharedSecret> {
    // Reject the all-zero shared point (non-contributory peer key).
    if dh.as_bytes() == &[0u8; KEY_LEN] {
        return Err(Error::NonContributory);
    }
    let mut kem_context = Vec::with_capacity(enc.len() + recipient.len());
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(recipient);
    extract_and_expand(SUITE_ID, dh.as_bytes(), &kem_context)
}

impl Kem for DhKemX25519 {
    fn info(&self) -> KemInfo {
        KemInfo {
            id: DHKEM_X25519_HKDF_SHA256,
            claimed_nist_level: None,
            ind_cca: true,
            standard: "RFC 9180".into(),
            public_key_len: KEY_LEN,
            secret_key_len: KEY_LEN,
            ciphertext_len: KEY_LEN,
            shared_secret_len: SECRET_LEN,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut seed = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(seed.as_mut());
        let sk = StaticSecret::from(*seed);
        let pk = XPublicKey::from(&sk);
        Ok(KeyPair {
            public: PublicKey::from_bytes(DHKEM_X25519_HKDF_SHA256, pk.as_bytes().to_vec()),
            secret: SecretKey::from_bytes(DHKEM_X25519_HKDF_SHA256, seed.to_vec()),
        })
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let pk_r = key_array(
            recipient.bytes_for(DHKEM_X25519_HKDF_SHA256)?,
            "recipient public key",
        )?;
        let mut eph = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(eph.as_mut());
        let sk_e = StaticSecret::from(*eph);
        let enc = XPublicKey::from(&sk_e).as_bytes().to_vec();
        let dh = sk_e.diffie_hellman(&XPublicKey::from(pk_r));
        let ss = derive(&dh, &enc, &pk_r)?;
        Ok((enc, ss))
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk = Zeroizing::new(key_array(
            secret.bytes_for(DHKEM_X25519_HKDF_SHA256)?,
            "secret key",
        )?);
        let pk = XPublicKey::from(&StaticSecret::from(*sk));
        Ok(PublicKey::from_bytes(
            DHKEM_X25519_HKDF_SHA256,
            pk.as_bytes().to_vec(),
        ))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let sk_r = Zeroizing::new(key_array(
            secret.bytes_for(DHKEM_X25519_HKDF_SHA256)?,
            "recipient secret key",
        )?);
        let pk_e = key_array(ciphertext, "ciphertext")?;
        let sk = StaticSecret::from(*sk_r);
        let pk_r = XPublicKey::from(&sk).as_bytes().to_vec();
        let dh = sk.diffie_hellman(&XPublicKey::from(pk_e));
        derive(&dh, ciphertext, &pk_r)
    }
}

/// Identifier for raw X25519 key agreement (RFC 7748).
pub const X25519: AlgorithmId = AlgorithmId::new("X25519");

/// Raw X25519 non-interactive key exchange (RFC 7748).
#[derive(Debug, Default, Clone, Copy)]
pub struct X25519Nike;

impl crate::nike::Nike for X25519Nike {
    fn info(&self) -> crate::nike::NikeInfo {
        crate::nike::NikeInfo {
            id: X25519,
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
            public: PublicKey::from_bytes(X25519, pk.as_bytes().to_vec()),
            secret: SecretKey::from_bytes(X25519, seed.to_vec()),
        })
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk_bytes = key_array(secret.bytes_for(X25519)?, "secret key")?;
        let sk = StaticSecret::from(sk_bytes);
        Ok(PublicKey::from_bytes(
            X25519,
            XPublicKey::from(&sk).as_bytes().to_vec(),
        ))
    }

    fn agree(&self, secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
        let sk_bytes = key_array(secret.bytes_for(X25519)?, "secret key")?;
        let pk_bytes = key_array(peer.bytes_for(X25519)?, "public key")?;
        let dh = StaticSecret::from(sk_bytes).diffie_hellman(&XPublicKey::from(pk_bytes));
        if dh.as_bytes() == &[0u8; KEY_LEN] {
            return Err(Error::NonContributory);
        }
        Ok(SharedSecret::new(dh.as_bytes().to_vec()))
    }
}

/// Look up the X25519 NIKE by identifier.
#[must_use]
pub fn nike_by_id(id: AlgorithmId) -> Option<std::sync::Arc<dyn crate::nike::Nike>> {
    match id {
        X25519 => Some(std::sync::Arc::new(X25519Nike)),
        _ => None,
    }
}
