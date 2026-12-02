// SPDX-License-Identifier: MIT OR Apache-2.0
//! DHKEM(P-256, HKDF-SHA256) — RFC 9180 §4.1, HPKE KEM id 0x0010 — via `p256`.
//!
//! Public keys and ciphertexts are SEC1 *uncompressed* points (65 bytes) per
//! the RFC's Npk/Nenc; secret keys are 32-byte scalars.

use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use super::hpke::extract_and_expand;
use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for DHKEM(P-256, HKDF-SHA256), HPKE KEM id 0x0010.
pub const DHKEM_P256_HKDF_SHA256: AlgorithmId = AlgorithmId::new("DHKEM-P256-HKDF-SHA256");

const SK_LEN: usize = 32;
const PK_LEN: usize = 65;
/// RFC 9180 §4.1: suite_id = "KEM" || I2OSP(kem_id, 2), kem_id = 0x0010.
const SUITE_ID: &[u8] = b"KEM\x00\x10";

/// DHKEM(P-256, HKDF-SHA256).
#[derive(Debug, Default, Clone, Copy)]
pub struct DhKemP256;

fn secret_from_rng(rng: &mut dyn CryptoRng) -> Result<P256SecretKey> {
    let mut bytes = Zeroizing::new([0u8; SK_LEN]);
    for _ in 0..64 {
        rng.fill_bytes(bytes.as_mut());
        if let Ok(sk) = P256SecretKey::from_slice(bytes.as_ref()) {
            return Ok(sk);
        }
    }
    Err(Error::Backend("scalar rejection sampling failed".into()))
}

fn public_uncompressed(pk: &P256PublicKey) -> Vec<u8> {
    pk.to_sec1_point(false).as_bytes().to_vec()
}

fn derive(dh: &p256::ecdh::SharedSecret, enc: &[u8], recipient: &[u8]) -> Result<SharedSecret> {
    let mut kem_context = Vec::with_capacity(enc.len() + recipient.len());
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(recipient);
    extract_and_expand(SUITE_ID, dh.raw_secret_bytes(), &kem_context)
}

impl Kem for DhKemP256 {
    fn info(&self) -> KemInfo {
        KemInfo {
            id: DHKEM_P256_HKDF_SHA256,
            claimed_nist_level: None,
            ind_cca: true,
            standard: "RFC 9180".into(),
            public_key_len: PK_LEN,
            secret_key_len: SK_LEN,
            ciphertext_len: PK_LEN,
            shared_secret_len: 32,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let sk = secret_from_rng(rng)?;
        let pk = sk.public_key();
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        Ok(KeyPair {
            public: PublicKey::from_bytes(DHKEM_P256_HKDF_SHA256, public_uncompressed(&pk)),
            secret: SecretKey::from_bytes(DHKEM_P256_HKDF_SHA256, sk_bytes.as_slice().to_vec()),
        })
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let pk_bytes = recipient.bytes_for(DHKEM_P256_HKDF_SHA256)?;
        let pk_r = P256PublicKey::from_sec1_bytes(pk_bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sk_e = secret_from_rng(rng)?;
        let enc = public_uncompressed(&sk_e.public_key());
        let dh = diffie_hellman(sk_e.to_nonzero_scalar(), pk_r.as_affine());
        let ss = derive(&dh, &enc, pk_bytes)?;
        Ok((enc, ss))
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk = P256SecretKey::from_slice(secret.bytes_for(DHKEM_P256_HKDF_SHA256)?)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(
            DHKEM_P256_HKDF_SHA256,
            public_uncompressed(&sk.public_key()),
        ))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let sk_bytes = secret.bytes_for(DHKEM_P256_HKDF_SHA256)?;
        let sk =
            P256SecretKey::from_slice(sk_bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let pk_e =
            P256PublicKey::from_sec1_bytes(ciphertext).map_err(|_| Error::InvalidLength {
                field: "ciphertext",
                expected: PK_LEN,
                actual: ciphertext.len(),
            })?;
        let pk_r = public_uncompressed(&sk.public_key());
        let dh = diffie_hellman(sk.to_nonzero_scalar(), pk_e.as_affine());
        derive(&dh, ciphertext, &pk_r)
    }
}
