// SPDX-License-Identifier: MIT OR Apache-2.0
//! DHKEM(P-384, HKDF-SHA384) — RFC 9180 §4.1, HPKE KEM id 0x0011 — via `p384`.
//!
//! Public keys and ciphertexts are SEC1 *uncompressed* points (97 bytes);
//! secret keys are 48-byte scalars; the shared secret is 48 bytes
//! (Nsecret = 48 for this suite).

use p384::ecdh::diffie_hellman;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{PublicKey as P384PublicKey, SecretKey as P384SecretKey};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use super::hpke::extract_and_expand_sha384;
use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::Kem;
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for DHKEM(P-384, HKDF-SHA384), HPKE KEM id 0x0011.
pub const DHKEM_P384_HKDF_SHA384: AlgorithmId = AlgorithmId::new("DHKEM-P384-HKDF-SHA384");

const SK_LEN: usize = 48;
const PK_LEN: usize = 97;
const SS_LEN: usize = 48;
/// RFC 9180 §4.1: suite_id = "KEM" || I2OSP(kem_id, 2), kem_id = 0x0011.
const SUITE_ID: &[u8] = b"KEM\x00\x11";

/// DHKEM(P-384, HKDF-SHA384).
#[derive(Debug, Default, Clone, Copy)]
pub struct DhKemP384;

fn secret_from_rng(rng: &mut dyn CryptoRng) -> Result<P384SecretKey> {
    let mut bytes = Zeroizing::new([0u8; SK_LEN]);
    for _ in 0..64 {
        rng.fill_bytes(bytes.as_mut());
        if let Ok(sk) = P384SecretKey::from_slice(bytes.as_ref()) {
            return Ok(sk);
        }
    }
    Err(Error::Backend("scalar rejection sampling failed".into()))
}

fn public_uncompressed(pk: &P384PublicKey) -> Vec<u8> {
    pk.to_sec1_point(false).as_bytes().to_vec()
}

fn derive(dh: &p384::ecdh::SharedSecret, enc: &[u8], recipient: &[u8]) -> Result<SharedSecret> {
    let mut kem_context = Vec::with_capacity(enc.len() + recipient.len());
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(recipient);
    extract_and_expand_sha384(SUITE_ID, dh.raw_secret_bytes(), &kem_context)
}

impl Kem for DhKemP384 {
    fn info(&self) -> KemInfo {
        KemInfo {
            id: DHKEM_P384_HKDF_SHA384,
            claimed_nist_level: None,
            ind_cca: true,
            standard: "RFC 9180".into(),
            public_key_len: PK_LEN,
            secret_key_len: SK_LEN,
            ciphertext_len: PK_LEN,
            shared_secret_len: SS_LEN,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let sk = secret_from_rng(rng)?;
        let pk = sk.public_key();
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        Ok(KeyPair {
            public: PublicKey::from_bytes(DHKEM_P384_HKDF_SHA384, public_uncompressed(&pk)),
            secret: SecretKey::from_bytes(DHKEM_P384_HKDF_SHA384, sk_bytes.as_slice().to_vec()),
        })
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let pk_bytes = recipient.bytes_for(DHKEM_P384_HKDF_SHA384)?;
        let pk_r = P384PublicKey::from_sec1_bytes(pk_bytes)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let sk_e = secret_from_rng(rng)?;
        let enc = public_uncompressed(&sk_e.public_key());
        let dh = diffie_hellman(sk_e.to_nonzero_scalar(), pk_r.as_affine());
        let ss = derive(&dh, &enc, pk_bytes)?;
        Ok((enc, ss))
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk = P384SecretKey::from_slice(secret.bytes_for(DHKEM_P384_HKDF_SHA384)?)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(PublicKey::from_bytes(
            DHKEM_P384_HKDF_SHA384,
            public_uncompressed(&sk.public_key()),
        ))
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let sk_bytes = secret.bytes_for(DHKEM_P384_HKDF_SHA384)?;
        let sk =
            P384SecretKey::from_slice(sk_bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let pk_e =
            P384PublicKey::from_sec1_bytes(ciphertext).map_err(|_| Error::InvalidLength {
                field: "ciphertext",
                expected: PK_LEN,
                actual: ciphertext.len(),
            })?;
        let pk_r = public_uncompressed(&sk.public_key());
        let dh = diffie_hellman(sk.to_nonzero_scalar(), pk_e.as_affine());
        derive(&dh, ciphertext, &pk_r)
    }
}
