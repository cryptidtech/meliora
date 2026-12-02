// SPDX-License-Identifier: MIT OR Apache-2.0
//! X-Wing: the X25519 + ML-KEM-768 hybrid KEM of
//! draft-connolly-cfrg-xwing-kem, wire-compatible with the specification.
//!
//! - Decapsulation key: a 32-byte seed, expanded via SHAKE256 to the
//!   ML-KEM `(d, z)` seed and the X25519 scalar.
//! - Encapsulation key: `pk_M (1184) || pk_X (32)` = 1216 bytes.
//! - Ciphertext: `ct_M (1088) || ct_X (32)` = 1120 bytes.
//! - Shared secret: `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
//!
//! Unlike Meliora's generic [`super::hybrid`] combiner, X-Wing binds only
//! the X25519 ciphertext and public key — its security proof leans on
//! ML-KEM's ciphertext already being bound through `ss_M`. The X25519
//! output is used as-is per the specification (no all-zero rejection);
//! the proof relies on gap-CDH plus the combiner's explicit binding of
//! `ct_X`/`pk_X`, so no rejection step is required.

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed};
use rand_core::CryptoRng;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::Result;
use crate::alg::{AlgorithmId, KemInfo};
use crate::error::Error;
use crate::kem::{Kem, KemDerand};
use crate::key::{KeyPair, PublicKey, SecretKey, SharedSecret};

/// Identifier for X-Wing.
pub const X_WING: AlgorithmId = AlgorithmId::new("X-Wing");

/// draft-connolly-cfrg-xwing-kem §5.3: the 6-byte ASCII label `\.//^\`.
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

const SK_LEN: usize = 32;
const ESEED_LEN: usize = 64;
const PK_M_LEN: usize = 1184;
const PK_X_LEN: usize = 32;
const PK_LEN: usize = PK_M_LEN + PK_X_LEN;
const CT_M_LEN: usize = 1088;
const CT_X_LEN: usize = 32;
const CT_LEN: usize = CT_M_LEN + CT_X_LEN;

/// The X-Wing hybrid KEM.
#[derive(Debug, Default, Clone, Copy)]
pub struct XWing;

struct Expanded {
    dk_m: DecapsulationKey<MlKem768>,
    sk_x: Zeroizing<[u8; 32]>,
    pk_x: [u8; 32],
}

/// §5.2 `expandDecapsulationKey`: SHAKE256(sk, 96) → ML-KEM (d, z) ‖ sk_X.
fn expand(sk: &[u8; SK_LEN]) -> Expanded {
    let mut hasher = Shake256::default();
    Update::update(&mut hasher, sk);
    let mut expanded = Zeroizing::new([0u8; 96]);
    hasher.finalize_xof().read(expanded.as_mut());

    let mut dz = Zeroizing::new([0u8; 64]);
    dz.copy_from_slice(&expanded[..64]);
    let dk_m = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*dz));

    let mut sk_x = Zeroizing::new([0u8; 32]);
    sk_x.copy_from_slice(&expanded[64..96]);
    let pk_x = *XPublicKey::from(&StaticSecret::from(*sk_x)).as_bytes();
    Expanded { dk_m, sk_x, pk_x }
}

/// §5.3 `Combiner`.
fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> SharedSecret {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, XWING_LABEL);
    let mut digest = hasher.finalize();
    let ss = SharedSecret::new(digest.to_vec());
    digest[..].zeroize();
    ss
}

fn sk_array(secret: &SecretKey) -> Result<Zeroizing<[u8; SK_LEN]>> {
    let bytes = secret.bytes_for(X_WING)?;
    Ok(Zeroizing::new(bytes.try_into().map_err(|_| {
        Error::InvalidLength {
            field: "secret key",
            expected: SK_LEN,
            actual: bytes.len(),
        }
    })?))
}

impl XWing {
    fn keypair_from(&self, sk: &[u8; SK_LEN]) -> KeyPair {
        let exp = expand(sk);
        let mut pk = Vec::with_capacity(PK_LEN);
        pk.extend_from_slice(exp.dk_m.encapsulation_key().to_bytes().as_slice());
        pk.extend_from_slice(&exp.pk_x);
        KeyPair {
            public: PublicKey::from_bytes(X_WING, pk),
            secret: SecretKey::from_bytes(X_WING, sk.to_vec()),
        }
    }
}

impl Kem for XWing {
    fn info(&self) -> KemInfo {
        KemInfo {
            id: X_WING,
            claimed_nist_level: Some(3),
            ind_cca: true,
            standard: "draft-connolly-cfrg-xwing-kem".into(),
            public_key_len: PK_LEN,
            secret_key_len: SK_LEN,
            ciphertext_len: CT_LEN,
            shared_secret_len: 32,
        }
    }

    fn generate(&self, rng: &mut dyn CryptoRng) -> Result<KeyPair> {
        let mut sk = Zeroizing::new([0u8; SK_LEN]);
        rng.fill_bytes(sk.as_mut());
        Ok(self.keypair_from(&sk))
    }

    fn encapsulate(
        &self,
        recipient: &PublicKey,
        rng: &mut dyn CryptoRng,
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let mut eseed = Zeroizing::new([0u8; ESEED_LEN]);
        rng.fill_bytes(eseed.as_mut());
        self.encapsulate_derand(recipient, eseed.as_ref())
    }

    fn public_key(&self, secret: &SecretKey) -> Result<PublicKey> {
        let sk = sk_array(secret)?;
        Ok(self.keypair_from(&sk).public)
    }

    fn decapsulate(&self, secret: &SecretKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        if ciphertext.len() != CT_LEN {
            return Err(Error::InvalidLength {
                field: "ciphertext",
                expected: CT_LEN,
                actual: ciphertext.len(),
            });
        }
        let sk = sk_array(secret)?;
        let exp = expand(&sk);
        let (ct_m, ct_x) = ciphertext.split_at(CT_M_LEN);

        let ss_m: Zeroizing<[u8; 32]> = Zeroizing::new(
            exp.dk_m
                .decapsulate_slice(ct_m)
                .map_err(|_| Error::DecapsulationFailed)?
                .into(),
        );
        let ct_x_arr: [u8; CT_X_LEN] = ct_x.try_into().map_err(|_| Error::InvalidLength {
            field: "X25519 ciphertext",
            expected: CT_X_LEN,
            actual: ct_x.len(),
        })?;
        let ss_x = StaticSecret::from(*exp.sk_x).diffie_hellman(&XPublicKey::from(ct_x_arr));

        Ok(combine(ss_m.as_ref(), ss_x.as_bytes(), ct_x, &exp.pk_x))
    }
}

impl KemDerand for XWing {
    fn keypair_seed_len(&self) -> usize {
        SK_LEN
    }

    fn encapsulation_seed_len(&self) -> usize {
        ESEED_LEN
    }

    /// §5.2.1 `GenerateKeyPairDerand`.
    fn generate_from_seed(&self, seed: &[u8]) -> Result<KeyPair> {
        let sk: Zeroizing<[u8; SK_LEN]> =
            Zeroizing::new(seed.try_into().map_err(|_| Error::InvalidLength {
                field: "keypair seed",
                expected: SK_LEN,
                actual: seed.len(),
            })?);
        Ok(self.keypair_from(&sk))
    }

    /// §5.4.1 `EncapsulateDerand`.
    fn encapsulate_derand(
        &self,
        recipient: &PublicKey,
        seed: &[u8],
    ) -> Result<(Vec<u8>, SharedSecret)> {
        let eseed: Zeroizing<[u8; ESEED_LEN]> =
            Zeroizing::new(seed.try_into().map_err(|_| Error::InvalidLength {
                field: "encapsulation seed",
                expected: ESEED_LEN,
                actual: seed.len(),
            })?);
        let pk = recipient.bytes_for(X_WING)?;
        if pk.len() != PK_LEN {
            return Err(Error::InvalidLength {
                field: "recipient public key",
                expected: PK_LEN,
                actual: pk.len(),
            });
        }
        let (pk_m, pk_x) = pk.split_at(PK_M_LEN);

        let mut ek_x = Zeroizing::new([0u8; 32]);
        ek_x.copy_from_slice(&eseed[32..64]);
        let ek_x = StaticSecret::from(*ek_x);
        let ct_x = *XPublicKey::from(&ek_x).as_bytes();
        let pk_x_arr: [u8; PK_X_LEN] = pk_x.try_into().map_err(|_| Error::InvalidLength {
            field: "X25519 public key",
            expected: PK_X_LEN,
            actual: pk_x.len(),
        })?;
        let ss_x = ek_x.diffie_hellman(&XPublicKey::from(pk_x_arr));

        let encoded = Array::try_from(pk_m).map_err(|_| Error::InvalidLength {
            field: "ML-KEM encapsulation key",
            expected: PK_M_LEN,
            actual: pk_m.len(),
        })?;
        let ek_m = EncapsulationKey::<MlKem768>::new(&encoded)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
        let mut m = Zeroizing::new([0u8; 32]);
        m.copy_from_slice(&eseed[..32]);
        let (ct_m, raw_ss_m) = ek_m.encapsulate_deterministic(&Array::from(*m));
        let ss_m: Zeroizing<[u8; 32]> = Zeroizing::new(raw_ss_m.into());

        let ss = combine(ss_m.as_ref(), ss_x.as_bytes(), &ct_x, pk_x);
        let mut ct = Vec::with_capacity(CT_LEN);
        ct.extend_from_slice(ct_m.as_slice());
        ct.extend_from_slice(&ct_x);
        Ok((ct, ss))
    }
}
