// SPDX-License-Identifier: MIT OR Apache-2.0
//! Roundtrip and negative tests for the built-in schemes and provider.

use meliora::{Provider, SoftwareProvider};

#[cfg(any(
    feature = "ed25519",
    feature = "x25519",
    feature = "frodo-kem",
    feature = "mayo",
    feature = "ml-kem",
    feature = "ml-dsa",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "k256",
    feature = "sntrup-kem",
    feature = "slh-dsa",
    feature = "hqc-kem",
    feature = "ed448",
    feature = "x448",
    feature = "rsa",
    feature = "bls",
    feature = "lamport",
    feature = "xmss",
    feature = "frost",
    feature = "fn-dsa"
))]
use getrandom::{SysRng, rand_core::UnwrapErr};

#[cfg(any(
    feature = "ed25519",
    feature = "x25519",
    feature = "frodo-kem",
    feature = "mayo",
    feature = "ml-kem",
    feature = "ml-dsa",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "k256",
    feature = "sntrup-kem",
    feature = "slh-dsa",
    feature = "hqc-kem",
    feature = "ed448",
    feature = "x448",
    feature = "rsa",
    feature = "bls",
    feature = "lamport",
    feature = "xmss",
    feature = "frost",
    feature = "fn-dsa"
))]
fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

#[cfg(feature = "ed25519")]
mod ed25519 {
    use super::*;
    use meliora::schemes::ed25519::{ED25519, Ed25519};
    use meliora::{Dsa, Error};

    #[test]
    fn sign_verify_roundtrip() {
        let dsa = Ed25519;
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), dsa.info().signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
    }

    #[test]
    fn tampered_signature_fails() {
        let dsa = Ed25519;
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora tamper";
        let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        sig[0] ^= 0x01;
        assert!(matches!(
            dsa.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn wrong_message_fails() {
        let dsa = Ed25519;
        let kp = dsa.generate(&mut rng()).unwrap();
        let sig = dsa.sign(&kp.secret, b"message one", &mut rng()).unwrap();
        assert!(dsa.verify(&kp.public, b"message two", &sig).is_err());
    }

    #[test]
    fn no_context_support_declared() {
        // Contexts are now unrepresentable at the type level for Ed25519
        // (it does not implement ContextDsa); the metadata must agree.
        assert!(!Ed25519.info().supports_context);
    }

    #[test]
    fn wrong_algorithm_key_rejected() {
        let dsa = Ed25519;
        let other =
            meliora::SecretKey::from_bytes(meliora::AlgorithmId::new("NotEd25519"), vec![0u8; 32]);
        assert!(matches!(
            dsa.sign(&other, b"m", &mut rng()),
            Err(Error::AlgorithmMismatch { .. })
        ));
        let _ = ED25519;
    }
}

#[cfg(feature = "x25519")]
mod x25519 {
    use super::*;
    use meliora::schemes::x25519::{DHKEM_X25519_HKDF_SHA256, DhKemX25519};
    use meliora::{Error, Kem};

    #[test]
    fn encap_decap_roundtrip() {
        let kem = DhKemX25519;
        let kp = kem.generate(&mut rng()).unwrap();
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), kem.info().ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), kem.info().shared_secret_len);
    }

    #[test]
    fn tampered_ciphertext_yields_different_secret() {
        let kem = DhKemX25519;
        let kp = kem.generate(&mut rng()).unwrap();
        let (mut ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        ct[0] ^= 0x01;
        // DHKEM has no explicit rejection; a tampered enc must derive a
        // different secret (or fail the contributory check).
        match kem.decapsulate(&kp.secret, &ct) {
            Ok(ss) => assert_ne!(ss_sender.as_bytes(), ss.as_bytes()),
            Err(Error::NonContributory) => {}
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn bad_ciphertext_length_rejected() {
        let kem = DhKemX25519;
        let kp = kem.generate(&mut rng()).unwrap();
        assert!(matches!(
            kem.decapsulate(&kp.secret, &[0u8; 16]),
            Err(Error::InvalidLength { .. })
        ));
        let _ = DHKEM_X25519_HKDF_SHA256;
    }

    /// RFC 9180 test vector A.1, DHKEM(X25519, HKDF-SHA256) base setup:
    /// feeding the vector's ephemeral secret through encapsulation must
    /// reproduce the vector's `enc` and `shared_secret`.
    #[test]
    fn rfc9180_a1_test_vector() {
        use core::convert::Infallible;
        struct FixedRng(Vec<u8>);
        impl getrandom::rand_core::TryRng for FixedRng {
            type Error = Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                unimplemented!()
            }
            fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                unimplemented!()
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
                dest.copy_from_slice(&self.0[..dest.len()]);
                Ok(())
            }
        }
        impl getrandom::rand_core::TryCryptoRng for FixedRng {}

        let kem = DhKemX25519;
        let sk_e = hex::decode("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736")
            .unwrap();
        let pk_r = hex::decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
            .unwrap();
        let expected_enc =
            hex::decode("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
                .unwrap();
        let expected_ss =
            hex::decode("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
                .unwrap();

        let recipient = meliora::PublicKey::from_bytes(DHKEM_X25519_HKDF_SHA256, pk_r);
        let (enc, ss) = kem.encapsulate(&recipient, &mut FixedRng(sk_e)).unwrap();
        assert_eq!(enc, expected_enc);
        assert_eq!(ss.as_bytes(), expected_ss.as_slice());
    }
}

#[cfg(feature = "frodo-kem")]
mod frodokem {
    use super::*;
    use meliora::Kem;
    use meliora::schemes::frodokem::{FRODO_640_AES, FRODOKEM_640_AES};

    #[test]
    fn encap_decap_roundtrip_640aes() {
        let kem = FRODO_640_AES;
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), kem.info().public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), kem.info().ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(kem.public_key(&kp.secret).unwrap(), kp.public);
        let _ = FRODOKEM_640_AES;
    }
}

#[cfg(feature = "mayo")]
mod mayo {
    use super::*;
    use meliora::Error;
    use meliora::schemes::mayo::{ALGORITHMS, MAYO_1, by_id};

    #[test]
    fn sign_verify_roundtrip_mayo1() {
        let dsa = by_id(MAYO_1).unwrap();
        let kp = dsa.generate(&mut rng()).unwrap();
        let info = dsa.info();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let msg = b"meliora mayo roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), info.signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
    }

    #[test]
    fn tampered_signature_fails() {
        let dsa = by_id(MAYO_1).unwrap();
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora mayo tamper";
        let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        sig[0] ^= 0x01;
        assert!(matches!(
            dsa.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn no_context_support_declared() {
        assert!(!by_id(MAYO_1).unwrap().info().supports_context);
    }

    #[test]
    fn all_parameter_sets_constructible() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            assert_eq!(dsa.info().id, id);
            assert!(dsa.info().claimed_nist_level.is_some());
        }
    }
}

#[cfg(feature = "ml-kem")]
mod mlkem {
    use super::*;
    use meliora::Error;
    use meliora::schemes::mlkem::{ALGORITHMS, ML_KEM_768, by_id};

    #[test]
    fn encap_decap_roundtrip_all_sets() {
        for id in ALGORITHMS {
            let kem = by_id(id).unwrap();
            let info = kem.info();
            let kp = kem.generate(&mut rng()).unwrap();
            assert_eq!(kp.public.as_bytes().len(), info.public_key_len, "{id}");
            let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
            assert_eq!(ct.len(), info.ciphertext_len, "{id}");
            let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
            assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes(), "{id}");
            assert_eq!(ss_sender.len(), info.shared_secret_len, "{id}");
            assert_eq!(kem.public_key(&kp.secret).unwrap(), kp.public, "{id}");
        }
    }

    #[test]
    fn implicit_rejection_on_tampered_ciphertext() {
        let kem = by_id(ML_KEM_768).unwrap();
        let kp = kem.generate(&mut rng()).unwrap();
        let (mut ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        ct[0] ^= 0x01;
        // FIPS 203 implicit rejection: no error, but a different secret.
        let ss = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_ne!(ss_sender.as_bytes(), ss.as_bytes());
    }

    #[test]
    fn wrong_length_ciphertext_rejected() {
        let kem = by_id(ML_KEM_768).unwrap();
        let kp = kem.generate(&mut rng()).unwrap();
        assert!(matches!(
            kem.decapsulate(&kp.secret, &[0u8; 32]),
            Err(Error::InvalidLength { .. })
        ));
    }
}

#[cfg(feature = "ml-dsa")]
mod mldsa {
    use super::*;
    use meliora::Error;
    use meliora::schemes::mldsa::{ALGORITHMS, by_id};

    #[test]
    fn context_bound_roundtrip() {
        use meliora::schemes::mldsa::MlDsa65Scheme;
        use meliora::{ContextDsa, Dsa};
        // Bind the domain-separation string at construction; sign/verify
        // are then the plain Dsa API.
        let dsa = MlDsa65Scheme::new(b"meliora-test-v1").unwrap();
        assert!(dsa.info().supports_context);
        assert_eq!(dsa.context(), b"meliora-test-v1");
        let kp = dsa.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), dsa.info().public_key_len);
        let msg = b"meliora ml-dsa roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), dsa.info().signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
    }

    #[test]
    fn wrong_context_fails_verification() {
        use meliora::schemes::mldsa::MlDsa65Scheme;
        use meliora::{ContextDsa, Dsa};
        let ctx_a = MlDsa65Scheme::new(b"ctx-a").unwrap();
        let ctx_b = MlDsa65Scheme::new(b"ctx-b").unwrap();
        let plain = MlDsa65Scheme::default();
        let kp = ctx_a.generate(&mut rng()).unwrap();
        let msg = b"meliora ml-dsa context binding";
        let sig = ctx_a.sign(&kp.secret, msg, &mut rng()).unwrap();
        ctx_a.verify(&kp.public, msg, &sig).unwrap();
        assert!(matches!(
            ctx_b.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
        // A Default instance is the empty context — also not ctx-a.
        assert!(plain.verify(&kp.public, msg, &sig).is_err());
    }

    #[test]
    fn oversized_context_rejected() {
        use meliora::ContextDsa;
        use meliora::schemes::mldsa::MlDsa65Scheme;
        assert!(matches!(
            MlDsa65Scheme::new(&[0u8; 256]),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn tampered_signature_fails_all_sets() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            let kp = dsa.generate(&mut rng()).unwrap();
            let msg = b"meliora ml-dsa tamper";
            let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            sig[0] ^= 0x01;
            assert!(dsa.verify(&kp.public, msg, &sig).is_err(), "{id}");
        }
    }
}

#[cfg(any(feature = "p256", feature = "p384", feature = "k256"))]
mod ecdsa {
    use super::*;
    use meliora::schemes::ecdsa::{algorithms, by_id};

    #[test]
    fn sign_verify_roundtrip_all_curves() {
        for id in algorithms() {
            let dsa = by_id(id).unwrap();
            let info = dsa.info();
            let kp = dsa.generate(&mut rng()).unwrap();
            assert_eq!(kp.public.as_bytes().len(), info.public_key_len, "{id}");
            let msg = b"meliora ecdsa roundtrip";
            let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            assert_eq!(sig.len(), info.signature_len, "{id}");
            dsa.verify(&kp.public, msg, &sig).unwrap();
            assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public, "{id}");
            assert!(!info.suf_cma, "{id}: ECDSA must not claim SUF-CMA");
        }
    }

    #[test]
    fn tampered_signature_fails() {
        for id in algorithms() {
            let dsa = by_id(id).unwrap();
            let kp = dsa.generate(&mut rng()).unwrap();
            let msg = b"meliora ecdsa tamper";
            let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            sig[0] ^= 0x01;
            assert!(dsa.verify(&kp.public, msg, &sig).is_err(), "{id}");
        }
    }

    #[test]
    fn no_context_support_declared() {
        for id in algorithms() {
            assert!(!by_id(id).unwrap().info().supports_context, "{id}");
        }
    }

    #[test]
    fn deterministic_signatures() {
        for id in algorithms() {
            let dsa = by_id(id).unwrap();
            let kp = dsa.generate(&mut rng()).unwrap();
            let msg = b"meliora rfc6979";
            let s1 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            let s2 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            assert_eq!(s1, s2, "{id}: RFC 6979 signatures must be deterministic");
        }
    }
}

#[cfg(feature = "sntrup-kem")]
mod sntrup {
    use super::*;
    use meliora::schemes::sntrup::{SNTRUP_761, by_id};

    #[test]
    fn encap_decap_roundtrip_761() {
        let kem = by_id(SNTRUP_761).unwrap();
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), info.shared_secret_len);
        assert_eq!(
            kp.secret.bytes_for(info.id).unwrap().len(),
            info.secret_key_len
        );
        assert_eq!(kem.public_key(&kp.secret).unwrap(), kp.public);
    }
}

#[cfg(feature = "hqc-kem")]
mod hqc {
    use super::*;
    use meliora::schemes::hqc::{HQC_128, by_id};

    #[test]
    fn encap_decap_roundtrip_128() {
        let kem = by_id(HQC_128).unwrap();
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), info.shared_secret_len);
        assert_eq!(kem.public_key(&kp.secret).unwrap(), kp.public);
    }
}

#[cfg(feature = "ed448")]
mod ed448 {
    use super::*;
    use meliora::schemes::ed448::{ED448, Ed448};
    use meliora::{Dsa, Error};

    #[test]
    fn sign_verify_roundtrip_with_context() {
        use meliora::ContextDsa;
        let dsa = Ed448::new(b"meliora-test").unwrap();
        let info = dsa.info();
        assert!(info.supports_context);
        let kp = dsa.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let msg = b"meliora ed448 roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), info.signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
        let _ = ED448;
    }

    #[test]
    fn wrong_context_fails() {
        use meliora::ContextDsa;
        let ctx_a = Ed448::new(b"ctx-a").unwrap();
        let ctx_b = Ed448::new(b"ctx-b").unwrap();
        let kp = ctx_a.generate(&mut rng()).unwrap();
        let msg = b"meliora ed448 ctx";
        let sig = ctx_a.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert!(matches!(
            ctx_b.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn tampered_signature_fails() {
        let dsa = Ed448::default();
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora ed448 tamper";
        let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        sig[0] ^= 0x01;
        assert!(dsa.verify(&kp.public, msg, &sig).is_err());
    }
}

#[cfg(feature = "slh-dsa")]
mod slhdsa {
    use super::*;
    use meliora::Error;
    use meliora::schemes::slhdsa::{ALGORITHMS, by_id};

    #[test]
    fn sign_verify_roundtrip_with_context() {
        use meliora::schemes::slhdsa::SlhDsaShake128f;
        use meliora::{ContextDsa, Dsa};
        // 128f: the fast-signing set keeps the test tractable.
        let dsa = SlhDsaShake128f::new(b"ctx").unwrap();
        let info = dsa.info();
        assert!(info.supports_context);
        let kp = dsa.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let msg = b"meliora slh-dsa roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), info.signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        let other = SlhDsaShake128f::new(b"other").unwrap();
        assert!(matches!(
            other.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn all_parameter_sets_constructible() {
        assert_eq!(ALGORITHMS.len(), 12);
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            assert_eq!(dsa.info().id, id);
            assert!(dsa.info().suf_cma, "{id}");
        }
    }
}

#[cfg(feature = "rsa")]
mod rsa {
    use super::*;
    #[cfg(feature = "rsa-kem-hazmat")]
    use meliora::Error;
    #[cfg(feature = "rsa-kem-hazmat")]
    use meliora::schemes::rsa::{RSA_2048_OAEP, kem_by_id};
    use meliora::schemes::rsa::{RSA_2048_PSS, RSA_4096_PSS, dsa_by_id};

    #[cfg(feature = "rsa-kem-hazmat")]
    #[test]
    fn oaep_encap_decap_roundtrip_2048() {
        let kem = kem_by_id(RSA_2048_OAEP).unwrap();
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), info.shared_secret_len);
        assert_eq!(kem.public_key(&kp.secret).unwrap(), kp.public);
    }

    #[cfg(feature = "rsa-kem-hazmat")]
    #[test]
    fn oaep_explicit_rejection_on_tampered_ciphertext() {
        let kem = kem_by_id(RSA_2048_OAEP).unwrap();
        let kp = kem.generate(&mut rng()).unwrap();
        let (mut ct, _ss) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        ct[5] ^= 0x01;
        // OAEP is explicit-rejection, unlike ML-KEM/FrodoKEM.
        assert!(matches!(
            kem.decapsulate(&kp.secret, &ct),
            Err(Error::DecapsulationFailed)
        ));
    }

    #[test]
    fn pss_sign_verify_roundtrip_2048() {
        let dsa = dsa_by_id(RSA_2048_PSS).unwrap();
        let info = dsa.info();
        assert!(info.suf_cma);
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora rsa-pss roundtrip";
        let s1 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        let s2 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(s1.len(), info.signature_len);
        // PSS salts every signature: two signatures over one message differ.
        assert_ne!(s1, s2);
        dsa.verify(&kp.public, msg, &s1).unwrap();
        dsa.verify(&kp.public, msg, &s2).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
        let mut bad = s1.clone();
        bad[0] ^= 0x01;
        assert!(dsa.verify(&kp.public, msg, &bad).is_err());
    }

    #[test]
    fn imported_key_must_match_algorithm_modulus_size() {
        let rsa_2048 = dsa_by_id(RSA_2048_PSS).unwrap();
        let rsa_4096 = dsa_by_id(RSA_4096_PSS).unwrap();
        let kp = rsa_2048.generate(&mut rng()).unwrap();
        let mislabeled_public =
            meliora::PublicKey::from_bytes(RSA_4096_PSS, kp.public.as_bytes().to_vec());
        assert!(matches!(
            rsa_4096.verify(&mislabeled_public, b"message", &[0u8; 512]),
            Err(meliora::Error::InvalidKey(_))
        ));
        let secret_bytes = kp.secret.bytes_for(RSA_2048_PSS).unwrap().to_vec();
        let mislabeled_secret = meliora::SecretKey::from_bytes(RSA_4096_PSS, secret_bytes);
        assert!(matches!(
            rsa_4096.public_key(&mislabeled_secret),
            Err(meliora::Error::InvalidKey(_))
        ));
    }
}

#[cfg(feature = "p256")]
mod p256kem {
    use super::*;
    use meliora::schemes::p256kem::{DHKEM_P256_HKDF_SHA256, DhKemP256};
    use meliora::{Error, Kem};

    #[test]
    fn encap_decap_roundtrip() {
        let kem = DhKemP256;
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        let _ = DHKEM_P256_HKDF_SHA256;
    }

    #[test]
    fn invalid_point_rejected() {
        let kem = DhKemP256;
        let kp = kem.generate(&mut rng()).unwrap();
        assert!(matches!(
            kem.decapsulate(&kp.secret, &[0u8; 65]),
            Err(Error::InvalidLength { .. })
        ));
    }
}

#[cfg(feature = "p384")]
mod p384kem {
    use super::*;
    use meliora::Kem;
    use meliora::schemes::p384kem::DhKemP384;

    #[test]
    fn encap_decap_roundtrip() {
        let kem = DhKemP384;
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), 48);
    }
}

#[cfg(feature = "hybrid")]
mod hybrid {
    use super::*;
    use meliora::Kem;
    use meliora::schemes::hybrid::{HYBRID_X25519_ML_KEM_768, HybridKem};

    #[test]
    fn encap_decap_roundtrip() {
        let kem = HybridKem::x25519_ml_kem_768();
        let info = kem.info();
        assert_eq!(info.id, HYBRID_X25519_ML_KEM_768);
        // X25519 (32) + ML-KEM-768 (1184/1088) concatenations.
        assert_eq!(info.public_key_len, 32 + 1184);
        assert_eq!(info.ciphertext_len, 32 + 1088);
        assert_eq!(info.claimed_nist_level, Some(3));
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), 32);
    }

    #[cfg(feature = "p256")]
    #[test]
    fn p256_ml_kem_768_roundtrip() {
        let kem = HybridKem::p256_ml_kem_768();
        let info = kem.info();
        assert_eq!(info.public_key_len, 65 + 1184);
        assert_eq!(info.ciphertext_len, 65 + 1088);
        assert_eq!(info.claimed_nist_level, Some(3));
        let kp = kem.generate(&mut rng()).unwrap();
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
    }

    #[cfg(feature = "p384")]
    #[test]
    fn p384_ml_kem_1024_roundtrip() {
        let kem = HybridKem::p384_ml_kem_1024();
        let info = kem.info();
        assert_eq!(info.public_key_len, 97 + 1568);
        assert_eq!(info.ciphertext_len, 97 + 1568);
        assert_eq!(info.claimed_nist_level, Some(5));
        let kp = kem.generate(&mut rng()).unwrap();
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
    }

    /// A hybrid's keys are its two components' concatenated, X25519 first,
    /// and it encapsulates and decapsulates to the same secret.
    fn x25519_hybrid_roundtrip(kem: &dyn Kem, second: &dyn Kem) {
        let (info, pq) = (kem.info(), second.info());
        assert_eq!(info.public_key_len, 32 + pq.public_key_len);
        assert_eq!(info.secret_key_len, 32 + pq.secret_key_len);
        assert_eq!(info.ciphertext_len, 32 + pq.ciphertext_len);
        assert_eq!(info.claimed_nist_level, pq.claimed_nist_level);
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
    }

    #[cfg(feature = "frodo-kem")]
    #[test]
    fn x25519_frodokem_640_roundtrip() {
        use meliora::schemes::frodokem::{FRODO_640_AES, FRODO_640_SHAKE};
        x25519_hybrid_roundtrip(&HybridKem::x25519_frodokem_640_aes(), &FRODO_640_AES);
        x25519_hybrid_roundtrip(&HybridKem::x25519_frodokem_640_shake(), &FRODO_640_SHAKE);
    }

    #[cfg(feature = "sntrup-kem")]
    #[test]
    fn x25519_sntrup_761_roundtrip() {
        x25519_hybrid_roundtrip(
            &HybridKem::x25519_sntrup_761(),
            &meliora::schemes::sntrup::Sntrup761Scheme,
        );
    }

    /// Every table hybrid: registered with the provider, keys and ciphertexts
    /// the two components' concatenated, and a working round trip.
    #[cfg(all(
        feature = "p256",
        feature = "p384",
        feature = "hqc-kem",
        feature = "frodo-kem",
        feature = "sntrup-kem"
    ))]
    #[test]
    fn every_table_hybrid_is_registered_and_round_trips() {
        use meliora::schemes::hybrid::table_ids;
        let p = SoftwareProvider::new();
        let ids = table_ids();
        assert_eq!(ids.len(), 18, "5 HQC + 8 FrodoKEM + 5 sntrup hybrids");
        for id in ids {
            assert!(p.kem_algorithms().contains(&id), "{id:?} listed");
            let kem = p.kem(id).unwrap_or_else(|| panic!("{id:?} resolves"));
            assert_eq!(kem.info().id, id);
            assert!(kem.info().claimed_nist_level.is_some(), "{id:?}");
            let kp = kem.generate(&mut rng()).unwrap();
            let (ct, sent) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
            assert_eq!(ct.len(), kem.info().ciphertext_len, "{id:?}");
            let got = kem.decapsulate(&kp.secret, &ct).unwrap();
            assert_eq!(sent.as_bytes(), got.as_bytes(), "{id:?}");
            assert_eq!(
                kem.public_key(&kp.secret).unwrap().as_bytes(),
                kp.public.as_bytes(),
                "{id:?} derives its public key"
            );
        }
    }

    #[test]
    fn every_hybrid_and_dhkem_derives_its_public_key() {
        let p = SoftwareProvider::new();
        let ids = p.kem_algorithms().into_iter().filter(|id| {
            let name = id.to_string();
            name.starts_with("HYBRID-") || name.starts_with("DHKEM-")
        });
        let mut seen = 0;
        for id in ids {
            let kem = p.kem(id).unwrap();
            let kp = kem.generate(&mut rng()).unwrap();
            assert_eq!(
                kem.public_key(&kp.secret).unwrap().as_bytes(),
                kp.public.as_bytes(),
                "{id:?}"
            );
            seen += 1;
        }
        // Only the X25519 ones exist unless every table hybrid's features are on.
        let full_table = cfg!(all(
            feature = "p256",
            feature = "p384",
            feature = "hqc-kem",
            feature = "frodo-kem",
            feature = "sntrup-kem"
        ));
        let expected = if full_table { 24 } else { 2 };
        assert!(
            seen >= expected,
            "expected at least {expected} DHKEMs and hybrids, saw {seen}"
        );
    }

    #[test]
    fn tampering_either_half_changes_secret() {
        let kem = HybridKem::x25519_ml_kem_768();
        let kp = kem.generate(&mut rng()).unwrap();
        let (ct, ss) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        // Tamper the classical half.
        let mut ct_a = ct.clone();
        ct_a[0] ^= 0x01;
        if let Ok(ss_a) = kem.decapsulate(&kp.secret, &ct_a) {
            assert_ne!(ss.as_bytes(), ss_a.as_bytes());
        }
        // Tamper the PQ half (implicit rejection ⇒ different secret).
        let mut ct_b = ct.clone();
        ct_b[40] ^= 0x01;
        let ss_b = kem.decapsulate(&kp.secret, &ct_b).unwrap();
        assert_ne!(ss.as_bytes(), ss_b.as_bytes());
    }
}

#[cfg(feature = "bls")]
mod bls {
    use super::*;
    use meliora::Error;
    use meliora::schemes::bls::{ALGORITHMS, by_id};

    #[test]
    fn sign_verify_roundtrip_both_curves() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            let info = dsa.info();
            assert!(info.suf_cma, "{id}");
            let kp = dsa.generate(&mut rng()).unwrap();
            let msg = b"meliora bls roundtrip";
            let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            dsa.verify(&kp.public, msg, &sig).unwrap();
            // BLS is deterministic: same message, same signature.
            let sig2 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            assert_eq!(sig, sig2, "{id}");
        }
    }

    #[test]
    fn tampered_signature_fails() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            let kp = dsa.generate(&mut rng()).unwrap();
            let msg = b"meliora bls tamper";
            let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
            assert!(matches!(
                dsa.verify(&kp.public, b"other message", &sig),
                Err(Error::VerificationFailed)
            ));
        }
    }

    #[test]
    fn raw_point_lengths_and_public_derivation() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            let info = dsa.info();
            let kp = dsa.generate(&mut rng()).unwrap();
            let sig = dsa.sign(&kp.secret, b"len check", &mut rng()).unwrap();
            // Raw compressed points: exact fixed lengths, no scheme tag.
            assert_eq!(sig.len(), info.signature_len, "{id}");
            assert_eq!(kp.public.as_bytes().len(), info.public_key_len, "{id}");
            assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public, "{id}");
        }
    }

    #[test]
    fn schemes_are_domain_separated() {
        use meliora::schemes::bls::{BLS12381_G1, BLS12381_G1_BASIC, BLS12381_G1_POP};
        let msg = b"scheme separation";
        let basic = by_id(BLS12381_G1_BASIC).unwrap();
        let kp = basic.generate(&mut rng()).unwrap();
        let sig = basic.sign(&kp.secret, msg, &mut rng()).unwrap();
        // The same key bytes under a different scheme id must NOT verify.
        for other in [BLS12381_G1, BLS12381_G1_POP] {
            let dsa = by_id(other).unwrap();
            let pk = meliora::PublicKey::from_bytes(other, kp.public.as_bytes().to_vec());
            assert!(dsa.verify(&pk, msg, &sig).is_err(), "{other}");
        }
    }

    /// Differential: the Basic G1 adapter must be byte-compatible with direct
    /// blsful usage.
    #[test]
    fn basic_g1_matches_backend() {
        use meliora::schemes::bls::BLS12381_G1_BASIC;
        let dsa = by_id(BLS12381_G1_BASIC).unwrap();
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"backend differential";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();

        let sk_arr: [u8; 32] = kp
            .secret
            .bytes_for(BLS12381_G1_BASIC)
            .unwrap()
            .try_into()
            .unwrap();
        let bsk = Option::<blsful::SecretKey<blsful::Bls12381G1Impl>>::from(
            blsful::SecretKey::from_be_bytes(&sk_arr),
        )
        .unwrap();
        let native = bsk.sign(blsful::SignatureSchemes::Basic, msg).unwrap();
        use blsful::inner_types::GroupEncoding;
        assert_eq!(sig, native.as_raw_value().to_bytes().as_ref().to_vec());
        assert_eq!(kp.public.as_bytes().to_vec(), Vec::from(&bsk.public_key()));
    }
}

#[cfg(feature = "lamport")]
mod lamport {
    use super::*;
    use meliora::StatefulDsa;
    use meliora::schemes::lamport::{LAMPORT_SHA256, lamport_sha2_256};

    #[test]
    fn one_time_sign_verify() {
        let dsa = lamport_sha2_256();
        assert_eq!(StatefulDsa::capacity(&dsa), 1);
        let kp = StatefulDsa::generate(&dsa, &mut rng()).unwrap();
        let msg = b"meliora lamport one-time";
        let (sig, next) = StatefulDsa::sign(&dsa, kp.secret, msg).unwrap();
        // One-time: no successor state.
        assert!(next.is_none());
        StatefulDsa::verify(&dsa, &kp.public, msg, &sig).unwrap();
        assert!(StatefulDsa::verify(&dsa, &kp.public, b"other", &sig).is_err());
        let _ = LAMPORT_SHA256;
    }

    #[test]
    fn threshold_two_of_three_one_shot() {
        use meliora::threshold::OneShotThresholdDsa;
        let t = lamport_sha2_256();
        let (group, shares) = t.deal(2, 3, &mut rng()).unwrap();
        assert_eq!(shares.len(), 3);
        let msg = b"meliora threshold lamport";
        // Two of three sign — shares are consumed by value (one-time).
        let mut iter = shares.into_iter();
        let p1 = t.partial_sign(iter.next().unwrap(), msg).unwrap();
        let p2 = t.partial_sign(iter.next().unwrap(), msg).unwrap();
        // Below threshold must not combine.
        assert!(t.combine(std::slice::from_ref(&p1)).is_err());
        let sig = t.combine(&[p1, p2]).unwrap();
        OneShotThresholdDsa::verify(&t, &group, msg, &sig).unwrap();
        assert!(OneShotThresholdDsa::verify(&t, &group, b"other", &sig).is_err());
    }

    /// Deterministic SplitMix64 stream, so key generation is reproducible.
    pub(crate) struct SplitMix(pub(crate) u64);

    impl getrandom::rand_core::TryRng for SplitMix {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok((self.try_next_u64()? >> 32) as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            Ok(z ^ (z >> 31))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dest.chunks_mut(8) {
                let word = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl getrandom::rand_core::TryCryptoRng for SplitMix {}

    /// SHAKE256 fingerprint (16 bytes, hex) of an encoding.
    pub(crate) fn fingerprint(bytes: &[u8]) -> String {
        use shake::{ExtendableOutput, Shake256, Update, XofReader};
        let mut h = Shake256::default();
        h.update(bytes);
        let mut out = [0u8; 16];
        h.finalize_xof().read(&mut out);
        hex::encode(out)
    }

    /// Pins the one-time Lamport encodings (public key, secret key,
    /// signature) for every digest variant under a fixed RNG stream, so a
    /// backend upgrade that changes the wire format fails here.
    #[test]
    fn one_time_encodings_are_pinned() {
        use meliora::schemes::lamport::{ALGORITHMS, by_id};
        let mut got = Vec::new();
        for (seed, id) in (1u64..).zip(ALGORITHMS) {
            let dsa = by_id(id).unwrap();
            let kp = dsa.generate(&mut SplitMix(seed)).unwrap();
            let sk = fingerprint(kp.secret.bytes_for(id).unwrap());
            let (sig, _) = dsa.sign(kp.secret, b"meliora lamport pin").unwrap();
            dsa.verify(&kp.public, b"meliora lamport pin", &sig)
                .unwrap();
            got.push(format!(
                "{id} {} {sk} {}",
                fingerprint(kp.public.as_bytes()),
                fingerprint(&sig)
            ));
        }
        // Captured from lamport_signature_plus 0.5.0-rc2.
        let expected: &[&str] = &[
            "Lamport-SHA-256 953b67121e1876dec71d9893cde83c81 9e9fa4897988d369ded07886e88ef96f e5d532b6d9c006e73014b76c495356a0",
            "Lamport-SHA2-384 2fc00ee133ce8b86473ae6143fbdeb49 180997ac399600ce780ff9f259ba220b da323a5f7f5c78e1dc6bd2e36b83d5f8",
            "Lamport-SHA2-512 e79ec4f9d3be6f9db45d8272308866e5 67fba5af897dd4754452751f25689eb5 46de46b88994a91eafd3ce9a6ec27758",
            "Lamport-SHA3-256 0036d07e766e72bbffac8d3fb7602cf3 8cd3528fdcebaf30be8ed479b33168a2 9768b42e11897d6d16699afd857662cb",
            "Lamport-SHA3-384 eb109bc7c62e2ba1d95301fe76d5298f 7505a85abdaee05995ffed6f4531c83d e7a038696e306a8431542f282ae22142",
            "Lamport-SHA3-512 23c5568548b41ed5c41ee2959fe9d1bf 5d924dee03c8fe6b91d6a8871aa72452 ffa4e5b556ab13738d77d92dc6eb6f03",
            "Lamport-BLAKE2b-512 5a576cac93be84538edc46a2bb06cdc8 1d64083dbfe30d5733e19fde6951ae97 d8f09272611d82902c27ff2e2f1e3a1b",
            "Lamport-BLAKE2s-256 fe5d9b2953acd88aa0a15e78b91fca4e 8e0b59e916497a2a0ae1552d09411dea 7b10d8810c3165040b6effa707b19f2a",
            "Lamport-BLAKE3-256 13f442f2201406060a4ef2a9fedd75ea ee7643c9b1de578e611a9e7444be3e1f 08620868c6e65f69e7ae7a324e3c69c4",
            "Lamport-SHAKE128 c63f3b78fb14328357d4eec1d0404dba ac39b23423a7ffa2a3162f310c82b22a 80ecf5063d7c96c6b522c9c729a7dc4c",
            "Lamport-SHAKE256 8a0092a0099a22fdae4bd88fbf76a8d8 12b6eaee9e2ae17422c9b3ab29f4f5e9 cdbc8acea418e4af27f27797780281a7",
        ];
        assert_eq!(got, expected, "{got:#?}");
    }
}

#[cfg(feature = "lamport")]
mod lamport_merkle {
    use super::lamport::{SplitMix, fingerprint};
    use super::*;
    use meliora::schemes::lamport_merkle::{
        ALGORITHMS, LAMPORT_MERKLE_SHA2_256, LAMPORT_MERKLE_SHA3_256, MerkleDepth,
        MerkleStatefulDsa, by_id, lamport_merkle_sha3_256,
    };
    use meliora::{Error, PublicKey, SecretKey, StatefulDsa};

    const DEPTHS: [MerkleDepth; 3] = [MerkleDepth::D1, MerkleDepth::D2, MerkleDepth::D3];

    /// Signature layout: depth byte, leaf-index byte, then the rest.
    fn leaf_index(signature: &[u8]) -> u64 {
        u64::from(signature[1])
    }

    /// Persist-and-reload, as a keystore would: only the bytes survive.
    fn reload(id: meliora::AlgorithmId, key: &SecretKey) -> SecretKey {
        SecretKey::from_bytes(id, key.bytes_for(id).unwrap().to_vec())
    }

    /// Sign to exhaustion: exactly `2^depth` signatures, each on a fresh
    /// leaf, each verifying, then a typed exhaustion error.
    fn sign_to_exhaustion(id: meliora::AlgorithmId, depth: MerkleDepth) {
        let dsa = by_id(id, depth).unwrap();
        let info = dsa.info();
        assert_eq!(dsa.capacity(), depth.capacity(), "{id}");
        let kp = dsa.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len, "{id}");
        assert_eq!(
            kp.secret.bytes_for(id).unwrap().len(),
            info.secret_key_len,
            "{id}"
        );
        assert_eq!(dsa.public_depth(&kp.public).unwrap(), depth);

        let mut state = kp.secret;
        let mut used = Vec::new();
        for i in 0..depth.capacity() {
            let s = dsa.key_state(&state).unwrap();
            assert_eq!((s.depth, s.next_index), (depth, i), "{id}");
            assert_eq!(s.remaining, depth.capacity() - i, "{id}");
            assert_eq!(s.capacity(), depth.capacity());

            let msg = format!("message {i}");
            let (sig, next) = dsa.sign(reload(id, &state), msg.as_bytes()).unwrap();
            assert_eq!(sig.len(), info.signature_len, "{id}");
            dsa.verify(&kp.public, msg.as_bytes(), &sig).unwrap();
            used.push(leaf_index(&sig));
            state = next.expect("merkle signing always returns the advanced state");
            assert_eq!(dsa.public_key(&state).unwrap(), kp.public, "{id}");
        }
        let expected: Vec<u64> = (0..depth.capacity()).collect();
        assert_eq!(used, expected, "{id}: every leaf used once, in order");

        let s = dsa.key_state(&state).unwrap();
        assert_eq!((s.next_index, s.remaining), (depth.capacity(), 0));
        assert!(matches!(
            dsa.sign(state, b"one too many"),
            Err(Error::KeyExhausted(got)) if got == id
        ));
    }

    #[test]
    fn every_depth_signs_exactly_capacity_times() {
        for depth in DEPTHS {
            sign_to_exhaustion(LAMPORT_MERKLE_SHA3_256, depth);
        }
    }

    #[test]
    fn every_digest_signs_exactly_capacity_times() {
        for id in ALGORITHMS {
            sign_to_exhaustion(id, MerkleDepth::D1);
        }
    }

    /// A state restored from its serialized bytes continues at the next
    /// leaf; it never re-signs an index already consumed.
    #[test]
    fn restored_state_continues_from_next_index() {
        let dsa = lamport_merkle_sha3_256(MerkleDepth::D3);
        let id = LAMPORT_MERKLE_SHA3_256;
        let kp = dsa.generate(&mut rng()).unwrap();
        let (sig0, next) = dsa.sign(kp.secret, b"first").unwrap();
        let (sig1, next) = dsa.sign(reload(id, &next.unwrap()), b"second").unwrap();
        let stored = next.unwrap().bytes_for(id).unwrap().to_vec();

        let restored = SecretKey::from_bytes(id, stored);
        assert_eq!(dsa.key_state(&restored).unwrap().next_index, 2);
        let (sig2, _) = dsa.sign(restored, b"third").unwrap();
        assert_eq!(
            [leaf_index(&sig0), leaf_index(&sig1), leaf_index(&sig2)],
            [0, 1, 2]
        );
        dsa.verify(&kp.public, b"third", &sig2).unwrap();
    }

    /// Each successor state drops the consumed leaf secret.
    #[test]
    fn successor_state_shrinks_and_exhausted_state_holds_no_secrets() {
        let dsa = lamport_merkle_sha3_256(MerkleDepth::D1);
        let id = LAMPORT_MERKLE_SHA3_256;
        let kp = dsa.generate(&mut rng()).unwrap();
        let fresh = kp.secret.bytes_for(id).unwrap().len();
        let (_, one) = dsa.sign(kp.secret, b"a").unwrap();
        let one = one.unwrap();
        let after_one = one.bytes_for(id).unwrap().len();
        let (_, two) = dsa.sign(one, b"b").unwrap();
        let after_two = two.unwrap().bytes_for(id).unwrap().len();
        let leaf_secret = 2 * 256 * 32;
        assert_eq!(fresh - after_one, leaf_secret);
        // Header plus the two leaf hashes, nothing secret.
        assert_eq!(after_two, 3 + 2 * 32);
    }

    #[test]
    fn tampered_signature_and_wrong_key_rejected() {
        let dsa = lamport_merkle_sha3_256(MerkleDepth::D2);
        let kp = dsa.generate(&mut rng()).unwrap();
        let other = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora merkle lamport";
        let (sig, _) = dsa.sign(kp.secret, msg).unwrap();
        dsa.verify(&kp.public, msg, &sig).unwrap();

        let fails = |pk: &PublicKey, m: &[u8], s: &[u8]| {
            matches!(dsa.verify(pk, m, s), Err(Error::VerificationFailed))
        };
        assert!(fails(&kp.public, b"other message", &sig));
        assert!(fails(&other.public, msg, &sig), "wrong key");

        let leaf_key_len = 2 * 256 * 32;
        // Lamport signature (tail), authentication path, leaf public key,
        // leaf index.
        for offset in [sig.len() - 1, 2 + leaf_key_len, 2, 1] {
            let mut bad = sig.clone();
            bad[offset] ^= 1;
            assert!(
                dsa.verify(&kp.public, msg, &bad).is_err(),
                "offset {offset}"
            );
        }
        assert!(matches!(
            dsa.verify(&kp.public, msg, &sig[..sig.len() - 1]),
            Err(Error::InvalidKey(_))
        ));

        // A key of another algorithm is rejected before any decoding.
        let foreign = PublicKey::from_bytes(LAMPORT_MERKLE_SHA2_256, kp.public.as_bytes().to_vec());
        assert!(matches!(
            dsa.verify(&foreign, msg, &sig),
            Err(Error::AlgorithmMismatch { .. })
        ));
    }

    #[test]
    fn corrupted_secret_state_rejected() {
        let dsa = lamport_merkle_sha3_256(MerkleDepth::D1);
        let id = LAMPORT_MERKLE_SHA3_256;
        let kp = dsa.generate(&mut rng()).unwrap();
        let bytes = kp.secret.bytes_for(id).unwrap().to_vec();

        // Index past the end, a flipped leaf secret, and a truncation.
        let mut past_end = bytes.clone();
        past_end[2] = 3;
        let mut flipped = bytes.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let truncated = bytes[..bytes.len() - 1].to_vec();
        for bad in [past_end, flipped, truncated] {
            let key = SecretKey::from_bytes(id, bad);
            assert!(matches!(dsa.key_state(&key), Err(Error::InvalidKey(_))));
            assert!(matches!(dsa.sign(key, b"x"), Err(Error::InvalidKey(_))));
        }
        let bad_pk = PublicKey::from_bytes(id, vec![4u8; 33]);
        assert!(matches!(
            dsa.public_depth(&bad_pk),
            Err(Error::InvalidKey(_))
        ));
    }

    /// Keys carry their depth: a scheme constructed for one depth signs and
    /// verifies keys of another.
    #[test]
    fn sign_and_verify_follow_the_key_depth() {
        let deep = lamport_merkle_sha3_256(MerkleDepth::D3);
        let shallow = lamport_merkle_sha3_256(MerkleDepth::D1);
        let kp = deep.generate(&mut rng()).unwrap();
        let (sig, next) = shallow.sign(kp.secret, b"m").unwrap();
        deep.verify(&kp.public, b"m", &sig).unwrap();
        shallow.verify(&kp.public, b"m", &sig).unwrap();
        assert_eq!(shallow.key_state(&next.unwrap()).unwrap().remaining, 7);
    }

    #[test]
    fn provider_constructs_default_depth() {
        let p = SoftwareProvider::new();
        for id in ALGORITHMS {
            assert!(p.stateful_dsa_algorithms().contains(&id));
            let dsa = p.stateful_dsa(id).unwrap();
            assert_eq!(dsa.capacity(), MerkleDepth::D3.capacity());
        }
    }

    /// Pins the Merkle encodings (public key, fresh secret, signature,
    /// successor secret) per digest under a fixed RNG stream.
    #[test]
    fn encodings_are_pinned() {
        let mut got = Vec::new();
        for (seed, id) in (1u64..).zip(ALGORITHMS) {
            let dsa: std::sync::Arc<dyn MerkleStatefulDsa> = by_id(id, MerkleDepth::D1).unwrap();
            let kp = dsa.generate(&mut SplitMix(seed)).unwrap();
            let sk = fingerprint(kp.secret.bytes_for(id).unwrap());
            let (sig, next) = dsa.sign(kp.secret, b"meliora merkle pin").unwrap();
            got.push(format!(
                "{id} {} {sk} {} {}",
                fingerprint(kp.public.as_bytes()),
                fingerprint(&sig),
                fingerprint(next.unwrap().bytes_for(id).unwrap())
            ));
        }
        // Regression pins captured from lamport_signature_plus 0.5.0; they
        // are not independent vectors.
        let expected: &[&str] = &[
            "Lamport-Merkle-SHA2-256 ea7eeb3ad561337dd9f0e1bab5563f2f 4dfd24a045871e995ae5647afee9a79e a1cbeca2cc94ea047c279e7cf24acd63 4f60cb384e9f36a7756579bde9e4a45d",
            "Lamport-Merkle-SHA2-384 f4ab0848774fade74398749af7fe305c be1dda274e41aa407e394c21533743f8 f3f96b5a5522c96e2b73297b2d1e1411 e46cc68bb1b8d89e818b80648f812537",
            "Lamport-Merkle-SHA2-512 48675ca8cfed363eab4fc41fb04103d1 59d2825cd2acc7a73bfee0047be1afef 1f4ed303f66b833d8885330c2b42109a 9cd64a3ce81ce55b7144aeb84a25bce8",
            "Lamport-Merkle-SHA3-256 4c85a07f136ca61a7248c09bc2212a3c 4e36ad3f727461d10c899139b63c5072 25e9cf2dfea2935c067c6a21df14d8da 124848c17fecba5a268a8dd02799e045",
            "Lamport-Merkle-SHA3-384 cecd289fe9c02ed353b851b8561290de 33b35598c9f86043896f8514f88f5a7f a6b7be011de3170d018e9bd9f48adf2e 370cb6985d6a6eeab25f89a5bf8940ee",
            "Lamport-Merkle-SHA3-512 d6accc82d524a9262c7d0cf96a745bb9 3cd8494a15389998b7ce5f136d4a1ec1 3eea0a84b50d1400812c0b07be6a103e 74baa6765f93802c0b3482256bc2e177",
            "Lamport-Merkle-BLAKE2b-512 1e2afed47c61609bef1966179e2cdad8 e3c3f35cbb06f5c320e257501aa1064d 7706b61286cc30ffbd132f2988a87adf 74840444ce84f6bf4beca1a14f359073",
            "Lamport-Merkle-BLAKE2s-256 ca60d82be1012dfcca177d1830538aba ae808b34f6e354406af8f769814e9867 adcf0567068cbed533d57af67e3bcf27 cadfc72f7573ff8a2f54db6d72d26bef",
            "Lamport-Merkle-BLAKE3-256 c9f44c05ffbfbaeed320d5b7fce4bdf9 0ca0a4c2a73f9deeb6e733fd3e808090 ea3f9203c1a71ed977db29d3afc2e8e9 f1d2dfafe0d61ce166323e2238affd48",
            "Lamport-Merkle-SHAKE128 adbc3d1bc1e894685c8b71dfefa4059c 3047225072d840bc0fa2521c28c500e1 6e095a1b4ce74cfb5d87fd5109b91068 a8c62e66c9c3a4e697a87a90a10eee1f",
            "Lamport-Merkle-SHAKE256 466f43a0a82c4a342d15d030a57ab7bc ad08b27bd0e8551baff3c6381c41c752 7c5b308ea53779ff433ffa5e0621baf4 31da760ea473edcb1db62e207e5c5d48",
        ];
        assert_eq!(got, expected, "{got:#?}");
    }
}

#[cfg(feature = "xmss")]
mod xmss {
    use super::*;
    use meliora::schemes::xmss::{ALGORITHMS, XMSS_SHA2_10_256, by_id};

    #[test]
    fn stateful_sign_advances_and_verifies() {
        let dsa = by_id(XMSS_SHA2_10_256).unwrap();
        assert_eq!(dsa.capacity(), 1024);
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora xmss stateful";
        let (sig1, next) = dsa.sign(kp.secret, msg).unwrap();
        let state2 = next.expect("xmss must return advanced state");
        dsa.verify(&kp.public, msg, &sig1).unwrap();
        // Sign again from the ADVANCED state: different leaf, different
        // signature, still verifies under the same public key.
        let (sig2, next2) = dsa.sign(state2, msg).unwrap();
        assert!(next2.is_some());
        assert_ne!(sig1, sig2);
        dsa.verify(&kp.public, msg, &sig2).unwrap();
        assert!(dsa.verify(&kp.public, b"other", &sig2).is_err());
    }

    #[test]
    fn all_parameter_sets_constructible() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            assert_eq!(dsa.info().id, id);
            assert!(dsa.capacity() >= 1024, "{id}");
        }
    }
}

#[cfg(feature = "frost")]
mod frostdkg {
    use super::*;
    use meliora::schemes::frostdkg::{ALGORITHMS, FROST_DKG_P256, by_id};
    use meliora::threshold::{DkgDestination, DkgParticipant, DkgStatus};

    /// Drive a full in-process t-of-n DKG: advance every participant,
    /// route every emitted message, repeat until all complete.
    fn run_dkg(
        engine: &dyn meliora::threshold::Dkg,
        threshold: u16,
        limit: u16,
    ) -> Vec<(meliora::PublicKey, meliora::threshold::KeyShare)> {
        let mut participants: Vec<Box<dyn DkgParticipant>> = (1..=limit)
            .map(|id| {
                engine
                    .new_participant(id, threshold, limit, &mut rng())
                    .unwrap()
            })
            .collect();
        let mut done = vec![false; participants.len()];
        for _round in 0..8 {
            if done.iter().all(|d| *d) {
                break;
            }
            let mut deliveries: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            for p in participants.iter_mut() {
                if done[(p.id() - 1) as usize] {
                    continue;
                }
                match p.advance().unwrap() {
                    DkgStatus::Complete => done[(p.id() - 1) as usize] = true,
                    DkgStatus::InProgress(msgs) => {
                        for m in msgs {
                            let DkgDestination::Peer(to) = m.to else {
                                panic!("frost engine expands broadcasts");
                            };
                            deliveries.push((p.id(), to, m.payload));
                        }
                    }
                }
            }
            for (from, to, payload) in deliveries {
                participants[(to - 1) as usize]
                    .receive(from, &payload)
                    .unwrap();
            }
        }
        assert!(done.iter().all(|d| *d), "DKG did not complete");
        participants
            .into_iter()
            .map(|p| p.finish().unwrap())
            .collect()
    }

    #[test]
    fn two_of_three_dkg_agrees_on_group_key() {
        let engine = by_id(FROST_DKG_P256).unwrap();
        let outputs = run_dkg(engine.as_ref(), 2, 3);
        assert_eq!(outputs.len(), 3);
        let group_pk = outputs[0].0.as_bytes().to_vec();
        for (pk, share) in &outputs {
            assert_eq!(pk.as_bytes(), group_pk.as_slice(), "group key mismatch");
            assert!(share.participant >= 1 && share.participant <= 3);
        }
        // Shares must be pairwise distinct secrets.
        let s: Vec<_> = outputs
            .iter()
            .map(|(_, ks)| ks.share.bytes_for(FROST_DKG_P256).unwrap().to_vec())
            .collect();
        assert_ne!(s[0], s[1]);
        assert_ne!(s[1], s[2]);
        assert_ne!(s[0], s[2]);
    }

    #[test]
    fn all_engines_constructible() {
        for id in ALGORITHMS {
            let engine = by_id(id).unwrap();
            assert_eq!(engine.algorithm(), id);
            // Invalid parameters are rejected.
            assert!(engine.new_participant(0, 2, 3, &mut rng()).is_err());
            assert!(engine.new_participant(1, 4, 3, &mut rng()).is_err());
        }
    }

    #[test]
    fn dkg_shares_flow_into_threshold_signing() {
        use meliora::SecretKey;
        use meliora::schemes::frostsign;
        use meliora::threshold::KeyShare;

        // Dealerless keygen via the DKG engine…
        let engine = by_id(FROST_DKG_P256).unwrap();
        let outputs = run_dkg(engine.as_ref(), 2, 3);
        let group_pk_bytes = outputs[0].0.as_bytes().to_vec();

        // …re-tagged for the signing engine (same raw-scalar share format).
        let sign_id = frostsign::FROST_P256;
        let group = meliora::PublicKey::from_bytes(sign_id, group_pk_bytes);
        let shares: Vec<KeyShare> = outputs
            .iter()
            .map(|(_, ks)| KeyShare {
                participant: ks.participant,
                share: SecretKey::from_bytes(
                    sign_id,
                    ks.share.bytes_for(FROST_DKG_P256).unwrap().to_vec(),
                ),
            })
            .collect();

        let t = frostsign::by_id(sign_id).unwrap();
        let verifying_shares = shares
            .iter()
            .map(|share| t.verifying_share(share).unwrap())
            .collect();
        let public_package =
            meliora::threshold::ThresholdPublicKeyPackage::new(group, 2, verifying_shares).unwrap();
        let msg = b"meliora threshold signature";
        let signers = &shares[..2];

        // Round 1: both signers commit.
        let mut coms = Vec::new();
        let mut nonces = Vec::new();
        for ks in signers {
            let c = t.commit(ks, &mut rng()).unwrap();
            coms.push((c.participant, c.commitment.clone()));
            nonces.push((c.participant, c.nonce));
        }

        // Round 2: partial signatures.
        let mut partials = Vec::new();
        for (ks, (_, nonce)) in signers.iter().zip(nonces) {
            partials.push(
                t.partial_sign(ks, &public_package, nonce, &coms, msg)
                    .unwrap(),
            );
        }

        // Combine and verify — and reject a tampered message.
        let sig = t.combine(&public_package, &coms, &partials, msg).unwrap();
        t.verify(public_package.group_key(), msg, &sig).unwrap();
        assert!(
            t.verify(public_package.group_key(), b"other message", &sig)
                .is_err()
        );
    }

    #[test]
    fn dealer_path_signs_too() {
        use meliora::schemes::frostsign::{FROST_SECP256K1, by_id as sign_by_id};
        let t = sign_by_id(FROST_SECP256K1).unwrap();
        let (public_package, shares) = t.deal(2, 3, &mut rng()).unwrap();
        assert_eq!(shares.len(), 3);
        let msg = b"meliora dealer threshold";
        let signers = &shares[..2];
        let mut coms = Vec::new();
        let mut nonces = Vec::new();
        for ks in signers {
            let c = t.commit(ks, &mut rng()).unwrap();
            coms.push((c.participant, c.commitment.clone()));
            nonces.push(c.nonce);
        }
        let mut partials = Vec::new();
        for (ks, nonce) in signers.iter().zip(nonces) {
            partials.push(
                t.partial_sign(ks, &public_package, nonce, &coms, msg)
                    .unwrap(),
            );
        }
        let sig = t.combine(&public_package, &coms, &partials, msg).unwrap();
        t.verify(public_package.group_key(), msg, &sig).unwrap();
    }

    #[test]
    fn malformed_or_insufficient_partials_are_rejected_without_panicking() {
        use meliora::schemes::frostsign::{FROST_P256, by_id as sign_by_id};
        use meliora::threshold::PartialSignature;

        let t = sign_by_id(FROST_P256).unwrap();
        let (public_package, shares) = t.deal(2, 3, &mut rng()).unwrap();
        let msg = b"malformed FROST partial";
        let c = t.commit(&shares[0], &mut rng()).unwrap();
        let commitments = vec![(c.participant, c.commitment)];
        let malformed = [
            PartialSignature {
                participant: shares[0].participant,
                share: vec![0u8; 31],
            },
            PartialSignature {
                participant: shares[1].participant,
                share: vec![0u8; 32],
            },
        ];
        assert!(
            t.combine(&public_package, &commitments, &malformed, msg)
                .is_err()
        );
    }
}

#[cfg(all(feature = "serde", feature = "ed25519", feature = "ml-kem"))]
mod serde_matrix {
    use meliora::schemes::{ed25519, mlkem};
    use meliora::{Dsa, DsaInfo, Kem, KemInfo, PublicKey};

    fn sample() -> (PublicKey, KemInfo, DsaInfo) {
        let pk = PublicKey::from_bytes(ed25519::ED25519, vec![7u8; 32]);
        let kem_info = mlkem::MlKem768Scheme.info();
        let dsa_info = ed25519::Ed25519.info();
        (pk, kem_info, dsa_info)
    }

    /// One roundtrip assertion per format, per type — the serde format matrix:
    /// postcard, cbor, json, toml, yaml.
    macro_rules! matrix {
        ($value:expr, $ty:ty) => {{
            let v = $value;
            let bytes = postcard::to_allocvec(&v).unwrap();
            assert_eq!(postcard::from_bytes::<$ty>(&bytes).unwrap(), v, "postcard");
            let cbor = serde_cbor_2::to_vec(&v).unwrap();
            assert_eq!(serde_cbor_2::from_slice::<$ty>(&cbor).unwrap(), v, "cbor");
            let json = serde_json::to_string(&v).unwrap();
            assert_eq!(serde_json::from_str::<$ty>(&json).unwrap(), v, "json");
            let toml_s = toml::to_string(&v).unwrap();
            assert_eq!(toml::from_str::<$ty>(&toml_s).unwrap(), v, "toml");
            let yaml = yaml_serde::to_string(&v).unwrap();
            assert_eq!(yaml_serde::from_str::<$ty>(&yaml).unwrap(), v, "yaml");
        }};
    }

    #[test]
    fn public_key_roundtrips_all_formats() {
        let (pk, _, _) = sample();
        matrix!(pk, PublicKey);
    }

    #[test]
    fn kem_info_roundtrips_all_formats() {
        let (_, info, _) = sample();
        matrix!(info, KemInfo);
    }

    #[test]
    fn dsa_info_roundtrips_all_formats() {
        let (_, _, info) = sample();
        matrix!(info, DsaInfo);
    }

    #[cfg(feature = "x25519")]
    #[test]
    fn nike_info_roundtrips_all_formats() {
        use meliora::{Nike, NikeInfo};
        let info = meliora::schemes::x25519::X25519Nike.info();
        matrix!(info, NikeInfo);
    }

    #[cfg(feature = "lamport")]
    #[test]
    fn merkle_lamport_public_key_and_info_roundtrip_all_formats() {
        use meliora::StatefulDsa;
        use meliora::schemes::lamport_merkle::{
            LAMPORT_MERKLE_SHA3_256, MerkleDepth, lamport_merkle_sha3_256,
        };
        let pk = PublicKey::from_bytes(LAMPORT_MERKLE_SHA3_256, vec![3u8; 33]);
        matrix!(pk, PublicKey);
        matrix!(lamport_merkle_sha3_256(MerkleDepth::D3).info(), DsaInfo);
    }

    #[test]
    fn unknown_algorithm_rejected_on_deserialize() {
        let err = serde_json::from_str::<PublicKey>(r#"{"alg":"NoSuchAlgorithm","bytes":[1,2,3]}"#)
            .unwrap_err();
        assert!(err.to_string().contains("unknown algorithm"));
    }
}

#[cfg(feature = "fn-dsa")]
mod fndsa {
    use super::*;
    use meliora::Error;
    use meliora::schemes::fndsa::{ALGORITHMS, FN_DSA_512, by_id};

    #[test]
    fn sign_verify_roundtrip_512() {
        let dsa = by_id(FN_DSA_512).unwrap();
        let info = dsa.info();
        assert!(info.suf_cma);
        let kp = dsa.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let msg = b"meliora fn-dsa roundtrip";
        let sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_eq!(sig.len(), info.signature_len);
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert_eq!(dsa.public_key(&kp.secret).unwrap(), kp.public);
        // Randomized signing: two signatures over one message differ.
        let sig2 = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        assert_ne!(sig, sig2);
    }

    #[test]
    fn tampered_signature_fails() {
        let dsa = by_id(FN_DSA_512).unwrap();
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora fn-dsa tamper";
        let mut sig = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        sig[40] ^= 0x01;
        assert!(matches!(
            dsa.verify(&kp.public, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn both_parameter_sets_constructible() {
        for id in ALGORITHMS {
            let dsa = by_id(id).unwrap();
            assert_eq!(dsa.info().id, id);
        }
    }
}

#[test]
fn provider_lists_match_features() {
    let p = SoftwareProvider::new();
    let kems = p.kem_algorithms();
    let dsas = p.dsa_algorithms();

    #[cfg(feature = "x25519")]
    assert!(
        kems.iter()
            .any(|a| a.as_str() == "DHKEM-X25519-HKDF-SHA256")
    );
    #[cfg(feature = "frodo-kem")]
    assert_eq!(
        kems.iter()
            .filter(|a| a.as_str().starts_with("FrodoKEM"))
            .count(),
        6
    );
    #[cfg(feature = "ed25519")]
    assert!(dsas.iter().any(|a| a.as_str() == "Ed25519"));
    #[cfg(feature = "mayo")]
    assert_eq!(
        dsas.iter()
            .filter(|a| a.as_str().starts_with("MAYO"))
            .count(),
        4
    );
    #[cfg(feature = "ml-kem")]
    assert_eq!(
        kems.iter()
            .filter(|a| a.as_str().starts_with("ML-KEM"))
            .count(),
        3
    );
    #[cfg(feature = "ml-dsa")]
    assert_eq!(
        dsas.iter()
            .filter(|a| a.as_str().starts_with("ML-DSA"))
            .count(),
        3
    );
    #[cfg(feature = "ecdsa")]
    assert_eq!(
        dsas.iter()
            .filter(|a| a.as_str().starts_with("ECDSA"))
            .count(),
        4
    );

    for id in kems {
        assert!(
            p.kem(id).is_some(),
            "provider advertises {id} but cannot construct it"
        );
        assert_eq!(p.kem(id).unwrap().info().id, id);
    }
    for id in dsas {
        assert!(
            p.dsa(id).is_some(),
            "provider advertises {id} but cannot construct it"
        );
        assert_eq!(p.dsa(id).unwrap().info().id, id);
    }

    assert!(p.kem(meliora::AlgorithmId::new("NoSuchKem")).is_none());
    assert!(p.dsa(meliora::AlgorithmId::new("NoSuchDsa")).is_none());

    for id in p.stateful_dsa_algorithms() {
        assert!(
            p.stateful_dsa(id).is_some(),
            "provider advertises stateful {id} but cannot construct it"
        );
        assert_eq!(p.stateful_dsa(id).unwrap().info().id, id);
    }
    assert!(
        p.stateful_dsa(meliora::AlgorithmId::new("NoSuchStateful"))
            .is_none()
    );
}

#[cfg(any(
    feature = "x25519",
    feature = "x448",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "k256"
))]
mod nike {
    use super::*;
    use meliora::{Nike, Provider, SoftwareProvider};

    fn check(nike: &dyn Nike) {
        let info = nike.info();
        let a = nike.generate(&mut rng()).unwrap();
        let b = nike.generate(&mut rng()).unwrap();
        assert_eq!(a.public.as_bytes().len(), info.public_key_len);
        assert_eq!(
            a.secret.bytes_for(info.id).unwrap().len(),
            info.secret_key_len
        );
        // Symmetry: agree(a, B) == agree(b, A).
        let ss_ab = nike.agree(&a.secret, &b.public).unwrap();
        let ss_ba = nike.agree(&b.secret, &a.public).unwrap();
        assert_eq!(ss_ab.as_bytes(), ss_ba.as_bytes());
        assert_eq!(ss_ab.len(), info.shared_secret_len);
        // Public derivation matches the generated public key.
        assert_eq!(nike.public_key(&a.secret).unwrap(), a.public);
    }

    #[test]
    fn all_enabled_nikes_agree_symmetrically() {
        let p = SoftwareProvider::new();
        let ids = p.nike_algorithms();
        assert!(!ids.is_empty());
        for id in ids {
            let nike = p.nike(id).unwrap();
            check(nike.as_ref());
        }
    }

    #[cfg(feature = "x25519")]
    #[test]
    fn x25519_rejects_non_contributory_peer() {
        use meliora::PublicKey;
        use meliora::schemes::x25519::{X25519, X25519Nike};
        let kp = X25519Nike.generate(&mut rng()).unwrap();
        // The all-zero point is low-order: DH yields all-zero output.
        let zero = PublicKey::from_bytes(X25519, vec![0u8; 32]);
        assert!(matches!(
            X25519Nike.agree(&kp.secret, &zero),
            Err(meliora::Error::NonContributory)
        ));
    }

    #[cfg(feature = "x448")]
    #[test]
    fn x448_rejects_non_contributory_peer() {
        use meliora::PublicKey;
        use meliora::schemes::x448::{X448, X448Nike};
        let kp = X448Nike.generate(&mut rng()).unwrap();
        let zero = PublicKey::from_bytes(X448, vec![0u8; 56]);
        assert!(matches!(
            X448Nike.agree(&kp.secret, &zero),
            Err(meliora::Error::NonContributory)
        ));
    }

    /// Differential: `agree` must equal the backend crate's native DH on the
    /// same keys — this pins the ECIES migration to the pre-migration math.
    #[cfg(feature = "x25519")]
    #[test]
    fn x25519_agree_matches_backend() {
        use meliora::schemes::x25519::{X25519, X25519Nike};
        let a = X25519Nike.generate(&mut rng()).unwrap();
        let b = X25519Nike.generate(&mut rng()).unwrap();
        let ss = X25519Nike.agree(&a.secret, &b.public).unwrap();
        let sk: [u8; 32] = a.secret.bytes_for(X25519).unwrap().try_into().unwrap();
        let pk: [u8; 32] = b.public.as_bytes().try_into().unwrap();
        let native =
            x25519_dalek::StaticSecret::from(sk).diffie_hellman(&x25519_dalek::PublicKey::from(pk));
        assert_eq!(ss.as_bytes(), native.as_bytes());
    }

    #[cfg(feature = "x448")]
    #[test]
    fn x448_agree_matches_backend() {
        use ed448_goldilocks_plus::x448;
        use meliora::schemes::x448::{X448, X448Nike};
        let a = X448Nike.generate(&mut rng()).unwrap();
        let b = X448Nike.generate(&mut rng()).unwrap();
        let ss = X448Nike.agree(&a.secret, &b.public).unwrap();
        let sk: [u8; 56] = a.secret.bytes_for(X448).unwrap().try_into().unwrap();
        let pk: [u8; 56] = b.public.as_bytes().try_into().unwrap();
        let native = x448::StaticSecret::from(sk).diffie_hellman(&x448::PublicKey::from(pk));
        assert_eq!(ss.as_bytes(), native.as_bytes());
    }

    macro_rules! weierstrass_differential {
        ($name:ident, $curve:ident, $id:path, $nike:expr) => {
            #[test]
            fn $name() {
                let a = $nike.generate(&mut rng()).unwrap();
                let b = $nike.generate(&mut rng()).unwrap();
                let ss = $nike.agree(&a.secret, &b.public).unwrap();
                let sk = $curve::SecretKey::from_slice(a.secret.bytes_for($id).unwrap()).unwrap();
                let pk = $curve::PublicKey::from_sec1_bytes(b.public.as_bytes()).unwrap();
                let native = $curve::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                assert_eq!(ss.as_bytes(), native.raw_secret_bytes().as_slice());
                // Fixed-width output: no leading-zero stripping.
                assert_eq!(ss.len(), $nike.info().shared_secret_len);
            }
        };
    }

    #[cfg(feature = "p256")]
    weierstrass_differential!(
        p256_agree_matches_backend,
        p256,
        meliora::schemes::ecdh::ECDH_P256,
        meliora::schemes::ecdh::EcdhP256
    );
    #[cfg(feature = "p384")]
    weierstrass_differential!(
        p384_agree_matches_backend,
        p384,
        meliora::schemes::ecdh::ECDH_P384,
        meliora::schemes::ecdh::EcdhP384
    );
    #[cfg(feature = "p521")]
    weierstrass_differential!(
        p521_agree_matches_backend,
        p521,
        meliora::schemes::ecdh::ECDH_P521,
        meliora::schemes::ecdh::EcdhP521
    );
    #[cfg(feature = "k256")]
    weierstrass_differential!(
        secp256k1_agree_matches_backend,
        k256,
        meliora::schemes::ecdh::ECDH_SECP256K1,
        meliora::schemes::ecdh::EcdhSecp256k1
    );

    #[cfg(feature = "serde")]
    #[test]
    fn nike_names_resolve_in_lookup() {
        // AlgorithmId deserialization goes through schemes::lookup; a Nike
        // name must resolve for serde round-trips of Nike-tagged keys.
        let p = SoftwareProvider::new();
        for id in p.nike_algorithms() {
            let json = format!("\"{}\"", id.as_str());
            let back: meliora::AlgorithmId = serde_json::from_str(&json).unwrap();
            assert_eq!(back, id);
        }
    }
}

#[cfg(any(feature = "ml-dsa", feature = "ml-kem", feature = "ecdsa"))]
mod policy {
    use meliora::{Policy, Provider, SoftwareProvider};

    /// The exact deployment question behind this helper: ML-DSA-44 is level 2
    /// and stays available in the build, but a level-3 floor must exclude it
    /// while keeping 65/87.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn level_floor_gates_mldsa44() {
        use meliora::schemes::mldsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
        let p = SoftwareProvider::new();
        let policy = Policy::new().with_min_nist_level(3);
        let permitted = p.dsa_algorithms_permitted(&policy);
        assert!(!permitted.contains(&ML_DSA_44));
        assert!(permitted.contains(&ML_DSA_65));
        assert!(permitted.contains(&ML_DSA_87));
        assert!(matches!(
            p.dsa_permitted(ML_DSA_44, &policy),
            Err(meliora::Error::PolicyRejected(id)) if id == ML_DSA_44
        ));
        assert!(p.dsa_permitted(ML_DSA_65, &policy).is_ok());
        // Permissive default keeps 44.
        assert!(
            p.dsa_algorithms_permitted(&Policy::new())
                .contains(&ML_DSA_44)
        );
    }

    /// SUF-CMA-only excludes malleable-signature schemes (ECDSA) while
    /// keeping strongly unforgeable ones.
    #[cfg(all(feature = "ecdsa", feature = "ml-dsa"))]
    #[test]
    fn suf_cma_only_excludes_ecdsa() {
        use meliora::schemes::ecdsa::ECDSA_P256;
        use meliora::schemes::mldsa::ML_DSA_65;
        let p = SoftwareProvider::new();
        let policy = Policy::new().require_suf_cma();
        let permitted = p.dsa_algorithms_permitted(&policy);
        assert!(!permitted.contains(&ECDSA_P256));
        assert!(permitted.contains(&ML_DSA_65));
    }

    /// A level floor excludes classical KEMs unless classical is explicitly
    /// permitted (the hybrid-deployment escape hatch).
    #[cfg(all(feature = "ml-kem", feature = "x25519"))]
    #[test]
    fn classical_kems_gated_by_level_floor() {
        use meliora::schemes::mlkem::ML_KEM_768;
        use meliora::schemes::x25519::DHKEM_X25519_HKDF_SHA256;
        let p = SoftwareProvider::new();
        let strict = Policy::new().with_min_nist_level(1);
        let permitted = p.kem_algorithms_permitted(&strict);
        assert!(!permitted.contains(&DHKEM_X25519_HKDF_SHA256));
        assert!(permitted.contains(&ML_KEM_768));
        assert!(matches!(
            p.kem_permitted(DHKEM_X25519_HKDF_SHA256, &strict),
            Err(meliora::Error::PolicyRejected(id)) if id == DHKEM_X25519_HKDF_SHA256
        ));
        assert!(p.kem_permitted(ML_KEM_768, &strict).is_ok());

        let hybrid_friendly = Policy::new().with_min_nist_level(1).permitting_classical();
        let permitted = p.kem_algorithms_permitted(&hybrid_friendly);
        assert!(permitted.contains(&DHKEM_X25519_HKDF_SHA256));
        assert!(permitted.contains(&ML_KEM_768));
    }
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
mod prehash {
    use super::*;

    /// ECDSA pre-hash is the normal mode: prehash signatures equal (RFC
    /// 6979 deterministic) and cross-verify with the plain Dsa methods.
    #[cfg(feature = "p256")]
    #[test]
    fn ecdsa_prehash_is_pure_mode() {
        use meliora::schemes::ecdsa::EcdsaP256;
        use meliora::{Dsa as _, DsaPrehash as _};
        use sha2::{Digest, Sha256};
        let dsa = EcdsaP256;
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"large document stand-in";
        let digest = Sha256::digest(msg);

        let pure = dsa.sign(&kp.secret, msg, &mut rng()).unwrap();
        let pre = dsa.sign_prehash(&kp.secret, &digest, &mut rng()).unwrap();
        assert_eq!(pure, pre);
        dsa.verify_prehash(&kp.public, &digest, &pure).unwrap();
        dsa.verify(&kp.public, msg, &pre).unwrap();
    }

    /// RSA-PSS pre-hash signatures cross-verify with the plain methods
    /// (salted, so bytes differ run to run).
    #[cfg(feature = "rsa")]
    #[test]
    fn rsa_pss_prehash_cross_verifies() {
        use meliora::schemes::rsa::{RSA_2048_PSS, dsa_by_id};
        use meliora::{Provider, SoftwareProvider};
        use sha2::{Digest, Sha256};
        let p = SoftwareProvider::new();
        let dsa = dsa_by_id(RSA_2048_PSS).unwrap();
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"large document stand-in";
        let digest = Sha256::digest(msg);

        let pre = p
            .dsa_prehash(RSA_2048_PSS)
            .unwrap()
            .sign_prehash(&kp.secret, &digest, &mut rng())
            .unwrap();
        dsa.verify(&kp.public, msg, &pre).unwrap();
        p.dsa_prehash(RSA_2048_PSS)
            .unwrap()
            .verify_prehash(&kp.public, &digest, &pre)
            .unwrap();
    }
}
