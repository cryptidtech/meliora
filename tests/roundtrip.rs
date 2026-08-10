// SPDX-License-Identifier: Apache-2.0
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
    feature = "k256",
    feature = "sntrup-kem",
    feature = "slh-dsa",
    feature = "hqc-kem",
    feature = "ed448",
    feature = "rsa",
    feature = "bls",
    feature = "lamport",
    feature = "xmss",
    feature = "frost",
    feature = "mceliece-kem",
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
    feature = "k256",
    feature = "sntrup-kem",
    feature = "slh-dsa",
    feature = "hqc-kem",
    feature = "ed448",
    feature = "rsa",
    feature = "bls",
    feature = "lamport",
    feature = "xmss",
    feature = "frost",
    feature = "mceliece-kem",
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
    use meliora::Error;
    use meliora::schemes::rsa::{RSA_2048_OAEP, RSA_2048_PSS, dsa_by_id, kem_by_id};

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
    }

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
        let mut bad = s1.clone();
        bad[0] ^= 0x01;
        assert!(dsa.verify(&kp.public, msg, &bad).is_err());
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
}

#[cfg(feature = "lamport")]
mod lamport {
    use super::*;
    use meliora::StatefulDsa;
    use meliora::schemes::lamport::{LAMPORT_SHA256, LamportSha256};

    #[test]
    fn one_time_sign_verify() {
        let dsa = LamportSha256;
        assert_eq!(dsa.capacity(), 1);
        let kp = dsa.generate(&mut rng()).unwrap();
        let msg = b"meliora lamport one-time";
        let (sig, next) = dsa.sign(kp.secret, msg).unwrap();
        // One-time: no successor state.
        assert!(next.is_none());
        dsa.verify(&kp.public, msg, &sig).unwrap();
        assert!(dsa.verify(&kp.public, b"other", &sig).is_err());
        let _ = LAMPORT_SHA256;
    }

    #[test]
    fn threshold_two_of_three_one_shot() {
        use meliora::schemes::lamport::LamportThresholdSha256;
        use meliora::threshold::OneShotThresholdDsa;
        let t = LamportThresholdSha256;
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
        t.verify(&group, msg, &sig).unwrap();
        assert!(t.verify(&group, b"other", &sig).is_err());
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
            .take(2)
            .map(|(_, ks)| KeyShare {
                participant: ks.participant,
                share: SecretKey::from_bytes(
                    sign_id,
                    ks.share.bytes_for(FROST_DKG_P256).unwrap().to_vec(),
                ),
            })
            .collect();

        let t = frostsign::by_id(sign_id).unwrap();
        let msg = b"meliora threshold signature";

        // Round 1: both signers commit.
        let mut coms = Vec::new();
        let mut nonces = Vec::new();
        for ks in &shares {
            let c = t.commit(ks, &mut rng()).unwrap();
            coms.push((c.participant, c.commitment.clone()));
            nonces.push((c.participant, c.nonce));
        }

        // Round 2: partial signatures.
        let mut partials = Vec::new();
        for (ks, (_, nonce)) in shares.iter().zip(nonces) {
            partials.push(t.partial_sign(ks, &group, nonce, &coms, msg).unwrap());
        }

        // Combine and verify — and reject a tampered message.
        let sig = t.combine(&group, &coms, &partials, msg).unwrap();
        t.verify(&group, msg, &sig).unwrap();
        assert!(t.verify(&group, b"other message", &sig).is_err());
    }

    #[test]
    fn dealer_path_signs_too() {
        use meliora::schemes::frostsign::{FROST_SECP256K1, by_id as sign_by_id};
        let t = sign_by_id(FROST_SECP256K1).unwrap();
        let (group, shares) = t.deal(2, 3, &mut rng()).unwrap();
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
            partials.push(t.partial_sign(ks, &group, nonce, &coms, msg).unwrap());
        }
        let sig = t.combine(&group, &coms, &partials, msg).unwrap();
        t.verify(&group, msg, &sig).unwrap();
    }
}

#[cfg(feature = "mceliece-kem")]
mod mceliece {
    use super::*;
    use meliora::schemes::mceliece::{algorithms, by_id};

    #[test]
    fn encap_decap_roundtrip_smallest_fast_set() {
        // 348864f: smallest keys, fast keygen — keeps the test tractable.
        let id = algorithms()
            .into_iter()
            .find(|a| a.as_str().contains("348864f"))
            .expect("348864f enabled in default backend build");
        let kem = by_id(id).unwrap();
        let info = kem.info();
        let kp = kem.generate(&mut rng()).unwrap();
        assert_eq!(kp.public.as_bytes().len(), info.public_key_len);
        let (ct, ss_sender) = kem.encapsulate(&kp.public, &mut rng()).unwrap();
        assert_eq!(ct.len(), info.ciphertext_len);
        let ss_recipient = kem.decapsulate(&kp.secret, &ct).unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
        assert_eq!(ss_sender.len(), info.shared_secret_len);
    }

    #[test]
    fn all_enabled_sets_constructible() {
        let ids = algorithms();
        assert!(!ids.is_empty());
        for id in ids {
            let kem = by_id(id).unwrap();
            assert_eq!(kem.info().id, id);
            assert!(kem.info().claimed_nist_level.is_some());
        }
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
        3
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
