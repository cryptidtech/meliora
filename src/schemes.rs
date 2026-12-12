// SPDX-License-Identifier: MIT OR Apache-2.0
//! Concrete scheme implementations, one cargo feature per scheme.
//!
//! The core crate compiles with no scheme dependencies; each module below is
//! an adapter from a specific implementation crate onto the Meliora traits.

#[cfg(feature = "ed25519")]
pub mod ed25519;

#[cfg(feature = "frodo-kem")]
pub mod frodokem;

#[cfg(feature = "fn-dsa")]
pub mod fndsa;

#[cfg(feature = "frost")]
pub mod frostdkg;

#[cfg(feature = "frost")]
pub mod frostsign;

#[cfg(feature = "mayo")]
pub mod mayo;

#[cfg(any(feature = "p256", feature = "p384", feature = "k256", feature = "p521"))]
pub mod ecdsa;

#[cfg(any(feature = "p256", feature = "p384", feature = "p521", feature = "k256"))]
pub mod ecdh;

#[cfg(feature = "ml-kem")]
pub mod mlkem;

#[cfg(feature = "ml-dsa")]
pub mod mldsa;

#[cfg(any(feature = "x25519", feature = "p256", feature = "p384"))]
pub(crate) mod hpke;

#[cfg(feature = "p256")]
pub mod p256kem;

#[cfg(feature = "p384")]
pub mod p384kem;

#[cfg(feature = "hybrid")]
pub mod hybrid;

#[cfg(feature = "hybrid")]
pub mod xwing;

#[cfg(feature = "bls")]
pub mod bls;

#[cfg(feature = "ed448")]
pub mod ed448;

#[cfg(feature = "lamport")]
pub mod lamport;

#[cfg(feature = "lamport")]
pub mod lamport_merkle;

#[cfg(feature = "xmss")]
pub mod xmss;

#[cfg(feature = "hqc-kem")]
pub mod hqc;

#[cfg(feature = "rsa")]
pub mod rsa;

#[cfg(feature = "slh-dsa")]
pub mod slhdsa;

#[cfg(feature = "sntrup-kem")]
pub mod sntrup;

#[cfg(feature = "x25519")]
pub mod x25519;

#[cfg(feature = "x448")]
pub mod x448;

/// Resolve an algorithm name against everything this build knows.
#[cfg(feature = "serde")]
pub(crate) fn lookup(name: &str) -> Option<crate::AlgorithmId> {
    use crate::Provider;
    let p = crate::SoftwareProvider::new();
    p.kem_algorithms()
        .into_iter()
        .chain(p.dsa_algorithms())
        .chain(p.stateful_dsa_algorithms())
        .chain(p.dkg_algorithms())
        .chain(p.threshold_dsa_algorithms())
        .chain(p.nike_algorithms())
        .find(|a| a.as_str() == name)
}
