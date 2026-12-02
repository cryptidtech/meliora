// SPDX-License-Identifier: MIT OR Apache-2.0
//! Algorithm identifiers and queryable algorithm metadata.
//!
//! Metadata follows the liboqs model: security claims are machine-readable
//! fields, not documentation, so callers can enforce policy at runtime
//! (minimum NIST level, SUF-CMA only, context-string support, …).

use core::fmt;

use std::borrow::Cow;

/// Identifies a concrete algorithm (scheme + parameter set), e.g. `Ed25519`
/// or `FrodoKEM-976-SHAKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlgorithmId(&'static str);

impl AlgorithmId {
    /// Create an identifier from a static name.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }

    /// The algorithm name as a string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Queryable metadata for a KEM algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct KemInfo {
    /// Algorithm identifier.
    pub id: AlgorithmId,
    /// Claimed NIST post-quantum security level (1–5), or `None` for
    /// classical schemes with no post-quantum security claim.
    pub claimed_nist_level: Option<u8>,
    /// Whether the scheme claims IND-CCA2 security.
    pub ind_cca: bool,
    /// The defining specification (RFC, FIPS, or submission document).
    pub standard: Cow<'static, str>,
    /// Encapsulation (public) key length in bytes.
    pub public_key_len: usize,
    /// Decapsulation (secret) key length in bytes.
    pub secret_key_len: usize,
    /// Ciphertext (encapsulated key) length in bytes.
    pub ciphertext_len: usize,
    /// Shared secret length in bytes.
    pub shared_secret_len: usize,
}

/// Queryable metadata for a signature (DSA) algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DsaInfo {
    /// Algorithm identifier.
    pub id: AlgorithmId,
    /// Claimed NIST post-quantum security level (1–5), or `None` for
    /// classical schemes with no post-quantum security claim.
    pub claimed_nist_level: Option<u8>,
    /// Whether the scheme claims EUF-CMA security.
    pub euf_cma: bool,
    /// Whether the scheme claims SUF-CMA (strong unforgeability). Schemes
    /// without it (for example ECDSA) produce malleable signatures.
    pub suf_cma: bool,
    /// Whether the scheme accepts a non-empty context string.
    pub supports_context: bool,
    /// The defining specification (RFC, FIPS, or submission document).
    pub standard: Cow<'static, str>,
    /// Verifying (public) key length in bytes.
    pub public_key_len: usize,
    /// Signing (secret) key length in bytes.
    pub secret_key_len: usize,
    /// Signature length in bytes (maximum, for variable-length schemes).
    pub signature_len: usize,
}

#[cfg(feature = "serde")]
impl serde::Serialize for AlgorithmId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for AlgorithmId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        crate::schemes::lookup(&name).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown algorithm `{name}` in this build"))
        })
    }
}
