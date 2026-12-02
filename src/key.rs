// SPDX-License-Identifier: MIT OR Apache-2.0
//! Key and secret material types shared by all schemes.

use zeroize::Zeroizing;

use crate::Result;
use crate::alg::AlgorithmId;
use crate::error::Error;

/// A shared secret produced by encapsulation or decapsulation.
///
/// The backing bytes are zeroized on drop. The type is deliberately not
/// `Clone`: derive key material from it, don't copy it around.
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// Wrap secret bytes; they will be zeroized on drop.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty (never true for a valid secret).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SharedSecret({} bytes)", self.0.len())
    }
}

/// How secret key material is held.
pub enum KeyMaterial {
    /// Raw key bytes, zeroized on drop. Used by software schemes.
    Bytes(Zeroizing<Vec<u8>>),
    /// A provider-scoped opaque reference (HSM slot, plugin key id, KMS ARN).
    /// The bytes never enter this process; only the owning provider can use
    /// the key.
    Opaque {
        /// Stable identity of the provider which owns the key.
        provider: String,
        /// Provider-local reference (slot, key id, ARN, and so on).
        reference: String,
    },
}

impl core::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bytes(bytes) => write!(f, "Bytes([REDACTED; {} bytes])", bytes.len()),
            Self::Opaque { provider, .. } => f
                .debug_struct("Opaque")
                .field("provider", provider)
                .field("reference", &"[REDACTED]")
                .finish(),
        }
    }
}

/// A secret (decapsulation or signing) key bound to its algorithm.
pub struct SecretKey {
    alg: AlgorithmId,
    material: KeyMaterial,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey")
            .field("alg", &self.alg)
            .field("material", &self.material)
            .finish()
    }
}

impl SecretKey {
    /// Create a secret key from raw bytes; the bytes are zeroized on drop.
    #[must_use]
    pub fn from_bytes(alg: AlgorithmId, bytes: Vec<u8>) -> Self {
        Self {
            alg,
            material: KeyMaterial::Bytes(Zeroizing::new(bytes)),
        }
    }

    /// Create a secret key referring to provider-held material.
    #[must_use]
    pub fn opaque(
        alg: AlgorithmId,
        provider: impl Into<String>,
        reference: impl Into<String>,
    ) -> Self {
        Self {
            alg,
            material: KeyMaterial::Opaque {
                provider: provider.into(),
                reference: reference.into(),
            },
        }
    }

    /// Borrow a provider-held key reference, checking both the algorithm and
    /// owning provider.
    ///
    /// # Errors
    /// [`Error::AlgorithmMismatch`] if the key belongs to another algorithm;
    /// [`Error::ProviderMismatch`] if another provider owns the handle;
    /// [`Error::OpaqueKey`] if the key contains raw bytes instead.
    pub fn opaque_reference_for(&self, operation: AlgorithmId, provider: &str) -> Result<&str> {
        if self.alg != operation {
            return Err(Error::AlgorithmMismatch {
                key: self.alg,
                operation,
            });
        }
        match &self.material {
            KeyMaterial::Opaque {
                provider: owner,
                reference,
            } if owner == provider => Ok(reference),
            KeyMaterial::Opaque {
                provider: owner, ..
            } => Err(Error::ProviderMismatch {
                expected: owner.clone(),
                actual: provider.to_owned(),
            }),
            KeyMaterial::Bytes(_) => Err(Error::OpaqueKey),
        }
    }

    /// Algorithm this key belongs to.
    #[must_use]
    pub fn algorithm(&self) -> AlgorithmId {
        self.alg
    }

    /// How the key material is held.
    #[must_use]
    pub fn material(&self) -> &KeyMaterial {
        &self.material
    }

    /// Borrow raw key bytes, checking the key belongs to `operation`.
    ///
    /// # Errors
    /// [`Error::AlgorithmMismatch`] if the key belongs to another algorithm;
    /// [`Error::OpaqueKey`] if the material is an opaque handle.
    pub fn bytes_for(&self, operation: AlgorithmId) -> Result<&[u8]> {
        if self.alg != operation {
            return Err(Error::AlgorithmMismatch {
                key: self.alg,
                operation,
            });
        }
        match &self.material {
            KeyMaterial::Bytes(b) => Ok(b),
            KeyMaterial::Opaque { .. } => Err(Error::OpaqueKey),
        }
    }
}

/// A public (encapsulation or verifying) key bound to its algorithm.
///
/// Public keys are always exportable bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PublicKey {
    alg: AlgorithmId,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Create a public key from its encoded bytes.
    #[must_use]
    pub fn from_bytes(alg: AlgorithmId, bytes: Vec<u8>) -> Self {
        Self { alg, bytes }
    }

    /// Algorithm this key belongs to.
    #[must_use]
    pub fn algorithm(&self) -> AlgorithmId {
        self.alg
    }

    /// The encoded key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Borrow the key bytes, checking the key belongs to `operation`.
    ///
    /// # Errors
    /// [`Error::AlgorithmMismatch`] if the key belongs to another algorithm.
    pub fn bytes_for(&self, operation: AlgorithmId) -> Result<&[u8]> {
        if self.alg != operation {
            return Err(Error::AlgorithmMismatch {
                key: self.alg,
                operation,
            });
        }
        Ok(&self.bytes)
    }
}

/// A freshly generated keypair.
#[derive(Debug)]
pub struct KeyPair {
    /// The public half.
    pub public: PublicKey,
    /// The secret half.
    pub secret: SecretKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ALG: AlgorithmId = AlgorithmId::new("test-algorithm");

    #[test]
    fn debug_redacts_secret_bytes_and_opaque_references() {
        let raw = SecretKey::from_bytes(TEST_ALG, vec![0xde, 0xad, 0xbe, 0xef]);
        let raw_debug = format!("{raw:?}");
        assert!(raw_debug.contains("REDACTED"));
        assert!(!raw_debug.contains("222"));
        assert!(!raw_debug.contains("173"));

        let opaque = SecretKey::opaque(TEST_ALG, "test-provider", "super-secret-slot");
        let opaque_debug = format!("{opaque:?}");
        assert!(opaque_debug.contains("test-provider"));
        assert!(opaque_debug.contains("REDACTED"));
        assert!(!opaque_debug.contains("super-secret-slot"));
    }

    #[test]
    fn opaque_references_are_provider_scoped() {
        let key = SecretKey::opaque(TEST_ALG, "provider-a", "slot-7");
        assert_eq!(
            key.opaque_reference_for(TEST_ALG, "provider-a").unwrap(),
            "slot-7"
        );
        assert!(matches!(
            key.opaque_reference_for(TEST_ALG, "provider-b"),
            Err(Error::ProviderMismatch { .. })
        ));
    }
}
