// SPDX-License-Identifier: Apache-2.0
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
#[derive(Debug)]
pub enum KeyMaterial {
    /// Raw key bytes, zeroized on drop. Used by software schemes.
    Bytes(Zeroizing<Vec<u8>>),
    /// A provider-scoped opaque reference (HSM slot, plugin key id, KMS ARN).
    /// The bytes never enter this process; only the owning provider can use
    /// the key.
    Opaque(String),
}

/// A secret (decapsulation or signing) key bound to its algorithm.
#[derive(Debug)]
pub struct SecretKey {
    alg: AlgorithmId,
    material: KeyMaterial,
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
    pub fn opaque(alg: AlgorithmId, reference: impl Into<String>) -> Self {
        Self {
            alg,
            material: KeyMaterial::Opaque(reference.into()),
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
            KeyMaterial::Opaque(_) => Err(Error::OpaqueKey),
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
