// SPDX-License-Identifier: MIT OR Apache-2.0
//! Error type shared by all Meliora traits and scheme implementations.

use crate::alg::AlgorithmId;

/// Errors returned by Meliora operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The requested algorithm is not supported by this provider or build.
    #[error("algorithm `{0}` is not supported")]
    UnsupportedAlgorithm(AlgorithmId),

    /// A key for one algorithm was passed to an operation for another.
    #[error("key algorithm mismatch: key is `{key}`, operation is `{operation}`")]
    AlgorithmMismatch {
        /// Algorithm the key belongs to.
        key: AlgorithmId,
        /// Algorithm the operation was invoked for.
        operation: AlgorithmId,
    },

    /// A key, ciphertext, or signature had an invalid length.
    #[error("invalid length for {field}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Which input had the wrong length.
        field: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },

    /// Key bytes failed the scheme's decoding or validation rules.
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),

    /// The secret key is an opaque handle (for example held in an HSM or a
    /// plugin process) and this operation requires raw key bytes.
    #[error("secret key is an opaque handle and cannot be used by a software scheme")]
    OpaqueKey,

    /// An opaque key handle was presented to a provider other than its owner.
    #[error("opaque key belongs to provider `{expected}`, not `{actual}`")]
    ProviderMismatch {
        /// Provider identity recorded on the key.
        expected: String,
        /// Provider attempting to use the key.
        actual: String,
    },

    /// An algorithm was rejected by the active security policy.
    #[error("algorithm `{0}` is rejected by the active policy")]
    PolicyRejected(AlgorithmId),

    /// Signature verification failed.
    #[error("signature verification failed")]
    VerificationFailed,

    /// Decapsulation failed. Note that implicit-rejection KEMs (for example
    /// ML-KEM) never return this: they yield a pseudorandom shared secret on
    /// malformed ciphertexts by design.
    #[error("decapsulation failed")]
    DecapsulationFailed,

    /// The peer's public value was insecure (for example an all-zero
    /// Diffie-Hellman shared point).
    #[error("non-contributory key exchange rejected")]
    NonContributory,

    /// A stateful signing key has no unused one-time leaves left. The key
    /// must be retired; it can never sign again.
    #[error("stateful signing key for `{0}` is exhausted")]
    KeyExhausted(AlgorithmId),

    /// A scheme parameter (for example a Merkle tree depth) is outside the
    /// range the scheme supports.
    #[error("unsupported {parameter}: {value}")]
    UnsupportedParameter {
        /// Which parameter was rejected.
        parameter: &'static str,
        /// The rejected value.
        value: u64,
    },

    /// An error reported by an underlying scheme implementation.
    #[error("backend error: {0}")]
    Backend(String),
}
