// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime algorithm policy: filter a provider's algorithms by the
//! machine-readable security claims in [`KemInfo`] and [`DsaInfo`].
//!
//! The metadata exists precisely so callers can enforce policy without
//! hardcoding algorithm lists — a configuration can keep a low-margin
//! scheme available in the build yet refuse to select it at runtime.
//!
//! The default policy permits everything; constraints are opt-in:
//!
//! ```
//! use meliora::Policy;
//!
//! // Post-quantum level 3+ only, strong unforgeability required.
//! let policy = Policy::new()
//!     .with_min_nist_level(3)
//!     .require_suf_cma();
//! ```

use crate::alg::{DsaInfo, KemInfo};

/// Constraints applied to algorithm selection.
///
/// All fields default to permissive; each `with_`/`require_` builder call
/// tightens the policy. Classical schemes carry no post-quantum claim
/// (`claimed_nist_level` is `None`); setting a minimum level excludes them
/// unless [`Policy::permitting_classical`] is also called.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// Minimum claimed NIST post-quantum security level (1-5).
    pub min_nist_level: Option<u8>,
    /// When a minimum level is set, still permit classical schemes (those
    /// with no post-quantum claim). Useful for hybrid deployments.
    pub allow_classical: bool,
    /// Require SUF-CMA (strong unforgeability) from signature schemes.
    pub suf_cma_only: bool,
    /// Require IND-CCA from KEMs.
    pub ind_cca_only: bool,
}

impl Policy {
    /// A permissive policy (everything allowed).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Require at least this claimed NIST post-quantum level; excludes
    /// classical schemes unless [`Policy::permitting_classical`] is set.
    #[must_use]
    pub fn with_min_nist_level(mut self, level: u8) -> Self {
        self.min_nist_level = Some(level);
        self
    }

    /// Permit classical schemes even when a minimum level is set.
    #[must_use]
    pub fn permitting_classical(mut self) -> Self {
        self.allow_classical = true;
        self
    }

    /// Require SUF-CMA from signature schemes (excludes malleable-signature
    /// schemes like ECDSA).
    #[must_use]
    pub fn require_suf_cma(mut self) -> Self {
        self.suf_cma_only = true;
        self
    }

    /// Require IND-CCA from KEMs.
    #[must_use]
    pub fn require_ind_cca(mut self) -> Self {
        self.ind_cca_only = true;
        self
    }

    fn level_ok(&self, claimed: Option<u8>) -> bool {
        match (self.min_nist_level, claimed) {
            (None, _) => true,
            (Some(_), None) => self.allow_classical,
            (Some(min), Some(level)) => level >= min,
        }
    }

    /// Whether a KEM with this metadata satisfies the policy.
    #[must_use]
    pub fn permits_kem(&self, info: &KemInfo) -> bool {
        self.level_ok(info.claimed_nist_level) && (!self.ind_cca_only || info.ind_cca)
    }

    /// Whether a signature scheme with this metadata satisfies the policy.
    #[must_use]
    pub fn permits_dsa(&self, info: &DsaInfo) -> bool {
        self.level_ok(info.claimed_nist_level) && (!self.suf_cma_only || info.suf_cma)
    }
}
