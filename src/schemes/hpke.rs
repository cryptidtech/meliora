// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared RFC 9180 labeled-HKDF derivation for DHKEM constructions.

use hkdf::Hkdf;
use zeroize::Zeroizing;

use crate::Result;
use crate::error::Error;
use crate::key::SharedSecret;

/// Stamp an RFC 9180 `ExtractAndExpand` for a concrete HKDF hash + Nsecret.
///
/// The HKDF PRK stays inside [`Hkdf::new`]; the labeled IKM (which contains
/// the raw DH shared point) and the output keying material are zeroized.
macro_rules! define_extract_and_expand {
    ($(#[$doc:meta])* $name:ident, $hash:ty, $n_secret:literal) => {
        $(#[$doc])*
        pub(crate) fn $name(
            suite_id: &[u8],
            dh: &[u8],
            kem_context: &[u8],
        ) -> Result<SharedSecret> {
            // LabeledExtract("", "eae_prk", dh)
            let mut labeled_ikm =
                Zeroizing::new(Vec::with_capacity(7 + suite_id.len() + 7 + dh.len()));
            labeled_ikm.extend_from_slice(b"HPKE-v1");
            labeled_ikm.extend_from_slice(suite_id);
            labeled_ikm.extend_from_slice(b"eae_prk");
            labeled_ikm.extend_from_slice(dh);
            let hk = Hkdf::<$hash>::new(None, &labeled_ikm);

            // LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)
            let mut labeled_info =
                Vec::with_capacity(2 + 7 + suite_id.len() + 13 + kem_context.len());
            labeled_info.extend_from_slice(&($n_secret as u16).to_be_bytes());
            labeled_info.extend_from_slice(b"HPKE-v1");
            labeled_info.extend_from_slice(suite_id);
            labeled_info.extend_from_slice(b"shared_secret");
            labeled_info.extend_from_slice(kem_context);

            let mut okm = Zeroizing::new(vec![0u8; $n_secret]);
            hk.expand(&labeled_info, &mut okm)
                .map_err(|e| Error::Backend(e.to_string()))?;
            Ok(SharedSecret::new(okm.to_vec()))
        }
    };
}

#[cfg(any(feature = "x25519", feature = "p256"))]
define_extract_and_expand!(
    /// `ExtractAndExpand` with HKDF-SHA256 (Nsecret = 32): X25519, P-256.
    extract_and_expand, sha2::Sha256, 32
);

#[cfg(feature = "p384")]
define_extract_and_expand!(
    /// `ExtractAndExpand` with HKDF-SHA384 (Nsecret = 48): P-384.
    extract_and_expand_sha384, sha2::Sha384, 48
);
