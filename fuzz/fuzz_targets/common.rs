// SPDX-License-Identifier: Apache-2.0
//! Shared helpers for the meliora fuzz targets.
//!
//! Classic McEliece is deliberately excluded from every list: any valid
//! 32-byte seed triggers a full (hundreds-of-milliseconds) keypair
//! regeneration, which starves the fuzzer. Its decode paths are exercised
//! by the seed-length checks the cheap first iteration hits anyway.

use meliora::AlgorithmId;
use meliora::{Provider, SoftwareProvider};

/// Fuzz-friendly KEM ids (decapsulation cost bounded per iteration).
pub fn kem_ids() -> Vec<AlgorithmId> {
    SoftwareProvider::new()
        .kem_algorithms()
        .into_iter()
        .filter(|id| !id.as_str().starts_with("mceliece"))
        .collect()
}

/// All DSA ids (verification is cheap everywhere).
pub fn dsa_ids() -> Vec<AlgorithmId> {
    SoftwareProvider::new().dsa_algorithms()
}

/// All NIKE ids.
pub fn nike_ids() -> Vec<AlgorithmId> {
    SoftwareProvider::new().nike_algorithms()
}

/// Select an id and split the remaining data into two parts using the
/// second selector byte as the split ratio.
pub fn select<'d>(ids: &[AlgorithmId], data: &'d [u8]) -> Option<(AlgorithmId, &'d [u8], &'d [u8])> {
    if data.len() < 2 || ids.is_empty() {
        return None;
    }
    let id = ids[data[0] as usize % ids.len()];
    let rest = &data[2..];
    let cut = if rest.is_empty() {
        0
    } else {
        (data[1] as usize * rest.len()) / 256
    };
    Some((id, &rest[..cut], &rest[cut..]))
}
