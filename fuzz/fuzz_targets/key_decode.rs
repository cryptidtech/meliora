// SPDX-License-Identifier: MIT OR Apache-2.0
//! Arbitrary secret-key bytes must never panic public-key derivation —
//! the decode/parse layer either derives or errors.
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use meliora::{Provider, SecretKey, SoftwareProvider};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let provider = SoftwareProvider::new();
    let dsa_ids = common::dsa_ids();
    let kem_ids = common::kem_ids();
    let all: Vec<_> = dsa_ids
        .iter()
        .map(|id| (*id, true))
        .chain(kem_ids.iter().map(|id| (*id, false)))
        .collect();
    let (id, is_dsa) = all[data[0] as usize % all.len()];
    let secret = SecretKey::from_bytes(id, data[1..].to_vec());
    if is_dsa {
        if let Some(dsa) = provider.dsa(id) {
            let _ = dsa.public_key(&secret);
        }
    } else if let Some(kem) = provider.kem(id) {
        let _ = kem.public_key(&secret);
    }
});
