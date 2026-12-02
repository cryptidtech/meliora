// SPDX-License-Identifier: MIT OR Apache-2.0
//! Arbitrary secret-key and ciphertext bytes must never panic a KEM
//! decapsulation path — only return errors (or implicit-rejection secrets).
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use meliora::{Provider, SecretKey, SoftwareProvider};

fuzz_target!(|data: &[u8]| {
    let ids = common::kem_ids();
    if let Some((id, secret, ct)) = common::select(&ids, data) {
        let provider = SoftwareProvider::new();
        if let Some(kem) = provider.kem(id) {
            let secret = SecretKey::from_bytes(id, secret.to_vec());
            let _ = kem.decapsulate(&secret, ct);
        }
    }
});
