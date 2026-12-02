// SPDX-License-Identifier: MIT OR Apache-2.0
//! Arbitrary public-key and signature bytes must never panic a signature
//! verification path — only verify or return errors.
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use meliora::{Provider, PublicKey, SoftwareProvider};

fuzz_target!(|data: &[u8]| {
    let ids = common::dsa_ids();
    if let Some((id, pk, sig)) = common::select(&ids, data) {
        let provider = SoftwareProvider::new();
        if let Some(dsa) = provider.dsa(id) {
            let public = PublicKey::from_bytes(id, pk.to_vec());
            let _ = dsa.verify(&public, b"meliora fuzz message", sig);
        }
    }
});
