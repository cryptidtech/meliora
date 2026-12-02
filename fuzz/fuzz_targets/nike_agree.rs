// SPDX-License-Identifier: MIT OR Apache-2.0
//! Arbitrary secret and peer-public bytes must never panic a NIKE
//! agreement — only agree or return errors (incl. NonContributory).
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use meliora::{Provider, PublicKey, SecretKey, SoftwareProvider};

fuzz_target!(|data: &[u8]| {
    let ids = common::nike_ids();
    if let Some((id, sk, pk)) = common::select(&ids, data) {
        let provider = SoftwareProvider::new();
        if let Some(nike) = provider.nike(id) {
            let secret = SecretKey::from_bytes(id, sk.to_vec());
            let peer = PublicKey::from_bytes(id, pk.to_vec());
            let _ = nike.agree(&secret, &peer);
        }
    }
});
