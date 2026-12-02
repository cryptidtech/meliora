// SPDX-License-Identifier: MIT OR Apache-2.0
//! Arbitrary context strings, public keys, and signatures must never panic
//! the context-bound verification path.
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use meliora::{Provider, PublicKey, SoftwareProvider};

fuzz_target!(|data: &[u8]| {
    let ids = common::dsa_ids();
    if data.len() < 3 || ids.is_empty() {
        return;
    }
    let id = ids[data[0] as usize % ids.len()];
    let ctx_len = data[1] as usize; // 0..=255, exercising the length gate too
    let rest = &data[2..];
    let ctx_len = ctx_len.min(rest.len());
    let (ctx, rest) = rest.split_at(ctx_len);
    let cut = rest.len() / 2;
    let (pk, sig) = rest.split_at(cut);

    let provider = SoftwareProvider::new();
    if let Some(Ok(dsa)) = provider.context_dsa(id, ctx) {
        let public = PublicKey::from_bytes(id, pk.to_vec());
        let _ = dsa.verify(&public, b"meliora fuzz message", sig);
    }
});
