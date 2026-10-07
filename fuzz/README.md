# meliora fuzz targets

Coverage-guided fuzzing of the attacker-facing decode paths. All targets
select an algorithm from the first input byte and must never panic —
errors (and KEM implicit-rejection secrets) are the only acceptable
outcomes.

| target | surface |
|--------|---------|
| `kem_decapsulate` | arbitrary secret + ciphertext through every KEM |
| `dsa_verify` | arbitrary public key + signature through every DSA |
| `nike_agree` | arbitrary secret + peer public through every NIKE |
| `key_decode` | arbitrary secret bytes through public-key derivation |
| `context_dsa` | arbitrary context + key + signature through context-bound verify |

Classic McEliece is excluded (a valid 32-byte seed triggers a full keypair
regeneration per iteration and starves the fuzzer). Classic McEliece is also
deprecated for new keys/encryption, so this
exclusion costs decapsulate coverage only on an already-legacy decrypt path.

Known-uncovered surfaces: the threshold wire types (`DkgMessage` payloads,
`PartialSignature`/`SigningCommitment` bytes) parse peer-supplied data but
need a live stateful participant to reach, so they are not fuzzed here.

## Running

```sh
cargo install cargo-fuzz            # once
export SDK=$(xcrun --show-sdk-path) # macOS: libFuzzer's C++ needs the SDK
CXX=clang++ CXXFLAGS="-isysroot $SDK" SDKROOT="$SDK" \
  cargo +nightly fuzz run kem_decapsulate
```

If the build fails with `'cassert' file not found` after fixing the env,
`cargo clean` inside `fuzz/` first — the failing libfuzzer-sys build script
result is cached and ignores the new flags otherwise.
