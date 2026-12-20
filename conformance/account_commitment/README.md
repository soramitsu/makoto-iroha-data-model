# Current account and transaction wire conformance

The Rust reference is Iroha `a1fce15b3107a013076970f0cba0b91b6e4fe681`. Supply the full-crypto Cargo build of that revision, including its sibling dependencies, native libraries and fingerprints. The script uses `rustc` to link the test generator only. The checked Makoto executable reads stdin and has no Rust dependency.

From the node checkout, select the model rlib built from that revision and the Rust fixture directory containing `manifest.json` and numbered `.wire` files from NativeFinalityFixture.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 libraries/iroha_data_model/conformance/account_commitment/compare.py \
  --kamotsu .toolchain/target-observer/release/kamotsu \
  --model-rlib "$MODEL_RLIB" --blocks "$BLOCK_FIXTURE"
```

Omit `--blocks` to regenerate just the account, witness, ordering, signature, external entrypoint and transaction sequence tests. The optional block path checks the revision and SHA-256 of each Rust capture, then uses Rust's own decoder, signature verifier and block hash for acceptance. It also tests truncated input, damaged checksums and the wrong deployment domain. These comparisons do not assert execution or finality.

Each length-prefixed record selects a check. Account identities must re-encode byte for byte in Fixed, Compact and Dense layouts. Witness tests compare structure and commitment binding across all key tags. Signed Compact transactions and V1 wires exercise Ed25519, secp256k1 and SM2, including empty, multibyte and 8191-byte SM2 identifiers. A successful transaction compares Rust's signed intent hash. A streamed sequence compares its typed Merkle root. A successful current bare transaction must also be refused by the historical reader.
