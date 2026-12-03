# Iroha 3 transaction projections and streaming block checks

Check the deployment identity and read creation time, lifetime and nonce. Compare the embedded payload of a signed envelope with a separately framed payload and encode the compact external-entrypoint hash input. Stream compact signed blocks, check external entrypoint roots and directly hashed bundles, and reconstruct header hashes. For compact external transactions, the reader accepts a single Ed25519 authority. It verifies the signature over the marked BLAKE2b-256 digest of the bare payload, separate from the entrypoint hash. Pass a `Deployment` to `block_wire::begin` with `genesis` true only for height one and `network` set to the independently pinned genesis header hash. Check ancestry and that pin separately. Use `transaction::verify_single` for an ordinary standalone frame.

Only the deployment, authority, signature and top-level field boundaries are interpreted by the streaming signature check. Multisignature bundles and other algorithms are rejected. Complete typed decoding, authorization, execution and consensus authentication remain open. The public verification arithmetic has no independent audit.

## Modules

- [account_id](src/account_id.spec.mkt) · [implementation](src/account_id.mkt)
- [signed_payload](src/signed_payload.spec.mkt) · [implementation](src/signed_payload.mkt)
- [transaction](src/transaction.spec.mkt) · [implementation](src/transaction.mkt)
- [block_header](src/block_header.spec.mkt) · [implementation](src/block_header.mkt)
- [block_entries](src/block_entries.spec.mkt) · [implementation](src/block_entries.mkt)
- [block_wire](src/block_wire.spec.mkt) · [implementation](src/block_wire.mkt)

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_data_model`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-blake2.git blake2
git clone https://github.com/soramitsu/makoto-blst.git blst
git clone https://github.com/soramitsu/makoto-curve25519-dalek.git curve25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519-dalek.git ed25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519.git ed25519
git clone https://github.com/soramitsu/makoto-hex.git hex
git clone https://github.com/soramitsu/makoto-iroha-crypto.git iroha_crypto
git clone https://github.com/soramitsu/makoto-iroha-model-base.git iroha_model_base
git clone https://github.com/soramitsu/makoto-iroha-primitives.git iroha_primitives
git clone https://github.com/soramitsu/makoto-norito.git norito
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-simdutf8.git simdutf8
git clone https://github.com/soramitsu/makoto-iroha-data-model.git iroha_data_model
kamotsu --package iroha_data_model check
kamotsu --package iroha_data_model test
kamotsu --package iroha_data_model/conformance build
iroha_data_model/conformance/target/debug/verify_transfer
```

A sibling application can import the package from its `Kamotsu.toml`.

```toml
[dependencies]
iroha_data_model = { path = "../iroha_data_model" }
```

## License

[Apache License 2.0](LICENSE).
