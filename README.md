# Iroha 3 transaction projections and streaming block checks

Check the deployment identity and read creation time, lifetime and nonce. Compare the embedded payload of a signed envelope with a separately framed payload and encode the compact external-entrypoint hash input. Stream compact signed blocks, check external entrypoint roots and directly hashed bundles, and reconstruct header hashes. The reader handles compact external transactions. Signature verification, complete typed decoding and consensus authentication remain open.

## Modules

- [transaction](src/transaction.spec.mkt) · [implementation](src/transaction.mkt)
- [block_header](src/block_header.spec.mkt) · [implementation](src/block_header.mkt)
- [block_entries](src/block_entries.spec.mkt) · [implementation](src/block_entries.mkt)
- [block_wire](src/block_wire.spec.mkt) · [implementation](src/block_wire.mkt)

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_data_model`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-blake2.git blake2
git clone https://github.com/soramitsu/makoto-hex.git hex
git clone https://github.com/soramitsu/makoto-iroha-crypto.git iroha_crypto
git clone https://github.com/soramitsu/makoto-norito.git norito
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-simdutf8.git simdutf8
git clone https://github.com/soramitsu/makoto-iroha-data-model.git iroha_data_model
kamotsu --package iroha_data_model check
kamotsu --package iroha_data_model test
```

A sibling application can import the package from its `Kamotsu.toml`.

```toml
[dependencies]
iroha_data_model = { path = "../iroha_data_model" }
```

## License

[Apache License 2.0](LICENSE).
