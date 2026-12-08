# Rust epoch-boundary vectors

The original certificates on the first-release capture provide the execution-result body used by the fixture generator. The generator constructs three synthetic NPoS schedules at height 3. Rust validates the complete typed result, exports its canonical bytes, and computes the expected result hash, incumbent context, successor context and ordered BLS keys. Activation replaces all four keys and announces the new SCCP committee. Retention and cancellation preserve the incumbent credentials.

Regenerate from the Hyperledger Iroha checkout with the checked-in example.

```sh
cargo run -p iroha_data_model --features test-fixtures,transparent_api --example makoto_epoch_boundary -- /path/to/iroha_data_model/conformance/epoch/fixtures
```

Each `trusted.bin` contains the mock independently supplied incumbent context and result hash. Each `expected.bin` contains the successor context and canonical counted roster. The driver verifies positive outputs and exercises semantic refusals with a freshly computed result hash and frame CRC for each mutation. The fixture generator's optional second argument `retain` or `activate` exports a corresponding four-block history, with genuine Rust CommitQCs and availability manifests, to the specified directory.

```sh
kamotsu --package conformance/epoch build
python3 conformance/epoch/check.py
```
