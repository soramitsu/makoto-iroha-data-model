# Native keyed State deployment bundles

The stock Rust `SelectedStateSchemaV1::from_bundle` accepts a canonical Norito tuple of the root selection and its exact installed storage descriptors. The resolver requires the pinned native keyed profile and independently supplied schema digest. It validates the storage definitions and their ordered installed identifiers, reconstructs definition IDs with the complete typed Norito descriptor framing, sorts table namespaces and authenticates the resulting directory digest.

The differential covers descriptor permutations, cells with an initial value, semantic projections, keyed tables, complete selection fields, a zero-table directory, wrong profiles and pins, dropped or substituted storage, malformed inputs and resealed field changes. An optional release directory adds the original deployment bundle and Rust directory from the selected deployment. From the Rust workspace run

```sh
python3 ../makoto/libraries/iroha_data_model/conformance/keyed_schema/compare.py \
    --deps target/debug/deps --kamotsu "$KAMOTSU" \
    --release-directory dist/makoto-keyed-release-directory-20261203
```
