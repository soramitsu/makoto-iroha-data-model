# Quantity instruction conformance

The Rust reference verifies three signed Iroha Norito transaction fixtures, extracts the typed MintBox, BurnBox and TransferBox, and calls the native instruction gas meter. The Makoto executable verifies the same Ed25519 transactions and compares the operation, holder, asset definition, recipient, quantity and gas. Generated instructions exercise zero, scale 28, large integers and a data space scope. The driver also substitutes the network, truncates frames, flips bytes and appends trailers.

The three original signed transactions come from `fixtures/norito_rpc/transaction_fixtures.manifest.json` in Hyperledger Iroha.

Run from a built Rust Iroha checkout with the Kamotsu libraries cloned as siblings.

```sh
python3 "$IROHA_DATA_MODEL/conformance/supply/compare.py" \
    --kamotsu "$KAMOTSU" --deps target/debug/deps
```
