# Ordinary proposal admission

The in-process Rust certified chain builds a signed genesis, assembles a successor at its canonical time, and runs each candidate through its local production worker against that same parent. Each test transaction carries an ordinary Log and a real Ed25519 signature. The fixture preserves the routing decisions and recomputes their entrypoint commitments for each signed candidate.

Use `--current` for commitment accounts with a separate authority witness. Omit the flag for the historical embedded-controller reference. Every accepted proposal must also fail under the other decoder.

Run the comparison from the node checkout with an existing Rust build of `iroha_core` that enables `dev-tools,iroha-core-tests`. Select the archive from that build so the driver can resolve its matching Cargo dependencies.

```sh
python3 libraries/iroha_data_model/conformance/proposal_admission/compare.py \
  --current --iroha ../iroha --core /path/to/debug/deps/libiroha_core-HASH.rlib \
  --kamotsu .toolchain/target-observer/release/kamotsu
```

Accepted cases cover a one-millisecond lifetime, exact expiry and two otherwise identical transactions with distinct nonces. The Makoto verifier must also produce Rust's exact sorted transaction hashes. Refusals cover adjacent and nonadjacent duplicates, a lifetime above the governed limit, expiry by one millisecond, and creation at or after the block timestamp. The Rust worker also checks the two-input block cap, the sixteen-instruction limit, and the execution routes. The cases change the declared plan, bind a different transaction, exchange two routes, and omit the context. An independent stock transaction admission check tests the inclusive signed-frame byte limit and the first byte beyond it using the same signed transaction. The predecessor's committed-transaction index is a separate state-dependent check.

To replay the arithmetic proof with the pinned Lean kernel, run `kamotsu --package libraries/iroha_data_model prove --item proposal_admission::in_window`. The postcondition compares the implemented elapsed-time test with the mathematical sum of the signature-bound creation time and lifetime.
