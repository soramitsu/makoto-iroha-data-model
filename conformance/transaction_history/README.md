# Committed transaction membership

Rust records ordinary external entrypoint hashes with the height of their inclusion, including failed business instructions. The certified state table is `state.transactions.current`. Rust also has local current and rollback radix-map commitments for the membership writer. Makoto implements the same logical commitments in a local append-only arena. A retained validator checkpoint binds the membership commitment to the network, height and certified block identity. The membership writer's commitment alone does not authenticate a checkpoint imported from another validator.

Bootstrap with `genesis_hashes` and the trusted genesis header hash, then append those exact original inputs at height one. For each ordinary successor, submit all digests returned by the signed admission gate, regardless of their subsequent execution results. A path lookup authenticates only the radix nodes it visits. Old nodes and published checkpoints retain their prior meaning. Genesis entrypoint order is preserved for Merkle reconstruction. The membership map commitment is independent of insertion order.

Each local node occupies 114 bytes. A new leaf copies at most one compressed 256-bit path. Persist only the new arena tail, then atomically publish the block record with its 88-byte cursor and membership commitment. Restart from the independently retained certified block checkpoint and the corresponding durable arena extent. Keep staged or failed tails outside that extent. An authenticated duplicate and an unavailable storage path produce separate outcomes.

Run the comparison against a Rust core archive built with `dev-tools,iroha-core-tests` on the same checkout.

```sh
python3 libraries/iroha_data_model/conformance/transaction_history/compare.py \
  --iroha ../iroha --core /path/to/debug/deps/libiroha_core-HASH.rlib \
  --kamotsu .toolchain/target-observer/release/kamotsu
```

The in-process Rust worker certifies genesis and two successors. It verifies exact stock membership heights and refuses replay of both the accepted Log and the failed Burn from height two. Makoto must reconstruct the original genesis inventory, reproduce the three stock radix commitments, retain the same commitment for the two refusals, and reopen every cursor. Native unit cases also cover interrupted appends, damaged path bytes, incomplete storage and retained predecessor roots.

For an existing `makoto_certified_world_execution` capture, add `--capture-dir PATH` to the command above. Rust checks the contiguous Iroha header chain, reads the signed `genesis.wire` and each `executed.wire`, and emits the exact native membership commitment and ordered entrypoint hashes for each height. The driver compares the ordinary inputs with `execution.json` and asks Makoto to restore and reproduce each membership cut. This mode consumes previously certified fixtures and starts no chain.
