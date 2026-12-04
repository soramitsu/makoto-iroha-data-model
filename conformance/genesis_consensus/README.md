# Signed genesis consensus metadata

`genesis_consensus::read` walks the height-one `SignedBlockWire` external instruction lists, opens the registered `SetParameter` schema, and extracts the unique `consensus_handshake_meta` custom parameter. It returns the consensus mode, cadence, protocol version, consensus fingerprint, root scope, policy commitments and validated RS16 layout. Use the exact same bytes for genesis issuer, transaction signature and entrypoint commitment verification. The handshake metadata projection alone supplies no issuer or execution finality.

The Rust oracle calls `sumeragi_finality::signed_genesis_consensus_metadata` on complete blocks and `ConsensusHandshakeMetadata::validate` on typed JSON. It also signs synthetic genesis blocks containing two target instructions, a foreign custom parameter with identical JSON, and unique metadata before and after unrelated instructions. Both readers return all scalar fields and every digest byte for comparison. The direct JSON corpus checks both root scopes, both modes, membership of the closed records, escaped keys, numeric bounds, marked hashes, checked parent identities, invalid encoding and geometry.

Run against a warm Iroha build and at least one retained signed genesis original.

```sh
MAKOTO_BLST_PREFIX=/path/to/makoto/target/host-libs/blst python3 -B conformance/genesis_consensus/compare.py \
  --deps /path/to/iroha/target/debug/deps --kamotsu /path/to/kamotsu \
  /path/to/genesis.signed.nrt
```
