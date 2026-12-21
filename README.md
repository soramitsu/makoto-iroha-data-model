# Iroha 3 transaction projections and streaming block checks

For Rust revision `a1fce15b31`, [account_commitment](src/account_commitment.spec.mkt) decodes the 50-byte identity and checks the separate single-key AuthorityWitness. Select the format before reading any transaction bytes. The current readers never fall back to historical embedded controllers.

| Bytes supplied by the caller | Current transaction API |
| --- | --- |
| Bare Compact SignedTransaction | `transaction::authenticated_current_payload` |
| Compact Norito SignedTransaction frame | `transaction::authenticated_current_frame` |
| Stock V1 SignedTransaction wire | `transaction::authenticated_current_wire` |
| Stock V1 TransactionEntrypoint wire, external variant | `transaction::authenticated_current_entry` |

Each API takes the original bytes, the exact input span and the independently pinned 32-byte genesis hash. The bare reader returns the authenticated payload span. The other three return both the signed envelope span and that payload span. Pass the latter to `transaction::external_hash` for the signed intent or `transaction::timing_at` with Compact layout for the creation time, lifetime and nonce. These functions support single Ed25519, secp256k1 and SM2 signatures. ECDSA uses Iroha’s SHA-256 message hash on the marked BLAKE2b-256 payload digest and requires a compressed key and low-S signature.

To stream a signed block, use `block_wire::begin_current` with `Deployment.genesis` true only at height one and `Deployment.network` equal to the pinned genesis hash. Supply the remaining bytes to `push` and call `finish_typed` on the same immutable bytes. This verifies transaction signatures, the external entrypoint root, direct bundle hashes and the supported typed payload rules in [schema_current](src/schema_current.spec.mkt). The separate [SettleAtomic decoder](src/atomic_settlement.spec.mkt) checks ordered movements and escrows after typed validation.

The historical `account_id`, `transaction::verify_single`, `transaction::authenticated_payload`, `block_wire::begin` and `schema_table` paths remain available for old captures. The application still enforces TTL, resource and algorithm policy, authorization and execution. Block signatures, ancestry, the genesis pin and consensus certificates require independent authentication. Unsupported semantic leaves, multisignature bundles and other signature algorithms are refused. The public verification arithmetic has no independent audit.

The [account and envelope conformance check](conformance/account_commitment/README.md) generates accepted and refused cases from the pinned Rust implementation. It can also compare full captured blocks.

The [timing conformance test](conformance/timing/compare.py) uses the Rust transfer fixture to compare the three fields against the complete Rust transaction payload decoder. From the node checkout, pass the dependency directory of a build of `iroha_data_model` from the selected Rust revision.

```sh
python3 libraries/iroha_data_model/conformance/timing/compare.py \
    --iroha ../iroha --deps "$IROHA_TARGET_DIR/debug/deps" \
    --kamotsu .toolchain/target-observer/release/kamotsu
```

The [I105 decoder](src/i105_account.spec.mkt) reads a single Ed25519 account
from a bounded UTF-8 span. It checks the selected network's named or numeric
prefix, the canonical radix-105 body, the exact controller header and the
six Bech32m checksum digits. Its caller authenticates account membership.

## Reading transfers for balance execution

For certified compact V1 resultless proposals, use `transfer_input::entries_current` for the current profile and `transfer_input::entries` for the historical profile. Each reader validates the block envelope and original header, then locates the ordered external transaction vector. It accepts the global coordinator route and rejects lane merges, DA commitment and pin bundles, and NPoS evidence or penalty actions. From height three it requires a typed parent-service CommitQC for the preceding height. Choose the profile from trusted configuration. The current reader requires a counted 96-byte BLS aggregate and the historical reader requires the fixed array. The node authenticates the original certified proposal and parent separately. A proposal with no attached route context requires a trusted global execution context from the caller.

### Current commitment accounts

Use [`proposal_admission::ordinary_current`](conformance/proposal_admission/README.md) to check the signed inputs, transaction limits, timing, distinct intent hashes and any attached Global routes. The signed frame size includes the authority witness. The intent hash covers the external tag and length-prefixed payload alone.

Open each bare external envelope with `transfer_input::open_current`. For its Ed25519 signer, read each instruction with `transfer_input::next_box` and `asset_amount_isi::decode_current_selected`. Provide a trusted array of consecutive Ed25519 keys and the active account count. Each referenced commitment must resolve to one selected key. Transfers and burns can debit only the signer. Transfers and mints may credit another selected holder. The caller checks issuance authority, asset policy, balances and fees. A missing decode stops this projection unless `ordinary_log_gas` recognizes the instruction as an ordinary Log.

For a signed contract transaction, `transfer_input::current_call` checks the complete executable and selects the first invocation. An atomic Batch can visit up to 16 distinct addresses. The governed instruction limit applies to its item count. The 128 payment positions count separately signed transactions, so a batch of 129 items still takes one position. All items share a fee, a gas limit and a rollback point. Only a direct call may carry a signed review map.

Keep the original signed bytes for the cursor. In a single-target Batch, items repeat an argument-free call or supply Boolean and Int atoms under one schema. Use `advance_arguments` to select the next typed record. When `call.mixed` is true, use `advance_target` before every later invocation. It selects the address, image, selector and argument frame together. An argument-free call clears the previous frame. A return to an earlier address must keep that image and selector.

Check each selected record against its deployed ABI during preparation, including on a return to the same address. A missing record (195), a decoding error (196), insufficient preparation gas (197) or an unexpected record (198) rejects the whole batch. Set `fault_item` to the zero-based index of the refused invocation and use `no_fault()`. The receipt retains gas for earlier calls and any first controller insertion. For example, Rust `ledger-cross-owners-optional-late` runs B then A before the final B rejects an unexpected argument record.

The `--contract-typed bool batch-argument-write` example at Iroha `eda87e0c1b` supplies the 430-byte executable in the batch cursor test. The first signed batch selects true then false and rolls back both writes. The second selects true twice and commits. The third reopens that value and retains it after a failed replacement. The signed `batch-argument-many` example at Iroha `c6a8ebabec` includes a 129-item transaction that completes and a second one that stops after two items. Both must pass full argument validation, including the skipped suffix.

### Historical embedded controllers

Read each vector element with `transfer_input::envelope` and authenticate it with `transfer_input::open` against the pinned genesis hash. `open_frame` accepts the standalone signed transaction frame. Both paths verify the signature and network, require a lifetime, an empty metadata map and absent attachments, and accept native instructions with an authority-paid fee intent. A zero `fee_asset` means the intent has no charge limits. A nonzero UUID identifies the asset of its single SORA Nexus fee limit. The corresponding canonical amount is available as `fee_limit`.

Call `transfer_input::next` exactly `batch.count` times with the original immutable bytes. Each successful read returns the Ed25519 source and destination keys, the global bucket's UUIDv4 definition, and the normalized nonnegative Iroha Quantity. A failed read invalidates the entire transaction. The caller checks ownership, registration, asset policy, fees and applicable State before committing any balances. Comparing a projected asset with State requires accounting for any fees, triggers or other execution effects touching that asset.

For a batch containing supply instructions, use `asset_amount_isi::next` on the same authenticated cursor. It decodes Global `Mint<Quantity, Asset>`, `Burn<Quantity, Asset>` and quantity transfer instructions. Each mint or burn carries its destination asset ID, holder and amount. The fee meter charges 150 gas units per mint or burn and 180 per transfer. See the [Rust comparison](conformance/supply/README.md) for signed transactions and malformed input cases.

## Following an NPoS boundary

At the last height of the trusted epoch, verify the boundary block's ordinary CommitQC under the incumbent keys. Pass that result hash, the complete incumbent context, and the original certified result preimage to `epoch_boundary::successor`. The function checks the framed result, the incumbent context ID, the authorization chain, the new epoch interval and generation, the committee root when SCCP is active, and every successor proof of possession. It returns the new context, ordered keys and a proof-checked roster bound to the Core instance and epoch. Install these together for the first height of the next epoch. Use the roster with `qc_wire::verify_commit_admitted` for each later certificate. The original QC and result preimage are required again on replay.

The observer projects voting authority from the certified schedule. Execution, beacon ceremonies and candidate selection remain the validators' responsibility. A prepared E+2 candidate list cannot authorize votes at B+1. The returned selection anchor and timestamp allow a reader with the original Iroha block headers to check their correspondence.

## Certified execution outputs

The peer supplies an independently verified CommitQC result digest, its height and an original Kura `SignedBlockWire`. `certified_outputs::world_root` authenticates the complete result preimage and returns its post-execution World root. The `iroha_version` library selects the first-release prefix before the data-model reader checks the full typed Norito frame. Both entry points recompute the length, CRC and marked BLAKE2b-256 hash of the canonical executed block with its certificate field set to `None`, as Rust does.

`certified_outputs::verify` also reads ordinary network outputs in input order. It returns the World root, ordered input Merkle root and decision count, and fills the caller's decision buffer with 1 for applied and 0 for rejected. Compare this input root and count with the authenticated proposal before joining decisions to transactions. The supported baseline and C10 network rows have no internal invocations, lifecycle effects, per-leg receipts or contract emissions. Refusal preserves the decision buffer. Application state supplies admission, fee and permission rules.

For an ordinary direct transfer, pass the independently authenticated proposal to `certified_outputs::verify_transfer_receipts`. For each present direct fee burn, it verifies the signed payer and fee asset, entrypoint hash, block height, settlement mode, signed cap, payload bytes, instruction count and baseline gas. Supply the parent World’s authenticated fee schedule in `TransferScope`. The verifier checks the governed currency and each rate, recomputes the charge, and rejects a missing burn for a metered nonempty transfer. Its decision buffer distinguishes insufficient funds from an issuer refusal for a specific selected account. The latter checks the entire Rust rejection, including the asset UUID and network-specific I105 subject. For transfers in the governed fee asset, the verifier also recognizes the exact fee-custody shortfall invariant after a business debit. The caller independently computes the resulting balance and burn. [Typed refusal vectors](conformance/rejection/README.md) [Rust fee fixture and conformance command](conformance/fee/README.md)

## Governed State row proofs

`keyed_lookup::open` authenticates a single requested row at a certified Global cut under the governed radix BLAKE3 profile. It checks the independently selected profile and canonical directory, the header hash, the raw State root, and every branch of the lookup. Its result distinguishes an original value, including an empty value, from proven absence. [Rust proof fixtures and conformance command](conformance/keyed_lookup/README.md)

## Modules

- [certified_outputs](src/certified_outputs.spec.mkt) · [implementation](src/certified_outputs.mkt)
- [compact_record](src/compact_record.spec.mkt) · [implementation](src/compact_record.mkt)
- [transfer_input](src/transfer_input.spec.mkt) · [implementation](src/transfer_input.mkt)
- [account_commitment](src/account_commitment.spec.mkt) · [implementation](src/account_commitment.mkt)
- [account_id](src/account_id.spec.mkt) · [implementation](src/account_id.mkt)
- [signed_payload](src/signed_payload.spec.mkt) · [implementation](src/signed_payload.mkt)
- [transaction](src/transaction.spec.mkt) · [implementation](src/transaction.mkt)
- [block_header](src/block_header.spec.mkt) · [implementation](src/block_header.mkt)
- [block_entries](src/block_entries.spec.mkt) · [implementation](src/block_entries.mkt)
- [block_wire](src/block_wire.spec.mkt) · [implementation](src/block_wire.mkt)
- [epoch_boundary](src/epoch_boundary.spec.mkt) · [implementation](src/epoch_boundary.mkt)

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_data_model`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-blake2.git blake2
git clone https://github.com/soramitsu/makoto-blst.git blst
git clone https://github.com/soramitsu/makoto-curve25519-dalek.git curve25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519-dalek.git ed25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519.git ed25519
git clone https://github.com/soramitsu/makoto-hex.git hex
git clone https://github.com/soramitsu/makoto-k256.git k256
git clone https://github.com/soramitsu/makoto-iroha-crypto.git iroha_crypto
git clone https://github.com/soramitsu/makoto-iroha-model-base.git iroha_model_base
git clone https://github.com/soramitsu/makoto-iroha-primitives.git iroha_primitives
git clone https://github.com/soramitsu/makoto-iroha-sumeragi.git iroha_sumeragi
git clone https://github.com/soramitsu/makoto-iroha-version.git iroha_version
git clone https://github.com/soramitsu/makoto-bech32.git bech32
git clone https://github.com/soramitsu/makoto-keccak.git keccak
git clone https://github.com/soramitsu/makoto-norito.git norito
git clone https://github.com/soramitsu/makoto-num-bigint.git num_bigint
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-sha3.git sha3
git clone https://github.com/soramitsu/makoto-simdutf8.git simdutf8
git clone https://github.com/soramitsu/makoto-iroha-data-model.git iroha_data_model
kamotsu --package iroha_data_model check
kamotsu --package iroha_data_model test
kamotsu --package iroha_data_model/conformance build
iroha_data_model/conformance/target/debug/verify_transfer
kamotsu --package iroha_data_model/conformance/epoch build
python3 iroha_data_model/conformance/epoch/check.py
```

A sibling application can import the package from its `Kamotsu.toml`.

```toml
[dependencies]
iroha_data_model = { path = "../iroha_data_model" }
```

## License

[Apache License 2.0](LICENSE).


`keyed_schema::reopen` reads the canonical deployment bundle carrying the selected runtime and installed native storage descriptors. Supply the independently authenticated schema digest. The implementation reconstructs each stock definition ID, resolves the exact installed set and verifies the canonical ordered directory before writing it to the caller’s output. [Rust deployment bundle differential](conformance/keyed_schema/README.md)


### Single-controller transaction conformance

`conformance/authorities/reference.rs` signs ordinary transactions using Iroha’s stock Ed25519, secp256k1 and SM2 implementations. Compile it with the Iroha workspace’s `iroha_crypto`, `iroha_data_model` and `norito` dependencies. Run `python3 conformance/authorities/compare.py --rust-reference /path/to/reference --kamotsu /path/to/kamotsu` to compare all three algorithms, deployment pins, schema identities, signatures and mutations of re-framed payloads.

`genesis_consensus::read` validates the one signed handshake parameter in the original height-one block. It returns the exact root scope, protocol version, block cadence, consensus fingerprint, both policy commitments, and RS16 availability layout. Supply the same original to the independent genesis issuer and signature verifier. [Stock Rust comparison](conformance/genesis_consensus/README.md)

`genesis_consensus::initial` reads the signed handshake and validates the initial NPoS parameters in the same pass over the original instructions. `initial_election` returns the selected epoch length and seed, currency identity, bond minima and scheduling limits for the NPoS mode. [Rust signed election controls](conformance/genesis_consensus/README.md)

The streaming signed-payload verifier accepts the canonical SM2 single controller and its UTF-8 distinguishing identifier through the 8,191-byte limit. It authenticates the signature over the marked transaction digest using the independent [SM2 library](https://github.com/soramitsu/makoto-sm2).

The streaming block-entry test compares 200 complete compact Rust transaction sequences and controls. It verifies all signatures and the original transaction Merkle root for 36 single-transaction sequences and four mixed Ed25519, secp256k1 and SM2 sequences. It also checks foreign network pins, altered roots, short originals and surplus bytes. The fixture drivers live in `conformance/authorities` and `conformance/block_authorities`.

### Signed VerifyProof instructions

Use `proof_input::select` with an original block transaction, or `select_frame` with a standalone transaction. Supply the trusted network hash and zero-based instruction index. Both functions authenticate the single controller, validate the complete instruction vector framing and return the authority, the signed creation time in milliseconds, and the original bare VerifyProof bytes. `proof_attachment::read` checks the native PIPA-R backend and verifying-key ID, optional envelope hash and inline lane witness shape. The execution layer owns registry membership, lane membership and the proof verdict.

Compare original Rust signed transactions by running `python3 conformance/proof_input/compare.py --model-rlib /path/to/libiroha_data_model.rlib --stock-dir ../iroha_core_zk/conformance/envelope/fixtures --kamotsu /path/to/kamotsu` with the matching SM-enabled Rust build. The cases cover all five stock relations and Ed25519, secp256k1 and SM2 authorities.

Use `proof_attachment::portable_id_field` on the original bytes of a registry identifier, namespace, owner manifest identifier or gas schedule identifier. It checks the 256-byte limit and portable separator grammar shared by the Rust registry.

`stream_block::canonical` converts a stock Torii block subscription message in place to the canonical V1 executed block wire. It verifies the compact Norito envelope and field extents. A checkpoint-based consumer must authenticate the block, result and certificate before storing it. The Rust producer in `conformance/block_stream` compares Torii's shared block sender with the stock client decoder.
