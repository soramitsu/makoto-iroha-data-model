# Ordinary proposal admission

The in-process Rust certified chain builds a signed genesis, assembles a successor at its canonical time, and runs the height-two candidates through its local production worker against that same parent. It then publishes a signed height-two transaction to obtain a real parent-service CommitQC. The height-three proposal must pass with that certificate and fail when the service bundle is removed. Each test transaction carries an ordinary Log and a real Ed25519 signature. The fixture preserves the routing decisions and recomputes their entrypoint commitments for each signed candidate.

Use `--current` for commitment accounts with a separate authority witness. Omit the flag for the historical embedded-controller reference. Every accepted proposal must also fail under the other decoder. At height three, the current reader requires a counted 96-byte BLS aggregate while the historical reader requires the fixed-array representation.

Run the comparison from the node checkout with an existing Rust build of `iroha_core` that enables `dev-tools,iroha-core-tests`. Select the archive from that build so the driver can resolve its matching Cargo dependencies.

```sh
python3 libraries/iroha_data_model/conformance/proposal_admission/compare.py \
  --current --iroha ../iroha --core /path/to/debug/deps/libiroha_core-HASH.rlib \
  --kamotsu .toolchain/target-observer/release/kamotsu
```

To replay archived Rust evidence as well, add `--historical-capture /path/to/certified-world-execution`. The archived height-two directory and its `height-3` and `height-4` children must contain `manifest.json`, `execution.json`, `parameters.bare` and `block.nrt`. The checker compares their sorted input hashes and verifies that only the historical profile admits these proposals. The model tests also check each original parent-service bundle in isolation under both codecs.

Accepted cases cover a one-millisecond lifetime, exact expiry and two otherwise identical transactions with distinct nonces. The Makoto verifier must also produce Rust's exact sorted transaction hashes. Refusals cover adjacent and nonadjacent duplicates, a lifetime above the governed limit, expiry by one millisecond, and creation at or after the block timestamp. The Rust worker also checks the two-input block cap, the sixteen-instruction limit, and the execution routes. The cases change the declared plan, bind a different transaction, exchange two routes, and omit the context. An independent stock transaction admission check tests the inclusive signed-frame byte limit and the first byte beyond it using the same signed transaction. The predecessor's committed-transaction index is a separate state-dependent check.

To replay the arithmetic proof with the pinned Lean kernel, run `kamotsu --package libraries/iroha_data_model prove --item proposal_admission::in_window`. The postcondition compares the implemented elapsed-time test with the mathematical sum of the signature-bound creation time and lifetime.

## Current deployment and calls

The saved signed proposals exercise a no-argument `Sample.run` Kotoage on the Universal ledger. Rust core revision `a1fce15b31` executed them with the certified-world example at `431517d743`. At height two the genesis owner signed the compiler's Unit manifest and deployed the contract. Rust billed 2,591 bytes and three instructions. The registration costs 576 gas and the first Ed25519 authority record adds 143 gas. The resulting charge is 724 under this fee schedule.

At height three a cap of 1,000 paid for 36 gas. At height four the VM exhausted a cap of 35 while returning from the public entry. It consumed 28 gas and recorded an execution fault at byte offset 36. Both invocation receipts bill 407 bytes and zero native instructions. The signed intent hash excludes the separate witness.

Build this package and replay the recorded evidence from the node checkout.

```sh
dir=libraries/iroha_data_model/conformance/proposal_admission
.toolchain/target-observer/release/kamotsu --package "$dir" build
python3 -B "$dir/call_cases.py"
```

To repeat the capture use the node's `tools/current_contract.patch` and `tools/check_current_contract.py` with a private copy of the Rust example. Keep its original height-two output directory containing `fresh-height-3` and `fresh-height-4`. Build `deployment_limits.rs` against the same pinned Rust dependencies as the example. The helper takes the original H2 block and passes its signed transaction to Rust's `AcceptedTransaction` at the block time with limits of three and two instructions. Rust accepts three and refuses two. Replay the same two parameter snapshots in Makoto with the certified signed proposal.

```sh
python3 -B "$dir/call_cases.py" --capture "$H2" --limits "$DEPLOYMENT_LIMITS"
```

Add `--write-fixture` to save the evidence after a successful comparison. The saved cases also include the complete original fee receipts, both call decisions and two Rust missing-parent refusals. Local controls cover mismatched network, source, excessive gas, incorrect profile, absent deployment events and omission of the controller write.

The execution owner checks the image, World, event contents, authorization and fees before supplying the local measurement. The model checks its binding to the signed transaction, instruction and gas counts, event hash markers and payment shape. Guest execution and finality verification remain outside this comparison.

The Boolean identity capture uses the same driver with `C10_BOOL_IMAGE` set to the compiler image of `seiyaku Sample { kotoage fn run(bool flag) authorize(anyone) -> bool { flag } }`. The first single-argument binding in `ivm_artifact_admission/conformance/executable/bool-a1fce15b31.bin.gz` contains this image. The presence of `true.record` in the H2 output selects this profile when saving a capture. Ordinary replay checks all three profiles.

H3 supplies true with a gas cap of 1,000. H4 supplies false at the accepted cap of 294. Both signed invocations carry empty metadata, bill 507 bytes and consume 253 gas. The comparison checks the complete 89-byte argument frame recovered from each signed payload. A separately signed sibling with a Tag atom in place of Bool is refused by both implementations. The model checks the frame and Boolean shape. Resolving an omitted argument against the actual signature, matching a schema hash and enforcing the preparation budget require the selected guest and are checked by the peer.

The alias-denial capture uses the Unit image with `--contract-no-grant`. The Rust worker denies `state_probe::universal` at instruction three. It charges 719 gas and a fee of 724, retains the authority record and emits only fee and time events. No contract, subject or alias is published. The model receives the measured denial after the execution owner checks permissions and rollback. It requires four empty deployment event digests and returns the signed alias text for rejection 181. The comparison checks Rust's complete rejection message, original receipt, both instruction limits and local refusals for retained event digests and inconsistent gas.

## Current measured receipts

`receipt_cases.py` replays each of the seven signed transactions above with its exact Rust `receipt-0.bare`, checked against `output-0.bare`. It sends the measured execution, governed rates and receipt to `fee_receipt::governed_measured_current` separately from ordinary proposal admission.

Build `receipt_cases.rs` with Rust 2024 and the reference build's `iroha_data_model`, `iroha_crypto` and `norito` archives. The saved variants use the same `nexus_fee_receipt.rs` as `a1fce15b31` (Git blob `834586358c8951815dd0d81a76bac43bc6cc5115`). The oracle reads the original blocks and receipts from the three saved captures. It decodes the real external entry, checks the receipt with `NexusFeeReceipt::validate_for_network_input`, and returns the Rust verdict and canonical bytes for the original and 13 variants.

```sh
python3 -B "$dir/receipt_cases.py"
python3 -B "$dir/receipt_cases.py" --oracle "$RECEIPT_CASES"
```

The second command repeats the Rust checks and compares the complete stream to the saved evidence. Add `--write-fixture` to replace that stream after a successful run. Rust rejects ten variants per input, including a changed payer, a fee above the signed limit and omission of the 50 witness bytes. Three more variants repair the arithmetic after altering the instruction count, gas used or base rate. Those pass Rust's input and arithmetic check. Makoto also compares them with the certified execution and governed rates, so it must refuse all three. Twelve further local checks per input vary the receipt presence, rates, currency, measurement, verdict, source, network, height and framing. A zero computed fee requires an absent receipt.
