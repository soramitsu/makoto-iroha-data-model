# Ordinary transfer rejection reasons

The fixtures retain the original compact rejection from a four-validator issuer-policy refusal at height 3 and an overdraft at height 4. A second network supplied the height-5 fee-custody shortfall after the signed transfer left only 0.00001 units for a 0.01 fee. `zero-mint.bin` is the rejection that Rust commits for a zero mint of the selected asset, taken from height 2 of the single-process certified mint-budget chain (`makoto_certified_world_execution --mint-budget`, transaction 0 of `remaining-budget`). The classifier returns the executor's decision codes from `decision_code`, so that zero mint is `MINT_ZERO` (145), the code that `transfer_effects` decides locally. The selected asset and the two disposable account keys are in `reader.json`. The classifier consumes the inner rejection span after its caller has authenticated the ordinary or C10 network-result wrapper.

The program compares the three captures to newly constructed baseline and C10 reasons from the Rust types. It tests alternate error variants, truncations, changes to each issuer or fee-custody rejection byte, a different ledger asset, a different selected I105 network and different subject positions.

From an Iroha checkout, run the following with a matching Rust build and a checked-native compiler.

```sh
python3 "$IROHA_DATA_MODEL/conformance/rejection/compare.py" \
    --kamotsu "$KAMOTSU" --deps target/debug/deps
```
