# Ordinary transfer rejection reasons

The fixtures retain the original compact rejection from a four-validator issuer-policy refusal at height 3 and an overdraft at height 4. The selected asset and the two disposable account keys are in `reader.json`. The classifier consumes the inner rejection span after its caller has authenticated the ordinary or C10 network-result wrapper.

The program compares the two captures to newly constructed baseline and C10 reasons from the Rust types. It tests alternate error variants, truncations, changes to each issuer message byte, a different ledger asset, a different selected I105 network and different subject positions.

From an Iroha checkout, run the following with a matching Rust build and a checked-native compiler.

```sh
python3 "$IROHA_DATA_MODEL/conformance/rejection/compare.py" \
    --kamotsu "$KAMOTSU" --deps target/debug/deps
```
