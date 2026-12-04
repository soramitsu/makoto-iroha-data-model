# Direct transfer fee conformance

The fixtures are the original compact network entrypoint and its direct fee receipt from height 3 of a disposable four-validator Rust Iroha network. The transaction transfers 7 units. The meter counts 560 payload bytes, one native instruction and 180 gas units. The instruction fee of 0.001 and gas rate of 0.00005 produce a direct fee burn of 0.01. The fixtures contain public signed transaction data.

The comparison includes a self-consistent charge above the signed maximum, a missing burn under nonzero rates, substituted governance rates and a zero-cost schedule. To compare against the original and the independently altered receipts, run the following from the library checkout.

```sh
python3 conformance/fee/compare.py --kamotsu /path/to/kamotsu
```
