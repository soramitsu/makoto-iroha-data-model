# First Global threshold-key installation

Generate the stock in-process epoch chain with the Rust `makoto_epoch_execution`
example and its `--signed-genesis` option. Point the check at its height-8 directory
and at a matching built Rust Core library and checkout.

```sh
python3 compare.py "$CAPTURE/height-8" --kamotsu "$KAMOTSU" --core "$CORE_RLIB" --iroha "$IROHA"
```

The Rust helper reconstructs the unactivated record, checks the typed quorum
certificate and meters the original instruction. The Makoto verifier independently
checks the signed public transcript and certificate and reproduces the bytes of the
retained record activated at height 9. The negative cases include altered public
shares, dealer openings, qualification order, acknowledgements, effective height,
predecessor and signature count. The helper recomputes the event commitment when
changing graph contents.

This covers the first generation-zero four-seat Global installation. It uses the
ready epoch keys as the expected ordered roster. The worker must additionally
authenticate the ready slot and prove absence of both prior rows before applying
the installation. Rotation, TLE actions and private-share generation are outside
this check.

The same comparison drives the incremental public reducer with two Rust
ceremonies. It checks each original message at the same observed height.
Exact retries succeed in phase. A freshly signed malformed opening, wrong
recipient binding, conflicting signed ciphertext, regressed height and late
arrival fail. The complete attempt derives the group key and all four public
shares. The second omits a dealer and must abort. The reference helper uses
the example's disposable validator identities to sign the changed messages.
Build Core with both dev-tools and iroha-core-tests for these fixtures.

A third trace runs Core's logical-clock ceremony on a newly ordered roster
at generation one. The first incumbent voter becomes DKG participant four.
The verifier checks the authorized attempt, all signed messages, that index
and all five resulting points. This case exercises preparation in isolation.
Activation still requires the certified committee decision.

The native reducer exports its computed public keys back to Rust. The Rust
verifier checks both results against their complete signed transcripts and
rejects a substituted group key and reordered public shares for each.

Three further traces come from the height-8 ceremony with freshly signed
messages. The refusal trace offers, before each original row, a message that
Rust refuses: a delivery or acceptance before its phase, a self-signed key of a
non-member, a reused validator or complete hybrid key, a commitment with two or
four coefficients, with dealer index zero or five, or signed by a non-member or
another member, an equivocating commitment, a delivery for recipient zero or
five, with a later claimed height or signed by the recipient or a non-member,
an acceptance for the wrong index or dealer, with a later claimed height or
another edge hash or signed by the dealer or a non-member, and every message
after its window. The ceremony then completes with the same points as Rust.
The withheld trace drops one dealer-to-recipient edge and its acceptance, and
both implementations abort at acceptances_end. The squat trace admits a
self-signed non-member key at an unfilled index and a key sharing one hybrid
half with another seat, as Rust does. The genuine keys for both indexes are
then refused, and so is the last key because the roster no longer hashes to the
target, so the attempt can never complete. Callers must admit only keys of the
authenticated target roster.
