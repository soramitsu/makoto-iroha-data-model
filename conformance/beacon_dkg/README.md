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
