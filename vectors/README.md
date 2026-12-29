# keygraft conformance vectors

`v0/` contains versioned JSON vectors for draft v0 of `docs/SPEC.md`. `v1/` contains the supplemental v0.2 vectors for recovery and the added ECDSA registry algorithms. The checker reads the manifest version and evaluates each suite under that record-version ceiling, so the frozen v0 suite still rejects `v: 1` while the v1 suite accepts it. A vector is a JSON object:

```json
{
  "name": "valid-binding",
  "kind": "verify",
  "expect": "valid",
  "clauses": ["KG-1"],
  "log": ["{\"body\":...,\"sigs\":[...]}"],
  "receipts": [],
  "config": {
    "cutoff": null,
    "witnesses": [],
    "anchor_threshold": 0,
    "disabled_algorithms": []
  }
}
```

Fields:

- `kind`: `verify`, `policy`, `fork`, or `forked-branch`.
- `expect`: `valid` or the exact `KG_*` error code.
- `output`: optional, with `expect: "valid"`. Each field listed must equal the same field in the target's JSON output, for example `"output": {"revoked": true, "current_keys": [], "next": null}`.
- `clauses`: spec clauses exercised by the vector.
- `log` and `receipts`: envelope JSON encoded as strings. Keeping envelopes as strings preserves whitespace, duplicate keys, and other non-canonical byte sequences needed by negative vectors.
- `policy`, `signers`, and `now`: inputs for `kind: "policy"`.
- `first_log` and `rival_log`: inputs for `kind: "fork"`. The first log is verified without `receipts` and with default settings, as if before the cutoff. `receipts` and `config` apply from the rival log on.
- `revisit_log` and `rival_expect`: extra inputs for `kind: "forked-branch"`. The rival log must fail with `rival_expect` (`KG_FORK` if absent), and `expect` is the result of then verifying `revisit_log`.
- `disabled_algorithms`: registered algorithms the target verifier does not implement. This is how `KG_UNSUPPORTED_ALG` is tested while allowing full implementations to support optional ML-DSA parameter sets.

Run the reference implementation:

```sh
cargo run -p keygraft-check -- --bin target/debug/keygraft --vectors vectors/v0
cargo run -p keygraft-check -- --bin target/debug/keygraft --vectors vectors/v1
```

The runner exits 0 only when every vector produces its exact expected result and prints a clause-by-clause table. Some spec clauses are operational or informational rather than wire-visible (`KG-20`, `KG-25`, `KG-35`, and `KG-36`); those are covered by implementation tests, review, or this vector suite itself rather than a standalone vector. `KG-6` and `KG-12` are exercised in the crate's unit tests as well as indirectly by the length-cap and signature-verification vectors.
