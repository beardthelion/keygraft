# keygraft for JavaScript

Verifies [keygraft](https://github.com/beardthelion/keygraft) identity logs. A log binds an existing Ed25519 `did:key` to a post-quantum key, and records later rotations, recoveries and revocations.

This is a separate implementation from the Rust one, and both pass the same conformance vectors. It runs in browsers, Bun, and Node 20.19 or later. It only verifies: use the [`keygraft` CLI](https://crates.io/crates/keygraft-cli) to create logs and keys. It has not had an independent security audit.

```sh
npm install keygraft
```

## Verify a log

```js
import { KeygraftError, VerifierState, verifyLog } from "keygraft";

// A log file is a JSON array of strings, one for each record.
const log = JSON.parse(logText);
const state = savedState ? VerifierState.fromJSON(savedState) : new VerifierState();

try {
  const identity = verifyLog(log, state);
  if (identity.revoked) {
    // The owner revoked this identity. `keys` is empty.
  }
  for (const key of identity.keys) {
    console.log(key.algorithm, key.quantumResistant, key.bytes);
  }
} catch (err) {
  if (!(err instanceof KeygraftError)) throw err;
  console.error(err.code, err.message); // for example KG_BAD_SIG
} finally {
  savedState = JSON.stringify(state);
}
```

A valid log says which keys belong to an identity. Check that `identity.did` is the identity you expected, then use the keys to verify its signatures.

### Keep the state

Two valid logs can exist for one identity, for example if someone breaks its Ed25519 key. Someone can also give you an old copy of a log, from before a key was revoked. The verifier can only notice these if it remembers what it saw before, and then throws `KG_FORK` or `KG_STALE`. Save the state after every call, including failed ones, and pass it to the next call.

You can pass `null` instead, but then a forged or outdated log is accepted. The state has the same format as the file used by `keygraft verify --state`.

### Require witnesses

A witness signs a receipt for the first log it sees for an identity. Requiring receipts from witnesses you trust protects you the first time you see an identity, when you have no state for it.

```js
verifyLog(log, state, {
  receipts,                   // array of strings, from the witnesses
  witnesses: ["uEhk..."],     // the witness keys you trust
  anchorThreshold: 1,         // how many of them must have signed
  classicalCutoff: 1893456000 // see below
});
```

After `classicalCutoff`, an identity needs at least one receipt for its first record, even without `anchorThreshold`. That receipt must be dated before the cutoff. Receipts for later records can have any date, so an identity can still change or revoke its keys. Only witnesses with a quantum-resistant key count.

All times are Unix seconds, not milliseconds. The other options are `now`, `disabledAlgorithms` and `maxRecordVersion`.

## Evaluate a policy

`evaluatePolicy` checks a "k signers, of which q quantum-resistant" rule. Verify the signatures yourself first.

```js
import { evaluatePolicy } from "keygraft";

evaluatePolicy(
  { k: 2, min_q: 1, allow: ["ed25519", "ml-dsa-65"], classical_cutoff: null },
  [
    { id: "alice", alg: "ml-dsa-65", is_qr: true },
    { id: "bob", alg: "ed25519", is_qr: false },
  ],
); // { counted: 2, countedQr: 1 }, or throws KG_POLICY_UNMET
```

## Errors

A rejected log, receipt or policy throws a `KeygraftError`. Its `code` is one of the codes in [section 11 of the spec](https://github.com/beardthelion/keygraft/blob/main/docs/SPEC.md#11-error-codes). Wrong argument types throw a `TypeError`.

## License

Apache-2.0 or MIT, at your option.
