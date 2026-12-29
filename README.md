# keygraft

`keygraft` is a key-rotation and post-quantum binding layer for `did:key` identities, paired with `pqpolicy`, a standalone threshold policy evaluator that counts quantum-resistant signers separately from classical ones.

An Ed25519 `did:key` signs a binding record that links it to an ML-DSA-65 key and commits to a SHA-256 hash of the next key set (plus an optional offline recovery commitment in `v: 1`). If that record is anchored before Ed25519 breaks, the identity can keep rotating, recovering, and verifying afterward. If it is not, nothing in this project can save it, and the spec says so.

Status: **v0.3**, published on crates.io (`pqpolicy`, `keygraft`, `keygraft-cli`, `keygraft-witness`), integrated in [Twigpine/node](https://github.com/Twigpine/node), with independent Rust and TypeScript verifiers both passing `vectors/v0` and `vectors/v1` with 0 failures.

## Install

```bash
cargo add pqpolicy   # standalone, zero-crypto PQ threshold evaluator + OpenSSH hybrid adapter
cargo add keygraft   # did:key binding, pre-rotation, recovery, and log verifier

cargo install keygraft-cli      # installs `keygraft` CLI
cargo install keygraft-witness  # installs `keygraft-witness` reference ML-DSA-65 witness
```

## Quickstart

Run a full `init -> bind -> rotate -> verify` lifecycle:

```bash
TMP=$(mktemp -d)
keygraft init \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json" \
  --recovery-keys "$TMP/recovery.json"

keygraft bind \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json" \
  --recovery-keys "$TMP/recovery.json" \
  --log "$TMP/log.json"

keygraft rotate \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json" \
  --replacement-next-keys "$TMP/next-2.json" \
  --log "$TMP/log.json"

keygraft verify "$TMP/log.json" --json
```

Anchor the log with the reference ML-DSA-65 witness:

```bash
keygraft-witness init --key "$TMP/witness.json" --json
keygraft-witness sign \
  --key "$TMP/witness.json" \
  --log "$TMP/log.json" \
  --state "$TMP/witness-state.json" \
  --out "$TMP/receipts.json"
```

Or run it as a server (`GET /key`, `POST /receipt`):

```bash
keygraft-witness serve \
  --key "$TMP/witness.json" \
  --state "$TMP/witness-state.json"
```

The state file is the witness's memory of what it has signed. If it is lost, or left out of `sign`, the witness cannot detect a fork of an earlier log. `serve` requires it. A state file is locked while in use (`<state>.lock`), so a second witness process on the same machine refuses to start with it.

Run the conformance checker against both `vectors/v0` and `vectors/v1` (Rust or TypeScript verifier):

```bash
cargo run -p keygraft-check -- --bin target/release/keygraft --vectors vectors/v0
cargo run -p keygraft-check -- --bin target/release/keygraft --vectors vectors/v1
cargo run -p keygraft-check -- --bin implementations/ts/keygraft-ts.ts --vectors vectors/v0
cargo run -p keygraft-check -- --bin implementations/ts/keygraft-ts.ts --vectors vectors/v1
```

## Workspace & Implementations

- `crates/pqpolicy`: standalone, `#![forbid(unsafe_code)]`, zero-crypto threshold evaluator (`k`, `min_q`, `allow`, `classical_cutoff`) plus an OpenSSH 10.6 hybrid signer adapter (`ssh-mldsa44-ed25519`).
- `crates/keygraft`: core library with a strict JSON/JCS parser, multicodec key/signature registry (`Ed25519`, `ML-DSA-44/65/87`, `P-256`, `secp256k1`), `v: 0` & `v: 1` (offline recovery) log verifier, witness receipts, `adapter` boundary, and pluggable `CryptoBackend` (`aws-lc-rs` default, optional `backend-rustcrypto` for cross-backend verification).
- `crates/keygraft-cli`: `keygraft` CLI (`init`, `bind`, `rotate`, `recover`, `revoke`, `verify`, `policy-eval`) with `--json` output and stable exit codes.
- `crates/keygraft-witness`: reference ML-DSA-65 witness (`init`, `sign`, and minimal `serve` HTTP/1.1 server) with first-seen fork protection, kept in a state file.
- `crates/keygraft-check`: language-agnostic conformance harness grading any implementation against `vectors/v0/` and `vectors/v1/` by spec clause ID.
- `implementations/ts`: independent TypeScript verifier library for browsers, Node and Bun (`@noble/post-quantum` + `@noble/curves`), passing all `v0` and `v1` conformance vectors. See its [README](implementations/ts/README.md).

## Used by

- **[Twigpine/node](https://github.com/Twigpine/node)**: decentralized Git forge using `keygraft` for post-quantum `did:key` binding/rotation/revocation, CLI ML-DSA-65 request signing, RFC 9421 node authentication, and gossipsub log replication.

## Why

A `did:key` *is* the public key. Swapping signature algorithms for new artifacts does not move an existing identity, so every Ed25519 `did:key` becomes forgeable on the day Ed25519 falls. Open issues in `did:key`, `did:webvh`, `rust-libp2p`, `kubo`, `gittuf`, and Twigpine node all circle this problem, and the only existing design with pre-rotation (KERI) is heavy to adopt. See [docs/IDEA.md](docs/IDEA.md).

## Non-goals

- Not a new DID method with a resolver or a registry.
- Not a replacement for Ed25519 in per-request authentication.
- Not key encapsulation, envelopes, or encryption (harvest-now-decrypt-later is a separate problem).
- Not a promise that a forged rival log is impossible after a break. See the threat model in [docs/SPEC.md](docs/SPEC.md).

## Docs

- [docs/IDEA.md](docs/IDEA.md): the problem, who needs it, prior art.
- [docs/SPEC.md](docs/SPEC.md): v0.4 draft spec with clause IDs (`KG-1` through `KG-44`).

## License

Apache-2.0 OR MIT, at your option. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
