# keygraft

`keygraft` is a key-rotation and post-quantum binding layer for `did:key` identities, paired with `pqpolicy`, a standalone threshold policy evaluator that counts quantum-resistant signers separately from classical ones.

An Ed25519 `did:key` signs a binding record that links it to an ML-DSA-65 key and commits to a SHA-256 hash of the next key set. If that record is anchored before Ed25519 breaks, the identity can keep rotating and verifying afterward. If it is not, nothing in this project can save it, and the spec says so.

Status: **v0.1.0-draft** — spec, Rust workspace (`pqpolicy`, `keygraft`, `keygraft-cli`, `keygraft-check`), and 43 conformance vectors are implemented.

## Quickstart

Build the CLI and run a full `init -> bind -> rotate -> verify` lifecycle:

```bash
cargo build --release -p keygraft-cli

TMP=$(mktemp -d)
./target/release/keygraft init \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json"

./target/release/keygraft bind \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json" \
  --log "$TMP/log.json"

./target/release/keygraft rotate \
  --keys "$TMP/keys.json" \
  --next-keys "$TMP/next-1.json" \
  --replacement-next-keys "$TMP/next-2.json" \
  --log "$TMP/log.json"

./target/release/keygraft verify "$TMP/log.json" --json
```

Run the conformance checker against the v0 test vectors:

```bash
cargo run -p keygraft-check -- --bin target/release/keygraft --vectors vectors/v0
```

## Workspace crates

- `crates/pqpolicy`: standalone, `#![forbid(unsafe_code)]`, zero-crypto threshold evaluator (`k`, `min_q`, `allow`, `classical_cutoff`). Can be adopted independently by multi-sig or quorum systems (e.g. `gittuf`, SSH/DSSE/UCAN verifiers).
- `crates/keygraft`: core library — strict JSON/JCS parser, multicodec key/signature registry, log verifier, witness receipts, and pluggable `CryptoBackend` (`aws-lc-rs` default, optional `backend-rustcrypto` for cross-backend verification).
- `crates/keygraft-cli`: `keygraft` CLI (`init`, `bind`, `rotate`, `revoke`, `verify`, `policy-eval`) with `--json` output and stable exit codes.
- `crates/keygraft-check`: language-agnostic conformance harness that grades any implementation against `vectors/v0/` by spec clause ID (`KG-1`–`KG-36`).

## Why

A `did:key` *is* the public key. Swapping signature algorithms for new artifacts does not move an existing identity, so every Ed25519 `did:key` becomes forgeable on the day Ed25519 falls. Open issues in `did:key`, `did:webvh`, `rust-libp2p`, `kubo`, `gittuf`, and Twigpine node all circle this problem, and the only existing design with pre-rotation (KERI) is heavy to adopt. See [docs/IDEA.md](docs/IDEA.md).

## Non-goals

- Not a new DID method with a resolver or a registry.
- Not a replacement for Ed25519 in per-request authentication.
- Not key encapsulation, envelopes, or encryption (harvest-now-decrypt-later is a separate problem).
- Not SSH, GPG, or Sigstore integration in the MVP.
- Not a promise that a forged rival log is impossible after a break. See the threat model in [docs/SPEC.md](docs/SPEC.md).

## Docs

- [docs/IDEA.md](docs/IDEA.md): the problem, who needs it, prior art.
- [docs/SPEC.md](docs/SPEC.md): draft v0 spec with clause IDs (`KG-1`–`KG-36`).
- [docs/PLAN.md](docs/PLAN.md): MVP plan and later milestones.
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md): workspace architecture and implementation units.

## License

Apache-2.0 OR MIT, at your option. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
