# keygraft

keygraft is a key-rotation and post-quantum binding layer for did:key style identities, with a small policy evaluator (pqpolicy) that counts quantum-resistant signers separately from classical ones. An Ed25519 did:key signs a record that binds it to an ML-DSA-65 key and commits to a hash of the next key set. If that record is anchored somewhere before Ed25519 breaks, the identity can keep working afterward. If it is not, nothing in this project can save it, and the docs say so.

Status: draft, pre-alpha. There is no code yet. The spec is v0 and several decisions are marked OPEN.

## Why

A did:key is the public key. Swapping signature algorithms for new artifacts does not move an existing identity, so every Ed25519 did:key becomes forgeable on the day Ed25519 falls. Open issues in did:key, did:webvh, rust-libp2p, kubo, gittuf and Twigpine node all circle this problem, and the only existing design with pre-rotation (KERI) is heavy to adopt. See docs/IDEA.md.

## Non-goals

- Not a new DID method with a resolver or a registry.
- Not a replacement for Ed25519 in per-request authentication.
- Not key encapsulation, envelopes, or encryption (harvest-now-decrypt-later is a separate problem).
- Not SSH, GPG or Sigstore integration in the MVP.
- Not a promise that a forged rival log is impossible after a break. See the threat model in docs/SPEC.md.

## Docs

- [docs/IDEA.md](docs/IDEA.md): the problem, who needs it, prior art.
- [docs/SPEC.md](docs/SPEC.md): draft v0 spec with clause IDs.
- [docs/PLAN.md](docs/PLAN.md): two-week MVP plan and later milestones.

## License

Apache-2.0 OR MIT, at your option. See LICENSE-APACHE and LICENSE-MIT.
