# keygraft: idea

Date: 2026-12-04. Status: draft.

## The problem

A did:key identifier is the public key, encoded. There is nothing else in it. For Ed25519 that means the identity is the key, for as long as the identity exists. If a quantum computer capable of running Shor's algorithm against Curve25519 shows up, anyone can recover the private key for every published Ed25519 did:key and sign as that identity. Moving new signatures to ML-DSA does not help, because the identifier that other systems have stored, delegated to and pinned is still the Ed25519 one.

The fix has to exist before the break. The owner has to publish, while Ed25519 is still sound, a signed statement that ties the Ed25519 identity to a post-quantum key and commits to what comes next. After the break, a verifier that saw that statement can keep trusting the identity through the PQ key. A verifier that never saw it has no way to tell the real owner from an attacker who now holds the Ed25519 key.

keygraft is a small spec, a Rust crate and a checker for that statement and for the rotation records that follow it. pqpolicy, a threshold evaluator that knows which signers are quantum-resistant, ships in the same crate.

## Who needs it

All of these were open on 2026-12-04.

- w3c-ccg/did-key-spec #74, "did:key and post-quantum cryptography" (closed 2026-12-14 by PR #78): https://github.com/w3c-ccg/did-key-spec/issues/74. PR #78 added ML-DSA-44/65/87 (`0x1210`–`0x1212`) and SLH-DSA-SHA2-128s (`0x1220`) using `u` (base64url) + `#vm` (`did:key:u...#vm`), matching `keygraft`'s `[KG-2]` encoding byte-for-byte. That lets systems mint *new* PQ `did:key` identifiers, while leaving migration and rotation of *existing* classical `did:key:z...` identities to `keygraft`.
- decentralized-identity/didwebvh #280, "Add PQC support for the auth proofs". A maintainer comment in the thread says the PQ signature on the log may not be needed if pre-rotation carries the PQ protection, and the thread leans toward ML-DSA-65 because phone makers are adding hardware support for -65 and -87: https://github.com/decentralized-identity/didwebvh/issues/280
- libp2p/rust-libp2p #6462, "Implement Post-Quantum Identities (ML-DSA / RFC-0004)": https://github.com/libp2p/rust-libp2p/issues/6462
- ipfs/kubo #11281, "Post-quantum key support in Kubo": https://github.com/ipfs/kubo/issues/11281
- gittuf/gittuf #1516, "Support for Quantum-resistant signing in the Root of Trust". It also states the threshold problem pqpolicy exists for: a 3-of-5 root with two ML-DSA keys and three Ed25519 keys is not quantum-resistant, because a forger of Ed25519 meets the threshold alone: https://github.com/gittuf/gittuf/issues/1516
- Twigpine/node #29, "Agents with rotated/compromised keys can't be deregistered". This issue shows the rotation need inside Twigpine. It is closed; I did not check what the closing change covers. The Twigpine PQ readiness report (2026-12-04) found no rotation path for did:key identities in `twigpine-core/src/did.rs`, which also hardcodes the Ed25519 multicodec prefix (line 21) and caps the method-specific id at 64 characters (line 110). That cap rejects any ML-DSA did:key, whose public key alone is 1,952 bytes at the -65 level. https://github.com/Twigpine/node/issues/29

The first real user is Twigpine node, where the maintainers already treat did:key as the identity of agents and users.

## Prior art and why it does not close the gap

KERI (Key Event Receipt Infrastructure, Samuel Smith, https://arxiv.org/abs/1907.02143) has pre-rotation: each key event commits to a digest of the next key, so a break of the current key does not let an attacker rotate. This is the model keygraft borrows. KERI as a stack brings its own encoding (CESR), witness and watcher roles, and its own identifier scheme. Adopting it means adopting an ecosystem. keygraft keeps the one idea and leaves the rest.

did:webvh (https://identity.foundation/didwebvh/) has a verifiable log with pre-rotation and is discussing PQC in #280, but it is a DID method bound to web hosting. It does not help an existing did:key.

did:plc (https://web.plc.directory/spec/v0.1/did-plc) has signed operation logs and rotation keys, derives the DID from the hash of the genesis operation, and relies on a directory service. It supports only secp256k1 and P-256 for rotation keys today. Its identifiers are not did:key identifiers.

gittuf (https://github.com/gittuf/gittuf) has key metadata and thresholds for Git repositories and has an open request for ML-DSA. It has no algorithm-aware threshold yet; #1516 describes the gap and suggests formalising it as a gittuf proposal (GAP) later.

OpenSSH 10.6, released 2026-10-06, added a hybrid `ssh-mldsa44-ed25519` signature algorithm: https://www.openssh.org/txt/release-10.6. Git can sign commits with SSH keys, so signing commits with a hybrid key is possible today. That solves signing a new artifact. It does not give an existing identity a way to move to the new key, and it does not say what a verifier should do with a mixed set of signers. keygraft treats an OpenSSH hybrid key as one more signer type, not as a competitor.

I searched GitHub and the web for a shipped neutral project that binds a did:key to an ML-DSA key with pre-rotation and found none. The search tools were weak, so read that as "not found".

## Design principles

1. Small core. One crate with few dependencies, one record format, one verification function.
2. Fail closed. Anything unknown, unparsable, oversized or ambiguous is a rejection, not a warning.
3. Everything carries an algorithm tag. Keys are multicodec-prefixed. No code path may assume a key type from its position or length.
4. Hybrid by default. A binding needs a classical and a post-quantum signature, and both must verify.
5. Say what is not solved. The rival-log problem after a break has no cryptographic answer, only anchoring and policy, and the spec states that.
6. Spec first, then vectors, then code. A second implementation should be able to pass the conformance checker without reading the Rust.
