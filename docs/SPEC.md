# keygraft spec, draft v0.4

Date: 2026-12-29. Status: draft v0.4. v0 and v1 records remain valid, and the record format has not changed. v0.3 added verifier rules for outdated logs and for the classical cutoff. v0.4 defines the output for a revoked identity and limits which rival bindings count as a fork after the classical cutoff. Deferred items are marked DEFERRED.

Each normative clause starts with an ID like [KG-12]. KG-1 through KG-36 are frozen from v0. KG-37 through KG-40 are appended by v0.2, KG-41 through KG-43 by v0.3, and KG-44 and KG-45 by v0.4. They keep those numbers wherever they appear in the document. The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.

## 1. Terminology

- Identity: a controller whose root identifier is an Ed25519 did:key.
- Root DID: the did:key string of the Ed25519 key that signed the first record. It never changes.
- Key set: an ordered list of public keys, each with an algorithm tag.
- Record: a signed statement in the identity's log. Four types: binding, rotation, recovery, revocation.
- Log: the sequence of records for one identity, linked by hash.
- Quantum-resistant (QR): an algorithm in the registry (section 3) marked yes. Ed25519 is not QR. ML-DSA is.
- Verifier: any program that checks a log or evaluates a policy.
- Anchor: external evidence that a record existed by a given time (witness receipt, transparency log entry, signed git ref).
- Classical cutoff: a verifier-configured time after which classical signatures no longer count (section 10).

## 2. Identifiers

[KG-1] The root DID MUST be a did:key whose method-specific id decodes to an Ed25519 public key (multicodec 0xed, 32 bytes). keygraft defines no new DID method in v0.2.

[KG-2] A key in a record is written as a multibase string: the letter `u` followed by the unpadded base64url encoding of (unsigned-varint multicodec code, then raw public key bytes). Multicodec codes come from https://github.com/multiformats/multicodec/blob/master/table.csv, where the Ed25519 and ML-DSA entries are still marked draft.

[KG-3] A verifier MUST reject a key whose multicodec code is not in the registry, whose varint is not minimally encoded, or whose byte length differs from the registry length for that code.

[KG-4] Implementations MUST NOT apply a single fixed maximum length to a did:key or key string. Caps are per key type (section 3). This corrects the pattern in `twigpine-core/src/did.rs:110` (a 64-character cap), which would reject every ML-DSA key.

Note: `keygraft` does not define a `did:keygraft` method. Keys inside records use the `u` + unpadded base64url multibase form in [KG-2]. Upstream `w3c-ccg/did-key-spec` PR #78 (merged 2026-12-14, closing #74) adopted this exact `u` multibase encoding for ML-DSA-44/65/87 (`0x1210`–`0x1212`) with fragment `#vm` (`did:key:u...#vm`). Prefixing any ML-DSA key string from [KG-2] with `did:key:` therefore produces a valid W3C `did:key` (`did:key:ukC...`, `did:key:ukS...`, `did:key:uki...`). `did-key-spec` #78 covers minting new PQ `did:key`s, whereas `keygraft` covers migrating, rotating, and recovering existing classical `did:key:z...` identities under [KG-1].

## 3. Algorithm registry and length caps

| Algorithm | Multicodec | Varint prefix | Public key | Signature | QR |
|---|---|---|---|---|---|
| Ed25519 | 0xed | ed 01 | 32 B | 64 B | no |
| P-256 | 0x1200 | 80 24 | 33 B compressed SEC1 | 64 B raw `r\|\|s` | no |
| secp256k1 | 0xe7 | e7 01 | 33 B compressed SEC1 | 64 B raw `r\|\|s` | no |
| ML-DSA-44 | 0x1210 | 90 24 | 1312 B | 2420 B | yes |
| ML-DSA-65 | 0x1211 | 91 24 | 1952 B | 3309 B | yes |
| ML-DSA-87 | 0x1212 | 92 24 | 2592 B | 4627 B | yes |

Sizes for ML-DSA are the FIPS 204 parameter-set values: https://csrc.nist.gov/pubs/fips/204/final. The 2420 and 3309 byte figures also appear in didwebvh #280.

[KG-5] Verifiers MUST implement Ed25519 and ML-DSA-65. Verifiers MAY implement P-256, secp256k1, ML-DSA-44 and ML-DSA-87. Producers SHOULD use ML-DSA-65. A verifier that meets a registered but unimplemented algorithm MUST fail with KG_UNSUPPORTED_ALG, not skip the key.

[KG-6] Caps derived from the table, applied before any cryptographic work:

- Key string (`u` + base64url): Ed25519 47 chars, P-256 48, secp256k1 48, ML-DSA-44 1753, ML-DSA-65 2607, ML-DSA-87 3460.
- Signature string (base64url, no multibase prefix): Ed25519 86 chars, P-256 86, secp256k1 86, ML-DSA-44 3227, ML-DSA-65 4412, ML-DSA-87 6170.
- did:key method-specific id (base58btc multibase for [KG-1] root DIDs): at most 1 + ceil(1.38 * (varint length + key length)) characters, which is 48 for Ed25519. (For `u` base64url `did:key` identifiers defined in `did-key-spec` #78, the `u` + base64url caps above apply.)

[KG-7] A signature whose decoded length is not exactly the registry length MUST be rejected with KG_BAD_LENGTH. Verifiers MUST NOT accept truncated, padded or concatenated signatures.

[KG-40] P-256 and secp256k1 public keys MUST be compressed SEC1 points (33 bytes). Their signatures MUST be fixed-width 32-byte `r` followed by fixed-width 32-byte `s` over SHA-256(message). Verifiers MUST accept either high-S or low-S `s` values; record ids exclude signatures, so ECDSA signature malleability does not change a record id.

[KG-8] A serialized envelope MUST NOT exceed 96 KiB, and a key set MUST NOT hold more than 8 keys. (A 2-key Ed25519 + ML-DSA-65 hybrid set is ~11 KiB; 96 KiB leaves headroom for up to 8 ML-DSA-87 keys and signatures while bounding memory before parsing.)

## 4. Canonical encoding and signed bytes

Choice: JSON Canonicalization Scheme (JCS, RFC 8785, https://www.rfc-editor.org/rfc/rfc8785).

Why JCS: the Twigpine attestation code already signs a JCS input with a domain string (`twigpine-attest/src/attestation.rs`), did:webvh uses the `eddsa-jcs-2022` cryptosuite for its log, records stay readable in a terminal, and every language has a JSON library plus a JCS helper. The alternative, deterministic CBOR (RFC 8949 section 4.2.1, https://www.rfc-editor.org/rfc/rfc8949), is smaller on the wire and has cleaner binary fields, but it has the same canonicalization pitfalls and nothing in the first user's stack uses it. Binary values in JCS records are base64url strings, which costs about a third in size. The records are small and rare, so that is acceptable.

[KG-9] A record body MUST be a JSON object serialized under JCS. Numbers MUST be integers in the range 0 to 2^53 - 1. Floats, negative numbers, `null` (except where a field allows it), duplicate keys and unknown fields MUST be rejected with KG_BAD_ENCODING.

[KG-10] A verifier MUST re-serialize the parsed body with JCS and compare the bytes to what it will hash and verify. If the input was not already in canonical form, the verifier MUST reject it. It MUST NOT verify over a different serialization than the one it hashes.

[KG-11] The signed bytes for one signature are: the ASCII domain string, then the JCS bytes of the body. The domain strings are:

- `keygraft/v0/binding\n`
- `keygraft/v0/rotation\n`
- `keygraft/v0/revocation\n`
- `keygraft/v0/recovery\n`
- `keygraft/v0/receipt\n` (witness receipts, section 8)

[KG-12] Domain strings are fixed per record type. A signature made for one type MUST NOT verify as another. The body also carries its `type`, and a verifier MUST check that the body's type matches the domain string it used. For ML-DSA (FIPS 204), producers and verifiers MUST use pure mode with an empty context string (`""`, length 0) in v0 and v1; domain separation is carried by the message prefix in [KG-11] so that `aws-lc-rs` (whose stable API uses empty context) and pure-Rust implementations interoperate.

Note: JCS is locked for v0 and v1 (deterministic CBOR is not used). Independent signatures per key are locked rather than IETF LAMPS composite signatures (`draft-ietf-lamps-pq-composite-sigs`), which target X.509/CMS and remain draft.

## 5. Record types

An envelope is `{"body": <record body>, "sigs": [<signature entry>, ...]}`. A signature entry is `{"key": <key string>, "sig": <base64url signature>}`.

Body fields common to all types:

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | Record version. 0 or 1 in v0.2. |
| `type` | string | `binding`, `rotation`, `recovery` or `revocation`. |
| `did` | string | The root DID. |
| `seq` | integer | 0 for the binding, then 1, 2, and so on. |
| `prev` | string or null | Record id of the previous record. `null` only when `seq` is 0. |
| `created` | integer | Unix seconds, claimed by the signer. Not trusted. |

Record id: the multibase base64url (`u`) encoding of the SHA-256 multihash (bytes `12 20` then 32 digest bytes) of the JCS bytes of the body. Signatures are not part of the id, because ML-DSA signing may be randomized and would otherwise make one record have many ids.

### 5.1 Binding

Extra fields: `keys` (key set), `next` (next-key commitment), and optionally `recovery` (recovery-key commitment).

[KG-13] A binding MUST have `seq` 0 and `prev` null. `keys[0]` MUST be an Ed25519 key that is exactly the key encoded in `did`. The set MUST contain at least one QR key. A binding is signed by every key in `keys`, which makes it a hybrid signature: the Ed25519 key proves it consents, and the QR key proves its holder consents.

[KG-14] There MUST be exactly one binding per identity. A second record with `seq` 0 and a different id is a fork (section 8).

### 5.2 Rotation

Extra fields: `keys` (the new key set), `next` (commitment for the set after this one), and optionally `recovery` (commitment for the recovery set after this one).

[KG-15] A rotation MUST have `seq` equal to the previous seq plus 1 and `prev` equal to the previous record id. The `keys` value MUST satisfy: the multihash defined in section 6 over the JCS bytes of the `keys` array equals the previous record's `next`. The new set MUST contain at least one QR key. The rotation MUST be signed by every key in its own `keys`.

[KG-16] A rotation need not be signed by any key in the previous set. The authority to rotate comes from knowing a preimage of the previous commitment. This is deliberate: if Ed25519 is broken, a signature by the old Ed25519 key proves nothing, while the hash commitment still binds the rotation to the owner. It also means a rotation cannot be authorized by an attacker who holds only old, broken keys.

[KG-37] `recovery` is optional on a v1 binding, rotation or recovery record. When present it MUST be the SHA-256 multihash commitment defined in section 6 over the JCS bytes of the JSON array of recovery key strings, in order. Recovery authority is read from the immediately previous record only: if that record omits `recovery`, no recovery record may follow it. A producer that wants recovery authority to survive a rotation or recovery MUST repeat or replace the commitment on that record.

### 5.3 Recovery

Extra fields: `keys` (the recovery key set), `next` (commitment for the set after this one), and optionally `recovery` (a replacement recovery commitment).

[KG-38] A recovery MUST have `seq` equal to the previous seq plus 1 and `prev` equal to the previous record id. Its `keys` commitment MUST equal the previous record's `recovery` commitment. The recovery key set MUST contain at least one QR key. The recovery MUST be signed by every key in its own `keys` and MUST carry a fresh `next` commitment. It MAY carry a replacement `recovery` commitment. After verification, the recovery key set is the current key set and later rotations follow the recovery record's `next` commitment.

### 5.4 Revocation

Extra fields: `keys`. No `next`.

[KG-17] A revocation MUST be signed by every key in its `keys`, and `keys` MUST be either exactly the current key set, or a key set that satisfies the commitment check in section 5.2 against the previous record's `next`. After a revocation, a verifier MUST reject any further record for that identity and MUST fail any policy check that depends on it.

[KG-44] For a revoked identity, a verifier MUST return an empty current key set and no `next` commitment. It MUST NOT return the keys that signed the revocation as current, so that a caller who does not check the revoked status has no key to trust.

Note: ordinary changes to a key set (growing or shrinking) are rotations. Recovery is only for the committed recovery set.

## 6. Next-key commitment

[KG-18] `next` and `recovery` are each the multibase base64url (`u`) encoding of the SHA-256 multihash (`12 20` plus 32 bytes, multihash code from https://github.com/multiformats/multicodec/blob/master/table.csv where `sha2-256` is 0x12, status permanent) of the JCS bytes of the JSON array of key strings for the next or recovery set, in order.

[KG-19] A verifier MUST compare commitments in constant time or compare the decoded 34-byte multihashes exactly. It MUST reject multihash codes other than 0x12 with a 32-byte digest in v0.2 (KG_BAD_COMMITMENT).

[KG-20] Producers MUST NOT reveal or reuse the private keys of a committed next set before rotating to it. Producers SHOULD generate the next ML-DSA key and the next Ed25519 key together at record creation and keep them offline until needed.

Note: v0.2 allows SHA-256 (`0x12`) only for `next`, `recovery`, and record ids. Because commitments are multihash-encoded, hash agility is already supported at the wire level if a future version adds another hash. Grover's algorithm gives at most a quadratic speedup on preimage search, leaving ~128-bit post-quantum preimage security for SHA-256 (NIST SP 800-208).

## 7. Log structure and chain rules

[KG-21] Records form a hash chain: each non-binding record's `prev` is the record id of the record before it. `seq` increases by exactly 1.

[KG-22] A log with a gap in `seq`, a repeated `seq`, a `prev` that does not match, a record for a different `did`, or any record after a revocation MUST be rejected as a whole with the specific error (section 11).

[KG-23] A `created` value is claimed by the signer. Verifiers MUST NOT use it for the classical cutoff, for expiry, or to order records. They order by `seq`. Time for policy purposes comes from anchors or from the verifier's own clock.

## 8. Forks, first-seen, and anchoring

A fork is two different valid records with the same `did` and `seq`. Cryptography cannot pick between them. Pre-rotation limits who can create one (only a holder of the committed next keys can fork at `seq` 1 or later), but at `seq` 0 any holder of the Ed25519 key can.

[KG-24] A verifier that keeps state MUST remember the first valid record id it accepted for each (did, seq). On meeting a different valid record for the same pair it MUST report KG_FORK, MUST mark the identity as forked, and MUST NOT switch to the new branch silently.

[KG-45] Once the classical cutoff has passed, a binding that conflicts with the remembered one counts as a fork under [KG-24] only if it meets [KG-43] itself. Otherwise the verifier MUST fail with KG_NOT_ANCHORED and MUST NOT change its state. Whoever breaks Ed25519 can sign a rival binding for any identity, and could otherwise get every identity marked as forked. A conflict at `seq` 1 or later is always a fork, because it takes a QR signature or the preimage of a commitment.

[KG-25] For a forked identity, a verifier MUST NOT accept new artifacts under keys that exist only on one branch after the fork point, unless an operator-supplied policy names the branch to follow. It MAY keep accepting artifacts valid under the last state both branches share.

[KG-41] A verifier that keeps state MUST reject a valid log that ends before the highest `seq` it has accepted for that did, with KG_STALE. Otherwise anyone could hide a rotation or a revocation by presenting an older copy of the log. It MUST check for a fork first, so that a shorter rival log is reported as KG_FORK. A stale log MUST NOT change the stored state.

[KG-26] A stateless verifier cannot detect forks. Its result MUST say `anchored: false` and MUST NOT present the log as final.

Anchor options. The verifier receives anchor evidence from the caller. keygraft defines the format of a witness receipt only; the others are described so that adapters can be written.

1. Witness receipt: an envelope `{"body": {"v": 0, "type": "receipt", "did": ..., "seq": ..., "id": <record id>, "witness": <key string>, "time": <integer>}, "sigs": [{"key": <witness key string>, "sig": <base64url signature>}]}` serialized with JCS and signed under the `keygraft/v0/receipt\n` domain. It follows the same strict parsing, JCS re-serialization, and length-cap rules as records. Witnesses that hold ML-DSA keys give receipts that survive an Ed25519 break. Verifiers configure the witness keys they trust and a threshold of them.
2. Transparency log: an append-only Merkle log of record ids with signed tree heads. Not specified in v0.2.
3. Git ref in a Twigpine node: the record published as an append-only ref. Today a Twigpine ref update is signed with Ed25519, and nodes gossip them, so this is first-seen evidence that gets stronger as more independent nodes hold it, not evidence that survives a break by itself. The Twigpine PQ report suggests storing the binding on nodes and optionally in the DHT and notes it is only trustworthy if created while Ed25519 is unbroken.

[KG-27] Receipts MUST be verified with the same hybrid and length rules as records. A receipt for a record id the verifier has not seen does not make that record valid.

[KG-42] A receipt counts for a record only if its `did`, `seq` and `id` all match that record, its `witness` is a trusted key and is the key that signed it. Once the classical cutoff has passed, it counts only if its witness key is QR, because whoever breaks a classical witness key can forge a receipt with any date. A receipt for the binding MUST then also have a `time` before the cutoff. A receipt for a later record has no such limit: forging that record would take an ML-DSA forgery and, for a rotation or recovery, a preimage of a commitment. Limiting its date would reject every rotation and revocation made after the cutoff, while still accepting the log with that record left out. A well-formed receipt that does not count MUST be ignored, not treated as an error.

[KG-43] Once the classical cutoff has passed, a verifier MUST require at least one receipt that counts for the binding, even if its configured threshold is 0. Without one it MUST fail with KG_NOT_ANCHORED.

### The forged rival log after a break

This is the weak point and it has no complete fix.

Say Ed25519 is broken on some day D. An attacker can now sign anything as any Ed25519 key.

- If the owner published a binding before D and a verifier saw it (or holds a pre-D anchor for it), the attacker cannot rotate: they do not know a preimage of the commitment, and they cannot forge the ML-DSA signature. The attacker's best move is a rival `seq` 0 binding for the same did, signed with the forged Ed25519 key and an attacker ML-DSA key. A verifier with the real binding rejects it, as a fork before the cutoff and as not anchored after it [KG-45]. This works.
- If the owner published a binding before D but a verifier first meets this identity after D with no anchor evidence, the verifier sees two valid `seq` 0 bindings and nothing to choose between them. Honest and rival are indistinguishable by cryptography. The verifier needs anchors dated before D, or must decline to trust.
- If the owner never published a binding before D, the identity is lost for any verifier that has no prior state. keygraft cannot fix that. It is why the project asks owners to bind early.

D is not known in advance and may never be announced. Verifiers therefore choose a classical cutoff (section 10), and from that time they accept an Ed25519-rooted identity only if it presents anchor evidence dated before the cutoff.

DEFERRED (post-v0): witness network operation, discovery, and external anchoring for pre-existing Twigpine identities (e.g. node gossip, transparency logs). v0 defines the receipt format and leaves deployment to the operator.

## 9. Verification algorithm

Input: a list of envelopes, optional anchor evidence, verifier state (possibly empty), `now`, and a verifier configuration (classical cutoff, trusted witnesses, required anchor threshold). Output: the identity's current key set, plus status flags (`anchored`, `forked`, `revoked`), or an error.

1. Reject if the list is empty or has more than 1024 records. Each envelope MUST be at most 96 KiB, checked before parsing.
2. For each envelope in order, parse the JSON strictly (section 4). Reject unknown fields, duplicate keys and non-integer numbers.
3. Check `v` equals 0 or 1, `type` is one of the four, `did` is a valid root DID, and all key and signature strings pass the caps in section 3. Run all length checks before any signature verification.
4. Re-serialize the body with JCS and require byte equality with the input body.
5. Record 0 must be a binding. Check section 5.1: `seq` 0, `prev` null, `keys[0]` equals the key in `did`, at least one QR key, no duplicate keys, at most 8 keys.
6. For each key in the current record's `keys`, find exactly one signature entry with that key. Reject if any key lacks a signature, if any signature has a key outside the set, or if any key appears twice. Verify each signature over domain plus JCS body using strict verification (Ed25519 per RFC 8032 with canonical S and small-order rejection, ML-DSA per FIPS 204). All MUST verify. One failure fails the record (KG_BAD_SIG).
7. For each later record: check `seq` is previous plus 1 and `prev` equals the previous id. For a rotation, check the commitment of `keys` equals the previous `next` and the set has at least one QR key. For a recovery, check section 5.3. For a revocation, check section 5.4.
8. Apply the fork rules, then the stale-log rule [KG-41], against verifier state (section 8).
9. After the last record, if it is a revocation, return status revoked with no keys [KG-44]. Otherwise return the final key set and the `next` commitment.
10. Evaluate anchors: if the configuration requires anchors, check that receipts for the binding id (and for the latest record id) meet the witness threshold as limited by [KG-42]. If the classical cutoff has passed, also apply [KG-43]. Set `anchored` if receipts that count cover both records. Then add each accepted record id to the state.
11. Never return a partial result. Any error aborts verification with one error code.

Verifiers MUST NOT cache a positive result across a change to their configuration or state.

## 10. pqpolicy: threshold semantics

A policy is `{"k": integer, "min_q": integer, "allow": [algorithm ids], "classical_cutoff": integer or null}`.

Input: a policy, a list of verified signers, and `now`. A signer is a distinct public key that produced a valid signature, with its algorithm tag. A hybrid signer, such as an Ed25519 plus ML-DSA pair that both verified, is one signer and counts as QR. An OpenSSH `ssh-mldsa44-ed25519` key is treated as a hybrid signer of that kind.

[KG-28] A signer counts toward `k` only if its algorithm is in `allow`, and, when `classical_cutoff` is set and `now` is at or after it, only if it is QR. Duplicate keys count once.

[KG-29] The policy is satisfied only if the number of counted signers is at least `k` and at least `min_q` of the counted signers are QR. The QR count is taken over the same set that satisfies `k`, not over all keys that exist.

[KG-30] A policy MUST be rejected with KG_POLICY_INVALID if `k` is 0, `min_q` is greater than `k`, or `allow` is empty. A policy whose `min_q` exceeds the number of QR signers in the configured signer list is unsatisfiable, and a verifier SHOULD warn at load time when it can see the list.

[KG-31] `now` MUST come from the verifier's clock or from verified anchor time. It MUST NOT come from a record's `created` field.

Examples:

| Setup | Policy | Result |
|---|---|---|
| gittuf case: 5 keys, 3 Ed25519 and 2 ML-DSA, threshold 3 | `k=3, min_q=0` | Satisfied by the 3 Ed25519 signatures. Not quantum-resistant. This is the gittuf #1516 problem. |
| Same | `k=3, min_q=2` | Needs both ML-DSA signers plus one more. Forging the 3 Ed25519 keys no longer works. |
| Same | `k=3, min_q=3` | Unsatisfiable. Only 2 QR signers exist. |
| 2 Ed25519 + 1 hybrid signer, `k=2, min_q=1` | any 2 signers including the hybrid one | Satisfied. The hybrid signer is the QR one. |
| Same, `now` after `classical_cutoff` | `k=2, min_q=1` | Only QR signers count, so only 1 counts. Not satisfied. |

[KG-32] Two entry points are defined. The first takes the message, signatures and keys and does the cryptography itself for registry algorithms. The second takes a list of signer algorithm tags that the caller already verified (for SSH signatures, DSSE or UCAN). The second entry point cannot check the caller's claim, and its documentation MUST say so.

Note: for the second (caller-verified) entry point, each verified signer is passed as a `(signer_id, alg_id, is_qr)` tuple/struct (e.g. a `VerifiedSigner` trait or struct). Deduplication uses `signer_id`; v0 counts distinct keys because it cannot tell whether two keys belong to the same principal.

## 11. Error codes

A verifier returns exactly one of these, with no partial result.

| Code | Meaning |
|---|---|
| KG_BAD_ENCODING | Not valid strict JSON, non-canonical, floats, unknown or duplicate fields, oversize. |
| KG_UNKNOWN_ALG | Multicodec code not in the registry. |
| KG_UNSUPPORTED_ALG | In the registry, not implemented here. |
| KG_BAD_LENGTH | Key, signature or digest has the wrong length for its algorithm. |
| KG_BAD_DID | Root DID does not decode to an Ed25519 key, or does not match `keys[0]`. |
| KG_BAD_SIG | A required signature is missing, extra, duplicated, or fails verification. |
| KG_NO_QR_KEY | A key set has no quantum-resistant key. |
| KG_BAD_CHAIN | `seq` or `prev` is wrong, or a record is for another did. |
| KG_BAD_COMMITMENT | Rotation keys do not match the previous `next`, recovery keys do not match the previous `recovery`, or the multihash is malformed. |
| KG_AFTER_REVOCATION | Record follows a revocation. |
| KG_FORK | Two valid records with the same did and seq. |
| KG_STALE | The log ends before a record the verifier has already accepted. |
| KG_NOT_ANCHORED | The configuration or a passed classical cutoff requires anchors, and they are missing or do not count. |
| KG_POLICY_INVALID | Policy parameters are invalid. |
| KG_POLICY_UNMET | Policy is valid and not satisfied. |

## 12. Versioning and agility

[KG-33] The `v` field is the record format version. A verifier MUST reject a version it does not implement. A v0 record is never reinterpreted under a later version. v0.2 verifiers MUST accept `v` 0 and `v` 1.

[KG-39] A `recovery` field and every record of type `recovery` MUST use `v` 1. Other records MAY use `v` 0 or `v` 1. Records without recovery fields have identical chain semantics under both versions.

[KG-34] New algorithms are added to the registry in section 3 without changing `v`, provided the record format does not change. A verifier that does not know the algorithm rejects with KG_UNKNOWN_ALG, which is the intended fail-closed behavior.

[KG-35] Algorithm identifiers are multicodec codes, so a renamed or re-numbered draft algorithm is a registry change visible in one place. This matters: keys made with OpenSSH 10.4 and 10.5 had to be regenerated at 10.6 because the hybrid algorithm was renamed (https://pqchandbook.com/news/2026/openssh-hybrid-ml-dsa-signatures/).

[KG-36] Test vectors and the conformance checker are versioned with the spec. A vector for v0 MUST continue to pass under any implementation that claims v0.

Note: v0.2 allows SHA-256 (`0x12`) only for `next`, `recovery`, and record ids (see section 6).

## 13. Security considerations and threat model

Attackers considered:

1. Classical attacker (before any break). Can replay, reorder, truncate and tamper with records and logs. Defenses: hybrid signatures that must all verify, hash chain, domain separation, strict parsing, length caps, and rejection of outdated logs by verifiers that keep state. They cannot forge Ed25519 or ML-DSA signatures.
2. Quantum attacker after a break of Ed25519 (day D). Can forge any Ed25519 signature, and so can compute the private key of any published Ed25519 key, including the old keys of a rotated identity and the next Ed25519 key once it has been revealed in a record. Cannot forge ML-DSA signatures or invert SHA-256. Defenses: pre-rotation commitment (they cannot satisfy a commitment they do not know a preimage for), required ML-DSA signature on every record. Not defended: seq 0 rival bindings with no anchors (section 8).
3. Key compromise. If one private key in a set leaks, rotation requires the committed next set, so an attacker with the current keys cannot rotate away from the owner, but can sign artifacts as the current set until a rotation or revocation is seen. The owner rotates early. Verifiers that never see the rotation keep trusting the compromised set. OPEN: revocation distribution is not specified. A recovery key set is a second path to control the identity and MUST be protected at least as well as the committed next set; once used in a recovery record it is public and MUST NOT be committed again.
4. Replay. A record replayed into another position fails the `seq` and `prev` checks. A record replayed for another did fails the `did` check. A signature replayed across record types fails domain separation. Old logs replayed to a verifier with no state look valid but old: that is a freshness problem (a verifier cannot prove it has the latest record), and only anchors or the caller's own state help.
5. Downgrade. A body names the algorithm of every key and the set must hold a QR key, so stripping the ML-DSA key breaks the signature check. An attacker who convinces a verifier to run with `allow` that includes only classical algorithms defeats pqpolicy; configuration is trusted input.
6. Signature stripping or substitution. Every key in the set must have exactly one signature and no extras, so a classical-only signature set fails.
7. Implementation risk. The RustCrypto ml-dsa crate says it has never been independently audited. aws-lc-rs has ML-DSA marked stable since 1.18.0. Both are young. keygraft dual-signs for exactly this reason, so a flaw in either algorithm alone does not break a binding, but a flaw in both would.

Not defended:

- Side channels on signing devices.
- A holder who never published a binding before D.
- Social attacks on whoever runs witnesses or anchors.
- Malicious `created` values, which are ignored by design.

## 14. Resolved and deferred decisions

Resolved for v0:
1. Encoding: JCS (RFC 8785), locked for v0 (section 4).
2. ML-DSA context string: pure mode, empty context (`""`) for interoperability with `aws-lc-rs`; domain separation is carried by the message prefix in [KG-11] (section 4).
3. Hybrid format: independent signatures per key, all required to verify; no IETF LAMPS composite signatures in v0 (section 4).
4. Size limits: 96 KiB max envelope, 8 keys max per key set, 1024 records max per log (sections 3 and 9).
5. Witness receipt format: same envelope/JCS/domain-separation structure as records (section 8).
6. Hash algorithm: SHA-256 (`0x12`) only in v0, multihash-encoded for future agility (section 6).
7. Foreign signers in `pqpolicy`: caller-verified `(signer_id, alg_id, is_qr)` input, distinct keys counted once (section 10).
8. Naming: no `did:keygraft` method; record keys use [KG-2] (`u` + base64url), which matches the ML-DSA `did:key:u...#vm` encoding merged in `w3c-ccg/did-key-spec` #78 (section 2).

Resolved for v0.2:
1. Recovery: a second offline commitment authorizes a `recovery` record; omission on the latest record removes recovery authority until a later rotation or recovery sets it again (section 5).
2. Classical curves: P-256 and secp256k1 are MAY registry algorithms with compressed SEC1 public keys and fixed-width raw signatures (section 3).
3. Compatibility: v0 records remain valid, while recovery fields and recovery records require `v` 1 (section 12).

Resolved for v0.3:
1. Outdated logs: a verifier with state rejects a log that leaves out records it has accepted (section 8).
2. Classical cutoff: once passed, the binding always needs an anchor dated before it, and only QR witnesses count (section 8).

Resolved for v0.4:
1. Revoked identities: the output has no current keys and no `next` commitment (section 5.4).
2. Forks after the classical cutoff: a rival binding needs an anchor dated before the cutoff to count as a fork (section 8).

Deferred after v0.4:
1. Witness network operation, discovery, and external anchoring for pre-existing identities (section 8).
2. Optional registry support for `SLH-DSA-SHA2-128s` (`0x1220`, added in `w3c-ccg/did-key-spec` #78) and helper conversion to/from `did:key:u...#vm` verification methods.
3. Optional migration support for `P-256` and `secp256k1` `did:key:z...` root identifiers (currently [KG-1] restricts root DIDs to Ed25519).
