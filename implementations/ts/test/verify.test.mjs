import assert from "node:assert/strict";
import { test } from "node:test";
import { KeygraftError, VerifierState, verifyLog } from "keygraft";
import * as f from "./fixtures.mjs";

const code = (expected) => (err) => err instanceof KeygraftError && err.code === expected;
const rejects = (expected, log, state = null, options) =>
  assert.throws(() => verifyLog(log, state, options), code(expected));

const b = f.binding();
const witness = f.pqKey(9);
const other = f.pqKey(8);
const anchor = { witnesses: [witness.id], anchorThreshold: 1 };

function corrupt(envelope) {
  const o = JSON.parse(envelope);
  o.sigs[0].sig = (o.sigs[0].sig[0] === "A" ? "B" : "A") + o.sigs[0].sig.slice(1);
  return f.jcs(o);
}

test("returns the current keys and next commitment", () => {
  const result = verifyLog([b], null);
  assert.equal(result.did, f.did);
  assert.equal(result.revoked, false);
  assert.equal(result.anchored, false);
  assert.equal(result.next, f.commit(f.second));
  assert.deepEqual(result.keys.map((k) => k.algorithm), ["ed25519", "ml-dsa-65"]);
  assert.deepEqual(result.keys.map((k) => k.quantumResistant), [false, true]);
  assert.deepEqual(result.keys.map((k) => k.multibase), f.first.map((k) => k.id));
  assert.deepEqual(result.keys[1].bytes, f.first[1].pk);
});

test("follows a rotation", () => {
  const result = verifyLog([b, f.rotation(b)], null);
  assert.deepEqual(result.keys.map((k) => k.multibase), f.second.map((k) => k.id));
});

test("a revoked identity has no current keys", () => {
  const result = verifyLog([b, f.revocation(b)], null);
  assert.equal(result.revoked, true);
  assert.deepEqual(result.keys, []);
  assert.equal(result.next, null);
});

test("rejects records after a revocation", () => {
  const r = f.revocation(b);
  rejects("KG_AFTER_REVOCATION", [b, r, f.rotation(r, { seq: 2 })]);
});

test("rejects bad chains, commitments and signatures", () => {
  rejects("KG_BAD_ENCODING", []);
  rejects("KG_BAD_CHAIN", [f.rotation(b)]);
  rejects("KG_BAD_CHAIN", [b, f.rotation(b, { seq: 2 })]);
  rejects("KG_BAD_CHAIN", [b, f.rotation(b, { prev: f.multihash("x") })]);
  rejects("KG_BAD_COMMITMENT", [b, f.rotation(b, {}, f.third)]);
  rejects("KG_BAD_COMMITMENT", [b, f.revocation(b, {}, f.third)]);
  rejects("KG_BAD_SIG", [corrupt(b)]);
  rejects("KG_NO_QR_KEY", [f.binding({}, [f.first[0]])]);
  rejects("KG_BAD_DID", [f.binding({}, f.second)]);
});

test("rejects unknown fields named __proto__", () => {
  rejects("KG_BAD_ENCODING", ['{"__proto__":{},' + b.slice(1)]);
  rejects("KG_BAD_ENCODING", [b.replace('"sigs":[{', '"sigs":[{"__proto__":null,')]);
});

test("rejects a multicodec that only matches after 32-bit overflow", () => {
  const alias = f.edKey(1, [0xed, 0x81, 0x80, 0x80, 0x10]);
  rejects("KG_UNKNOWN_ALG", [f.binding({}, [...f.first, alias])]);
});

test("rejects a non-minimal multicodec", () => {
  rejects("KG_BAD_ENCODING", [f.binding({}, [...f.first, f.edKey(1, [0xed, 0x81, 0x00])])]);
});

test("rejects a second spelling of the same key or DID", () => {
  const [ed] = f.first;
  const last = ed.id.at(-1);
  const respelled = { ...ed, id: ed.id.slice(0, -1) + String.fromCharCode(last.charCodeAt(0) + 1) };
  assert.deepEqual(Buffer.from(respelled.id.slice(1), "base64url"), Buffer.from(ed.id.slice(1), "base64url"));
  rejects("KG_BAD_ENCODING", [f.binding({}, [...f.first, respelled])]);
  rejects("KG_BAD_DID", [f.binding({ did: f.didOf(ed, 1n << 272n) })]);
  rejects("KG_BAD_DID", [f.binding({ did: f.did.replace(":z", ":z1") })]);
});

test("finds the body by parsing, not by searching the text", () => {
  const { body, sigs } = JSON.parse(b);
  verifyLog([`{"sigs":${f.jcs(sigs)}, "body":${f.jcs(body)} }`], null);
  verifyLog([b.replace('"body"', '"\\u0062ody"')], null);
  rejects("KG_BAD_ENCODING", [b.replace('"body":{', '"body": {"created": 1,').replace('"created":1,"did"', '"did"')]);
});

test("rejects text that is not strict JSON", () => {
  for (const bad of [
    "", "[]", "null", b + "x", b.replace('"sigs"', '"\\ud800"'), b.replace('"sigs"', '"\ud800"'),
    "\ufeff" + b, b.replace('"created":1', '"created":1.0'), b.replace('"created":1', '"created":-1'),
    b.replace('"created":1', '"created":9007199254740992'), b.replace('"created":1', '"created":1,"created":1'),
    b + " ".repeat(96 * 1024), b.replace('"sigs":', '"sigs":[],"sigs":'),
    f.binding({ did: "\ud800" }), f.binding({ did: "\ud800" }).replace("\\ud800", "\ud800"),
  ]) rejects("KG_BAD_ENCODING", [bad]);
});

test("rejects record fields of the wrong type", () => {
  for (const bad of [{ prev: 0 }, { created: "1" }, { seq: "0" }, { v: 2 }, { v: null }, { did: 1 }, { keys: "x" }]) {
    rejects("KG_BAD_ENCODING", [f.binding(bad)]);
  }
});

test("detects a fork and remembers it", () => {
  const state = new VerifierState();
  verifyLog([b], state);
  const rival = f.binding({ next: f.commit(f.third) });
  rejects("KG_FORK", [rival], state);
  rejects("KG_FORK", [b], state);
  assert.equal(state.isForked(f.did), true);
});

test("a rival binding without an early anchor is not a fork after the cutoff", () => {
  const rival = f.binding({}, [f.first[0], other]);
  const after = (...receipts) => ({ ...anchor, classicalCutoff: 50, now: 50, receipts });
  const fresh = () => {
    const state = new VerifierState();
    verifyLog([b], state);
    return state;
  };
  const useless = [
    [],
    [f.receipt(rival, witness, 50)],
    [f.receipt(rival, other, 10)],
    [f.receipt(b, witness, 10)],
  ];
  for (const receipts of useless) {
    const state = fresh();
    const saved = JSON.stringify(state);
    rejects("KG_NOT_ANCHORED", [rival], state, after(...receipts));
    assert.equal(JSON.stringify(state), saved);
    assert.equal(verifyLog([b], state, after(f.receipt(b, witness, 10))).anchored, true);
  }

  let state = fresh();
  rejects("KG_FORK", [rival], state, after(f.receipt(rival, witness, 10)));
  assert.equal(state.isForked(f.did), true);

  state = fresh();
  rejects("KG_FORK", [rival], state, { ...after(), now: 49 });
  assert.equal(state.isForked(f.did), true);

  // Forking a later record takes a quantum-resistant key, so it needs no anchor to count.
  state = new VerifierState();
  verifyLog([b, f.rotation(b)], state);
  rejects("KG_FORK", [b, f.rotation(b, { created: 3 })], state, after());
  assert.equal(state.isForked(f.did), true);
});

test("state survives serialization", () => {
  const state = new VerifierState();
  verifyLog([b, f.rotation(b)], state);
  const restored = VerifierState.fromJSON(JSON.stringify(state));
  verifyLog([b, f.rotation(b)], restored);
  rejects("KG_FORK", [b, f.rotation(b, { created: 3 })], restored);
  rejects("KG_FORK", [b], VerifierState.fromJSON(JSON.stringify(restored)));
});

test("rejects a log that leaves out records it has seen", () => {
  for (const next of [f.rotation(b), f.revocation(b)]) {
    const state = new VerifierState();
    verifyLog([b], state);
    verifyLog([b, next], state);
    const saved = JSON.stringify(state);
    rejects("KG_STALE", [b], state);
    rejects("KG_STALE", [b], VerifierState.fromJSON(saved));
    assert.equal(JSON.stringify(state), saved);
    verifyLog([b, next], state);
    rejects("KG_FORK", [f.binding({ created: 9 })], state);
    assert.equal(state.isForked(f.did), true);
  }
});

test("a passed cutoff needs a quantum-resistant receipt for the first record", () => {
  const r = f.rotation(b);
  const options = { witnesses: [witness.id], classicalCutoff: 50, now: 50 };
  const classical = f.edKey(7);
  assert.equal(verifyLog([b], null, { ...options, now: 49 }).anchored, false);
  rejects("KG_NOT_ANCHORED", [b], null, options);
  rejects("KG_NOT_ANCHORED", [b, r], null, { ...options, receipts: [f.receipt(r, witness, 49)] });
  assert.equal(verifyLog([b], null, { ...options, receipts: [f.receipt(b, witness, 49)] }).anchored, true);
  assert.equal(verifyLog([b, r], null, { ...options, receipts: [f.receipt(b, witness, 49)] }).anchored, false);
  const trusting = { ...options, witnesses: [classical.id], receipts: [f.receipt(b, classical, 49)] };
  rejects("KG_NOT_ANCHORED", [b], null, trusting);
  assert.equal(verifyLog([b], null, { ...trusting, anchorThreshold: 1, now: 49 }).anchored, true);
});

test("records after the first can be witnessed after the cutoff", () => {
  const classical = f.edKey(7);
  const options = { ...anchor, witnesses: [witness.id, classical.id], classicalCutoff: 50, now: 100 };
  const early = f.receipt(b, witness, 49);
  for (const next of [f.rotation(b), f.revocation(b)]) {
    const late = f.receipt(next, witness, 60);
    assert.equal(verifyLog([b, next], null, { ...options, receipts: [early, late] }).anchored, true);
    assert.equal(verifyLog([b, next], null, { ...options, anchorThreshold: 0, receipts: [early, late] }).anchored, true);
    rejects("KG_NOT_ANCHORED", [b, next], null, { ...options, receipts: [early] });
    rejects("KG_NOT_ANCHORED", [b, next], null, { ...options, receipts: [f.receipt(b, witness, 50), late] });
    rejects("KG_NOT_ANCHORED", [b, next], null, { ...options, receipts: [early, f.receipt(next, classical, 49)] });
  }
  rejects("KG_NOT_ANCHORED", [b], null, { ...options, receipts: [f.receipt(b, witness, 50)] });
});

test("a rejected log leaves the state unchanged", () => {
  const state = new VerifierState();
  rejects("KG_BAD_CHAIN", [b, f.rotation(b, { seq: 2 })], state);
  rejects("KG_NOT_ANCHORED", [b], state, anchor);
  assert.deepEqual(state.toJSON(), { first_seen: [], forked: [] });
});

test("stores state in the format of the Rust CLI", () => {
  const state = new VerifierState();
  verifyLog([b], state);
  assert.deepEqual(state.toJSON(), { first_seen: [{ did: f.did, seq: 0, id: f.recordId(b) }], forked: [] });
});

test("a damaged state is an error, not an empty state", () => {
  for (const bad of ["", "{}", "null", "[]", '{"first_seen":[]}', '{"first_seen":{},"forked":[]}',
    '{"first_seen":[null],"forked":[]}', '{"first_seen":[{"did":"d","seq":"0","id":"x"}],"forked":[]}',
    '{"first_seen":[{"did":"d","seq":-1,"id":"x"}],"forked":[]}', '{"first_seen":[{"did":"d","seq":0}],"forked":[]}',
    '{"first_seen":[],"forked":[1]}', '{"first_seen":[],"forked":"d"}']) {
    assert.throws(() => VerifierState.fromJSON(bad), undefined, bad);
  }
});

test("the state argument is required", () => {
  assert.throws(() => verifyLog([b]), TypeError);
  assert.throws(() => verifyLog([b], {}), TypeError);
});

test("anchors a log to a trusted witness", () => {
  assert.equal(verifyLog([b], null, { ...anchor, receipts: [f.receipt(b, witness, 5)] }).anchored, true);
  rejects("KG_NOT_ANCHORED", [b], null, anchor);
  rejects("KG_NOT_ANCHORED", [b], null, { ...anchor, receipts: [f.receipt(b, other, 5)] });
});

test("needs receipts for both the binding and the latest record", () => {
  const r = f.rotation(b);
  rejects("KG_NOT_ANCHORED", [b, r], null, { ...anchor, receipts: [f.receipt(b, witness, 5)] });
  rejects("KG_NOT_ANCHORED", [b, r], null, { ...anchor, receipts: [f.receipt(r, witness, 5)] });
  const receipts = [f.receipt(b, witness, 5), f.receipt(r, witness, 6)];
  assert.equal(verifyLog([b, r], null, { ...anchor, receipts }).anchored, true);
});

test("one witness counts once", () => {
  const receipts = [f.receipt(b, witness, 5), f.receipt(b, witness, 6)];
  rejects("KG_NOT_ANCHORED", [b], null, { ...anchor, anchorThreshold: 2, receipts });
});

test("a bad receipt from an untrusted witness is ignored", () => {
  const receipts = [corrupt(f.receipt(b, other, 5)), f.receipt(b, witness, 5)];
  assert.equal(verifyLog([b], null, { ...anchor, receipts }).anchored, true);
  rejects("KG_BAD_SIG", [b], null, { ...anchor, receipts: [corrupt(f.receipt(b, witness, 5))] });
});

test("a receipt that does not match the record or its signer is ignored", () => {
  const forged = JSON.parse(f.receipt(b, other, 5, { witness: witness.id }));
  for (const receipt of [f.jcs(forged), f.receipt(b, witness, 5, { seq: 1 }), f.receipt(b, witness, 5, { did: "did:key:zX" })]) {
    rejects("KG_NOT_ANCHORED", [b], null, { ...anchor, receipts: [receipt] });
    assert.equal(verifyLog([b], null, { ...anchor, receipts: [receipt, f.receipt(b, witness, 5)] }).anchored, true);
  }
});

test("rejects receipt fields of the wrong type", () => {
  for (const receipt of [f.receipt(b, witness, "5"), f.receipt(b, witness, 5, { v: 1 }), f.receipt(b, witness, 5, { x: 1 })]) {
    rejects("KG_BAD_ENCODING", [b], null, { ...anchor, receipts: [receipt], classicalCutoff: 10 });
  }
});

test("receipt times only matter once the cutoff has passed", () => {
  const options = { ...anchor, classicalCutoff: 50, receipts: [f.receipt(b, witness, 50)] };
  assert.equal(verifyLog([b], null, { ...options, now: 49 }).anchored, true);
  rejects("KG_NOT_ANCHORED", [b], null, { ...options, now: 50 });
  assert.equal(verifyLog([b], null, { ...options, now: 50, receipts: [f.receipt(b, witness, 49)] }).anchored, true);
  rejects("KG_NOT_ANCHORED", [b], null, options);
});

test("disabled algorithms fail closed", () => {
  rejects("KG_UNSUPPORTED_ALG", [b], null, { disabledAlgorithms: ["ml-dsa-65"] });
});

test("mistyped options throw instead of weakening the check", () => {
  for (const bad of [{ anchorTreshold: 1 }, { anchorThreshold: "1" }, { anchorThreshold: NaN }, { anchorThreshold: -1 },
    { classicalCutoff: "50" }, { now: 1.5 }, { disabledAlgorithms: ["mldsa65"] }, { witnesses: "u" }, { receipts: {} },
    { maxRecordVersion: 2 }]) {
    assert.throws(() => verifyLog([b], null, bad), TypeError, JSON.stringify(bad));
  }
  assert.throws(() => verifyLog(b, null), TypeError);
});
