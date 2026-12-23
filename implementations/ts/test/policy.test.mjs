import assert from "node:assert/strict";
import { test } from "node:test";
import { evaluatePolicy, KeygraftError } from "keygraft";

const policy = { k: 2, min_q: 1, allow: ["ed25519", "ml-dsa-65"], classical_cutoff: 100 };
const ed = { id: "a", alg: "ed25519", is_qr: false };
const pq = { id: "b", alg: "ml-dsa-65", is_qr: true };
const pq2 = { ...pq, id: "c" };
const rejects = (expected, ...args) =>
  assert.throws(() => evaluatePolicy(...args), (err) => err instanceof KeygraftError && err.code === expected);

test("counts allowed signers", () => {
  assert.deepEqual(evaluatePolicy(policy, [ed, pq], 99), { counted: 2, countedQr: 1 });
  rejects("KG_POLICY_UNMET", policy, [ed, { ...ed, id: "d" }], 99);
  rejects("KG_POLICY_UNMET", policy, [pq, pq], 99);
  rejects("KG_POLICY_UNMET", policy, [pq, { ...pq2, alg: "rsa" }], 99);
});

test("classical signers stop counting at the cutoff", () => {
  rejects("KG_POLICY_UNMET", policy, [ed, pq], 100);
  assert.deepEqual(evaluatePolicy(policy, [ed, pq, pq2], 100), { counted: 2, countedQr: 2 });
  rejects("KG_POLICY_UNMET", policy, [ed, pq]);
  evaluatePolicy({ ...policy, classical_cutoff: null }, [ed, pq]);
});

test("rejects invalid policies", () => {
  const { min_q, ...withoutMinQ } = policy;
  for (const bad of [null, {}, withoutMinQ, { ...policy, k: 0 }, { ...policy, k: 1.5 }, { ...policy, k: NaN },
    { ...policy, min_q: 3 }, { ...policy, min_q: -1 }, { ...policy, allow: [] }, { ...policy, allow: "ed25519" },
    { ...policy, classical_cutoff: "100" }]) {
    rejects("KG_POLICY_INVALID", bad, [ed, pq], 99);
  }
});

test("rejects invalid signers", () => {
  rejects("KG_POLICY_INVALID", policy, [pq, { ...pq, is_qr: false }], 99);
  rejects("KG_POLICY_INVALID", policy, [pq, { ...ed, is_qr: "false" }], 99);
  rejects("KG_POLICY_INVALID", policy, [pq, null], 99);
  assert.throws(() => evaluatePolicy(policy, [ed, pq], NaN), TypeError);
});
