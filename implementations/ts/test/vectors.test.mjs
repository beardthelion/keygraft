// Runs the shared conformance vectors against the package's public API.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { evaluatePolicy, KeygraftError, VerifierState, verifyLog } from "keygraft";

function outcome(fn, expected) {
  try {
    const result = fn();
    if (expected) {
      const { revoked, keys, next } = result;
      assert.deepEqual({ revoked, current_keys: keys.map((key) => key.multibase), next }, expected);
    }
    return "valid";
  } catch (err) {
    if (err instanceof KeygraftError) return err.code;
    throw err;
  }
}

for (const [version, count] of [[0, 47], [1, 28]]) {
  const root = new URL(`../../../vectors/v${version}/`, import.meta.url);
  const vectors = ["positive", "negative"].flatMap((dir) =>
    readdirSync(new URL(`${dir}/`, root)).filter((name) => name.endsWith(".json"))
      .map((name) => JSON.parse(readFileSync(new URL(`${dir}/${name}`, root), "utf8"))));

  test(`v${version} has every vector`, () => assert.equal(vectors.length, count));

  for (const v of vectors) {
    test(`v${version} ${v.name}`, () => {
      const options = { maxRecordVersion: version };
      const c = v.config ?? {};
      const full = {
        ...options, receipts: v.receipts ?? [], witnesses: c.witnesses ?? [],
        anchorThreshold: c.anchor_threshold ?? 0, classicalCutoff: c.cutoff ?? null,
        disabledAlgorithms: c.disabled_algorithms ?? [],
      };
      let actual;
      if (v.kind === "policy") {
        actual = outcome(() => evaluatePolicy(v.policy, v.signers, v.now ?? 0));
      } else if (v.kind === "verify") {
        actual = outcome(() => verifyLog(v.log, null, full), v.output);
      } else {
        const state = new VerifierState();
        verifyLog(v.first_log, state, options);
        actual = outcome(() => verifyLog(v.rival_log, state, full));
        if (v.kind === "forked-branch") {
          assert.equal(actual, v.rival_expect ?? "KG_FORK");
          actual = outcome(() => verifyLog(v.revisit_log, state, full));
        }
      }
      assert.equal(actual, v.expect);
    });
  }
}
