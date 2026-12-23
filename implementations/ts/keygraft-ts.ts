#!/usr/bin/env bun
// Command-line wrapper used by keygraft-check. It is not part of the npm package.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { type Algorithm, evaluatePolicy, KeygraftError, VerifierState, verifyLog } from "./src/index.ts";

const readJson = (path: string) => JSON.parse(readFileSync(path, "utf8"));

function cmdPolicyEval(args: string[]) {
  let policyPath = "", signersPath = "", now = 0;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--policy") policyPath = args[++i]!;
    else if (args[i] === "--signers") signersPath = args[++i]!;
    else if (args[i] === "--now") now = Number(args[++i]);
  }
  const { counted, countedQr } = evaluatePolicy(readJson(policyPath), readJson(signersPath), now);
  console.log(JSON.stringify({ valid: true, counted, counted_qr: countedQr }));
}

function cmdVerify(args: string[]) {
  let logPath = "";
  let receiptsPath: string | null = null;
  let statePath: string | null = null;
  let classicalCutoff: number | null = null;
  let anchorThreshold = 0;
  let maxRecordVersion = 1;
  const witnesses: string[] = [];
  const disabledAlgorithms: Algorithm[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--receipts") receiptsPath = args[++i]!;
    else if (a === "--state") statePath = args[++i]!;
    else if (a === "--cutoff") classicalCutoff = Number(args[++i]);
    else if (a === "--witness") witnesses.push(args[++i]!);
    else if (a === "--anchor-threshold") anchorThreshold = Number(args[++i]);
    else if (a === "--max-record-version") maxRecordVersion = Number(args[++i]);
    else if (a === "--disable-alg") disabledAlgorithms.push(args[++i] as Algorithm);
    else if (a === "--json") continue;
    else if (!logPath) logPath = a;
  }
  const state = statePath && existsSync(statePath)
    ? VerifierState.fromJSON(readFileSync(statePath, "utf8"))
    : statePath ? new VerifierState() : null;
  const save = () => {
    if (statePath) writeFileSync(statePath, JSON.stringify(state));
  };
  let result;
  try {
    result = verifyLog(readJson(logPath), state, {
      receipts: receiptsPath ? readJson(receiptsPath) : [],
      witnesses, anchorThreshold, classicalCutoff, disabledAlgorithms, maxRecordVersion,
    });
  } catch (err) {
    if (err instanceof KeygraftError && err.code === "KG_FORK") save();
    throw err;
  }
  save();
  console.log(JSON.stringify({
    valid: true,
    anchored: result.anchored,
    forked: false,
    revoked: result.revoked,
    current_keys: result.keys.map((key) => key.multibase),
    next: result.next,
  }));
}

try {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") cmdVerify(rest);
  else if (cmd === "policy-eval") cmdPolicyEval(rest);
  else throw new Error(`unknown command ${cmd}`);
} catch (err) {
  const code = err instanceof KeygraftError ? err.code : "KG_BAD_ENCODING";
  console.log(JSON.stringify({ error_code: code, message: err instanceof Error ? err.message : String(err) }));
  process.exit(1);
}
