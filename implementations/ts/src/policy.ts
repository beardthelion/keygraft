import { KeygraftError } from "./errors.js";
import { isObject } from "./json.js";
import { unixSeconds } from "./verify.js";

export interface Policy {
  /** How many signers are needed. */
  k: number;
  /** How many of them must be quantum-resistant. */
  min_q: number;
  /** The algorithm names that count. */
  allow: readonly string[];
  /** From this time on, only quantum-resistant signers count. Unix seconds. */
  classical_cutoff?: number | null;
}

/** A signer whose signature you have already verified. */
export interface VerifiedSigner {
  id: string;
  alg: string;
  is_qr: boolean;
}

export interface PolicyResult {
  counted: number;
  countedQr: number;
}

const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

/**
 * Checks that enough verified signers meet a policy. It does not check any
 * signatures. Throws `KG_POLICY_UNMET` or `KG_POLICY_INVALID`.
 *
 * @param now The current time in Unix seconds. Defaults to the system clock.
 */
export function evaluatePolicy(policy: Policy, signers: readonly VerifiedSigner[], now?: number): PolicyResult {
  const time = unixSeconds("now", now);
  const cutoff = policy?.classical_cutoff ?? null;
  if (
    !isObject(policy) || !isCount(policy.k) || policy.k === 0 || !isCount(policy.min_q) || policy.min_q > policy.k ||
    !Array.isArray(policy.allow) || policy.allow.length === 0 || !policy.allow.every((alg) => typeof alg === "string") ||
    (cutoff !== null && !isCount(cutoff))
  ) {
    throw new KeygraftError("KG_POLICY_INVALID", "invalid policy");
  }
  const unique = new Map<string, VerifiedSigner>();
  if (!Array.isArray(signers)) throw new KeygraftError("KG_POLICY_INVALID", "signers is not an array");
  for (const signer of signers as readonly VerifiedSigner[]) {
    if (
      !isObject(signer) || typeof signer.id !== "string" || typeof signer.alg !== "string" ||
      typeof signer.is_qr !== "boolean"
    ) {
      throw new KeygraftError("KG_POLICY_INVALID", "invalid signer");
    }
    const previous = unique.get(signer.id);
    if (previous && (previous.alg !== signer.alg || previous.is_qr !== signer.is_qr)) {
      throw new KeygraftError("KG_POLICY_INVALID", "one signer id has conflicting entries");
    }
    unique.set(signer.id, signer);
  }
  const counting = [...unique.values()].filter(
    (signer) => policy.allow.includes(signer.alg) && (signer.is_qr || cutoff === null || time < cutoff),
  );
  const result = { counted: counting.length, countedQr: counting.filter((signer) => signer.is_qr).length };
  if (result.counted < policy.k || result.countedQr < policy.min_q) {
    throw new KeygraftError("KG_POLICY_UNMET", `${result.counted} signers count, ${result.countedQr} quantum-resistant`);
  }
  return result;
}
