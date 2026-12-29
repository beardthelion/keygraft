import { KeygraftError } from "./errors.js";
import {
  type Algorithm, checkCommitment, commitmentFor, decodeSignature, isAlgorithm, parsePublicKey, parseRootDid,
  type PublicKey, verifySignature,
} from "./keys.js";
import { type LogRecord, parseReceipt, parseRecord } from "./record.js";
import { VerifierState } from "./state.js";

const MAX_RECORDS = 1024;

export interface VerifyOptions {
  /** Witness receipts, each one a JSON envelope. Only read when an anchor is needed. */
  receipts?: readonly string[];
  /** The witness keys you trust, as multibase strings. */
  witnesses?: readonly string[];
  /** How many trusted witnesses must have signed both the first and the latest record. Default 0. */
  anchorThreshold?: number;
  /**
   * When classical signatures stop counting, in Unix seconds. Once it has passed, the first record
   * needs at least one receipt from a trusted witness, dated before the cutoff. Receipts for any
   * record then only count if the witness has a quantum-resistant key.
   */
  classicalCutoff?: number | null;
  /** The current time in Unix seconds. Defaults to the system clock. */
  now?: number;
  /** Algorithms to refuse. A log that uses one fails with `KG_UNSUPPORTED_ALG`. */
  disabledAlgorithms?: readonly Algorithm[];
  /** The newest record version to accept, 0 or 1. Default 1. */
  maxRecordVersion?: number;
}

export interface VerifyResult {
  did: string;
  /** The identity's current keys. Empty if it is revoked. */
  keys: PublicKey[];
  /** The commitment to the next key set, or null if the identity is revoked. */
  next: string | null;
  revoked: boolean;
  /** True if an anchor was needed and trusted witnesses signed both the first and the latest record. */
  anchored: boolean;
}

const OPTION_NAMES = [
  "receipts", "witnesses", "anchorThreshold", "classicalCutoff", "now", "disabledAlgorithms", "maxRecordVersion",
];

const isStringArray = (v: unknown): v is readonly string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

export function unixSeconds(name: string, value: number | undefined): number {
  const seconds = value ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(seconds) || seconds < 0) throw new TypeError(`${name} must be a time in Unix seconds`);
  return seconds;
}

// A mistyped option would otherwise turn a check off without anyone noticing.
function checkOptions(options: VerifyOptions) {
  const unknown = Object.keys(options).find((name) => !OPTION_NAMES.includes(name));
  if (unknown !== undefined) throw new TypeError(`unknown option ${unknown}`);
  const {
    receipts = [], witnesses = [], anchorThreshold = 0, classicalCutoff = null, disabledAlgorithms = [],
    maxRecordVersion = 1,
  } = options;
  if (!isStringArray(receipts)) throw new TypeError("receipts must be an array of strings");
  if (!isStringArray(witnesses)) throw new TypeError("witnesses must be an array of strings");
  if (!Number.isSafeInteger(anchorThreshold) || anchorThreshold < 0) {
    throw new TypeError("anchorThreshold must be a whole number");
  }
  if (!Array.isArray(disabledAlgorithms) || !disabledAlgorithms.every(isAlgorithm)) {
    throw new TypeError("disabledAlgorithms has an unknown algorithm");
  }
  if (maxRecordVersion !== 0 && maxRecordVersion !== 1) throw new TypeError("maxRecordVersion must be 0 or 1");
  return {
    receipts,
    witnesses,
    anchorThreshold,
    classicalCutoff: classicalCutoff === null ? null : unixSeconds("classicalCutoff", classicalCutoff),
    now: unixSeconds("now", options.now),
    disabled: new Set<Algorithm>(disabledAlgorithms),
    maxRecordVersion,
  };
}

type Checked = ReturnType<typeof checkOptions>;

function supportedKey(s: string, disabled: Set<Algorithm>): PublicKey {
  const key = parsePublicKey(s);
  if (disabled.has(key.algorithm)) throw new KeygraftError("KG_UNSUPPORTED_ALG", `${key.algorithm} is disabled`);
  return key;
}

/** Everything about one record that can be checked cheaply and without the rest of the log. */
function checkRecord(raw: string, options: Checked): { record: LogRecord; keys: PublicKey[] } {
  const record = parseRecord(raw);
  if (record.version > options.maxRecordVersion) {
    throw new KeygraftError("KG_BAD_ENCODING", "unsupported record version");
  }
  if (new Set(record.keys).size !== record.keys.length) throw new KeygraftError("KG_BAD_ENCODING", "duplicate key");
  const keys = record.keys.map((key) => supportedKey(key, options.disabled));
  if (record.next !== null) checkCommitment(record.next);
  if (record.recovery !== null) checkCommitment(record.recovery);
  for (const { key, sig } of record.sigs) {
    const signer = keys.find((candidate) => candidate.multibase === key);
    if (signer) decodeSignature(signer.algorithm, sig);
  }
  return { record, keys };
}

function checkSignatures(record: LogRecord, keys: PublicKey[]): void {
  const sigs = new Map(record.sigs.map(({ key, sig }) => [key, sig]));
  if (record.sigs.length !== keys.length || sigs.size !== keys.length) {
    throw new KeygraftError("KG_BAD_SIG", "need exactly one signature for each key");
  }
  const pairs = keys.map((key) => {
    const sig = sigs.get(key.multibase);
    if (sig === undefined) throw new KeygraftError("KG_BAD_SIG", "a required signature is missing");
    return { key, sig: decodeSignature(key.algorithm, sig) };
  });
  for (const { key, sig } of pairs) verifySignature(key, record.message, sig);
}

function checkFirst(record: LogRecord, keys: PublicKey[], rootKey: Uint8Array): void {
  if (record.type !== "binding" || record.seq !== 0 || record.prev !== null) {
    throw new KeygraftError("KG_BAD_CHAIN", "the first record must be a binding");
  }
  if (!keys.some((key) => key.quantumResistant)) throw new KeygraftError("KG_NO_QR_KEY", "no quantum-resistant key");
  const first = keys[0]!;
  if (first.algorithm !== "ed25519" || !first.bytes.every((byte, i) => byte === rootKey[i])) {
    throw new KeygraftError("KG_BAD_DID", "the first key does not match the DID");
  }
}

function checkNext(record: LogRecord, keys: PublicKey[], previous: LogRecord): void {
  if (previous.type === "revocation") {
    throw new KeygraftError("KG_AFTER_REVOCATION", "a record follows a revocation");
  }
  if (record.type === "binding" || record.seq !== previous.seq + 1 || record.prev !== previous.id) {
    throw new KeygraftError("KG_BAD_CHAIN", "the record does not follow the previous one");
  }
  if (record.type !== "revocation" && !keys.some((key) => key.quantumResistant)) {
    throw new KeygraftError("KG_NO_QR_KEY", "no quantum-resistant key");
  }
  if (
    record.type === "revocation" && record.keys.length === previous.keys.length &&
    record.keys.every((key, i) => key === previous.keys[i])
  ) return;
  const expected = record.type === "recovery" ? previous.recovery : previous.next;
  if (expected === null || commitmentFor(record.keys) !== expected) {
    throw new KeygraftError("KG_BAD_COMMITMENT", "the keys do not match the previous commitment");
  }
}

/** Returns whether trusted witnesses signed both the first and the latest record. */
function checkAnchors(first: LogRecord, latest: LogRecord, options: Checked): boolean {
  const { anchorThreshold, classicalCutoff } = options;
  const cutoff = classicalCutoff !== null && options.now >= classicalCutoff ? classicalCutoff : null;
  // Past the cutoff the binding's Ed25519 signature proves nothing by itself.
  const firstThreshold = cutoff === null ? anchorThreshold : Math.max(anchorThreshold, 1);
  if (firstThreshold === 0) return false;
  const trusted = new Set(options.witnesses.map((key) => parsePublicKey(key).multibase));
  const seen = new Map<LogRecord, Set<string>>([[first, new Set()], [latest, new Set()]]);
  for (const raw of options.receipts) {
    const receipt = parseReceipt(raw);
    const record = [first, latest].find(({ id, seq }) => id === receipt.id && seq === receipt.seq);
    // Anyone can write a receipt, so ones that do not count are skipped, not errors.
    if (!record || receipt.did !== first.did) continue;
    if (receipt.witness !== receipt.signature.key || !trusted.has(receipt.witness)) continue;
    // A receipt from a classical key could have been forged and backdated. Only the first record
    // needs an early one: later records are protected by the commitment and QR signatures.
    if (cutoff !== null) {
      if (!parsePublicKey(receipt.witness).quantumResistant) continue;
      if (record === first && receipt.time >= cutoff) continue;
    }
    const key = supportedKey(receipt.witness, options.disabled);
    verifySignature(key, receipt.message, decodeSignature(key.algorithm, receipt.signature.sig));
    seen.get(record)!.add(receipt.witness);
  }
  if (seen.get(first)!.size < firstThreshold || seen.get(latest)!.size < anchorThreshold) {
    throw new KeygraftError("KG_NOT_ANCHORED", "not enough receipts from trusted witnesses");
  }
  return seen.get(latest)!.size > 0;
}

/**
 * Verifies an identity's log and returns its current keys.
 *
 * Throws a `KeygraftError` if the log is not valid. Forked and outdated logs are
 * detected by comparing with `state`. Passing `null` turns that off, so a rival
 * log, or one that leaves out a revocation you have seen, would be accepted.
 *
 * @param log The records in order, each one a JSON envelope.
 */
export function verifyLog(log: readonly string[], state: VerifierState | null, options: VerifyOptions = {}): VerifyResult {
  if (!isStringArray(log)) throw new TypeError("log must be an array of strings");
  if (state !== null && !(state instanceof VerifierState)) {
    throw new TypeError("state must be a VerifierState, or null to skip fork and stale-log detection");
  }
  const checked = checkOptions(options);
  if (log.length === 0 || log.length > MAX_RECORDS) {
    throw new KeygraftError("KG_BAD_ENCODING", "a log has between 1 and 1024 records");
  }
  const entries = log.map((raw) => checkRecord(raw, checked));
  const first = entries[0]!.record;
  const { did } = first;
  const rootKey = parseRootDid(did);
  if (state?.isForked(did)) throw new KeygraftError("KG_FORK", "the identity is already marked as forked");

  entries.forEach(({ record, keys }, i) => {
    if (record.did !== did) throw new KeygraftError("KG_BAD_CHAIN", "the record is for another DID");
    if (i === 0) checkFirst(record, keys, rootKey);
    else checkNext(record, keys, entries[i - 1]!.record);
    checkSignatures(record, keys);
    const known = state?.firstSeen(did, record.seq);
    if (known !== undefined && known !== record.id) {
      // Whoever breaks Ed25519 can sign a rival binding. Past the cutoff it must be
      // anchored to count as a fork, or anyone could lock out the real identity.
      if (i === 0 && checked.classicalCutoff !== null && checked.now >= checked.classicalCutoff) {
        checkAnchors(record, record, checked);
      }
      state!.markForked(did);
      throw new KeygraftError("KG_FORK", "a different valid record was seen before");
    }
  });

  const latest = entries[entries.length - 1]!;
  // Accepted logs are whole, so knowing any later record means knowing the next one.
  if (state?.firstSeen(did, latest.record.seq + 1) !== undefined) {
    throw new KeygraftError("KG_STALE", "the log ends before a record that was already accepted");
  }
  const anchored = checkAnchors(first, latest.record, checked);
  for (const { record } of entries) state?.remember(did, record.seq, record.id);
  const revoked = latest.record.type === "revocation";
  return { did, keys: revoked ? [] : latest.keys, next: latest.record.next, revoked, anchored };
}
