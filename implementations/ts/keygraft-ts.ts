#!/usr/bin/env bun
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const MAX_ENVELOPE_BYTES = 96 * 1024;
const MAX_KEYS = 8;
const MAX_RECORDS = 1024;
const MAX_SAFE_INT = 9007199254740991;

type AlgTag = "ed25519" | "p256" | "secp256k1" | "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";

interface AlgSpec {
  tag: AlgTag;
  code: number;
  pkLen: number;
  sigLen: number;
  qr: boolean;
}

const REGISTRY: Record<number, AlgSpec> = {
  0xed: { tag: "ed25519", code: 0xed, pkLen: 32, sigLen: 64, qr: false },
  0x1200: { tag: "p256", code: 0x1200, pkLen: 33, sigLen: 64, qr: false },
  0xe7: { tag: "secp256k1", code: 0xe7, pkLen: 33, sigLen: 64, qr: false },
  0x1210: { tag: "ml-dsa-44", code: 0x1210, pkLen: 1312, sigLen: 2420, qr: true },
  0x1211: { tag: "ml-dsa-65", code: 0x1211, pkLen: 1952, sigLen: 3309, qr: true },
  0x1212: { tag: "ml-dsa-87", code: 0x1212, pkLen: 2592, sigLen: 4627, qr: true },
};

class KgError extends Error {
  constructor(public code: string, message: string) {
    super(message);
  }
}

// --- Strict JSON parser (rejects duplicate keys, floats, negatives, > 2^53-1) ---
function parseStrictJson(src: string): unknown {
  let i = 0;
  const n = src.length;
  const ws = () => {
    while (i < n && (src[i] === " " || src[i] === "\t" || src[i] === "\r" || src[i] === "\n")) i++;
  };
  const parseValue = (depth: number): unknown => {
    if (depth > 32) throw new KgError("KG_BAD_ENCODING", "nesting too deep");
    ws();
    if (i >= n) throw new KgError("KG_BAD_ENCODING", "unexpected EOF");
    const ch = src[i];
    if (ch === "{") return parseObject(depth + 1);
    if (ch === "[") return parseArray(depth + 1);
    if (ch === '"') return parseString();
    if (ch === "n") {
      if (src.slice(i, i + 4) === "null") { i += 4; return null; }
      throw new KgError("KG_BAD_ENCODING", "invalid literal");
    }
    if (ch === "t") {
      if (src.slice(i, i + 4) === "true") { i += 4; return true; }
      throw new KgError("KG_BAD_ENCODING", "invalid literal");
    }
    if (ch === "f") {
      if (src.slice(i, i + 5) === "false") { i += 5; return false; }
      throw new KgError("KG_BAD_ENCODING", "invalid literal");
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    throw new KgError("KG_BAD_ENCODING", `unexpected char ${ch}`);
  };
  const parseString = (): string => {
    const start = i;
    i++; // "
    while (i < n) {
      const c = src[i];
      if (c === '"') {
        i++;
        try { return JSON.parse(src.slice(start, i)); }
        catch { throw new KgError("KG_BAD_ENCODING", "invalid string escape"); }
      }
      if (c === "\\") { i += 2; continue; }
      if (src.charCodeAt(i) < 0x20) throw new KgError("KG_BAD_ENCODING", "control char in string");
      i++;
    }
    throw new KgError("KG_BAD_ENCODING", "unterminated string");
  };
  const parseNumber = (): number => {
    const start = i;
    if (src[i] === "-") throw new KgError("KG_BAD_ENCODING", "negative numbers not allowed");
    while (i < n && /[0-9.eE+-]/.test(src[i])) i++;
    const raw = src.slice(start, i);
    if (!/^(0|[1-9][0-9]*)$/.test(raw)) throw new KgError("KG_BAD_ENCODING", "non-integer number");
    const num = Number(raw);
    if (!Number.isSafeInteger(num) || num > MAX_SAFE_INT) {
      throw new KgError("KG_BAD_ENCODING", "integer out of range");
    }
    return num;
  };
  const parseArray = (depth: number): unknown[] => {
    i++; // [
    ws();
    const out: unknown[] = [];
    if (src[i] === "]") { i++; return out; }
    while (true) {
      out.push(parseValue(depth));
      ws();
      if (src[i] === ",") { i++; continue; }
      if (src[i] === "]") { i++; return out; }
      throw new KgError("KG_BAD_ENCODING", "expected , or ]");
    }
  };
  const parseObject = (depth: number): Record<string, unknown> => {
    i++; // {
    ws();
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    if (src[i] === "}") { i++; return out; }
    while (true) {
      ws();
      if (src[i] !== '"') throw new KgError("KG_BAD_ENCODING", "expected string key");
      const k = parseString();
      if (seen.has(k)) throw new KgError("KG_BAD_ENCODING", `duplicate key ${k}`);
      seen.add(k);
      ws();
      if (src[i] !== ":") throw new KgError("KG_BAD_ENCODING", "expected :");
      i++;
      out[k] = parseValue(depth);
      ws();
      if (src[i] === ",") { i++; continue; }
      if (src[i] === "}") { i++; return out; }
      throw new KgError("KG_BAD_ENCODING", "expected , or }");
    }
  };
  const val = parseValue(0);
  ws();
  if (i !== n) throw new KgError("KG_BAD_ENCODING", "trailing data");
  return val;
}

// --- JCS (RFC 8785) canonical serializer ---
function canonicalizeJcs(v: unknown): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalizeJcs).join(",") + "]";
  if (typeof v === "object") {
    const obj = v as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJcs(obj[k])).join(",") + "}";
  }
  throw new KgError("KG_BAD_ENCODING", "unsupported JSON type");
}

// --- Base64url (unpadded) & Base58btc & Varint ---
function decodeBase64Url(s: string, errCode = "KG_BAD_ENCODING"): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    throw new KgError(errCode, "invalid base64url");
  }
  const buf = Buffer.from(s, "base64url");
  if (buf.toString("base64url") !== s) {
    throw new KgError(errCode, "non-canonical base64url");
  }
  return new Uint8Array(buf);
}

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function decodeBase58Btc(s: string): Uint8Array {
  let num = 0n;
  for (const ch of s) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new KgError("KG_BAD_DID", "invalid base58 character");
    num = num * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  for (const ch of s) {
    if (ch === "1") bytes.push(0);
    else break;
  }
  return new Uint8Array(bytes.reverse());
}

function decodeVarint(bytes: Uint8Array): { code: number; len: number } {
  let value = 0;
  let shift = 0;
  for (let i = 0; i < bytes.length && i < 5; i++) {
    const b = bytes[i];
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      if (i > 0 && b === 0) throw new KgError("KG_BAD_ENCODING", "non-minimal varint");
      return { code: value, len: i + 1 };
    }
    shift += 7;
  }
  throw new KgError("KG_BAD_LENGTH", "unterminated varint");
}

interface ParsedKey {
  raw: string;
  alg: AlgSpec;
  bytes: Uint8Array;
}

function parsePublicKey(s: string): ParsedKey {
  if (!s.startsWith("u")) throw new KgError("KG_BAD_LENGTH", "key must start with u");
  const decoded = decodeBase64Url(s.slice(1), "KG_BAD_LENGTH");
  const { code, len } = decodeVarint(decoded);
  const alg = REGISTRY[code];
  if (!alg) throw new KgError("KG_UNKNOWN_ALG", `unknown multicodec 0x${code.toString(16)}`);
  const keyBytes = decoded.slice(len);
  if (keyBytes.length !== alg.pkLen) {
    throw new KgError("KG_BAD_LENGTH", `wrong key length for ${alg.tag}`);
  }
  return { raw: s, alg, bytes: keyBytes };
}

function parseRootDid(did: string): Uint8Array {
  if (!did.startsWith("did:key:z")) throw new KgError("KG_BAD_DID", "root DID must be did:key:z...");
  const msid = did.slice("did:key:".length);
  if (msid.length > 48) throw new KgError("KG_BAD_DID", "root DID too long");
  const decoded = decodeBase58Btc(msid.slice(1));
  const { code, len } = decodeVarint(decoded);
  if (code !== 0xed || decoded.length - len !== 32) {
    throw new KgError("KG_BAD_DID", "root DID must decode to 32-byte Ed25519 key");
  }
  return decoded.slice(len);
}

function sha256Multihash(data: Uint8Array): string {
  const digest = createHash("sha256").update(data).digest();
  const mh = new Uint8Array(2 + digest.length);
  mh[0] = 0x12;
  mh[1] = 0x20;
  mh.set(digest, 2);
  return "u" + Buffer.from(mh).toString("base64url");
}

function verifySig(alg: AlgSpec, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, disabled: Set<string>): void {
  if (disabled.has(alg.tag)) throw new KgError("KG_UNSUPPORTED_ALG", `${alg.tag} disabled`);
  if (sig.length !== alg.sigLen) throw new KgError("KG_BAD_LENGTH", `wrong sig length for ${alg.tag}`);
  let ok = false;
  try {
    if (alg.tag === "ed25519") ok = ed25519.verify(sig, msg, pk, { zip215: false });
    else if (alg.tag === "p256") ok = p256.verify(sig, msg, pk, { lowS: false });
    else if (alg.tag === "secp256k1") ok = secp256k1.verify(sig, msg, pk, { lowS: false });
    else if (alg.tag === "ml-dsa-44") ok = ml_dsa44.verify(sig, msg, pk);
    else if (alg.tag === "ml-dsa-65") ok = ml_dsa65.verify(sig, msg, pk);
    else if (alg.tag === "ml-dsa-87") ok = ml_dsa87.verify(sig, msg, pk);
  } catch {
    ok = false;
  }
  if (!ok) throw new KgError("KG_BAD_SIG", `${alg.tag} signature failed`);
}

function extractRawBodySubstring(rawEnvelope: string): string {
  // Find `"body":` at top level and slice the exact JSON object value
  const idx = rawEnvelope.indexOf('"body"');
  if (idx < 0) throw new KgError("KG_BAD_ENCODING", "missing body");
  let i = rawEnvelope.indexOf(":", idx + 6);
  if (i < 0) throw new KgError("KG_BAD_ENCODING", "missing :");
  i++;
  while (i < rawEnvelope.length && /\s/.test(rawEnvelope[i])) i++;
  if (rawEnvelope[i] !== "{") throw new KgError("KG_BAD_ENCODING", "body must be object");
  const start = i;
  let depth = 0;
  let inStr = false;
  while (i < rawEnvelope.length) {
    const c = rawEnvelope[i];
    if (inStr) {
      if (c === "\\") { i += 2; continue; }
      if (c === '"') inStr = false;
    } else {
      if (c === '"') inStr = true;
      else if (c === "{") depth++;
      else if (c === "}") { depth--; if (depth === 0) return rawEnvelope.slice(start, i + 1); }
    }
    i++;
  }
  throw new KgError("KG_BAD_ENCODING", "unterminated body");
}

function parseEnvelope(raw: string, disabled: Set<string>) {
  if (Buffer.byteLength(raw, "utf8") > MAX_ENVELOPE_BYTES) {
    throw new KgError("KG_BAD_ENCODING", "envelope exceeds 96 KiB");
  }
  const obj = parseStrictJson(raw) as Record<string, unknown>;
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new KgError("KG_BAD_ENCODING", "envelope must be object");
  }
  const outerKeys = Object.keys(obj);
  if (outerKeys.length !== 2 || !("body" in obj) || !("sigs" in obj)) {
    throw new KgError("KG_BAD_ENCODING", "envelope must have body and sigs");
  }
  const body = obj.body as Record<string, unknown>;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new KgError("KG_BAD_ENCODING", "body must be object");
  }
  const rawBody = extractRawBodySubstring(raw);
  const canonicalBody = canonicalizeJcs(body);
  if (rawBody !== canonicalBody) {
    throw new KgError("KG_BAD_ENCODING", "body is not canonical JCS");
  }
  if (!Array.isArray(obj.sigs)) throw new KgError("KG_BAD_ENCODING", "sigs must be array");
  const sigs = (obj.sigs as unknown[]).map((s) => {
    if (!s || typeof s !== "object" || Array.isArray(s)) throw new KgError("KG_BAD_ENCODING", "sig must be object");
    const so = s as Record<string, unknown>;
    if (Object.keys(so).length !== 2 || typeof so.key !== "string" || typeof so.sig !== "string") {
      throw new KgError("KG_BAD_ENCODING", "invalid sig entry");
    }
    const pk = parsePublicKey(so.key);
    if (disabled.has(pk.alg.tag)) throw new KgError("KG_UNSUPPORTED_ALG", `${pk.alg.tag} disabled`);
    const sigBytes = decodeBase64Url(so.sig, "KG_BAD_LENGTH");
    if (sigBytes.length !== pk.alg.sigLen) throw new KgError("KG_BAD_LENGTH", "wrong signature length");
    return { key: pk, sig: sigBytes };
  });
  return { body, canonicalBody, sigs, id: sha256Multihash(Buffer.from(canonicalBody, "utf8")) };
}

function checkAllowedFields(obj: Record<string, unknown>, required: string[], optional: string[] = []) {
  const keys = Object.keys(obj);
  const presentOptional = optional.filter((k) => k in obj).length;
  if (keys.length !== required.length + presentOptional || !required.every((k) => k in obj) || !keys.every((k) => required.includes(k) || optional.includes(k))) {
    throw new KgError("KG_BAD_ENCODING", "unexpected or missing body fields");
  }
}

function validateCommitmentFormat(next: unknown): string {
  if (typeof next !== "string" || !next.startsWith("u")) {
    throw new KgError("KG_BAD_COMMITMENT", "invalid commitment");
  }
  const bytes = decodeBase64Url(next.slice(1), "KG_BAD_COMMITMENT");
  if (bytes.length !== 34 || bytes[0] !== 0x12 || bytes[1] !== 0x20) {
    throw new KgError("KG_BAD_COMMITMENT", "commitment must be sha2-256 multihash");
  }
  return next;
}

// --- Commands ---
function cmdPolicyEval(args: string[]) {
  let policyPath = "", signersPath = "", now = 0;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--policy") policyPath = args[++i];
    else if (args[i] === "--signers") signersPath = args[++i];
    else if (args[i] === "--now") now = Number(args[++i]);
  }
  const policy = JSON.parse(readFileSync(policyPath, "utf8"));
  const signers = JSON.parse(readFileSync(signersPath, "utf8"));
  if (!policy || typeof policy.k !== "number" || policy.k === 0 || policy.min_q > policy.k || !Array.isArray(policy.allow) || policy.allow.length === 0) {
    throw new KgError("KG_POLICY_INVALID", "invalid policy");
  }
  const unique = new Map<string, { alg: string; is_qr: boolean }>();
  for (const s of signers) {
    const prev = unique.get(s.id);
    if (prev && (prev.alg !== s.alg || prev.is_qr !== s.is_qr)) {
      throw new KgError("KG_POLICY_INVALID", "conflicting duplicate signer");
    }
    unique.set(s.id, { alg: s.alg, is_qr: Boolean(s.is_qr) });
  }
  const cutoffPassed = typeof policy.classical_cutoff === "number" && now >= policy.classical_cutoff;
  let counted = 0, countedQr = 0;
  for (const s of unique.values()) {
    if (!policy.allow.includes(s.alg)) continue;
    if (cutoffPassed && !s.is_qr) continue;
    counted++;
    if (s.is_qr) countedQr++;
  }
  if (counted < policy.k || countedQr < policy.min_q) {
    throw new KgError("KG_POLICY_UNMET", "policy unmet");
  }
  console.log(JSON.stringify({ valid: true, counted, counted_qr: countedQr }));
}

function cmdVerify(args: string[]) {
  let logPath = "";
  let receiptsPath: string | null = null;
  let statePath: string | null = null;
  let cutoff: number | null = null;
  const witnesses = new Set<string>();
  let anchorThreshold = 0;
  let maxRecordVersion = 1;
  const disabled = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--receipts") receiptsPath = args[++i];
    else if (a === "--state") statePath = args[++i];
    else if (a === "--cutoff") cutoff = Number(args[++i]);
    else if (a === "--witness") witnesses.add(args[++i]);
    else if (a === "--anchor-threshold") anchorThreshold = Number(args[++i]);
    else if (a === "--max-record-version") maxRecordVersion = Number(args[++i]);
    else if (a === "--disable-alg") disabled.add(args[++i]);
    else if (a === "--json") continue;
    else if (!logPath) logPath = a;
  }

  const rawLogFile = readFileSync(logPath, "utf8");
  const logArr = JSON.parse(rawLogFile);
  if (!Array.isArray(logArr) || logArr.length === 0 || logArr.length > MAX_RECORDS) {
    throw new KgError("KG_BAD_ENCODING", "invalid log array");
  }

  // Preflight parse + length checks for all envelopes
  const parsed = logArr.map((item: unknown) => {
    if (typeof item !== "string") throw new KgError("KG_BAD_ENCODING", "log entry must be string");
    return parseEnvelope(item, disabled);
  });

  // Load state
  let state: { first_seen: Record<string, Record<string, string>>; forked: string[] } = { first_seen: {}, forked: [] };
  if (statePath && existsSync(statePath)) {
    state = JSON.parse(readFileSync(statePath, "utf8"));
  }

  const firstBody = parsed[0].body;
  if (typeof firstBody.did !== "string") throw new KgError("KG_BAD_DID", "missing did");
  const rootEd = parseRootDid(firstBody.did);
  const rootDid = firstBody.did;
  if (state.forked.includes(rootDid)) throw new KgError("KG_FORK", "identity is forked");

  let prevId: string | null = null;
  let prevNext: string | null = null;
  let prevRecovery: string | null = null;
  let currentKeys: ParsedKey[] = [];
  let revoked = false;
  const pendingSeen: Array<{ seq: number; id: string }> = [];

  for (let idx = 0; idx < parsed.length; idx++) {
    const rec = parsed[idx];
    const b = rec.body;
    if (typeof b.v !== "number" || b.v > 1 || b.v > maxRecordVersion) throw new KgError("KG_BAD_ENCODING", "unsupported version");
    if (b.did !== rootDid) throw new KgError("KG_BAD_CHAIN", "record for another did");
    if (revoked) throw new KgError("KG_AFTER_REVOCATION", "record after revocation");
    if (typeof b.seq !== "number" || typeof b.created !== "number") throw new KgError("KG_BAD_ENCODING", "bad seq/created");

    const typ = b.type;
    if (typ !== "binding" && typ !== "rotation" && typ !== "revocation" && typ !== "recovery") {
      throw new KgError("KG_BAD_ENCODING", "unknown record type");
    }
    if ((typ === "recovery" || b.recovery !== undefined) && b.v !== 1) {
      throw new KgError("KG_BAD_ENCODING", "recovery requires record version 1");
    }

    if (idx === 0) {
      if (typ !== "binding" || b.seq !== 0 || b.prev !== null) throw new KgError("KG_BAD_CHAIN", "first record must be binding");
      checkAllowedFields(b, ["v", "type", "did", "seq", "prev", "created", "keys", "next"], ["recovery"]);
    } else {
      if (b.seq !== idx || b.prev !== prevId) throw new KgError("KG_BAD_CHAIN", "bad seq or prev");
      if (typ === "binding") throw new KgError("KG_BAD_CHAIN", "duplicate binding");
      if (typ === "rotation") checkAllowedFields(b, ["v", "type", "did", "seq", "prev", "created", "keys", "next"], ["recovery"]);
      if (typ === "recovery") checkAllowedFields(b, ["v", "type", "did", "seq", "prev", "created", "keys", "next"], ["recovery"]);
      if (typ === "revocation") checkAllowedFields(b, ["v", "type", "did", "seq", "prev", "created", "keys"]);
    }

    if (!Array.isArray(b.keys) || b.keys.length === 0 || b.keys.length > MAX_KEYS) {
      throw new KgError("KG_BAD_ENCODING", "invalid keys array");
    }
    const keys: ParsedKey[] = [];
    const keySet = new Set<string>();
    for (const k of b.keys) {
      if (typeof k !== "string") throw new KgError("KG_BAD_ENCODING", "key must be string");
      if (keySet.has(k)) throw new KgError("KG_BAD_ENCODING", "duplicate key");
      keySet.add(k);
      const pk = parsePublicKey(k);
      if (disabled.has(pk.alg.tag)) throw new KgError("KG_UNSUPPORTED_ALG", `${pk.alg.tag} disabled`);
      keys.push(pk);
    }

    if (typ === "binding") {
      if (keys[0].alg.tag !== "ed25519" || Buffer.compare(keys[0].bytes, rootEd) !== 0) {
        throw new KgError("KG_BAD_DID", "keys[0] mismatch");
      }
      if (!keys.some((k) => k.alg.qr)) throw new KgError("KG_NO_QR_KEY", "no QR key");
      prevNext = validateCommitmentFormat(b.next);
      prevRecovery = b.recovery === undefined ? null : validateCommitmentFormat(b.recovery);
    } else if (typ === "rotation") {
      if (!keys.some((k) => k.alg.qr)) throw new KgError("KG_NO_QR_KEY", "no QR key");
      const computed = sha256Multihash(Buffer.from(canonicalizeJcs(b.keys), "utf8"));
      if (computed !== prevNext) throw new KgError("KG_BAD_COMMITMENT", "commitment mismatch");
      prevNext = validateCommitmentFormat(b.next);
      prevRecovery = b.recovery === undefined ? null : validateCommitmentFormat(b.recovery);
    } else if (typ === "recovery") {
      if (!keys.some((k) => k.alg.qr)) throw new KgError("KG_NO_QR_KEY", "no QR key");
      if (prevRecovery === null) throw new KgError("KG_BAD_COMMITMENT", "previous record has no recovery commitment");
      const computed = sha256Multihash(Buffer.from(canonicalizeJcs(b.keys), "utf8"));
      if (computed !== prevRecovery) throw new KgError("KG_BAD_COMMITMENT", "recovery commitment mismatch");
      prevNext = validateCommitmentFormat(b.next);
      prevRecovery = b.recovery === undefined ? null : validateCommitmentFormat(b.recovery);
    } else if (typ === "revocation") {
      const sameAsCurrent = keys.length === currentKeys.length && keys.every((k, j) => k.raw === currentKeys[j].raw);
      const matchesNext = sha256Multihash(Buffer.from(canonicalizeJcs(b.keys), "utf8")) === prevNext;
      if (!sameAsCurrent && !matchesNext) throw new KgError("KG_BAD_COMMITMENT", "revocation keys mismatch");
      revoked = true;
      prevNext = null;
      prevRecovery = null;
    }

    // Verify 1-to-1 signatures
    if (rec.sigs.length !== keys.length) throw new KgError("KG_BAD_SIG", "signature count mismatch");
    const sigMap = new Map<string, Uint8Array>();
    for (const s of rec.sigs) {
      if (sigMap.has(s.key.raw)) throw new KgError("KG_BAD_SIG", "duplicate signature");
      sigMap.set(s.key.raw, s.sig);
    }
    const domain = `keygraft/v0/${typ}\n`;
    const msg = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from(rec.canonicalBody, "utf8")]);
    for (const k of keys) {
      const sig = sigMap.get(k.raw);
      if (!sig) throw new KgError("KG_BAD_SIG", "missing required signature");
      verifySig(k.alg, k.bytes, msg, sig, disabled);
    }

    // Fork check against state
    const existing = state.first_seen[rootDid]?.[String(b.seq)];
    if (existing && existing !== rec.id) {
      if (!state.forked.includes(rootDid)) state.forked.push(rootDid);
      if (statePath) writeFileSync(statePath, JSON.stringify(state));
      throw new KgError("KG_FORK", "fork detected");
    }
    pendingSeen.push({ seq: b.seq, id: rec.id });
    prevId = rec.id;
    currentKeys = keys;
  }

  // Witness receipts
  let anchored = false;
  if (anchorThreshold > 0) {
    const receiptsArr: unknown[] = receiptsPath ? JSON.parse(readFileSync(receiptsPath, "utf8")) : [];
    const bindingWitnesses = new Set<string>();
    const latestWitnesses = new Set<string>();
    const bindingId = parsed[0].id;
    const latestId = parsed[parsed.length - 1].id;
    const latestSeq = parsed.length - 1;
    for (const rRaw of receiptsArr) {
      if (typeof rRaw !== "string") throw new KgError("KG_BAD_ENCODING", "receipt must be string");
      const r = parseEnvelope(rRaw, disabled);
      checkAllowedFields(r.body, ["v", "type", "did", "seq", "id", "witness", "time"]);
      if (r.body.v !== 0 || r.body.type !== "receipt" || r.sigs.length !== 1) {
        throw new KgError("KG_BAD_ENCODING", "invalid receipt");
      }
      const wKey = r.body.witness as string;
      if (r.sigs[0].key.raw !== wKey) throw new KgError("KG_BAD_SIG", "receipt key mismatch");
      const msg = Buffer.concat([Buffer.from("keygraft/v0/receipt\n", "utf8"), Buffer.from(r.canonicalBody, "utf8")]);
      verifySig(r.sigs[0].key.alg, r.sigs[0].key.bytes, msg, r.sigs[0].sig, disabled);
      if (!witnesses.has(wKey)) continue;
      if (cutoff !== null && (r.body.time as number) >= cutoff) continue;
      if (r.body.did === rootDid && r.body.seq === 0 && r.body.id === bindingId) bindingWitnesses.add(wKey);
      if (r.body.did === rootDid && r.body.seq === latestSeq && r.body.id === latestId) latestWitnesses.add(wKey);
    }
    if (bindingWitnesses.size < anchorThreshold || latestWitnesses.size < anchorThreshold) {
      throw new KgError("KG_NOT_ANCHORED", "insufficient witness receipts");
    }
    anchored = true;
  }

  // Commit state transactionally
  if (statePath) {
    state.first_seen[rootDid] ??= {};
    for (const p of pendingSeen) state.first_seen[rootDid][String(p.seq)] ??= p.id;
    writeFileSync(statePath, JSON.stringify(state));
  }

  console.log(JSON.stringify({
    valid: true,
    anchored,
    forked: false,
    revoked,
    current_keys: currentKeys.map((k) => k.raw),
    next: prevNext,
  }));
}

try {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") cmdVerify(rest);
  else if (cmd === "policy-eval") cmdPolicyEval(rest);
  else throw new KgError("KG_BAD_ENCODING", `unknown command ${cmd}`);
} catch (err) {
  if (err instanceof KgError) {
    console.log(JSON.stringify({ error_code: err.code, message: err.message }));
    process.exit(1);
  }
  console.log(JSON.stringify({ error_code: "KG_BAD_ENCODING", message: String(err) }));
  process.exit(1);
}
