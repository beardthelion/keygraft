import { KeygraftError } from "./errors.js";
import { canonicalize, isObject, type JsonObject, parseStrictJson } from "./json.js";
import { multihash } from "./keys.js";

const MAX_ENVELOPE_BYTES = 96 * 1024;
const MAX_KEYS = 8;

export type RecordType = "binding" | "rotation" | "recovery" | "revocation";

export interface SignatureEntry {
  key: string;
  sig: string;
}

export interface LogRecord {
  id: string;
  type: RecordType;
  version: number;
  did: string;
  seq: number;
  prev: string | null;
  keys: string[];
  /** Absent only on a revocation. */
  next: string | null;
  recovery: string | null;
  sigs: SignatureEntry[];
  message: Uint8Array;
}

export interface Receipt {
  did: string;
  seq: number;
  id: string;
  witness: string;
  time: number;
  signature: SignatureEntry;
  message: Uint8Array;
}

const bad = (message: string) => new KeygraftError("KG_BAD_ENCODING", message);

function checkFields(obj: JsonObject, required: string[], optional: string[] = []): void {
  const missing = required.find((name) => !(name in obj));
  if (missing !== undefined) throw bad(`missing field ${missing}`);
  const unknown = Object.keys(obj).find((name) => !required.includes(name) && !optional.includes(name));
  if (unknown !== undefined) throw bad(`unknown field ${unknown}`);
}

function stringField(obj: JsonObject, name: string): string {
  const value = obj[name];
  if (typeof value !== "string") throw bad(`field ${name} is not a string`);
  return value;
}

function integerField(obj: JsonObject, name: string): number {
  const value = obj[name];
  // The parser only produces integers from 0 to 2^53-1.
  if (typeof value !== "number") throw bad(`field ${name} is not an integer`);
  return value;
}

function parseEnvelope(raw: string): { body: JsonObject; canonical: string; sigs: SignatureEntry[] } {
  if (raw.length > MAX_ENVELOPE_BYTES || new TextEncoder().encode(raw).length > MAX_ENVELOPE_BYTES) {
    throw bad("envelope exceeds 96 KiB");
  }
  const { value, fields } = parseStrictJson(raw);
  if (!isObject(value)) throw bad("envelope is not an object");
  checkFields(value, ["body", "sigs"]);
  const { body, sigs } = value;
  if (!isObject(body)) throw bad("body is not an object");
  const canonical = canonicalize(body);
  if (fields.get("body") !== canonical) throw bad("body is not canonical JCS");
  if (!Array.isArray(sigs)) throw bad("sigs is not an array");
  return {
    body,
    canonical,
    sigs: sigs.map((entry: unknown) => {
      if (!isObject(entry)) throw bad("signature entry is not an object");
      checkFields(entry, ["key", "sig"]);
      return { key: stringField(entry, "key"), sig: stringField(entry, "sig") };
    }),
  };
}

const signedBytes = (type: string, canonical: string) =>
  new TextEncoder().encode(`keygraft/v0/${type}\n${canonical}`);

export function parseRecord(raw: string): LogRecord {
  const { body, canonical, sigs } = parseEnvelope(raw);
  const type = stringField(body, "type");
  if (type !== "binding" && type !== "rotation" && type !== "recovery" && type !== "revocation") {
    throw bad("unknown record type");
  }
  const common = ["v", "type", "did", "seq", "prev", "created", "keys"];
  if (type === "revocation") checkFields(body, common);
  else checkFields(body, [...common, "next"], ["recovery"]);

  const version = integerField(body, "v");
  if (version > 1) throw bad("unsupported record version");
  const recovery = "recovery" in body ? stringField(body, "recovery") : null;
  if (version === 0 && (type === "recovery" || recovery !== null)) {
    throw bad("recovery requires record version 1");
  }
  integerField(body, "created");
  const { keys } = body;
  if (!Array.isArray(keys) || !keys.every((key) => typeof key === "string")) {
    throw bad("keys is not an array of strings");
  }
  if (keys.length > MAX_KEYS) throw bad("more than 8 keys");
  return {
    id: multihash(canonical),
    type,
    version,
    did: stringField(body, "did"),
    seq: integerField(body, "seq"),
    prev: body.prev === null ? null : stringField(body, "prev"),
    keys,
    next: type === "revocation" ? null : stringField(body, "next"),
    recovery,
    sigs,
    message: signedBytes(type, canonical),
  };
}

export function parseReceipt(raw: string): Receipt {
  const { body, canonical, sigs } = parseEnvelope(raw);
  const [signature] = sigs;
  if (signature === undefined || sigs.length !== 1) {
    throw new KeygraftError("KG_BAD_SIG", "a receipt has exactly one signature");
  }
  checkFields(body, ["v", "type", "did", "seq", "id", "witness", "time"]);
  if (body.v !== 0 || body.type !== "receipt") throw bad("not a version 0 receipt");
  return {
    did: stringField(body, "did"),
    seq: integerField(body, "seq"),
    id: stringField(body, "id"),
    witness: stringField(body, "witness"),
    time: integerField(body, "time"),
    signature,
    message: signedBytes("receipt", canonical),
  };
}
