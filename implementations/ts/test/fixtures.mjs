// Builds signed logs and receipts, so tests can break one thing at a time.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const utf8 = (s) => new TextEncoder().encode(s);
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
const seed = (n) => new Uint8Array(32).fill(n);

export const multihash = (s) => "u" + b64u([0x12, 0x20, ...sha256(utf8(s))]);

export function jcs(v) {
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  if (v && typeof v === "object") {
    return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}

export function edKey(n, prefix = [0xed, 0x01]) {
  const pk = ed25519.getPublicKey(seed(n));
  return { pk, id: "u" + b64u([...prefix, ...pk]), sign: (msg) => ed25519.sign(msg, seed(n)) };
}

export function pqKey(n) {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed(n));
  return { pk: publicKey, id: "u" + b64u([0x91, 0x24, ...publicKey]), sign: (msg) => ml_dsa65.sign(msg, secretKey) };
}

export function didOf(key, extra = 0n) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let num = BigInt("0x" + Buffer.from([0xed, 0x01, ...key.pk]).toString("hex")) + extra;
  let out = "";
  for (; num > 0n; num /= 58n) out = alphabet[Number(num % 58n)] + out;
  return "did:key:z" + out;
}

export const commit = (keys) => multihash(jcs(keys.map((k) => k.id)));
export const recordId = (envelope) => multihash(jcs(JSON.parse(envelope).body));

export function envelope(body, keys, domain = body.type) {
  const msg = utf8(`keygraft/v0/${domain}\n${jcs(body)}`);
  return jcs({ body, sigs: keys.map((k) => ({ key: k.id, sig: b64u(k.sign(msg)) })) });
}

export const first = [edKey(1), pqKey(2)];
export const second = [edKey(3), pqKey(4)];
export const third = [edKey(5), pqKey(6)];
export const did = didOf(first[0]);

export function binding(overrides = {}, keys = first) {
  return envelope({
    v: 0, type: "binding", did, seq: 0, prev: null, created: 1,
    keys: keys.map((k) => k.id), next: commit(second), ...overrides,
  }, keys);
}

export function rotation(prev, overrides = {}, keys = second) {
  return envelope({
    v: 0, type: "rotation", did, seq: 1, prev: recordId(prev), created: 2,
    keys: keys.map((k) => k.id), next: commit(third), ...overrides,
  }, keys);
}

export function revocation(prev, overrides = {}, keys = first) {
  return envelope({
    v: 0, type: "revocation", did, seq: 1, prev: recordId(prev), created: 2,
    keys: keys.map((k) => k.id), ...overrides,
  }, keys);
}

export function receipt(record, witness, time, overrides = {}) {
  const { body } = JSON.parse(record);
  return envelope({
    v: 0, type: "receipt", did: body.did, seq: body.seq, id: recordId(record),
    witness: witness.id, time, ...overrides,
  }, [witness]);
}
