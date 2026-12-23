import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { type ErrorCode, KeygraftError } from "./errors.js";
import { canonicalize } from "./json.js";

export type Algorithm = "ed25519" | "p256" | "secp256k1" | "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";

export interface PublicKey {
  readonly algorithm: Algorithm;
  /** False for classical algorithms, which a quantum computer could forge. */
  readonly quantumResistant: boolean;
  /** The key as written in the log: `u` and base64url of the multicodec prefix and key bytes. */
  readonly multibase: string;
  /** The raw public key. P-256 and secp256k1 keys are compressed SEC1 points. */
  readonly bytes: Uint8Array;
}

interface AlgorithmSpec {
  tag: Algorithm;
  pkLen: number;
  sigLen: number;
  qr: boolean;
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean;
}

const REGISTRY = new Map<number, AlgorithmSpec>([
  [0xed, { tag: "ed25519", pkLen: 32, sigLen: 64, qr: false, verify: (s, m, k) => ed25519.verify(s, m, k, { zip215: false }) }],
  [0x1200, { tag: "p256", pkLen: 33, sigLen: 64, qr: false, verify: (s, m, k) => p256.verify(s, m, k, { lowS: false }) }],
  [0xe7, { tag: "secp256k1", pkLen: 33, sigLen: 64, qr: false, verify: (s, m, k) => secp256k1.verify(s, m, k, { lowS: false }) }],
  [0x1210, { tag: "ml-dsa-44", pkLen: 1312, sigLen: 2420, qr: true, verify: (s, m, k) => ml_dsa44.verify(s, m, k) }],
  [0x1211, { tag: "ml-dsa-65", pkLen: 1952, sigLen: 3309, qr: true, verify: (s, m, k) => ml_dsa65.verify(s, m, k) }],
  [0x1212, { tag: "ml-dsa-87", pkLen: 2592, sigLen: 4627, qr: true, verify: (s, m, k) => ml_dsa87.verify(s, m, k) }],
]);
const BY_TAG = new Map([...REGISTRY.values()].map((spec) => [spec.tag, spec]));
const MAX_KEY_STRING = 3460;

export const isAlgorithm = (tag: unknown): tag is Algorithm => BY_TAG.has(tag as Algorithm);

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_VALUES = new Map([...B64].map((ch, i) => [ch, i]));
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64[acc >> bits];
      acc &= (1 << bits) - 1;
    }
  }
  return bits > 0 ? out + B64[acc << (6 - bits)] : out;
}

/** Decodes unpadded base64url. The unused low bits of the last character must be zero. */
function decodeBase64Url(s: string, code: ErrorCode): Uint8Array {
  if (s.length % 4 === 1) throw new KeygraftError(code, "invalid base64url length");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let pos = 0;
  for (const ch of s) {
    const value = B64_VALUES.get(ch);
    if (value === undefined) throw new KeygraftError(code, "invalid base64url character");
    acc = (acc << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = acc >> bits;
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) throw new KeygraftError(code, "non-canonical base64url");
  return out;
}

function decodeVarint(bytes: Uint8Array): { code: number; length: number } {
  let code = 0;
  // Seven bytes hold 49 bits, which a number stores exactly. Registry codes need two.
  for (let i = 0; i < bytes.length && i < 7; i++) {
    const byte = bytes[i]!;
    code += (byte & 0x7f) * 2 ** (7 * i);
    if (byte < 0x80) {
      if (i > 0 && byte === 0) throw new KeygraftError("KG_BAD_ENCODING", "varint is not minimally encoded");
      return { code, length: i + 1 };
    }
  }
  throw new KeygraftError("KG_BAD_ENCODING", "varint is truncated or too long");
}

export function parsePublicKey(s: string): PublicKey {
  if (s.length > MAX_KEY_STRING) throw new KeygraftError("KG_BAD_LENGTH", "key string is too long");
  if (!s.startsWith("u")) throw new KeygraftError("KG_BAD_ENCODING", "key does not start with u");
  const decoded = decodeBase64Url(s.slice(1), "KG_BAD_ENCODING");
  const { code, length } = decodeVarint(decoded);
  const spec = REGISTRY.get(code);
  if (!spec) throw new KeygraftError("KG_UNKNOWN_ALG", `multicodec 0x${code.toString(16)} is not in the registry`);
  const bytes = decoded.slice(length);
  if (bytes.length !== spec.pkLen) throw new KeygraftError("KG_BAD_LENGTH", `wrong key length for ${spec.tag}`);
  return { algorithm: spec.tag, quantumResistant: spec.qr, multibase: s, bytes };
}

/** Returns the Ed25519 key inside a `did:key:z...` identifier. */
export function parseRootDid(did: string): Uint8Array {
  const prefix = "did:key:z";
  const encoded = did.slice(prefix.length);
  if (!did.startsWith(prefix) || encoded.length > 48) throw new KeygraftError("KG_BAD_DID", "not an Ed25519 did:key");
  let num = 0n;
  for (const ch of encoded) {
    const value = B58.indexOf(ch);
    if (value < 0) throw new KeygraftError("KG_BAD_DID", "invalid base58 character");
    num = num * 58n + BigInt(value);
  }
  // The multicodec prefix ed 01 is nonzero, so a leading "1" (a zero byte) is never valid.
  const out = new Uint8Array(34);
  for (let i = 33; i >= 0; i--) {
    out[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  if (encoded.startsWith("1") || num !== 0n || out[0] !== 0xed || out[1] !== 0x01) {
    throw new KeygraftError("KG_BAD_DID", "not an Ed25519 did:key");
  }
  return out.slice(2);
}

export function decodeSignature(algorithm: Algorithm, s: string): Uint8Array {
  const { sigLen } = BY_TAG.get(algorithm)!;
  if (s.length !== Math.ceil((sigLen * 4) / 3)) {
    throw new KeygraftError("KG_BAD_LENGTH", `wrong signature length for ${algorithm}`);
  }
  return decodeBase64Url(s, "KG_BAD_ENCODING");
}

export function verifySignature(key: PublicKey, message: Uint8Array, signature: Uint8Array): void {
  let ok = false;
  try {
    ok = BY_TAG.get(key.algorithm)!.verify(signature, message, key.bytes);
  } catch {
    // An invalid point or encoding is a failed signature.
  }
  if (!ok) throw new KeygraftError("KG_BAD_SIG", `${key.algorithm} signature is invalid`);
}

/** The SHA-256 multihash used for record ids and key commitments. */
export function multihash(text: string): string {
  return "u" + encodeBase64Url(new Uint8Array([0x12, 0x20, ...sha256(new TextEncoder().encode(text))]));
}

export const commitmentFor = (keys: readonly string[]): string => multihash(canonicalize(keys));

export function checkCommitment(s: string): string {
  const bytes = s.startsWith("u") ? decodeBase64Url(s.slice(1), "KG_BAD_COMMITMENT") : new Uint8Array();
  if (bytes.length !== 34 || bytes[0] !== 0x12 || bytes[1] !== 0x20) {
    throw new KeygraftError("KG_BAD_COMMITMENT", "commitment is not a SHA-256 multihash");
  }
  return s;
}
