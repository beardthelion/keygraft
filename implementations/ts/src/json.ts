import { KeygraftError } from "./errors.js";

export type JsonObject = Record<string, unknown>;

const MAX_DEPTH = 32;
// With the `u` flag this matches only surrogates that are not part of a pair.
const LONE_SURROGATE = /[\uD800-\uDFFF]/u;

const bad = (message: string) => new KeygraftError("KG_BAD_ENCODING", message);

/**
 * Parses strict JSON: no duplicate keys, and no numbers except integers from 0
 * to 2^53-1. `fields` holds the source text of each field of the top-level object.
 */
export function parseStrictJson(src: string): { value: unknown; fields: Map<string, string> } {
  const fields = new Map<string, string>();
  let i = 0;

  const ws = () => {
    while (src[i] === " " || src[i] === "\t" || src[i] === "\r" || src[i] === "\n") i++;
  };

  const literal = (text: string, value: unknown): unknown => {
    if (!src.startsWith(text, i)) throw bad("invalid literal");
    i += text.length;
    return value;
  };

  const parseValue = (depth: number): unknown => {
    if (depth > MAX_DEPTH) throw bad("nesting too deep");
    const ch = src[i];
    if (ch === undefined) throw bad("unexpected end of input");
    if (ch === "{") return parseObject(depth);
    if (ch === "[") return parseArray(depth);
    if (ch === '"') return parseString();
    if (ch === "n") return literal("null", null);
    if (ch === "t") return literal("true", true);
    if (ch === "f") return literal("false", false);
    if (ch >= "0" && ch <= "9") return parseNumber();
    throw bad("unexpected character");
  };

  const parseString = (): string => {
    const start = i;
    i++;
    while (i < src.length) {
      if (src[i] === "\\") {
        i += 2;
      } else if (src[i++] === '"') {
        let out: string;
        try {
          out = JSON.parse(src.slice(start, i)) as string;
        } catch {
          throw bad("invalid string");
        }
        if (LONE_SURROGATE.test(out)) throw bad("unpaired surrogate");
        return out;
      }
    }
    throw bad("unterminated string");
  };

  const parseNumber = (): number => {
    const start = i;
    while (i < src.length && /[0-9.eE+-]/.test(src[i]!)) i++;
    const raw = src.slice(start, i);
    if (!/^(0|[1-9][0-9]*)$/.test(raw)) throw bad("number is not a plain integer");
    const num = Number(raw);
    if (!Number.isSafeInteger(num)) throw bad("integer out of range");
    return num;
  };

  const parseArray = (depth: number): unknown[] => {
    const out: unknown[] = [];
    i++;
    ws();
    if (src[i] === "]") {
      i++;
      return out;
    }
    while (true) {
      ws();
      out.push(parseValue(depth + 1));
      ws();
      const ch = src[i++];
      if (ch === "]") return out;
      if (ch !== ",") throw bad("expected , or ]");
    }
  };

  const parseObject = (depth: number): JsonObject => {
    // No prototype, so a field named __proto__ is an ordinary field.
    const out: JsonObject = Object.create(null) as JsonObject;
    i++;
    ws();
    if (src[i] === "}") {
      i++;
      return out;
    }
    while (true) {
      ws();
      if (src[i] !== '"') throw bad("expected a string key");
      const key = parseString();
      if (key in out) throw bad("duplicate key");
      ws();
      if (src[i++] !== ":") throw bad("expected :");
      ws();
      const start = i;
      out[key] = parseValue(depth + 1);
      if (depth === 0) fields.set(key, src.slice(start, i));
      ws();
      const ch = src[i++];
      if (ch === "}") return out;
      if (ch !== ",") throw bad("expected , or }");
    }
  };

  ws();
  const value = parseValue(0);
  ws();
  if (i !== src.length) throw bad("trailing data");
  return { value, fields };
}

/** Serializes a parsed value as JCS (RFC 8785). */
export function canonicalize(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  if (isObject(v)) {
    const keys = Object.keys(v).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}

export function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
