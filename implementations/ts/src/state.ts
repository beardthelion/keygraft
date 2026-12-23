import { isObject } from "./json.js";

/** The stored form of a `VerifierState`. `keygraft verify --state` uses the same format. */
export interface VerifierStateJson {
  first_seen: { did: string; seq: number; id: string }[];
  forked: string[];
}

/**
 * The records a verifier has accepted, which is how it notices a fork or an outdated log.
 *
 * `verifyLog` updates it. Store it after every call, including one that throws
 * `KG_FORK`: `JSON.stringify(state)` to save, `VerifierState.fromJSON` to load.
 */
export class VerifierState {
  readonly #firstSeen = new Map<string, Map<number, string>>();
  readonly #forked = new Set<string>();

  /** Loads a stored state. Throws if it is damaged, so that forks are not silently forgotten. */
  static fromJSON(json: string | VerifierStateJson): VerifierState {
    const data: unknown = typeof json === "string" ? JSON.parse(json) : json;
    if (!isObject(data) || !Array.isArray(data.first_seen) || !Array.isArray(data.forked)) {
      throw new TypeError("not a stored verifier state");
    }
    const state = new VerifierState();
    for (const entry of data.first_seen as unknown[]) {
      if (
        !isObject(entry) || typeof entry.did !== "string" || typeof entry.id !== "string" ||
        !Number.isSafeInteger(entry.seq) || (entry.seq as number) < 0
      ) {
        throw new TypeError("stored verifier state is damaged");
      }
      state.remember(entry.did, entry.seq as number, entry.id);
    }
    for (const did of data.forked as unknown[]) {
      if (typeof did !== "string") throw new TypeError("stored verifier state is damaged");
      state.markForked(did);
    }
    return state;
  }

  toJSON(): VerifierStateJson {
    return {
      first_seen: [...this.#firstSeen].flatMap(([did, seen]) => [...seen].map(([seq, id]) => ({ did, seq, id }))),
      forked: [...this.#forked],
    };
  }

  /** True once two different valid records were seen for one position in this identity's log. */
  isForked(did: string): boolean {
    return this.#forked.has(did);
  }

  /** @internal */
  firstSeen(did: string, seq: number): string | undefined {
    return this.#firstSeen.get(did)?.get(seq);
  }

  /** @internal */
  remember(did: string, seq: number, id: string): void {
    let seen = this.#firstSeen.get(did);
    if (!seen) this.#firstSeen.set(did, (seen = new Map()));
    if (!seen.has(seq)) seen.set(seq, id);
  }

  /** @internal */
  markForked(did: string): void {
    this.#forked.add(did);
  }
}
