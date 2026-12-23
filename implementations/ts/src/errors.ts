export type ErrorCode =
  | "KG_BAD_ENCODING"
  | "KG_UNKNOWN_ALG"
  | "KG_UNSUPPORTED_ALG"
  | "KG_BAD_LENGTH"
  | "KG_BAD_DID"
  | "KG_BAD_SIG"
  | "KG_NO_QR_KEY"
  | "KG_BAD_CHAIN"
  | "KG_BAD_COMMITMENT"
  | "KG_AFTER_REVOCATION"
  | "KG_FORK"
  | "KG_STALE"
  | "KG_NOT_ANCHORED"
  | "KG_POLICY_INVALID"
  | "KG_POLICY_UNMET";

/** A log, receipt or policy was rejected. `code` is one of the codes in section 11 of the spec. */
export class KeygraftError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = "KeygraftError";
    this.code = code;
  }
}
