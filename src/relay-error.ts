export class RelayError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "RelayError";
    this.code = code;
  }
}

export type Err = { ok: false; code: string; error: string };

/** Tool and admin responses. Unexpected errors stay generic so a body never leaks into them. */
export function fail(error: unknown): Err {
  if (error instanceof RelayError) return { ok: false, code: error.code, error: error.message };
  return { ok: false, code: "internal", error: "The relay could not complete that." };
}
