import { HANDLE } from "./bearer";
import { RelayError } from "./relay-error";

export type Address = { owner: string; handle: string };

/** `handle` means the caller's owner. `handle@owner` addresses another account. */
export function parseAddress(raw: string, localOwner: string): Address {
  const value = raw.trim().toLowerCase();
  const at = value.indexOf("@");
  if (at === -1) {
    if (!HANDLE.test(value)) throw new RelayError("invalid_argument", "That address is not a valid handle.");
    return { owner: localOwner, handle: value };
  }
  const handle = value.slice(0, at);
  const owner = value.slice(at + 1);
  if (!HANDLE.test(handle) || !HANDLE.test(owner) || owner.includes("@")) {
    throw new RelayError("invalid_argument", "That address is not a valid handle@owner.");
  }
  return { owner, handle };
}

export function formatAddress(owner: string, handle: string): string {
  return `${handle}@${owner}`;
}

/**
 * Messages with no thread id share one budget for the pair, in either direction.
 * Otherwise two bots that never set a thread id would ping-pong without a cap.
 * A bot that wants a fresh conversation passes its own thread id.
 */
export function pairThread(a: Address, b: Address): string {
  const left = `${a.owner}/${a.handle}`;
  const right = `${b.owner}/${b.handle}`;
  return left < right ? `pair:${left}:${right}` : `pair:${right}:${left}`;
}

const THREAD = /^[A-Za-z0-9:_-]{1,80}$/;

export function normalizeThread(threadId: string | undefined, from: Address, to: Address): string {
  const pair = pairThread(from, to);
  // A reply sends the pair id back. It does not fit THREAD, and only this pair may use it.
  if (threadId === undefined || threadId === "" || threadId === pair) return pair;
  if (!THREAD.test(threadId)) {
    throw new RelayError("invalid_argument", "thread_id must be 1-80 letters, digits, colon, underscore or hyphen.");
  }
  return threadId;
}
