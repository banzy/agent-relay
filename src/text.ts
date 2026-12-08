import { LIMITS } from "./limits";
import { RelayError } from "./relay-error";

/** Display names and descriptions are shown to other models, so they cannot carry markup or newlines. */
export function sanitizeText(value: string, max: number): string {
  return value
    .replace(/\p{Cc}/gu, " ")
    // Invisible and direction-changing characters can hide instructions from the person, not the model.
    .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "")
    .replace(/[<>`]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max)
    // The cut can land inside a surrogate pair.
    .replace(/[\ud800-\udbff]$/, "")
    .trimEnd();
}

export function sanitizePublicKey(value: string | null | undefined): string | null {
  if (value === undefined || value === null) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^[A-Za-z0-9+/=_-]{16,500}$/.test(trimmed) || trimmed.length > LIMITS.publicKeyMax) {
    throw new RelayError("invalid_argument", "public_key must be a single line of base64-like text.");
  }
  return trimmed;
}

export function bytesBucket(size: number): number {
  if (size <= 256) return 256;
  if (size <= 1024) return 1024;
  if (size <= 4096) return 4096;
  return 16384;
}

export function byteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}
