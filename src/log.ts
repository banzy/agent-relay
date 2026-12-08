/**
 * Application logs are an allowlist of short ids and counts.
 * Anything else — message bodies, thread text, tokens, errors that might quote input — is dropped.
 * console.log is only called from this file (scripts/check-no-raw-logs.mjs enforces that).
 */

const ALLOWED = ["event", "route", "status", "count", "code", "state", "owner", "message_id"] as const;

const buffer: string[] = [];

export function sanitizeLog(fields: Record<string, unknown>): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  for (const key of ALLOWED) {
    const value = fields[key];
    if (typeof value === "string") {
      if (value.length === 0 || value.length > 80) continue;
      out[key] = value;
    } else if (typeof value === "number" && Number.isFinite(value)) {
      out[key] = value;
    }
  }
  return out;
}

export function logEvent(fields: Record<string, unknown>): string {
  const line = JSON.stringify(sanitizeLog(fields));
  buffer.push(line);
  if (buffer.length > 200) buffer.shift();
  console.log(line);
  return line;
}

export function readLogBuffer(): string[] {
  return [...buffer];
}

export function clearLogBuffer(): void {
  buffer.length = 0;
}

const ROUTES: [RegExp, string][] = [
  [/^\/mcp$/, "/mcp"],
  [/^\/authorize$/, "/authorize"],
  [/^\/oauth\/token$/, "/oauth/token"],
  [/^\/oauth\/register$/, "/oauth/register"],
  [/^\/llms\.txt$/, "/llms.txt"],
  [/^\/docs$/, "/docs"],
  [/^\/admin\/owners$/, "/admin/owners"],
  [/^\/admin\/agents$/, "/admin/agents"],
  [/^\/admin\/agents\/revoke$/, "/admin/agents/revoke"],
  [/^\/admin\/agents\/rotate$/, "/admin/agents/rotate"],
  [/^\/admin\/allow$/, "/admin/allow"],
  [/^\/admin\/allow\/remove$/, "/admin/allow/remove"],
  [/^\/admin\/audit$/, "/admin/audit"],
  [/^\/$/, "/"],
];

/** Path shapes only. A handle in the path must not reach the log line. */
export function routeOf(pathname: string): string {
  for (const [pattern, shape] of ROUTES) {
    if (pattern.test(pathname)) return shape;
  }
  if (pathname.startsWith("/.well-known/")) return "/.well-known";
  return "/other";
}
