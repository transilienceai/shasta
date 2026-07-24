/**
 * Generic REST driver.
 *
 * Executes the declarative `VerifySpec` on a connector so that adding an
 * API-token vendor requires no new code path. This is the "same proven
 * pattern, curatable for any REST-API app" from the platform proposal.
 */

import type { FieldSpec, VerifySpec } from "./types";

/** Thrown when a credential fails validation. Message is safe to show a user. */
export class VerificationError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "VerificationError";
  }
}

/**
 * Substitutes {{name}} placeholders from `values`.
 *
 * Also supports one filter, `{{a|base64pair:b}}`, which renders
 * base64(values.a + ":" + values.b) — the HTTP Basic form several vendors
 * (Qualys, ServiceNow, Wazuh, Sumo Logic) require.
 *
 * Throws on an unresolved placeholder rather than sending a literal
 * "{{token}}" to a vendor, which would look like a confusing auth failure.
 */
export function interpolate(template: string, values: Record<string, string>): string {
  return template.replace(/\{\{(\w+)(?:\|base64pair:(\w+))?\}\}/g, (_m, key: string, pairKey?: string) => {
    const value = values[key];
    if (value === undefined) {
      throw new VerificationError(`Missing required value "${key}".`);
    }

    if (pairKey) {
      const second = values[pairKey];
      if (second === undefined) {
        throw new VerificationError(`Missing required value "${pairKey}".`);
      }
      return Buffer.from(`${value}:${second}`, "utf8").toString("base64");
    }

    return value;
  });
}

/** Reads a dot-path out of a parsed JSON body. Array indices are numeric segments. */
export function readPath(body: unknown, path: string): string | undefined {
  let cursor: unknown = body;

  for (const segment of path.split(".")) {
    if (cursor === null || cursor === undefined) return undefined;

    if (Array.isArray(cursor)) {
      const index = Number(segment);
      if (!Number.isInteger(index)) return undefined;
      cursor = cursor[index];
    } else if (typeof cursor === "object") {
      cursor = (cursor as Record<string, unknown>)[segment];
    } else {
      return undefined;
    }
  }

  return typeof cursor === "string" || typeof cursor === "number"
    ? String(cursor)
    : undefined;
}

/**
 * Validates the collected fields against their specs before any network call,
 * so a typo produces a clear field-level error instead of a vendor 401.
 */
export function validateFields(
  fields: FieldSpec[],
  values: Record<string, string>,
): Record<string, string> {
  const errors: Record<string, string> = {};

  for (const field of fields) {
    const value = (values[field.name] ?? "").trim();

    if (!value) {
      if (field.required) errors[field.name] = `${field.label} is required.`;
      continue;
    }

    if (field.pattern && !new RegExp(field.pattern).test(value)) {
      errors[field.name] = `${field.label} is not in the expected format.`;
    }

    if (field.type === "url") {
      try {
        const url = new URL(value);
        // Refuse plaintext: these carry credentials on every request.
        if (url.protocol !== "https:" && url.hostname !== "localhost") {
          errors[field.name] = `${field.label} must use HTTPS.`;
        }
      } catch {
        errors[field.name] = `${field.label} is not a valid URL.`;
      }
    }

    if (field.type === "select" && field.options) {
      const allowed = field.options.some((o) => o.value === value);
      if (!allowed) errors[field.name] = `${field.label} is not a recognized option.`;
    }
  }

  return errors;
}

export interface VerifyResult {
  ok: true;
  accountName?: string;
  raw: unknown;
}

/**
 * Runs a connector's verify call.
 *
 * Note the trailing-slash normalization: several vendors 404 on a doubled
 * slash, and users routinely paste host URLs with a trailing one.
 */
export async function runVerify(
  spec: VerifySpec,
  values: Record<string, string>,
  opts: { timeoutMs?: number } = {},
): Promise<VerifyResult> {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(values)) {
    normalized[k] = typeof v === "string" ? v.trim().replace(/\/+$/, "") : v;
  }

  const url = interpolate(spec.url, normalized);

  const headers: Record<string, string> = {};
  for (const [name, template] of Object.entries(spec.headers ?? {})) {
    headers[name] = interpolate(template, normalized);
  }

  const body = spec.body ? interpolate(spec.body, normalized) : undefined;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 15_000);

  let response: Response;
  try {
    response = await fetch(url, {
      method: spec.method,
      headers,
      body,
      signal: controller.signal,
      redirect: "manual",
    });
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new VerificationError(
        "The vendor did not respond within 15 seconds. Check the host is reachable from this network.",
      );
    }
    throw new VerificationError(
      `Could not reach the vendor: ${err instanceof Error ? err.message : "unknown error"}`,
    );
  } finally {
    clearTimeout(timer);
  }

  // Not every vendor returns JSON on success (Qualys returns XML).
  const text = await response.text();
  let parsed: unknown = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    /* leave as text */
  }

  const expected = spec.expectStatus ?? 200;
  if (response.status !== expected) {
    // Vendors disagree on which status means "bad credential" — Cloudflare
    // returns 400, Snyk 401 — so prefer the vendor's own message when it
    // gives one, and fall back to the status-based guidance otherwise.
    const detail = extractVendorMessage(parsed);
    throw new VerificationError(
      detail
        ? `${detail} (${response.status} from the vendor)`
        : explainStatus(response.status),
      response.status,
    );
  }

  return {
    ok: true,
    accountName: spec.accountNamePath ? readPath(parsed, spec.accountNamePath) : undefined,
    raw: parsed,
  };
}

/**
 * Digs the human-readable reason out of an error body.
 *
 * Each vendor nests it somewhere different, so this walks the handful of
 * shapes that cover the catalog rather than guessing per connector.
 */
function extractVendorMessage(body: unknown): string | undefined {
  if (typeof body === "string") {
    // Guard against dumping an HTML error page into the UI.
    const trimmed = body.trim();
    if (!trimmed || trimmed.startsWith("<") || trimmed.length > 300) return undefined;
    return trimmed;
  }

  if (!body || typeof body !== "object") return undefined;
  const obj = body as Record<string, unknown>;

  // Cloudflare, and anything else returning an errors array.
  if (Array.isArray(obj.errors) && obj.errors.length) {
    const first = obj.errors[0];
    if (typeof first === "string") return first;
    if (first && typeof first === "object") {
      const m = (first as Record<string, unknown>).message ?? (first as Record<string, unknown>).detail;
      if (typeof m === "string") return m;
    }
  }

  for (const key of ["error_description", "message", "detail", "error_message"]) {
    const value = obj[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }

  // Some vendors nest under error: {message} or return error as a plain string.
  const error = obj.error;
  if (typeof error === "string" && error.trim()) return error.trim();
  if (error && typeof error === "object") {
    const m = (error as Record<string, unknown>).message;
    if (typeof m === "string") return m;
  }

  return undefined;
}

/** Maps a status to guidance the user can act on, rather than a bare code. */
function explainStatus(status: number): string {
  switch (status) {
    case 401:
      return "The vendor rejected these credentials (401). Check the token is correct and has not expired.";
    case 403:
      return "The credentials are valid but lack permission (403). Check the required read scopes are granted.";
    case 404:
      return "The endpoint was not found (404). Check the host or instance name is correct.";
    case 429:
      return "The vendor is rate-limiting this account (429). Wait a moment and retry.";
    default:
      if (status >= 500) {
        return `The vendor returned a server error (${status}). This is usually transient — retry shortly.`;
      }
      return `Unexpected response from the vendor (${status}).`;
  }
}
