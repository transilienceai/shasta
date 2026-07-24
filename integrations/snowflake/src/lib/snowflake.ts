/**
 * Snowflake key-pair (JWT) driver.
 *
 * Snowflake recommends key-pair auth for machine-to-machine integrations: the
 * app signs a short-lived RS256 JWT with the service user's RSA private key and
 * presents it to the SQL API. This is the "dedicated driver" case — the token
 * has to be minted per-request from the key material, so the generic REST
 * verifier can't express it declaratively the way an api_token vendor can.
 *
 * The verify path mints a JWT, submits a trivial statement to
 *   POST https://<account>.snowflakecomputing.com/api/v2/statements
 * and treats a 200 as proof the key pair is trusted by the account.
 *
 * References:
 *   - https://docs.snowflake.com/en/developer-guide/sql-api/index
 *   - https://docs.snowflake.com/en/developer-guide/sql-api/authenticating
 *   - https://docs.snowflake.com/en/user-guide/key-pair-auth
 */

import { createHash, createPrivateKey, createPublicKey, createSign } from "node:crypto";
import type { KeyPairJwtAuth } from "./types";
import { VerificationError } from "./rest";

/** JWTs are capped at one hour by Snowflake; we mint a short one per call. */
const JWT_TTL_SECONDS = 300;

function base64url(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * Normalizes what the user pasted into the bare account identifier used for the
 * request host. Accepts a full URL, a trailing snowflakecomputing.com, or the
 * identifier alone.
 */
export function normalizeAccountHost(raw: string): string {
  let host = raw.trim();
  host = host.replace(/^https?:\/\//i, "");
  host = host.replace(/\/.*$/, "");
  host = host.replace(/\.snowflakecomputing\.com$/i, "");
  return host;
}

/**
 * The account identifier as it must appear in the JWT `iss`/`sub` claims:
 * uppercased, with any region/cloud segment of a legacy account locator
 * dropped (Snowflake keys the JWT on the account, not the region). The newer
 * `orgname-accountname` form has no dot and passes through whole.
 */
export function accountForClaims(accountHost: string): string {
  return accountHost.split(".")[0].toUpperCase();
}

/**
 * SHA256 fingerprint of the public key derived from the private key, in the
 * `SHA256:<base64>` form Snowflake stores after ALTER USER ... SET
 * RSA_PUBLIC_KEY and surfaces via DESCRIBE USER (RSA_PUBLIC_KEY_FP).
 */
export function publicKeyFingerprint(privateKeyPem: string, passphrase?: string): string {
  const key = createPrivateKey(
    passphrase ? { key: privateKeyPem, passphrase } : privateKeyPem,
  );
  const der = createPublicKey(key).export({ type: "spki", format: "der" });
  const digest = createHash("sha256").update(der).digest("base64");
  return `SHA256:${digest}`;
}

export interface JwtInput {
  account: string;
  username: string;
  privateKeyPem: string;
  passphrase?: string;
  /** Injectable for deterministic tests; defaults to now. */
  nowSeconds?: number;
}

/** Builds a signed RS256 JWT for the SQL API. */
export function buildSnowflakeJwt(input: JwtInput): string {
  const accountHost = normalizeAccountHost(input.account);
  const account = accountForClaims(accountHost);
  const user = input.username.trim().toUpperCase();

  let privateKey;
  let fingerprint;
  try {
    privateKey = createPrivateKey(
      input.passphrase
        ? { key: input.privateKeyPem, passphrase: input.passphrase }
        : input.privateKeyPem,
    );
    fingerprint = publicKeyFingerprint(input.privateKeyPem, input.passphrase);
  } catch {
    throw new VerificationError(
      "The private key could not be parsed. Paste the full PEM (an unencrypted PKCS#8 " +
        "-----BEGIN PRIVATE KEY----- block, or an encrypted one with its passphrase).",
    );
  }

  const qualifiedUser = `${account}.${user}`;
  const iat = input.nowSeconds ?? Math.floor(Date.now() / 1000);

  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iss: `${qualifiedUser}.${fingerprint}`,
    sub: qualifiedUser,
    iat,
    exp: iat + JWT_TTL_SECONDS,
  };

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(
    JSON.stringify(payload),
  )}`;

  const signature = createSign("RSA-SHA256").update(signingInput).sign(privateKey);
  return `${signingInput}.${base64url(signature)}`;
}

export interface SnowflakeVerifyResult {
  accountName?: string;
  raw: unknown;
}

/**
 * Reads the first scalar out of a SQL API result set. `SELECT CURRENT_ACCOUNT()`
 * comes back as `{ data: [["MYACCOUNT"]] }`.
 */
function firstCell(body: unknown): string | undefined {
  if (!body || typeof body !== "object") return undefined;
  const data = (body as { data?: unknown }).data;
  if (Array.isArray(data) && Array.isArray(data[0])) {
    const cell = data[0][0];
    if (typeof cell === "string" || typeof cell === "number") return String(cell);
  }
  return undefined;
}

/**
 * Mints a JWT and submits the connector's verify statement to the SQL API.
 * A 200 proves the account trusts the key pair and the user can run SQL.
 */
export async function verifySnowflake(
  auth: KeyPairJwtAuth,
  values: Record<string, string>,
  opts: { timeoutMs?: number } = {},
): Promise<SnowflakeVerifyResult> {
  const accountHost = normalizeAccountHost(values.account ?? "");
  if (!accountHost) {
    throw new VerificationError("Account identifier is required.");
  }

  const jwt = buildSnowflakeJwt({
    account: values.account,
    username: values.username,
    privateKeyPem: values.private_key,
    passphrase: values.passphrase?.trim() || undefined,
  });

  const url = `https://${accountHost}.snowflakecomputing.com/api/v2/statements`;

  // Optional session context. Sent only when supplied so we don't force a
  // warehouse the least-privilege role may not have.
  const requestBody: Record<string, unknown> = {
    statement: auth.verifyStatement,
    timeout: 60,
  };
  for (const key of ["warehouse", "database", "schema", "role"] as const) {
    const v = values[key]?.trim();
    if (v) requestBody[key] = v;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 15_000);

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        // Required so Snowflake validates the bearer token as a key-pair JWT
        // rather than an OAuth access token.
        "X-Snowflake-Authorization-Token-Type": "KEYPAIR_JWT",
        "User-Agent": "Transilience-Integration-Hub/1.0",
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
      redirect: "manual",
    });
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new VerificationError(
        "Snowflake did not respond within 15 seconds. Check the account identifier is correct " +
          "and reachable from this network.",
      );
    }
    throw new VerificationError(
      `Could not reach Snowflake: ${err instanceof Error ? err.message : "unknown error"}`,
    );
  } finally {
    clearTimeout(timer);
  }

  const text = await response.text();
  let parsed: unknown = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    /* leave as text */
  }

  // 200 = synchronous success. 202 = accepted-but-async (large/slow queries);
  // for a trivial SELECT it still proves the key pair is trusted.
  if (response.status !== 200 && response.status !== 202) {
    throw new VerificationError(explainSnowflakeError(response.status, parsed), response.status);
  }

  return { accountName: firstCell(parsed), raw: parsed };
}

/** Turns a SQL API error into guidance the user can act on. */
function explainSnowflakeError(status: number, body: unknown): string {
  const message =
    body && typeof body === "object" && typeof (body as { message?: unknown }).message === "string"
      ? ((body as { message: string }).message.trim() || undefined)
      : undefined;

  if (status === 401) {
    return (
      (message ? `${message} ` : "") +
      "(401) Snowflake rejected the JWT. Confirm the public key is assigned to this user " +
      "(ALTER USER … SET RSA_PUBLIC_KEY=…) and that the account identifier and username match."
    );
  }
  if (status === 403) {
    return (
      (message ? `${message} ` : "") +
      "(403) The key is trusted but the role lacks access. Grant the service role USAGE on the " +
      "warehouse/database or drop those fields."
    );
  }
  if (status === 404) {
    return "The SQL API endpoint was not found (404). Check the account identifier is correct.";
  }
  if (status === 429) {
    return "Snowflake is rate-limiting this account (429). Wait a moment and retry.";
  }
  if (message) return `${message} (${status} from Snowflake)`;
  if (status >= 500) {
    return `Snowflake returned a server error (${status}). This is usually transient — retry shortly.`;
  }
  return `Unexpected response from Snowflake (${status}).`;
}
