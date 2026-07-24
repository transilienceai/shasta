/**
 * Credential vault.
 *
 * Secrets are encrypted with AES-256-GCM under a master key and stored
 * separately from connection metadata, so a dump of the connections table
 * never yields a usable credential.
 *
 * The master key comes from VAULT_MASTER_KEY (64 hex chars). In production
 * this should be backed by KMS/Secrets Manager rather than an env var — see
 * the Modal `customer_secrets` pattern shasta uses for multi-tenant AWS.
 */

import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

const ALGO = "aes-256-gcm";
const IV_BYTES = 12;
const TAG_BYTES = 16;

let cachedKey: Buffer | null = null;

function masterKey(): Buffer {
  if (cachedKey) return cachedKey;

  const raw = process.env.VAULT_MASTER_KEY;
  if (!raw) {
    throw new Error(
      "VAULT_MASTER_KEY is not set. Generate one with:\n" +
        "  node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
    );
  }
  if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error("VAULT_MASTER_KEY must be exactly 64 hex characters (32 bytes).");
  }

  cachedKey = Buffer.from(raw, "hex");
  return cachedKey;
}

/**
 * Encrypts a credential bundle.
 * Output layout: iv(12) || tag(16) || ciphertext, base64-encoded.
 */
export function seal(plaintext: Record<string, string>): string {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALGO, masterKey(), iv);

  const json = Buffer.from(JSON.stringify(plaintext), "utf8");
  const ciphertext = Buffer.concat([cipher.update(json), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([iv, tag, ciphertext]).toString("base64");
}

/** Reverses `seal`. Throws if the payload was tampered with. */
export function open(sealed: string): Record<string, string> {
  const buf = Buffer.from(sealed, "base64");
  if (buf.length < IV_BYTES + TAG_BYTES) {
    throw new Error("Sealed payload is truncated.");
  }

  const iv = buf.subarray(0, IV_BYTES);
  const tag = buf.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
  const ciphertext = buf.subarray(IV_BYTES + TAG_BYTES);

  const decipher = createDecipheriv(ALGO, masterKey(), iv);
  decipher.setAuthTag(tag);

  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

/**
 * Constant-time string comparison, for OAuth `state` and webhook signatures
 * where a timing leak would let an attacker forge a value byte by byte.
 */
export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/** Generates an AWS external ID — unguessable, per-connection, prevents the confused-deputy attack. */
export function generateExternalId(): string {
  return randomBytes(24).toString("base64url");
}

/** Masks a secret for display: keeps the last 4 chars. */
export function mask(secret: string): string {
  if (secret.length <= 4) return "•".repeat(8);
  return "•".repeat(Math.min(secret.length - 4, 20)) + secret.slice(-4);
}
