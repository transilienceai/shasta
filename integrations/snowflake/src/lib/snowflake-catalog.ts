/**
 * Snowflake connector definition.
 *
 * Extracted from integration-hub's full connector catalog — this service only
 * ever deals with Snowflake, so it carries just the one connector spec that the
 * connect wizard validates against and the sync driver reads its auth from.
 */

import type { Connector } from "./types";

export const SNOWFLAKE_CONNECTOR: Connector = {
  slug: "snowflake",
  name: "Snowflake",
  vendor: "Snowflake",
  category: "data",
  description:
    "Runs read-only queries over the SQL API to pull ACCOUNT_USAGE login history, query history and grants for access review and threat monitoring.",
  icon: "snowflake",
  docsUrl: "https://docs.snowflake.com/en/developer-guide/sql-api/index",
  maturity: "live",
  domains: ["identity", "logging", "monitoring"],
  syncIntervalMinutes: 60,
  auth: {
    kind: "keypair_jwt",
    // Proves the key pair is trusted and the user can run SQL; the result
    // doubles as the connection's display name.
    verifyStatement: "SELECT CURRENT_ACCOUNT() AS account, CURRENT_REGION() AS region",
    fields: [
      {
        name: "account",
        label: "Account identifier",
        type: "text",
        placeholder: "myorg-myaccount",
        required: true,
        help: "Your account identifier — e.g. orgname-accountname, or a legacy locator like xy12345.us-east-1. Not the full URL.",
      },
      {
        name: "username",
        label: "Service user",
        type: "text",
        placeholder: "TRANSILIENCE_SVC",
        required: true,
        help: "A dedicated user with a least-privilege read role — not a person's login.",
      },
      {
        name: "private_key",
        label: "Private key (PEM)",
        type: "textarea",
        required: true,
        help: "The RSA private key whose public half you assigned with ALTER USER … SET RSA_PUBLIC_KEY=…. Paste the full PKCS#8 -----BEGIN PRIVATE KEY----- block.",
      },
      {
        name: "passphrase",
        label: "Key passphrase",
        type: "password",
        required: false,
        help: "Only if the private key is encrypted (-----BEGIN ENCRYPTED PRIVATE KEY-----).",
      },
      {
        name: "role",
        label: "Role",
        type: "text",
        placeholder: "TRANSILIENCE_READ",
        required: false,
        help: "Optional. The least-privilege role to run as.",
      },
      {
        name: "warehouse",
        label: "Warehouse",
        type: "text",
        placeholder: "TRANSILIENCE_WH",
        required: false,
        help: "Optional. Needed only if the verify query must run a warehouse.",
      },
    ],
  },
};

export function getSnowflakeConnector(): Connector {
  return SNOWFLAKE_CONNECTOR;
}
