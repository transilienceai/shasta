/**
 * Core connector contract.
 *
 * The `Finding` shape mirrors shasta's pydantic model in
 * src/shasta/evidence/models.py so findings produced here are wire-compatible
 * with the existing scanner and dashboard.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export type ComplianceStatus = "pass" | "fail" | "warning" | "not_applicable";

export type CheckDomain =
  | "iam"
  | "networking"
  | "encryption"
  | "logging"
  | "compute"
  | "storage"
  | "monitoring"
  | "ai_governance"
  | "threat"
  | "vulnerability"
  | "identity"
  | "ticketing";

/** Normalized finding. Every connector maps its vendor payload into this. */
export interface Finding {
  id: string;
  checkId: string;
  title: string;
  description: string;
  severity: Severity;
  status: ComplianceStatus;
  domain: CheckDomain;
  resourceType: string;
  resourceId: string;
  region?: string;
  accountId?: string;
  /** Slug of the connector that produced this finding. */
  source: string;
  remediation?: string;
  /** Entity keys used to join findings across sources (ARN, IP, principal). */
  entityKeys: string[];
  observedAt: string;
  details: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Auth strategies
// ---------------------------------------------------------------------------

/**
 * How a tenant establishes trust with us. Each variant drives a different
 * connect wizard in the UI and a different validation path on the server.
 */
export type AuthStrategy =
  | CloudFormationAuth
  | TerraformAuth
  | ArmTemplateAuth
  | OAuth2Auth
  | ApiTokenAuth
  | KeyPairJwtAuth
  | WebhookAuth;

export interface CloudFormationAuth {
  kind: "cloudformation";
  /** Public S3 URL of the template. */
  templateUrl: string;
  stackName: string;
  /** Region the launch URL opens in; the role itself is global. */
  defaultRegion: string;
  /** Our account, which the created role will trust. */
  trustedPrincipal: string;
}

export interface TerraformAuth {
  kind: "terraform";
  /** Rendered per-connection with the generated pool/provider IDs. */
  moduleSource: string;
  /** Extra vars the UI collects before rendering the module. */
  variables: FieldSpec[];
}

export interface ArmTemplateAuth {
  kind: "arm";
  templateUrl: string;
  /** Multi-tenant app the customer consents to. */
  appId: string;
}

export interface OAuth2Auth {
  kind: "oauth2";
  authorizeUrl: string;
  tokenUrl: string;
  scopes: string[];
  /** Set when the vendor's URLs are tenant-specific (Okta, Splunk, Jira). */
  requiresInstanceUrl?: boolean;
  /** PKCE is required by some vendors and harmless everywhere else. */
  usePkce?: boolean;
  clientIdEnv: string;
  clientSecretEnv: string;
}

export interface ApiTokenAuth {
  kind: "api_token";
  fields: FieldSpec[];
  /** Endpoint hit to prove the credentials work. */
  verify: VerifySpec;
}

export interface WebhookAuth {
  kind: "webhook";
  fields: FieldSpec[];
}

/**
 * Key-pair (JWT) auth — Snowflake's recommended machine-to-machine method.
 *
 * The app signs a short-lived RS256 JWT with the tenant's RSA private key and
 * presents it as a Bearer token. Unlike `api_token`, this can't be a purely
 * declarative HTTP call: the JWT has to be minted per-request from the key
 * (public-key fingerprint + qualified username claims), so a dedicated driver
 * builds the token and runs `verifyStatement` against the SQL API to prove it.
 */
export interface KeyPairJwtAuth {
  kind: "keypair_jwt";
  fields: FieldSpec[];
  /** SQL run once to prove the key works, e.g. "SELECT CURRENT_ACCOUNT()". */
  verifyStatement: string;
}

/** A single input in the connect wizard. */
export interface FieldSpec {
  name: string;
  label: string;
  type: "text" | "password" | "url" | "select" | "textarea";
  placeholder?: string;
  help?: string;
  required: boolean;
  options?: { value: string; label: string }[];
  /** Client- and server-side validated. */
  pattern?: string;
}

export interface VerifySpec {
  /** Supports {{field}} interpolation from collected credentials. */
  url: string;
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  /** Dot-path into the JSON response used as the display name of the account. */
  accountNamePath?: string;
  expectStatus?: number;
}

// ---------------------------------------------------------------------------
// Connector definition
// ---------------------------------------------------------------------------

export type ConnectorCategory =
  | "cloud"
  | "siem"
  | "edr"
  | "vulnerability"
  | "identity"
  | "ticketing"
  | "notifications"
  | "code"
  | "data";

export interface Connector {
  slug: string;
  name: string;
  vendor: string;
  category: ConnectorCategory;
  description: string;
  /** Inline SVG or an emoji fallback; keeps the catalog self-contained. */
  icon: string;
  docsUrl: string;
  auth: AuthStrategy;
  /** Marketing/roadmap state, shown as a badge in the catalog. */
  maturity: "live" | "beta" | "planned";
  /** Domains this connector contributes findings to. */
  domains: CheckDomain[];
  /** Pull cadence in minutes; null means push/webhook only. */
  syncIntervalMinutes: number | null;
}

// ---------------------------------------------------------------------------
// Connection (a tenant's instance of a connector)
// ---------------------------------------------------------------------------

export type ConnectionStatus =
  | "pending"
  | "awaiting_provision"
  | "connected"
  | "error"
  | "disabled";

export interface Connection {
  id: string;
  orgId: string;
  connectorSlug: string;
  status: ConnectionStatus;
  /** Vendor-side account identifier (AWS account id, Okta org, Splunk host). */
  externalAccountId?: string;
  displayName?: string;
  lastSyncAt?: string;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
  /** Non-secret connection settings. Secrets live in the vault, never here. */
  settings: Record<string, unknown>;
}
