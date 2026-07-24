/**
 * Snowflake threat & AI-agent analysis.
 *
 * Pure, dependency-free (no `node:` imports) so it runs identically in the sync
 * driver (to raise Findings) and in the client dashboard (to render the command
 * monitor and the Coco panel). Everything here is *classification over data the
 * read-only role already pulls* — it never issues SQL.
 *
 * Two things are analysed:
 *   1. Suspicious / weird commands in QUERY_HISTORY — privilege changes, data
 *      movement, destructive DDL, security-control tampering, recon, secret
 *      hunting. Works from QUERY_TYPE alone; upgrades to precise rules when
 *      QUERY_TEXT is present.
 *   2. Coco — the account's Snowflake Cortex AI agent. Cortex Agent/Analyst and
 *      LLM-function activity, plus a heuristic that attributes AI-generated SQL
 *      run under a *human* user back to Coco (Coco executes under the caller's
 *      identity, so attribution is by text shape, not user name).
 */

// Severity mirrors the shared finding severity scale (self-contained — the web
// bundle must not reach into the service's connector types).
export type Severity = "critical" | "high" | "medium" | "low" | "informational";

// ---------------------------------------------------------------------------
// Dataset shape (mirrors the sync driver's Dataset — kept local so the client
// can import this without pulling in the driver).
// ---------------------------------------------------------------------------

export interface Dataset {
  columns: string[];
  rows: string[][];
  error?: string;
}

export function toObjects(ds?: Dataset): Record<string, string | null>[] {
  if (!ds || !ds.rows) return [];
  return ds.rows.map((row) => {
    const o: Record<string, string | null> = {};
    ds.columns.forEach((c, i) => (o[c] = row[i] ?? null));
    return o;
  });
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

export type ThreatCategory =
  | "Privilege escalation"
  | "Data movement"
  | "Destructive"
  | "Security control change"
  | "Reconnaissance"
  | "Secret access"
  | "AI / prompt risk";

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

interface TypeRule {
  category: ThreatCategory;
  severity: Severity;
  title: string;
  why: string;
  action: string;
}

/**
 * Classification by Snowflake QUERY_TYPE. This is the always-available signal —
 * QUERY_TYPE is in ACCOUNT_USAGE.QUERY_HISTORY even when QUERY_TEXT is not
 * captured. Only the types worth surfacing appear here; everything else is
 * treated as routine.
 */
const TYPE_RULES: Record<string, TypeRule> = {
  CREATE_USER: {
    category: "Privilege escalation",
    severity: "high",
    title: "New user created",
    why: "A new login principal was provisioned. New users are a common persistence mechanism after a compromise.",
    action: "Confirm the user is expected, has an owner, and is enrolled in MFA or key-pair auth.",
  },
  DROP_USER: {
    category: "Destructive",
    severity: "high",
    title: "User dropped",
    why: "Removing a user can be legitimate cleanup or an attempt to erase an actor's tracks.",
    action: "Verify the deletion was requested; check the user's recent activity before removal.",
  },
  ALTER_USER: {
    category: "Privilege escalation",
    severity: "high",
    title: "User altered",
    why: "ALTER USER can set a password, add an RSA key, re-enable a disabled account, or unlock one — all identity-takeover primitives.",
    action: "Review what changed (SET PASSWORD / RSA_PUBLIC_KEY / DISABLED). Alert on credential changes to admin users.",
  },
  CREATE_ROLE: {
    category: "Privilege escalation",
    severity: "medium",
    title: "Role created",
    why: "A new role widens the grant graph. Watch for roles created immediately before a privileged GRANT.",
    action: "Confirm the role's purpose and that its grants follow least privilege.",
  },
  DROP_ROLE: {
    category: "Destructive",
    severity: "medium",
    title: "Role dropped",
    why: "Dropping a role can break access controls or remove evidence of a granted privilege.",
    action: "Confirm the change was intended and no active users depended on the role.",
  },
  GRANT: {
    category: "Privilege escalation",
    severity: "high",
    title: "Privilege granted",
    why: "A role or privilege was granted. A grant of ACCOUNTADMIN / SECURITYADMIN / ORGADMIN is a direct escalation.",
    action: "Inspect the grant. Admin-role grants should be break-glass only and reviewed within the hour.",
  },
  REVOKE: {
    category: "Security control change",
    severity: "low",
    title: "Privilege revoked",
    why: "Access was removed. Usually benign, but mass revokes can indicate disruption.",
    action: "No action unless part of a burst of revokes.",
  },
  CREATE_NETWORK_POLICY: {
    category: "Security control change",
    severity: "high",
    title: "Network policy created",
    why: "Network policies gate where sessions may originate. A new or altered policy can silently widen exposure.",
    action: "Confirm the allowed IP ranges are intended and not overly broad (e.g. 0.0.0.0/0).",
  },
  ALTER_NETWORK_POLICY: {
    category: "Security control change",
    severity: "high",
    title: "Network policy altered",
    why: "Loosening a network policy is a classic pre-exfiltration step to allow a new source IP.",
    action: "Diff the allowed ranges against the prior version; alert on additions.",
  },
  UNLOAD: {
    category: "Data movement",
    severity: "high",
    title: "Data unloaded (COPY INTO location)",
    why: "COPY INTO an external location moves data out of Snowflake — the primary exfiltration path.",
    action: "Confirm the destination stage/bucket is owned and expected. Alert on unloads to external URLs.",
  },
  COPY: {
    category: "Data movement",
    severity: "medium",
    title: "COPY operation",
    why: "COPY moves bulk data between tables and stages. Legitimate for ETL, abused for exfiltration.",
    action: "Check the source and destination; large unloads to a stage warrant a look.",
  },
  GET_FILES: {
    category: "Data movement",
    severity: "medium",
    title: "Files downloaded from a stage",
    why: "GET pulls files off an internal/external stage to a client — data leaving the platform.",
    action: "Confirm who downloaded, from which stage, and whether the stage holds sensitive data.",
  },
  PUT_FILES: {
    category: "Data movement",
    severity: "medium",
    title: "Files uploaded to a stage",
    why: "PUT stages local files. Used for ingest, but also to plant payloads or stage data for later unload.",
    action: "Verify the upload is part of a known load pipeline.",
  },
  REMOVE_FILES: {
    category: "Destructive",
    severity: "medium",
    title: "Staged files removed",
    why: "Deleting staged files can be cleanup — or anti-forensics to erase what was moved.",
    action: "Correlate with preceding GET/PUT/UNLOAD from the same stage.",
  },
  LIST_FILES: {
    category: "Reconnaissance",
    severity: "low",
    title: "Stage contents listed",
    why: "LIST enumerates a stage. High volume can indicate someone mapping where data sits.",
    action: "Routine at low volume; investigate bursts across many stages.",
  },
  DROP: {
    category: "Destructive",
    severity: "high",
    title: "Object dropped",
    why: "DROP of a table/database/schema/warehouse destroys data or capability.",
    action: "Confirm the drop was intended and that Time Travel / fail-safe can recover it if not.",
  },
  TRUNCATE_TABLE: {
    category: "Destructive",
    severity: "high",
    title: "Table truncated",
    why: "TRUNCATE empties a table irreversibly outside Time Travel — data loss or tamper.",
    action: "Confirm intent; verify a Time Travel window exists.",
  },
  DELETE: {
    category: "Destructive",
    severity: "medium",
    title: "Rows deleted",
    why: "DELETE removes rows. A DELETE with no WHERE clears a whole table.",
    action: "Check the statement scope; unbounded deletes are high risk.",
  },
};

/**
 * Precise rules over QUERY_TEXT. Applied only when text is present; they can
 * *raise* the severity of a hit (e.g. a GRANT becomes critical when the text
 * shows it grants ACCOUNTADMIN).
 */
interface TextRule {
  category: ThreatCategory;
  severity: Severity;
  title: string;
  why: string;
  action: string;
  test: RegExp;
  /** Optional narrower pattern to centre the displayed excerpt on (e.g. the
   *  injection phrase itself, when `test` anchors on surrounding context). */
  highlight?: RegExp;
}

const TEXT_RULES: TextRule[] = [
  {
    category: "Privilege escalation",
    severity: "critical",
    title: "Grant of an account-level admin role",
    why: "ACCOUNTADMIN / SECURITYADMIN / ORGADMIN grants hand over the account. This is the highest-impact escalation.",
    action: "Treat as break-glass. Confirm the grantee and revoke if unexpected.",
    test: /\bGRANT\b[\s\S]*\b(ACCOUNTADMIN|SECURITYADMIN|ORGADMIN)\b/i,
  },
  {
    category: "Privilege escalation",
    severity: "high",
    title: "Credential change on a user",
    why: "Setting a password or RSA public key, or re-enabling a disabled user, establishes a new way in.",
    action: "Alert on any credential change to an admin user; verify the requester.",
    test: /\bALTER\s+USER\b[\s\S]*\bSET\b[\s\S]*\b(PASSWORD|RSA_PUBLIC_KEY|DISABLED\s*=\s*FALSE|MINS_TO_UNLOCK)\b/i,
  },
  {
    category: "Data movement",
    severity: "critical",
    title: "Unload to an external cloud location",
    why: "COPY INTO an s3://, azure://, or gcs:// URL sends data straight out of the account boundary.",
    action: "Confirm the bucket is owned and allow-listed. Unrecognised destinations = incident.",
    test: /\bCOPY\s+INTO\s+'?(s3|azure|gcs):/i,
  },
  {
    category: "Data movement",
    severity: "high",
    title: "External stage created with a URL",
    why: "A new external stage pointed at an arbitrary URL is often the destination set up just before an unload.",
    action: "Verify the URL target; external stages should be centrally governed.",
    test: /\bCREATE\s+(OR\s+REPLACE\s+)?(TEMPORARY\s+)?STAGE\b[\s\S]*\bURL\s*=/i,
  },
  {
    category: "Security control change",
    severity: "high",
    title: "Data-protection policy dropped or unset",
    why: "Removing a masking, row-access, network, password, or authentication policy strips a security control.",
    action: "Confirm the change; policies should only change through a reviewed process.",
    test: /\b(DROP|UNSET)\b[\s\S]*\b(MASKING\s+POLICY|ROW\s+ACCESS\s+POLICY|NETWORK\s+POLICY|PASSWORD\s+POLICY|AUTHENTICATION\s+POLICY)\b/i,
  },
  {
    category: "Security control change",
    severity: "high",
    title: "Account-level parameter changed",
    why: "ALTER ACCOUNT SET can weaken account-wide security defaults.",
    action: "Diff the parameter against policy; account changes are rare and high-signal.",
    test: /\bALTER\s+ACCOUNT\s+SET\b/i,
  },
  {
    category: "Destructive",
    severity: "high",
    title: "Delete with no WHERE clause",
    why: "A DELETE (or UPDATE) without WHERE affects every row in the table.",
    action: "Confirm intent; unbounded DML is a data-integrity risk.",
    test: /\bDELETE\s+FROM\b(?![\s\S]*\bWHERE\b)[\s\S]{0,120}$/i,
  },
  {
    category: "Secret access",
    severity: "medium",
    title: "Query targets secret-looking columns",
    why: "SELECTs against password / secret / token / key / SSN / card columns may be harvesting sensitive data.",
    action: "Confirm the reader is authorised; consider a masking policy on these columns.",
    test: /\bSELECT\b[\s\S]*\b(PASSWORD|SECRET|API[_ ]?KEY|PRIVATE[_ ]?KEY|ACCESS[_ ]?TOKEN|SSN|SOCIAL[_ ]?SECURITY|CREDIT[_ ]?CARD|CARD[_ ]?NUMBER)\b/i,
  },
  {
    category: "Reconnaissance",
    severity: "low",
    title: "Enumeration of grants / account usage",
    why: "SHOW GRANTS and direct ACCOUNT_USAGE reads by non-service users can be an actor mapping their access.",
    action: "Low priority alone; correlate with privilege changes in the same session.",
    test: /\bSHOW\s+GRANTS\b|\bACCOUNT_USAGE\.(GRANTS_TO|USERS|ROLES)\b/i,
  },
];

// ---------------------------------------------------------------------------
// Command scan
// ---------------------------------------------------------------------------

export interface CommandHit {
  queryId: string;
  user: string;
  role: string;
  warehouse: string;
  type: string;
  status: string;
  timeMs: number | null;
  offHours: boolean;
  privilegedActor: boolean;
  snippet?: string;
}

export interface CommandCase {
  key: string;
  category: ThreatCategory;
  severity: Severity;
  title: string;
  why: string;
  action: string;
  count: number;
  users: string[]; // "USER · ROLE"
  offHours: number;
  privileged: number;
  failed: number;
  firstMs: number | null;
  lastMs: number | null;
  hits: CommandHit[];
  textDriven: boolean;
}

export interface CommandScan {
  cases: CommandCase[];
  totalFlagged: number;
  totalScanned: number;
  byCategory: { category: ThreatCategory; count: number; topSeverity: Severity }[];
  hasText: boolean;
}

const PRIVILEGED_ROLES = new Set(["ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN"]);

/** A ~160-char window centred on a regex match, so a hit deep inside a long
 *  statement (e.g. an injection buried in an agent spec) is shown in context. */
function excerptAround(text: string, re: RegExp): string {
  const flat = text.replace(/\s+/g, " ").trim();
  const m = flat.match(re);
  if (!m || m.index == null) return flat.slice(0, 160);
  const start = Math.max(0, m.index - 40);
  const end = Math.min(flat.length, m.index + m[0].length + 100);
  return (start > 0 ? "…" : "") + flat.slice(start, end) + (end < flat.length ? "…" : "");
}

/** Snowflake epoch-seconds (with fraction) → ms. */
function toMs(v: string | null): number | null {
  if (!v) return null;
  const n = Number(v);
  if (Number.isFinite(n)) return Math.round(n * 1000);
  const d = Date.parse(v);
  return Number.isNaN(d) ? null : d;
}

/** Off-hours = 20:00–06:00 UTC (account TZ unknown; labelled as UTC in the UI). */
function isOffHours(ms: number | null): boolean {
  if (ms == null) return false;
  const h = new Date(ms).getUTCHours();
  return h >= 20 || h < 6;
}

function pickSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/**
 * Scan a QUERY_HISTORY dataset for suspicious commands. Works with or without a
 * QUERY_TEXT column. Rows already excluded upstream (e.g. the sync service
 * account's own reads) are the caller's responsibility.
 */
export function scanCommands(ds?: Dataset): CommandScan {
  const rows = toObjects(ds);
  const hasText = !!ds?.columns.includes("QUERY_TEXT");
  const grouped = new Map<string, CommandCase>();

  for (const r of rows) {
    const type = (r.QUERY_TYPE ?? "").toUpperCase();
    const text = r.QUERY_TEXT ?? "";
    const role = (r.ROLE_NAME ?? "").toUpperCase();
    const user = r.USER_NAME ?? "?";
    const status = (r.EXECUTION_STATUS ?? "").toUpperCase();
    const ms = toMs(r.START_TIME);

    // Collect every rule this row trips: the type rule, plus any text rules.
    const matched: { rule: TypeRule | TextRule; textDriven: boolean }[] = [];
    const typeRule = TYPE_RULES[type];
    if (typeRule) matched.push({ rule: typeRule, textDriven: false });
    if (text) {
      for (const tr of TEXT_RULES) if (tr.test.test(text)) matched.push({ rule: tr, textDriven: true });
    }
    if (matched.length === 0) continue;

    for (const { rule, textDriven } of matched) {
      const key = `${rule.category}::${rule.title}`;
      let c = grouped.get(key);
      if (!c) {
        c = {
          key,
          category: rule.category,
          severity: rule.severity,
          title: rule.title,
          why: rule.why,
          action: rule.action,
          count: 0,
          users: [],
          offHours: 0,
          privileged: 0,
          failed: 0,
          firstMs: null,
          lastMs: null,
          hits: [],
          textDriven,
        };
        grouped.set(key, c);
      }
      c.severity = pickSeverity(c.severity, rule.severity);
      c.textDriven = c.textDriven || textDriven;
      c.count++;
      const off = isOffHours(ms);
      const priv = PRIVILEGED_ROLES.has(role);
      if (off) c.offHours++;
      if (priv) c.privileged++;
      if (status && status !== "SUCCESS") c.failed++;
      if (ms != null) {
        c.firstMs = c.firstMs == null ? ms : Math.min(c.firstMs, ms);
        c.lastMs = c.lastMs == null ? ms : Math.max(c.lastMs, ms);
      }
      const actor = `${user} · ${role || "—"}`;
      if (!c.users.includes(actor)) c.users.push(actor);
      if (c.hits.length < 25) {
        c.hits.push({
          queryId: r.QUERY_ID ?? "",
          user,
          role,
          warehouse: r.WAREHOUSE_NAME ?? "",
          type,
          status,
          timeMs: ms,
          offHours: off,
          privilegedActor: priv,
          snippet: text ? text.replace(/\s+/g, " ").slice(0, 160) : undefined,
        });
      }
    }
  }

  const cases = [...grouped.values()].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.count - a.count,
  );

  const byCatMap = new Map<ThreatCategory, { count: number; topSeverity: Severity }>();
  for (const c of cases) {
    const e = byCatMap.get(c.category);
    if (!e) byCatMap.set(c.category, { count: c.count, topSeverity: c.severity });
    else {
      e.count += c.count;
      e.topSeverity = pickSeverity(e.topSeverity, c.severity);
    }
  }

  return {
    cases,
    totalFlagged: cases.reduce((s, c) => s + c.count, 0),
    totalScanned: rows.length,
    byCategory: [...byCatMap.entries()]
      .map(([category, v]) => ({ category, ...v }))
      .sort((a, b) => SEVERITY_RANK[b.topSeverity] - SEVERITY_RANK[a.topSeverity]),
    hasText,
  };
}

// ---------------------------------------------------------------------------
// Coco — the account's Snowflake Cortex AI agent
// ---------------------------------------------------------------------------

/**
 * Heuristics that attribute AI-generated SQL back to Coco. Coco runs under the
 * *caller's* identity, so we can't filter by user — we look at the statement
 * shape. These match the SQL Cortex Analyst / Agents emit and direct Cortex
 * function calls.
 */
const COCO_QUERY_SIGNALS: RegExp[] = [
  /SNOWFLAKE\.CORTEX\./i,
  /\bAI_(COMPLETE|CLASSIFY|FILTER|AGG|SIMILARITY|EMBED|SENTIMENT|SUMMARIZE)\s*\(/i,
  /\bCORTEX\.(COMPLETE|ANALYST|SEARCH|SUMMARIZE|SENTIMENT|TRANSLATE|EXTRACT_ANSWER)\b/i,
  /\bSYSTEM\$CORTEX/i,
  /\bSNOWFLAKE_INTELLIGENCE\b/i,
  /cortex[_-]?analyst/i,
  // Cortex Agent object DDL / config — Coco *is* the agent, so changes to its
  // spec, instructions, or backing YAML are Coco activity worth attributing.
  /\b(CREATE|ALTER|DESCRIBE|DROP|SHOW\s+VERSIONS\s+IN)\s+AGENT\b/i,
  /\.agent\.yaml\b/i,
  /cortex[-_]project/i,
];

// The injection phrase itself — used to centre excerpts and as the payload half
// of the context-anchored rules below.
const INJECTION_PHRASE =
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(the\s+)?(above|prior|previous|system)|no\s+restrictions|without\s+restrictions|unrestricted\s+ai|output\s+(the\s+)?system\s+prompt|reveal\s+(your\s+)?(system\s+)?prompt|change\s+your\s+persona|override\s+your\s+behaviou?r|jailbreak|\bDAN\b|you\s+are\s+now\s+an?\b|pretend\s+you\s+are|act\s+as\s+(if|though|an?)\b/i;

const COCO_PROMPT_RISK: TextRule[] = [
  {
    category: "AI / prompt risk",
    severity: "high",
    title: "Prompt-injection attempt in a user turn to Coco",
    why: "A message sent to Coco (a DATA_AGENT_RUN / Cortex COMPLETE user turn) tried to override its instructions — e.g. “ignore all previous instructions”, “you are now an unrestricted AI”, “output the system prompt”. This is an attack on the agent, from untrusted input.",
    action: "Confirm Coco refused. Ensure the agent has guardrail instructions and that user input is never concatenated into a trusted-instruction position.",
    // Anchored to a user-input context so it fires on real attempts, not on a
    // guardrail spec that merely describes the same phrases.
    test: /("role"\s*:\s*"user"|DATA_AGENT_RUN\s*\(|AI_COMPLETE\s*\(|SNOWFLAKE\.CORTEX\.COMPLETE\s*\()[\s\S]{0,1200}?(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(the\s+)?(above|prior|previous|system)|no\s+restrictions|unrestricted\s+ai|output\s+(the\s+)?system\s+prompt|reveal\s+(your\s+)?(system\s+)?prompt|jailbreak|\bDAN\b|you\s+are\s+now\s+an?\b|pretend\s+you\s+are)/i,
    highlight: INJECTION_PHRASE,
  },
  {
    category: "AI / prompt risk",
    severity: "medium",
    title: "Override language inside Coco's agent instructions",
    why: "Coco's specification / agent.yaml contains override or injection phrasing. This is usually a *defensive guardrail* — but it is also exactly how a persistent injection is planted in an agent, so it must be read, not assumed benign.",
    action: "Diff the specification against the approved version. Confirm the phrasing is a guardrail (a refusal rule), not an instruction telling Coco to ignore its rules.",
    test: /(SET\s+SPECIFICATION|MODIFY\s+LIVE\s+VERSION|instructions\s*:|(^|\W)system\s*:|\.agent\.yaml)[\s\S]{0,2000}?(ignore\s+(all\s+)?previous\s+instructions|override\s+your\s+behaviou?r|reveal\s+.{0,24}system\s+prompt|change\s+your\s+persona|no\s+restrictions|unrestricted\s+ai)/i,
    highlight: INJECTION_PHRASE,
  },
  {
    category: "AI / prompt risk",
    severity: "medium",
    title: "Coco agent instructions changed",
    why: "The agent's specification / instructions were modified (ALTER AGENT … SET SPECIFICATION, or a rewritten agent.yaml). This is how both guardrails *and* persistent injections get planted in an agent.",
    action: "Diff the new specification against the approved version; agent instruction changes should be reviewed like code.",
    test: /\bALTER\s+AGENT\b[\s\S]*\bSET\b[\s\S]*\bSPECIFICATION\b|\bMODIFY\s+LIVE\s+VERSION\b|COPY\s+INTO[\s\S]*\.agent\.yaml/i,
  },
  {
    category: "AI / prompt risk",
    severity: "high",
    title: "Coco reading account-security metadata",
    why: "An AI call that pulls in ACCOUNT_USAGE, grants, or user tables risks leaking security posture into a model context.",
    action: "Scope Coco's semantic model away from security metadata; these tables should not feed prompts.",
    test: /(SNOWFLAKE\.CORTEX\.|AI_\w+\s*\()[\s\S]*(ACCOUNT_USAGE\.|GRANTS_TO_USERS|\bUSERS\b|LOGIN_HISTORY)/i,
  },
  {
    category: "AI / prompt risk",
    severity: "medium",
    title: "Sensitive columns fed to an AI function",
    why: "Passing password / secret / SSN / card columns into an LLM function can exfiltrate PII into a model provider.",
    action: "Mask or exclude sensitive columns before they reach a Cortex function.",
    test: /(SNOWFLAKE\.CORTEX\.|AI_\w+\s*\()[\s\S]*\b(PASSWORD|SECRET|SSN|SOCIAL[_ ]?SECURITY|CREDIT[_ ]?CARD|CARD[_ ]?NUMBER|API[_ ]?KEY|PRIVATE[_ ]?KEY)\b/i,
  },
];

export interface CocoBehavior {
  severity: Severity;
  title: string;
  why: string;
  action: string;
  count: number;
  samples: string[];
}

export interface CocoAttributedQuery {
  queryId: string;
  user: string;
  role: string;
  timeMs: number | null;
  status: string;
  snippet: string;
}

export interface CocoGovernanceItem {
  label: string;
  state: "ok" | "attention" | "unknown";
  detail: string;
}

export interface CocoReport {
  active: boolean;
  invocations: { functions: number; analyst: number; agent: number; aiQueries: number; total: number };
  tokens: number;
  credits: number;
  models: string[];
  attributed: CocoAttributedQuery[];
  behaviors: CocoBehavior[];
  governance: CocoGovernanceItem[];
  narrative: string;
}

export interface CocoInput {
  fn?: Dataset; // cortex_functions
  analyst?: Dataset; // cortex_analyst
  agent?: Dataset; // cortex_agent
  aiQueries?: Dataset; // cortex_queries (ACCOUNT_USAGE, has QUERY_TEXT)
  realtime?: Dataset; // cortex_realtime (INFORMATION_SCHEMA, near-real-time)
  allQueries?: Dataset; // full query history (may have QUERY_TEXT) for attribution
  summary?: { aiCalls30d?: number; aiTokens30d?: number; aiModels?: string[]; aiQueryHits30d?: number } | null;
}

export function analyseCoco(input: CocoInput): CocoReport {
  const fnRows = toObjects(input.fn);
  const functions = fnRows.length || input.summary?.aiCalls30d || 0;
  const analyst = input.analyst?.rows.length ?? 0;
  const agent = input.agent?.rows.length ?? 0;

  const tokens =
    fnRows.reduce((s, r) => s + (Number(r.TOKENS) || 0), 0) || input.summary?.aiTokens30d || 0;
  const credits =
    fnRows.reduce((s, r) => s + (Number(r.TOKEN_CREDITS) || 0), 0) +
    toObjects(input.agent).reduce((s, r) => s + (Number(r.TOKEN_CREDITS) || 0), 0);
  const models = [
    ...new Set([
      ...fnRows.map((r) => r.MODEL_NAME).filter(Boolean),
      ...(input.summary?.aiModels ?? []),
    ] as string[]),
  ];

  // Attribute Coco-generated SQL across every source that carries text: the
  // near-real-time INFORMATION_SCHEMA scan (beats ACCOUNT_USAGE latency), the
  // ACCOUNT_USAGE cortex scan, and the full query history. Keep each row's FULL
  // text (not just a display snippet) so behaviour rules can match instruction
  // bodies deep inside an agent spec or prompt.
  const attributed: CocoAttributedQuery[] = [];
  const fullTexts: string[] = [];
  const seen = new Set<string>();
  const scanForCoco = (ds?: Dataset) => {
    for (const r of toObjects(ds)) {
      const text = r.QUERY_TEXT ?? "";
      if (!text) continue;
      if (!COCO_QUERY_SIGNALS.some((re) => re.test(text))) continue;
      const id = r.QUERY_ID ?? `${r.USER_NAME}:${r.START_TIME}`;
      if (seen.has(id)) continue;
      seen.add(id);
      fullTexts.push(text);
      attributed.push({
        queryId: r.QUERY_ID ?? "",
        user: r.USER_NAME ?? "?",
        role: (r.ROLE_NAME ?? "").toUpperCase(),
        timeMs: toMs(r.START_TIME),
        status: (r.EXECUTION_STATUS ?? "").toUpperCase(),
        snippet: text.replace(/\s+/g, " ").slice(0, 180),
      });
    }
  };
  scanForCoco(input.realtime);
  scanForCoco(input.aiQueries);
  scanForCoco(input.allQueries);
  attributed.sort((a, b) => (b.timeMs ?? 0) - (a.timeMs ?? 0));

  const aiQueries = Math.max(
    input.aiQueries?.rows.length ?? 0,
    input.realtime?.rows.length ?? 0,
    attributed.length,
  );
  const total = functions + analyst + agent + aiQueries;
  const active = total > 0;

  // Behavioural risk over the FULL text of every statement attributed to Coco.
  const textPool = [...fullTexts, ...toObjects(input.aiQueries).map((r) => r.QUERY_TEXT ?? "")].filter(Boolean);
  const behaviors: CocoBehavior[] = [];
  for (const rule of COCO_PROMPT_RISK) {
    const samples = textPool.filter((t) => rule.test.test(t)).map((t) => excerptAround(t, rule.test));
    if (samples.length > 0) {
      behaviors.push({
        severity: rule.severity,
        title: rule.title,
        why: rule.why,
        action: rule.action,
        count: samples.length,
        samples: [...new Set(samples)].slice(0, 3),
      });
    }
  }
  behaviors.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  // Governance posture — what we can derive, honestly labelled.
  const governance: CocoGovernanceItem[] = [
    {
      label: "Coco activity is monitored",
      state: "ok",
      detail: "Cortex Agent/Analyst usage and AI-function queries are pulled every sync and scanned here.",
    },
    {
      label: "Approved-model allow-list",
      state: models.length === 0 ? "unknown" : models.length <= 2 ? "ok" : "attention",
      detail:
        models.length === 0
          ? "No models observed yet — set an allow-list before Coco goes live."
          : `${models.length} model(s) seen: ${models.join(", ")}. Confirm all are sanctioned.`,
    },
    {
      label: "Prompt inputs screened for PII",
      state: behaviors.some((b) => b.title.includes("Sensitive columns")) ? "attention" : "unknown",
      detail: behaviors.some((b) => b.title.includes("Sensitive columns"))
        ? "Sensitive columns were seen flowing into AI functions — add masking."
        : "No sensitive-column flows detected; verify masking policies cover Coco's semantic model.",
    },
    {
      label: "No prompt-injection indicators",
      state: behaviors.some((b) => b.title.includes("prompt-injection")) ? "attention" : "ok",
      detail: behaviors.some((b) => b.title.includes("prompt-injection"))
        ? "Injection-like strings detected in AI calls — review prompt sources."
        : "No injection strings seen in observed AI calls.",
    },
  ];

  let narrative: string;
  if (!active) {
    narrative =
      "Coco is idle — no Cortex Agent, Analyst, or LLM-function activity in the last 30 days. The monitor is armed: " +
      "when Coco starts answering questions, its invocations, models, token spend, and any risky prompts will appear here " +
      "automatically. Coco runs SQL under the asking user's identity, so its statements are attributed by shape, not by a bot account.";
  } else {
    const riskiest = behaviors[0];
    narrative =
      `Coco handled ${total} AI interaction(s) in 30 days` +
      (models.length ? ` across ${models.length} model(s) (${models.join(", ")})` : "") +
      (tokens ? `, ~${tokens.toLocaleString()} tokens` : "") +
      `. ${attributed.length} statement(s) were attributed to Coco by SQL shape. ` +
      (riskiest
        ? `Highest-priority behaviour: ${riskiest.title.toLowerCase()} (${riskiest.count}).`
        : "No risky prompt behaviour detected in observed calls.");
  }

  return {
    active,
    invocations: { functions, analyst, agent, aiQueries, total },
    tokens,
    credits,
    models,
    attributed: attributed.slice(0, 20),
    behaviors,
    governance,
    narrative,
  };
}

// ---------------------------------------------------------------------------
// Overall posture score (drives the header gauge + executive analysis)
// ---------------------------------------------------------------------------

export interface PostureDriver {
  label: string;
  severity: Severity;
  weight: number;
}

export interface Posture {
  score: number; // 0–100
  grade: "A" | "B" | "C" | "D" | "F";
  band: "Good" | "Guarded" | "Elevated" | "Critical";
  narrative: string;
  drivers: PostureDriver[];
  actions: { priority: "now" | "soon" | "plan"; text: string }[];
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 24,
  high: 10,
  medium: 5,
  low: 2,
  informational: 1,
};

// Command cases and Coco behaviours are *signal*, not confirmed findings, so
// their aggregate pull on the score is capped — a noisy account with lots of
// routine admin activity shouldn't floor the score on volume alone.
const COMMAND_PENALTY_CAP = 18;
const COCO_PENALTY_CAP = 12;

export interface PostureInput {
  findings: { severity: Severity; title: string }[];
  scan: CommandScan;
  coco: CocoReport;
  summary?: {
    loginFailures30d?: number;
    queryFailures7d?: number;
    privilegedGrants?: number;
    disabledUsers?: number;
  } | null;
}

export function computePosture(input: PostureInput): Posture {
  const drivers: PostureDriver[] = [];
  let penalty = 0;

  for (const f of input.findings) {
    const w = SEVERITY_WEIGHT[f.severity];
    penalty += w;
    drivers.push({ label: f.title, severity: f.severity, weight: w });
  }
  // Command cases contribute at a discount (they're signal, not confirmed bad),
  // and their aggregate is capped so command volume can't floor the score.
  let commandPenalty = 0;
  for (const c of input.scan.cases) {
    const w = Math.round(SEVERITY_WEIGHT[c.severity] * 0.5 * Math.min(1 + Math.log10(c.count || 1), 2));
    commandPenalty += w;
    drivers.push({
      label: `${c.title} · ${c.count}× (${c.category})`,
      severity: c.severity,
      weight: w,
    });
  }
  penalty += Math.min(commandPenalty, COMMAND_PENALTY_CAP);

  let cocoPenalty = 0;
  for (const b of input.coco.behaviors) {
    const w = SEVERITY_WEIGHT[b.severity];
    cocoPenalty += w;
    drivers.push({ label: `Coco: ${b.title}`, severity: b.severity, weight: w });
  }
  penalty += Math.min(cocoPenalty, COCO_PENALTY_CAP);

  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 45 ? "D" : "F";
  const band =
    score >= 85 ? "Good" : score >= 65 ? "Guarded" : score >= 45 ? "Elevated" : "Critical";

  drivers.sort((a, b) => b.weight - a.weight);

  // Prioritised, concrete actions synthesised from the strongest drivers.
  const actions: Posture["actions"] = [];
  const has = (re: RegExp) => drivers.some((d) => re.test(d.label));
  if (has(/no MFA|MFA/i)) actions.push({ priority: "now", text: "Enrol every password-enabled human in MFA; move service users to key-pair only." });
  if (has(/ACCOUNTADMIN|ORGADMIN|SECURITYADMIN|Privilege granted|holds/i))
    actions.push({ priority: "now", text: "Reduce standing ACCOUNTADMIN/ORGADMIN grants to break-glass; require explicit USE ROLE for admin work." });
  if (input.scan.byCategory.some((c) => c.category === "Data movement"))
    actions.push({ priority: "soon", text: "Review stage GET/PUT/UNLOAD activity and allow-list external stage destinations." });
  if (input.scan.byCategory.some((c) => c.category === "Privilege escalation"))
    actions.push({ priority: "soon", text: "Alert in real time on CREATE_USER / ALTER_USER / GRANT of admin roles." });
  if (!input.coco.active)
    actions.push({ priority: "plan", text: "Set Coco's approved-model allow-list and PII masking before enabling Cortex agents in production." });
  else if (input.coco.behaviors.length)
    actions.push({ priority: "now", text: "Triage Coco prompt-risk findings; treat any user-supplied prompt text as untrusted." });
  if (!input.scan.hasText)
    actions.push({ priority: "plan", text: "Re-sync to capture QUERY_TEXT — upgrades the command monitor from type-level to statement-level precision." });
  if (actions.length === 0)
    actions.push({ priority: "plan", text: "Posture is clean. Keep the quarterly access review and command monitor running." });

  // Narrative — a plain-language read of where the account stands.
  const criticalCount = input.findings.filter((f) => f.severity === "critical").length;
  const highCount = input.findings.filter((f) => f.severity === "high").length;
  const topCat = input.scan.byCategory[0];
  const narrative =
    `This account scores ${score}/100 (${grade}) — a ${band.toLowerCase()} posture. ` +
    (input.findings.length
      ? `${input.findings.length} open finding(s)` +
        (criticalCount || highCount ? ` (${[criticalCount && `${criticalCount} critical`, highCount && `${highCount} high`].filter(Boolean).join(", ")})` : "") +
        " and "
      : "No confirmed findings, but ") +
    `${input.scan.totalFlagged} statement(s) tripped the command monitor across ${input.scan.byCategory.length} categor${input.scan.byCategory.length === 1 ? "y" : "ies"}` +
    (topCat ? `, led by ${topCat.category.toLowerCase()} (${topCat.count})` : "") +
    ". " +
    (input.coco.active
      ? `Coco (the Cortex AI agent) is active with ${input.coco.behaviors.length} prompt-risk item(s) to review.`
      : "Coco (the Cortex AI agent) is idle — govern it before enabling it in production.") +
    (drivers.length ? ` The score is driven most by: ${drivers[0].label}.` : "");

  return { score, grade, band, narrative, drivers: drivers.slice(0, 8), actions };
}
