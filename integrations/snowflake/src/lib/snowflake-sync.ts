/**
 * Snowflake sync driver.
 *
 * Runs a fixed set of read-only queries over the SQL API and turns them into
 * (a) normalized Findings for the security posture view and (b) raw datasets
 * the dashboard renders (login activity, query activity, and Cortex AI usage).
 *
 * Every query is wrapped so one unavailable view (ACCOUNT_USAGE has per-view
 * latency, and a fresh account may not have populated them yet) degrades that
 * one panel instead of failing the whole sync.
 */

import { createHash } from "node:crypto";
import type { Finding, Severity, ComplianceStatus, CheckDomain } from "./types";
import { buildSnowflakeJwt, normalizeAccountHost } from "./snowflake";

export interface SnowflakeCreds {
  account: string;
  username: string;
  private_key: string;
  passphrase?: string;
  role?: string;
  warehouse?: string;
}

export interface Dataset {
  columns: string[];
  rows: string[][];
  /** Populated when the query itself failed (view unavailable, etc.). */
  error?: string;
}

/** Runs one SQL statement and returns a column/row dataset. */
async function runStatement(
  creds: SnowflakeCreds,
  statement: string,
  timeoutMs = 30_000,
): Promise<Dataset> {
  const host = normalizeAccountHost(creds.account);
  const jwt = buildSnowflakeJwt({
    account: creds.account,
    username: creds.username,
    privateKeyPem: creds.private_key,
    passphrase: creds.passphrase?.trim() || undefined,
  });

  const body: Record<string, unknown> = { statement, timeout: 60 };
  if (creds.role?.trim()) body.role = creds.role.trim();
  if (creds.warehouse?.trim()) body.warehouse = creds.warehouse.trim();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`https://${host}.snowflakecomputing.com/api/v2/statements`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Snowflake-Authorization-Token-Type": "KEYPAIR_JWT",
        "User-Agent": "Transilience-Integration-Hub/1.0",
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    const json = await res.json().catch(() => ({}));
    if (res.status !== 200) {
      return { columns: [], rows: [], error: json?.message || `HTTP ${res.status}` };
    }
    return {
      columns: (json.resultSetMetaData?.rowType ?? []).map((c: { name: string }) => c.name),
      rows: json.data ?? [],
    };
  } catch (err) {
    return {
      columns: [],
      rows: [],
      error: err instanceof Error ? err.message : "request failed",
    };
  } finally {
    clearTimeout(timer);
  }
}

/** Turns a column/row dataset into keyed objects for easy field access. */
function objects(ds: Dataset): Record<string, string | null>[] {
  return ds.rows.map((row) => {
    const obj: Record<string, string | null> = {};
    ds.columns.forEach((c, i) => (obj[c] = row[i] ?? null));
    return obj;
  });
}

const truthy = (v: string | null) => v != null && /^(true|1|yes)$/i.test(v);

// ---------------------------------------------------------------------------
// The query set. Kept explicit so the least-privilege role only ever touches
// the views it was granted.
// ---------------------------------------------------------------------------

const Q = {
  session:
    "SELECT CURRENT_ACCOUNT() account, CURRENT_REGION() region, CURRENT_USER() user, " +
    "CURRENT_ROLE() role, CURRENT_WAREHOUSE() warehouse",
  users:
    "SELECT NAME, DISABLED, HAS_PASSWORD, HAS_RSA_PUBLIC_KEY, EXT_AUTHN_DUO, DEFAULT_ROLE, " +
    "TYPE, LAST_SUCCESS_LOGIN, CREATED_ON FROM SNOWFLAKE.ACCOUNT_USAGE.USERS " +
    "WHERE DELETED_ON IS NULL ORDER BY CREATED_ON DESC LIMIT 500",
  grants:
    "SELECT ROLE, GRANTEE_NAME, GRANTED_BY, CREATED_ON FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS " +
    "WHERE DELETED_ON IS NULL ORDER BY CREATED_ON DESC LIMIT 1000",
  logins:
    "SELECT EVENT_TIMESTAMP, USER_NAME, CLIENT_IP, REPORTED_CLIENT_TYPE, FIRST_AUTHENTICATION_FACTOR, " +
    "SECOND_AUTHENTICATION_FACTOR, IS_SUCCESS, ERROR_MESSAGE FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY " +
    "WHERE EVENT_TIMESTAMP > DATEADD(day, -30, CURRENT_TIMESTAMP()) ORDER BY EVENT_TIMESTAMP DESC LIMIT 500",
  // QUERY_TEXT powers the statement-level command monitor and Coco SQL
  // attribution. Captured at 2000 chars because agent specs and AI prompts are
  // long — 400 cut off the instruction body where injection strings live. The
  // service account's own reads are excluded so the monitor never flags itself.
  queries:
    "SELECT QUERY_ID, QUERY_TYPE, USER_NAME, ROLE_NAME, WAREHOUSE_NAME, EXECUTION_STATUS, " +
    "ERROR_MESSAGE, START_TIME, TOTAL_ELAPSED_TIME, LEFT(QUERY_TEXT, 2000) QUERY_TEXT " +
    "FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY " +
    "WHERE START_TIME > DATEADD(day, -7, CURRENT_TIMESTAMP()) AND USER_NAME <> CURRENT_USER() " +
    "ORDER BY START_TIME DESC LIMIT 500",
  // Near-real-time AI/agent scan. INFORMATION_SCHEMA.QUERY_HISTORY has no
  // ACCOUNT_USAGE latency, so a prompt-injection or agent-spec change that
  // reached SQL shows within minutes instead of hours. Full-ish text, broad
  // Cortex/agent match. Degrades to empty if the RO role can't run it.
  aiRealtime:
    "SELECT QUERY_ID, USER_NAME, ROLE_NAME, WAREHOUSE_NAME, START_TIME, EXECUTION_STATUS, " +
    "LEFT(QUERY_TEXT, 2000) QUERY_TEXT FROM TABLE(SNOWFLAKE.INFORMATION_SCHEMA.QUERY_HISTORY(" +
    "END_TIME_RANGE_START => DATEADD('hour', -6, CURRENT_TIMESTAMP()), RESULT_LIMIT => 1000)) " +
    "WHERE USER_NAME <> CURRENT_USER() AND (" +
    "QUERY_TEXT ILIKE '%SNOWFLAKE.CORTEX.%' OR QUERY_TEXT ILIKE '%AI_COMPLETE(%' OR " +
    "QUERY_TEXT ILIKE '%CORTEX_ANALYST%' OR QUERY_TEXT ILIKE '%SYSTEM$CORTEX%' OR " +
    "QUERY_TEXT ILIKE '%AGENT %' OR QUERY_TEXT ILIKE '%.agent.yaml%' OR QUERY_TEXT ILIKE '%cortex-project%') " +
    "ORDER BY START_TIME DESC LIMIT 300",
  // Cortex AI — the "AI agents" surface.
  cortexFunctions:
    "SELECT START_TIME, FUNCTION_NAME, MODEL_NAME, TOKENS, TOKEN_CREDITS " +
    "FROM SNOWFLAKE.ACCOUNT_USAGE.CORTEX_FUNCTIONS_USAGE_HISTORY " +
    "WHERE START_TIME > DATEADD(day, -30, CURRENT_TIMESTAMP()) ORDER BY START_TIME DESC LIMIT 500",
  cortexAnalyst:
    "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.CORTEX_ANALYST_USAGE_HISTORY " +
    "WHERE START_TIME > DATEADD(day, -30, CURRENT_TIMESTAMP()) ORDER BY START_TIME DESC LIMIT 200",
  cortexAgent:
    "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.CORTEX_AGENT_USAGE_HISTORY " +
    "WHERE START_TIME > DATEADD(day, -30, CURRENT_TIMESTAMP()) ORDER BY START_TIME DESC LIMIT 200",
  // Near-real-time AI signal: the dedicated usage views lag by hours, so also
  // scan query history for actual Cortex / AI-function *calls*. Match only
  // function-invocation patterns (SNOWFLAKE.CORTEX.<fn>, AI_<fn>(, SNOWFLAKE.ML.)
  // — not the ACCOUNT_USAGE.CORTEX_* view names — and exclude this service
  // account's own read queries so the sync never counts itself.
  cortexQueries:
    "SELECT QUERY_ID, USER_NAME, ROLE_NAME, WAREHOUSE_NAME, START_TIME, EXECUTION_STATUS, " +
    "LEFT(QUERY_TEXT, 2000) QUERY_TEXT FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY " +
    "WHERE START_TIME > DATEADD(day, -30, CURRENT_TIMESTAMP()) AND USER_NAME <> CURRENT_USER() AND (" +
    "QUERY_TEXT ILIKE '%SNOWFLAKE.CORTEX.%' OR QUERY_TEXT ILIKE '%AI_COMPLETE(%' OR " +
    "QUERY_TEXT ILIKE '%AI_CLASSIFY(%' OR QUERY_TEXT ILIKE '%AI_FILTER(%' OR " +
    "QUERY_TEXT ILIKE '%AI_AGG(%' OR QUERY_TEXT ILIKE '%SNOWFLAKE.ML.%' OR " +
    "QUERY_TEXT ILIKE '%SYSTEM$CORTEX%' OR QUERY_TEXT ILIKE '%CORTEX_ANALYST%' OR " +
    "QUERY_TEXT ILIKE '%ALTER AGENT%' OR QUERY_TEXT ILIKE '%CREATE AGENT%' OR " +
    "QUERY_TEXT ILIKE '%.agent.yaml%' OR QUERY_TEXT ILIKE '%cortex-project%') " +
    "ORDER BY START_TIME DESC LIMIT 300",
};

// ---------------------------------------------------------------------------

function fid(connectionId: string, checkId: string, resourceId: string): string {
  return createHash("sha256").update(`${connectionId}:${checkId}:${resourceId}`).digest("hex").slice(0, 32);
}

interface Ctx {
  connectionId: string;
  accountId: string;
  now: string;
}

function finding(
  ctx: Ctx,
  f: {
    checkId: string;
    title: string;
    description: string;
    severity: Severity;
    status: ComplianceStatus;
    domain: CheckDomain;
    resourceType: string;
    resourceId: string;
    remediation?: string;
    entityKeys?: string[];
    details?: Record<string, unknown>;
  },
): Finding {
  return {
    id: fid(ctx.connectionId, f.checkId, f.resourceId),
    checkId: f.checkId,
    title: f.title,
    description: f.description,
    severity: f.severity,
    status: f.status,
    domain: f.domain,
    resourceType: f.resourceType,
    resourceId: f.resourceId,
    accountId: ctx.accountId,
    source: "snowflake",
    remediation: f.remediation,
    entityKeys: f.entityKeys ?? [f.resourceId],
    observedAt: ctx.now,
    details: f.details ?? {},
  };
}

const PRIVILEGED = new Set(["ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN"]);

export interface SyncResult {
  session: Record<string, string | null>;
  findings: Finding[];
  datasets: Record<string, Dataset>;
  /** Small rollups the dashboard shows without re-deriving them client-side. */
  summary: {
    users: number;
    disabledUsers: number;
    privilegedGrants: number;
    loginFailures30d: number;
    logins30d: number;
    queries7d: number;
    queryFailures7d: number;
    aiCalls30d: number;
    aiTokens30d: number;
    aiQueryHits30d: number;
    aiModels: string[];
    findingsBySeverity: Record<string, number>;
  };
}

/** Runs the full sync and returns findings + datasets. Never throws on a single bad view. */
export async function syncSnowflake(connectionId: string, creds: SnowflakeCreds): Promise<SyncResult> {
  const now = new Date().toISOString();

  const [sessionDs, usersDs, grantsDs, loginsDs, queriesDs, fnDs, analystDs, agentDs, aiQueryDs, aiRealtimeDs] =
    await Promise.all([
      runStatement(creds, Q.session),
      runStatement(creds, Q.users),
      runStatement(creds, Q.grants),
      runStatement(creds, Q.logins),
      runStatement(creds, Q.queries),
      runStatement(creds, Q.cortexFunctions),
      runStatement(creds, Q.cortexAnalyst),
      runStatement(creds, Q.cortexAgent),
      runStatement(creds, Q.cortexQueries),
      runStatement(creds, Q.aiRealtime),
    ]);

  const session = objects(sessionDs)[0] ?? {};
  const accountId = session.ACCOUNT ?? "";
  const ctx: Ctx = { connectionId, accountId, now };
  const findings: Finding[] = [];

  // --- Users: MFA / key / privilege posture --------------------------------
  const users = objects(usersDs);
  let disabledUsers = 0;
  for (const u of users) {
    const name = u.NAME ?? "unknown";
    if (truthy(u.DISABLED)) {
      disabledUsers++;
      continue; // a disabled user is not an active exposure
    }
    const hasPassword = truthy(u.HAS_PASSWORD);
    const hasMfa = truthy(u.EXT_AUTHN_DUO);
    const hasKey = truthy(u.HAS_RSA_PUBLIC_KEY);

    if (hasPassword && !hasMfa) {
      findings.push(
        finding(ctx, {
          checkId: "SNOW_USER_NO_MFA",
          title: `User ${name} can sign in with a password but has no MFA`,
          description:
            "Password authentication is enabled and no Duo/MFA enrollment is recorded. Password-only " +
            "human logins are a primary account-takeover vector.",
          severity: "high",
          status: "fail",
          domain: "identity",
          resourceType: "snowflake_user",
          resourceId: name,
          remediation:
            "Enroll the user in MFA, or switch service accounts to key-pair auth and disable their password.",
          details: { hasPassword, hasMfa, hasRsaKey: hasKey, defaultRole: u.DEFAULT_ROLE, type: u.TYPE },
        }),
      );
    }
    if ((u.DEFAULT_ROLE ?? "").toUpperCase() && PRIVILEGED.has((u.DEFAULT_ROLE ?? "").toUpperCase())) {
      findings.push(
        finding(ctx, {
          checkId: "SNOW_USER_PRIV_DEFAULT_ROLE",
          title: `User ${name} defaults to the privileged role ${u.DEFAULT_ROLE}`,
          description:
            "A privileged default role means every session starts with elevated rights, widening the blast " +
            "radius of a compromised session.",
          severity: "medium",
          status: "warning",
          domain: "iam",
          resourceType: "snowflake_user",
          resourceId: name,
          remediation: "Set a least-privilege default role; require an explicit USE ROLE for admin actions.",
          details: { defaultRole: u.DEFAULT_ROLE },
        }),
      );
    }
  }

  // --- Grants: privileged roles handed to users ----------------------------
  const grants = objects(grantsDs);
  let privilegedGrants = 0;
  for (const g of grants) {
    const role = (g.ROLE ?? "").toUpperCase();
    if (PRIVILEGED.has(role)) {
      privilegedGrants++;
      findings.push(
        finding(ctx, {
          checkId: "SNOW_PRIV_ROLE_GRANT",
          title: `${g.GRANTEE_NAME} holds ${g.ROLE}`,
          description: `The highly privileged role ${g.ROLE} is granted directly to user ${g.GRANTEE_NAME}.`,
          severity: role === "ACCOUNTADMIN" || role === "ORGADMIN" ? "high" : "medium",
          status: "warning",
          domain: "iam",
          resourceType: "snowflake_role_grant",
          resourceId: `${g.GRANTEE_NAME}:${g.ROLE}`,
          remediation:
            "Limit ACCOUNTADMIN/SECURITYADMIN to break-glass users only and audit these grants quarterly.",
          entityKeys: [g.GRANTEE_NAME ?? "", g.ROLE ?? ""],
          details: { role: g.ROLE, grantee: g.GRANTEE_NAME, grantedBy: g.GRANTED_BY, createdOn: g.CREATED_ON },
        }),
      );
    }
  }

  // --- Login history: failures, single-factor success ----------------------
  const logins = objects(loginsDs);
  const loginFailures = logins.filter((l) => !truthy(l.IS_SUCCESS));
  if (loginFailures.length > 0) {
    const byUser = new Map<string, number>();
    for (const l of loginFailures) byUser.set(l.USER_NAME ?? "?", (byUser.get(l.USER_NAME ?? "?") ?? 0) + 1);
    for (const [user, count] of byUser) {
      if (count < 3) continue; // ignore one-off typos
      findings.push(
        finding(ctx, {
          checkId: "SNOW_LOGIN_FAILURES",
          title: `${count} failed logins for ${user} in the last 30 days`,
          description: "Repeated authentication failures can indicate credential stuffing or a broken integration.",
          severity: count >= 10 ? "high" : "medium",
          status: "warning",
          domain: "threat",
          resourceType: "snowflake_user",
          resourceId: user,
          remediation: "Confirm the source, and apply a network policy to restrict where this user can authenticate.",
          details: { failedAttempts: count },
        }),
      );
    }
  }

  // --- Cortex AI usage: governance signal ----------------------------------
  const aiRows = objects(fnDs);
  const aiTokens = aiRows.reduce((s, r) => s + (Number(r.TOKENS) || 0), 0);
  const aiModels = [...new Set(aiRows.map((r) => r.MODEL_NAME).filter(Boolean) as string[])];
  const analystRows = analystDs.rows.length;
  const agentRows = agentDs.rows.length;
  const aiCalls = aiRows.length;
  const aiQueryHits = aiQueryDs.rows.length;

  if (aiCalls > 0 || analystRows > 0 || agentRows > 0 || aiQueryHits > 0) {
    findings.push(
      finding(ctx, {
        checkId: "SNOW_AI_USAGE",
        title:
          aiCalls > 0
            ? `Cortex AI in use: ${aiCalls} LLM calls, ${aiTokens.toLocaleString()} tokens (30d)`
            : `AI activity detected: ${aiQueryHits} Cortex/AI queries (30d)`,
        description:
          `Snowflake Cortex/AI is being invoked (${aiModels.length} billed model(s): ${aiModels.join(", ") || "pending usage-view latency"}; ` +
          `${analystRows} Analyst, ${agentRows} Agent invocations, ${aiQueryHits} AI-function queries). AI/LLM usage should be ` +
          "inventoried and governed — track which data feeds prompts and which models are permitted.",
        severity: "informational",
        status: "warning",
        domain: "ai_governance",
        resourceType: "snowflake_cortex",
        resourceId: `${accountId}:cortex`,
        remediation:
          "Confirm approved models, restrict SNOWFLAKE.CORTEX_USER to sanctioned roles, and review inputs for PII.",
        details: {
          llmCalls: aiCalls,
          tokens: aiTokens,
          models: aiModels,
          analystInvocations: analystRows,
          agentInvocations: agentRows,
          aiFunctionQueries: aiQueryHits,
        },
      }),
    );
  }

  // --- Rollups --------------------------------------------------------------
  const queries = objects(queriesDs);
  const queryFailures = queries.filter((q) => (q.EXECUTION_STATUS ?? "").toUpperCase() !== "SUCCESS").length;
  const findingsBySeverity = findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  return {
    session,
    findings,
    datasets: {
      users: usersDs,
      grants: grantsDs,
      logins: loginsDs,
      queries: queriesDs,
      cortex_functions: fnDs,
      cortex_analyst: analystDs,
      cortex_agent: agentDs,
      cortex_queries: aiQueryDs,
      cortex_realtime: aiRealtimeDs,
    },
    summary: {
      users: users.length,
      disabledUsers,
      privilegedGrants,
      loginFailures30d: loginFailures.length,
      logins30d: logins.length,
      queries7d: queries.length,
      queryFailures7d: queryFailures,
      aiCalls30d: aiCalls,
      aiTokens30d: aiTokens,
      aiQueryHits30d: aiQueryHits,
      aiModels,
      findingsBySeverity,
    },
  };
}
