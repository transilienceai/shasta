"""Connection management endpoints:

  GET    /connections              — list cloud connections for the caller's tenant.
  POST   /connections/{id}/rescan  — manually re-trigger a scan for an active connection.
  DELETE /connections/{id}         — revoke (active) or hard-delete (pending/failed).

Response for GET:
  {
    "connections": [
      {
        "conn_id":     "uuid",
        "cloud_type":  "aws",
        "display_name": "...",
        "status":      "active" | "pending" | "error" | "revoked",
        "account_identifier": "<account_id or sub_id>",
        "signals":     {"pull_scan": bool, "alerts": bool, "drift": bool},
        "last_scan_at": "iso8601" | null,
        "created_at":   "iso8601",
        "latest_scan":  {"scan_id": "uuid", "tier": str, "status": str,
                         "phase": str, "started_at": "iso8601" | null} | null
      }, ...
    ]
  }
"""
from __future__ import annotations

import json
import os
import uuid

import boto3

DB_CLUSTER_ARN   = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN    = os.environ["DB_SECRET_ARN"]
DB_NAME          = os.environ["DB_NAME"]
ENTRA_RUNNER_FN  = os.environ.get("ENTRA_RUNNER_FN", "")
SCAN_CLUSTER_ARN       = os.environ.get("SCAN_CLUSTER_ARN", "")
SCAN_TASK_DEF_ARN      = os.environ.get("SCAN_TASK_DEF_ARN", "")
AZURE_SCAN_TASK_DEF    = os.environ.get("AZURE_SCAN_TASK_DEF", "")
GCP_SCAN_TASK_DEF      = os.environ.get("GCP_SCAN_TASK_DEF", "")
SCAN_SUBNET_IDS        = os.environ.get("SCAN_SUBNET_IDS", "")
SCAN_SECURITY_GROUP_ID = os.environ.get("SCAN_SECURITY_GROUP_ID", "")
# Slice 2.4 follow-up: forwarded to the Azure + GCP Fargate scanners as a
# RunTask container override so their broadcast_fanout hook can publish to
# the autonomous-broadcast SQS queue. Empty when the queue isn't deployed yet.
AUTONOMOUS_BROADCAST_QUEUE_URL = os.environ.get("AUTONOMOUS_BROADCAST_QUEUE_URL", "")

rds_data      = boto3.client("rds-data")
sm            = boto3.client("secretsmanager")
lambda_client = boto3.client("lambda")
ecs           = boto3.client("ecs")

# Plans entitled to the Deep scan tier. Canonical list — mirror any change in
# me/main.py (Lambdas bundle flat, so there is no shared module).
ENTERPRISE_PLANS = {"enterprise"}


def handler(event: dict, context) -> dict:
    method = (event.get("httpMethod") or "").upper()
    path   = event.get("path") or ""

    if method == "GET" and path.rstrip("/").endswith("/connections"):
        return _list_connections(event)
    if method == "POST" and "/connections/" in path and path.rstrip("/").endswith("/rescan"):
        return _rescan(event)
    if method == "DELETE" and "/connections/" in path and not path.rstrip("/").endswith("/rescan"):
        return _delete(event)
    if method == "PATCH" and "/connections/" in path:
        return _update_scope(event)

    return _resp(404, {"error": "not_found", "path": path, "method": method})


# ============================================================================
# GET /connections
# ============================================================================

def _list_connections(event: dict) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN,
        secretArn=DB_SECRET_ARN,
        database=DB_NAME,
        sql=(
            "SELECT c.conn_id::text, c.cloud_type, c.display_name, c.status, "
            "       c.account_identifier, c.signals::text, "
            "       c.last_scan_at::text, c.created_at::text, c.scope::text, "
            "       s.scan_id::text, s.tier, s.status, s.phase, s.started_at::text "
            "FROM cloud_connections c "
            "LEFT JOIN LATERAL ("
            "  SELECT scan_id, tier, status, phase, started_at "
            "  FROM scans WHERE scans.conn_id = c.conn_id "
            "  ORDER BY started_at DESC LIMIT 1"
            ") s ON true "
            "WHERE c.tenant_id = CAST(:tid AS UUID) "
            "ORDER BY c.created_at DESC"
        ),
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )

    connections = []
    for r in rs.get("records", []):
        latest_scan = None
        if not r[9].get("isNull"):
            latest_scan = {
                "scan_id":    r[9].get("stringValue"),
                "tier":       r[10].get("stringValue"),
                "status":     r[11].get("stringValue"),
                "phase":      r[12].get("stringValue"),
                "started_at": r[13].get("stringValue") if not r[13].get("isNull") else None,
            }
        connections.append({
            "conn_id":            r[0].get("stringValue"),
            "cloud_type":         r[1].get("stringValue"),
            "display_name":       r[2].get("stringValue"),
            "status":             r[3].get("stringValue"),
            "account_identifier": r[4].get("stringValue") if not r[4].get("isNull") else None,
            "signals":            json.loads(r[5].get("stringValue") or "{}"),
            "last_scan_at":       r[6].get("stringValue") if not r[6].get("isNull") else None,
            "created_at":         r[7].get("stringValue"),
            "scope":              json.loads(r[8].get("stringValue") or "{}"),
            "latest_scan":        latest_scan,
        })

    return _resp(200, {"connections": connections})


# ============================================================================
# POST /connections/{id}/rescan
# ============================================================================

def _rescan(event: dict) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    conn_id = _extract_conn_id(event)
    if not conn_id:
        return _resp(400, {"error": "missing_conn_id"})

    conn = _get_connection_full(conn_id, tenant_id)
    if not conn:
        return _resp(404, {"error": "connection_not_found"})
    if conn["status"] != "active":
        return _resp(409, {"error": "connection_not_active", "current_status": conn["status"]})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        body = {}
    tier = (body.get("tier") or "medium").lower()
    if tier not in ("quick", "medium", "deep"):
        return _resp(422, {"error": "unsupported_tier", "tier": tier})
    if tier == "deep" and not _deep_allowed(tenant_id):
        return _resp(403, {"error": "deep_not_entitled"})

    cloud = conn["cloud_type"]
    try:
        if cloud == "aws":
            scan_id = _rescan_aws(conn, tenant_id, tier)
        elif cloud == "azure":
            scan_id = _rescan_azure(conn, tenant_id, tier)
        elif cloud == "entra":
            scan_id = _rescan_entra(conn, tenant_id)
        elif cloud == "gcp":
            scan_id = _rescan_gcp(conn, tenant_id, tier)
        else:
            return _resp(422, {"error": "unsupported_cloud_type", "cloud_type": cloud})
    except _IncompleteConnection as e:
        return _resp(422, {"error": "incomplete_connection", "detail": str(e)})

    # Touch last_scan_at + updated_at so the UI shows recent activity.
    rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=(
            "UPDATE cloud_connections SET last_scan_at = now(), updated_at = now() "
            "WHERE conn_id = CAST(:cid AS UUID)"
        ),
        parameters=[{"name": "cid", "value": {"stringValue": conn_id}}],
    )

    return _resp(200, {"scan_id": scan_id, "status": "queued"})


def _rescan_aws(conn: dict, tenant_id: str, tier: str) -> str:
    """Start a v2 Fargate scan at `tier`. Region discovery runs inside the
    scanner — REGIONS is intentionally omitted."""
    if not (SCAN_CLUSTER_ARN and SCAN_TASK_DEF_ARN and SCAN_SUBNET_IDS):
        raise _IncompleteConnection("scan task not configured")
    secret_arn  = conn.get("credentials_secret_arn")
    account_id  = conn.get("account_identifier")
    external_id = conn.get("external_id")
    if not secret_arn or not account_id:
        raise _IncompleteConnection("missing credentials_secret_arn or account_identifier")

    secret   = _get_secret_json(secret_arn)
    role_arn = secret.get("role_arn")
    if not role_arn:
        raise _IncompleteConnection("missing role_arn in secret")
    ext_id = external_id or secret.get("external_id")

    scan_id = str(uuid.uuid4())
    _insert_scan(scan_id, tenant_id, conn["conn_id"], {}, tier=tier)
    try:
        ecs.run_task(
            cluster=SCAN_CLUSTER_ARN,
            taskDefinition=SCAN_TASK_DEF_ARN,
            launchType="FARGATE",
            networkConfiguration={
                "awsvpcConfiguration": {
                    "subnets":        [s for s in SCAN_SUBNET_IDS.split(",") if s],
                    "securityGroups": [SCAN_SECURITY_GROUP_ID] if SCAN_SECURITY_GROUP_ID else [],
                    "assignPublicIp": "DISABLED",
                },
            },
            overrides={
                "containerOverrides": [{
                    "name": "scanner",
                    "environment": [
                        {"name": "SCAN_ID",     "value": scan_id},
                        {"name": "TENANT_ID",   "value": tenant_id},
                        {"name": "CONN_ID",     "value": conn["conn_id"]},
                        {"name": "ROLE_ARN",    "value": role_arn},
                        {"name": "EXTERNAL_ID", "value": ext_id or ""},
                        {"name": "ACCOUNT_ID",  "value": account_id},
                        {"name": "SCAN_TIER",   "value": tier},
                    ],
                }],
            },
        )
        print(f"rescan {scan_id} ({tier}) started for {conn['conn_id']}")
    except Exception as e:
        print(f"WARN: rescan RunTask failed for {conn['conn_id']}: {e}")
        # Mark the row failed so the UI does not show it stuck at 'queued'.
        rds_data.execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            sql="UPDATE scans SET status='failed' WHERE scan_id = CAST(:sid AS UUID)",
            parameters=[{"name": "sid", "value": {"stringValue": scan_id}}],
        )
    return scan_id


def _rescan_azure(conn: dict, tenant_id: str, tier: str) -> str:
    """Start one v2 Azure Fargate scan at `tier` — one task scans every
    subscription in the connection's scope. Mirrors _rescan_aws."""
    if not (AZURE_SCAN_TASK_DEF and SCAN_CLUSTER_ARN and SCAN_SUBNET_IDS):
        raise _IncompleteConnection("azure scan task not configured")
    secret_arn = conn.get("credentials_secret_arn")
    if not secret_arn:
        raise _IncompleteConnection("missing credentials_secret_arn")

    secret = _get_secret_json(secret_arn)
    azure_tenant_id = secret.get("azure_tenant_id")
    client_id       = secret.get("client_id")
    if not azure_tenant_id or not client_id:
        raise _IncompleteConnection("missing azure_tenant_id or client_id in secret")

    scope = conn.get("scope") or {}
    # Scan the user-selected subset; fall back to all discovered
    # subscriptions if the connection predates the picker.
    subscriptions = scope.get("selected") or scope.get("subscriptions") or []
    if not subscriptions:
        raise _IncompleteConnection("missing subscriptions in scope")

    scan_id = str(uuid.uuid4())
    _insert_scan(scan_id, tenant_id, conn["conn_id"], {}, tier=tier)
    try:
        ecs.run_task(
            cluster=SCAN_CLUSTER_ARN,
            taskDefinition=AZURE_SCAN_TASK_DEF,
            launchType="FARGATE",
            networkConfiguration={
                "awsvpcConfiguration": {
                    "subnets":        [s for s in SCAN_SUBNET_IDS.split(",") if s],
                    "securityGroups": [SCAN_SECURITY_GROUP_ID] if SCAN_SECURITY_GROUP_ID else [],
                    "assignPublicIp": "DISABLED",
                },
            },
            overrides={
                "containerOverrides": [{
                    "name": "scanner",
                    "environment": [
                        {"name": "SCAN_ID",          "value": scan_id},
                        {"name": "TENANT_ID",        "value": tenant_id},
                        {"name": "CONN_ID",          "value": conn["conn_id"]},
                        {"name": "AZURE_TENANT_ID",  "value": azure_tenant_id},
                        {"name": "CLIENT_ID",        "value": client_id},
                        {"name": "SECRET_ARN",       "value": secret_arn},
                        {"name": "SUBSCRIPTION_IDS", "value": ",".join(subscriptions)},
                        {"name": "SCAN_TIER",        "value": tier},
                    ] + ([
                        {"name": "AUTONOMOUS_BROADCAST_QUEUE_URL",
                         "value": AUTONOMOUS_BROADCAST_QUEUE_URL},
                    ] if AUTONOMOUS_BROADCAST_QUEUE_URL else []),
                }],
            },
        )
        print(f"azure rescan {scan_id} ({tier}) started for {conn['conn_id']}")
    except Exception as e:
        print(f"WARN: azure rescan RunTask failed for {conn['conn_id']}: {e}")
        rds_data.execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            sql="UPDATE scans SET status='failed' WHERE scan_id = CAST(:sid AS UUID)",
            parameters=[{"name": "sid", "value": {"stringValue": scan_id}}],
        )
    return scan_id


def _rescan_entra(conn: dict, tenant_id: str) -> str:
    if not ENTRA_RUNNER_FN:
        raise _IncompleteConnection("ENTRA_RUNNER_FN not configured")
    entra_tenant_id = conn.get("account_identifier")
    if not entra_tenant_id:
        raise _IncompleteConnection("missing entra tenant id (account_identifier)")

    scan_id = str(uuid.uuid4())
    _insert_scan(scan_id, tenant_id, conn["conn_id"], {"entra_tenant_id": entra_tenant_id})
    _invoke_async(ENTRA_RUNNER_FN, {
        "scan_id":         scan_id,
        "tenant_id":       tenant_id,
        "conn_id":         conn["conn_id"],
        "entra_tenant_id": entra_tenant_id,
    })
    return scan_id


def _rescan_gcp(conn: dict, tenant_id: str, tier: str) -> str:
    """Start one v2 GCP Fargate scan at `tier`. Routes on scope.mode —
    `project` (single-project onboarding, default) or `org` (multi-
    project onboarding from Slice 2a)."""
    if not (GCP_SCAN_TASK_DEF and SCAN_CLUSTER_ARN and SCAN_SUBNET_IDS):
        raise _IncompleteConnection("gcp scan task not configured")

    scope = conn.get("scope") or {}
    mode  = (scope.get("mode") or "project").lower()

    if mode == "org":
        required = ("host_project_number", "sa_email", "wif_pool",
                    "wif_provider")
        missing = [k for k in required if not scope.get(k)]
        if missing:
            raise _IncompleteConnection(f"missing scope fields: {','.join(missing)}")
        wif_project_number = scope["host_project_number"]
        host_project_id    = scope.get("host_project_id", "")
        # On first scan after onboarding, selected may be empty — the
        # scanner enumerates. On subsequent scans, honour the user's
        # picked subset.
        project_ids        = scope.get("selected") or []
    elif mode == "project":
        required = ("project_id", "project_number", "sa_email",
                    "wif_pool", "wif_provider")
        missing = [k for k in required if not scope.get(k)]
        if missing:
            raise _IncompleteConnection(f"missing scope fields: {','.join(missing)}")
        wif_project_number = scope["project_number"]
        host_project_id    = scope["project_id"]
        project_ids        = [scope["project_id"]]
    else:
        raise _IncompleteConnection(f"unknown scope.mode: {mode}")

    scan_id = str(uuid.uuid4())
    _insert_scan(scan_id, tenant_id, conn["conn_id"], {}, tier=tier)
    try:
        ecs.run_task(
            cluster=SCAN_CLUSTER_ARN,
            taskDefinition=GCP_SCAN_TASK_DEF,
            launchType="FARGATE",
            networkConfiguration={
                "awsvpcConfiguration": {
                    "subnets":        [s for s in SCAN_SUBNET_IDS.split(",") if s],
                    "securityGroups": [SCAN_SECURITY_GROUP_ID] if SCAN_SECURITY_GROUP_ID else [],
                    "assignPublicIp": "DISABLED",
                },
            },
            overrides={
                "containerOverrides": [{
                    "name": "scanner",
                    "environment": [
                        {"name": "SCAN_ID",            "value": scan_id},
                        {"name": "TENANT_ID",          "value": tenant_id},
                        {"name": "CONN_ID",            "value": conn["conn_id"]},
                        {"name": "MODE",               "value": mode},
                        {"name": "PROJECT_IDS",        "value": ",".join(project_ids)},
                        {"name": "HOST_PROJECT_ID",    "value": host_project_id},
                        {"name": "WIF_PROJECT_NUMBER", "value": wif_project_number},
                        {"name": "SA_EMAIL",           "value": scope["sa_email"]},
                        {"name": "WIF_POOL",           "value": scope["wif_pool"]},
                        {"name": "WIF_PROVIDER",       "value": scope["wif_provider"]},
                        {"name": "SCAN_TIER",          "value": tier},
                    ] + ([
                        {"name": "AUTONOMOUS_BROADCAST_QUEUE_URL",
                         "value": AUTONOMOUS_BROADCAST_QUEUE_URL},
                    ] if AUTONOMOUS_BROADCAST_QUEUE_URL else []),
                }],
            },
        )
        print(f"gcp rescan {scan_id} ({tier}, mode={mode}) started for {conn['conn_id']}")
    except Exception as e:
        print(f"WARN: gcp rescan RunTask failed for {conn['conn_id']}: {e}")
        rds_data.execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            sql="UPDATE scans SET status='failed' WHERE scan_id = CAST(:sid AS UUID)",
            parameters=[{"name": "sid", "value": {"stringValue": scan_id}}],
        )
    return scan_id


# ============================================================================
# PATCH /connections/{id} — update the selected subscriptions
# ============================================================================

def _update_scope(event: dict) -> dict:
    """Update which subscriptions an Azure connection scans.
    Body: {"selected": ["<sub-id>", ...]}. Every id must be one of the
    connection's discovered `scope.subscriptions`, and at least one must
    be selected (a connection with zero selected subs cannot scan)."""
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    conn_id = _extract_conn_id(event)
    if not conn_id:
        return _resp(400, {"error": "missing_conn_id"})

    conn = _get_connection_full(conn_id, tenant_id)
    if not conn:
        return _resp(404, {"error": "connection_not_found"})
    if conn["cloud_type"] != "azure":
        return _resp(422, {"error": "not_an_azure_connection"})
    if conn["status"] != "active":
        return _resp(409, {"error": "connection_not_active", "current_status": conn["status"]})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _resp(400, {"error": "invalid_json"})
    selected = body.get("selected")
    if not isinstance(selected, list) or not selected:
        return _resp(422, {"error": "selected_must_be_nonempty_list"})

    scope = conn.get("scope") or {}
    # The picker may be choosing subscriptions (Azure) or projects (GCP
    # org mode). Validate against whichever the connection has.
    discovered_subs = set(scope.get("subscriptions") or [])
    raw_projects    = scope.get("projects")
    discovered_proj = set(raw_projects.keys()) if isinstance(raw_projects, dict) else set()
    discovered      = discovered_subs or discovered_proj
    unknown = [s for s in selected if s not in discovered]
    if unknown:
        return _resp(422, {"error": "unknown_selection", "items": unknown})

    new_scope = {**scope, "selected": list(selected)}
    rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=(
            "UPDATE cloud_connections "
            "SET scope = CAST(:scope AS JSONB), updated_at = now() "
            "WHERE conn_id = CAST(:cid AS UUID)"
        ),
        parameters=[
            {"name": "cid",   "value": {"stringValue": conn_id}},
            {"name": "scope", "value": {"stringValue": json.dumps(new_scope)}},
        ],
    )
    return _resp(200, {"status": "updated", "selected": list(selected)})


# ============================================================================
# DELETE /connections/{id}
# ============================================================================

def _delete(event: dict) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    conn_id = _extract_conn_id(event)
    if not conn_id:
        return _resp(400, {"error": "missing_conn_id"})

    conn = _get_connection_full(conn_id, tenant_id)
    if not conn:
        return _resp(404, {"error": "connection_not_found"})

    status = conn["status"]

    if status == "active":
        rds_data.execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            sql=(
                "UPDATE cloud_connections SET status = 'revoked', updated_at = now() "
                "WHERE conn_id = CAST(:cid AS UUID)"
            ),
            parameters=[{"name": "cid", "value": {"stringValue": conn_id}}],
        )
        return _resp(200, {"status": "revoked"})

    if status == "revoked":
        return _resp(200, {"status": "already_revoked"})

    # pending / error / failed — hard delete the row + best-effort secret cleanup.
    secret_arn = conn.get("credentials_secret_arn")
    if secret_arn:
        try:
            sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True)
        except Exception as e:
            print(f"WARN: secret delete failed for {conn_id}: {e}")

    rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql="DELETE FROM cloud_connections WHERE conn_id = CAST(:cid AS UUID)",
        parameters=[{"name": "cid", "value": {"stringValue": conn_id}}],
    )
    return _resp(200, {"status": "deleted"})


# ============================================================================
# Helpers
# ============================================================================

class _IncompleteConnection(Exception):
    """Raised when a connection lacks fields needed to scan."""


def _extract_conn_id(event: dict) -> str | None:
    params = event.get("pathParameters") or {}
    cid = params.get("id") or params.get("conn_id")
    if cid:
        return cid
    # Fallback: parse the path. /connections/{id} or /connections/{id}/rescan
    path = (event.get("path") or "").rstrip("/")
    parts = [p for p in path.split("/") if p]
    if "connections" in parts:
        i = parts.index("connections")
        if i + 1 < len(parts):
            return parts[i + 1]
    return None


def _get_connection_full(conn_id: str, tenant_id: str) -> dict | None:
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=(
            "SELECT conn_id::text, cloud_type, status, credentials_secret_arn, "
            "       account_identifier, external_id, scope::text "
            "FROM cloud_connections "
            "WHERE conn_id = CAST(:cid AS UUID) AND tenant_id = CAST(:tid AS UUID) "
            "LIMIT 1"
        ),
        parameters=[
            {"name": "cid", "value": {"stringValue": conn_id}},
            {"name": "tid", "value": {"stringValue": tenant_id}},
        ],
    )
    rows = rs.get("records", [])
    if not rows:
        return None
    r = rows[0]
    scope_txt = r[6].get("stringValue") if not r[6].get("isNull") else None
    return {
        "conn_id":                r[0].get("stringValue"),
        "cloud_type":             r[1].get("stringValue"),
        "status":                 r[2].get("stringValue"),
        "credentials_secret_arn": r[3].get("stringValue") if not r[3].get("isNull") else None,
        "account_identifier":     r[4].get("stringValue") if not r[4].get("isNull") else None,
        "external_id":            r[5].get("stringValue") if not r[5].get("isNull") else None,
        "scope":                  json.loads(scope_txt) if scope_txt else {},
    }


def _get_secret_json(secret_arn: str) -> dict:
    resp = sm.get_secret_value(SecretId=secret_arn)
    try:
        return json.loads(resp.get("SecretString") or "{}")
    except json.JSONDecodeError:
        return {}


def _insert_scan(scan_id: str, tenant_id: str, conn_id: str, scope: dict,
                 *, tier: str = "quick") -> None:
    rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=(
            "INSERT INTO scans "
            "(scan_id, tenant_id, conn_id, trigger, status, tier, phase, scope) "
            "VALUES (CAST(:sid AS UUID), CAST(:tid AS UUID), CAST(:cid AS UUID), "
            "        'manual', 'queued', :tier, 'region_discovery', "
            "        CAST(:scope AS JSONB))"
        ),
        parameters=[
            {"name": "sid",   "value": {"stringValue": scan_id}},
            {"name": "tid",   "value": {"stringValue": tenant_id}},
            {"name": "cid",   "value": {"stringValue": conn_id}},
            {"name": "tier",  "value": {"stringValue": tier}},
            {"name": "scope", "value": {"stringValue": json.dumps(scope)}},
        ],
    )


def _invoke_async(fn_name: str, payload: dict) -> None:
    """Async-invoke a scanner Lambda. Same fail-open posture as onboarding —
    log a WARN on error and let the row stay 'queued'; the user will see it
    stuck and can retry.
    """
    try:
        lambda_client.invoke(
            FunctionName   = fn_name,
            InvocationType = "Event",
            Payload        = json.dumps(payload).encode(),
        )
    except Exception as e:
        print(f"WARN: invoke {fn_name} failed: {e}")


def _resolve_tenant_id(event: dict) -> str | None:
    claims = (event.get("requestContext") or {}).get("authorizer", {}).get("claims") or {}
    raw = claims.get("identities")
    sso_subject = None
    if raw:
        try:
            ids = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(ids, dict):
                ids = [ids]
            if ids:
                sso_subject = ids[0].get("userId") or claims.get("sub")
        except (TypeError, ValueError):
            pass
    sso_subject = sso_subject or claims.get("sub")
    if not sso_subject:
        return None

    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN,
        secretArn=DB_SECRET_ARN,
        database=DB_NAME,
        sql="SELECT tenant_id::text FROM users WHERE sso_subject = :s LIMIT 1",
        parameters=[{"name": "s", "value": {"stringValue": sso_subject}}],
    )
    rows = rs.get("records", [])
    return rows[0][0].get("stringValue") if rows else None


def _deep_allowed(tenant_id: str) -> bool:
    """True when the tenant's plan is entitled to the Deep scan tier."""
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN,
        secretArn=DB_SECRET_ARN,
        database=DB_NAME,
        sql="SELECT plan FROM tenants WHERE tenant_id = CAST(:t AS UUID) LIMIT 1",
        parameters=[{"name": "t", "value": {"stringValue": tenant_id}}],
    )
    rows = rs.get("records", [])
    plan = rows[0][0].get("stringValue") if rows else None
    return (plan or "") in ENTERPRISE_PLANS


def _resp(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers":    {"content-type": "application/json", "access-control-allow-origin": "*"},
        "body":       json.dumps(body),
    }
