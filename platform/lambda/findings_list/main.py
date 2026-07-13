"""GET /findings — paginated findings for the caller's tenant.

Query params:
  severity  — comma-separated subset of {critical, high, medium, low, info}
  status    — comma-separated subset of {fail, pass, not_assessed, not_applicable}; default 'fail'
  cloud     — 'aws' | 'azure' | 'entra' | 'gcp' (matches via conn_id join)
  framework — JSONB top-level key, e.g. 'nist_ai_rmf'; filters to findings tagged with that framework
  limit     — default 50, max 1000
  offset    — default 0

Response:
  {
    "findings": [...],
    "total": int,
    "limit": int,
    "offset": int
  }
"""
from __future__ import annotations

import json
import os
import re

import boto3

from check_titles import resolve_check_title

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

rds_data = boto3.client("rds-data")

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
ALLOWED_STATUSES   = {"fail", "partial", "pass", "not_assessed", "not_applicable", "closed"}
ALLOWED_CLOUDS     = {"aws", "azure", "entra", "gcp"}

# JSONB keys must be alphanum + underscore — defensive guard against SQL injection
# via the framework param. We don't accept ad-hoc keys.
_FRAMEWORK_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")


def handler(event: dict, context) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    qp = event.get("queryStringParameters") or {}

    scan_id    = (qp.get("scan_id") or "").strip() or None
    severities = _parse_set(qp.get("severity"), ALLOWED_SEVERITIES) or list(ALLOWED_SEVERITIES)
    statuses   = _parse_set(qp.get("status"), ALLOWED_STATUSES) or ["fail"]
    cloud      = (qp.get("cloud") or "").lower() if qp.get("cloud") else None
    if cloud and cloud not in ALLOWED_CLOUDS:
        return _resp(400, {"error": "invalid_cloud"})
    framework  = (qp.get("framework") or "").strip().lower() or None
    if framework and not _FRAMEWORK_KEY_RE.match(framework):
        return _resp(400, {"error": "invalid_framework_key"})
    check_id   = (qp.get("check_id") or "").strip() or None
    limit  = min(int(qp.get("limit",  "50") or 50), 1000)
    offset = max(int(qp.get("offset", "0")  or 0),  0)

    # ------------------------------------------------------------------
    # Snapshot path: when scan_id is present, read from findings_snapshots
    # LEFT JOIN findings (display fields fall back gracefully if GC'd).
    # Status filter applies to snap.status — the recorded status at scan
    # time — not the current findings.status.
    # ------------------------------------------------------------------
    if scan_id:
        snap_sql = (
            "SELECT snap.finding_id::text, snap.check_id, "
            "       COALESCE(f.title, '(detail unavailable)') AS title, "
            "       COALESCE(f.description, '') AS description, "
            "       snap.severity, snap.status, snap.resource_arn, "
            "       f.resource_type, snap.region, "
            "       COALESCE(f.domain, '') AS domain, "
            "       COALESCE(snap.frameworks::text, '{}') AS frameworks, "
            "       COALESCE(f.remediation, '') AS remediation, "
            "       f.first_seen::text, f.last_seen::text "
            "FROM findings_snapshots snap "
            "LEFT JOIN findings f ON f.finding_id = snap.finding_id "
            "WHERE snap.tenant_id = CAST(:tid AS UUID) "
            "  AND snap.scan_id   = CAST(:sid AS UUID) "
        )
        snap_params = [
            {"name": "tid", "value": {"stringValue": tenant_id}},
            {"name": "sid", "value": {"stringValue": scan_id}},
        ]
        if statuses and statuses != list(ALLOWED_STATUSES):
            snap_sql += f"  AND snap.status IN ({_in_clause('st', statuses)}) "
            for i, s in enumerate(statuses):
                snap_params.append({"name": f"st{i}", "value": {"stringValue": s}})
        snap_sql += (
            "ORDER BY "
            "  CASE snap.severity "
            "    WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
            "    WHEN 'low' THEN 4 ELSE 5 END, "
            "  snap.finding_id "
            "LIMIT 1000"
        )
        snap_rs = rds_data.execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            sql=snap_sql, parameters=snap_params,
        )
        findings = []
        for r in snap_rs.get("records", []):
            f_check_id = r[1].get("stringValue")
            f_title    = r[2].get("stringValue")
            findings.append({
                "finding_id":    r[0].get("stringValue"),
                "check_id":      f_check_id,
                "title":         f_title,
                "check_title":   resolve_check_title(f_check_id, f_title),
                "description":   r[3].get("stringValue") if not r[3].get("isNull") else None,
                "severity":      r[4].get("stringValue"),
                "status":        r[5].get("stringValue"),
                "resource_arn":  r[6].get("stringValue") if not r[6].get("isNull") else None,
                "resource_type": r[7].get("stringValue") if not r[7].get("isNull") else None,
                "region":        r[8].get("stringValue") if not r[8].get("isNull") else None,
                "domain":        r[9].get("stringValue"),
                "frameworks":    json.loads(r[10].get("stringValue") or "{}"),
                "remediation":   r[11].get("stringValue") if not r[11].get("isNull") else None,
                "first_seen":    r[12].get("stringValue") if not r[12].get("isNull") else None,
                "last_seen":     r[13].get("stringValue") if not r[13].get("isNull") else None,
            })
        return _resp(200, {
            "findings": findings,
            "limit":    1000,
            "offset":   0,
            "count":    len(findings),
            "total":    len(findings),
        })

    # ------------------------------------------------------------------
    # Closed-only path: resolved_at IS NOT NULL, ordered by close date.
    # "closed" is a synthetic status — not stored in findings.status —
    # so it cannot appear in the status IN clause; we handle it separately.
    # ------------------------------------------------------------------
    is_closed_only = statuses == ["closed"]

    if is_closed_only:
        sql = (
            "SELECT f.finding_id::text, f.check_id, f.title, f.description, f.severity, "
            "       f.status, f.resource_arn, f.resource_type, f.region, f.domain, "
            "       f.frameworks::text, f.remediation, f.first_seen::text, f.last_seen::text, "
            "       f.resolved_at::text "
            "FROM findings f "
            + ("JOIN cloud_connections c ON c.conn_id = f.conn_id AND c.cloud_type = :cloud "
               if cloud else "")
            + "WHERE f.tenant_id = CAST(:tid AS UUID) "
            + "  AND f.resolved_at IS NOT NULL "
            + f"  AND f.severity IN ({_in_clause('sev', severities)}) "
            + ("  AND f.check_id = :chk " if check_id else "")
            + ("  AND f.frameworks ? :framework " if framework else "")
            + "ORDER BY f.resolved_at DESC "
            "LIMIT :limit OFFSET :offset"
        )
    else:
        sql = (
            "SELECT f.finding_id::text, f.check_id, f.title, f.description, f.severity, "
            "       f.status, f.resource_arn, f.resource_type, f.region, f.domain, "
            "       f.frameworks::text, f.remediation, f.first_seen::text, f.last_seen::text "
            "FROM findings f "
            + ("JOIN cloud_connections c ON c.conn_id = f.conn_id AND c.cloud_type = :cloud "
               if cloud else "")
            + "WHERE f.tenant_id = CAST(:tid AS UUID) "
            + "  AND f.resolved_at IS NULL "
            + f"  AND f.severity IN ({_in_clause('sev', severities)}) "
            + f"  AND f.status   IN ({_in_clause('st',  statuses)}) "
            + ("  AND f.check_id = :chk " if check_id else "")
            + ("  AND f.frameworks ? :framework " if framework else "")
            + "ORDER BY "
              "  CASE f.severity "
              "    WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
              "    WHEN 'low' THEN 4 ELSE 5 END, "
              "  f.last_seen DESC "
              "LIMIT :limit OFFSET :offset"
        )

    params = [{"name": "tid", "value": {"stringValue": tenant_id}}]
    if cloud:
        params.append({"name": "cloud", "value": {"stringValue": cloud}})
    for i, s in enumerate(severities):
        params.append({"name": f"sev{i}", "value": {"stringValue": s}})
    if not is_closed_only:
        for i, s in enumerate(statuses):
            params.append({"name": f"st{i}", "value": {"stringValue": s}})
    if check_id:
        params.append({"name": "chk", "value": {"stringValue": check_id}})
    if framework:
        params.append({"name": "framework", "value": {"stringValue": framework}})
    params.append({"name": "limit",  "value": {"longValue": limit}})
    params.append({"name": "offset", "value": {"longValue": offset}})

    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql, parameters=params,
    )

    # Total count under the same filters (ignoring limit/offset) so the UI can
    # show "N findings" without paging through all rows.
    if is_closed_only:
        count_sql = (
            "SELECT COUNT(*) FROM findings f "
            + ("JOIN cloud_connections c ON c.conn_id = f.conn_id AND c.cloud_type = :cloud "
               if cloud else "")
            + "WHERE f.tenant_id = CAST(:tid AS UUID) "
            + "  AND f.resolved_at IS NOT NULL "
            + f"  AND f.severity IN ({_in_clause('sev', severities)})"
            + ("  AND f.check_id = :chk" if check_id else "")
            + ("  AND f.frameworks ? :framework" if framework else "")
        )
    else:
        count_sql = (
            "SELECT COUNT(*) FROM findings f "
            + ("JOIN cloud_connections c ON c.conn_id = f.conn_id AND c.cloud_type = :cloud "
               if cloud else "")
            + "WHERE f.tenant_id = CAST(:tid AS UUID) "
            + "  AND f.resolved_at IS NULL "
            + f"  AND f.severity IN ({_in_clause('sev', severities)}) "
            + f"  AND f.status   IN ({_in_clause('st',  statuses)})"
            + ("  AND f.check_id = :chk" if check_id else "")
            + ("  AND f.frameworks ? :framework" if framework else "")
        )
    count_params = [p for p in params if p["name"] not in ("limit", "offset")]
    count_rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=count_sql, parameters=count_params,
    )
    total = int(count_rs["records"][0][0].get("longValue", 0))

    findings = []
    for r in rs.get("records", []):
        check_id = r[1].get("stringValue")
        title    = r[2].get("stringValue")
        row: dict = {
            "finding_id":    r[0].get("stringValue"),
            "check_id":      check_id,
            "title":         title,
            "check_title":   resolve_check_title(check_id, title),
            "description":   r[3].get("stringValue") if not r[3].get("isNull") else None,
            "severity":      r[4].get("stringValue"),
            "status":        r[5].get("stringValue"),
            "resource_arn":  r[6].get("stringValue") if not r[6].get("isNull") else None,
            "resource_type": r[7].get("stringValue") if not r[7].get("isNull") else None,
            "region":        r[8].get("stringValue") if not r[8].get("isNull") else None,
            "domain":        r[9].get("stringValue"),
            "frameworks":    json.loads(r[10].get("stringValue") or "{}"),
            "remediation":   r[11].get("stringValue") if not r[11].get("isNull") else None,
            "first_seen":    r[12].get("stringValue"),
            "last_seen":     r[13].get("stringValue"),
        }
        if is_closed_only:
            row["resolved_at"] = r[14].get("stringValue") if not r[14].get("isNull") else None
        findings.append(row)

    return _resp(200, {
        "findings": findings,
        "limit":    limit,
        "offset":   offset,
        "count":    len(findings),  # this page
        "total":    total,           # all matches under the filters
    })


def _parse_set(raw: str | None, allowed: set[str]) -> list[str]:
    if not raw:
        return []
    return [s.strip().lower() for s in raw.split(",") if s.strip().lower() in allowed]


def _in_clause(prefix: str, values: list[str]) -> str:
    return ", ".join(f":{prefix}{i}" for i in range(len(values)))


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
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql="SELECT tenant_id::text FROM users WHERE sso_subject = :s LIMIT 1",
        parameters=[{"name": "s", "value": {"stringValue": sso_subject}}],
    )
    rows = rs.get("records", [])
    return rows[0][0].get("stringValue") if rows else None


def _resp(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers":    {"content-type": "application/json", "access-control-allow-origin": "*"},
        "body":       json.dumps(body),
    }
