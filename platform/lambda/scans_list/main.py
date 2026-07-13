"""GET /v1/scans — list the last 10 completed/partial scans for the tenant.

Spec: docs/superpowers/specs/2026-06-13-scan-history-picker-design.md §5.4
"""
from __future__ import annotations

import json
import os

import boto3

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

_rds = boto3.client("rds-data")


def _claim(rec):
    """Extract a string/long value from an RDS Data API record cell."""
    if rec is None or rec.get("isNull"):
        return None
    if "stringValue" in rec:
        return rec["stringValue"]
    if "longValue" in rec:
        return rec["longValue"]
    return None


def _resp(code: int, body: dict) -> dict:
    return {
        "statusCode": code,
        "headers":    {"content-type": "application/json",
                       "access-control-allow-origin": "*"},
        "body":       json.dumps(body),
    }


def _resolve_tenant_id(event: dict) -> str | None:
    """identities[0].userId first, fall back to sub. Then SELECT tenant_id
    FROM users WHERE sso_subject. Mirrors scans_status' tenant resolution.

    API Gateway's Cognito authorizer can pass `identities` as a JSON-encoded
    string OR an already-parsed structure (depending on REST vs HTTP API and
    federation provider). Defensive: handle both shapes.
    """
    claims = (event.get("requestContext") or {}).get("authorizer", {}).get("claims") or {}
    raw = claims.get("identities")
    sso_subject = None
    if raw:
        try:
            ids = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(ids, dict):
                ids = [ids]
            if ids:
                sso_subject = ids[0].get("userId")
        except (TypeError, ValueError):
            pass
    sso_subject = sso_subject or claims.get("sub")
    if not sso_subject:
        return None
    rows = _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql="SELECT tenant_id::text FROM users WHERE sso_subject = :s LIMIT 1",
        parameters=[{"name": "s", "value": {"stringValue": sso_subject}}],
    ).get("records", [])
    if not rows:
        return None
    return _claim(rows[0][0])


def handler(event: dict, context) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "unauthorized"})

    resp = _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=(
            "SELECT s.scan_id::text, s.started_at::text, s.finished_at::text, "
            "       s.status, s.scope->>'tier' AS tier, c.cloud_type AS cloud, "
            "       ss.total_findings "
            "FROM scans s "
            "JOIN cloud_connections c ON c.conn_id = s.conn_id "
            "LEFT JOIN scan_summaries ss ON ss.scan_id = s.scan_id "
            "WHERE s.tenant_id = CAST(:tid AS UUID) "
            "  AND s.status IN ('completed', 'partial') "
            "ORDER BY s.started_at DESC "
            "LIMIT 10"
        ),
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )

    scans = [
        {
            "scan_id":        _claim(r[0]),
            "started_at":     _claim(r[1]),
            "finished_at":    _claim(r[2]),
            "status":         _claim(r[3]),
            "tier":           _claim(r[4]),
            "cloud":          _claim(r[5]),
            "total_findings": _claim(r[6]),
        }
        for r in resp.get("records", [])
    ]
    return _resp(200, {"scans": scans})
