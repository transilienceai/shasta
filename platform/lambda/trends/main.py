"""GET /v1/trends — posture-over-time series from the scan-snapshot substrate.

Returns four series over the tenant's last ~10 snapshotted scans (oldest->newest):
  - open_by_severity   (from findings_snapshots, status in fail/partial)
  - framework_pass_rate (from scan_summaries.by_framework score_pct)
  - flow               (from scan_summaries.opened_count/closed_count)
  - posture            (weighted open-risk index + delta vs previous scan)

Spec: docs/superpowers/specs/2026-06-25-findings-closure-trending-design.md
"""
from __future__ import annotations

import json
import os

import boto3

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

_rds = boto3.client("rds-data")

# Weighted open-risk index — lower is better. Tunable.
_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1}
_SEVS = ("critical", "high", "medium", "low")


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def risk_index(sev: dict) -> int:
    return sum(_WEIGHTS[k] * int(sev.get(k, 0)) for k in _WEIGHTS)


def posture_series(open_by_sev: list) -> list:
    out, prev = [], None
    for p in open_by_sev:
        idx = risk_index(p)
        out.append({"scan_id": p["scan_id"], "risk_index": idx,
                    "delta": 0 if prev is None else idx - prev})
        prev = idx
    return out


# ---------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------

def _claim(rec):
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


def _q(sql: str, params: list):
    return _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql, parameters=params,
    ).get("records", [])


def _resolve_tenant_id(event: dict) -> str | None:
    """identities[0].userId first, fall back to sub, then SELECT tenant_id
    FROM users WHERE sso_subject. Canonical resolver (mirrors scans_list)."""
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
    rows = _q(
        "SELECT tenant_id::text FROM users WHERE sso_subject = :s LIMIT 1",
        [{"name": "s", "value": {"stringValue": sso_subject}}],
    )
    return _claim(rows[0][0]) if rows else None


def _uuid_array(ids: list) -> dict:
    return {"stringValue": "{" + ",".join(ids) + "}"}


def handler(event: dict, context) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    tid = {"name": "tid", "value": {"stringValue": tenant_id}}

    # 1. Window: last 10 snapshotted scans, DESC -> reverse to oldest->newest.
    scan_rows = _q(
        "SELECT s.scan_id::text, s.started_at::text, s.finished_at::text, "
        "       s.status, s.scope->>'tier' AS tier, c.cloud_type AS cloud, "
        "       ss.total_findings "
        "FROM scans s "
        "JOIN cloud_connections c ON c.conn_id = s.conn_id "
        "JOIN scan_summaries ss ON ss.scan_id = s.scan_id "
        "WHERE s.tenant_id = CAST(:tid AS UUID) "
        "  AND s.status IN ('completed', 'partial') "
        "ORDER BY s.started_at DESC LIMIT 10",
        [tid],
    )
    scan_rows = list(reversed(scan_rows))  # oldest -> newest
    if not scan_rows:
        return _resp(200, {"scans": [], "open_by_severity": [],
                           "framework_pass_rate": {}, "flow": [], "posture": []})

    window_ids = [_claim(r[0]) for r in scan_rows]
    scans = [{"scan_id": _claim(r[0]), "started_at": _claim(r[1]),
              "tier": _claim(r[4]), "cloud": _claim(r[5])} for r in scan_rows]
    ids_param = {"name": "ids", "value": _uuid_array(window_ids)}

    # 2. Open-by-severity (fail/partial) per scan.
    sev_by_scan: dict[str, dict] = {}
    for r in _q(
        "SELECT snap.scan_id::text, snap.severity, COUNT(*) "
        "FROM findings_snapshots snap "
        "WHERE snap.tenant_id = CAST(:tid AS UUID) "
        "  AND snap.status IN ('fail','partial') "
        "  AND snap.scan_id = ANY(CAST(:ids AS UUID[])) "
        "GROUP BY 1, 2",
        [tid, ids_param],
    ):
        sid, sev, n = _claim(r[0]), _claim(r[1]), _claim(r[2])
        bucket = sev_by_scan.setdefault(sid, {})
        if sev in _WEIGHTS:
            bucket[sev] = int(n or 0)
    open_by_severity = [
        {"scan_id": sid, **{s: sev_by_scan.get(sid, {}).get(s, 0) for s in _SEVS}}
        for sid in window_ids
    ]

    # 3. Framework pass-rate (score_pct) per scan.
    fw_by_scan: dict[str, dict] = {}
    for r in _q(
        "SELECT scan_id::text, by_framework::text FROM scan_summaries "
        "WHERE scan_id = ANY(CAST(:ids AS UUID[]))",
        [ids_param],
    ):
        sid = _claim(r[0])
        try:
            fw_by_scan[sid] = json.loads(_claim(r[1]) or "{}")
        except (TypeError, ValueError):
            fw_by_scan[sid] = {}
    frameworks = sorted({fw for d in fw_by_scan.values() for fw in d})
    framework_pass_rate = {
        fw: [{"scan_id": sid, "pct": fw_by_scan.get(sid, {}).get(fw, {}).get("score_pct", 0.0)}
             for sid in window_ids if fw in fw_by_scan.get(sid, {})]
        for fw in frameworks
    }

    # 4. Opened/closed flow per scan.
    flow_by_scan: dict[str, dict] = {}
    for r in _q(
        "SELECT scan_id::text, opened_count, closed_count FROM scan_summaries "
        "WHERE scan_id = ANY(CAST(:ids AS UUID[]))",
        [ids_param],
    ):
        flow_by_scan[_claim(r[0])] = {"opened": int(_claim(r[1]) or 0),
                                      "closed": int(_claim(r[2]) or 0)}
    flow = [{"scan_id": sid, "opened": flow_by_scan.get(sid, {}).get("opened", 0),
             "closed": flow_by_scan.get(sid, {}).get("closed", 0)} for sid in window_ids]

    return _resp(200, {
        "scans":               scans,
        "open_by_severity":    open_by_severity,
        "framework_pass_rate": framework_pass_rate,
        "flow":                flow,
        "posture":             posture_series(open_by_severity),
    })
