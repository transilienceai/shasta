"""Nightly retention pruner — keeps the last 10 completed/partial scans
per tenant in scan_summaries + findings_snapshots.

Idempotent: re-running with the same state is a no-op.

Spec: docs/superpowers/specs/2026-06-13-scan-history-picker-design.md §5.6
"""
from __future__ import annotations

import os

import boto3

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

KEEP_N = 10
_rds = boto3.client("rds-data")


def _claim(rec):
    if rec is None or rec.get("isNull"):
        return None
    return rec.get("stringValue") or rec.get("longValue")


def _exec(sql: str, params: list[dict] | None = None) -> list:
    resp = _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql, parameters=params or [],
    )
    return resp.get("records", [])


def _list_tenants_with_snapshots() -> list[str]:
    rows = _exec("SELECT DISTINCT tenant_id::text FROM scan_summaries")
    return [_claim(r[0]) for r in rows if _claim(r[0])]


def _top_n_scan_ids(tenant_id: str, n: int) -> list[str]:
    rows = _exec(
        "SELECT scan_id::text FROM scans "
        "WHERE tenant_id = CAST(:tid AS UUID) "
        "  AND status IN ('completed', 'partial') "
        "ORDER BY started_at DESC LIMIT :n",
        params=[
            {"name": "tid", "value": {"stringValue": tenant_id}},
            {"name": "n",   "value": {"longValue": n}},
        ],
    )
    return [_claim(r[0]) for r in rows if _claim(r[0])]


def _prune(tenant_id: str, keep_ids: list[str]) -> int:
    """Delete rows for scan_ids NOT in keep_ids. Returns count of
    scan_summaries rows deleted."""
    if not keep_ids:
        return 0
    # Postgres array literal: '{uuid1,uuid2,uuid3}'
    keep_uuid_array = "{" + ",".join(keep_ids) + "}"

    # Delete findings_snapshots first (the larger table). Then summaries
    # with RETURNING so we can count deletions.
    _exec(
        "DELETE FROM findings_snapshots "
        "WHERE tenant_id = CAST(:tid AS UUID) "
        "  AND scan_id NOT IN ("
        "    SELECT UNNEST(CAST(:keep AS UUID[]))"
        "  )",
        params=[
            {"name": "tid",  "value": {"stringValue": tenant_id}},
            {"name": "keep", "value": {"stringValue": keep_uuid_array}},
        ],
    )
    rows = _exec(
        "DELETE FROM scan_summaries "
        "WHERE tenant_id = CAST(:tid AS UUID) "
        "  AND scan_id NOT IN ("
        "    SELECT UNNEST(CAST(:keep AS UUID[]))"
        "  ) "
        "RETURNING scan_id::text",
        params=[
            {"name": "tid",  "value": {"stringValue": tenant_id}},
            {"name": "keep", "value": {"stringValue": keep_uuid_array}},
        ],
    )
    return len(rows)


def handler(event: dict, context) -> dict:
    tenants = _list_tenants_with_snapshots()
    total_pruned = 0
    for tid in tenants:
        keep_ids = _top_n_scan_ids(tid, KEEP_N)
        if len(keep_ids) < KEEP_N:
            continue   # nothing to prune
        total_pruned += _prune(tid, keep_ids)
    print(f"pruned snapshots for {len(tenants)} tenants, "
          f"{total_pruned} scan_summaries rows removed")
    return {"tenants": len(tenants), "pruned": total_pruned}
