"""reconcile_closures — auto-close fixed/removed findings at end-of-scan.

Pure diff (`compute_closures`) + a DB wrapper (`reconcile_closures`, a later
task) run inside the scanner's open transaction, right after write_scan_snapshot.

Spec: docs/superpowers/specs/2026-06-25-findings-closure-trending-design.md
"""
from __future__ import annotations

# A finding the user must act on.
_OPEN = ("fail", "partial")


def _covered(region, scope: dict) -> bool:
    """True if the finding's locus was within what the scan actually scanned.
    Region-less (global) findings count as covered. An empty scope means full
    enumeration -> covered. scope = {regions:[], subscriptions:[], projects:[]}."""
    if not region:
        return True
    buckets = ((scope.get("regions") or [])
               + (scope.get("subscriptions") or [])
               + (scope.get("projects") or []))
    return (not buckets) or (region in buckets)


def compute_closures(prev_open: dict, current: dict, scope: dict,
                     scan_complete: bool):
    """Diff the previous scan's open findings against this scan's snapshot.

    prev_open:     {finding_id: region|None} open (fail/partial) in prev scan.
    current:       {finding_id: status} every finding in THIS scan's snapshot.
    scope:         this scan's coverage map (scans.scope).
    scan_complete: this scan finished cleanly (status not partial/failed).

    Returns (close_ids: list[str], opened: int, closed: int).
    """
    close_ids = []
    for fid, region in prev_open.items():
        st = current.get(fid)
        if st == "pass":
            close_ids.append(fid)                       # fixed, re-evaluated
        elif st is None and scan_complete and _covered(region, scope):
            close_ids.append(fid)                       # gone, and the scan looked
        # still fail/partial -> stays open
    prev_ids = set(prev_open)
    opened = sum(1 for fid, st in current.items()
                 if st in _OPEN and fid not in prev_ids)
    return close_ids, opened, len(close_ids)


import json
import os
import boto3

_rds = boto3.client("rds-data")
DB_CLUSTER_ARN = os.environ.get("DB_CLUSTER_ARN", "")
DB_SECRET_ARN  = os.environ.get("DB_SECRET_ARN", "")
DB_NAME        = os.environ.get("DB_NAME", "")


def _q(tx, sql, params=None):
    return _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        transactionId=tx, sql=sql, parameters=params or [],
    )


def reconcile_closures(tx: str, *, tenant_id: str, scan_id: str):
    """Diff this scan vs the previous snapshotted scan for the same connection,
    set resolved_at on closed findings, and stamp opened/closed onto
    scan_summaries. Enrolls in the caller's open transaction `tx`.
    Returns (opened, closed)."""
    cur = _q(tx,
        "SELECT conn_id::text, scope::text, status, finished_at::text "
        "FROM scans WHERE scan_id = CAST(:s AS UUID)",
        [{"name": "s", "value": {"stringValue": scan_id}}],
    ).get("records") or []
    if not cur:
        return (0, 0)
    conn_id  = cur[0][0].get("stringValue")
    scope    = json.loads(cur[0][1].get("stringValue") or "{}")
    status   = cur[0][2].get("stringValue") or ""
    finished = cur[0][3].get("stringValue")

    prev_rows = _q(tx,
        "SELECT s.scan_id::text FROM scans s "
        "JOIN scan_summaries ss ON ss.scan_id = s.scan_id "
        "WHERE s.conn_id = CAST(:c AS UUID) AND s.scan_id <> CAST(:s AS UUID) "
        "ORDER BY s.started_at DESC LIMIT 1",
        [{"name": "c", "value": {"stringValue": conn_id}},
         {"name": "s", "value": {"stringValue": scan_id}}],
    ).get("records") or []
    prev_id = prev_rows[0][0].get("stringValue") if prev_rows else None

    prev_open = {}
    if prev_id:
        for r in _q(tx,
            "SELECT finding_id::text, region FROM findings_snapshots "
            "WHERE scan_id = CAST(:p AS UUID) AND status IN ('fail','partial')",
            [{"name": "p", "value": {"stringValue": prev_id}}],
        ).get("records") or []:
            prev_open[r[0].get("stringValue")] = r[1].get("stringValue")  # None if isNull

    current = {}
    for r in _q(tx,
        "SELECT finding_id::text, status FROM findings_snapshots "
        "WHERE scan_id = CAST(:s AS UUID)",
        [{"name": "s", "value": {"stringValue": scan_id}}],
    ).get("records") or []:
        current[r[0].get("stringValue")] = r[1].get("stringValue")

    scan_complete = status not in ("partial", "failed")
    close_ids, opened, closed = compute_closures(prev_open, current, scope, scan_complete)

    if close_ids:
        _q(tx,
            "UPDATE findings SET resolved_at = CAST(:ts AS TIMESTAMPTZ) "
            "WHERE tenant_id = CAST(:t AS UUID) "
            "  AND finding_id = ANY(CAST(:ids AS UUID[])) "
            "  AND resolved_at IS NULL",
            [{"name": "ts",  "value": {"stringValue": finished} if finished else {"isNull": True}},
             {"name": "t",   "value": {"stringValue": tenant_id}},
             {"name": "ids", "value": {"stringValue": "{" + ",".join(close_ids) + "}"}}],
        )

    _q(tx,
        "UPDATE scan_summaries SET opened_count = :o, closed_count = :c "
        "WHERE scan_id = CAST(:s AS UUID)",
        [{"name": "o", "value": {"longValue": opened}},
         {"name": "c", "value": {"longValue": closed}},
         {"name": "s", "value": {"stringValue": scan_id}}],
    )
    return (opened, closed)
