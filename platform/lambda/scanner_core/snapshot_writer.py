"""snapshot_writer — per-scan summary + per-finding-snapshot row writer.

Called by every scanner inside its open RDS Data API transaction. The
caller passes its `tx` id so all writes enroll atomically with the
findings/entities/edges/_update_scan writes already in the same tx.

Spec: docs/superpowers/specs/2026-06-13-scan-history-picker-design.md §5.2
"""
from __future__ import annotations

import json
import os
from collections import Counter
from typing import Iterable

import boto3

_rds = boto3.client("rds-data")
DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

# batch_execute_statement has a 25-stmt / 1MB cap; stay safely under it.
_CHUNK = 20

# The five legal `findings.status` values per platform/sql/002_phase_a.sql.
# `by_control` buckets ALWAYS include all five keys (zero-filled) so
# downstream consumers can index without presence checks.
_STATUS_KEYS = ("fail", "pass", "partial", "not_assessed", "not_applicable")


def _aggregate(findings: Iterable[dict]) -> dict:
    """Return {by_severity, by_status, by_cloud, by_framework, total_findings}.

    by_framework is CONTROL-grained: mirrors compliance_summary's score_pct
    math (any-fail control → failing; else any-pass → passing).

    Each finding dict has keys: finding_id, severity, status, check_id,
    cloud (optional), resource_arn (optional), region (optional),
    frameworks (dict {fw_id: [control_ids...]}).
    """
    sev_counts = Counter()
    st_counts  = Counter()
    cl_counts  = Counter()
    fw_ctrl: dict[str, dict[str, Counter]] = {}
    total = 0

    for f in findings:
        total += 1
        sev_counts[f["severity"]] += 1
        st_counts[f["status"]] += 1
        if f.get("cloud"):
            cl_counts[f["cloud"]] += 1
        for fw_id, control_ids in (f.get("frameworks") or {}).items():
            controls = fw_ctrl.setdefault(fw_id, {})
            for cid in (control_ids or []):
                bucket = controls.setdefault(cid, Counter())
                bucket[f["status"]] += 1

    by_framework: dict[str, dict] = {}
    for fw_id, controls in fw_ctrl.items():
        passing = failing = 0
        by_control_out = {}
        for cid, counts in controls.items():
            # Zero-fill all five status keys so the shape is stable.
            zero_filled = {k: counts.get(k, 0) for k in _STATUS_KEYS}
            by_control_out[cid] = zero_filled
            if zero_filled["fail"] > 0:
                failing += 1
            elif zero_filled["pass"] > 0:
                passing += 1
        assessed = passing + failing
        score_pct = round(passing / assessed * 100, 1) if assessed else 0.0
        by_framework[fw_id] = {
            "by_control": by_control_out,
            "total":      len(controls),
            "passing":    passing,
            "failing":    failing,
            "score_pct":  score_pct,
        }

    return {
        "by_severity":    dict(sev_counts),
        "by_status":      dict(st_counts),
        "by_cloud":       dict(cl_counts),
        "by_framework":   by_framework,
        "total_findings": total,
    }


def write_scan_snapshot(
    tx: str,
    tenant_id: str,
    scan_id: str,
    findings: list[dict],
    entities_count: int = 0,
    edges_count: int = 0,
) -> None:
    """Write the scan_summaries row + bulk findings_snapshots rows
    inside the caller's open transaction `tx`."""
    agg = _aggregate(findings)

    # 1. scan_summaries (one row, idempotent)
    _rds.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        transactionId=tx,
        sql=(
            "INSERT INTO scan_summaries "
            "  (scan_id, tenant_id, by_severity, by_status, by_cloud, "
            "   by_framework, total_findings, total_entities, total_edges) "
            "VALUES (CAST(:sid AS UUID), CAST(:tid AS UUID), "
            "        CAST(:sev AS JSONB), CAST(:st AS JSONB), CAST(:cl AS JSONB), "
            "        CAST(:fw AS JSONB), :total, :ents, :edges) "
            "ON CONFLICT (scan_id) DO NOTHING"
        ),
        parameters=[
            {"name": "sid",   "value": {"stringValue": scan_id}},
            {"name": "tid",   "value": {"stringValue": tenant_id}},
            {"name": "sev",   "value": {"stringValue": json.dumps(agg["by_severity"])}},
            {"name": "st",    "value": {"stringValue": json.dumps(agg["by_status"])}},
            {"name": "cl",    "value": {"stringValue": json.dumps(agg["by_cloud"])}},
            {"name": "fw",    "value": {"stringValue": json.dumps(agg["by_framework"])}},
            {"name": "total", "value": {"longValue": agg["total_findings"]}},
            {"name": "ents",  "value": {"longValue": entities_count}},
            {"name": "edges", "value": {"longValue": edges_count}},
        ],
    )

    # 2. findings_snapshots (N rows, chunked at 20 to stay under the 25-stmt cap)
    if not findings:
        return
    for i in range(0, len(findings), _CHUNK):
        chunk = findings[i:i + _CHUNK]
        _rds.batch_execute_statement(
            resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
            transactionId=tx,
            sql=(
                "INSERT INTO findings_snapshots "
                "  (scan_id, finding_id, tenant_id, severity, status, check_id, "
                "   cloud, resource_arn, region, frameworks) "
                "VALUES (CAST(:sid AS UUID), CAST(:fid AS UUID), CAST(:tid AS UUID), "
                "        :sev, :status, :cid, :cloud, :arn, :region, CAST(:fw AS JSONB)) "
                "ON CONFLICT (scan_id, finding_id) DO NOTHING"
            ),
            parameterSets=[
                [
                    {"name": "sid",    "value": {"stringValue": scan_id}},
                    {"name": "fid",    "value": {"stringValue": f["finding_id"]}},
                    {"name": "tid",    "value": {"stringValue": tenant_id}},
                    {"name": "sev",    "value": {"stringValue": f["severity"]}},
                    {"name": "status", "value": {"stringValue": f["status"]}},
                    {"name": "cid",    "value": {"stringValue": f["check_id"]}},
                    {"name": "cloud",
                     "value": {"isNull": True} if not f.get("cloud")
                              else {"stringValue": f["cloud"]}},
                    {"name": "arn",
                     "value": {"isNull": True} if not f.get("resource_arn")
                              else {"stringValue": f["resource_arn"]}},
                    {"name": "region",
                     "value": {"isNull": True} if not f.get("region")
                              else {"stringValue": f["region"]}},
                    {"name": "fw",
                     "value": {"stringValue": json.dumps(f.get("frameworks") or {})}},
                ]
                for f in chunk
            ],
        )
