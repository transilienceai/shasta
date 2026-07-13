"""GET /ai/summary — AI-touching findings aggregated for the /ai view.

A finding is AI-touching iff:
  - Any key in findings.frameworks equals one of the AI-framework
    keys (nist_ai_rmf, iso_42001, soc2_ai, eu_ai_act, nist_ai_600_1,
    owasp_llm_top10, owasp_agentic, mitre_atlas), OR
  - The associated entity carries an AI domain/kind (joined via
    findings.subject_entity_id -> entities.id), OR
  - The finding's evidence_packet JSONB has is_ai=true.

This module evaluates the predicate inside SQL — it is faster than
pulling rows into Python and lets the DB index the JSONB lookups.

Response shape:
  {
    "score":        {"fail": int, "partial": int, "pass": int},
    "by_source":    {"aws": int, "azure": int, "code": int, "entra": int},
    "by_framework": {<fw>: {"fail": int, "partial": int, "pass": int}},
    "top_people":   [{"email": str, "fail": int, "partial": int, "sources": [str]}]
  }

Schema notes (verified against the live Aurora schema 2026-05-22):
  - entities.id is the PK (not entity_id) — join uses e.id.
  - findings has no `attributes` column; per-finding metadata lives in
    `evidence_packet` (JSONB). is_ai / commit_author_email /
    iam_owner_email / entra_upn keys live there once the writers populate
    them (Task 7).
"""
from __future__ import annotations

import json
import os

import boto3

from framework_meta import ai_family_meta

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]

rds_data = boto3.client("rds-data")

_AI_FRAMEWORKS = (
    "nist_ai_rmf", "iso_42001", "soc2_ai", "eu_ai_act",
    "nist_ai_600_1", "owasp_llm_top10", "owasp_agentic", "mitre_atlas",
)

# Kinds the per-person view treats as AI-touching when joining entities.
# Keeping this list in code (not the DB) so deploys carry the truth.
_AI_RESOURCE_KINDS = (
    "bedrock_model", "bedrock_guardrail", "sagemaker_endpoint",
    "sagemaker_model", "sagemaker_training_job", "comprehend_endpoint",
    "lambda_ai_function",
    "azure_openai_deployment", "azure_ml_workspace", "cognitive_service",
    "vertex_endpoint",  # reserved for GCP-AI sub-project
    "ai_saas_app", "ai_code_finding",
    "ai_user_signin", "ai_api_key", "ai_org_member", "ai_project",
    "ai_provider_org",
    # Code-scanner entity kinds (platform/lambda/ai_scanner/detectors/).
    # These are caught today by the e.domain = 'ai' disjunct, but listing
    # them explicitly keeps the allowlist honest.
    "ai_agent", "ai_embedding", "ai_framework", "ai_mcp_server",
    "ai_model", "ai_prompt", "ai_tool", "ai_vector_db",
)

# Shared SQL fragment: a finding is AI-touching.
# Uses ?| (jsonb has any of) for framework keys. Entity joins are LEFT
# JOIN because some findings have no subject entity.
_IS_AI_TOUCHING = """
  (
    f.frameworks ?| ARRAY[{fws}]
    OR e.domain = 'ai'
    OR e.kind = ANY(ARRAY[{kinds}])
    OR (f.evidence_packet ->> 'is_ai') = 'true'
  )
""".format(
    fws   = ", ".join(f"'{k}'" for k in _AI_FRAMEWORKS),
    kinds = ", ".join(f"'{k}'" for k in _AI_RESOURCE_KINDS),
)


def handler(event: dict, context) -> dict:
    tenant_id = _resolve_tenant_id(event)
    if not tenant_id:
        return _resp(401, {"error": "no_tenant"})

    score        = _query_score(tenant_id)
    by_source    = _query_by_source(tenant_id)
    by_framework = _query_by_framework(tenant_id)
    top_people   = _query_top_people(tenant_id)

    body = {
        "score":           score,
        "by_source":       by_source,
        "by_framework":    by_framework,
        "top_people":      top_people,
        "frameworks_meta": ai_family_meta(),
    }
    # Slice 2: vertex_activity block from GCP Vertex audit poller
    body["vertex_activity"] = _activity_block(
        tenant_id=tenant_id, source="gcp-vertex-audit", check_id_prefix="gcp_vertex_",
    )
    # Slice 3: workspace_gemini_activity block from Gemini Workspace audit poller
    body["workspace_gemini_activity"] = _activity_block(
        tenant_id=tenant_id, source="workspace-gemini-audit",
        check_id_prefix="workspace_gemini_",
    )
    return _resp(200, body)


def _query_score(tenant_id: str) -> dict:
    sql = f"""
        SELECT f.status, COUNT(*)
        FROM findings f
        LEFT JOIN entities e
          ON e.id = f.subject_entity_id
        WHERE f.tenant_id = CAST(:tid AS UUID)
          AND { _IS_AI_TOUCHING }
        GROUP BY f.status
    """
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql,
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )
    counts = {
        r[0].get("stringValue"): int(r[1].get("longValue", 0))
        for r in rs.get("records", [])
    }
    return {
        "fail":    counts.get("fail", 0),
        "partial": counts.get("partial", 0),
        "pass":    counts.get("pass", 0),
    }


def _query_by_source(tenant_id: str) -> dict:
    """Source = cloud_connections.cloud_type for cloud findings; 'code'
    for findings with no cloud connection (the AI-code scanner).

    Counts all AI-touching findings regardless of status. The /ai view's
    by-source row is an inventory indicator, not a work queue — a tenant
    with clean AI posture should still see "where is AI in my estate?"
    """
    sql = f"""
        SELECT COALESCE(c.cloud_type, 'code') AS source, COUNT(*)
        FROM findings f
        LEFT JOIN entities e ON e.id = f.subject_entity_id
        LEFT JOIN cloud_connections c ON c.conn_id = f.conn_id
        WHERE f.tenant_id = CAST(:tid AS UUID)
          AND { _IS_AI_TOUCHING }
        GROUP BY 1
    """
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql,
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )
    raw = {
        r[0].get("stringValue"): int(r[1].get("longValue", 0))
        for r in rs.get("records", [])
    }
    return {
        "aws":   raw.get("aws", 0),
        "azure": raw.get("azure", 0),
        "code":  raw.get("code", 0),
        "entra": raw.get("entra", 0),
    }


def _query_by_framework(tenant_id: str) -> dict:
    """Counts per AI framework per status. Cross-joins jsonb_object_keys
    so a finding tagged with multiple AI frameworks is counted once per
    framework."""
    fws_list = ", ".join(f"'{k}'" for k in _AI_FRAMEWORKS)
    sql = f"""
        SELECT k AS fw, f.status, COUNT(*)
        FROM findings f
        LEFT JOIN entities e ON e.id = f.subject_entity_id
        CROSS JOIN LATERAL jsonb_object_keys(f.frameworks) AS k
        WHERE f.tenant_id = CAST(:tid AS UUID)
          AND k IN ({fws_list})
          AND { _IS_AI_TOUCHING }
        GROUP BY k, f.status
    """
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql,
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )
    out: dict[str, dict[str, int]] = {
        fw: {"fail": 0, "partial": 0, "pass": 0} for fw in _AI_FRAMEWORKS
    }
    for r in rs.get("records", []):
        fw  = r[0].get("stringValue")
        st  = r[1].get("stringValue")
        n   = int(r[2].get("longValue", 0))
        if fw in out and st in out[fw]:
            out[fw][st] = n
    return out


def _query_top_people(tenant_id: str) -> list:
    """Per-person ranking — emails sourced from
        - findings.evidence_packet->>'commit_author_email' (AI code findings)
        - findings.evidence_packet->>'iam_owner_email'     (AWS IAM-tagged AI resources)
        - findings.evidence_packet->>'entra_upn'           (Entra signin findings - S2)
    Top 25 by (fail desc, partial desc).

    Note: until Task 7 wires these keys into the writers, this query
    returns an empty list — which is the correct empty state for the UI.
    """
    sql = f"""
        SELECT
          LOWER(
            COALESCE(
              f.evidence_packet->>'commit_author_email',
              f.evidence_packet->>'iam_owner_email',
              f.evidence_packet->>'entra_upn'
            )
          ) AS person,
          COUNT(*) FILTER (WHERE f.status = 'fail')    AS fail_n,
          COUNT(*) FILTER (WHERE f.status = 'partial') AS partial_n,
          STRING_AGG(
            DISTINCT COALESCE(c.cloud_type, 'code'),
            ',' ORDER BY COALESCE(c.cloud_type, 'code')
          ) AS sources
        FROM findings f
        LEFT JOIN entities e ON e.id = f.subject_entity_id
        LEFT JOIN cloud_connections c ON c.conn_id = f.conn_id
        WHERE f.tenant_id = CAST(:tid AS UUID)
          AND COALESCE(
                f.evidence_packet->>'commit_author_email',
                f.evidence_packet->>'iam_owner_email',
                f.evidence_packet->>'entra_upn'
              ) IS NOT NULL
          AND f.status IN ('fail', 'partial')
          AND { _IS_AI_TOUCHING }
        GROUP BY 1
        ORDER BY fail_n DESC, partial_n DESC
        LIMIT 25
    """
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql,
        parameters=[{"name": "tid", "value": {"stringValue": tenant_id}}],
    )
    out = []
    for r in rs.get("records", []):
        out.append({
            "email":   r[0].get("stringValue"),
            "fail":    int(r[1].get("longValue", 0)),
            "partial": int(r[2].get("longValue", 0)),
            "sources": (r[3].get("stringValue") or "").split(",") if r[3].get("stringValue") else [],
        })
    return out


def _activity_block(*, tenant_id: str, source: str, check_id_prefix: str) -> dict:
    """Build the {total_7d, critical_7d, open_findings, last_event_at} block
    for one audit source. Slices 2 and 3 call this for vertex and
    workspace_gemini respectively.

    Returns ints for the three counts and an ISO-8601 string (or None) for
    last_event_at.
    """
    sql = """
        SELECT
          COUNT(*) FILTER (
            WHERE fired_at > now() - INTERVAL '7 days'
          ) AS total_7d,
          COUNT(*) FILTER (
            WHERE fired_at > now() - INTERVAL '7 days' AND severity = 'critical'
          ) AS critical_7d,
          (SELECT COUNT(*) FROM findings
            WHERE tenant_id = CAST(:tid AS UUID)
              AND check_id LIKE :pattern
              AND status = 'fail') AS open_findings,
          MAX(fired_at)::text AS last_event_at
        FROM events
        WHERE tenant_id = CAST(:tid AS UUID) AND source = :source
    """
    rs = rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
        sql=sql,
        parameters=[
            {"name": "tid",     "value": {"stringValue": tenant_id}},
            {"name": "source",  "value": {"stringValue": source}},
            {"name": "pattern", "value": {"stringValue": f"{check_id_prefix}%"}},
        ],
    )
    records = rs.get("records") or []
    if not records:
        return {"total_7d": 0, "critical_7d": 0, "open_findings": 0, "last_event_at": None}
    row = records[0]
    return {
        "total_7d":      int(row[0].get("longValue") or 0),
        "critical_7d":   int(row[1].get("longValue") or 0),
        "open_findings": int(row[2].get("longValue") or 0),
        "last_event_at": row[3].get("stringValue"),  # None when isNull=True
    }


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
        "headers":    {"content-type": "application/json",
                       "access-control-allow-origin": "*"},
        "body":       json.dumps(body),
    }
