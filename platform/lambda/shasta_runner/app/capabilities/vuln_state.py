"""Deep-tier capability: vulnerability state via Amazon Inspector.

Pulls ACTIVE package-vulnerability findings from Inspector (`inspector2`)
for one region and emits them as posture findings — the exploitable-CVE
layer that makes a Deep scan out-produce a Medium one. Gated to the Deep
tier via `ScanPlan.run_capabilities` (see scan_policy.py).

Inspector must be enabled in the account + region. If it isn't (or the
role can't reach it), we return no findings and let the scan continue —
a disabled optional service is not a scan failure. The scan_pipeline also
wraps every unit in try/except, so a hard error is recorded in the
coverage map rather than aborting the scan; here we additionally swallow
the common "not enabled" ClientErrors so they don't even show as a unit
error.

One Inspector finding == one (CVE, resource). To keep that grain through
the writer's upsert key (tenant, conn, check_id, resource_arn, region),
the CVE id goes into `check_id` (`aws-inspector-<vulnid>`) and the
affected resource ARN into `resource_arn`. A re-scan refreshes each
CVE-on-resource row in place.
"""
from __future__ import annotations

from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from aws_config import SCAN_BOTO_CONFIG
from detectors.base import FindingEmission

_CAPABILITY_ID = "capability.vuln_state"

# Inspector severity -> our findings.severity enum.
_SEVERITY = {
    "CRITICAL":      "critical",
    "HIGH":          "high",
    "MEDIUM":        "medium",
    "LOW":           "low",
    "INFORMATIONAL": "info",
    "UNTRIAGED":     "info",
}

# Every Inspector package-vuln finding satisfies the same control families.
# Framework-key naming matches framework_map.py (fedramp / pci_dss).
_FRAMEWORKS = {"fedramp": ["RA-5", "SI-2"], "pci_dss": ["6.3.3"]}


def run_vuln_state_for_region(session, region: str, *,
                              account_id: str, tenant_id: str) -> dict:
    """Return {entities, edges, findings} of Inspector package-vuln findings
    for `region`. Empty (never raises) when Inspector is unavailable."""
    client = session.client("inspector2", config=SCAN_BOTO_CONFIG)
    findings: list[FindingEmission] = []
    try:
        paginator = client.get_paginator("list_findings")
        pages = paginator.paginate(filterCriteria={
            "findingType":   [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
            "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
        })
        for page in pages:
            for raw in page.get("findings", []):
                emission = _to_finding(raw, region, tenant_id)
                if emission is not None:
                    findings.append(emission)
    except (ClientError, BotoCoreError) as e:
        # AccessDenied / ResourceNotFound / Validation → Inspector not enabled
        # here. Log and yield nothing; the scan carries on.
        print(f"vuln_state[{region}]: Inspector unavailable, skipping ({e})")
        return {"entities": [], "edges": [], "findings": []}

    print(f"vuln_state[{region}]: {len(findings)} package-vuln findings")
    return {"entities": [], "edges": [], "findings": findings}


def _to_finding(raw: dict[str, Any], region: str, tenant_id: str) -> FindingEmission | None:
    resources = raw.get("resources") or []
    res = resources[0] if resources else {}
    resource_arn = res.get("id")
    if not resource_arn:
        return None  # nothing to hang the finding on

    pvd = raw.get("packageVulnerabilityDetails") or {}
    vuln_id = pvd.get("vulnerabilityId")
    if not vuln_id:
        # Fall back to the finding ARN's suffix so the check_id stays unique.
        vuln_id = (raw.get("findingArn") or "").rsplit("/", 1)[-1] or "unknown"

    severity = _SEVERITY.get((raw.get("severity") or "").upper(), "info")
    title = (raw.get("title") or vuln_id)[:500]
    remediation = (((raw.get("remediation") or {}).get("recommendation") or {}).get("text")) or ""
    description = (raw.get("description") or remediation)[:2000]

    evidence = {
        "version": "0.1",
        "inspector": {
            "finding_arn":       raw.get("findingArn"),
            "vulnerability_id":  vuln_id,
            "inspector_score":   raw.get("inspectorScore"),
            "exploit_available": raw.get("exploitAvailable"),
            "fix_available":     raw.get("fixAvailable"),
            "cvss":              pvd.get("cvss"),
            "source":            pvd.get("source"),
            "source_url":        pvd.get("sourceUrl"),
            "reference_urls":    pvd.get("referenceUrls"),
            "related_vulnerabilities": pvd.get("relatedVulnerabilities"),
            "vulnerable_packages": [
                {"name": p.get("name"), "version": p.get("version"),
                 "arch": p.get("arch"), "fixed_in_version": p.get("fixedInVersion"),
                 "remediation": p.get("remediation")}
                for p in (pvd.get("vulnerablePackages") or [])
            ],
            "remediation": remediation[:2000] or None,
        },
    }

    return FindingEmission(
        tenant_id=tenant_id,
        finding_type=f"aws-inspector-{vuln_id}",
        severity=severity,
        title=title,
        description=description,
        subject_entity_kind=None,          # left unlinked in Slice 2
        subject_entity_natural_key=None,
        subject_type=res.get("type"),      # e.g. AWS_EC2_INSTANCE
        subject_ref=resource_arn[:500],
        evidence_packet=evidence,
        confidence="high",
        frameworks=_FRAMEWORKS,
        domain="cloud",
        status="fail",
        region=res.get("region") or region,
    )
