"""Cloud Audit Log entry → EventBridge entry.

Each protoPayload.methodName has the shape
`google.cloud.aiplatform.v1.EndpointService.UpdateEndpoint`. We keep
only the last segment to produce a `gcp.vertex.<Method>` event name —
e.g. `gcp.vertex.UpdateEndpoint`. The full method name is preserved
in `raw_event` so downstream consumers can disambiguate if needed.
"""
from __future__ import annotations
import json


def _short_method(full: str) -> str:
    """google.cloud.aiplatform.v1.EndpointService.UpdateEndpoint → UpdateEndpoint."""
    if not full:
        return "unknown"
    return full.split(".")[-1]


def to_eventbridge(log_entry: dict, *, tenant_id: str, project_id: str) -> dict:
    proto = log_entry.get("protoPayload") or {}
    method = proto.get("methodName") or ""
    actor = (proto.get("authenticationInfo") or {}).get("principalEmail", "unknown")
    resource_name = proto.get("resourceName", "unknown")

    detail = {
        "tenant_id":       tenant_id,
        "event_id":        log_entry.get("insertId"),
        "event_name":      f"gcp.vertex.{_short_method(method)}",
        "event_time":      log_entry.get("timestamp"),
        "actor_principal": actor,
        "resource_arn":    f"gcp://project/{project_id}/{resource_name}",
        "raw_event":       log_entry,
    }
    return {
        "Source":     "transilience.gcp.vertex",
        "DetailType": "Vertex Audit Activity",
        "Detail":     json.dumps(detail),
    }
