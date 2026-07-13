"""Workspace Reports API → EventBridge entry.

Each Reports API activity record has shape:
  { "id": { "time": "...", "uniqueQualifier": "..." },
    "actor": { "email": "...", "profileId": "..." },
    "events": [ { "name": "...", "type": "..." } ], ... }

We extract the FIRST event from the events[] array. Multi-event records
are rare in the Gemini Reports API but if encountered, the first is the
"primary" event; subsequent events are preserved inside raw_event.
"""
from __future__ import annotations
import json


def to_eventbridge(activity: dict, *, tenant_id: str, workspace_id: str) -> dict:
    events_list = activity.get("events") or []
    event_name = (events_list[0].get("name") if events_list else None) or "unknown"
    actor = (activity.get("actor") or {}).get("email", "unknown")
    id_obj = activity.get("id") or {}
    detail = {
        "tenant_id":       tenant_id,
        "event_id":        id_obj.get("uniqueQualifier"),
        "event_name":      f"workspace.gemini.{event_name}",
        "event_time":      id_obj.get("time"),
        "actor_principal": actor,
        "resource_arn":    f"google-workspace://customer/{workspace_id}/gemini",
        "raw_event":       activity,
    }
    return {
        "Source":     "transilience.workspace.gemini",
        "DetailType": "Gemini Workspace Activity",
        "Detail":     json.dumps(detail),
    }
