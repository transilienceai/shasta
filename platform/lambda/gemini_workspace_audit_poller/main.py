"""Gemini Workspace Reports API audit poller.

EventBridge-scheduled (every 5 min). Loops over active Workspace
connectors (tenant_bot_connectors WHERE oauth_provider='google_workspace'),
decrypts the stored access token, queries the Workspace Admin SDK
Reports API for Gemini activities since the per-bot cursor, normalizes
each item to an EventBridge entry, and publishes to the CENTRAL event
bus (so FanToRouter picks them up and feeds the event_router).

v1 limitation: token refresh is NOT implemented here. If the stored
access token is expired/revoked, _fetch_activities raises
WorkspaceAuthFailed (401/403) and the bot is marked status='auth_failed'.
Re-authorize via the connectors flow to recover. This is acceptable for
the demo cadence — refresh-on-401 can be layered on without changing
the published-event contract.
"""
from __future__ import annotations
import json
import os
import urllib.error
import urllib.parse
import urllib.request

import boto3

# Import the concrete submodule rather than the package — `mcp_oauth/__init__.py`
# transitively imports the Slack provider (which needs `requests`); we don't
# want that dep tree in this Lambda. The crypto module is pure-stdlib + Fernet.
from mcp_oauth.crypto import decrypt_token  # noqa: E402

from gemini_workspace_audit_poller import normalize


rds_data = boto3.client("rds-data")
DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ.get("DB_NAME", "ciso_copilot")

# Without EventBusName per Entry, put_events defaults to the 'default' bus
# and bypasses the central-bus FanToRouter rule — events never reach the
# event_router. The bus NAME (not ARN) is the field that PutEvents accepts,
# so split the ARN. Same fix that retrofitted the Vertex poller.
CENTRAL_EVENT_BUS_ARN = os.environ.get("CENTRAL_EVENT_BUS_ARN", "")
_BUS_NAME = CENTRAL_EVENT_BUS_ARN.split("/")[-1] if CENTRAL_EVENT_BUS_ARN else None


# Reports API base — Gemini activities for ALL users in the customer.
# "users/all" is the only valid principal for application-wide Gemini
# audit reports (per Admin SDK docs).
#
# Application name MUST be `gemini_in_workspace_apps` (the canonical
# name for Gemini side-panel usage across Docs/Gmail/Sheets/Slides/
# Meet/Drive). Plain `gemini` returns HTTP 400 "Bad Request" — Google
# doesn't accept it as an app name for the Reports API.
_REPORTS_BASE = (
    "https://admin.googleapis.com/admin/reports/v1/activity"
    "/users/all/applications/gemini_in_workspace_apps"
)
_BATCH = 10
_PAGE_LIMIT = 20  # 20 pages × 1000 results = up to 20k events per tick


class WorkspaceAuthFailed(Exception):
    """Reports API returned 401/403. The stored token is bad — mark the
    connector auth_failed and stop polling it until re-authorized."""


def _db():
    """Thin cursor-like wrapper for the Aurora Data API. Returns an object
    that exposes `.execute(sql, params).fetchall()` and `.fetchone()`.
    Test fixture monkeypatches this whole function."""
    class _Cursor:
        def __init__(self) -> None:
            self._records: list = []
            self._columns: list[str] = []
        def execute(self, sql: str, params: list | None = None) -> "_Cursor":
            resp = rds_data.execute_statement(
                resourceArn=DB_CLUSTER_ARN, secretArn=DB_SECRET_ARN, database=DB_NAME,
                sql=sql, parameters=params or [], includeResultMetadata=True,
            )
            self._records = resp.get("records") or []
            self._columns = [c["name"] for c in (resp.get("columnMetadata") or [])]
            return self
        def fetchall(self) -> list[dict]:
            return [self._row(r) for r in self._records]
        def fetchone(self) -> dict | None:
            return self._row(self._records[0]) if self._records else None
        def _row(self, row: list) -> dict:
            out: dict = {}
            for col, cell in zip(self._columns, row):
                if cell.get("isNull"):
                    out[col] = None
                else:
                    out[col] = next(iter(cell.values()))
            return out
    return _Cursor()


def _eventbridge():
    """Returns a fresh boto3 events client. Test fixture monkeypatches this."""
    return boto3.client("events")


def _put_events(eb, batch: list[dict]) -> None:
    """Publish to the central bus. Per boto3 PutEvents docs, EventBusName
    is a *per-entry* field — not a top-level parameter. Without it the
    entry lands on the 'default' bus and bypasses FanToRouter."""
    if _BUS_NAME:
        for entry in batch:
            entry["EventBusName"] = _BUS_NAME
    eb.put_events(Entries=batch)


def _fetch_activities(*, access_token: str, since: str | None,
                      page_token: str | None) -> tuple[list, str | None]:
    """Call Reports API once. Returns (items, next_page_token).

    Raises WorkspaceAuthFailed on 401/403 so the caller can mark the bot
    auth_failed. Other HTTP errors bubble up.
    """
    qs: dict = {"maxResults": "1000"}
    if since:
        qs["startTime"] = since
    if page_token:
        qs["pageToken"] = page_token
    url = f"{_REPORTS_BASE}?{urllib.parse.urlencode(qs)}"
    req = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {access_token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            try:
                detail = e.read()[:200].decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                detail = ""
            raise WorkspaceAuthFailed(f"http {e.code}: {detail}") from e
        raise
    return body.get("items", []) or [], body.get("nextPageToken")


def _poll_connector(conn: dict) -> None:
    access_token = decrypt_token(conn["access_token_enc"], conn["access_data_key_ct"])
    tenant_id = str(conn["tenant_id"])
    workspace_id = conn.get("vendor_workspace_id") or "unknown"
    cursor = conn.get("cursor")

    eb = _eventbridge()
    batch: list[dict] = []
    latest_time = cursor
    page_token = None
    pages = 0

    try:
        while True:
            items, page_token = _fetch_activities(
                access_token=access_token, since=cursor, page_token=page_token,
            )
            for activity in items:
                ts = (activity.get("id") or {}).get("time")
                if ts and (latest_time is None or ts > latest_time):
                    latest_time = ts
                batch.append(normalize.to_eventbridge(
                    activity, tenant_id=tenant_id, workspace_id=workspace_id,
                ))
                if len(batch) >= _BATCH:
                    _put_events(eb, batch)
                    batch = []
            pages += 1
            if pages >= _PAGE_LIMIT or not page_token:
                if pages >= _PAGE_LIMIT and page_token:
                    print(f"[gemini_workspace_audit_poller] "
                          f"bot={conn.get('bot_id')} page bound "
                          f"({_PAGE_LIMIT}) hit; resume next tick")
                break
        if batch:
            _put_events(eb, batch)
        _update_progress(conn["bot_id"], cursor=latest_time)
    except WorkspaceAuthFailed as e:
        _mark_auth_failed(conn["bot_id"], str(e))
        raise


def _update_progress(bot_id: str, *, cursor: str | None) -> None:
    _db().execute(
        """
        UPDATE tenant_bot_connectors
        SET cursor         = :cursor,
            last_polled_at = now(),
            last_event_at  = COALESCE(CAST(:cursor AS TIMESTAMPTZ), last_event_at)
        WHERE bot_id = CAST(:bid AS UUID)
        """,
        [
            {"name": "bid",    "value": {"stringValue": str(bot_id)}},
            {"name": "cursor", "value": ({"stringValue": cursor} if cursor
                                          else {"isNull": True})},
        ],
    )


def _mark_auth_failed(bot_id: str, error: str) -> None:
    _db().execute(
        """
        UPDATE tenant_bot_connectors
        SET status = 'auth_failed',
            last_error = :err
        WHERE bot_id = CAST(:bid AS UUID)
        """,
        [
            {"name": "bid", "value": {"stringValue": str(bot_id)}},
            {"name": "err", "value": {"stringValue": error[:200]}},
        ],
    )


def handler(_event, _context):
    """EventBridge cron entrypoint."""
    connectors = _db().execute(
        """
        SELECT bot_id, tenant_id, vendor_workspace_id,
               access_token_enc, access_data_key_ct, cursor
        FROM tenant_bot_connectors
        WHERE oauth_provider = 'google_workspace' AND status = 'active'
        """
    ).fetchall()

    for conn in connectors:
        try:
            _poll_connector(conn)
        except WorkspaceAuthFailed:
            # Already marked auth_failed inside _poll_connector. Log and
            # continue so other bots still get polled this tick.
            print(f"[gemini_workspace_audit_poller] bot={conn.get('bot_id')} "
                  f"auth_failed")
        except Exception as e:  # noqa: BLE001
            # One bad connector must not stop the others. EventBridge will
            # retry on the next 5-min tick.
            print(f"[gemini_workspace_audit_poller] bot={conn.get('bot_id')} "
                  f"unexpected: {type(e).__name__}: {e}")
