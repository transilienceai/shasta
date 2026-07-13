"""Vertex AI Cloud Audit Logs poller.

EventBridge-scheduled (every 5 min). Loops over active GCP connections,
queries Cloud Logging for aiplatform.googleapis.com audit logs since the
per-connection cursor, normalizes each entry to an EventBridge event,
publishes, and updates the cursor on cloud_connections.scope.

The Lambda runs ~once per 5 min. Each tick: 1-N GCP connections × up
to 2000 log entries × put_events in batches of 10.
"""
from __future__ import annotations
import json
import os
import boto3

from gcp_vertex_audit_poller import normalize

rds_data = boto3.client("rds-data")
DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ.get("DB_NAME", "ciso_copilot")
# Without EventBusName per Entry, put_events defaults to the 'default' bus
# and bypasses the central-bus FanToRouter rule — events never reach the
# event_router. The bus NAME (not ARN) is the field that PutEvents accepts.
CENTRAL_EVENT_BUS_ARN = os.environ.get("CENTRAL_EVENT_BUS_ARN", "")
_BUS_NAME = CENTRAL_EVENT_BUS_ARN.split("/")[-1] if CENTRAL_EVENT_BUS_ARN else None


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
            return [self._row_to_dict(r) for r in self._records]
        def fetchone(self) -> dict | None:
            return self._row_to_dict(self._records[0]) if self._records else None
        def _row_to_dict(self, row: list) -> dict:
            out: dict = {}
            for col, cell in zip(self._columns, row):
                if cell.get("isNull"):
                    out[col] = None
                else:
                    out[col] = next(iter(cell.values()))
                # scope is JSONB → returned as string; deserialize for ergonomics
                if col == "scope" and isinstance(out[col], str):
                    try:
                        out[col] = json.loads(out[col])
                    except json.JSONDecodeError:
                        out[col] = {}
            return out
    return _Cursor()


def _eventbridge():
    """Returns a fresh boto3 events client. Test fixture monkeypatches this."""
    return boto3.client("events")


def _build_logging_client(conn_row: dict):
    """Returns a google-cloud-logging client authenticated as the
    connection's WIF service account. Test fixture monkeypatches this.

    Runs on AWS Lambda, so there is no ADC (no metadata server, no
    GOOGLE_APPLICATION_CREDENTIALS). We build external-account credentials
    from the WIF pool + provider + project + SA email stored on the
    connection's scope JSONB by the onboarding flow — same shape the GCP
    scanner uses (shasta_runner_gcp/app/gcp_credential.py).
    """
    from google.cloud import logging_v2
    from google.auth import aws as google_aws

    scope = conn_row.get("scope") or {}
    for k in ("project_id", "project_number", "sa_email", "wif_pool", "wif_provider"):
        if not scope.get(k):
            raise RuntimeError(
                f"scope.{k} missing on cloud_connection {conn_row.get('conn_id')}"
            )

    # Export AWS creds to env so google-auth's AWS external-account source
    # can sign the GetCallerIdentity subject token. On Lambda the container
    # credentials endpoint feeds boto3 automatically; google-auth's AWS
    # source only reads from env vars or EC2 IMDS.
    frozen = boto3.Session().get_credentials().get_frozen_credentials()
    os.environ["AWS_ACCESS_KEY_ID"]     = frozen.access_key
    os.environ["AWS_SECRET_ACCESS_KEY"] = frozen.secret_key
    if frozen.token:
        os.environ["AWS_SESSION_TOKEN"] = frozen.token

    audience = (
        f"//iam.googleapis.com/projects/{scope['project_number']}"
        f"/locations/global/workloadIdentityPools/{scope['wif_pool']}"
        f"/providers/{scope['wif_provider']}"
    )
    info = {
        "type":                              "external_account",
        "audience":                          audience,
        "subject_token_type":                "urn:ietf:params:aws:token-type:aws4_request",
        "service_account_impersonation_url": (
            f"https://iamcredentials.googleapis.com/v1/projects/-"
            f"/serviceAccounts/{scope['sa_email']}:generateAccessToken"
        ),
        "token_url":                         "https://sts.googleapis.com/v1/token",
        "credential_source": {
            "environment_id":                 "aws1",
            "regional_cred_verification_url": (
                "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
            ),
        },
    }
    creds = google_aws.Credentials.from_info(info)
    return logging_v2.Client(credentials=creds, project=scope["project_id"])


_BATCH = 10
_PAGE_LIMIT = 2000


def _put_events(eb, batch: list[dict]) -> None:
    """Publish to the central bus. Per boto3 PutEvents docs, EventBusName
    is a *per-entry* field — not a top-level parameter. Without it the
    entry lands on the 'default' bus and bypasses FanToRouter."""
    if _BUS_NAME:
        for entry in batch:
            entry["EventBusName"] = _BUS_NAME
    eb.put_events(Entries=batch)


def _poll_connection(conn: dict) -> None:
    scope = conn.get("scope") or {}
    project_id = scope.get("project_id")
    if not project_id:
        print(f"[gcp_vertex_audit_poller] conn={conn.get('conn_id')} "
              f"no project_id in scope; skip")
        return

    tenant_id = str(conn["tenant_id"])
    cursor = scope.get("vertex_audit_cursor")

    client = _build_logging_client(conn)
    filter_clauses = [
        'logName=~"projects/.+/logs/cloudaudit.googleapis.com"',
        'protoPayload.serviceName="aiplatform.googleapis.com"',
    ]
    if cursor:
        filter_clauses.append(f'timestamp > "{cursor}"')

    entries = client.list_entries(filter_=" AND ".join(filter_clauses),
                                  page_size=1000, order_by="timestamp asc")

    eb = _eventbridge()
    batch: list[dict] = []
    latest_ts = cursor
    page_count = 0

    for entry in entries:
        log_entry = entry.to_api_repr() if hasattr(entry, "to_api_repr") else entry
        ts = log_entry.get("timestamp")
        if ts and (latest_ts is None or ts > latest_ts):
            latest_ts = ts

        batch.append(normalize.to_eventbridge(log_entry,
                                              tenant_id=tenant_id,
                                              project_id=project_id))
        if len(batch) >= _BATCH:
            _put_events(eb, batch)
            batch = []

        page_count += 1
        if page_count >= _PAGE_LIMIT:
            print(f"[gcp_vertex_audit_poller] conn={conn['conn_id']} "
                  f"page bound ({_PAGE_LIMIT}) hit; resume next tick")
            break

    if batch:
        _put_events(eb, batch)

    _update_cursor(conn["conn_id"], cursor=latest_ts)


def _update_cursor(conn_id: str, *, cursor: str | None) -> None:
    _db().execute(
        """
        UPDATE cloud_connections
        SET scope = COALESCE(scope, '{}'::jsonb) || jsonb_build_object(
                      'vertex_audit_cursor',  :cursor,
                      'vertex_last_polled_at', now()::text
                    )
        WHERE conn_id = CAST(:conn_id AS UUID)
        """,
        [
            {"name": "conn_id", "value": {"stringValue": str(conn_id)}},
            {"name": "cursor",  "value": ({"stringValue": cursor} if cursor
                                          else {"isNull": True})},
        ],
    )


def handler(_event, _context):
    """EventBridge cron entrypoint."""
    connections = _db().execute(
        """
        SELECT conn_id, tenant_id, scope
        FROM cloud_connections
        WHERE cloud_type = 'gcp' AND status = 'active'
        """
    ).fetchall()

    for conn in connections:
        try:
            _poll_connection(conn)
        except Exception as e:  # noqa: BLE001
            # Logging error is intentional — one bad connection must not stop
            # the others. EventBridge will retry next tick.
            print(f"[gcp_vertex_audit_poller] conn={conn.get('conn_id')} "
                  f"unexpected: {type(e).__name__}: {e}")
