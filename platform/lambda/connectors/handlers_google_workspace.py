"""Google Workspace OAuth handlers — admin-installed per-tenant bot.

Mirrors handlers_slack_workspace_bot.py (per-tenant, admin-gated bot
OAuth) but for the Workspace Admin SDK Reports API. Distinct from any
per-user Google OAuth flow:
  - Scopes: admin.reports.audit.readonly (read-only audit log)
  - Token target: tenant_bot_connectors with oauth_provider='google_workspace'
  - State JWT audience: "google-workspace-callback"
  - Admin gate: caller must have users.role='admin' AND the Google OAuth
    grant itself requires a Workspace admin upstream (Google enforces it
    server-side; non-admin grants return 403 at exchange time)

The callback does TWO writes in addition to the bot row:
  1. INSERT INTO tenant_bot_connectors (...) ON CONFLICT (...) DO UPDATE
     — KMS-envelope encrypted access/refresh tokens.
  2. INSERT INTO cloud_connections (cloud_type='google_workspace', ...)
     — synthetic row so events.conn_id (NOT NULL FK) has a valid target
     for Workspace audit events emitted by gemini_workspace_audit_poller.

Per HANDOFF.md punch-list #1 + migration 018, the cloud_connections
ON CONFLICT clause MUST include `WHERE status = 'active'` to match the
partial unique index `ux_cloud_connections_tenant_cloud`.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import secrets

from connectors.main import _route, _resp, subject_from_claims
from mcp_oauth import pkce
from mcp_oauth import state as state_jwt
from mcp_oauth.crypto import encrypt_token
from mcp_oauth.providers import google_workspace as _provider
from mcp_oauth.session import _db, _zip_record


# State-JWT provider tag. Pinned at both initiate and callback so a token
# minted for one flow can't be replayed at another's callback endpoint.
_PROVIDER_TAG = "google-workspace"
# Stored value in DB tables (matches the cloud_type / oauth_provider
# convention used elsewhere in the codebase).
_PROVIDER_DB = "google_workspace"


def _require_admin(claims: dict) -> tuple[str | None, str | None]:
    """Resolve (tenant_id, user_id) only when the caller is a tenant admin.

    Same shape as handlers_slack_workspace_bot._require_admin — admin
    gate at the application layer; upstream Google ALSO enforces admin
    role at OAuth grant time.
    """
    subject = subject_from_claims(claims)
    if not subject:
        return None, None
    row = _db().execute(
        "SELECT tenant_id, user_id FROM users "
        "WHERE sso_subject = :sub AND role = 'admin' LIMIT 1",
        [{"name": "sub", "value": {"stringValue": subject}}],
    ).fetchone()
    if not row:
        return None, None
    return str(row["tenant_id"]), str(row["user_id"])


def _extract_workspace_id(id_token: str | None, fallback_email: str | None) -> str:
    """Pull the Workspace domain (hd claim) from the OIDC id_token.

    Google's id_token JWT carries the `hd` (hosted domain) claim for
    Workspace users — that's what we use as the human-readable workspace
    identifier (e.g., "iisecurity.in"). Falls back to the email's
    domain, then to a placeholder.

    We don't verify the id_token signature here because:
      (a) the access_token + refresh_token are already trusted (delivered
          over TLS in the token exchange response from oauth2.googleapis.com),
      (b) the id_token is used purely as a display/identifier hint —
          authorization decisions go through the Reports API token check.
    """
    if id_token:
        try:
            parts = id_token.split(".")
            if len(parts) >= 2:
                # Base64url-decode the payload (pad to multiple of 4).
                pad = "=" * (-len(parts[1]) % 4)
                payload = json.loads(
                    base64.urlsafe_b64decode(parts[1] + pad).decode("utf-8")
                )
                hd = payload.get("hd")
                if hd:
                    return hd
                email = payload.get("email") or fallback_email
                if email and "@" in email:
                    return email.split("@", 1)[1]
        except (ValueError, KeyError):
            pass
    if fallback_email and "@" in fallback_email:
        return fallback_email.split("@", 1)[1]
    return "unknown"


@_route("POST", r"^/connectors/connect/google-workspace$")
def initiate_workspace(event, claims, _params):
    """Admin-gated initiate: returns Google authorize URL with PKCE state."""
    tenant_id, user_id = _require_admin(claims)
    if not tenant_id or not user_id:
        return _resp(403, {"error": "admin_required"})

    client_id = os.environ["GOOGLE_CLIENT_ID"]
    redirect_uri = (
        f"{os.environ['CONNECTORS_REDIRECT_BASE']}/callback/google-workspace"
    )

    verifier, challenge = pkce.generate_pair()
    nonce = secrets.token_urlsafe(16)
    pkce.store_verifier(nonce=nonce, verifier=verifier)

    state = state_jwt.sign_state(
        tenant_id=tenant_id,
        user_id=user_id,
        provider=_PROVIDER_TAG,
        pkce_verifier_hash=pkce.challenge_hash(challenge),
        nonce=nonce,
    )

    url = _provider.build_authorize_url(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=challenge,
    )
    return _resp(200, {"authorize_url": url})


@_route("GET", r"^/connectors/callback/google-workspace$", requires_auth=False)
def callback_workspace(event, claims, _params):
    """Google OAuth callback — stores tokens AND inserts synthetic cloud_connections row.

    Auth: unauthenticated (state JWT is the gate; Google redirects the
    user's browser here). Provider="google-workspace" pinned at JWT
    verify time prevents replay of a state JWT minted for another flow.
    """
    qs = event.get("queryStringParameters") or {}
    code = qs.get("code")
    state = qs.get("state")
    if not code or not state:
        return _resp(400, {"error": "missing_code_or_state"})

    try:
        s = state_jwt.verify_state(state, expected_provider=_PROVIDER_TAG)
    except Exception as e:
        return _resp(400, {"error": "invalid_state", "detail": str(e)[:120]})

    tenant_id = s["tenant_id"]
    user_id = s["user_id"]
    nonce = s["nonce"]
    pkce_hash = s["pkce_verifier_hash"]

    verifier = pkce.fetch_verifier(nonce)
    if not verifier:
        return _resp(400, {"error": "verifier_expired_or_missing"})

    rebuilt_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    if pkce.challenge_hash(rebuilt_challenge) != pkce_hash:
        return _resp(400, {"error": "pkce_mismatch"})

    client_id = os.environ["GOOGLE_CLIENT_ID"]
    client_secret = os.environ["GOOGLE_CLIENT_SECRET"]
    redirect_uri = (
        f"{os.environ['CONNECTORS_REDIRECT_BASE']}/callback/google-workspace"
    )

    tokens = _provider.exchange_code(
        code=code, code_verifier=verifier,
        client_id=client_id, client_secret=client_secret,
        redirect_uri=redirect_uri,
    )

    # Workspace identifier: hd claim from id_token if present, else the
    # email's domain. Used as vendor_workspace_id + account_identifier.
    workspace_id = _extract_workspace_id(
        tokens.get("id_token"), tokens.get("email"),
    )

    access_enc, access_dk = encrypt_token(tokens["access_token"])
    refresh_enc, refresh_dk = encrypt_token(tokens["refresh_token"])
    # Google returns scope as a space-separated string; normalize to list.
    scopes_list = (tokens.get("scope") or "").split() or list(_provider.SCOPES)
    # Aurora Data API does NOT accept arrayValue input parameters — bind
    # as a Postgres array literal string and cast in SQL with :scopes::text[].
    # Google scope URLs are URL-safe (no commas/quotes/braces) so the naive
    # {a,b,c} literal is safe here, matching the handlers_slack.py idiom.
    scopes_literal = "{" + ",".join(scopes_list) + "}"

    # expires_in is required by Google's spec, but guard against absence
    # to avoid a KeyError on a partial response.
    expires_in = int(tokens.get("expires_in") or 3600)

    db = _db()

    # ---- Write 1: tenant_bot_connectors (encrypted tokens) ------------
    db.execute(
        """
        INSERT INTO tenant_bot_connectors (
            tenant_id, oauth_provider, mcp_server_url, vendor_workspace_id,
            access_token_enc, access_data_key_ct,
            refresh_token_enc, refresh_data_key_ct,
            access_expires_at,
            scopes, installed_by_user_id, status
        ) VALUES (
            :tid::uuid, :provider, :mcp, :vw,
            :a, :adk, :r, :rdk,
            now() + (:exp_secs || ' seconds')::interval,
            :scopes::text[], :uid::uuid, 'active'
        )
        ON CONFLICT (tenant_id, oauth_provider) DO UPDATE SET
            access_token_enc    = EXCLUDED.access_token_enc,
            access_data_key_ct  = EXCLUDED.access_data_key_ct,
            refresh_token_enc   = EXCLUDED.refresh_token_enc,
            refresh_data_key_ct = EXCLUDED.refresh_data_key_ct,
            access_expires_at   = EXCLUDED.access_expires_at,
            vendor_workspace_id = EXCLUDED.vendor_workspace_id,
            scopes              = EXCLUDED.scopes,
            status              = 'active',
            revoked_at          = NULL
        """,
        [
            {"name": "tid",      "value": {"stringValue": tenant_id}},
            {"name": "provider", "value": {"stringValue": _PROVIDER_DB}},
            # Google Workspace uses the Admin SDK directly — no MCP server URL.
            {"name": "mcp",      "value": {"stringValue": ""}},
            {"name": "vw",       "value": {"stringValue": workspace_id}},
            {"name": "a",        "value": {"blobValue": access_enc}},
            {"name": "adk",      "value": {"blobValue": access_dk}},
            {"name": "r",        "value": {"blobValue": refresh_enc}},
            {"name": "rdk",      "value": {"blobValue": refresh_dk}},
            {"name": "exp_secs", "value": {"stringValue": str(expires_in)}},
            {"name": "scopes",   "value": {"stringValue": scopes_literal}},
            {"name": "uid",      "value": {"stringValue": user_id}},
        ],
    )

    # ---- Write 2: synthetic cloud_connections row ---------------------
    # CRITICAL: ON CONFLICT predicate MUST exactly match the partial unique
    # index `ux_cloud_connections_tenant_cloud` predicate. That predicate
    # was extended on main to include `connection_class = 'cloud'` (DB drift
    # — no committed migration adds the column, but it's live in prod). So
    # we (a) set connection_class='cloud' on insert to match AWS/Azure/GCP/
    # Entra rows, and (b) mirror the compound predicate in the WHERE clause.
    # Without both, Postgres raises SQLState 42P10 "no unique constraint
    # matches". See HANDOFF.md punch-list #1.
    db.execute(
        """
        INSERT INTO cloud_connections (
            conn_id, tenant_id, cloud_type, connection_class, display_name,
            status, signals, credentials_secret_arn, account_identifier
        ) VALUES (
            gen_random_uuid(), :tid::uuid, 'google_workspace', 'cloud',
            :display_name, 'active',
            '{"pull_scan": false, "alerts": true}'::jsonb,
            '',
            :workspace_id
        )
        ON CONFLICT (tenant_id, cloud_type)
            WHERE status = 'active' AND connection_class = 'cloud'
        DO UPDATE SET
            account_identifier = EXCLUDED.account_identifier,
            display_name       = EXCLUDED.display_name,
            updated_at         = now()
        """,
        [
            {"name": "tid",          "value": {"stringValue": tenant_id}},
            {"name": "display_name", "value": {"stringValue": f"Workspace ({workspace_id})"}},
            {"name": "workspace_id", "value": {"stringValue": workspace_id}},
        ],
    )

    web_base = os.environ["WEB_BASE_URL"]
    return {
        "statusCode": 302,
        "headers": {
            "location": f"{web_base}/settings?tab=connectors&ok=google-workspace",
        },
        "body": "",
    }


@_route("GET", r"^/connectors/google-workspace$")
def list_workspace_connectors(event, claims, _params):
    """List the tenant's active Google Workspace connector(s).

    Admin-gated — the bot is per-tenant + admin-installed, so only admins
    should see its state (matches the slack-bot status endpoint pattern).
    """
    tenant_id, user_id = _require_admin(claims)
    if not tenant_id or not user_id:
        return _resp(403, {"error": "admin_required"})

    rows = _db().execute(
        """
        SELECT bot_id, vendor_workspace_id, status, created_at, scopes
        FROM tenant_bot_connectors
        WHERE tenant_id = :tid::uuid
          AND oauth_provider = :provider
          AND status IN ('active', 'error', 'expired')
        ORDER BY created_at DESC
        """,
        [
            {"name": "tid",      "value": {"stringValue": tenant_id}},
            {"name": "provider", "value": {"stringValue": _PROVIDER_DB}},
        ],
    )

    raw = rows._resp.get("records") or []
    meta = rows._resp.get("columnMetadata") or []
    out = []
    for rec in raw:
        row = _zip_record(meta, rec)
        out.append({
            "bot_id": str(row["bot_id"]),
            "vendor_workspace_id": row.get("vendor_workspace_id"),
            "status": row["status"],
            "created_at": str(row["created_at"]),
            "scopes": row.get("scopes") or [],
        })
    return _resp(200, {"connectors": out})


@_route("DELETE", r"^/connectors/google-workspace/(?P<bot_id>[0-9a-f-]{36})$")
def delete_workspace_connector(event, claims, params):
    """Revoke a Workspace bot connector — tombstones BOTH rows symmetrically.

    - tenant_bot_connectors: status='revoked', revoked_at=now()
    - cloud_connections (cloud_type='google_workspace'): status='revoked'

    Scope by tenant_id so an admin can't revoke another tenant's bot.
    """
    tenant_id, user_id = _require_admin(claims)
    if not tenant_id or not user_id:
        return _resp(403, {"error": "admin_required"})
    bot_id = params["bot_id"]

    db = _db()
    row = db.execute(
        """
        SELECT bot_id FROM tenant_bot_connectors
        WHERE bot_id = :bid::uuid
          AND tenant_id = :tid::uuid
          AND oauth_provider = :provider
          AND status = 'active'
        """,
        [
            {"name": "bid",      "value": {"stringValue": bot_id}},
            {"name": "tid",      "value": {"stringValue": tenant_id}},
            {"name": "provider", "value": {"stringValue": _PROVIDER_DB}},
        ],
    ).fetchone()
    if not row:
        return _resp(404, {"error": "connector_not_found"})

    db.execute(
        """
        UPDATE tenant_bot_connectors
        SET status = 'revoked', revoked_at = now()
        WHERE bot_id = :bid::uuid AND tenant_id = :tid::uuid
        """,
        [
            {"name": "bid", "value": {"stringValue": bot_id}},
            {"name": "tid", "value": {"stringValue": tenant_id}},
        ],
    )

    # Tombstone the synthetic cloud_connections row symmetrically. The
    # poller filters on status='active' so revoked rows stop emitting.
    db.execute(
        """
        UPDATE cloud_connections
        SET status = 'revoked', updated_at = now()
        WHERE tenant_id = :tid::uuid AND cloud_type = 'google_workspace'
          AND status = 'active'
        """,
        [
            {"name": "tid", "value": {"stringValue": tenant_id}},
        ],
    )

    return _resp(200, {"revoked": True, "bot_id": bot_id})
