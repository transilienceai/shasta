"""Google Workspace Admin SDK OAuth provider.

Scope: admin.reports.audit.readonly — gives the audit-poller read access
to /admin/reports/v1/activity. Admin role on the Workspace org is
required for the OAuth grant to succeed (Google enforces this
server-side).

Uses stdlib urllib only — no `requests` import — because this module
is copied into multiple Lambdas at build time, some of which don't
package `requests`.
"""
from __future__ import annotations
import json
import urllib.parse
import urllib.request


AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL     = "https://oauth2.googleapis.com/token"
SCOPES        = ["https://www.googleapis.com/auth/admin.reports.audit.readonly"]


def build_authorize_url(*, client_id: str, redirect_uri: str, state: str,
                        code_challenge: str) -> str:
    """Build the Google OAuth v2 authorize URL with PKCE.

    Includes access_type=offline + prompt=consent to ensure the
    refresh_token is always issued and rotated on re-consent.
    """
    params = {
        "client_id":              client_id,
        "redirect_uri":           redirect_uri,
        "response_type":          "code",
        "scope":                  " ".join(SCOPES),
        "state":                  state,
        "code_challenge":         code_challenge,
        "code_challenge_method":  "S256",
        "access_type":            "offline",   # ensures refresh_token in response
        "prompt":                 "consent",   # forces refresh issuance on re-consent
        "include_granted_scopes": "false",
    }
    return f"{AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"


def _post_form(url: str, fields: dict) -> dict:
    """POST form-encoded data and return JSON response."""
    body = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def exchange_code(*, code: str, code_verifier: str, client_id: str,
                  client_secret: str, redirect_uri: str) -> dict:
    """Exchange an authorization code for the access/refresh tokens.

    Returns the raw Google token response dict (access_token, refresh_token,
    expires_in, scope, token_type, id_token). The caller normalizes to
    the connector storage shape.
    """
    return _post_form(TOKEN_URL, {
        "grant_type":    "authorization_code",
        "code":          code,
        "code_verifier": code_verifier,
        "client_id":     client_id,
        "client_secret": client_secret,
        "redirect_uri":  redirect_uri,
    })


def refresh_token(*, refresh_token: str, client_id: str, client_secret: str) -> dict:
    """Refresh the access token.

    Returns the raw Google token response (access_token, expires_in,
    scope, token_type).
    """
    return _post_form(TOKEN_URL, {
        "grant_type":    "refresh_token",
        "refresh_token": refresh_token,
        "client_id":     client_id,
        "client_secret": client_secret,
    })
