"""Cognito Post-Confirmation trigger.

Runs once per user on first successful sign-in via federation.
CISOBrief-v2.md §10.0.

Flow:
  1. Extract email + sso_provider + sso_subject from the event.
  2. Find tenant for email (full-email keyed). If none, create one in
     'approved' status, create the user as 'admin', and email a plain
     signup notification to APPROVAL_RECIPIENT via SES.
  3. If tenant exists, link user as 'member'.
  4. Always return the event unchanged so Cognito completes the sign-in.

Signups are auto-approved (2026-07-07): the manual Approve/Reject email-link
gate was removed to enable self-service. Tenant isolation still applies — each
email gets its own workspace; there is no shared-workspace auto-join.
"""
from __future__ import annotations

import json
import os
import uuid
from typing import Any

import boto3

DB_CLUSTER_ARN = os.environ["DB_CLUSTER_ARN"]
DB_SECRET_ARN  = os.environ["DB_SECRET_ARN"]
DB_NAME        = os.environ["DB_NAME"]
APPROVAL_RECIPIENT = os.environ["APPROVAL_RECIPIENT"]  # owner inbox for signup notices
DOMAIN             = os.environ["DOMAIN"]

# Emails provisioned straight onto the 'enterprise' plan (full capabilities,
# incl. Deep scan) — sales-demo / internal accounts. Everyone else lands on
# 'beta' (the tenants.plan default). Comma-separated, case-insensitive.
ENTERPRISE_EMAILS = {
    e.strip().lower()
    for e in os.environ.get("ENTERPRISE_EMAILS", "").split(",")
    if e.strip()
}

rds_data = boto3.client("rds-data")
ses      = boto3.client("ses")

# Microsoft consumer-account tenant ID. The /organizations OIDC issuer rejects
# these at the IdP layer; this is a backup check.
MS_PERSONAL_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"


def _tenant_key(email: str) -> tuple[str, str]:
    """Returns (tenant_key, display_name) — the unique identifier used to
    find/create a tenant. Always the full email: every user gets their own
    isolated workspace.

    We deliberately do NOT key on email_domain. Doing so made the first user
    at a domain create a tenant that every subsequent colleague auto-joined as
    a 'member' with full read access to each other's cloud connections and
    findings — the classic multi-tenant SaaS leak. Sharing a workspace across
    colleagues must be an explicit invite flow, never an implicit domain match.
    """
    return (email, email)


def handler(event: dict, context) -> dict:
    print(json.dumps({"trigger": "PostConfirmation", "event": event}))

    attrs = event.get("request", {}).get("userAttributes", {})
    email = (attrs.get("email") or "").lower().strip()
    if not email or "@" not in email:
        print("skip: no valid email attribute")
        return event

    sso_provider, sso_subject = _resolve_identity(attrs)
    if not sso_subject:
        print("skip: no SSO identity in claims")
        return event

    if sso_provider == "microsoft" and attrs.get("custom:tid") == MS_PERSONAL_TENANT:
        print(f"skip: personal Microsoft account ({email})")
        return event

    tenant_key, tenant_display = _tenant_key(email)
    tenant = _find_tenant_by_key(tenant_key)
    if tenant is None:
        tenant_id = str(uuid.uuid4())
        plan = "enterprise" if email in ENTERPRISE_EMAILS else "beta"
        _create_tenant(tenant_id, tenant_key, tenant_display, plan)
        _upsert_user(tenant_id, email, sso_provider, sso_subject, role="admin")
        # Notification failure must not block sign-in (DNS-pending, SES-throttled).
        try:
            _send_signup_notification(tenant_id, tenant_display, email)
        except Exception as ses_err:
            print(f"WARN: signup notification send failed for tenant {tenant_id}: {ses_err}")
        print(f"created approved tenant {tenant_id} for {tenant_key}")
    else:
        _upsert_user(tenant["tenant_id"], email, sso_provider, sso_subject, role="member")
        print(f"linked {email} to existing tenant {tenant['tenant_id']} (status={tenant['status']})")

    return event


# ============================================================================
# Identity resolution
# ============================================================================

def _resolve_identity(attrs: dict) -> tuple[str, str | None]:
    """Returns (sso_provider, sso_subject) extracted from Cognito attrs.

    For federated users, Cognito surfaces the IdP identity in the 'identities'
    attribute as a JSON array string with keys: providerName, userId.
    """
    raw = attrs.get("identities")
    if not raw:
        return ("cognito", attrs.get("sub"))
    try:
        ids = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return ("unknown", None)
    if not ids:
        return ("unknown", None)
    first = ids[0]
    provider_name = (first.get("providerName") or "").lower()
    subject = first.get("userId")
    # Per-tenant Microsoft IdPs we lazy-create are named "MS-<29hex>"; the
    # base Microsoft IdP is just "microsoft". Normalize both to "microsoft"
    # so downstream filters don't have to know about every per-tenant alias.
    if "microsoft" in provider_name or provider_name.startswith("ms-"):
        return ("microsoft", subject)
    if "google" in provider_name:
        return ("google", subject)
    return (provider_name or "unknown", subject)


# ============================================================================
# Aurora Data API
# ============================================================================

def _execute(sql: str, params: list | None = None) -> dict:
    return rds_data.execute_statement(
        resourceArn=DB_CLUSTER_ARN,
        secretArn=DB_SECRET_ARN,
        database=DB_NAME,
        sql=sql,
        parameters=params or [],
    )


def _find_tenant_by_key(tenant_key: str) -> dict[str, Any] | None:
    """Lookup is keyed on tenants.email_domain — which for personal-email
    domains we use to store the *full email*, not just the domain part. The
    column name is legacy; semantically it's now the tenant identity key.
    """
    rs = _execute(
        "SELECT tenant_id::text, status FROM tenants WHERE email_domain = :k",
        [{"name": "k", "value": {"stringValue": tenant_key}}],
    )
    rows = rs.get("records", [])
    if not rows:
        return None
    r = rows[0]
    return {"tenant_id": r[0].get("stringValue"), "status": r[1].get("stringValue")}


def _create_tenant(tenant_id: str, tenant_key: str, display_name: str, plan: str = "beta") -> None:
    _execute(
        """INSERT INTO tenants (tenant_id, display_name, email_domain, status, plan, approved_at)
           VALUES (CAST(:id AS UUID), :name, :key, 'approved', :plan, now())""",
        [
            {"name": "id",   "value": {"stringValue": tenant_id}},
            {"name": "name", "value": {"stringValue": display_name}},
            {"name": "key",  "value": {"stringValue": tenant_key}},
            {"name": "plan", "value": {"stringValue": plan}},
        ],
    )


def _upsert_user(tenant_id: str, email: str, sso_provider: str, sso_subject: str, role: str) -> None:
    _execute(
        """INSERT INTO users (user_id, tenant_id, email, sso_provider, sso_subject, role)
           VALUES (CAST(:uid AS UUID), CAST(:tid AS UUID), :email, :p, :s, :r)
           ON CONFLICT (sso_provider, sso_subject) DO UPDATE
             SET email = excluded.email""",
        [
            {"name": "uid",   "value": {"stringValue": str(uuid.uuid4())}},
            {"name": "tid",   "value": {"stringValue": tenant_id}},
            {"name": "email", "value": {"stringValue": email}},
            {"name": "p",     "value": {"stringValue": sso_provider}},
            {"name": "s",     "value": {"stringValue": sso_subject}},
            {"name": "r",     "value": {"stringValue": role}},
        ],
    )


# ============================================================================
# Signup notification (informational — no action required)
# ============================================================================

def _send_signup_notification(tenant_id: str, tenant_display: str, requester_email: str) -> None:
    body_html = f"""
    <div style="font-family:-apple-system,sans-serif;max-width:560px;margin:0 auto;padding:24px;">
      <h2 style="margin-top:0;">New Transilience signup</h2>
      <p style="font-size:14px;color:#444;">A new user just signed up and was auto-approved. No action needed.</p>
      <table cellpadding="6" style="border-collapse:collapse;font-size:14px;">
        <tr><td style="color:#666;">User</td><td><strong>{requester_email}</strong></td></tr>
        <tr><td style="color:#666;">Tenant</td><td><strong>{tenant_display}</strong></td></tr>
        <tr><td style="color:#666;">Tenant ID</td><td><code>{tenant_id}</code></td></tr>
      </table>
    </div>
    """

    # Send FROM the verified domain so Gmail-side DKIM/SPF/DMARC checks pass.
    ses.send_email(
        Source=f"Transilience <no-reply@{DOMAIN}>",
        Destination={"ToAddresses": [APPROVAL_RECIPIENT]},
        Message={
            "Subject": {"Data": f"[Transilience] New signup: {tenant_display}"},
            "Body":    {"Html": {"Data": body_html}},
        },
    )
