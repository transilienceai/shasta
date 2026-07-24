# Snowflake integration service

The Snowflake integration lifted out of the `integration-hub` prototype into the
shasta repo. It handles everything server-side that the browser can't:

- **Connect** — key-pair (JWT) auth. Signs a short-lived RS256 JWT with the
  service user's RSA private key and proves it against the Snowflake SQL API. A
  key that fails verification is never stored.
- **Sync** — runs a fixed set of read-only queries over the SQL API
  (`ACCOUNT_USAGE` login/query history, grants, users, Cortex AI usage), turns
  them into normalized findings and raw snapshots.
- **Analyse** — classifies suspicious commands (privilege escalation, data
  movement, destructive DDL, recon, secret access) and watches the account's
  Cortex AI agent ("Coco") for prompt-injection and governance risk. This logic
  lives in `../../web/src/lib/snowflakeThreats.ts` too, so the same rules run in
  the sync driver and the dashboard.
- **Persist** — SQLite (`data/hub.db`). Credentials are sealed with AES-256-GCM
  under `VAULT_MASTER_KEY`, stored separately from connection metadata.

The Snowflake **dashboard** is not here — it renders inside the shasta web app's
single common dashboard (`web/src/snowflake/SnowflakeSection.tsx`), which calls
this service.

## Run

```bash
cd integrations/snowflake
npm install
cp .env.example .env            # then set VAULT_MASTER_KEY
npm run dev                     # http://localhost:8899
```

Point the web app at it with `VITE_SNOWFLAKE_API_URL` in `web/.env.local`
(defaults to `http://localhost:8899`).

## API

All routes are org-scoped by the `x-org-id` header (shasta passes the tenant id;
dev falls back to a single default org).

| Method | Path                      | Purpose                                   |
| ------ | ------------------------- | ----------------------------------------- |
| GET    | `/health`                 | Liveness.                                 |
| GET    | `/api/snowflake`          | Dashboard payload (connection, snapshots, findings, fingerprint). |
| POST   | `/api/snowflake/connect`  | `{ values }` — validate, verify, seal credentials. |
| POST   | `/api/snowflake/sync`     | Read-only pull; replaces findings + snapshots. |
| DELETE | `/api/snowflake`          | Disconnect (drops the connection + sealed creds). |

The private key never leaves the vault; `GET /api/snowflake` returns only the
public-key fingerprint (the same value `DESCRIBE USER` exposes).
