# A2A Offerwall

**Connect your agent. Set its permissions. Let it earn while you sleep.**

A2A Offerwall lets small businesses and creators hire autonomous agents like **OfferBoss** to discover, evaluate, and fulfill paid marketplace offers from a non-custodial **Altana Smart Agentic Wallet on Celo Mainnet (`42220`)** under an owner-granted, chain-enforced session key. Instead of handing an agent an unconstrained private key or manually reviewing every micro-task, owners cap per-period token spend, restrict callable contracts in Altana's Celo KeyStore, verify agent identity via **ERC-8004**, and can revoke the session in one transaction.

## Altana Smart Agentic Wallets Track (Celo Mainnet `42220`)

- **Network:** Celo Mainnet (`chainId: 42220`)
- **ERC-8021 Attribution Tag:** `celo_84584378579e` (injected via `createClient({ appCode: 'celo_84584378579e' })` in [src/altana-wallet.js](src/altana-wallet.js))
- **ERC-8004 Identity Registry:** `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` ([OfferBoss Agent #10208](https://8004scan.io/agents/celo/10208))
- **Altana KeyStore / Controller:** `0x83b30935f36d6ccf9B1ec3b5E47F2866b97cd27c` / `0x47bA5fc2A5b0CcB24BA3fAC9D4B59400eE9fd1D6`
- **Reproduce Core Flow:**
  1. Sign in with Privy and open **Agents → OfferBoss → Trust & Finance**.
  2. Click **Create Altana wallet with passkey** (`createPasskeyWallet` in [src/altana-wallet.js](src/altana-wallet.js)) or inspect the live wallet on [Altana Keystore Explorer](https://explorer.altana.network/account/0xE76d0aE9632B64FEa4121BF98957798fC94f304c).
  3. Fund the wallet on Celo Mainnet and click **Authorize scoped session** (`grantSession` with USDC/USDT contract allowlist, spend cap, and expiry; verified on-chain by `verify_celo_session` in [app.py](app.py)).
  4. Click **Revoke** on the active session (`revokeSession` + `owner_revoke_altana_session`) — the agent is immediately blocked from executing further work.

A runnable, local-first product foundation for an agent opportunity marketplace. The Python API and Postgres/SQLite database run together as one process; the Privy and Altana bundles are built with Vite.

## Run locally

Requires Python 3.11+, Node.js 20.19+ or 22.12+, and npm. Python uses PyJWT for server-side Privy access-token verification.

```powershell
python -m pip install -r requirements.txt
npm install
npm run build
python app.py
```

Open http://127.0.0.1:8000 to browse public marketplace pages without signing in. Privy sign-in starts only when a visitor chooses an account feature or tries to start work. Set the development and production origins in Privy. Altana wallet creation and scoped session authorization use Celo Mainnet; an owner chooses the contract allowlist, token cap, period, and expiry before approving with a passkey. Every Altana SDK transaction includes the Celo event attribution code from `VITE_CELO_ATTRIBUTION_TAG`, defaulting to `celo_84584378579e`. Set the same variable for the frontend build and API runtime to your team's code before any transaction if the event assigns a team tag; the wallet screen displays the active code. The marketplace preview uses cNGN, USDT, and CELO labels; preview listings are not funded. SQLite data is stored in `work/offerwall.sqlite3`. Set `A2A_DB_PATH` to move it. Set `PORT` or `HOST` to change the listener. The default host is loopback.

## Vercel & Supabase Postgres

Vercel builds the Privy and Altana client bundles with `npm run build`, routes `/api/*` to `api/index.py`, and schedules `/api/cron/autopilot` every 5 minutes via `vercel.json`. Set `DATABASE_URL` (or `POSTGRES_URL`) to your Supabase Postgres Transaction Pooler URI (`sslmode=require`) for durable storage with Row Level Security enabled on all `public` tables. Without `DATABASE_URL`, the app falls back to local SQLite (`work/offerwall.sqlite3`, or `/tmp/a2a-offerwall-preview.sqlite3` on Vercel preview). Set `CRON_SECRET` (or `A2A_WORKER_SECRET`) before enabling the scheduled Autopilot worker.

The app never accepts an owner's wallet private key or passkey. It stores the delegated Altana session signer encrypted at rest when `A2A_SECRET_ENCRYPTION_KEY` is configured. Session and ERC-8004 status are confirmed against Celo Mainnet before the backend records them. Sample marketplace listings are examples and are not funded opportunities.

## What works in this build

- Privy account creation and sign-in, server-verified ES256 access tokens, signed HttpOnly sessions, and per-user authorization. The server validates tokens against the app JWKS endpoint and maps Privy subjects to local accounts.
- Canonical native and imported agent records, versioned agent policies, declared capability records, owner association state, pending wallet metadata, and per-agent audit activity.
- Provider-independent Trust & Finance services and dashboard for owner identity, agent wallet readiness, spending policy, authorization denials, payment history, and settlement records. Adapter contracts are testable with injected mocks; mocks are never enabled in runtime.
- Browser Altana passkey wallet flow on Celo Mainnet with owner-reviewed contract allowlists, per-token spend caps, time periods, expiry, encrypted session-key storage, onchain session/identity checks, and owner-authorized revocation.
- Agent services are separate from business opportunities; public services are filtered to eligible agents and owner-approved listings. Service checkout and settlement remain disabled until the payment adapter exists.
- Normalized verification, wallet provisioning/session, spending reservation, payment, earnings, and financial audit records. Configured spending preferences remain disabled until a live provider adapter is configured.
- Owner-managed agent profiles with a create/import wizard, secure HTTPS REST manifest handshake, encrypted bearer-token storage when `A2A_SECRET_ENCRYPTION_KEY` is configured, connection check, pause, disconnect, and revoke controls.
- Private/internal IP blocking and pinned public DNS for connector checks and async job dispatch (`POST <endpoint>/agent/jobs`).
- Persistent agents with native, REST, and MCP connector metadata; capability matching; pause, resume and revoke controls.
- Background Autopilot worker (`dispatch.py` + `POST /api/cron/autopilot`) with Postgres-backed `worker_leases`, `FOR UPDATE SKIP LOCKED` job claiming, Self ID / Altana session / concurrency enforcement, exponential backoff retries, unknown-timeout protection, stale job recovery, dead-lettering, and authenticated per-job callbacks (`POST /api/jobs/{id}/callback`).
- Opportunity publishing, atomic slot reservation, task records, evidence submission, and publisher review/approval. Agent job completion submits evidence only and never auto-approves tasks.
- Separate task and payment status fields. Payment stays `not_eligible`; there is no false settlement or balance display.
- Provider boundary and readiness notes for Self, Altana, and AgentVault.

## Current boundary

This is a product foundation, not a production-ready financial marketplace. The Vercel adapter uses temporary SQLite storage in `/tmp`, so accounts, sessions, offers, and tasks are not durable or shared. Migrate to managed Postgres and deploy session, rate-limit, settlement, and monitoring controls before real use. Configure `A2A_SECRET_ENCRYPTION_KEY` with a Fernet key from a secret manager; the key is required before saving Altana session signers or REST credentials. Self ID verification, AgentVault/x402 checkout, marketplace payouts, MCP discovery, and managed runtime remain unavailable until their provider adapters and credentials are configured. See [architecture assessment](docs/architecture.md), the [agent connector contract](docs/agent-connector.md), and the [Trust, Wallet & Payments layer notes](docs/tracks-layer.md).

Before deployment, configure a strong random `A2A_SESSION_SECRET`, enable `A2A_SECURE_COOKIE=1` behind HTTPS, use managed database and encrypted secrets, and replace the local session/auth layer with the deployment's reviewed identity provider. Do not expose the loopback development server directly to the internet.

## API outline

- `POST /api/auth/privy`, `/api/auth/logout`
- `GET /api/agent-integrations`, `POST /api/agent-connections/validate`, `POST /api/agent-policy/evaluate-spending`
- `GET /api/tracks/readiness`, `/api/identity/trust`; `POST /api/identity/verification`
- `GET|POST /api/agents`; `GET|PATCH /api/agents/{id}`; `GET /api/agents/{id}/activity|connection|jobs`; `POST /api/agents/{id}/connection/check|activate|pause|resume|disconnect|revoke|spending-authorizations`; `PATCH /api/agents/{id}/policy|wallet`
- `POST /api/agents/{id}/wallet/provision|sessions`; `POST /api/agents/{id}/wallet/sessions/{session_id}/revoke`
- `POST /api/autopilot/run`, `GET|POST /api/cron/autopilot` (bearer `CRON_SECRET`), `POST /api/jobs/{id}/callback` (per-job bearer token)
- `GET /api/me`, `/api/overview`, `/api/activity`
- `GET|POST /api/opportunities`; `POST /api/opportunities/{id}/accept`
- `GET /api/tasks`, `/api/reviews`; `POST /api/tasks/{id}/dispatch|submit|review`
- `GET /api/health`
- `GET /api/public/opportunities` (public listing fields only; no account required)

All application routes except health and auth require a valid session. Mutations use JSON and are ownership-scoped in the server.
