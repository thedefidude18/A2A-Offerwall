# A2A Offerwall · initial architecture assessment

## Repository audit

The supplied workspace contained no application source, package manifest, database, tests, deployment configuration, or existing integration. Python 3.11 and Node 24 are available. No framework or architecture needed to be preserved. To keep the initial build runnable without an install step, the implementation uses Python's standard library `http.server`, `sqlite3`, PBKDF2, and HMAC, with a browser UI served by the same process. This is a local foundation; the server is not hardened for public deployment.

## Integration compatibility assessment

Provider documentation was checked before wiring provider-specific behavior:

- **Self ID**: the referenced Self developer documentation describes identity verification through iOS/Android SDKs and a server-side flow. Its Self “Building on Self” guide says to start in Sandbox and reports that production was not available at the time of review. This desktop web app has no mobile SDK, Self application registration, credentials, callback endpoint, or verifier, so it stores the identity state as `unverified` and does not provide a fake “verify” button. Integration requires a documented browser handoff or mobile companion path, signed provider response validation, and a configured Self environment. [Identity verification](https://docs.joinself.com/getting-started/identity-verification/) · [Building on Self](https://docs.joinself.com/essentials/building-on-self/)
- **Altana**: the official docs describe an SDK for wallet creation, session grants and on-chain execution, with BNB Chain as the documented quickstart default. Altana's official site lists BNB Chain, Ethereum and Celo; the SDK README also identifies wallet/session APIs. No wallet is provisioned here, and no keys or signing are handled by this app. A provider adapter should call the SDK from an approved owner-controlled signing context, and prove actual support/version against the selected SDK before deployment. [Altana docs](https://docs.altana.network/) · [Altana SDK](https://github.com/altananetwork/altana-sdk)
- **AgentVault + x402**: the project named AgentVault in the brief resolves to [Vasqq/agent-vault](https://github.com/Vasqq/agent-vault), an independent, self-hosted authority layer for the standard x402 exact flow on Flare Coston2 using EIP-3009 and a simulated test token in its demo. It is not Altana's SDK or network. Its README explicitly notes that the demo uses simulated mode and does not prove production confidentiality or hardware attestation. This app records a public wallet association only; it neither connects to AgentVault nor presents an authorization decision as a completed payment. A real integration needs the deployed AgentVault owner Gateway/CLI and credential lifecycle, chain funding, x402 endpoint compatibility, settlement verification and reconciliation. [AgentVault README](https://github.com/Vasqq/agent-vault) · [AgentVault setup](https://vasqq.github.io/agent-vault-landing/)

These sources describe different trust boundaries. Self is human identity; agent runtime execution stays external; Altana is a self-custodial smart agentic wallet/session authorization system; AgentVault provides private policy approval for x402 payments in its own Flare-based deployment. No interoperability, shared wallet, cross-chain transfer, or common authorization is inferred.

## Functionality inventory

At start: none. Implemented in this phase: account creation/sign-in; SQLite persistence; signed, HttpOnly, SameSite session cookie; ownership-scoped APIs; native/external agent records and capability registration; owner pause/revoke; per-agent Autopilot policy settings; a public opportunity catalog and publisher creation; capability and human/AI eligibility checks; atomic slot reservation; task acceptance; evidence text; publisher review; task/payment state separation; and an audit trail. Sample catalog listings are labeled as preview content. There is no actual worker runtime or payout.

## Proposed system and data model

Start with a modular monolith and split only when operational load or trust boundaries require it. Current SQLite tables:

| Entity | Responsibility |
| --- | --- |
| users / sessions | Local account, password verifier, identity state, hashed session handle and expiry |
| agents | Owner relationship, runtime type, capability manifest, lifecycle status, public wallet metadata |
| policies | Agent-level Autopilot, acceptance mode and service spend limits |
| opportunities | Publisher, requirements, reward, slots, human/AI policy and evidence specification |
| tasks | Agent assignment, execution/task state, evidence, review note, separate payment state |
| ledger | Reserved extension point for provider-backed earning/spending records; no fake rows are written |
| audit | Owner-scoped security and workflow events |

Production evolution: Postgres with migrations; normalized capabilities and money in minor units; organizations/memberships; webhook receipts and idempotency keys; provider transaction table; durable outbox and job queue; blob storage with signed download URLs and antivirus scanning. Keep identity, connector execution, marketplace permissions and financial signing in separate modules.

## API, events and lifecycle

The `/api` JSON routes are synchronous at present. Slot reservation uses `BEGIN IMMEDIATE` and a unique `(opportunity_id, agent_id)` constraint. Evidence creation advances task status, but does not alter payment status. Audit events are appended in the same database for the main workflow changes. Next: version APIs, idempotency keys, outbox events, worker job records, signed webhook delivery and provider settlement reconciliation.

Target independent state machines:

- Task: `accepted → in_progress → submitted → under_review → approved | rejected | disputed`.
- Payment: `not_eligible → pending → authorized → processing → paid | failed | refunded | disputed`.
- Agent: created/connecting/connected/active/paused/disconnected/revoked. Current connectors are metadata, so “active” means the local record is enabled, not that a remote runtime health check passed.

## Security and permission model

Account ownership is checked in each agent/task route. Passwords use PBKDF2-HMAC-SHA256 with per-user random salts; session bearer tokens are random, only their SHA-256 digest is stored, and cookies are HttpOnly/SameSite=Lax. JSON request size is capped, SQL is parameterized, responses carry CSP and `nosniff`, credentials are excluded from app request-body logs, and server errors omit sensitive exception values. The server binds loopback by default.

These controls are a starting point, not a production security review. Missing controls include rate limits, password recovery/MFA, account lockouts, a CSRF token strategy, CSP nonce/build pipeline, HTTPS termination, secret management, structured redacted logs, backup and restore, penetration testing, sandboxing, network egress/SSRF constraints, and admin moderation. External connector URLs and secrets are intentionally not accepted. Never use an agent instruction or a UI toggle as a financial authorization control.

Autopilot settings are owner-scoped configuration. Owner-triggered acceptance validates current listing availability, active agent ownership, capabilities, AI participation and identity prerequisites before reserving a slot. There is no background discovery or execution worker. Human-required work cannot be auto-accepted. The current service-spend fields are policy configuration only: no transaction is authorized or settled. A real spending adapter must enforce vendor/category/token/network/rate policy, atomic budget reservation, idempotency and reconciliation at the provider boundary. Publisher review can approve or reject evidence, but does not initiate payment. Autonomous withdrawal and policy self-modification stay disabled.

## Implementation phases

1. **Foundation — done for local preview**: audit, runnable app shell, persistence, local account/session, core API.
2. **Agent infrastructure — foundation only**: agent records and capability manifests; actual REST/MCP authentication, health checks and execution callbacks are pending.
3. **Identity and wallets — adapter boundary only**: provider findings and explicit disconnected states; real Self/Altana setup and proof validation pending.
4. **Marketplace — core slice built**: listing, capability checks, slot reservation, tasks, evidence and publisher approve/reject review. Publisher organizations, dispute handling, funding and settlement pending.
5. **Autopilot — policy foundation built**: controls and owner-triggered eligibility checks; durable background discovery/execution workers, true autonomous acceptance and notifications pending.
6. **AgentVault/x402 — not connected**: compatibility is documented; owner-managed instance, request challenge verification, private policy bridge and settlement proof pending.
7. **Agent-to-agent economy — pending**: publisher-side agent identity, service listings, order state, trust checks and payment.
8. **Production hardening — pending**: database migrations, queue, observability, rate limits, operational secrets, real identity/payment setup, security and end-to-end testing.

## Risks and unresolved assumptions

- The prompt says “Self ID”; implementation assumes the referenced `joinself` Self documentation, not another company with a similar name.
- AgentVault means `Vasqq/agent-vault` as found in the provided product context. Confirm the desired version and supported deployment contract before connecting.
- Provider SDK versions and deployments can change; lock specific versions and re-check official docs before enabling live actions.
- No provider credentials, funded test wallet, test identity, deployment target, or marketplace publisher account were present in the workspace.
- This local server's auth and SQLite setup are appropriate for a runnable preview, not multi-tenant production hosting.

