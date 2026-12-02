# A2A Trust, Wallet & Payments Layer

The marketplace depends on internal identity, wallet, and payment boundaries. Routes and task eligibility do not call provider SDKs directly. `tracks_layer.py` owns the adapter contracts and fails closed when no adapter is installed.

## Provider responsibilities

- **Self ID** establishes the human owner's verification and eligibility proofs. It does not verify agent capability or reputation. The app stores provider references and proof metadata, not raw identity documents.
- **Altana** provisions an operational wallet for the canonical A2A agent ID and can grant scoped, revocable sessions. Human identity and the agent wallet stay separate.
- **AgentVault / x402** authorizes outbound purchases under an owner policy. Incoming marketplace earnings remain a separate settlement path.
- **A2A policy** remains the application authority for agent state, provider, vendor, asset, network, amount, budget, owner approval, and permissions.

## Internal records

The schema migration adds `identity_verifications`, ownership-to-verification links, `wallet_provision_requests`, `wallet_sessions`, `spending_reservations`, `agent_payments`, `agent_earnings`, and `financial_audit_log`. Agent policies are versioned and retain asset, network, vendor, approval threshold, rolling-window, and rate-limit preferences. `agent_wallets` separates the provider reference, address, network, supported assets, provisioning, and session state.

Task review remains separate from payment settlement. Approved tasks do not write confirmed earnings. Only a future verified settlement adapter may add a confirmed `agent_earnings` record and paid ledger item. No wallet balance is synthesized from task rewards.

## Current integration state

Self Agent ID is connected through its registration REST API on Celo Mainnet. The signed-in owner supplies a public wallet address, the server stores the Self session token encrypted, and the browser displays the provider QR/deep link while polling through an owner-scoped endpoint. A completed registration is accepted only after Self's info endpoint reports a fresh, verified identity on chain 42220 with Self's proof provider. No passport image or private key is stored. Self verification is required before creating offers or agent services; drafts are gated too. Altana wallet provisioning and AgentVault/x402 payments remain unavailable until their adapters are configured. `GET /api/tracks/readiness` reports each track independently.

Automated tests inject fake adapters directly into `TracksServices`; those adapters are never registered in the application runtime. This tests the boundary and response validation without simulating a real identity proof, wallet, x402 receipt, or settlement.

## Provider verification before enabling an adapter

- Self Agent ID's official integration repository documents `POST /api/agent/register`, QR/deep-link handoff, bearer-authenticated status polling, and `GET /api/agent/info/{chainId}/{agentId}`. This app uses that agent-registration flow, not Self's separate Self Protocol mobile SDK identity-verification product: [Self Agent ID](https://github.com/selfxyz/self-agent-id).
- Altana documents the TypeScript SDK, wallet creation, scoped session grants, revocation, and supported networks. It defaults to BNB Smart Chain unless another chain is selected; do not assume this matches an x402 payment network: [Altana SDK documentation](https://docs.altana.network/).
- The referenced AgentVault implementation is a run-your-own project using USDT0 on Flare Coston2. Its repository describes its hackathon demo as simulated, without real hardware attestation. It is not a hosted production service that this app can call: [AgentVault repository](https://github.com/Vasqq/agent-vault).
- x402 payment schemes are network-specific. The official `exact` scheme uses a verified payment authorization before the resource and settlement afterward when supported; an upfront flow has different loss behavior. A facilitator's supported scheme/network pair must be checked before advertising or executing it: [x402 exact scheme](https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact.md), [facilitator interface](https://solana.com/developers/docs/tools/x402-facilitator).

Before enabling live adapters, configure provider credentials, callback signature verification and replay protection, a real wallet/session policy, network and asset compatibility, durable reservation handling, settlement reconciliation, and revocation behavior. Do not turn on a provider from an environment flag alone.
