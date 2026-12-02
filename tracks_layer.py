"""Provider-independent identity, wallet, and payment service boundaries.

Live adapters are deliberately not registered by default. A provider's SDK,
credentials, callback verification, network, and deployment policy must be
configured before an adapter can report readiness or move value.
"""
from __future__ import annotations

import json
import os
import re
import secrets
from datetime import datetime, timezone
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol


class ProviderUnavailable(RuntimeError):
    pass


class IdentityAdapter(Protocol):
    name: str
    available: bool
    def begin_verification(self, *, user_id: str, human_address: str, agent_name: str) -> dict: ...
    def verification_status(self, *, session_token: str) -> dict: ...
    def verify_callback(self, *, payload: dict, signature: str) -> dict: ...


class SelfAgentIdAdapter:
    """Self Agent ID registration adapter. Session tokens stay server-side."""
    name = "Self Agent ID"

    def __init__(self, base_url: str | None = None, network: str | None = None):
        self.base_url = (base_url or os.environ.get("SELF_AGENT_API_BASE", "https://agent-api.self.xyz")).rstrip("/")
        self.network = (network or os.environ.get("SELF_AGENT_NETWORK", "mainnet")).strip().lower()
        self.chain_id = 42220 if self.network == "mainnet" else 11142220
        self.self_proof_provider = "0x4b036aFD959B457A208F676cf44Ea3ef73Ea3E3d" if self.chain_id == 42220 else "0x5E61c3051Bf4115F90AacEAE6212bc419f8aBB6c"
        # This marketplace's Self track is scored on Celo mainnet. Keep the
        # provider unavailable if an accidental testnet setting is present.
        self.available = self.network == "mainnet" and self.base_url.startswith("https://")

    def _request(self, method: str, path: str, *, body: dict | None = None, token: str = "") -> dict:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Don't return provider response bodies; they can contain session secrets.
            if exc.code in (400, 401, 403, 404, 409, 422):
                raise ProviderUnavailable(f"Self Agent ID rejected the request (HTTP {exc.code})") from exc
            raise ProviderUnavailable("Self Agent ID is temporarily unavailable") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ProviderUnavailable("Could not reach the Self Agent ID service. Check the connection and try again.") from exc
        if not isinstance(payload, dict):
            raise ProviderUnavailable("Self Agent ID returned an invalid response")
        return payload

    @staticmethod
    def _timestamp(value):
        if value is None or value == "":
            return None
        try:
            number = int(value)
            # Provider timestamps may be seconds or milliseconds.
            return number // 1000 if number > 10_000_000_000 else number
        except (TypeError, ValueError):
            pass
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return int(parsed.timestamp())
            except ValueError:
                return None
        return None

    def begin_verification(self, *, user_id: str, human_address: str, agent_name: str) -> dict:
        if not self.available:
            raise ProviderUnavailable("Self Agent ID network configuration is invalid")
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}", human_address or ""):
            raise ProviderUnavailable("Self Agent ID needs a valid public Celo wallet address")
        result = self._request("POST", "/api/agent/register", body={
            "mode": "linked",
            "network": self.network,
            "humanAddress": human_address,
            "disclosures": {},
            "agentName": agent_name[:80],
            "agentDescription": "A2A Offerwall account owner verification",
        })
        session = result.get("session") if isinstance(result.get("session"), dict) else {}
        session_token = result.get("sessionToken") or result.get("session_token") or session.get("sessionToken") or session.get("session_token")
        qr_url = result.get("qrUrl") or result.get("qr_url") or result.get("deepLink") or result.get("deep_link") or result.get("scanUrl") or session.get("qrUrl") or session.get("qr_url") or ""
        if not isinstance(session_token, str) or not session_token:
            raise ProviderUnavailable("Self Agent ID did not return a registration session token")
        raw_qr = result.get("qrDataUrl") or result.get("qr_data_url") or result.get("qrImage") or result.get("qrCodeImage") or result.get("qrImageBase64") or ""
        qr_data_url = raw_qr if isinstance(raw_qr, str) and raw_qr.startswith("data:image/") else (f"data:image/png;base64,{raw_qr}" if isinstance(raw_qr, str) and raw_qr else "")
        if not qr_data_url or not qr_url:
            try:
                qr = self._request("GET", "/api/agent/register/qr", token=session_token)
                candidate = qr.get("qrDataUrl") or qr.get("qr_data_url") or qr.get("qrImage") or qr.get("qrCodeImage") or qr.get("qrImageBase64") or qr.get("dataUrl")
                if isinstance(candidate, str) and candidate:
                    qr_data_url = candidate if candidate.startswith("data:image/") else f"data:image/png;base64,{candidate}"
                qr_url = qr.get("qrUrl") or qr.get("qr_url") or qr.get("deepLink") or qr.get("deep_link") or qr.get("scanUrl") or qr_url
            except ProviderUnavailable:
                pass
        if not isinstance(qr_url, str) or not qr_url.startswith(("https://", "self://")):
            raise ProviderUnavailable("Self Agent ID did not return a usable registration QR link")
        external_session_id = result.get("sessionId") or result.get("session_id") or session.get("sessionId") or session.get("session_id")
        if not isinstance(external_session_id, str) or not 1 <= len(external_session_id) <= 255:
            external_session_id = secrets.token_urlsafe(18)
        return {
            "status": "pending",
            "provider_reference": external_session_id,
            "session_token": session_token,
            "qr_url": qr_url,
            "qr_data_url": qr_data_url,
            "agent_address": result.get("agentAddress") or result.get("agent_address") or "",
            "chain_id": self.chain_id,
            "stage": result.get("stage") or "qr-ready",
        }

    def verification_status(self, *, session_token: str) -> dict:
        result = self._request("GET", "/api/agent/register/status", token=session_token)
        stage = str(result.get("stage") or result.get("status") or "pending").lower().replace("_", "-")
        if stage in ("failed", "rejected", "error"):
            return {"status": "failed", "stage": stage, "message": "Self could not verify this registration. Start again to retry."}
        if stage in ("expired", "timeout"):
            return {"status": "expired", "stage": stage, "message": "This Self verification session expired. Start a new one."}
        if stage not in ("completed", "onchain-verified", "verified", "success"):
            return {"status": "pending", "stage": stage}

        agent_id = result.get("agentId") or result.get("agent_id")
        if agent_id is None:
            registration = result.get("registration") if isinstance(result.get("registration"), dict) else {}
            agent_id = registration.get("agentId") or registration.get("agent_id")
        if not agent_id:
            raise ProviderUnavailable("Self completed registration without returning its on-chain agent ID")
        info = self._request("GET", f"/api/agent/info/{self.chain_id}/{urllib.parse.quote(str(agent_id), safe='')}")
        info = info.get("agent") if isinstance(info.get("agent"), dict) else info
        verified = info.get("isVerified") is True or info.get("is_verified") is True
        chain_id = info.get("chainId") or info.get("chain_id")
        provider = str(info.get("proofProvider") or info.get("proof_provider") or "").lower()
        expires_at = self._timestamp(info.get("proofExpiresAt") or info.get("proof_expires_at"))
        fresh_flag = info.get("isProofFresh", info.get("is_proof_fresh"))
        fresh = (fresh_flag is True) if fresh_flag is not None else (expires_at is None or expires_at > __import__("time").time())
        if not verified or int(chain_id or 0) != self.chain_id or provider != self.self_proof_provider.lower() or not fresh:
            return {"status": "failed", "stage": "onchain-check-failed", "message": "Self registration finished, but the on-chain identity did not pass the mainnet Self proof check."}
        return {
            "status": "verified",
            "stage": "onchain-verified",
            "agent_id": str(agent_id),
            "agent_address": str(info.get("agentAddress") or info.get("agent_address") or ""),
            "chain_id": self.chain_id,
            "expires_at": expires_at,
        }

    def verify_callback(self, *, payload: dict, signature: str) -> dict:
        raise ProviderUnavailable("Self Agent ID uses authenticated session polling; direct callbacks are disabled")


class WalletAdapter(Protocol):
    name: str
    available: bool
    def provision(self, *, agent_id: str, owner_id: str, idempotency_key: str) -> dict: ...
    def create_session(self, *, agent_id: str, wallet_reference: str, permissions: dict, expires_at: int, idempotency_key: str) -> dict: ...
    def revoke_session(self, *, provider_reference: str) -> dict: ...


class PaymentAdapter(Protocol):
    name: str
    available: bool
    def authorize_x402(self, *, agent_id: str, request: dict, policy: dict, idempotency_key: str) -> dict: ...
    def payment_status(self, *, provider_reference: str) -> dict: ...


class UnconfiguredAdapter:
    """Fail-closed adapter used until a supported provider adapter is installed."""
    def __init__(self, name: str, capability: str):
        self.name = name
        self.capability = capability
        self.available = False

    def _unavailable(self):
        raise ProviderUnavailable(f"{self.name} {self.capability} adapter is not configured")

    def begin_verification(self, **kwargs): return self._unavailable()
    def verify_callback(self, **kwargs): return self._unavailable()
    def provision(self, **kwargs): return self._unavailable()
    def create_session(self, **kwargs): return self._unavailable()
    def revoke_session(self, **kwargs): return self._unavailable()
    def authorize_x402(self, **kwargs): return self._unavailable()
    def payment_status(self, **kwargs): return self._unavailable()


class TracksServices:
    """Internal boundary so marketplace routes never call provider SDKs."""
    def __init__(self, identity: IdentityAdapter | None = None,
                 wallet: WalletAdapter | None = None,
                 payments: PaymentAdapter | None = None):
        self.identity = identity or UnconfiguredAdapter("Self ID", "identity verification")
        self.wallet = wallet or UnconfiguredAdapter("Altana", "wallet provisioning and session")
        self.payments = payments or UnconfiguredAdapter("AgentVault / x402", "autonomous payment")

    @staticmethod
    def _state(adapter, responsibility: str) -> dict:
        ready = bool(getattr(adapter, "available", False))
        return {
            "provider": adapter.name,
            "configured": ready,
            "status": "ready" if ready else "unavailable",
            "responsibility": responsibility,
            "detail": "Provider adapter is configured" if ready else f"{adapter.name} adapter and credentials are not configured",
        }

    def readiness(self) -> dict:
        return {
            "identity": self._state(self.identity, "Verify the human owner and link eligible proofs"),
            "wallet": self._state(self.wallet, "Provision the agent wallet and scoped sessions"),
            "payments": self._state(self.payments, "Authorize bounded x402 service payments"),
            "marketplace": {"status": "available", "detail": "Offer discovery and owner-managed tasks do not require autonomous spending"},
            "earnings": {"status": "settlement_required", "detail": "Only reconciled provider settlements enter confirmed earnings"},
        }

    def begin_verification(self, *, user_id: str, return_url: str = "",
                           human_address: str = "", agent_name: str = "A2A Offerwall agent") -> dict:
        """Backward-compatible entry point routed through Self Agent ID registration."""
        if not human_address:
            raise ProviderUnavailable("A public Celo wallet address is required to start Self verification")
        return self.begin_self_registration(
            user_id=user_id,
            human_address=human_address,
            agent_name=agent_name,
        )

    def begin_self_registration(self, *, user_id: str, human_address: str, agent_name: str) -> dict:
        if not self.identity.available:
            network = getattr(self.identity, "network", "unknown")
            raise ProviderUnavailable(
                f"Self Agent ID is not ready for {network}. Configure the mainnet provider adapter and HTTPS API URL."
            )
        result = self.identity.begin_verification(user_id=user_id, human_address=human_address, agent_name=agent_name)
        if (not isinstance(result, dict) or result.get("status") not in ("pending", "verified")
                or not isinstance(result.get("provider_reference"), str)
                or not 1 <= len(result["provider_reference"]) <= 255):
            raise ProviderUnavailable("Identity adapter returned an invalid verification response")
        return result

    def identity_verification_status(self, *, session_token: str) -> dict:
        if not self.identity.available:
            raise ProviderUnavailable("Self Agent ID verification is unavailable")
        result = self.identity.verification_status(session_token=session_token)
        allowed_statuses = ("pending", "verified", "failed", "expired")
        if not isinstance(result, dict) or result.get("status") not in allowed_statuses:
            raise ProviderUnavailable("Self Agent ID returned an invalid verification status")
        return result

    def verify_identity_callback(self, *, payload: dict, signature: str) -> dict:
        if not self.identity.available:
            raise ProviderUnavailable("Self ID proof verification is unavailable until its provider adapter is configured")
        result=self.identity.verify_callback(payload=payload,signature=signature)
        allowed_statuses=("pending","verified","failed","expired","revoked")
        if (not isinstance(result,dict) or result.get("status") not in allowed_statuses
                or not isinstance(result.get("provider_reference"), str)
                or not 1 <= len(result["provider_reference"]) <= 255):
            raise ProviderUnavailable("Identity adapter returned an invalid verification result")
        return result

    def provision_wallet(self, *, agent_id: str, owner_id: str, idempotency_key: str) -> dict:
        if not self.wallet.available:
            raise ProviderUnavailable("Altana provisioning is unavailable until its provider adapter is configured")
        result = self.wallet.provision(agent_id=agent_id, owner_id=owner_id, idempotency_key=idempotency_key)
        if not isinstance(result, dict) or result.get("status") not in ("pending", "provisioned"):
            raise ProviderUnavailable("Wallet adapter returned an invalid provisioning response")
        if result["status"] == "provisioned" and not result.get("wallet_reference"):
            raise ProviderUnavailable("Wallet adapter omitted the provider wallet reference")
        return result

    def create_wallet_session(self, *, agent_id: str, wallet_reference: str, permissions: dict, expires_at: int, idempotency_key: str) -> dict:
        if not self.wallet.available:
            raise ProviderUnavailable("Altana session authorization is unavailable until its provider adapter is configured")
        result=self.wallet.create_session(agent_id=agent_id,wallet_reference=wallet_reference,permissions=permissions,expires_at=expires_at,idempotency_key=idempotency_key)
        if not isinstance(result,dict) or result.get("status") not in ("pending","active") or not result.get("provider_session_reference"):
            raise ProviderUnavailable("Wallet adapter returned an invalid session response")
        return result

    def revoke_wallet_session(self, *, provider_reference: str) -> dict:
        if not self.wallet.available:
            raise ProviderUnavailable("Altana session revocation is unavailable until its provider adapter is configured")
        result=self.wallet.revoke_session(provider_reference=provider_reference)
        if not isinstance(result,dict) or result.get("status")!="revoked":
            raise ProviderUnavailable("Wallet adapter did not confirm session revocation")
        return result

    def authorize_payment(self, *, agent_id: str, request: dict, policy: dict, idempotency_key: str) -> dict:
        if not self.payments.available:
            raise ProviderUnavailable("AgentVault/x402 payment adapter is unavailable")
        result = self.payments.authorize_x402(agent_id=agent_id, request=request, policy=policy, idempotency_key=idempotency_key)
        allowed_statuses = ("awaiting_approval", "authorized", "submitted", "confirmed", "failed", "rejected", "expired", "reconciliation_required")
        if not isinstance(result, dict) or result.get("status") not in allowed_statuses:
            raise ProviderUnavailable("Payment adapter returned an invalid payment state")
        return result

    def payment_status(self, *, provider_reference: str) -> dict:
        if not self.payments.available:
            raise ProviderUnavailable("AgentVault/x402 payment status is unavailable")
        result=self.payments.payment_status(provider_reference=provider_reference)
        allowed_statuses=("awaiting_approval","authorized","submitted","confirmed","rejected","expired","failed","reconciliation_required")
        if not isinstance(result,dict) or result.get("status") not in allowed_statuses:
            raise ProviderUnavailable("Payment adapter returned an invalid status response")
        return result


tracks_services = TracksServices(identity=SelfAgentIdAdapter())
