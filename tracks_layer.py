"""Provider-independent identity, wallet, and payment service boundaries.

Live adapters are deliberately not registered by default. A provider's SDK,
credentials, callback verification, network, and deployment policy must be
configured before an adapter can report readiness or move value.
"""
from __future__ import annotations

from typing import Protocol


class ProviderUnavailable(RuntimeError):
    pass


class IdentityAdapter(Protocol):
    name: str
    available: bool
    def begin_verification(self, *, user_id: str, return_url: str) -> dict: ...
    def verify_callback(self, *, payload: dict, signature: str) -> dict: ...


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

    def begin_verification(self, *, user_id: str, return_url: str) -> dict:
        if not self.identity.available:
            raise ProviderUnavailable("Self ID verification is unavailable until its provider adapter is configured")
        result = self.identity.begin_verification(user_id=user_id, return_url=return_url)
        if (not isinstance(result, dict) or result.get("status") not in ("pending", "verified")
                or not isinstance(result.get("provider_reference"), str)
                or not 1 <= len(result["provider_reference"]) <= 255):
            raise ProviderUnavailable("Identity adapter returned an invalid verification response")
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


tracks_services = TracksServices()

