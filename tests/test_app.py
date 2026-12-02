import json
import os
import tempfile
import unittest
from pathlib import Path

import app
import agent_system
from tracks_layer import ProviderUnavailable, TracksServices


def record(**kwargs):
    defaults = {"status":"active", "capabilities":"[]", "ai_policy":"allowed", "human_required":0,
                "verification_required":0, "identity_status":"unverified", "autopilot":0,
                "acceptance":"manual", "approved_categories":"[]", "category":"Research"}
    defaults.update(kwargs)
    for key in ("capabilities", "approved_categories"):
        if isinstance(defaults[key], list): defaults[key] = json.dumps(defaults[key])
    return defaults


class EligibilityTests(unittest.TestCase):
    def test_database_initializes_preview_catalog_and_separate_payment_state(self):
        old_path = app.DB_PATH
        with tempfile.TemporaryDirectory() as folder:
            app.DB_PATH = Path(folder) / "test.sqlite3"
            app.init_db()
            db = app.connect_db()
            self.assertEqual(db.execute("SELECT count(*) FROM opportunities WHERE publisher_type='Sample'").fetchone()[0], 4)
            columns = {row[1] for row in db.execute("PRAGMA table_info(tasks)")}
            self.assertIn("status", columns)
            self.assertIn("payment_status", columns)
            agent_system.migrate(db)
            table_names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("agent_connections", table_names)
            self.assertIn("agent_spending_authorizations", table_names)
            for table in ("identity_verifications", "wallet_sessions", "wallet_provision_requests", "spending_reservations", "agent_payments", "agent_earnings", "financial_audit_log"):
                self.assertIn(table, table_names)
            self.assertIn("human_escalation", {row[1] for row in db.execute("PRAGMA table_info(agents)")})
            db.close()
        app.DB_PATH = old_path

    def test_capability_match_requires_every_requirement(self):
        offer = record(capabilities=["research", "summarization"])
        self.assertIsNone(app.eligibility_error(offer, record(capabilities=["research", "summarization", "writing"])))
        self.assertEqual(app.eligibility_error(offer, record(capabilities=["research"])), "Agent does not meet the listed capabilities")

    def test_paused_agent_cannot_accept(self):
        self.assertEqual(app.eligibility_error(record(), record(status="paused")), "Agent is inactive")

    def test_ai_prohibited_and_identity_requirements_are_enforced(self):
        self.assertEqual(app.eligibility_error(record(ai_policy="prohibited"), record()), "This publisher does not allow AI participation")
        verified_offer = record(verification_required=1)
        self.assertIn("identity verification", app.eligibility_error(verified_offer, record(), "unverified"))
        self.assertIsNone(app.eligibility_error(verified_offer, record(), "verified"))

    def test_autopilot_never_accepts_human_required_or_ai_prohibited_work(self):
        policy = record(autopilot=1, acceptance="eligible")
        self.assertFalse(app.should_auto_accept(policy, record(human_required=1)))
        self.assertFalse(app.should_auto_accept(policy, record(ai_policy="prohibited")))

    def test_autopilot_modes_and_owner_categories(self):
        offer = record(category="Research")
        self.assertFalse(app.should_auto_accept(record(autopilot=0, acceptance="eligible"), offer))
        self.assertFalse(app.should_auto_accept(record(autopilot=1, acceptance="manual"), offer))
        self.assertTrue(app.should_auto_accept(record(autopilot=1, acceptance="eligible"), offer))
        self.assertFalse(app.should_auto_accept(record(autopilot=1, acceptance="rules", approved_categories=["Testing"]), offer))
        self.assertTrue(app.should_auto_accept(record(autopilot=1, acceptance="rules", approved_categories=["Research"]), offer))


class AgentConnectorTests(unittest.TestCase):
    def test_manifest_validation_separates_declared_capabilities(self):
        manifest = agent_system.validate_manifest({
            "protocol_version": "1.0",
            "agent": {"id": "remote-123", "name": "Research Agent"},
            "capabilities": ["Research and analysis", {"key": "data.collection", "name": "Data collection"}],
        })
        self.assertEqual(manifest["protocol_version"], "1.0")
        self.assertEqual(manifest["capabilities"][0]["key"], "research-and-analysis")
        self.assertEqual(manifest["capabilities"][1]["key"], "data.collection")

    def test_manifest_rejects_unknown_protocol_and_malformed_capability(self):
        with self.assertRaisesRegex(ValueError, "Unsupported connector"):
            agent_system.validate_manifest({"protocol_version": "9", "agent": {"id": "x", "name": "X"}, "capabilities": []})
        with self.assertRaisesRegex(ValueError, "invalid capability"):
            agent_system.validate_manifest({"protocol_version": "1.0", "agent": {"id": "x", "name": "X"}, "capabilities": ["Bad capability!"]})

    def test_endpoint_blocks_http_credentials_and_private_addresses(self):
        for endpoint in ("http://example.com", "https://user:pass@example.com", "https://127.0.0.1"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                agent_system.validate_endpoint(endpoint)

    def test_endpoint_rejects_private_dns_answers(self):
        def private_resolver(host, port, **kwargs):
            return [(None, None, None, None, ("10.0.0.8", port))]
        with self.assertRaisesRegex(ValueError, "public IP"):
            agent_system.validate_endpoint("https://agent.example.com", private_resolver)

    def test_endpoint_allows_pinned_public_dns_answers(self):
        def public_resolver(host, port, **kwargs):
            return [(None, None, None, None, ("8.8.8.8", port))]
        parsed, addresses = agent_system.validate_endpoint("https://agent.example.com/a2a", public_resolver)
        self.assertEqual(parsed.hostname, "agent.example.com")
        self.assertEqual(addresses, ["8.8.8.8"])

    def test_connector_secrets_are_encrypted_and_require_configured_key(self):
        from cryptography.fernet import Fernet
        old = os.environ.get("A2A_SECRET_ENCRYPTION_KEY")
        try:
            os.environ.pop("A2A_SECRET_ENCRYPTION_KEY", None)
            with self.assertRaisesRegex(RuntimeError, "not configured"):
                agent_system.encrypt_secret("private-token")
            os.environ["A2A_SECRET_ENCRYPTION_KEY"] = Fernet.generate_key().decode("ascii")
            encrypted = agent_system.encrypt_secret("private-token")
            self.assertNotIn(b"private-token", encrypted)
            self.assertEqual(agent_system.decrypt_secret(encrypted), "private-token")
        finally:
            if old is None:
                os.environ.pop("A2A_SECRET_ENCRYPTION_KEY", None)
            else:
                os.environ["A2A_SECRET_ENCRYPTION_KEY"] = old


class TracksServiceTests(unittest.TestCase):
    def test_unconfigured_providers_fail_closed_and_report_separate_readiness(self):
        services = TracksServices()
        readiness = services.readiness()
        self.assertEqual(readiness["identity"]["status"], "unavailable")
        self.assertEqual(readiness["wallet"]["status"], "unavailable")
        self.assertEqual(readiness["payments"]["status"], "unavailable")
        self.assertEqual(readiness["marketplace"]["status"], "available")
        with self.assertRaisesRegex(ProviderUnavailable, "Self ID"):
            services.begin_verification(user_id="user-1", return_url="/identity")

    def test_injected_provider_adapters_use_contract_and_validate_responses(self):
        class Identity:
            name = "Self ID test adapter"
            available = True
            def begin_verification(self, **kwargs): return {"status":"pending","provider_reference":"verify-1"}
            def verify_callback(self, **kwargs): return {"status":"verified","provider_reference":"verify-1","proof_reference":"proof-1","expires_at":9999999999}
        class Wallet:
            name = "Altana test adapter"
            available = True
            def provision(self, **kwargs): return {"status":"provisioned","wallet_reference":"wallet-1","public_address":"0xabc","network":"testnet","asset_support":["USDC"]}
            def create_session(self, **kwargs): return {"status":"active","provider_session_reference":"session-1"}
            def revoke_session(self, **kwargs): return {"status":"revoked"}
        class Payments:
            name = "AgentVault test adapter"
            available = True
            def authorize_x402(self, **kwargs): return {"status":"authorized","provider_reference":"payment-1"}
            def payment_status(self, **kwargs): return {"status":"confirmed","transaction_reference":"tx-1"}

        services = TracksServices(Identity(), Wallet(), Payments())
        self.assertEqual(services.begin_verification(user_id="user-1", return_url="/identity")["status"], "pending")
        self.assertEqual(services.verify_identity_callback(payload={"id":"verify-1"},signature="signed")["proof_reference"],"proof-1")
        self.assertEqual(services.provision_wallet(agent_id="agent-1", owner_id="user-1", idempotency_key="wallet-key-1")["wallet_reference"], "wallet-1")
        self.assertEqual(services.create_wallet_session(agent_id="agent-1",wallet_reference="wallet-1",permissions={"pay_x402":True},expires_at=9999999999,idempotency_key="session-key-1")["status"], "active")
        self.assertEqual(services.revoke_wallet_session(provider_reference="session-1")["status"], "revoked")
        self.assertEqual(services.authorize_payment(agent_id="agent-1", request={"network":"testnet"}, policy={}, idempotency_key="pay-key-0001")["status"], "authorized")
        self.assertEqual(services.payment_status(provider_reference="payment-1")["status"], "confirmed")

        class InvalidPayments(Payments):
            def authorize_x402(self, **kwargs): return {"status":"paid_anyway"}
        with self.assertRaisesRegex(ProviderUnavailable, "invalid payment state"):
            TracksServices(Identity(), Wallet(), InvalidPayments()).authorize_payment(agent_id="agent-1", request={}, policy={}, idempotency_key="pay-key-0002")


class AgentApiTests(unittest.TestCase):
    def test_create_agent_scopes_ownership_and_denies_spending(self):
        old_path = app.DB_PATH
        with tempfile.TemporaryDirectory() as folder:
            app.DB_PATH = Path(folder) / "api.sqlite3"
            app.init_db()
            db = app.connect_db()
            for user_id, email in (("owner-a", "a@example.test"), ("owner-b", "b@example.test")):
                salt = "11" * 16
                db.execute("INSERT INTO users(id,email,salt,password_hash,created_at) VALUES(?,?,?,?,?)", (user_id, email, salt, app.password_digest("irrelevant", salt), app.now()))
            class HandlerHarness:
                def __init__(self, data=None, command="POST"):
                    self.data = data or {}
                    self.command = command
                    self.headers = {}
                    self.status = None
                    self.response = None
                def body(self): return self.data
                def send_json(self, data, status=200, headers=None):
                    self.response, self.status = data, status
                def record_agent_activity(self, *args, **kwargs):
                    return app.Handler.record_agent_activity(self, *args, **kwargs)
                def audit(self, *args, **kwargs):
                    return app.Handler.audit(self, *args, **kwargs)
                def agent_summary(self, *args, **kwargs):
                    return app.Handler.agent_summary(self, *args, **kwargs)

            owner = dict(db.execute("SELECT * FROM users WHERE id='owner-a'").fetchone())
            other = dict(db.execute("SELECT * FROM users WHERE id='owner-b'").fetchone())
            old_services=app.tracks_services
            class Identity:
                name="Self ID test adapter"
                available=True
                def begin_verification(self,**kwargs): return {"status":"pending","provider_reference":"verify-owner-a","session_token":"private-session-token","qr_url":"https://self.xyz/verify/session"}
                def verify_callback(self,**kwargs): return {"status":"verified","provider_reference":"verify-owner-a","proof_reference":"proof-owner-a","expires_at":app.now()+3600}
            app.tracks_services=TracksServices(identity=Identity())
            harness = HandlerHarness({
                    "name": "Research Agent", "description": "Careful public research",
                    "capabilities": ["research", "summarization"], "supported_languages": ["English"],
                    "instructions": "Cite sources", "human_escalation": "Ask before contacting anyone.",
                })
            app.Handler.create_agent(harness, db, owner)
            self.assertEqual(harness.status, 201)
            agent_id = harness.response["id"]
            self.assertEqual(harness.response["status"], "active")
            harness.data={"human_address":"0x1111111111111111111111111111111111111111"}
            app.Handler.begin_identity_verification(harness,db,owner)
            self.assertEqual(harness.status,202)
            harness.headers={"X-Self-Signature":"provider-signed"}
            app.Handler.self_id_webhook(harness,db)
            self.assertEqual(harness.response["owner_status"],"verified")
            self.assertEqual(db.execute("SELECT identity_status FROM users WHERE id='owner-a'").fetchone()[0],"verified")
            self.assertEqual(db.execute("SELECT verification_status FROM agent_ownership WHERE agent_id=?",(agent_id,)).fetchone()[0],"verified")
            harness.command = "GET"
            app.Handler.agents(harness, db, owner)
            self.assertEqual(harness.status, 200)
            mine = harness.response
            self.assertEqual(len(mine), 1)
            self.assertEqual(mine[0]["human_escalation"], "Ask before contacting anyone.")
            with self.assertRaises(app.APIError) as raised:
                app.Handler.agent_action(harness, db, other, ["", "api", "agents", agent_id])
            self.assertEqual(raised.exception.status, 404)

            harness.command = "PATCH"
            harness.data = {"daily_limit_cents":10000,"max_per_task_cents":5000,"allow_paid_services":True,"spending_asset":"USDT0","spending_network":"flare-coston2","approved_vendors":["Example"],"approval_threshold_cents":2500,"spending_window_seconds":3600,"max_requests_per_window":4}
            app.Handler.update_agent_policy(harness, db, owner, agent_id)
            self.assertEqual(harness.response["policy_status"], "configured_disabled")
            policy = db.execute("SELECT policy_status,allow_paid_services,permissions,approved_vendors FROM policies WHERE agent_id=?", (agent_id,)).fetchone()
            self.assertEqual(policy["policy_status"], "configured_disabled")
            self.assertEqual(policy["allow_paid_services"], 0)
            self.assertTrue(json.loads(policy["permissions"])["purchase_services"])
            self.assertEqual(json.loads(policy["approved_vendors"]), ["Example"])

            harness.command = "POST"
            harness.data = {"idempotency_key":"wallet-test-0001"}
            with self.assertRaises(app.APIError) as unavailable_wallet:
                app.Handler.provision_agent_wallet(harness, db, owner, agent_id)
            self.assertEqual(unavailable_wallet.exception.status, 503)
            self.assertEqual(db.execute("SELECT status FROM wallet_provision_requests WHERE agent_id=?", (agent_id,)).fetchone()[0], "unavailable")

            spending = {"agent_id": agent_id, "idempotency_key": "auth-test-0001", "vendor": "Example", "category": "Research", "amount_cents": 2500,"asset":"USDT0","network":"flare-coston2"}
            harness.data = spending
            app.Handler.authorize_agent_spending(harness, db, owner, agent_id)
            self.assertEqual(harness.status, 409)
            denied = harness.response
            self.assertEqual(denied["status"], "denied")
            self.assertFalse(denied["payment_sent"])
            app.Handler.authorize_agent_spending(harness, db, owner, agent_id)
            self.assertEqual(harness.status, 409)
            self.assertEqual(harness.response["authorization_id"], denied["authorization_id"])
            self.assertEqual(db.execute("SELECT count(*) FROM agent_spending_authorizations WHERE agent_id=?", (agent_id,)).fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM ledger WHERE agent_id=?", (agent_id,)).fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT status FROM agent_payments WHERE agent_id=?", (agent_id,)).fetchone()[0], "rejected")
            self.assertEqual(db.execute("SELECT count(*) FROM financial_audit_log WHERE agent_id=?", (agent_id,)).fetchone()[0], 1)
            db.close()
        app.tracks_services=old_services
        app.DB_PATH = old_path


if __name__ == "__main__": unittest.main()
