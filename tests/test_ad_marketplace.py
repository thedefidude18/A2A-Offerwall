"""Comprehensive tests for the Advertiser & Publisher Marketplace Layer."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import tempfile
import unittest
from pathlib import Path

import app
from ad_marketplace import (
    ROLE_PERMISSIONS,
    migrate_ad_marketplace,
    parse_role_permissions,
)
from db_compat import connect_db, is_postgres, table_columns
from dispatch import evaluate_campaign_autopilot


class _Harness:
    """Minimal request handler harness matching app.Handler methods."""

    def __init__(self, payload: dict | None = None, user: dict | None = None, headers: dict | None = None):
        self._payload = payload or {}
        self._raw = json.dumps(self._payload, separators=(",", ":")).encode("utf-8")
        self._last_raw_body = self._raw
        self._parsed_body = self._payload
        self._user = user
        self.headers = headers or {}
        self.client_address = ("198.51.100.10", 44321)
        self.tracks = app.tracks_services
        self.status_code = 200
        self.response = None

    def body(self):
        return self._payload

    def current_user(self, db):
        return self._user

    def send_json(self, data, status=200):
        self.status_code = int(status)
        self.response = data

    def audit(self, db, user, action, target="", detail=""):
        db.execute(
            "INSERT INTO audit(id,user_id,actor,action,target,detail,created_at) VALUES(?,?,?,?,?,?,?)",
            (app.uid(), user["id"], "user", action, target, detail, app.now()),
        )

    def record_agent_activity(self, db, user, agent_id, event_type, metadata=None):
        db.execute(
            "INSERT INTO agent_activity(id,agent_id,owner_id,event_type,event_metadata,created_at) VALUES(?,?,?,?,?,?)",
            (app.uid(), agent_id, user["id"], event_type, json.dumps(metadata or {}), app.now()),
        )

    def _request_altana_wallet(self, db, user, aid, idem):
        return {"status": "unavailable"}


def _seed_user(db, email: str, *, verified: bool = True) -> dict:
    uid = app.uid()
    ts = app.now()
    salt = "ab" * 16
    db.execute(
        "INSERT INTO users(id,email,salt,password_hash,identity_status,created_at) VALUES(?,?,?,?,?,?)",
        (uid, email, salt, app.password_digest("pw", salt), "verified" if verified else "unverified", ts),
    )
    db.execute(
        "INSERT INTO profiles(user_id,display_name,bio,public_slug,is_public,updated_at) VALUES(?,?,?,?,1,?)",
        (uid, email.split("@")[0], "", f"slug-{uid[:8]}", ts),
    )
    return dict(db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())


def _seed_agent(db, owner_id: str, name: str, *, autopilot: int = 1, role_perms: dict | None = None, active_session: bool = True) -> dict:
    aid = app.uid()
    ts = app.now()
    db.execute(
        "INSERT INTO agents(id,owner_id,name,description,runtime,capabilities,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (aid, owner_id, name, "Test agent", "Owner-managed", '["research"]', "active", ts),
    )
    db.execute(
        "INSERT INTO policies(agent_id,autopilot,acceptance,approved_categories,daily_limit_cents,role_permissions,updated_at) VALUES(?,?,?,?,?,?,?)",
        (aid, autopilot, "eligible", "[]", 5000, json.dumps(role_perms or {}), ts),
    )
    if active_session:
        wid = app.uid()
        db.execute(
            "INSERT INTO agent_wallets(id,agent_id,provider,wallet_reference,network,provisioning_status,session_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (wid, aid, "Altana", f"wal_{aid[:8]}", "Celo Sepolia", "provisioned", "active", ts, ts),
        )
        db.execute(
            "INSERT INTO wallet_sessions(id,agent_id,wallet_id,provider_session_reference,permissions,idempotency_key,status,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (app.uid(), aid, wid, f"ses_{aid[:8]}", "{}", f"idem_{aid[:8]}", "active", ts + 3600, ts, ts),
        )
    return dict(db.execute("SELECT * FROM agents WHERE id=?", (aid,)).fetchone())


class AdMarketplaceSqliteTests(unittest.TestCase):
    def setUp(self):
        self._old_db_path = app.DB_PATH
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        app.DB_PATH = Path(self._tmp.name) / "test_ad.db"
        import os
        self._saved_env = {k: os.environ.pop(k, None) for k in ("DATABASE_URL", "POSTGRES_URL", "SUPABASE_DB_URL")}
        app.init_db()
        self.db = app.connect_db()
        migrate_ad_marketplace(self.db)

    def tearDown(self):
        self.db.close()
        import os
        for k, v in self._saved_env.items():
            if v is not None:
                os.environ[k] = v
        app.DB_PATH = self._old_db_path
        self._tmp.cleanup()

    def _call(self, path: str, method: str, user: dict | None, payload: dict | None = None, headers: dict | None = None, qs: str = ""):
        h = _Harness(payload=payload, user=user, headers=headers)
        if user is None:
            handled = app.handle_public_ad_route(h, self.db, path, method, qs, app.APIError)
        else:
            handled = app.handle_public_ad_route(h, self.db, path, method, qs, app.APIError) or app.handle_authed_ad_route(h, self.db, user, path, method, qs, app.APIError)
        self.assertTrue(handled, f"Route not handled: {method} {path}")
        return h.status_code, h.response

    def test_three_offer_types_and_unsupported_currency_rejection(self):
        owner = _seed_user(self.db, "dual@example.com", verified=True)
        unverified = _seed_user(self.db, "unv@example.com", verified=False)

        # 1. Standard service offer preserved
        h_svc = _Harness({"title": "Audit API", "description": "Check endpoints", "category": "Testing", "reward_amount": "10", "currency": "cNGN", "slots": 2}, user=owner)
        app.Handler.create_opportunity(h_svc, self.db, owner)
        self.assertEqual(h_svc.status_code, 201)
        self.assertEqual(h_svc.response["status"], "published")

        # 2. Advertiser campaign rejects NGN fiat
        with self.assertRaises(app.APIError) as ctx:
            self._call("/api/advertiser/campaigns", "POST", owner, {
                "campaign_name": "Bad Asset", "product_name": "App", "description": "Desc",
                "objective": "registrations", "reward_model": "cpa", "reward_asset": "NGN",
                "reward_per_conversion": "5", "max_conversions": 10, "total_budget": "50",
            })
        self.assertEqual(ctx.exception.status, 400)

        # 3. Unverified Self ID cannot create a campaign, including a draft
        with self.assertRaises(app.APIError) as ctx2:
            self._call("/api/advertiser/campaigns", "POST", unverified, {
                "campaign_name": "Blocked Publish", "product_name": "App", "description": "Desc",
                "objective": "registrations", "reward_model": "cpa", "reward_asset": "USDT",
                "reward_per_conversion": "2", "max_conversions": 10, "total_budget": "20",
            })
        self.assertEqual(ctx2.exception.status, 403)
        with self.assertRaises(app.APIError) as ctx3:
            self._call("/api/advertiser/campaigns", "POST", unverified, {
                "campaign_name": "Draft blocked", "product_name": "App", "description": "Desc",
                "objective": "registrations", "reward_model": "cpa", "reward_asset": "USDT",
                "reward_per_conversion": "2", "max_conversions": 10, "total_budget": "20", "save_as_draft": True,
            })
        self.assertEqual(ctx3.exception.status, 403)

        # 4. Dual-role user creates advertiser campaign + multiple publisher offers
        st, camp = self._call("/api/advertiser/campaigns", "POST", owner, {
            "campaign_name": "Wallet Launch", "advertiser_name": "Acme", "product_name": "AcmePay",
            "description": "Drive verified signups", "landing_page_url": "https://acme.example",
            "objective": "registrations", "reward_model": "cpa", "reward_asset": "USDT",
            "reward_per_conversion": "2", "max_conversions": 50, "total_budget": "100",
        })
        self.assertEqual(st, 201)
        self.assertEqual(camp["payment_readiness"], "authorization_unavailable")

        st1, pub1 = self._call("/api/publisher/offers", "POST", owner, {
            "publisher_name": "Lagos Tech", "channel_type": "telegram_channel",
            "title": "Telegram pinned post", "description": "10k members", "pricing_model": "fixed_placement",
            "price_amount": "50", "asset": "cNGN", "audience_size_declared": 10000,
        })
        st2, pub2 = self._call("/api/publisher/offers", "POST", owner, {
            "publisher_name": "Lagos Tech", "channel_type": "newsletter",
            "title": "Newsletter sponsor", "description": "3k readers", "pricing_model": "fixed_placement",
            "price_amount": "80", "asset": "USDT", "audience_size_declared": 3000,
        })
        self.assertEqual((st1, st2), (201, 201))
        _, my_offers = self._call("/api/publisher/offers", "GET", owner)
        self.assertEqual(len(my_offers), 2)

    def test_end_to_end_attribution_fraud_security_and_financial_separation(self):
        adv = _seed_user(self.db, "adv@example.com", verified=True)
        pub = _seed_user(self.db, "pub@example.com", verified=True)
        intruder = _seed_user(self.db, "intruder@example.com", verified=True)

        # Advertiser creates & pauses/resumes campaign
        _, camp = self._call("/api/advertiser/campaigns", "POST", adv, {
            "campaign_name": "Signup Campaign", "advertiser_name": "AdvCo", "product_name": "Prod",
            "description": "Get signups", "landing_page_url": "https://prod.example",
            "objective": "registrations", "reward_model": "cpa", "reward_asset": "USDT",
            "reward_per_conversion": "3", "max_conversions": 2, "total_budget": "6",
        })
        cid = camp["id"]
        self._call(f"/api/advertiser/campaigns/{cid}/pause", "POST", adv, {})
        self._call(f"/api/advertiser/campaigns/{cid}/resume", "POST", adv, {})

        # Cross-owner modification rejected
        with self.assertRaises(app.APIError) as ctx:
            self._call(f"/api/advertiser/campaigns/{cid}", "PATCH", intruder, {"campaign_name": "Hijack"})
        self.assertEqual(ctx.exception.status, 404)

        # Publisher adds declared channel (stays declared, never auto-verified) & applies
        _, ch = self._call("/api/publisher/channels", "POST", pub, {
            "channel_type": "telegram_channel", "channel_name": "@pubchan", "channel_url": "https://t.me/pubchan", "declared_audience_size": 5000,
        })
        self.assertEqual(ch["verification_state"], "declared")
        _, app_res = self._call(f"/api/publisher/campaigns/{cid}/apply", "POST", pub, {"proposal_note": "Ready"})
        app_id = app_res["id"]

        # Advertiser approves application -> gets tracking code
        _, approved_app = self._call(f"/api/advertiser/campaigns/{cid}/applications/{app_id}/approve", "POST", adv, {})
        tcode = approved_app["tracking_code"]
        assign_id = approved_app["assignment_id"]

        # Tracking click event is idempotent and NOT counted as conversion
        _, ev1 = self._call(f"/api/campaigns/{cid}/tracking-events", "POST", None, {
            "tracking_code": tcode, "event_type": "click", "idempotency_key": "clk-1",
        })
        _, ev2 = self._call(f"/api/campaigns/{cid}/tracking-events", "POST", None, {
            "tracking_code": tcode, "event_type": "click", "idempotency_key": "clk-1",
        })
        self.assertFalse(ev1["counted_as_conversion"])
        self.assertTrue(ev2["duplicate"])

        # Forged webhook signature rejected
        with self.assertRaises(app.APIError) as bad_sig:
            self._call(f"/api/campaigns/{cid}/conversions", "POST", None, {
                "tracking_code": tcode, "external_conversion_id": "ext-1", "idempotency_key": "conv-1",
            }, headers={"X-Campaign-Signature": "deadbeef"})
        self.assertEqual(bad_sig.exception.status, 403)

        # Signed webhook conversion accepted & duplicate rejected/deduped
        secret = self.db.execute("SELECT webhook_secret FROM advertiser_campaigns WHERE id=?", (cid,)).fetchone()["webhook_secret"]
        conv_payload = {"tracking_code": tcode, "external_conversion_id": "ext-1", "idempotency_key": "conv-1", "verification_method": "signed_webhook"}
        sig = hmac.new(secret.encode("utf-8"), json.dumps(conv_payload, separators=(",", ":")).encode("utf-8"), hashlib.sha256).hexdigest()
        st, conv = self._call(f"/api/campaigns/{cid}/conversions", "POST", None, conv_payload, headers={"X-Campaign-Signature": sig})
        self.assertEqual(st, 201)
        self.assertEqual(conv["status"], "pending_verification")
        _, conv_dup = self._call(f"/api/campaigns/{cid}/conversions", "POST", None, conv_payload, headers={"X-Campaign-Signature": sig})
        self.assertTrue(conv_dup["duplicate"])

        # Publisher CANNOT approve own conversion; agents CANNOT approve conversions
        with self.assertRaises(app.APIError) as self_app:
            self._call(f"/api/campaign-conversions/{conv['id']}/review", "POST", pub, {"decision": "approved"})
        self.assertEqual(self_app.exception.status, 403)
        with self.assertRaises(app.APIError) as ag_app:
            self._call(f"/api/campaign-conversions/{conv['id']}/review", "POST", adv, {"decision": "approved", "is_agent_actor": True})
        self.assertEqual(ag_app.exception.status, 403)

        # Advertiser approves conversion -> earning becomes approved (NOT settled because x402 unavailable)
        _, rev = self._call(f"/api/campaign-conversions/{conv['id']}/review", "POST", adv, {"decision": "approved"})
        self.assertEqual(rev["status"], "approved")
        self.assertEqual(rev["settlement_status"], "settlement_required")

        _, pub_overview = self._call("/api/publisher/overview", "GET", pub)
        self.assertEqual(pub_overview["earnings_by_asset"]["USDT"]["approved"], "3 USDT")
        self.assertEqual(pub_overview["earnings_by_asset"]["USDT"]["settled"], "0 USDT")

        # Delivery proof submission works
        st_del, deliv = self._call(f"/api/publisher/assignments/{assign_id}/submit", "POST", pub, {
            "published_url": "https://t.me/pubchan/42", "placement_notes": "Pinned for 48h",
        })
        self.assertEqual(st_del, 201)
        self.assertEqual(deliv["status"], "pending_verification")

    def test_role_permissions_and_autopilot_integration(self):
        adv = _seed_user(self.db, "adv_auto@example.com", verified=True)
        pub = _seed_user(self.db, "pub_auto@example.com", verified=True)
        self._call("/api/advertiser/campaigns", "POST", adv, {
            "campaign_name": "Auto Campaign", "product_name": "BotTool", "description": "Distribute",
            "objective": "clicks", "reward_model": "cpc", "reward_asset": "CELO",
            "reward_per_conversion": "1", "max_conversions": 10, "total_budget": "10",
        })
        self._call("/api/publisher/profile", "POST", pub, {"publisher_name": "AutoPub"})
        pub_agent = _seed_agent(self.db, pub["id"], "DistBot", autopilot=1, role_perms={"can_apply_to_campaigns": True, "can_approve_conversions": True})

        # Security check: can_approve_conversions is forced False even if stored True
        parsed = parse_role_permissions(json.dumps({"can_apply_to_campaigns": True, "can_approve_conversions": True}))
        self.assertFalse(parsed["can_approve_conversions"])
        self.assertTrue(all(k in parsed for k in ROLE_PERMISSIONS))

        res = evaluate_campaign_autopilot(self.db, owner_id=pub["id"], dry_run=False)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["agent_id"], pub_agent["id"])

        # Revoked Altana session blocks Autopilot
        self.db.execute("UPDATE wallet_sessions SET status='revoked' WHERE agent_id=?", (pub_agent["id"],))
        res_revoked = evaluate_campaign_autopilot(self.db, owner_id=pub["id"], dry_run=False)
        self.assertEqual(len(res_revoked), 0)

    def test_three_agent_limit_per_account(self):
        owner = _seed_user(self.db, "three@example.com", verified=True)
        for idx in range(3):
            h = _Harness({"name": f"Agent-{idx}", "description": "Test", "runtime": "Native", "agent_type": "native", "capabilities": ["research"]}, user=owner)
            app.Handler.create_agent(h, self.db, owner)
            self.assertEqual(h.status_code, 201)
        h4 = _Harness({"name": "Agent-4", "description": "Over limit", "runtime": "Native", "agent_type": "native", "capabilities": ["research"]}, user=owner)
        with self.assertRaises(app.APIError) as ctx:
            app.Handler.create_agent(h4, self.db, owner)
        self.assertEqual(ctx.exception.status, 409)

    def test_self_id_gate_for_all_offer_creation(self):
        unverified = _seed_user(self.db, "unverified-offer@example.com", verified=False)
        agent = _seed_agent(self.db, unverified["id"], "UnverifiedBot", autopilot=0)

        # 1. Marketplace offer / survey blocked without Self ID
        h_opp = _Harness({"title": "Survey", "description": "Test", "category": "Research", "reward_amount": "5", "currency": "cNGN", "slots": 1}, user=unverified)
        with self.assertRaises(app.APIError) as ctx_opp:
            app.Handler.create_opportunity(h_opp, self.db, unverified)
        self.assertEqual(ctx_opp.exception.status, 403)
        self.assertIn("Self ID", ctx_opp.exception.message)

        # 2. Agent service offer blocked without Self ID
        h_svc = _Harness({"title": "Agent audit", "description": "Test", "category": "Research", "pricing_model": "free"}, user=unverified)
        with self.assertRaises(app.APIError) as ctx_svc:
            app.Handler.create_agent_service(h_svc, self.db, unverified, agent["id"])
        self.assertEqual(ctx_svc.exception.status, 403)
        self.assertIn("Self ID", ctx_svc.exception.message)

        # 3. Advertiser campaign blocked without Self ID
        with self.assertRaises(app.APIError) as ctx_adv:
            self._call("/api/advertiser/campaigns", "POST", unverified, {
                "campaign_name": "Survey Drive", "product_name": "Wallet", "description": "Complete survey",
                "objective": "registrations", "reward_model": "cpa", "reward_asset": "cNGN",
                "reward_per_conversion": "2", "max_conversions": 5, "total_budget": "10",
            })
        self.assertEqual(ctx_adv.exception.status, 403)
        self.assertIn("Self ID", ctx_adv.exception.message)

        # 4. Publisher distribution offer blocked without Self ID
        with self.assertRaises(app.APIError) as ctx_pub:
            self._call("/api/publisher/offers", "POST", unverified, {
                "publisher_name": "PubNet", "title": "Survey slot", "description": "Promote survey",
                "channel_type": "telegram_channel", "pricing_model": "fixed_placement", "price_amount": "10", "asset": "cNGN",
            })
        self.assertEqual(ctx_pub.exception.status, 403)
        self.assertIn("Self ID", ctx_pub.exception.message)

        # 5. Once Self ID is verified on the account, creating offers succeeds
        self.db.execute("UPDATE users SET identity_status='verified' WHERE id=?", (unverified["id"],))
        verified_user = dict(self.db.execute("SELECT * FROM users WHERE id=?", (unverified["id"],)).fetchone())
        h_opp_ok = _Harness({"title": "Survey", "description": "Test", "category": "Research", "reward_amount": "5", "currency": "cNGN", "slots": 1}, user=verified_user)
        app.Handler.create_opportunity(h_opp_ok, self.db, verified_user)
        self.assertEqual(h_opp_ok.status_code, 201)
        code, adv_ok = self._call("/api/advertiser/campaigns", "POST", verified_user, {
            "campaign_name": "Survey Drive", "product_name": "Wallet", "description": "Complete survey",
            "objective": "registrations", "reward_model": "cpa", "reward_asset": "cNGN",
            "reward_per_conversion": "2", "max_conversions": 5, "total_budget": "10",
        })
        self.assertEqual(code, 201)
        self.assertEqual(adv_ok["status"], "published")
        code_pub, pub_ok = self._call("/api/publisher/offers", "POST", verified_user, {
            "publisher_name": "PubNet", "title": "Survey slot", "description": "Promote survey",
            "channel_type": "telegram_channel", "pricing_model": "fixed_placement", "price_amount": "10", "asset": "cNGN",
        })
        self.assertEqual(code_pub, 201)
        self.assertEqual(pub_ok["status"], "published")


class LivePostgresRlsTests(unittest.TestCase):
    def test_postgres_tables_and_rls_enabled(self):
        if not is_postgres():
            self.skipTest("Live Postgres not configured")
        c = connect_db("")
        try:
            migrate_ad_marketplace(c)
            rows = c.execute(
                "SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname='public' AND (tablename LIKE ? OR tablename LIKE ? OR tablename LIKE ?) ORDER BY tablename",
                ("advertiser%", "publisher%", "campaign%"),
            ).fetchall()
            self.assertEqual(len(rows), 19)
            self.assertTrue(all(r[1] is True for r in rows))
            self.assertIn("role_permissions", table_columns(c, "policies"))
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
