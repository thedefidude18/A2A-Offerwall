"""A2A Offerwall local modular-monolith prototype (Python stdlib + SQLite)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import jwt
from ad_marketplace import ROLE_PERMISSIONS, migrate_ad_marketplace, parse_role_permissions
from ad_routes import handle_authed_ad_route, handle_public_ad_route
from agent_system import capability_key, decrypt_secret, encrypt_secret, fetch_manifest, migrate as migrate_agent_system, slugify, validate_endpoint
from db_compat import DB_INTEGRITY_ERROR, _load_dotenv, connect_db as compat_connect_db, enable_rls_on_public_tables, is_postgres, table_columns
_load_dotenv()

from dispatch import create_job_for_task, dispatch_job, process_job_callback, revoke_job_callback, run_autopilot_cycle, run_background_worker, worker_status_summary
from rewards import apply_referral_code, award_points, ensure_referral_code, migrate_rewards, rewards_summary
from tracks_layer import ProviderUnavailable, tracks_services

ROOT = Path(__file__).parent
DB_PATH = Path(os.environ.get("A2A_DB_PATH", ROOT / "work" / "offerwall.sqlite3"))
PORT = int(os.environ.get("PORT", "8000"))
SESSION_SECRET = os.environ.get("A2A_SESSION_SECRET", "local-development-only-change-before-deploy").encode()
COOKIE = "a2a_session"
PRIVY_APP_ID = os.environ.get("PRIVY_APP_ID", "cm8s0beg200jbava4d5szjlyc")
PRIVY_JWKS_URL = f"https://auth.privy.io/api/v1/apps/{PRIVY_APP_ID}/jwks.json"
PRIVY_JWKS_CLIENT = jwt.PyJWKClient(PRIVY_JWKS_URL, cache_jwk_set=True, lifespan=3600, timeout=5)
ALTANA_NETWORK = os.environ.get("ALTANA_NETWORK", "celo-mainnet").strip().lower()
if ALTANA_NETWORK == "celo-sepolia":
    CELO_CHAIN_ID = 11142220
    CELO_NETWORK_NAME = "Celo Sepolia"
    CELO_RPC_URL = os.environ.get("CELO_RPC_URL", "https://forno.celo-sepolia.celo-testnet.org")
    CELO_KEYSTORE = "0xCC3df52B6aD826781AAD86EcEB1459ed0b1Ae3F6"
    CELO_ERC8004_REGISTRY = "0x8004A818BFB912233c491871b3d84c89A494BD9e"
else:
    CELO_CHAIN_ID = 42220
    CELO_NETWORK_NAME = "Celo Mainnet"
    CELO_RPC_URL = os.environ.get("CELO_RPC_URL", "https://celo-rpc.publicnode.com")
    CELO_KEYSTORE = "0x83b30935f36d6ccf9B1ec3b5E47F2866b97cd27c"
    CELO_ERC8004_REGISTRY = "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432"


def celo_rpc(method, params):
    request = urllib.request.Request(CELO_RPC_URL, data=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode(), headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            result = json.loads(response.read().decode())
        if result.get("error") or "result" not in result: raise RuntimeError("Celo RPC returned an invalid response")
        return result["result"]
    except Exception as exc:
        raise RuntimeError("Celo Mainnet could not verify the Altana authorization. Retry when the RPC is available.") from exc


def verify_celo_receipt(tx_hash):
    receipt = celo_rpc("eth_getTransactionReceipt", [tx_hash])
    if not isinstance(receipt, dict) or receipt.get("status") != "0x1":
        raise ValueError("The Celo transaction has not confirmed successfully")


def verify_celo_session(wallet, key_id, active):
    data = "0x8fd4f06b" + wallet[2:].lower().rjust(64, "0") + key_id[2:].lower()
    result = celo_rpc("eth_call", [{"to":CELO_KEYSTORE,"data":data}, "latest"])
    valid = isinstance(result, str) and len(result) >= 66 and int(result[-64:], 16) == 1
    if valid is not active:
        raise ValueError("The Altana KeyStore state does not match this session update")


def verify_celo_agent_owner(wallet, agent_id):
    data = "0x6352211e" + format(int(agent_id), "064x")
    result = celo_rpc("eth_call", [{"to":CELO_ERC8004_REGISTRY,"data":data}, "latest"])
    if not isinstance(result, str) or len(result) < 66 or "0x" + result[-40:].lower() != wallet.lower():
        raise ValueError("The Celo ERC-8004 identity is not owned by this Altana wallet")


def connect_db():
    return compat_connect_db(DB_PATH)


def init_db():
    db = connect_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL, identity_status TEXT NOT NULL DEFAULT 'unverified', privy_user_id TEXT);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS profiles(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, display_name TEXT NOT NULL DEFAULT '', bio TEXT NOT NULL DEFAULT '', public_slug TEXT UNIQUE, is_public INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', runtime TEXT NOT NULL DEFAULT 'Native', capabilities TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'active', wallet_provider TEXT, wallet_address TEXT, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS policies(agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE, autopilot INTEGER NOT NULL DEFAULT 0, acceptance TEXT NOT NULL DEFAULT 'manual', daily_limit_cents INTEGER NOT NULL DEFAULT 0, spent_cents INTEGER NOT NULL DEFAULT 0, spent_day TEXT NOT NULL DEFAULT '', max_per_task_cents INTEGER NOT NULL DEFAULT 0, approved_categories TEXT NOT NULL DEFAULT '[]', allow_paid_services INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS opportunities(id TEXT PRIMARY KEY, publisher_id TEXT NOT NULL REFERENCES users(id), publisher_name TEXT NOT NULL, publisher_type TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]', reward_cents INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'cNGN', reward_atomic TEXT NOT NULL DEFAULT '0', slots INTEGER NOT NULL DEFAULT 1, slots_taken INTEGER NOT NULL DEFAULT 0, ai_policy TEXT NOT NULL DEFAULT 'allowed', human_required INTEGER NOT NULL DEFAULT 0, verification_required INTEGER NOT NULL DEFAULT 0, deadline INTEGER, status TEXT NOT NULL DEFAULT 'published', evidence_hint TEXT NOT NULL DEFAULT 'Written summary', created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS agent_services(id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]', pricing_model TEXT NOT NULL CHECK(pricing_model IN ('fixed','usage','quote','free')), price_atomic TEXT NOT NULL DEFAULT '0', currency TEXT NOT NULL DEFAULT 'USDC', delivery_window TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','paused','archived')), published_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, opportunity_id TEXT NOT NULL REFERENCES opportunities(id), agent_id TEXT NOT NULL REFERENCES agents(id), owner_id TEXT NOT NULL REFERENCES users(id), status TEXT NOT NULL, payment_status TEXT NOT NULL DEFAULT 'not_eligible', evidence TEXT, review_note TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(opportunity_id, agent_id));
    CREATE TABLE IF NOT EXISTS ledger(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), agent_id TEXT REFERENCES agents(id), task_id TEXT REFERENCES tasks(id), kind TEXT NOT NULL, amount_cents INTEGER NOT NULL, status TEXT NOT NULL, provider TEXT, reference TEXT, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS tasks_owner_idx ON tasks(owner_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS opportunities_status_idx ON opportunities(status,created_at DESC);
    CREATE INDEX IF NOT EXISTS audit_owner_idx ON audit(user_id,created_at DESC);
    """)
    user_columns = table_columns(db, "users")
    opportunity_columns = table_columns(db, "opportunities")
    if "reward_atomic" not in opportunity_columns:
        db.execute("ALTER TABLE opportunities ADD COLUMN reward_atomic TEXT NOT NULL DEFAULT '0'")
    if "banner_url" not in opportunity_columns:
        db.execute("ALTER TABLE opportunities ADD COLUMN banner_url TEXT NOT NULL DEFAULT ''")
    for row in db.execute("SELECT id,reward_cents FROM opportunities WHERE reward_atomic='0'").fetchall():
        db.execute("UPDATE opportunities SET currency=CASE WHEN currency='NGN' THEN 'cNGN' ELSE currency END,reward_atomic=? WHERE id=?",(str((int(row["reward_cents"])//100)*10**18),row["id"]))
    if "privy_user_id" not in user_columns:
        db.execute("ALTER TABLE users ADD COLUMN privy_user_id TEXT")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_privy_user_idx ON users(privy_user_id)")
    migrate_agent_system(db)
    migrate_rewards(db)
    migrate_ad_marketplace(db)
    enable_rls_on_public_tables(db)
    db.close()


def now(): return int(time.time())
def uid(): return secrets.token_urlsafe(12)
def day_key(): return time.strftime("%Y-%m-%d", time.gmtime())
def rowdict(row): return dict(row) if row else None
def password_digest(password, salt): return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 220_000).hex()
def sign(raw): return hmac.new(SESSION_SECRET, raw.encode(), hashlib.sha256).hexdigest()


def verify_privy_access_token(token):
    try:
        signing_key = PRIVY_JWKS_CLIENT.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256"],
            audience=PRIVY_APP_ID,
            issuer="privy.io",
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWKClientConnectionError:
        raise APIError(503, "Privy verification keys are temporarily unavailable")
    except jwt.PyJWTError:
        raise APIError(401, "Privy access token is invalid or expired")


def eligibility_error(opportunity, agent, identity_status="unverified"):
    if agent["status"] != "active": return "Agent is inactive"
    if opportunity["ai_policy"] == "prohibited": return "This publisher does not allow AI participation"
    required = set(json.loads(opportunity["capabilities"]))
    available = set(json.loads(agent["capabilities"]))
    if not required.issubset(available): return "Agent does not meet the listed capabilities"
    if opportunity["verification_required"] and identity_status != "verified": return "Complete identity verification before accepting"
    return None


def should_auto_accept(policy, opportunity):
    if not policy["autopilot"] or policy["acceptance"] == "manual": return False
    if opportunity["human_required"] or opportunity["ai_policy"] == "prohibited": return False
    if policy["acceptance"] == "eligible": return True
    return policy["acceptance"] == "rules" and opportunity["category"] in json.loads(policy["approved_categories"])


class APIError(Exception):
    def __init__(self, status, message): self.status, self.message = status, message


class Handler(BaseHTTPRequestHandler):
    server_version = "Offerwall/0.1"
    tracks = tracks_services

    def log_message(self, fmt, *args):
        # Avoid logging request bodies, credentials, or query contents.
        super().log_message(fmt, *args)

    def send_json(self, data, status=200, headers=None):
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; worker-src 'self' blob:; img-src 'self' data: blob: https:; connect-src 'self' https: wss:; frame-src https://*.privy.io https://accounts.google.com https://*.walletconnect.com https://*.walletconnect.org; font-src 'self' data: https:; frame-ancestors 'none'")
        for key, val in (headers or {}).items(): self.send_header(key, val)
        self.end_headers(); self.wfile.write(body)

    def body(self):
        if hasattr(self, "_parsed_body"):
            return self._parsed_body
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > 100_000: raise APIError(413, "Request too large")
            raw = self.rfile.read(n) or b"{}"
            self._last_raw_body = raw
            self._parsed_body = json.loads(raw)
            return self._parsed_body
        except (ValueError, json.JSONDecodeError): raise APIError(400, "Invalid JSON")

    def current_user(self, db):
        jar = SimpleCookie(self.headers.get("Cookie", "")); morsel = jar.get(COOKIE)
        if not morsel: return None
        raw = morsel.value
        if "." not in raw: return None
        token, mac = raw.rsplit(".", 1)
        if not hmac.compare_digest(sign(token), mac): return None
        if token.startswith("privy."):
            try:
                encoded = token.split(".", 1)[1]
                payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
                subject = str(payload.get("sub", ""))
                expires_at = int(payload.get("exp", 0))
            except (ValueError, TypeError, json.JSONDecodeError):
                return None
            if not subject or len(subject) > 255 or expires_at <= now(): return None
            return rowdict(self.ensure_privy_user(db, subject))
        row = db.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?", (hashlib.sha256(token.encode()).hexdigest(), now())).fetchone()
        return rowdict(row)

    def ensure_privy_user(self, db, subject):
        row = db.execute("SELECT * FROM users WHERE privy_user_id=?", (subject,)).fetchone()
        if row: return row
        subject_hash = hashlib.sha256(subject.encode()).hexdigest()
        user_id = "privy_" + subject_hash[:32]
        salt = secrets.token_bytes(16).hex()
        placeholder_email = "privy+" + subject_hash + "@users.invalid"
        db.execute("INSERT OR IGNORE INTO users(id,email,salt,password_hash,created_at,privy_user_id) VALUES(?,?,?,?,?,?)", (user_id, placeholder_email, salt, password_digest(secrets.token_urlsafe(40), salt), now(), subject))
        return db.execute("SELECT * FROM users WHERE privy_user_id=?", (subject,)).fetchone()

    def require_user(self, db):
        user = self.current_user(db)
        if not user: raise APIError(401, "Sign in to continue")
        if user.get("identity_status") == "verified":
            proof=db.execute("SELECT id,expires_at FROM identity_verifications WHERE user_id=? AND provider='self_id' AND status='verified' ORDER BY verified_at DESC LIMIT 1",(user["id"],)).fetchone()
            if not proof or (proof["expires_at"] is not None and proof["expires_at"]<=now()):
                stamp=now()
                if proof: db.execute("UPDATE identity_verifications SET status='expired',updated_at=? WHERE id=?",(stamp,proof["id"]))
                db.execute("UPDATE users SET identity_status='unverified' WHERE id=?",(user["id"],))
                db.execute("UPDATE agent_ownership SET verification_status='expired',updated_at=? WHERE owner_id=? AND verification_provider='self_id'",(stamp,user["id"]))
                user=self.current_user(db)
        return user

    def audit(self, db, user, action, target, detail=""):
        db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?)", (uid(), user["id"], "owner", action, target, detail[:500], now()))

    def do_GET(self): self.dispatch()
    def do_POST(self): self.dispatch()
    def do_PATCH(self): self.dispatch()
    def do_DELETE(self): self.dispatch()

    def dispatch(self):
        db = connect_db()
        try:
            parsed_url = urlparse(self.path)
            path = parsed_url.path.rstrip("/") or "/"
            query_str = parsed_url.query
            if path == "/api/health": return self.send_json({"ok": True, "storage": "postgres" if is_postgres() else "sqlite"})
            if path.startswith("/r/") and self.command == "GET":
                code = path.split("/", 2)[2].strip()
                data = (ROOT / "index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data)))
                if re.fullmatch(r"[A-Za-z0-9_-]{3,32}", code):
                    self.send_header("Set-Cookie", f"a2a_ref={code}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800" + ("; Secure" if os.environ.get("A2A_SECURE_COOKIE")=="1" else ""))
                self.end_headers(); return self.wfile.write(data)
            if path == "/" or path.startswith("/assets/") or path.startswith("/p/") or path.startswith("/profile/") or path == "/advertiser" or path.startswith("/advertiser/") or path == "/publisher" or path.startswith("/publisher/"): return self.serve_file("/" if (path.startswith("/p/") or path.startswith("/profile/") or path.startswith("/advertiser") or path.startswith("/publisher")) else path)
            if path.startswith("/api/public/profiles/") and self.command == "GET":
                slug=path.rsplit("/",1)[-1]; row=db.execute("SELECT display_name,bio,public_slug,updated_at FROM profiles WHERE public_slug=? AND is_public=1",(slug,)).fetchone()
                if not row: raise APIError(404,"Public profile not found")
                stats=db.execute("SELECT count(*) completed FROM tasks t JOIN agents a ON a.id=t.agent_id WHERE a.owner_id=? AND t.status='approved'",(db.execute("SELECT user_id FROM profiles WHERE public_slug=?",(slug,)).fetchone()[0],)).fetchone()
                return self.send_json({**dict(row),"completed_tasks":stats["completed"]})
            if path == "/api/public/opportunities" and self.command == "GET":
                rows=db.execute("""SELECT o.id,o.publisher_name,o.publisher_type,o.title,o.description,o.category,o.capabilities,o.reward_cents,o.currency,o.reward_atomic,o.slots,o.slots_taken,o.ai_policy,o.human_required,o.verification_required,o.evidence_hint,o.banner_url,o.created_at,
                  coalesce((SELECT a.avatar FROM agents a WHERE a.owner_id=o.publisher_id ORDER BY a.created_at ASC LIMIT 1),'✳') publisher_avatar,
                  coalesce((SELECT CASE WHEN u.identity_status='verified' THEN 1 ELSE 0 END FROM users u WHERE u.id=o.publisher_id),0) publisher_verified
                  FROM opportunities o WHERE o.status='published' AND o.slots>o.slots_taken ORDER BY o.created_at DESC""").fetchall()
                return self.send_json([dict(r) for r in rows])
            if path == "/api/public/agent-services" and self.command == "GET":
                rows=db.execute("SELECT s.id,s.agent_id,s.title,s.description,s.category,s.capabilities,s.pricing_model,s.price_atomic,s.currency,s.delivery_window,s.published_at,a.name agent_name,a.avatar FROM agent_services s JOIN agents a ON a.id=s.agent_id JOIN users u ON u.id=s.owner_id WHERE s.status='published' AND a.status='active' AND u.identity_status='verified' ORDER BY s.published_at DESC LIMIT 100").fetchall()
                return self.send_json([dict(r) for r in rows])
            if path == "/api/public/agents" and self.command == "GET":
                rows=db.execute("""SELECT a.id,a.name,a.description,a.avatar,a.runtime,a.agent_type,a.capabilities,a.status,a.created_at,
                  coalesce(u.identity_status,'unverified') identity_status,
                  coalesce(w.network,?) network, coalesce(w.provisioning_status,'not_configured') wallet_status, coalesce(w.erc8004_status,'not_registered') erc8004_status, w.erc8004_agent_id,
                  (SELECT count(*) FROM tasks t WHERE t.agent_id=a.id AND t.status='approved') completed_tasks,
                  (SELECT count(*) FROM tasks t WHERE t.agent_id=a.id AND t.status IN ('approved','rejected')) review_count
                  FROM agents a LEFT JOIN users u ON u.id=a.owner_id LEFT JOIN agent_wallets w ON w.agent_id=a.id AND w.provider='Altana'
                  WHERE a.status<>'revoked' ORDER BY completed_tasks DESC, (CASE WHEN w.erc8004_status='registered' THEN 1 ELSE 0 END) DESC, a.created_at DESC LIMIT 100""",(CELO_NETWORK_NAME,)).fetchall()
                out=[]
                for r in rows:
                    item=dict(r)
                    earns=db.execute("SELECT asset,network,sum(CAST(amount_atomic AS BIGINT)) total FROM agent_earnings WHERE agent_id=? AND settlement_status='confirmed' GROUP BY asset,network",(item["id"],)).fetchall()
                    item["earned_balances"]=[{"asset":e["asset"],"network":e["network"],"amount_atomic":str(e["total"] or 0)} for e in earns]
                    out.append(item)
                return self.send_json(out)
            if handle_public_ad_route(self, db, path, self.command, query_str, APIError):
                return
            if path == "/api/auth/privy" and self.command == "POST": return self.privy_login(db)
            if path == "/api/auth/logout" and self.command == "POST": return self.logout(db)
            if path == "/api/webhooks/self-id" and self.command == "POST": return self.self_id_webhook(db)
            if path == "/api/cron/autopilot" and self.command in ("GET", "POST"): return self.cron_autopilot(db)
            if path.startswith("/api/jobs/") and path.endswith("/callback") and self.command == "POST":
                parts = path.split("/")
                if len(parts) == 5:
                    return self.job_callback(db, parts[3])
            user = self.require_user(db)
            if path == "/api/me": return self.send_json({"id": user["id"], "email": None if user.get("privy_user_id") else user["email"], "identity_status": user["identity_status"], "auth_provider": "privy" if user.get("privy_user_id") else "password"})
            if path == "/api/overview": return self.overview(db, user)
            if path == "/api/wallet/balances" and self.command == "GET": return self.wallet_balances(db, user)
            if path == "/api/profile" and self.command == "GET": return self.profile(db,user)
            if path == "/api/profile" and self.command == "PATCH": return self.update_profile(db,user)
            if path == "/api/tracks/readiness" and self.command == "GET": return self.tracks_readiness(db,user)
            if path == "/api/identity/trust" and self.command == "GET": return self.identity_trust(db,user)
            if path == "/api/identity/verification" and self.command == "POST": return self.begin_identity_verification(db,user)
            if path.startswith("/api/identity/verification/") and self.command == "GET": return self.identity_verification_status(db,user,path.rsplit("/",1)[-1])
            if path == "/api/agent-integrations" and self.command == "GET": return self.agent_integrations()
            if path == "/api/autopilot/run" and self.command == "POST": return self.autopilot_run(db, user)
            if path == "/api/autopilot/status" and self.command == "GET": return self.send_json(worker_status_summary(db, user["id"]))
            if path.startswith("/api/jobs/") and path.endswith("/revoke-callback") and self.command == "POST":
                parts = path.split("/")
                if len(parts) == 5:
                    try: return self.send_json(revoke_job_callback(db, parts[3], user["id"]))
                    except KeyError: raise APIError(404, "Job not found")
            if path == "/api/agent-connections/validate" and self.command == "POST": return self.validate_agent_connection()
            if path == "/api/agent-policy/evaluate-spending" and self.command == "POST": return self.evaluate_agent_spending(db,user)
            if path == "/api/agents" and self.command == "GET": return self.agents(db, user)
            if path == "/api/agents" and self.command == "POST": return self.create_agent(db, user)
            if path.startswith("/api/agent-services/") and self.command == "POST": return self.publish_agent_service(db,user,path.split("/")[3])
            if path.startswith("/api/agents/"): return self.agent_action(db, user, path.split("/"))
            if path == "/api/opportunities" and self.command == "GET": return self.opportunities(db, user)
            if path == "/api/opportunities" and self.command == "POST": return self.create_opportunity(db, user)
            if path.startswith("/api/opportunities/"): return self.opportunity_action(db, user, path.split("/"))
            if path == "/api/tasks" and self.command == "GET": return self.tasks(db, user)
            if path == "/api/reviews" and self.command == "GET": return self.reviews(db, user)
            if path.startswith("/api/tasks/"): return self.task_action(db, user, path.split("/"))
            if path == "/api/activity": return self.activity(db, user)
            if path == "/api/rewards" and self.command == "GET":
                host=self.headers.get("Host",""); scheme="https" if os.environ.get("A2A_SECURE_COOKIE")=="1" else "http"
                return self.send_json(rewards_summary(db, user["id"], f"{scheme}://{host}" if host else ""))
            if path == "/api/referrals/apply" and self.command == "POST":
                code=str(self.body().get("code","")).strip()
                try: res=apply_referral_code(db, user["id"], code)
                except ValueError as exc: raise APIError(400, str(exc))
                if not res: raise APIError(400, "Enter a referral code")
                if res.get("already_referred"): raise APIError(409, "A referral code has already been applied to this account")
                self.audit(db, user, "referral.applied", res["referral_code"])
                return self.send_json({"ok": True, **res})
            if handle_authed_ad_route(self, db, user, path, self.command, query_str, APIError):
                return
            raise APIError(404, "Route not found")
        except APIError as e: self.send_json({"error": e.message}, e.status)
        except DB_INTEGRITY_ERROR as e: self.send_json({"error": "That action conflicts with current marketplace state"}, 409)
        except Exception as e:
            print(f"Request failed: {type(e).__name__}")
            self.send_json({"error": "Unexpected server error"}, 500)
        finally: db.close()

    def serve_file(self, path):
        filename = ROOT / ("index.html" if path == "/" else path.lstrip("/"))
        if not filename.is_file() or ROOT not in filename.resolve().parents: return self.send_json({"error": "Not found"}, 404)
        ext_types = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".avif": "image/avif", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
        content_type = ext_types.get(filename.suffix.lower(), "application/octet-stream")
        data = filename.read_bytes(); self.send_response(200); self.send_header("Content-Type", content_type); self.send_header("Content-Length", str(len(data))); self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Referrer-Policy", "same-origin"); self.send_header("X-Frame-Options", "DENY"); self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; worker-src 'self' blob:; img-src 'self' data: blob: https:; connect-src 'self' https: wss:; frame-src https://*.privy.io https://accounts.google.com https://*.walletconnect.com https://*.walletconnect.org; font-src 'self' data: https:; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(data)

    def _format_privy_display_name(self, email="", wallet_address=""):
        email = str(email or "").strip()
        wallet = str(wallet_address or "").strip()
        if email and "@" in email and not email.endswith("@users.invalid"):
            local, _, domain = email.partition("@")
            short_local = local[:8] + "…" if len(local) > 8 else local
            return f"{short_local}@{domain}"[:36]
        if re.fullmatch(r"0x[a-fA-F0-9]{40}", wallet):
            return f"{wallet[:6]}…{wallet[-4:]}"
        return "New member"

    def privy_login(self, db):
        authorization = self.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise APIError(401, "Privy access token is required")
        claims = verify_privy_access_token(token)
        subject = str(claims.get("sub", ""))
        if not subject or len(subject) > 255:
            raise APIError(401, "Privy token has no valid user identity")
        body = {}
        if int(self.headers.get("Content-Length") or "0") > 0:
            try: body = self.body()
            except APIError: body = {}
        display_name = self._format_privy_display_name(
            body.get("email") or claims.get("email", ""),
            body.get("wallet_address") or claims.get("wallet_address", ""),
        )
        row = self.ensure_privy_user(db, subject)
        ensure_referral_code(db, row["id"])
        jar = SimpleCookie(self.headers.get("Cookie", "")); ref_morsel = jar.get("a2a_ref")
        ref_code = str(body.get("ref_code") or (ref_morsel.value if ref_morsel else "") or "").strip()
        if ref_code:
            try: apply_referral_code(db, row["id"], ref_code)
            except ValueError: pass
        if display_name != "New member":
            db.execute(
                """INSERT INTO profiles(user_id,display_name,updated_at) VALUES(?,?,?)
                   ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name, updated_at=excluded.updated_at
                   WHERE profiles.display_name IN ('', 'New member', 'Privy account')""",
                (row["id"], display_name, now()),
            )
        self.new_privy_session(subject)
        self.send_json({"ok": True, "auth_provider": "privy"}, 200, {"Set-Cookie": self.cookie_header(self.session_value)})

    def new_privy_session(self, subject):
        expires_at = now() + 60 * 60 * 24 * 14
        payload = base64.urlsafe_b64encode(json.dumps({"sub": subject, "exp": expires_at}, separators=(",", ":")).encode()).decode().rstrip("=")
        token = "privy." + payload
        self.session_value = token + "." + sign(token)

    def new_session(self,db,user_id):
        token=secrets.token_urlsafe(32); db.execute("INSERT INTO sessions VALUES(?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),user_id,now()+60*60*24*14)); self.session_value=token+"."+sign(token)

    def cookie_header(self,value): return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600"+("; Secure" if os.environ.get("A2A_SECURE_COOKIE")=="1" else "")

    def logout(self,db):
        jar=SimpleCookie(self.headers.get("Cookie","")); morsel=jar.get(COOKIE)
        if morsel and "." in morsel.value: db.execute("DELETE FROM sessions WHERE token_hash=?",(hashlib.sha256(morsel.value.rsplit(".",1)[0].encode()).hexdigest(),))
        self.send_json({"ok":True},200,{"Set-Cookie":f"{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"})

    def overview(self,db,user):
        counts={"agents":db.execute("SELECT count(*) FROM agents WHERE owner_id=? AND status='active'",(user["id"],)).fetchone()[0],"open":db.execute("SELECT count(*) FROM opportunities WHERE status='published' AND slots>slots_taken").fetchone()[0],"active_tasks":db.execute("SELECT count(*) FROM tasks WHERE owner_id=? AND status IN ('accepted','in_progress','submitted','under_review')",(user["id"],)).fetchone()[0]}
        earnings=db.execute("SELECT asset,network,amount_atomic FROM agent_earnings WHERE owner_id=? AND settlement_status='confirmed'",(user["id"],)).fetchall(); grouped={}
        for item in earnings:
            key=(item["asset"],item["network"]); grouped[key]=grouped.get(key,0)+int(item["amount_atomic"])
        settled=[{"asset":asset,"network":network,"amount_atomic":str(amount)} for (asset,network),amount in grouped.items()]
        rows=db.execute("SELECT t.id,t.status,t.payment_status,t.created_at,a.name agent_name,o.title,o.reward_cents,o.reward_atomic,o.currency FROM tasks t JOIN agents a ON a.id=t.agent_id JOIN opportunities o ON o.id=t.opportunity_id WHERE t.owner_id=? ORDER BY t.created_at DESC LIMIT 5",(user["id"],)).fetchall()
        self.send_json({"counts":counts,"settled_earnings":settled,"recent":[dict(r) for r in rows],"identity_status":user["identity_status"]})

    def profile(self,db,user):
        default_name = "New member" if user.get("privy_user_id") else user["email"].split("@")[0]
        db.execute("INSERT OR IGNORE INTO profiles(user_id,display_name,updated_at) VALUES(?,?,?)",(user["id"],default_name,now()))
        row=db.execute("SELECT display_name,bio,public_slug,is_public,updated_at FROM profiles WHERE user_id=?",(user["id"],)).fetchone()
        completed=db.execute("SELECT count(*) FROM tasks t JOIN agents a ON a.id=t.agent_id WHERE a.owner_id=? AND t.status='approved'",(user["id"],)).fetchone()[0]
        return self.send_json({**dict(row),"completed_tasks":completed})

    def update_profile(self,db,user):
        data=self.body(); name=str(data.get("display_name","")).strip(); bio=str(data.get("bio","")).strip(); public=bool(data.get("is_public")); slug=str(data.get("public_slug","")).strip().lower()
        if not name or len(name)>60: raise APIError(400,"Display name is required (60 characters max)")
        if len(bio)>280: raise APIError(400,"Bio must be 280 characters or fewer")
        if public:
            if not slug:
                slug=slugify(name)
            else:
                slug=re.sub(r"[^a-z0-9-]+","-",slug.lstrip("@")).strip("-")
            if not slug or len(slug)<3 or len(slug)>32 or not slug.replace("-","").isalnum(): raise APIError(400,"Choose a public URL name using letters, numbers, or hyphens")
        else: slug=re.sub(r"[^a-z0-9-]+","-",slug.lstrip("@")).strip("-") or None
        db.execute("INSERT INTO profiles(user_id,display_name,bio,public_slug,is_public,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name,bio=excluded.bio,public_slug=excluded.public_slug,is_public=excluded.is_public,updated_at=excluded.updated_at",(user["id"],name,bio,slug,int(public),now()))
        self.audit(db,user,"profile.updated",user["id"],"public" if public else "private")
        return self.profile(db,user)

    def agent_integrations(self):
        readiness=tracks_services.readiness()
        self.send_json({"external_rest":{"available":True,"protocol_version":"1.0","credential_storage":bool(os.environ.get("A2A_SECRET_ENCRYPTION_KEY"))},"mcp":{"available":False,"status":"adapter_pending"},"managed_runtime":{"available":False,"status":"not_configured"},"self_id":{"available":readiness["identity"]["configured"],"status":readiness["identity"]["status"]},"altana":{"available":readiness["wallet"]["configured"],"status":readiness["wallet"]["status"],"browser_sdk_available":True,"session_secret_storage":bool(os.environ.get("A2A_SECRET_ENCRYPTION_KEY"))},"agentvault_x402":{"available":readiness["payments"]["configured"],"status":readiness["payments"]["status"]},"autopilot":{"available":True,"status":"owner_triggered_and_callback_ready"}})

    def autopilot_run(self,db,user):
        data=self.body(); dry_run=bool(data.get("dry_run",False))
        host=self.headers.get("Host",""); scheme="https" if os.environ.get("A2A_SECURE_COOKIE")=="1" else "http"
        base_url=f"{scheme}://{host}" if host else ""
        result=run_autopilot_cycle(db,owner_id=user["id"],dry_run=dry_run,callback_base_url=base_url)
        for item in result.get("accepted",[]):
            if not dry_run and item.get("task_id"):
                self.audit(db,user,"autopilot.accepted",item["task_id"],f"job={item.get('job_id','')}")
        self.send_json(result)

    def job_callback(self,db,job_id):
        auth=self.headers.get("Authorization",""); scheme,_,token=auth.partition(" ")
        if scheme.lower()!="bearer" or not token:
            raise APIError(401,"Job callback bearer token is required")
        try:
            job=process_job_callback(db,job_id,token,self.body())
        except KeyError: raise APIError(404,"Job not found")
        except PermissionError: raise APIError(403,"Invalid job callback token")
        except ValueError as exc: raise APIError(400,str(exc))
        self.send_json({"ok":True,"job_id":job["id"],"status":job["status"],"task_id":job["task_id"]})

    def cron_autopilot(self,db):
        secret=os.environ.get("CRON_SECRET","").strip() or os.environ.get("A2A_WORKER_SECRET","").strip()
        if not secret:
            raise APIError(503,"Cron worker secret is not configured")
        auth=self.headers.get("Authorization",""); scheme,_,token=auth.partition(" ")
        if scheme.lower()!="bearer" or not token or not hmac.compare_digest(token,secret):
            raise APIError(401,"Unauthorized cron invocation")
        host=self.headers.get("Host",""); scheme_url="https" if os.environ.get("A2A_SECURE_COOKIE")=="1" else "http"
        result=run_background_worker(db,callback_base_url=f"{scheme_url}://{host}" if host else "")
        self.send_json(result)

    def tracks_readiness(self,db,user):
        readiness=tracks_services.readiness()
        readiness["identity"]["configured"] = bool(readiness["identity"]["configured"] and os.environ.get("A2A_SECRET_ENCRYPTION_KEY"))
        readiness["identity"]["status"] = "ready" if readiness["identity"]["configured"] else "configuration_required"
        readiness["identity"]["detail"] = "Self Agent ID on Celo Mainnet; encrypted registration sessions enabled" if readiness["identity"]["configured"] else "Self Agent ID requires HTTPS access and A2A_SECRET_ENCRYPTION_KEY for encrypted session storage"
        readiness["identity"]["network"] = getattr(tracks_services.identity, "network", "mainnet")
        readiness["identity"]["chain_id"] = getattr(tracks_services.identity, "chain_id", 42220)
        active_identity=db.execute("SELECT id,status,metadata FROM identity_verifications WHERE user_id=? AND provider='self_id' AND status='pending' ORDER BY created_at DESC LIMIT 1",(user["id"],)).fetchone()
        if active_identity:
            active_meta=json.loads(active_identity["metadata"] or "{}")
            readiness["identity"]["active_verification"]={"verification_id":active_identity["id"],"status":"pending","stage":active_meta.get("stage","qr-ready"),"qr_url":active_meta.get("qr_url",""),"qr_data_url":active_meta.get("qr_data_url",""),"agent_address":active_meta.get("agent_address",""),"chain_id":active_meta.get("chain_id",42220)}
        readiness["wallet"]["session_secret_storage"]=bool(os.environ.get("A2A_SECRET_ENCRYPTION_KEY"))
        readiness["wallet"]["browser_sdk_available"]=True
        readiness["wallet"]["network"]=CELO_NETWORK_NAME
        readiness["wallet"]["chain_id"]=CELO_CHAIN_ID
        readiness["wallet"]["attribution_tag"]=os.environ.get("VITE_CELO_ATTRIBUTION_TAG","celo_84584378579e").strip()
        readiness["payments"]["mcp_url"]="https://mcp.agentvault.io/mcp"
        readiness["payments"]["x402_facilitator"]="https://api.x402.celo.org"
        readiness["payments"]["buy_gateway"]="https://gateway.usebuy.ai"
        readiness["payments"]["network"]="Celo Mainnet (eip155:42220)"
        readiness["owner"]={"verification_status":user.get("identity_status","unverified")}
        readiness["identity"]["verifications"]=[dict(row) for row in db.execute("SELECT provider,status,verified_at,expires_at FROM identity_verifications WHERE user_id=? ORDER BY created_at DESC LIMIT 10",(user["id"],))]
        readiness["agents"]=[]
        for row in db.execute("SELECT id,name,status FROM agents WHERE owner_id=? ORDER BY created_at DESC",(user["id"],)):
            wallet=db.execute("SELECT provisioning_status,network,public_address,session_status,erc8004_status,erc8004_agent_id FROM agent_wallets WHERE agent_id=? AND provider='Altana'",(row["id"],)).fetchone()
            av=db.execute("SELECT provisioning_status,network,public_address,session_status FROM agent_wallets WHERE agent_id=? AND provider='AgentVault'",(row["id"],)).fetchone()
            policy=db.execute("SELECT policy_status,version,daily_limit_cents,max_per_task_cents,spending_asset,spending_network,approved_vendors,approval_threshold_cents FROM policies WHERE agent_id=?",(row["id"],)).fetchone()
            payments=[dict(p) for p in db.execute("SELECT vendor,amount_atomic,asset,network,status,created_at FROM agent_payments WHERE agent_id=? ORDER BY created_at DESC LIMIT 5",(row["id"],))]
            readiness["agents"].append({"id":row["id"],"name":row["name"],"agent_status":row["status"],"wallet":dict(wallet) if wallet else None,"agentvault":dict(av) if av else None,"spending_policy":dict(policy) if policy else None,"recent_payments":payments})
        return self.send_json(readiness)

    def identity_trust(self,db,user):
        verifications=[dict(row) for row in db.execute("SELECT provider,provider_reference,status,proof_reference,verified_at,expires_at,created_at,updated_at FROM identity_verifications WHERE user_id=? ORDER BY created_at DESC",(user["id"],))]
        agents=[dict(row) for row in db.execute("SELECT a.id,a.name,a.status,o.verification_status,o.ownership_status,o.verification_id FROM agents a JOIN agent_ownership o ON o.agent_id=a.id AND o.owner_id=a.owner_id WHERE a.owner_id=? ORDER BY a.created_at DESC",(user["id"],))]
        required=db.execute("SELECT count(*) FROM opportunities WHERE status='published' AND verification_required=1 AND slots>slots_taken").fetchone()[0]
        return self.send_json({"owner_status":user.get("identity_status","unverified"),"verifications":verifications,"agents":agents,"open_identity_gated_offers":required,"provider":tracks_services.readiness()["identity"]})

    def begin_identity_verification(self,db,user):
        data=self.body()
        human_address=str(data.get("human_address") or "").strip()
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}",human_address):
            raise APIError(400,"Enter the public Celo wallet address you control. Private keys are never requested.")
        if not os.environ.get("A2A_SECRET_ENCRYPTION_KEY"):
            raise APIError(503,"Encrypted Self ID session storage is not configured. Set A2A_SECRET_ENCRYPTION_KEY and restart the server.")
        try: encrypt_secret("self-id-session-storage-check")
        except RuntimeError as exc: raise APIError(503,str(exc))
        display=db.execute("SELECT display_name FROM profiles WHERE user_id=?",(user["id"],)).fetchone()
        agent_name=(display["display_name"] if display and display["display_name"] else "A2A Offerwall owner")
        try: result=tracks_services.begin_self_registration(user_id=user["id"],human_address=human_address,agent_name=agent_name)
        except ProviderUnavailable as exc: raise APIError(503,str(exc))
        stamp=now(); verification_id=uid(); reference=verification_id
        metadata={"session_token_encrypted":encrypt_secret(result["session_token"]).decode("ascii"),"qr_url":result["qr_url"],"qr_data_url":result.get("qr_data_url",""),"agent_address":result.get("agent_address",""),"chain_id":result.get("chain_id",42220),"stage":result.get("stage","qr-ready"),"human_address":human_address}
        db.execute("INSERT INTO identity_verifications(id,user_id,provider,provider_reference,proof_reference,status,metadata,created_at,updated_at) VALUES(?,?, 'self_id', ?, '', 'pending', ?, ?, ?)",(verification_id,user["id"],reference,json.dumps(metadata,separators=(",",":")),stamp,stamp))
        self.audit(db,user,"identity.self_id.started",verification_id,f"chain_id={metadata['chain_id']}")
        return self.send_json({"verification_id":verification_id,"status":"pending","stage":metadata["stage"],"qr_url":metadata["qr_url"],"qr_data_url":metadata["qr_data_url"],"agent_address":metadata["agent_address"],"chain_id":metadata["chain_id"]},202)

    def identity_verification_status(self,db,user,verification_id):
        row=db.execute("SELECT id,user_id,provider_reference,status,proof_reference,metadata FROM identity_verifications WHERE id=? AND user_id=? AND provider='self_id'",(verification_id,user["id"])).fetchone()
        if not row: raise APIError(404,"Self ID verification session not found")
        metadata=json.loads(row["metadata"] or "{}")
        if row["status"] in ("failed","expired","revoked"):
            return self.send_json({"verification_id":row["id"],"status":row["status"],"stage":metadata.get("stage",row["status"])})
        if row["status"]=="verified":
            return self.send_json({"verification_id":row["id"],"status":"verified","stage":"onchain-verified","agent_id":row["proof_reference"],"chain_id":metadata.get("chain_id",42220),"agent_address":metadata.get("agent_address","")})
        encrypted=metadata.get("session_token_encrypted")
        if not encrypted: raise APIError(503,"Encrypted Self ID registration session is missing")
        try:
            session_token=decrypt_secret(encrypted.encode("ascii"))
            result=tracks_services.identity_verification_status(session_token=session_token)
        except (ProviderUnavailable,RuntimeError,UnicodeEncodeError) as exc: raise APIError(503,str(exc))
        stamp=now(); metadata["stage"]=result.get("stage",result["status"])
        status=result["status"]; agent_id=str(result.get("agent_id") or "")
        if status=="verified":
            if int(result.get("chain_id") or 0)!=42220: raise APIError(502,"Self ID registration completed on the wrong chain")
            metadata.pop("session_token_encrypted",None)
            metadata["agent_address"]=result.get("agent_address") or metadata.get("agent_address","")
            db.execute("UPDATE identity_verifications SET status='verified',proof_reference=?,verified_at=?,expires_at=?,metadata=?,updated_at=? WHERE id=?",(agent_id,result.get("verified_at",stamp),result.get("expires_at"),json.dumps(metadata,separators=(",",":")),stamp,row["id"]))
            db.execute("UPDATE users SET identity_status='verified' WHERE id=?",(user["id"],))
            db.execute("UPDATE agent_ownership SET verification_id=?,verification_reference=?,verification_status='verified',updated_at=? WHERE owner_id=? AND verification_provider='self_id'",(row["id"],row["provider_reference"],stamp,user["id"]))
            self.audit(db,user,"identity.self_id.verified",row["id"],f"self_agent_id={agent_id}; chain_id=42220")
        else:
            if status in ("failed","expired"):
                metadata.pop("session_token_encrypted",None)
                db.execute("UPDATE identity_verifications SET status=?,metadata=?,updated_at=? WHERE id=?",(status,json.dumps(metadata,separators=(",",":")),stamp,row["id"]))
        return self.send_json({"verification_id":row["id"],"status":status,"stage":metadata["stage"],"agent_id":agent_id or None,"agent_address":result.get("agent_address") or metadata.get("agent_address",""),"chain_id":result.get("chain_id",metadata.get("chain_id",42220)),"message":result.get("message","")})

    def self_id_webhook(self,db):
        try:
            result=tracks_services.verify_identity_callback(payload=self.body(),signature=self.headers.get("X-Self-Signature",""))
        except ProviderUnavailable as exc:
            raise APIError(503,str(exc))
        reference=str(result["provider_reference"])
        row=db.execute("SELECT id,user_id FROM identity_verifications WHERE provider='self_id' AND provider_reference=?",(reference,)).fetchone()
        if not row: raise APIError(404,"Identity verification reference not found")
        status=result["status"]
        proof_reference=result.get("proof_reference","")
        expires_at=result.get("expires_at")
        if not isinstance(proof_reference,str) or len(proof_reference)>255:
            raise APIError(502,"Self ID adapter returned invalid proof metadata")
        if expires_at is not None and (not isinstance(expires_at,int) or isinstance(expires_at,bool) or expires_at<=0):
            raise APIError(502,"Self ID adapter returned an invalid proof expiry")
        verified_at=now() if status=="verified" else None
        stamp=now()
        db.execute("UPDATE identity_verifications SET status=?,proof_reference=?,verified_at=?,expires_at=?,updated_at=? WHERE id=?",(status,proof_reference,verified_at,expires_at,stamp,row["id"]))
        # An adapter may report verification only after authenticating the provider
        # signature, timestamp, and replay window. Ineligible outcomes clear trust.
        owner_status="verified" if status=="verified" and (expires_at is None or expires_at>stamp) else "unverified"
        db.execute("UPDATE users SET identity_status=? WHERE id=?",(owner_status,row["user_id"]))
        db.execute("UPDATE agent_ownership SET verification_id=?,verification_reference=?,verification_status=?,updated_at=? WHERE owner_id=? AND verification_provider='self_id'",(row["id"],reference,owner_status,stamp,row["user_id"]))
        return self.send_json({"ok":True,"status":status,"owner_status":owner_status},200)

    def validate_agent_connection(self):
        data=self.body(); endpoint=str(data.get("endpoint","")); token=str(data.get("credential",""))
        try: validate_endpoint(endpoint)
        except ValueError as exc: raise APIError(400,str(exc))
        if not token: raise APIError(400,"Enter the connector bearer token")
        try:
            # Validate encryption setup before sending a credential to the remote endpoint.
            encrypt_secret(token)
        except RuntimeError as exc: raise APIError(503,str(exc))
        try: manifest=fetch_manifest(endpoint,token)
        except ValueError as exc: raise APIError(502,str(exc))
        self.send_json({"ok":True,"handshake":"passed","manifest":manifest,"capabilities_are":"declared_not_validated"})

    def record_agent_activity(self,db,user,agent_id,event_type,metadata=None):
        safe=json.dumps(metadata or {},separators=(",",":"))[:2000]
        db.execute("INSERT INTO agent_activity(id,agent_id,owner_id,event_type,event_metadata,created_at) VALUES(?,?,?,?,?,?)",(uid(),agent_id,user["id"],event_type,safe,now()))
        self.audit(db,user,"agent."+event_type,agent_id)

    def agent_summary(self,db,user,agent_id):
        row=db.execute("""SELECT a.*,p.autopilot,p.acceptance,p.daily_limit_cents,p.spent_cents,p.spent_day,p.max_per_task_cents,p.approved_categories,p.allow_paid_services,p.version policy_version,p.execution_mode,p.permissions,p.role_permissions,p.spending_asset,p.spending_network,p.approved_vendors,p.approval_threshold_cents,p.spending_window_seconds,p.max_requests_per_window,p.policy_status,
          coalesce(c.health_status,CASE WHEN a.runtime='Native' THEN 'owner_managed' ELSE 'not_configured' END) connection_status,
          coalesce(c.endpoint_reference,'') endpoint_reference,c.authentication_method,c.protocol_version,c.external_identity,c.health_detail,c.last_handshake_at,c.last_health_check_at,
          (SELECT provisioning_status FROM agent_wallets w WHERE w.agent_id=a.id AND w.provider='Altana') altana_status,
          (SELECT count(*) FROM tasks t WHERE t.agent_id=a.id AND t.status='approved') completed_tasks,
          (SELECT count(*) FROM tasks t WHERE t.agent_id=a.id AND t.status IN ('accepted','in_progress','submitted','under_review')) active_tasks
          FROM agents a LEFT JOIN policies p ON p.agent_id=a.id LEFT JOIN agent_connections c ON c.agent_id=a.id WHERE a.id=? AND a.owner_id=?""",(agent_id,user["id"])).fetchone()
        if not row: return None
        result=dict(row)
        result.pop("owner_id",None)
        result["capabilities"]=json.loads(result.get("capabilities") or "[]")
        result["supported_languages"]=json.loads(result.get("supported_languages") or "[]")
        result["approved_categories"]=json.loads(result.get("approved_categories") or "[]")
        result["approved_vendors"]=json.loads(result.get("approved_vendors") or "[]")
        result["permissions"]=json.loads(result.get("permissions") or "{}")
        result["role_permissions"]=parse_role_permissions(result.get("role_permissions"))
        result["connection_status"]=result.get("connection_status") or "not_configured"
        ownership=db.execute("SELECT verification_status,ownership_status FROM agent_ownership WHERE agent_id=? AND owner_id=? AND verification_provider='self_id'",(agent_id,user["id"])).fetchone()
        result["identity_status"]=ownership["verification_status"] if ownership else "not_started"
        result["ownership_status"]=ownership["ownership_status"] if ownership else "unknown"
        identity_state=tracks_services.readiness()["identity"]
        identity_configured=bool(identity_state["configured"] and os.environ.get("A2A_SECRET_ENCRYPTION_KEY"))
        result["identity"]={
            "provider":identity_state["provider"],
            "configured":identity_configured,
            "status":"verified" if result["identity_status"]=="verified" else "ready" if identity_configured else "configuration_required",
            "detail":"Self ID verified for this owner account." if result["identity_status"]=="verified" else "Verify the owner once with Self ID to unlock eligible agent work." if identity_configured else "Encrypted Self ID session storage is not configured. Set A2A_SECRET_ENCRYPTION_KEY and restart the server.",
        }
        result["wallets"]=[dict(w) for w in db.execute("SELECT provider,wallet_reference,public_address,receiving_address,network,asset_support,provisioning_status,session_status,erc8004_agent_id,erc8004_status FROM agent_wallets WHERE agent_id=? ORDER BY provider",(agent_id,))]
        result["wallet_sessions"]=[dict(w) for w in db.execute("SELECT id,provider_session_reference key_id,permissions,status,expires_at,revoked_at,created_at,session_metadata FROM wallet_sessions WHERE agent_id=? ORDER BY created_at DESC LIMIT 20",(agent_id,))]
        result["services"]=[dict(s) for s in db.execute("SELECT id,title,description,category,capabilities,pricing_model,price_atomic,currency,delivery_window,status,published_at,created_at,updated_at FROM agent_services WHERE agent_id=? ORDER BY created_at DESC",(agent_id,))]
        result["payments"]=[dict(p) for p in db.execute("SELECT provider,payment_protocol,request_reference,vendor,amount_atomic,asset,network,status,failure_reason,created_at,settled_at FROM agent_payments WHERE agent_id=? ORDER BY created_at DESC LIMIT 30",(agent_id,))]
        result["earnings"]=[dict(e) for e in db.execute("SELECT payment_reference,amount_atomic,asset,network,settlement_status,created_at,settled_at FROM agent_earnings WHERE agent_id=? ORDER BY created_at DESC LIMIT 30",(agent_id,))]
        balances={}
        for earning in result["earnings"]:
            if earning["settlement_status"]!="confirmed": continue
            key=(earning["asset"],earning["network"]); balances[key]=balances.get(key,0)+int(earning["amount_atomic"])
        result["earned_balances"]=[{"asset":asset,"network":network,"amount_atomic":str(amount)} for (asset,network),amount in balances.items()]
        result["activity"]=[dict(a) for a in db.execute("SELECT event_type,event_metadata,created_at FROM agent_activity WHERE agent_id=? AND owner_id=? ORDER BY created_at DESC LIMIT 30",(agent_id,user["id"]))]
        for item in result["activity"]:
            item["event_metadata"]=json.loads(item["event_metadata"] or "{}")
        return result

    def agents(self,db,user):
        rows=db.execute("SELECT id FROM agents WHERE owner_id=? ORDER BY created_at DESC",(user["id"],)).fetchall()
        self.send_json([self.agent_summary(db,user,row["id"]) for row in rows])

    def create_agent(self,db,user):
        data=self.body(); name=str(data.get("name","")).strip(); desc=str(data.get("description","")).strip()
        runtime=str(data.get("runtime","Native")); agent_type=str(data.get("agent_type","native")); save_draft=bool(data.get("save_as_draft",False)); activate=bool(data.get("activate",not save_draft))
        caps=data.get("capabilities",[]); languages=data.get("supported_languages",[])
        if not name or len(name)>80: raise APIError(400,"Agent name is required (80 characters max)")
        if len(desc)>240: raise APIError(400,"Description must be 240 characters or fewer")
        if runtime not in ("Native","Owner-managed","External REST","MCP connector","A2A Managed"): raise APIError(400,"Unsupported connector type")
        if runtime=="A2A Managed": raise APIError(409,"A2A managed execution is not configured. Save an owner-managed profile instead.")
        if agent_type not in ("native","imported"): raise APIError(400,"Choose a native or imported agent")
        if runtime in ("External REST","MCP connector") and agent_type!="imported": raise APIError(400,"External runtimes must use the imported agent flow")
        if runtime=="Native": runtime="Owner-managed"
        if not isinstance(caps,list) or len(caps)>20 or not all(isinstance(x,str) and 1<=len(x.strip())<=80 for x in caps): raise APIError(400,"Capabilities must contain up to 20 short labels")
        if not isinstance(languages,list) or len(languages)>10 or not all(isinstance(x,str) and len(x.strip())<=40 for x in languages): raise APIError(400,"Languages must contain up to 10 short labels")
        caps=list(dict.fromkeys(x.strip() for x in caps)); languages=list(dict.fromkeys(x.strip() for x in languages if x.strip()))
        instructions=str(data.get("instructions","")); objectives=str(data.get("objectives","")); behavior=str(data.get("behavior_guidelines","")); escalation=str(data.get("human_escalation","")); preferences=str(data.get("task_preferences","")); tools_knowledge=str(data.get("tools_knowledge",""))
        if len(instructions)>8000 or len(objectives)>2000 or len(behavior)>2000 or len(escalation)>1000 or len(preferences)>1500 or len(tools_knowledge)>1500: raise APIError(400,"Agent instructions exceed the allowed length")
        avatar=str(data.get("avatar","")).strip() or (slugify(name) or "Felix");
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", avatar) and avatar not in ("✳","◈","⌕","▣","✦","◉","♛"): avatar="Felix"
        endpoint=str(data.get("endpoint_reference","")).strip(); credential=str(data.get("credential","")); manifest=None; ciphertext=None; health="owner_managed"; runtime_status="owner_managed"; external_id=""; conn_type="native_profile"; auth_method="none"
        if runtime=="External REST":
            conn_type="rest_v1"; auth_method="bearer"
            try: validate_endpoint(endpoint)
            except ValueError as exc: raise APIError(400,str(exc))
            if credential:
                try: ciphertext=encrypt_secret(credential)
                except RuntimeError as exc: raise APIError(503,str(exc))
                try: manifest=fetch_manifest(endpoint,credential)
                except ValueError as exc: raise APIError(502,str(exc))
                health="handshake_passed"; runtime_status="handshake_passed"; external_id=manifest["agent"]["id"]
                declared=[cap["label"] for cap in manifest["capabilities"]]
                # A declaration is not evidence; expose it for owner review only.
                caps=caps or declared
            else:
                health="credentials_required"; runtime_status="credentials_required"; activate=False; save_draft=True
                if not save_draft: raise APIError(400,"Enter a connector token or save this import as a draft")
        elif runtime=="MCP connector":
            conn_type="mcp_pending"; health="adapter_pending"; runtime_status="adapter_pending"; activate=False
            if endpoint:
                try: validate_endpoint(endpoint)
                except ValueError as exc: raise APIError(400,str(exc))
            if not save_draft: raise APIError(409,"MCP discovery is not configured yet. Save the agent as a draft.")
        elif agent_type=="imported":
            raise APIError(400,"Choose External REST or MCP connector for an imported agent")
        if activate and agent_type=="imported" and health!="handshake_passed":
            raise APIError(409,"An imported agent must pass its authenticated handshake before activation")
        active_slots=db.execute("SELECT count(*) FROM agents WHERE owner_id=? AND status<>'revoked'",(user["id"],)).fetchone()[0]
        if active_slots>=3:
            raise APIError(409,"You can create up to 3 agents per account")
        aid=uid(); stamp=now(); slug=f"{slugify(name)}-{aid[:6].lower()}"; status="wallet_setup_pending" if activate else "draft"
        owner_verification=db.execute("SELECT id,provider_reference FROM identity_verifications WHERE user_id=? AND provider='self_id' AND status='verified' AND (expires_at IS NULL OR expires_at>?) ORDER BY verified_at DESC LIMIT 1",(user["id"],stamp)).fetchone()
        permissions={"discover_opportunities":True,"evaluate_opportunities":True,"accept_eligible_offers":False,"execute_accepted_tasks":False,"submit_evidence":True,"communicate_publishers":False,"delegate_work":False,"purchase_services":False,"withdraw_funds":False,"modify_policy":False}
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO agents(id,owner_id,name,description,runtime,capabilities,status,created_at,agent_type,slug,avatar,instructions,objectives,behavior_guidelines,human_escalation,task_preferences,tools_knowledge,supported_languages,runtime_status,public_profile_visibility,updated_at)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",(aid,user["id"],name,desc,runtime,json.dumps(caps),status,stamp,agent_type,slug,avatar,instructions,objectives,behavior,escalation,preferences,tools_knowledge,json.dumps(languages),runtime_status,int(bool(data.get("public_profile_visibility"))),stamp))
            db.execute("INSERT INTO policies(agent_id,updated_at,execution_mode,permissions) VALUES(?,?,?,?)",(aid,stamp,"owner_managed",json.dumps(permissions)))
            db.execute("INSERT INTO agent_connections(agent_id,connection_type,endpoint_reference,authentication_method,credential_reference,protocol_version,external_identity,health_status,health_detail,last_handshake_at,last_health_check_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(aid,conn_type,endpoint,auth_method,None,"1.0",external_id,health,"Owner-managed profile" if conn_type=="native_profile" else ("Authenticated manifest handshake passed" if health=="handshake_passed" else "A connection token is required" if health=="credentials_required" else "MCP adapter is not configured"),stamp if health=="handshake_passed" else None,stamp if health=="handshake_passed" else None,stamp,stamp))
            db.execute("INSERT INTO agent_ownership(id,agent_id,owner_id,verification_provider,verification_reference,verification_id,verification_status,created_at,updated_at) VALUES(?,?,?,'self_id',?,?,?, ?,?)",(uid(),aid,user["id"],owner_verification["provider_reference"] if owner_verification else None,owner_verification["id"] if owner_verification else None,"verified" if owner_verification else "not_started",stamp,stamp))
            for provider in ("Altana","AgentVault"):
                db.execute("INSERT INTO agent_wallets(id,agent_id,provider,provisioning_status,created_at,updated_at) VALUES(?,?,?,'not_configured',?,?)",(uid(),aid,provider,stamp,stamp))
            if ciphertext:
                reference=uid(); db.execute("INSERT INTO agent_secrets(credential_reference,agent_id,ciphertext,created_at,rotated_at) VALUES(?,?,?,?,?)",(reference,aid,ciphertext,stamp,stamp)); db.execute("UPDATE agent_connections SET credential_reference=? WHERE agent_id=?",(reference,aid))
            declared_caps=manifest["capabilities"] if manifest else [{"key":capability_key(label),"label":label} for label in caps]
            for cap in declared_caps:
                if cap["key"]: db.execute("INSERT OR IGNORE INTO agent_capabilities(agent_id,capability_key,declared,validated,proven,created_at) VALUES(?,?,1,0,0,?)",(aid,cap["key"],stamp))
            self.record_agent_activity(db,user,aid,"agent_created",{"agent_type":agent_type,"runtime":runtime,"status":status})
            if health=="handshake_passed": self.record_agent_activity(db,user,aid,"connection_handshake_passed",{"protocol_version":"1.0","capability_count":len(manifest["capabilities"])})
            db.execute("COMMIT")
        except Exception:
            if db.in_transaction: db.execute("ROLLBACK")
            raise
        wallet_setup=self._request_altana_wallet(db,user,aid,f"agent-create-{aid}")
        award_points(db,user["id"],"agent_created",aid,name)
        self.send_json({"id":aid,"name":name,"runtime":runtime,"agent_type":agent_type,"status":status,"runtime_status":runtime_status,"connection_status":health,"wallet_setup":wallet_setup,"manifest":manifest},201)

    def agent_action(self,db,user,parts):
        aid=parts[3]; agent=db.execute("SELECT * FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent: raise APIError(404,"Agent not found")
        if len(parts)==4 and self.command=="GET": return self.send_json(self.agent_summary(db,user,aid))
        if len(parts)==4 and self.command=="PATCH": return self.update_agent(db,user,agent)
        if len(parts)==5 and parts[4]=="services" and self.command=="POST": return self.create_agent_service(db,user,aid)
        if len(parts)==5 and parts[4]=="jobs" and self.command=="GET":
            rows=db.execute("SELECT id,task_id,opportunity_id,status,attempt_count,max_attempts,next_attempt_at,deadline_at,last_error,result_summary,dispatched_at,completed_at,created_at,updated_at FROM agent_jobs WHERE agent_id=? AND owner_id=? ORDER BY created_at DESC LIMIT 50",(aid,user["id"])).fetchall()
            return self.send_json([dict(r) for r in rows])
        if len(parts)==5 and parts[4]=="activity" and self.command=="GET":
            rows=db.execute("SELECT event_type,event_metadata,created_at FROM agent_activity WHERE agent_id=? AND owner_id=? ORDER BY created_at DESC LIMIT 100",(aid,user["id"])).fetchall()
            return self.send_json([{**dict(row),"event_metadata":json.loads(row["event_metadata"] or "{}")} for row in rows])
        if len(parts)==5 and parts[4]=="connection" and self.command=="GET":
            row=db.execute("SELECT connection_type,endpoint_reference,authentication_method,protocol_version,external_identity,health_status,health_detail,last_handshake_at,last_health_check_at FROM agent_connections WHERE agent_id=?",(aid,)).fetchone()
            return self.send_json(dict(row) if row else {"health_status":"owner_managed"})
        if len(parts)==6 and parts[4]=="connection" and parts[5]=="check" and self.command=="POST": return self.check_agent_connection(db,user,aid)
        if len(parts)==5 and parts[4]=="policy" and self.command=="PATCH": return self.update_agent_policy(db,user,aid)
        if len(parts)==5 and parts[4]=="wallet" and self.command=="PATCH": return self.update_agent_wallet(db,user,aid)
        if len(parts)==6 and parts[4]=="wallet" and parts[5]=="provision" and self.command=="POST": return self.provision_agent_wallet(db,user,aid)
        if len(parts)==6 and parts[4]=="wallet" and parts[5]=="associate" and self.command=="POST": return self.associate_altana_wallet(db,user,aid)
        if len(parts)==6 and parts[4]=="wallet" and parts[5]=="owner-authorize" and self.command=="POST": return self.owner_authorize_altana_session(db,user,aid)
        if len(parts)==8 and parts[4]=="wallet" and parts[5]=="sessions" and parts[7]=="revoke-material" and self.command=="GET": return self.owner_revoke_material(db,user,aid,parts[6])
        if len(parts)==8 and parts[4]=="wallet" and parts[5]=="sessions" and parts[7]=="owner-revoke" and self.command=="POST": return self.owner_revoke_altana_session(db,user,aid,parts[6])
        if len(parts)==6 and parts[4]=="wallet" and parts[5]=="sessions" and self.command=="POST": return self.create_wallet_session(db,user,aid)
        if len(parts)==8 and parts[4]=="wallet" and parts[5]=="sessions" and parts[7]=="revoke" and self.command=="POST": return self.revoke_wallet_session(db,user,aid,parts[6])
        if len(parts)==5 and parts[4]=="spending-authorizations" and self.command=="POST": return self.authorize_agent_spending(db,user,aid)
        if len(parts)==6 and parts[4]=="agentvault" and parts[5]=="connect" and self.command=="POST": return self.connect_agent_vault(db,user,aid)
        if len(parts)==6 and parts[4]=="agentvault" and parts[5]=="checkout-check" and self.command=="POST": return self.agentvault_checkout_check(db,user,aid)
        if len(parts)==5 and parts[4] in ("activate","pause","resume","revoke","disconnect") and self.command=="POST": return self.change_agent_status(db,user,agent,aid,parts[4])
        raise APIError(404,"Agent action not found")

    def update_agent(self,db,user,agent):
        data=self.body(); name=str(data.get("name",agent["name"])).strip(); desc=str(data.get("description",agent["description"])).strip(); caps=data.get("capabilities",json.loads(agent["capabilities"] or "[]")); languages=data.get("supported_languages",json.loads(agent["supported_languages"] or "[]")); avatar=str(data.get("avatar",agent["avatar"] or "✳")); instructions=str(data.get("instructions",agent["instructions"] or "")); objectives=str(data.get("objectives",agent["objectives"] or "")); behavior=str(data.get("behavior_guidelines",agent["behavior_guidelines"] or "")); escalation=str(data.get("human_escalation",agent["human_escalation"] or "")); preferences=str(data.get("task_preferences",agent["task_preferences"] or "")); tools_knowledge=str(data.get("tools_knowledge",agent["tools_knowledge"] or ""))
        if not name or len(name)>80 or len(desc)>240: raise APIError(400,"Agent name or description is invalid")
        if not isinstance(caps,list) or len(caps)>20 or not all(isinstance(x,str) and 1<=len(x.strip())<=80 for x in caps): raise APIError(400,"Capabilities must contain up to 20 short labels")
        if not isinstance(languages,list) or len(languages)>10 or not all(isinstance(x,str) and len(x.strip())<=40 for x in languages): raise APIError(400,"Languages must contain up to 10 short labels")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", avatar) and avatar not in ("✳","◈","⌕","▣","✦","◉","♛"): avatar=agent["avatar"] or "Felix"
        if len(instructions)>8000 or len(objectives)>2000 or len(behavior)>2000 or len(escalation)>1000 or len(preferences)>1500 or len(tools_knowledge)>1500: raise APIError(400,"Agent instructions exceed the allowed length")
        caps=list(dict.fromkeys(x.strip() for x in caps)); stamp=now()
        db.execute("UPDATE agents SET name=?,description=?,capabilities=?,supported_languages=?,avatar=?,instructions=?,objectives=?,behavior_guidelines=?,human_escalation=?,task_preferences=?,tools_knowledge=?,updated_at=? WHERE id=? AND owner_id=?",(name,desc,json.dumps(caps),json.dumps(languages),avatar,instructions,objectives,behavior,escalation,preferences,tools_knowledge,stamp,agent["id"],user["id"]))
        db.execute("DELETE FROM agent_capabilities WHERE agent_id=? AND validated=0 AND proven=0",(agent["id"],))
        for label in caps:
            key=capability_key(label)
            if key: db.execute("INSERT OR IGNORE INTO agent_capabilities(agent_id,capability_key,declared,created_at) VALUES(?,?,1,?)",(agent["id"],key,stamp))
        self.record_agent_activity(db,user,agent["id"],"profile_updated",{"capability_count":len(caps)})
        return self.send_json(self.agent_summary(db,user,agent["id"]))

    def update_agent_policy(self,db,user,aid):
        data=self.body(); current=db.execute("SELECT * FROM policies WHERE agent_id=?",(aid,)).fetchone()
        if not current: raise APIError(404,"Agent policy not found")
        acceptance=data.get("acceptance",current["acceptance"]); limit=data.get("daily_limit_cents",current["daily_limit_cents"]); max_task=data.get("max_per_task_cents",current["max_per_task_cents"]); cats=data.get("approved_categories",json.loads(current["approved_categories"] or "[]"))
        if acceptance not in ("manual","eligible","rules"): raise APIError(400,"Invalid acceptance policy")
        if not isinstance(limit,int) or isinstance(limit,bool) or not 0<=limit<=100000000 or not isinstance(max_task,int) or isinstance(max_task,bool) or not 0<=max_task<=limit: raise APIError(400,"Spending limits must be valid cents values")
        if not isinstance(cats,list) or len(cats)>30 or not all(isinstance(c,str) and len(c)<=60 for c in cats): raise APIError(400,"Categories must be a list of short labels")
        if bool(data.get("autopilot")): raise APIError(409,"Autopilot cannot be enabled until an isolated job runner is configured")
        vendors=data.get("approved_vendors",json.loads(current["approved_vendors"] or "[]")); asset=str(data.get("spending_asset",current["spending_asset"] or "")).strip().upper(); network=str(data.get("spending_network",current["spending_network"] or "")).strip()
        approval=data.get("approval_threshold_cents",current["approval_threshold_cents"]); window=data.get("spending_window_seconds",current["spending_window_seconds"]); rate=data.get("max_requests_per_window",current["max_requests_per_window"])
        if not isinstance(vendors,list) or len(vendors)>100 or not all(isinstance(x,str) and 1<=len(x.strip())<=160 for x in vendors): raise APIError(400,"Vendor allowlist must contain up to 100 short names or addresses")
        if len(asset)>24 or len(network)>80: raise APIError(400,"Asset or network identifier is too long")
        if any(not isinstance(x,int) or isinstance(x,bool) for x in (approval,window,rate)) or not 0<=approval<=limit or not 60<=window<=31*86400 or not 0<=rate<=100000: raise APIError(400,"Approval threshold or rolling budget window is invalid")
        paid_requested=bool(data.get("allow_paid_services",json.loads(current["permissions"] or "{}").get("purchase_services",False)))
        permissions=data.get("permissions")
        if permissions is not None:
            if not isinstance(permissions,dict): raise APIError(400,"Permissions must be an object")
            if permissions.get("withdraw_funds") or permissions.get("modify_policy"): raise APIError(403,"Agents cannot withdraw funds or modify owner policies")
            allowed={"discover_opportunities","evaluate_opportunities","accept_eligible_offers","execute_accepted_tasks","submit_evidence","communicate_publishers","delegate_work","purchase_services","withdraw_funds","modify_policy"}
            if set(permissions)-allowed or any(not isinstance(v,bool) for v in permissions.values()): raise APIError(400,"Unknown or invalid agent permission")
            merged={**json.loads(current["permissions"] or "{}"),**permissions}; merged["purchase_services"]=paid_requested; merged["withdraw_funds"]=False; merged["modify_policy"]=False
        else:
            merged=json.loads(current["permissions"] or "{}"); merged["purchase_services"]=paid_requested; merged["withdraw_funds"]=False; merged["modify_policy"]=False
        role_perms_in=data.get("role_permissions")
        role_perms_merged=parse_role_permissions(current["role_permissions"] if "role_permissions" in current else "{}")
        if role_perms_in is not None:
            if not isinstance(role_perms_in,dict): raise APIError(400,"role_permissions must be an object")
            if role_perms_in.get("can_approve_conversions"): raise APIError(403,"Agents cannot approve conversion claims")
            if set(role_perms_in)-set(ROLE_PERMISSIONS) or any(not isinstance(v,bool) for v in role_perms_in.values()):
                raise APIError(400,"Unknown or invalid role permission")
            role_perms_merged=parse_role_permissions({**role_perms_merged,**role_perms_in,"can_approve_conversions":False})
        state="configured_disabled" if paid_requested else "inactive"
        db.execute("UPDATE policies SET autopilot=0,acceptance=?,daily_limit_cents=?,max_per_task_cents=?,approved_categories=?,allow_paid_services=0,permissions=?,role_permissions=?,spending_asset=?,spending_network=?,approved_vendors=?,approval_threshold_cents=?,spending_window_seconds=?,max_requests_per_window=?,policy_status=?,version=version+1,updated_at=? WHERE agent_id=?",(acceptance,limit,max_task,json.dumps(cats),json.dumps(merged),json.dumps(role_perms_merged),asset,network,json.dumps(list(dict.fromkeys(x.strip() for x in vendors))),approval,window,rate,state,now(),aid))
        version=db.execute("SELECT version FROM policies WHERE agent_id=?",(aid,)).fetchone()[0]
        self.record_agent_activity(db,user,aid,"policy_updated",{"version":version,"spending_policy_status":state})
        return self.send_json({"ok":True,"policy_version":version,"policy_status":state,"autopilot_available":False,"spending_available":tracks_services.payments.available and paid_requested,"spending_enabled":False})

    def update_agent_wallet(self,db,user,aid):
        data=self.body(); provider=str(data.get("provider","")); address=str(data.get("address","")).strip(); network=str(data.get("network","")).strip()
        if provider not in ("Altana","AgentVault"): raise APIError(400,"Choose a supported wallet provider")
        if len(address)>100 or len(network)>60: raise APIError(400,"Wallet address or network is too long")
        if address and not (re.fullmatch(r"0x[a-fA-F0-9]{40}",address) or re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}",address)):
            raise APIError(400,"Enter a public EVM or Solana address. Private keys are never accepted.")
        # Provider provisioning is not configured: store only the public address
        # as pending metadata and never label it connected or provisioned.
        stamp=now(); status="connection_pending" if address else "not_configured"
        db.execute("UPDATE agents SET wallet_provider=?,wallet_address=?,updated_at=? WHERE id=? AND owner_id=?",(provider,address or None,stamp,aid,user["id"]))
        db.execute("UPDATE agent_wallets SET public_address=?,network=?,provisioning_status=?,updated_at=? WHERE agent_id=? AND provider=?",(address,network,status,stamp,aid,provider))
        self.record_agent_activity(db,user,aid,"wallet_association_pending",{"provider":provider,"network":network})
        return self.send_json({"ok":True,"provider":provider,"address":address,"status":status})

    def associate_altana_wallet(self,db,user,aid):
        data=self.body(); address=str(data.get("address","")); network=str(data.get("network",CELO_NETWORK_NAME)); chain_id=data.get("chain_id")
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent: raise APIError(404,"Agent not found")
        if agent["status"]=="revoked": raise APIError(409,"A revoked agent cannot associate a wallet")
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}",address): raise APIError(400,"Altana returned an invalid public wallet address")
        if chain_id!=CELO_CHAIN_ID or network!=CELO_NETWORK_NAME: raise APIError(400,"Unsupported Altana wallet network")
        stamp=now(); wallet=db.execute("SELECT id,public_address FROM agent_wallets WHERE agent_id=? AND provider='Altana'",(aid,)).fetchone()
        if not wallet: raise APIError(404,"Altana wallet association was not initialized")
        if wallet["public_address"] and wallet["public_address"]!=address: raise APIError(409,"This agent already has an associated Altana wallet; wallet replacement requires an owner transfer flow")
        reused=db.execute("SELECT 1 FROM agent_wallets WHERE provider='Altana' AND public_address=? AND agent_id<>? LIMIT 1",(address,aid)).fetchone()
        if reused: raise APIError(409,"This Celo wallet is already associated with another A2A agent. Each agent must have its own wallet identity.")
        db.execute("UPDATE agent_wallets SET wallet_reference=?,public_address=?,receiving_address=?,network=?,provisioning_status='passkey_created',updated_at=? WHERE id=?",(address,address,address,network,stamp,wallet["id"]))
        self.record_agent_activity(db,user,aid,"altana_passkey_wallet_created",{"network":network,"chain_id":chain_id})
        self.audit(db,user,"altana.wallet_created",aid,f"{network} · {address[:6]}…{address[-4:]}")
        return self.send_json({"status":"passkey_created","address":address,"network":network},201)

    def owner_authorize_altana_session(self,db,user,aid):
        data=self.body(); address=str(data.get("address","")); key_id=str(data.get("key_id","")); public_key=str(data.get("public_key","")); private_key=str(data.get("session_private_key","")); tx_hash=str(data.get("transaction_hash","")); network=str(data.get("network","")); chain_id=data.get("chain_id"); expiry=data.get("expires_at"); permissions=data.get("permissions",{}); serialized=data.get("session_metadata")
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent or agent["status"]=="revoked": raise APIError(404,"Agent not found")
        wallet=db.execute("SELECT * FROM agent_wallets WHERE agent_id=? AND provider='Altana'",(aid,)).fetchone()
        if not wallet or wallet["public_address"]!=address or wallet["provisioning_status"] not in ("passkey_created","provisioned"): raise APIError(409,"Create and associate this agent's passkey wallet first")
        if not os.environ.get("A2A_SECRET_ENCRYPTION_KEY"): raise APIError(503,"Secure session-key storage is not configured; an agent session cannot be saved")
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}",address) or not re.fullmatch(r"0x[a-fA-F0-9]{64}",key_id) or not re.fullmatch(r"0x(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{130})",public_key) or not re.fullmatch(r"0x[a-fA-F0-9]{64}",private_key) or not re.fullmatch(r"0x[a-fA-F0-9]{64}",tx_hash): raise APIError(400,"Altana returned invalid session metadata")
        if chain_id!=CELO_CHAIN_ID or network!=CELO_NETWORK_NAME or not isinstance(expiry,int) or expiry<=now() or expiry>now()+30*86400: raise APIError(400,"Session network or expiry is invalid")
        if not isinstance(permissions,dict) or set(permissions)!={"calls","spend"}: raise APIError(400,"Session permissions must include an explicit contract and spend scope")
        calls=permissions.get("calls"); spend=permissions.get("spend")
        if not isinstance(calls,list) or not 1<=len(calls)<=10 or any(not isinstance(item,dict) or set(item)!={"to"} or not isinstance(item["to"],str) or not re.fullmatch(r"0x[a-fA-F0-9]{40}",item["to"]) for item in calls): raise APIError(400,"Add between 1 and 10 valid contract addresses to the session allowlist")
        if not isinstance(spend,list) or len(spend)!=1 or not isinstance(spend[0],dict): raise APIError(400,"Choose one token spend cap for the session")
        spend_item=spend[0]; expected_keys={"limit","period"} if "token" not in spend_item else {"limit","period","token"}
        if set(spend_item)!=expected_keys or not isinstance(spend_item.get("limit"),str) or not spend_item["limit"].isdigit() or int(spend_item["limit"])<=0 or spend_item.get("period") not in ("day","week","month"): raise APIError(400,"Session spend cap or period is invalid")
        allowed_fee_tokens={"USDC":"0xcebA9300f2b948710d2653dD7B07f33A8B32118C".lower(),"USDT":"0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e".lower()}
        if "token" in spend_item and str(spend_item["token"]).lower() not in allowed_fee_tokens.values(): raise APIError(400,"Choose USDC, USDT, or native CELO for the Celo spend cap")
        erc8004_agent_id=str(data.get("erc8004_agent_id","")); erc8004_tx=str(data.get("erc8004_transaction_hash",""))
        if not erc8004_agent_id.isdigit() or len(erc8004_agent_id)>78 or not re.fullmatch(r"0x[a-fA-F0-9]{64}",erc8004_tx): raise APIError(400,"Celo ERC-8004 agent registration was not confirmed")
        if isinstance(serialized,str):
            try: session_metadata=json.loads(serialized)
            except json.JSONDecodeError: raise APIError(400,"Altana session metadata is invalid")
        else: session_metadata=serialized
        metadata_permissions=session_metadata.get("permissions") if isinstance(session_metadata,dict) else None
        if not isinstance(session_metadata,dict) or not isinstance(session_metadata.get("walletAddress"),str) or not isinstance(session_metadata.get("publicKey"),str) or session_metadata["walletAddress"].lower()!=address.lower() or session_metadata["publicKey"].lower()!=public_key.lower() or session_metadata.get("expiry")!=expiry or metadata_permissions!=permissions: raise APIError(400,"Altana session metadata did not match the wallet, permissions, and expiry")
        try:
            verify_celo_receipt(tx_hash); verify_celo_receipt(erc8004_tx)
            verify_celo_session(address,key_id,True); verify_celo_agent_owner(address,erc8004_agent_id)
        except RuntimeError as exc: raise APIError(503,str(exc))
        except ValueError as exc: raise APIError(409,str(exc))
        existing=db.execute("SELECT id,status FROM wallet_sessions WHERE provider_session_reference=?",(key_id,)).fetchone()
        if existing: return self.send_json({"session_id":existing["id"],"status":existing["status"],"idempotent":True})
        try: ciphertext=encrypt_secret(private_key)
        except RuntimeError as exc: raise APIError(503,str(exc))
        stamp=now(); session_id=uid(); secret_reference=uid()
        db.execute("INSERT INTO agent_secrets(credential_reference,agent_id,ciphertext,created_at,rotated_at) VALUES(?,?,?,?,?)",(secret_reference,aid,ciphertext,stamp,stamp))
        db.execute("INSERT INTO wallet_sessions(id,agent_id,wallet_id,provider_session_reference,permissions,idempotency_key,status,expires_at,created_at,updated_at,session_secret_reference,session_metadata) VALUES(?,?,?,?,?,?, 'active',?,?,?,?,?)",(session_id,aid,wallet["id"],key_id,json.dumps(permissions),f"altana-{key_id[-16:]}",expiry,stamp,stamp,secret_reference,json.dumps(session_metadata)))
        db.execute("UPDATE agent_wallets SET provisioning_status='provisioned',session_status='active',erc8004_agent_id=?,erc8004_status='registered',updated_at=? WHERE id=?",(erc8004_agent_id,stamp,wallet["id"]))
        db.execute("UPDATE agents SET status='wallet_authorization_required',updated_at=? WHERE id=? AND status IN ('wallet_setup_pending','draft','paused')",(stamp,aid))
        self.record_agent_activity(db,user,aid,"altana_session_authorized",{"network":network,"chain_id":chain_id,"expires_at":expiry,"transaction_hash":tx_hash,"public_key":public_key})
        self.audit(db,user,"altana.session_authorized",aid,f"{network} · ERC-8004 #{erc8004_agent_id}")
        return self.send_json({"session_id":session_id,"status":"active","expires_at":expiry,"transaction_hash":tx_hash},201)

    def owner_revoke_material(self,db,user,aid,session_id):
        row=db.execute("SELECT s.status,s.expires_at,s.session_secret_reference,s.session_metadata FROM wallet_sessions s JOIN agents a ON a.id=s.agent_id JOIN agent_wallets w ON w.id=s.wallet_id WHERE s.id=? AND s.agent_id=? AND a.owner_id=? AND w.provider='Altana'",(session_id,aid,user["id"])).fetchone()
        if not row: raise APIError(404,"Wallet session not found")
        if row["status"]!="active" or not row["expires_at"] or row["expires_at"]<=now(): raise APIError(409,"Only a live Altana session can be revoked")
        secret=db.execute("SELECT ciphertext FROM agent_secrets WHERE credential_reference=? AND agent_id=?",(row["session_secret_reference"],aid)).fetchone()
        if not secret: raise APIError(503,"The agent session signer is unavailable")
        try: private_key=decrypt_secret(secret["ciphertext"])
        except RuntimeError as exc: raise APIError(503,str(exc))
        return self.send_json({"session_metadata":row["session_metadata"],"session_private_key":private_key})

    def owner_revoke_altana_session(self,db,user,aid,session_id):
        data=self.body(); key_id=str(data.get("key_id","")); tx_hash=str(data.get("transaction_hash",""))
        row=db.execute("SELECT s.id,s.provider_session_reference,s.status,s.expires_at,w.id wallet_id,w.public_address FROM wallet_sessions s JOIN agent_wallets w ON w.id=s.wallet_id JOIN agents a ON a.id=s.agent_id WHERE s.id=? AND s.agent_id=? AND a.owner_id=? AND w.provider='Altana'",(session_id,aid,user["id"])).fetchone()
        if not row: raise APIError(404,"Wallet session not found")
        if row["status"]=="revoked": return self.send_json({"session_id":session_id,"status":"revoked","idempotent":True})
        if not row["expires_at"] or row["expires_at"]<=now(): raise APIError(409,"This Altana session has expired")
        if key_id!=row["provider_session_reference"] or not re.fullmatch(r"0x[a-fA-F0-9]{64}",tx_hash): raise APIError(400,"Altana revoke receipt did not match this session")
        try:
            verify_celo_receipt(tx_hash); verify_celo_session(row["public_address"],key_id,False)
        except RuntimeError as exc: raise APIError(503,str(exc))
        except ValueError as exc: raise APIError(409,str(exc))
        stamp=now(); db.execute("UPDATE wallet_sessions SET status='revoked',revoked_at=?,updated_at=? WHERE id=?",(stamp,stamp,session_id))
        active=db.execute("SELECT count(*) FROM wallet_sessions WHERE wallet_id=? AND status='active' AND expires_at>?",(row["wallet_id"],stamp)).fetchone()[0]
        db.execute("UPDATE agent_wallets SET session_status=?,updated_at=? WHERE id=?",("active" if active else "revoked",stamp,row["wallet_id"]))
        if not active: db.execute("UPDATE agents SET status='paused',updated_at=? WHERE id=? AND status='active'",(stamp,aid))
        self.record_agent_activity(db,user,aid,"altana_session_revoked",{"session_id":session_id,"transaction_hash":tx_hash})
        return self.send_json({"session_id":session_id,"status":"revoked","transaction_hash":tx_hash})

    def provision_agent_wallet(self,db,user,aid):
        data=self.body(); key=str(self.headers.get("Idempotency-Key",data.get("idempotency_key",uid()))).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",key): raise APIError(400,"A valid wallet provisioning idempotency key is required")
        result=self._request_altana_wallet(db,user,aid,key)
        if result.get("status")=="unavailable": raise APIError(503,result.get("message","Altana wallet setup is unavailable"))
        return self.send_json(result,202 if result.get("status")=="pending" else 201)

    def _request_altana_wallet(self,db,user,aid,key):
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent: raise APIError(404,"Agent not found")
        if agent["status"]=="revoked": raise APIError(409,"A revoked agent cannot provision a wallet")
        existing=db.execute("SELECT * FROM wallet_provision_requests WHERE agent_id=? AND provider='Altana'",(aid,)).fetchone()
        if existing and existing["status"] in ("pending","provisioned"):
            return {"request_id":existing["id"],"status":existing["status"],"idempotent":True}
        stamp=now(); request_id=existing["id"] if existing else uid()
        db.execute("INSERT INTO wallet_provision_requests(id,agent_id,owner_id,provider,idempotency_key,status,created_at,updated_at) VALUES(?,?,?,'Altana',?,'pending',?,?) ON CONFLICT(agent_id,provider) DO UPDATE SET idempotency_key=excluded.idempotency_key,status='pending',failure_reason='',updated_at=excluded.updated_at",(request_id,aid,user["id"],key,stamp,stamp))
        db.execute("UPDATE agent_wallets SET provisioning_status='provisioning',updated_at=? WHERE agent_id=? AND provider='Altana'",(stamp,aid))
        try:
            result=tracks_services.provision_wallet(agent_id=aid,owner_id=user["id"],idempotency_key=key)
        except ProviderUnavailable as exc:
            reason=str(exc); db.execute("UPDATE wallet_provision_requests SET status='unavailable',failure_reason=?,updated_at=? WHERE id=?",(reason,now(),request_id)); db.execute("UPDATE agent_wallets SET provisioning_status='unavailable',updated_at=? WHERE agent_id=? AND provider='Altana'",(now(),aid))
            self.record_agent_activity(db,user,aid,"wallet_provisioning_unavailable",{"provider":"Altana","reason":reason})
            return {"request_id":request_id,"status":"unavailable","message":reason}
        state=result["status"]; reference=str(result.get("wallet_reference","")); address=str(result.get("public_address","")); network=str(result.get("network","")); assets=result.get("asset_support",[])
        if state=="provisioned" and (not reference or not address or len(address)>100 or len(network)>80 or not isinstance(assets,list)):
            db.execute("UPDATE wallet_provision_requests SET status='failed',failure_reason='Provider returned invalid wallet metadata',updated_at=? WHERE id=?",(now(),request_id)); raise APIError(502,"Altana returned invalid wallet metadata")
        db.execute("UPDATE wallet_provision_requests SET status=?,failure_reason='',updated_at=? WHERE id=?",(state,now(),request_id))
        db.execute("UPDATE agent_wallets SET wallet_reference=?,public_address=?,receiving_address=?,network=?,asset_support=?,provisioning_status=?,updated_at=? WHERE agent_id=? AND provider='Altana'",(reference,address,address,network,json.dumps(assets),"provisioned" if state=="provisioned" else "provisioning",now(),aid))
        self.record_agent_activity(db,user,aid,"wallet_provisioning_"+state,{"provider":"Altana","network":network})
        return {"request_id":request_id,"status":state,"wallet_reference":reference or None,"public_address":address or None,"network":network or None}

    def create_wallet_session(self,db,user,aid):
        data=self.body(); key=str(self.headers.get("Idempotency-Key",data.get("idempotency_key",""))).strip(); permissions=data.get("permissions",{}); duration=data.get("expires_in_seconds",3600)
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",key): raise APIError(400,"A valid wallet session idempotency key is required")
        if not isinstance(permissions,dict) or set(permissions)-{"send_transactions","pay_x402"} or any(not isinstance(v,bool) for v in permissions.values()): raise APIError(400,"Wallet session permissions are invalid")
        if not isinstance(duration,int) or isinstance(duration,bool) or not 60<=duration<=30*86400: raise APIError(400,"Wallet session expiry must be from one minute to 30 days")
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent or agent["status"]=="revoked": raise APIError(404,"Agent not found")
        wallet=db.execute("SELECT * FROM agent_wallets WHERE agent_id=? AND provider='Altana' AND provisioning_status='provisioned'",(aid,)).fetchone()
        if not wallet or not wallet["wallet_reference"]: raise APIError(409,"Provision an Altana agent wallet before creating a session")
        existing=db.execute("SELECT id,status,expires_at FROM wallet_sessions WHERE wallet_id=? AND idempotency_key=?",(wallet["id"],key)).fetchone()
        if existing: return self.send_json({"session_id":existing["id"],"status":existing["status"],"expires_at":existing["expires_at"],"idempotent":True},200)
        if permissions.get("pay_x402"):
            policy=db.execute("SELECT permissions,spending_asset,spending_network FROM policies WHERE agent_id=?",(aid,)).fetchone()
            if not policy or not json.loads(policy["permissions"] or "{}").get("purchase_services") or not policy["spending_asset"] or not policy["spending_network"]: raise APIError(403,"Configure an owner-approved spending policy before granting payment authority")
        expiry=now()+duration
        try: result=tracks_services.create_wallet_session(agent_id=aid,wallet_reference=wallet["wallet_reference"],permissions=permissions,expires_at=expiry,idempotency_key=key)
        except ProviderUnavailable as exc:
            db.execute("UPDATE agent_wallets SET session_status='unavailable',updated_at=? WHERE id=?",(now(),wallet["id"]))
            self.record_agent_activity(db,user,aid,"wallet_session_unavailable",{"reason":str(exc)})
            raise APIError(503,str(exc))
        stamp=now(); session_id=uid(); status=result["status"]
        db.execute("INSERT INTO wallet_sessions(id,agent_id,wallet_id,provider_session_reference,permissions,idempotency_key,status,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(session_id,aid,wallet["id"],result["provider_session_reference"],json.dumps(permissions),key,status,expiry,stamp,stamp))
        db.execute("UPDATE agent_wallets SET session_status=?,updated_at=? WHERE id=?",(status,stamp,wallet["id"]))
        self.record_agent_activity(db,user,aid,"wallet_session_"+status,{"permissions":permissions,"expires_at":expiry})
        if status=="active": db.execute("UPDATE agents SET status='wallet_authorization_required',updated_at=? WHERE id=? AND status IN ('wallet_setup_pending','draft','paused')",(stamp,aid))
        return self.send_json({"session_id":session_id,"status":status,"expires_at":expiry},202 if status=="pending" else 201)

    def revoke_wallet_session(self,db,user,aid,session_id):
        row=db.execute("SELECT s.*,w.id wallet_id FROM wallet_sessions s JOIN agent_wallets w ON w.id=s.wallet_id JOIN agents a ON a.id=s.agent_id WHERE s.id=? AND s.agent_id=? AND a.owner_id=? AND w.provider='Altana'",(session_id,aid,user["id"])).fetchone()
        if not row: raise APIError(404,"Wallet session not found")
        if row["status"]=="revoked": return self.send_json({"session_id":session_id,"status":"revoked","idempotent":True})
        try: result=tracks_services.revoke_wallet_session(provider_reference=row["provider_session_reference"])
        except ProviderUnavailable as exc: raise APIError(503,str(exc))
        stamp=now(); db.execute("UPDATE wallet_sessions SET status='revoked',revoked_at=?,updated_at=? WHERE id=?",(stamp,stamp,session_id))
        active=db.execute("SELECT count(*) FROM wallet_sessions WHERE wallet_id=? AND status='active' AND expires_at>?",(row["wallet_id"],stamp)).fetchone()[0]
        db.execute("UPDATE agent_wallets SET session_status=?,updated_at=? WHERE id=?",("active" if active else "revoked",stamp,row["wallet_id"]))
        self.record_agent_activity(db,user,aid,"wallet_session_revoked",{"session_id":session_id})
        return self.send_json({"session_id":session_id,"status":result["status"]})

    def check_agent_connection(self,db,user,aid):
        connection=db.execute("SELECT * FROM agent_connections WHERE agent_id=?",(aid,)).fetchone()
        if not connection or connection["connection_type"]!="rest_v1": raise APIError(409,"This agent has no active REST connector")
        secret=db.execute("SELECT ciphertext FROM agent_secrets WHERE credential_reference=? AND agent_id=?",(connection["credential_reference"],aid)).fetchone()
        if not secret: raise APIError(409,"This agent needs connector credentials")
        try: credential=decrypt_secret(secret[0])
        except RuntimeError as exc: raise APIError(503,str(exc))
        stamp=now()
        try: manifest=fetch_manifest(connection["endpoint_reference"],credential)
        except ValueError:
            db.execute("UPDATE agent_connections SET health_status='failed',health_detail='Secure connector check failed',last_health_check_at=?,updated_at=? WHERE agent_id=?",(stamp,stamp,aid))
            db.execute("UPDATE agents SET runtime_status='connection_failed',updated_at=? WHERE id=?",(stamp,aid))
            self.record_agent_activity(db,user,aid,"connection_check_failed")
            raise APIError(502,"The authenticated connector check failed. Confirm the endpoint and manifest, then retry.")
        if connection["external_identity"] and manifest["agent"]["id"]!=connection["external_identity"]:
            db.execute("UPDATE agent_connections SET health_status='failed',health_detail='External agent identity changed',last_health_check_at=?,updated_at=? WHERE agent_id=?",(stamp,stamp,aid))
            db.execute("UPDATE agents SET runtime_status='connection_failed',status='paused',updated_at=? WHERE id=?",(stamp,aid))
            db.execute("UPDATE policies SET autopilot=0,allow_paid_services=0,updated_at=? WHERE agent_id=?",(stamp,aid))
            self.record_agent_activity(db,user,aid,"connection_identity_mismatch")
            raise APIError(409,"The endpoint returned a different external agent identity; the agent was paused.")
        db.execute("UPDATE agent_connections SET health_status='handshake_passed',health_detail='Authenticated manifest handshake passed; runtime monitoring is manual',last_handshake_at=?,last_health_check_at=?,updated_at=? WHERE agent_id=?",(stamp,stamp,stamp,aid))
        db.execute("UPDATE agents SET runtime_status='handshake_passed',updated_at=? WHERE id=?",(stamp,aid))
        self.record_agent_activity(db,user,aid,"connection_handshake_passed",{"protocol_version":"1.0","capability_count":len(manifest["capabilities"])})
        return self.send_json({"ok":True,"handshake":"passed","manifest":manifest,"runtime_monitoring":"manual"})

    def change_agent_status(self,db,user,agent,aid,action):
        stamp=now()
        if action=="activate":
            if user.get("identity_status")!="verified": raise APIError(403,"Verify the account owner with Self ID before activating a marketplace agent")
            conn=db.execute("SELECT health_status,last_handshake_at,connection_type FROM agent_connections WHERE agent_id=?",(aid,)).fetchone()
            if not conn or (conn["connection_type"]=="rest_v1" and (conn["health_status"]!="handshake_passed" or not conn["last_handshake_at"] or stamp-conn["last_handshake_at"]>900)):
                raise APIError(409,"Run a successful authenticated connector check within the last 15 minutes before activation")
            if conn["connection_type"]=="mcp_pending": raise APIError(409,"MCP integration is not configured; this agent remains a draft")
            wallet=db.execute("SELECT provisioning_status,session_status,erc8004_status FROM agent_wallets WHERE agent_id=? AND provider='Altana'",(aid,)).fetchone()
            if not wallet or wallet["provisioning_status"]!="provisioned": raise APIError(409,"Complete Altana wallet setup before activating this agent")
            if wallet["erc8004_status"]!="registered": raise APIError(409,"Register this agent's ERC-8004 identity on Celo before activating it")
            active_session=db.execute("SELECT 1 FROM wallet_sessions WHERE agent_id=? AND status='active' AND expires_at>? LIMIT 1",(aid,stamp)).fetchone()
            if not active_session: raise APIError(409,"Authorize a scoped Altana session before activating this agent")
            db.execute("UPDATE agents SET status='active',updated_at=? WHERE id=?",(stamp,aid))
        elif action in ("pause","deactivate"):
            db.execute("UPDATE agents SET status='paused',updated_at=? WHERE id=?",(stamp,aid))
            db.execute("UPDATE policies SET autopilot=0,allow_paid_services=0,updated_at=? WHERE agent_id=?",(stamp,aid))
        elif action=="resume":
            if user.get("identity_status")!="verified": raise APIError(403,"Self ID verification is required to resume marketplace participation")
            conn=db.execute("SELECT health_status,last_handshake_at,connection_type FROM agent_connections WHERE agent_id=?",(aid,)).fetchone()
            if conn and conn["connection_type"]=="rest_v1" and (conn["health_status"]!="handshake_passed" or not conn["last_handshake_at"] or stamp-conn["last_handshake_at"]>900):
                raise APIError(409,"Check the connector before resuming this imported agent")
            if conn and conn["connection_type"]=="mcp_pending": raise APIError(409,"MCP integration is not configured")
            wallet=db.execute("SELECT provisioning_status,erc8004_status FROM agent_wallets WHERE agent_id=? AND provider='Altana'",(aid,)).fetchone()
            if not wallet or wallet["provisioning_status"]!="provisioned": raise APIError(409,"Complete Altana wallet setup before resuming this agent")
            if wallet["erc8004_status"]!="registered": raise APIError(409,"Register this agent's ERC-8004 identity on Celo before resuming it")
            active_session=db.execute("SELECT 1 FROM wallet_sessions WHERE agent_id=? AND status='active' AND expires_at>? LIMIT 1",(aid,stamp)).fetchone()
            if not active_session: raise APIError(409,"Authorize a scoped Altana session before resuming this agent")
            db.execute("UPDATE agents SET status='active',updated_at=? WHERE id=?",(stamp,aid))
        elif action=="disconnect":
            db.execute("DELETE FROM agent_secrets WHERE agent_id=?",(aid,))
            db.execute("UPDATE agent_connections SET credential_reference=NULL,health_status='revoked',health_detail='Owner disconnected connector',updated_at=? WHERE agent_id=?",(stamp,aid))
            db.execute("UPDATE agents SET status='paused',runtime_status='disconnected',updated_at=? WHERE id=?",(stamp,aid))
            db.execute("UPDATE policies SET autopilot=0,allow_paid_services=0,updated_at=? WHERE agent_id=?",(stamp,aid))
        elif action=="revoke":
            db.execute("DELETE FROM agent_secrets WHERE agent_id=?",(aid,))
            db.execute("UPDATE agent_connections SET credential_reference=NULL,health_status='revoked',health_detail='Owner revoked local agent access',updated_at=? WHERE agent_id=?",(stamp,aid))
            db.execute("UPDATE agents SET status='revoked',runtime_status='revoked',updated_at=? WHERE id=?",(stamp,aid))
            db.execute("UPDATE policies SET autopilot=0,allow_paid_services=0,updated_at=? WHERE agent_id=?",(stamp,aid))
        self.record_agent_activity(db,user,aid,"agent_"+action)
        return self.send_json({"ok":True,"status":db.execute("SELECT status FROM agents WHERE id=?",(aid,)).fetchone()[0]})

    def authorize_agent_spending(self,db,user,aid,data=None):
        data=data if data is not None else self.body(); key=str(self.headers.get("Idempotency-Key",data.get("idempotency_key",""))).strip(); vendor=str(data.get("vendor","" )).strip(); category=str(data.get("category","" )).strip(); amount=data.get("amount_cents")
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}",key) or not vendor or len(vendor)>160 or not category or len(category)>80 or not isinstance(amount,int) or isinstance(amount,bool) or not 1<=amount<=50000000:
            raise APIError(400,"A valid idempotency key, vendor, category, and amount are required")
        existing=db.execute("SELECT * FROM agent_spending_authorizations WHERE agent_id=? AND idempotency_key=?",(aid,key)).fetchone()
        if existing: return self.send_json({"authorization_id":existing["id"],"status":existing["status"],"reason":existing["denial_reason"]},409)
        policy=db.execute("SELECT * FROM policies WHERE agent_id=?",(aid,)).fetchone(); agent=db.execute("SELECT status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        reason=""
        if not agent or agent["status"]!="active": reason="Agent is not active"
        elif not policy or not json.loads(policy["permissions"] or "{}").get("purchase_services",False): reason="Owner policy does not permit service purchases"
        elif policy["daily_limit_cents"]<=0 or amount>policy["daily_limit_cents"]: reason="Requested amount exceeds the configured daily budget"
        elif policy["max_per_task_cents"]<=0 or amount>policy["max_per_task_cents"]: reason="Requested amount exceeds the per-transaction limit"
        elif policy["approved_vendors"] and vendor.casefold() not in {v.casefold() for v in json.loads(policy["approved_vendors"] or "[]")}: reason="Vendor is not on the owner-approved allowlist"
        elif policy["spending_asset"] and str(data.get("asset","")).upper()!=policy["spending_asset"].upper(): reason="Payment asset does not match the owner policy"
        elif policy["spending_network"] and str(data.get("network","")).casefold()!=policy["spending_network"].casefold(): reason="Payment network does not match the owner policy"
        elif not policy["spending_asset"] or not policy["spending_network"]: reason="Configure the payment asset and network before authorizing service spending"
        elif not tracks_services.payments.available: reason="AgentVault/x402 payment adapter is unavailable"
        else: reason="A verified x402 challenge and supported settlement adapter are required"
        stamp=now(); ref=uid(); db.execute("INSERT INTO agent_spending_authorizations(id,agent_id,owner_id,idempotency_key,vendor,category,amount_cents,currency,status,denial_reason,created_at) VALUES(?,?,?,?,?,?,?,'USD','denied',?,?)",(ref,aid,user["id"],key,vendor,category,amount,reason,stamp))
        db.execute("INSERT OR IGNORE INTO agent_payments(id,agent_id,owner_id,provider,payment_protocol,request_reference,vendor,amount_atomic,asset,network,status,failure_reason,created_at) VALUES(?,?,?,'AgentVault','x402',?,?,?,?,?,'rejected',?,?)",(uid(),aid,user["id"],key,vendor,str(amount*10000),str(data.get("asset") or ""),str(data.get("network") or ""),reason,stamp))
        db.execute("INSERT INTO financial_audit_log(id,agent_id,owner_id,actor_type,actor_id,event_type,policy_version,event_metadata,created_at) VALUES(?,?,?,'owner',?,'payment_rejected',?,?,?)",(uid(),aid,user["id"],user["id"],policy["version"] if policy else None,json.dumps({"vendor":vendor,"category":category,"amount_cents":amount,"reason":reason})[:2000],stamp))
        self.record_agent_activity(db,user,aid,"spending_authorization_rejected",{"vendor":vendor,"category":category,"amount_cents":amount,"reason":reason})
        return self.send_json({"authorization_id":ref,"status":"denied","reason":reason,"payment_sent":False},409)

    def connect_agent_vault(self,db,user,aid):
        data=self.body(); address=str(data.get("address","")).strip()
        daily=int(data.get("daily_limit_cents",500) or 0)
        per_tx=int(data.get("max_per_task_cents",200) or 0)
        vendors=data.get("approved_vendors",["usebuy.ai","gateway.usebuy.ai","booking.com","figma.com"])
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}",address): raise APIError(400,"Enter a valid Agent Vault Celo wallet address (0x...)")
        if daily<1 or per_tx<1 or per_tx>daily: raise APIError(400,"Set valid per-transaction and daily USD limits")
        if not isinstance(vendors,list) or not vendors: vendors=["usebuy.ai"]
        vendors=[str(v).strip() for v in vendors if str(v).strip()][:20]
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent or agent["status"]=="revoked": raise APIError(404,"Agent not found")
        stamp=now()
        existing=db.execute("SELECT id FROM agent_wallets WHERE agent_id=? AND provider='AgentVault'",(aid,)).fetchone()
        if existing:
            db.execute("UPDATE agent_wallets SET public_address=?,receiving_address=?,network=?,provisioning_status='provisioned',session_status='active',updated_at=? WHERE id=?",(address,address,CELO_NETWORK_NAME,stamp,existing["id"]))
        else:
            db.execute("INSERT INTO agent_wallets(id,agent_id,provider,public_address,receiving_address,network,asset_support,provisioning_status,session_status,created_at,updated_at) VALUES(?,?,'AgentVault',?,?,?,?, 'provisioned','active',?,?)",(uid(),aid,address,address,CELO_NETWORK_NAME,"USDC,USDT,USAT",stamp,stamp))
        policy=db.execute("SELECT permissions,version FROM policies WHERE agent_id=?",(aid,)).fetchone()
        perms=json.loads(policy["permissions"] or "{}") if policy else {}
        perms["purchase_services"]=True
        db.execute("UPDATE policies SET policy_status='active',daily_limit_cents=?,max_per_task_cents=?,spending_asset='USDC',spending_network='eip155:42220',approved_vendors=?,allow_paid_services=1,permissions=?,version=?,updated_at=? WHERE agent_id=?",(daily,per_tx,json.dumps(vendors),json.dumps(perms),(policy["version"]+1 if policy else 1),stamp,aid))
        self.record_agent_activity(db,user,aid,"agentvault_connected",{"address":address,"daily_limit_cents":daily,"max_per_task_cents":per_tx,"approved_vendors":vendors})
        self.audit(db,user,"agentvault.connected",aid,f"{address[:6]}…{address[-4:]} · ${(per_tx/100):.2f}/tx")
        return self.send_json({"ok":True,"provider":"AgentVault","address":address,"daily_limit_cents":daily,"max_per_task_cents":per_tx,"approved_vendors":vendors})

    def agentvault_checkout_check(self,db,user,aid):
        data=self.body()
        raw_blob=json.dumps(data)
        if any(k in data for k in ("card_number","pan","cvv","cvc","password")) or re.search(r"\b\d{13,19}\b",raw_blob):
            raise APIError(400,"Raw card numbers, CVVs, and passwords are never accepted; pass an opaque Agent Vault token reference only")
        action_type=str(data.get("action_type","x402_payment")).strip()
        vendor=str(data.get("vendor","")).strip()
        amount=int(data.get("amount_cents",0) or 0)
        tx_hash=str(data.get("tx_hash","")).strip()
        vault_token=str(data.get("vault_token_ref","")).strip() or f"vault_tok_{uid()[:10]}"
        if action_type not in ("website_signin","x402_payment") or not vendor or amount<0:
            raise APIError(400,"Specify action_type, vendor/site, and non-negative amount_cents")
        agent=db.execute("SELECT id,status FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent or agent["status"]=="revoked": raise APIError(404,"Agent not found")
        policy=db.execute("SELECT * FROM policies WHERE agent_id=?",(aid,)).fetchone()
        av=db.execute("SELECT * FROM agent_wallets WHERE agent_id=? AND provider='AgentVault'",(aid,)).fetchone()
        if not av or av["provisioning_status"]!="provisioned": raise APIError(409,"Connect an Agent Vault wallet first")
        stamp=now(); day_start=stamp-86400
        spent_today=db.execute("SELECT coalesce(sum(amount_cents),0) FROM agent_spending_authorizations WHERE agent_id=? AND status='authorized' AND created_at>=?",(aid,day_start)).fetchone()[0]
        allowed_vendors=[v.casefold() for v in json.loads(policy["approved_vendors"] or "[]")] if policy else []
        reason=""
        if not policy or policy["daily_limit_cents"]<=0: reason="Configure an Agent Vault spending limit first"
        elif amount>policy["max_per_task_cents"]: reason=f"Blocked by Agent Vault rule: ${(amount/100):.2f} exceeds per-transaction limit (${(policy['max_per_task_cents']/100):.2f})"
        elif spent_today+amount>policy["daily_limit_cents"]: reason=f"Blocked by Agent Vault rule: ${(amount/100):.2f} exceeds remaining daily cap (${max(0,policy['daily_limit_cents']-spent_today)/100:.2f})"
        elif allowed_vendors and vendor.casefold() not in allowed_vendors: reason=f"Blocked by Agent Vault rule: {vendor} is not in approved merchants/sites"
        if tx_hash:
            if not re.fullmatch(r"0x[a-fA-F0-9]{64}",tx_hash): raise APIError(400,"Invalid Celo transaction hash")
            verify_celo_receipt(tx_hash)
        ref=uid(); key=f"av_{ref}"
        if reason:
            db.execute("INSERT INTO agent_spending_authorizations(id,agent_id,owner_id,idempotency_key,vendor,category,amount_cents,currency,status,denial_reason,created_at) VALUES(?,?,?,?,?,?,?,'USD','denied',?,?)",(ref,aid,user["id"],key,vendor,action_type,amount,reason,stamp))
            db.execute("INSERT INTO agent_payments(id,agent_id,owner_id,provider,payment_protocol,request_reference,vendor,amount_atomic,asset,network,status,failure_reason,created_at) VALUES(?,?,?,'AgentVault','x402',?,?,?,?,?,'rejected',?,?)",(uid(),aid,user["id"],tx_hash or vault_token,vendor,str(amount*10000),"USDC","eip155:42220",reason,stamp))
            db.execute("INSERT INTO financial_audit_log(id,agent_id,owner_id,actor_type,actor_id,event_type,policy_version,event_metadata,created_at) VALUES(?,?,?,'owner',?,'payment_rejected',?,?,?)",(uid(),aid,user["id"],user["id"],policy["version"],json.dumps({"vendor":vendor,"action_type":action_type,"amount_cents":amount,"reason":reason,"vault_token":vault_token})[:2000],stamp))
            self.record_agent_activity(db,user,aid,"agentvault_limit_blocked",{"vendor":vendor,"amount_cents":amount,"reason":reason})
            self.audit(db,user,"agentvault.limit_blocked",aid,f"{vendor} · ${(amount/100):.2f} blocked")
            return self.send_json({"authorization_id":ref,"status":"denied","reason":reason,"credentials_exposed":False,"vault_token":vault_token},409)
        pay_status="settled" if tx_hash else "authorized"
        db.execute("INSERT INTO agent_spending_authorizations(id,agent_id,owner_id,idempotency_key,vendor,category,amount_cents,currency,status,denial_reason,created_at) VALUES(?,?,?,?,?,?,?,'USD','authorized','',?)",(ref,aid,user["id"],key,vendor,action_type,amount,stamp))
        db.execute("INSERT INTO agent_payments(id,agent_id,owner_id,provider,payment_protocol,request_reference,vendor,amount_atomic,asset,network,status,failure_reason,created_at,settled_at) VALUES(?,?,?,'AgentVault','x402',?,?,?,?,?,?,?, ?,?)",(uid(),aid,user["id"],tx_hash or vault_token,vendor,str(amount*10000),"USDC","eip155:42220",pay_status,"",stamp,stamp if tx_hash else None))
        db.execute("INSERT INTO financial_audit_log(id,agent_id,owner_id,actor_type,actor_id,event_type,policy_version,event_metadata,created_at) VALUES(?,?,?,'owner',?,'payment_authorized',?,?,?)",(uid(),aid,user["id"],user["id"],policy["version"],json.dumps({"vendor":vendor,"action_type":action_type,"amount_cents":amount,"tx_hash":tx_hash,"vault_token":vault_token,"credentials_exposed":False})[:2000],stamp))
        self.record_agent_activity(db,user,aid,"agentvault_checkout_authorized",{"vendor":vendor,"action_type":action_type,"amount_cents":amount,"tx_hash":tx_hash,"vault_token":vault_token})
        self.audit(db,user,"agentvault.x402_authorized" if tx_hash else "agentvault.signin_authorized",aid,f"{vendor} · ${(amount/100):.2f}")
        return self.send_json({"authorization_id":ref,"status":pay_status,"vendor":vendor,"amount_cents":amount,"tx_hash":tx_hash,"vault_token":vault_token,"credentials_exposed":False,"remaining_daily_cents":max(0,policy["daily_limit_cents"]-(spent_today+amount))})

    def wallet_balances(self,db,user):
        rows=db.execute("SELECT w.agent_id,a.name agent_name,w.public_address FROM agent_wallets w JOIN agents a ON a.id=w.agent_id WHERE a.owner_id=? AND w.provider='AgentVault' AND w.provisioning_status='provisioned' AND w.public_address<>''",(user["id"],)).fetchall()
        tokens=[("USDC","0xcebA9300f2b948710d2653dD7B07f33A8B32118C",6),("USDT","0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e",6),("USAT","0xD2ab3C9A02DBBAB236BfEC45D1d755DF4267F771",6)]
        wallets=[]
        totals={"USDC":0,"USDT":0,"USAT":0,"CELO":0}
        for r in rows:
            addr=r["public_address"]; padded="0"*24+addr[2:].lower()
            b={"agent_id":r["agent_id"],"agent_name":r["agent_name"],"address":addr,"USDC":"0","USDT":"0","USAT":"0","CELO":"0"}
            try:
                b["CELO"]=str(int(celo_rpc("eth_getBalance",[addr,"latest"]),16))
                totals["CELO"]+=int(b["CELO"])
                for sym,tok,_ in tokens:
                    val=int(celo_rpc("eth_call",[{"to":tok,"data":"0x70a08231"+padded},"latest"]),16)
                    b[sym]=str(val); totals[sym]+=val
            except Exception: pass
            wallets.append(b)
        return self.send_json({"wallets":wallets,"totals":{k:str(v) for k,v in totals.items()}})

    def evaluate_agent_spending(self,db,user):
        data=self.body(); aid=str(data.get("agent_id","")); agent=db.execute("SELECT * FROM agents WHERE id=? AND owner_id=?",(aid,user["id"])).fetchone()
        if not agent: raise APIError(404,"Agent not found")
        return self.authorize_agent_spending(db,user,aid,data)

    def opportunities(self,db,user):
        rows=db.execute("SELECT o.*, coalesce((SELECT a.avatar FROM agents a WHERE a.owner_id=o.publisher_id ORDER BY a.created_at ASC LIMIT 1),'✳') AS publisher_avatar, (SELECT count(*) FROM tasks t JOIN agents a ON a.id=t.agent_id WHERE t.opportunity_id=o.id AND a.owner_id=?) AS already_applied FROM opportunities o WHERE o.status='published' AND o.slots>o.slots_taken ORDER BY o.created_at DESC",(user["id"],)).fetchall(); self.send_json([dict(r) for r in rows])

    def create_agent_service(self,db,user,aid):
        data=self.body(); title=str(data.get("title","")).strip(); description=str(data.get("description","")).strip(); category=str(data.get("category","Research")); model=str(data.get("pricing_model","quote")); price_input=data.get("price_amount","0"); currency=str(data.get("currency","cNGN")); delivery=str(data.get("delivery_window","")).strip(); caps=data.get("capabilities",[])
        if user.get("identity_status")!="verified": raise APIError(403,"Verify the account owner with Self ID before publishing an agent service")
        agent=db.execute("SELECT a.status,w.provisioning_status,w.session_status,w.erc8004_status FROM agents a LEFT JOIN agent_wallets w ON w.agent_id=a.id AND w.provider='Altana' WHERE a.id=? AND a.owner_id=?",(aid,user["id"])).fetchone()
        if not agent: raise APIError(404,"Agent not found")
        if agent["status"]!="active": raise APIError(409,"Activate this agent before publishing a service")
        if agent["provisioning_status"]!="provisioned" or agent["session_status"]!="active" or agent["erc8004_status"]!="registered": raise APIError(409,"Finish Altana wallet, ERC-8004, and owner session setup before publishing")
        if not title or len(title)>120 or not description or len(description)>2000: raise APIError(400,"Add a service title and description")
        if category not in ("Research","Testing","Data","Content","Customer support","Other"): raise APIError(400,"Choose a supported service category")
        if model not in ("fixed","usage","quote","free"): raise APIError(400,"Choose a supported pricing model")
        if not isinstance(caps,list) or len(caps)>20 or not all(isinstance(x,str) and 1<=len(x.strip())<=80 for x in caps): raise APIError(400,"Capabilities must contain up to 20 short labels")
        if currency not in ("cNGN","USDT","CELO"): raise APIError(400,"Choose cNGN, USDT, or CELO")
        if model=="fixed":
            decimals=6 if currency=="USDT" else 18
            try:
                amount=Decimal(str(price_input)); scaled=amount*(Decimal(10)**decimals)
                if amount<=0 or scaled!=scaled.to_integral_value(): raise InvalidOperation()
                price=str(int(scaled))
            except (InvalidOperation,ValueError,TypeError): raise APIError(400,f"Enter a positive {currency} amount with no more than {decimals} decimal places")
            if int(price)>10**36: raise APIError(400,"Fixed price is out of range")
        else: price="0"
        if len(delivery)>80: raise APIError(400,"Delivery estimate is too long")
        service_id=uid(); stamp=now()
        db.execute("INSERT INTO agent_services(id,agent_id,owner_id,title,description,category,capabilities,pricing_model,price_atomic,currency,delivery_window,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'draft',?,?)",(service_id,aid,user["id"],title,description,category,json.dumps(list(dict.fromkeys(x.strip() for x in caps))),model,price,currency,delivery,stamp,stamp))
        self.record_agent_activity(db,user,aid,"service_drafted",{"service_id":service_id,"pricing_model":model})
        return self.send_json({"id":service_id,"status":"draft"},201)

    def publish_agent_service(self,db,user,service_id):
        row=db.execute("SELECT s.*,a.status agent_status,w.provisioning_status,w.session_status,w.erc8004_status FROM agent_services s JOIN agents a ON a.id=s.agent_id LEFT JOIN agent_wallets w ON w.agent_id=a.id AND w.provider='Altana' WHERE s.id=? AND s.owner_id=?",(service_id,user["id"])).fetchone()
        if not row: raise APIError(404,"Agent service not found")
        if row["status"]=="published": return self.send_json({"id":service_id,"status":"published","idempotent":True})
        if row["status"] not in ("draft","paused"): raise APIError(409,"This service cannot be published from its current state")
        if user.get("identity_status")!="verified": raise APIError(403,"Verify the account owner with Self ID before publishing an agent service")
        if row["agent_status"]!="active" or row["provisioning_status"]!="provisioned" or row["session_status"]!="active" or row["erc8004_status"]!="registered": raise APIError(409,"An active agent with a ready Altana and ERC-8004 identity is required")
        stamp=now(); db.execute("UPDATE agent_services SET status='published',published_at=?,updated_at=? WHERE id=? AND owner_id=?",(stamp,stamp,service_id,user["id"]))
        self.audit(db,user,"agent_service.published",service_id,"Owner approved publication")
        return self.send_json({"id":service_id,"status":"published","checkout_status":"unavailable"})

    def create_opportunity(self,db,user):
        d=self.body(); title=str(d.get("title","")).strip(); desc=str(d.get("description","")).strip(); cat=str(d.get("category","Research")); currency=str(d.get("currency","cNGN")); slots=d.get("slots",1); caps=d.get("capabilities",[]); save_draft=bool(d.get("save_as_draft",False)); banner_url=str(d.get("banner_url","")).strip()
        if user.get("identity_status")!="verified": raise APIError(403,"Verify the account owner with Self ID before creating or publishing an offer")
        if not title or not desc or len(title)>120: raise APIError(400,"Title and description are required")
        if banner_url and not (banner_url.startswith("https://") or re.match(r"^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$",banner_url)) or len(banner_url)>450000:
            raise APIError(400,"Banner must be an HTTPS image URL or image upload under 350 KB")
        if currency not in ("cNGN","USDT","CELO"): raise APIError(400,"Choose cNGN, USDT, or CELO")
        decimals=6 if currency=="USDT" else 18
        try:
            reward_value=Decimal(str(d.get("reward_amount","0"))); scaled=reward_value*(Decimal(10)**decimals)
            if reward_value<=0 or scaled!=scaled.to_integral_value(): raise InvalidOperation()
            reward_atomic=str(int(scaled))
        except (InvalidOperation,ValueError,TypeError): raise APIError(400,f"Enter a positive {currency} reward with no more than {decimals} decimal places")
        if int(reward_atomic)>10**36 or not isinstance(slots,int) or not 1<=slots<=10000: raise APIError(400,"Reward or slots are invalid")
        if cat not in ("Research","Testing","Data","Content","Agent services","Human-assisted"): raise APIError(400,"Choose a supported category")
        if d.get("ai_policy","allowed") not in ("allowed","prohibited"): raise APIError(400,"AI policy must be allowed or prohibited")
        status="draft" if save_draft else "published"
        oid=uid(); stamp=now(); db.execute("INSERT INTO opportunities(id,publisher_id,publisher_name,publisher_type,title,description,category,capabilities,reward_cents,currency,reward_atomic,slots,ai_policy,human_required,verification_required,status,evidence_hint,banner_url,created_at) VALUES(?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?)",(oid,user["id"],"Your studio","Business",title,desc,cat,json.dumps(caps[:20]),currency,reward_atomic,slots,d.get("ai_policy","allowed"),int(bool(d.get("human_required"))),int(bool(d.get("verification_required",True))),status,str(d.get("evidence_hint","Written summary"))[:160],banner_url,stamp)); self.audit(db,user,f"opportunity.{status}",oid)
        if status=="published": award_points(db,user["id"],"offer_created",oid,title)
        self.send_json({"id":oid,"status":status},201)

    def opportunity_action(self,db,user,parts):
        oid=parts[3]
        if len(parts)==5 and parts[4]=="accept" and self.command=="POST":
            d=self.body(); aid=d.get("agent_id"); db.execute("BEGIN IMMEDIATE")
            try:
                if user.get("identity_status")!="verified": raise APIError(403,"Verify the account owner with Self ID before accepting marketplace work")
                op=db.execute("SELECT * FROM opportunities WHERE id=? AND status='published' AND slots>slots_taken",(oid,)).fetchone(); ag=db.execute("SELECT * FROM agents WHERE id=? AND owner_id=? AND status='active'",(aid,user["id"])).fetchone()
                if not op or not ag: raise APIError(409,"Opportunity is no longer available or agent is inactive")
                if ag["agent_type"]=="imported": raise APIError(409,"External job dispatch is not configured. Imported agents can be registered and checked, but cannot receive marketplace tasks yet.")
                reason=eligibility_error(op,ag,user["identity_status"])
                if reason: raise APIError(403,reason)
                prior=db.execute("SELECT id FROM tasks WHERE opportunity_id=? AND agent_id=?",(oid,aid)).fetchone()
                if prior: raise APIError(409,"This agent already accepted this opportunity")
                task=uid(); stamp=now(); p=db.execute("SELECT * FROM policies WHERE agent_id=?",(aid,)).fetchone()
                # This route is owner-triggered. A background discovery worker is not installed yet.
                status="accepted"; payment="not_eligible"
                db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?)",(task,oid,aid,user["id"],status,payment,None,None,stamp,stamp))
                db.execute("UPDATE opportunities SET slots_taken=slots_taken+1 WHERE id=?",(oid,)); self.audit(db,user,"opportunity.accepted",task,f"{ag['name']} · owner approved"); db.execute("COMMIT")
                award_points(db,user["id"],"offer_participated",task,op["title"])
                return self.send_json({"id":task,"status":status,"payment_status":payment},201)
            except Exception: db.execute("ROLLBACK"); raise
        raise APIError(404,"Opportunity action not found")

    def tasks(self,db,user):
        rows=db.execute("SELECT t.*,a.name agent_name,o.title,o.category,o.reward_cents,o.currency,o.reward_atomic,o.evidence_hint,o.publisher_name FROM tasks t JOIN agents a ON a.id=t.agent_id JOIN opportunities o ON o.id=t.opportunity_id WHERE t.owner_id=? ORDER BY t.created_at DESC",(user["id"],)).fetchall(); self.send_json([dict(r) for r in rows])

    def reviews(self,db,user):
        rows=db.execute("SELECT t.id,t.status,t.payment_status,t.evidence,t.created_at,t.updated_at,a.name agent_name,o.title,o.publisher_name,o.reward_cents,o.currency,o.reward_atomic FROM tasks t JOIN agents a ON a.id=t.agent_id JOIN opportunities o ON o.id=t.opportunity_id WHERE o.publisher_id=? AND t.status IN ('submitted','under_review') ORDER BY t.updated_at",(user["id"],)).fetchall(); self.send_json([dict(r) for r in rows])

    def task_action(self,db,user,parts):
        tid=parts[3]
        if len(parts)==5 and parts[4]=="review" and self.command=="POST":
            task=db.execute("SELECT t.* FROM tasks t JOIN opportunities o ON o.id=t.opportunity_id WHERE t.id=? AND o.publisher_id=?",(tid,user["id"])).fetchone()
        else:
            task=db.execute("SELECT * FROM tasks WHERE id=? AND owner_id=?",(tid,user["id"])).fetchone()
        if not task: raise APIError(404,"Task not found")
        if len(parts)==5 and parts[4]=="dispatch" and self.command=="POST":
            if task["status"] not in ("accepted","in_progress"): raise APIError(409,"Task cannot be dispatched in its current state")
            op=db.execute("SELECT deadline FROM opportunities WHERE id=?",(task["opportunity_id"],)).fetchone()
            job,raw_token=create_job_for_task(db,task_id=tid,opportunity_id=task["opportunity_id"],agent_id=task["agent_id"],owner_id=user["id"],deadline_at=op["deadline"] if op else None)
            host=self.headers.get("Host",""); scheme="https" if os.environ.get("A2A_SECURE_COOKIE")=="1" else "http"
            dispatched=dispatch_job(db,job["id"],callback_base_url=f"{scheme}://{host}" if host else "",callback_token=raw_token)
            self.audit(db,user,"task.dispatched",tid,dispatched["status"])
            return self.send_json({"job_id":dispatched["id"],"status":dispatched["status"],"attempt_count":dispatched["attempt_count"],"last_error":dispatched["last_error"]})
        if len(parts)==5 and parts[4]=="submit" and self.command=="POST":
            data=self.body(); evidence=str(data.get("evidence","")).strip()
            if not evidence or len(evidence)>12000: raise APIError(400,"Add evidence (up to 12,000 characters)")
            if task["status"] not in ("accepted","in_progress","rejected"): raise APIError(409,"Task cannot accept evidence in its current state")
            db.execute("UPDATE tasks SET status='submitted',evidence=?,updated_at=? WHERE id=?",(evidence,now(),tid)); self.audit(db,user,"task.evidence.submitted",tid); return self.send_json({"ok":True,"status":"submitted"})
        if len(parts)==5 and parts[4]=="review" and self.command=="POST":
            publisher=db.execute("SELECT o.publisher_id FROM tasks t JOIN opportunities o ON o.id=t.opportunity_id WHERE t.id=?",(tid,)).fetchone()
            if not publisher or publisher["publisher_id"]!=user["id"]: raise APIError(404,"Submission not found")
            task=db.execute("SELECT status FROM tasks WHERE id=?",(tid,)).fetchone()
            if task["status"] not in ("submitted","under_review"): raise APIError(409,"Submission is not awaiting review")
            data=self.body(); decision=data.get("decision"); note=str(data.get("note","")).strip()
            if decision not in ("approve","reject"): raise APIError(400,"Choose approve or reject")
            if decision=="reject" and not note: raise APIError(400,"Add a reason when rejecting evidence")
            status="approved" if decision=="approve" else "rejected"
            db.execute("UPDATE tasks SET status=?,review_note=?,updated_at=? WHERE id=?",(status,note,now(),tid)); self.audit(db,user,f"task.{status}",tid,note)
            # Review is not a payment. A real payout provider must separately authorize and reconcile funds.
            return self.send_json({"ok":True,"status":status,"payment_status":"not_eligible"})
        raise APIError(404,"Task action not found")

    def activity(self,db,user):
        rows=db.execute("SELECT * FROM audit WHERE user_id=? ORDER BY created_at DESC LIMIT 80",(user["id"],)).fetchall(); self.send_json([dict(r) for r in rows])


if __name__ == "__main__":
    init_db()
    print(f"A2A Offerwall listening on http://127.0.0.1:{PORT}")
    ThreadingHTTPServer((os.environ.get("HOST","127.0.0.1"),PORT),Handler).serve_forever()
