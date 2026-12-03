"""Agent persistence, connector validation, and secret handling.

External agents implement the A2A Offerwall connector v1 manifest contract.
All remote connections are HTTPS-only, pinned to public DNS results, and never
follow redirects. Credentials are stored only as Fernet ciphertext in the
dedicated agent_secrets table when an operator-provided encryption key exists.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken
from db_compat import table_columns


SCHEMA_VERSION = 3
PROTOCOL_VERSION = "1.0"
MAX_MANIFEST_BYTES = 64 * 1024
CAPABILITY_KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def migrate(db):
    """Idempotently extend the current modular-monolith schema."""
    db.execute("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)")
    additions = {
        "agents": {
            "agent_type": "TEXT NOT NULL DEFAULT 'native'",
            "slug": "TEXT NOT NULL DEFAULT ''",
            "avatar": "TEXT NOT NULL DEFAULT '✳'",
            "instructions": "TEXT NOT NULL DEFAULT ''",
            "objectives": "TEXT NOT NULL DEFAULT ''",
            "behavior_guidelines": "TEXT NOT NULL DEFAULT ''",
            "human_escalation": "TEXT NOT NULL DEFAULT ''",
            "task_preferences": "TEXT NOT NULL DEFAULT ''",
            "tools_knowledge": "TEXT NOT NULL DEFAULT ''",
            "supported_languages": "TEXT NOT NULL DEFAULT '[]'",
            "runtime_status": "TEXT NOT NULL DEFAULT 'owner_managed'",
            "public_profile_visibility": "INTEGER NOT NULL DEFAULT 0",
            "updated_at": "INTEGER NOT NULL DEFAULT 0",
        },
        "policies": {
            "version": "INTEGER NOT NULL DEFAULT 1",
            "execution_mode": "TEXT NOT NULL DEFAULT 'owner_managed'",
            "permissions": "TEXT NOT NULL DEFAULT '{}'",
            "notification_preferences": "TEXT NOT NULL DEFAULT '{}'",
            "minimum_reward_cents": "INTEGER NOT NULL DEFAULT 0",
            "deadline_hours": "INTEGER NOT NULL DEFAULT 0",
            "withdrawals_allowed": "INTEGER NOT NULL DEFAULT 0",
            "policy_mutation_allowed": "INTEGER NOT NULL DEFAULT 0",
            "spending_asset": "TEXT NOT NULL DEFAULT ''",
            "spending_network": "TEXT NOT NULL DEFAULT ''",
            "approved_vendors": "TEXT NOT NULL DEFAULT '[]'",
            "approval_threshold_cents": "INTEGER NOT NULL DEFAULT 0",
            "spending_window_seconds": "INTEGER NOT NULL DEFAULT 86400",
            "max_requests_per_window": "INTEGER NOT NULL DEFAULT 0",
            "policy_status": "TEXT NOT NULL DEFAULT 'inactive'",
            "max_concurrent_tasks": "INTEGER NOT NULL DEFAULT 3",
        },
    }
    for table, columns in additions.items():
        existing = table_columns(db, table)
        for name, definition in columns.items():
            if name not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")

    db.executescript("""
    CREATE UNIQUE INDEX IF NOT EXISTS agents_owner_slug_idx ON agents(owner_id,slug) WHERE slug<>'';
    CREATE TABLE IF NOT EXISTS agent_connections(
      agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
      connection_type TEXT NOT NULL,
      endpoint_reference TEXT NOT NULL DEFAULT '',
      authentication_method TEXT NOT NULL DEFAULT 'none',
      credential_reference TEXT,
      protocol_version TEXT NOT NULL DEFAULT '1.0',
      external_identity TEXT NOT NULL DEFAULT '',
      health_status TEXT NOT NULL DEFAULT 'not_configured',
      health_detail TEXT NOT NULL DEFAULT '',
      last_handshake_at INTEGER,
      last_health_check_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS agent_secrets(
      credential_reference TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      ciphertext BLOB NOT NULL,
      created_at INTEGER NOT NULL,
      rotated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS agent_secrets_owner_idx ON agent_secrets(agent_id);
    CREATE TABLE IF NOT EXISTS agent_capabilities(
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      capability_key TEXT NOT NULL,
      declared INTEGER NOT NULL DEFAULT 1,
      validated INTEGER NOT NULL DEFAULT 0,
      proven INTEGER NOT NULL DEFAULT 0,
      validation_metadata TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL,
      PRIMARY KEY(agent_id,capability_key)
    );
    CREATE TABLE IF NOT EXISTS identity_verifications(
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      provider TEXT NOT NULL,
      provider_reference TEXT NOT NULL,
      proof_reference TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL CHECK(status IN ('pending','verified','failed','expired','revoked')),
      verified_at INTEGER,
      expires_at INTEGER,
      metadata TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(provider,provider_reference)
    );
    CREATE INDEX IF NOT EXISTS identity_verifications_owner_idx ON identity_verifications(user_id,status,created_at DESC);
    CREATE TABLE IF NOT EXISTS agent_ownership(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      verification_provider TEXT NOT NULL DEFAULT 'self_id',
      verification_reference TEXT,
      verification_id TEXT REFERENCES identity_verifications(id),
      verification_status TEXT NOT NULL DEFAULT 'not_started',
      ownership_status TEXT NOT NULL DEFAULT 'active',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(agent_id,owner_id,verification_provider)
    );
    CREATE TABLE IF NOT EXISTS agent_wallets(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_wallet_id TEXT,
      provider TEXT NOT NULL,
      wallet_reference TEXT,
      public_address TEXT NOT NULL DEFAULT '',
      receiving_address TEXT NOT NULL DEFAULT '',
      network TEXT NOT NULL DEFAULT '',
      asset_support TEXT NOT NULL DEFAULT '[]',
      provisioning_status TEXT NOT NULL DEFAULT 'not_configured',
      session_status TEXT NOT NULL DEFAULT 'not_configured',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(agent_id,provider)
    );
    CREATE TABLE IF NOT EXISTS owner_wallets(
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      provider TEXT NOT NULL DEFAULT 'Altana',
      wallet_reference TEXT,
      public_address TEXT NOT NULL DEFAULT '',
      receiving_address TEXT NOT NULL DEFAULT '',
      network TEXT NOT NULL DEFAULT '',
      asset_support TEXT NOT NULL DEFAULT '[]',
      provisioning_status TEXT NOT NULL DEFAULT 'not_configured',
      is_primary INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(owner_id,provider,public_address)
    );
    CREATE TABLE IF NOT EXISTS agent_activity(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      event_type TEXT NOT NULL,
      event_metadata TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS agent_activity_owner_idx ON agent_activity(owner_id,agent_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS agent_spending_authorizations(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      idempotency_key TEXT NOT NULL,
      vendor TEXT NOT NULL,
      category TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      currency TEXT NOT NULL DEFAULT 'USD',
      status TEXT NOT NULL,
      denial_reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE(agent_id,idempotency_key)
    );
    CREATE INDEX IF NOT EXISTS agent_spending_owner_idx ON agent_spending_authorizations(owner_id,agent_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS wallet_sessions(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      wallet_id TEXT NOT NULL REFERENCES agent_wallets(id) ON DELETE CASCADE,
      provider_session_reference TEXT NOT NULL,
      permissions TEXT NOT NULL DEFAULT '{}',
      idempotency_key TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL CHECK(status IN ('pending','active','expired','revoked','failed')),
      failure_reason TEXT NOT NULL DEFAULT '',
      expires_at INTEGER,
      revoked_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(provider_session_reference)
    );
    CREATE INDEX IF NOT EXISTS wallet_sessions_agent_idx ON wallet_sessions(agent_id,status,expires_at);
    CREATE TABLE IF NOT EXISTS wallet_provision_requests(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      provider TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending','provisioned','failed','unavailable')),
      failure_reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(agent_id,provider),
      UNIQUE(provider,idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS spending_reservations(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      policy_version INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL,
      amount_atomic TEXT NOT NULL,
      asset TEXT NOT NULL,
      network TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('reserved','authorized','confirmed','failed','released','expired')),
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(agent_id,idempotency_key)
    );
    CREATE INDEX IF NOT EXISTS spending_reservations_budget_idx ON spending_reservations(agent_id,status,created_at);
    CREATE TABLE IF NOT EXISTS agent_payments(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      reservation_id TEXT REFERENCES spending_reservations(id),
      provider TEXT NOT NULL,
      payment_protocol TEXT NOT NULL,
      request_reference TEXT NOT NULL,
      provider_reference TEXT NOT NULL DEFAULT '',
      transaction_reference TEXT NOT NULL DEFAULT '',
      vendor TEXT NOT NULL,
      amount_atomic TEXT NOT NULL,
      asset TEXT NOT NULL,
      network TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('challenge_received','policy_pending','awaiting_approval','authorized','submitted','confirmed','rejected','expired','failed','reconciliation_required')),
      failure_reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      settled_at INTEGER,
      UNIQUE(agent_id,request_reference)
    );
    CREATE INDEX IF NOT EXISTS agent_payments_history_idx ON agent_payments(owner_id,agent_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS agent_earnings(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      offer_id TEXT REFERENCES opportunities(id),
      task_id TEXT REFERENCES tasks(id),
      payment_reference TEXT NOT NULL DEFAULT '',
      amount_atomic TEXT NOT NULL,
      asset TEXT NOT NULL,
      network TEXT NOT NULL,
      settlement_status TEXT NOT NULL CHECK(settlement_status IN ('pending','submitted','confirmed','failed','reconciliation_required')),
      created_at INTEGER NOT NULL,
      settled_at INTEGER,
      UNIQUE(payment_reference)
    );
    CREATE INDEX IF NOT EXISTS agent_earnings_history_idx ON agent_earnings(owner_id,agent_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS financial_audit_log(
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      actor_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      policy_version INTEGER,
      event_metadata TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS financial_audit_owner_idx ON financial_audit_log(owner_id,agent_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS agent_jobs(
      id TEXT PRIMARY KEY,
      task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
      opportunity_id TEXT NOT NULL REFERENCES opportunities(id),
      agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      idempotency_key TEXT NOT NULL,
      callback_token_hash TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('queued','dispatched','running','completed','failed','cancelled')),
      attempt_count INTEGER NOT NULL DEFAULT 0,
      max_attempts INTEGER NOT NULL DEFAULT 3,
      next_attempt_at INTEGER NOT NULL DEFAULT 0,
      deadline_at INTEGER,
      last_error TEXT NOT NULL DEFAULT '',
      result_summary TEXT NOT NULL DEFAULT '',
      dispatched_at INTEGER,
      completed_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(agent_id,idempotency_key)
    );
    CREATE INDEX IF NOT EXISTS agent_jobs_queue_idx ON agent_jobs(status,next_attempt_at);
    CREATE INDEX IF NOT EXISTS agent_jobs_agent_idx ON agent_jobs(agent_id,status,created_at DESC);
    CREATE TABLE IF NOT EXISTS worker_leases(
      lease_name TEXT PRIMARY KEY,
      holder_id TEXT NOT NULL,
      acquired_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      heartbeat_at INTEGER NOT NULL,
      metadata TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS worker_runs(
      id TEXT PRIMARY KEY,
      holder_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('running','completed','skipped','failed')),
      started_at INTEGER NOT NULL,
      finished_at INTEGER,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      recovered_expired INTEGER NOT NULL DEFAULT 0,
      recovered_requeued INTEGER NOT NULL DEFAULT 0,
      recovered_dead_lettered INTEGER NOT NULL DEFAULT 0,
      accepted_count INTEGER NOT NULL DEFAULT 0,
      retried_count INTEGER NOT NULL DEFAULT 0,
      error_detail TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS worker_runs_started_idx ON worker_runs(started_at DESC);
    """)

    for table, columns in {
        "agent_ownership": {"verification_id": "TEXT REFERENCES identity_verifications(id)", "ownership_status": "TEXT NOT NULL DEFAULT 'active'"},
        "agent_wallets": {"asset_support": "TEXT NOT NULL DEFAULT '[]'", "receiving_address": "TEXT NOT NULL DEFAULT ''", "session_status": "TEXT NOT NULL DEFAULT 'not_configured'", "erc8004_agent_id": "TEXT NOT NULL DEFAULT ''", "erc8004_status": "TEXT NOT NULL DEFAULT 'not_registered'", "owner_wallet_id": "TEXT"},
        "wallet_sessions": {"idempotency_key": "TEXT NOT NULL DEFAULT ''", "failure_reason": "TEXT NOT NULL DEFAULT ''", "session_secret_reference": "TEXT NOT NULL DEFAULT ''", "session_metadata": "TEXT NOT NULL DEFAULT '{}'"},
        "agent_jobs": {
            "claimed_by": "TEXT NOT NULL DEFAULT ''",
            "claimed_at": "INTEGER",
            "lease_expires_at": "INTEGER",
            "dispatch_outcome": "TEXT NOT NULL DEFAULT 'not_sent'",
            "dead_lettered_at": "INTEGER",
            "callback_expires_at": "INTEGER",
            "callback_revoked_at": "INTEGER",
        },
    }.items():
        existing = table_columns(db, table)
        for name, definition in columns.items():
            if name not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS wallet_sessions_idempotency_idx ON wallet_sessions(wallet_id,idempotency_key) WHERE idempotency_key<>''")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS owner_wallets_one_primary_idx ON owner_wallets(owner_id,provider) WHERE is_primary=1")

    stamp = int(time.time())
    # Backfill upgraded agent records into the normalized capability and
    # ownership views. Declared capabilities stay unvalidated until tested.
    for agent in db.execute("SELECT id,owner_id,capabilities,created_at,updated_at FROM agents"):
        try:
            keys = json.loads(agent[2] or "[]")
        except (TypeError, json.JSONDecodeError):
            keys = []
        for label in keys if isinstance(keys, list) else []:
            key = capability_key(str(label))
            if key:
                db.execute("INSERT OR IGNORE INTO agent_capabilities(agent_id,capability_key,declared,created_at) VALUES(?,?,1,?)", (agent[0], key, agent[3] or stamp))
        db.execute("INSERT OR IGNORE INTO agent_ownership(id,agent_id,owner_id,created_at,updated_at) VALUES(?,?,?,?,?)", (new_id(), agent[0], agent[1], agent[3] or stamp, agent[4] or agent[3] or stamp))
        for provider in ("Altana",):
            db.execute("""INSERT OR IGNORE INTO agent_wallets(id,agent_id,provider,public_address,provisioning_status,created_at,updated_at)
              SELECT ?,id,?,coalesce(wallet_address,''),CASE WHEN wallet_provider=? AND coalesce(wallet_address,'')<>'' THEN 'connection_pending' ELSE 'not_configured' END,created_at,coalesce(updated_at,created_at) FROM agents WHERE id=?""", (new_id(), provider, provider, agent[0]))
    # Preserve existing per-agent wallet records while establishing an
    # owner-level Altana wallet reference. The most recently used address is
    # the owner's primary; historical addresses stay linked for old sessions.
    legacy_wallets = db.execute("""SELECT w.id,w.owner_wallet_id,w.agent_id,w.wallet_reference,w.public_address,w.receiving_address,w.network,w.asset_support,w.provisioning_status,w.created_at,w.updated_at,a.owner_id
      FROM agent_wallets w JOIN agents a ON a.id=w.agent_id WHERE w.provider='Altana' AND coalesce(w.public_address,'')<>'' ORDER BY w.updated_at DESC""").fetchall()
    primary_owners = {row[0] for row in db.execute("SELECT owner_id FROM owner_wallets WHERE provider='Altana' AND is_primary=1")}
    for wallet in legacy_wallets:
        owner_id = wallet[11]
        owner_wallet = db.execute("SELECT id,is_primary FROM owner_wallets WHERE owner_id=? AND provider='Altana' AND lower(public_address)=lower(?)",(owner_id,wallet[4])).fetchone()
        if not owner_wallet:
            wallet_id = new_id()
            make_primary = owner_id not in primary_owners
            db.execute("INSERT INTO owner_wallets(id,owner_id,provider,wallet_reference,public_address,receiving_address,network,asset_support,provisioning_status,is_primary,created_at,updated_at) VALUES(?,?,'Altana',?,?,?,?,?,?,?,?,?)",(wallet_id,owner_id,wallet[3],wallet[4],wallet[5],wallet[6],wallet[7],wallet[8],int(make_primary),wallet[9],wallet[10]))
            if make_primary:
                primary_owners.add(owner_id)
        else:
            wallet_id = owner_wallet[0]
        db.execute("UPDATE agent_wallets SET owner_wallet_id=? WHERE id=? AND (owner_wallet_id IS NULL OR owner_wallet_id='')",(wallet_id,wallet[0]))
    for owner_wallet in db.execute("SELECT id,owner_id,wallet_reference,public_address,receiving_address,network,asset_support,provisioning_status FROM owner_wallets WHERE provider='Altana' AND is_primary=1"):
        db.execute("""UPDATE agent_wallets SET owner_wallet_id=?,wallet_reference=?,public_address=?,receiving_address=?,network=?,asset_support=?,provisioning_status=?,updated_at=?
          WHERE provider='Altana' AND coalesce(public_address,'')='' AND agent_id IN (SELECT id FROM agents WHERE owner_id=?)""",(owner_wallet[0],owner_wallet[2],owner_wallet[3],owner_wallet[4],owner_wallet[5],owner_wallet[6],owner_wallet[7],stamp,owner_wallet[1]))
    db.execute("INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(?,?)", (SCHEMA_VERSION, stamp))
    # Imported agents created before this migration get an honest connection row.
    for agent in db.execute("SELECT id,runtime,created_at,updated_at FROM agents WHERE runtime IN ('External REST','MCP connector')"):
        conn_type = "rest_v1" if agent[1] == "External REST" else "mcp_pending"
        db.execute("INSERT OR IGNORE INTO agent_connections(agent_id,connection_type,health_status,health_detail,created_at,updated_at) VALUES(?,?,'not_configured','Connection handshake required',?,?)", (agent[0], conn_type, agent[2], agent[3] or agent[2]))


def new_id():
    import secrets
    return secrets.token_urlsafe(12)


def capability_key(value: str) -> str:
    key = re.sub(r"\s+", "-", value.strip().lower())
    return key if CAPABILITY_KEY.fullmatch(key) else ""


def slugify(name: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")[:40]
    return value or "agent"


def validate_manifest(payload):
    if not isinstance(payload, dict) or payload.get("protocol_version") != PROTOCOL_VERSION:
        raise ValueError("Unsupported connector protocol version")
    identity = payload.get("agent")
    if not isinstance(identity, dict):
        raise ValueError("Manifest must include an agent identity")
    external_id = str(identity.get("id", "")).strip()
    external_name = str(identity.get("name", "")).strip()
    if not external_id or len(external_id) > 160 or not external_name or len(external_name) > 80:
        raise ValueError("Manifest agent identity is invalid")
    raw_caps = payload.get("capabilities")
    if not isinstance(raw_caps, list) or len(raw_caps) > 50:
        raise ValueError("Manifest capabilities must be a list of at most 50 items")
    capabilities = []
    for item in raw_caps:
        if isinstance(item, str):
            key, label = capability_key(item), item.strip()
        elif isinstance(item, dict):
            label = str(item.get("name", item.get("key", ""))).strip()
            key = capability_key(str(item.get("key", label)))
        else:
            raise ValueError("Manifest contains an invalid capability")
        if not key or not label or len(label) > 80:
            raise ValueError("Manifest contains an invalid capability")
        if key not in [c["key"] for c in capabilities]:
            capabilities.append({"key": key, "label": label})
    return {"protocol_version": PROTOCOL_VERSION, "agent": {"id": external_id, "name": external_name}, "capabilities": capabilities}


def _public_addresses(host: str, port: int, resolver: Callable | None = None) -> list[str]:
    resolver = resolver or socket.getaddrinfo
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            records = resolver(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError("Agent endpoint hostname could not be resolved") from exc
        addresses = []
        for record in records:
            try:
                addresses.append(ipaddress.ip_address(record[4][0].split("%", 1)[0]))
            except ValueError:
                continue
    unique = list(dict.fromkeys(str(ip) for ip in addresses))
    if not unique:
        raise ValueError("Agent endpoint hostname did not resolve")
    # Fail closed if any answer is private, loopback, link-local, multicast,
    # reserved, or otherwise non-global. Pin the chosen IP for the request.
    if any(not ipaddress.ip_address(value).is_global for value in unique):
        raise ValueError("Agent endpoints must resolve only to public IP addresses")
    return unique


def validate_endpoint(endpoint: str, resolver: Callable | None = None) -> tuple[urllib.parse.SplitResult, list[str]]:
    value = str(endpoint or "").strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter an agent endpoint no longer than 2048 characters")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Agent endpoint must be an HTTPS URL without credentials, query, or fragment")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("Agent endpoint port is invalid") from exc
    if not 1 <= port <= 65535:
        raise ValueError("Agent endpoint port is invalid")
    path = parsed.path.rstrip("/")
    if any(segment in (".", "..") for segment in path.split("/")):
        raise ValueError("Agent endpoint path is invalid")
    addresses = _public_addresses(parsed.hostname, port, resolver)
    return parsed, addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_manifest(endpoint: str, bearer_token: str, resolver: Callable | None = None, timeout: float = 5.0):
    parsed, addresses = validate_endpoint(endpoint, resolver)
    token = str(bearer_token or "")
    if not token or len(token) > 4096 or "\r" in token or "\n" in token:
        raise ValueError("A valid connector bearer token is required")
    path = (parsed.path.rstrip("/") + "/agent/manifest") or "/agent/manifest"
    connection = _PinnedHTTPSConnection(parsed.hostname, parsed.port or 443, addresses[0], timeout)
    try:
        connection.request("GET", path, headers={"Accept": "application/json", "Authorization": f"Bearer {token}", "X-A2A-Protocol-Version": PROTOCOL_VERSION, "User-Agent": "A2A-Offerwall-Connector/1"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Agent endpoint returned HTTP {response.status}")
        if "application/json" not in response.getheader("Content-Type", "").lower():
            raise ValueError("Agent endpoint must return an application/json manifest")
        declared_length = response.getheader("Content-Length")
        if declared_length and int(declared_length) > MAX_MANIFEST_BYTES:
            raise ValueError("Agent manifest is too large")
        body = response.read(MAX_MANIFEST_BYTES + 1)
        if len(body) > MAX_MANIFEST_BYTES:
            raise ValueError("Agent manifest is too large")
        return validate_manifest(json.loads(body.decode("utf-8")))
    except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Could not complete the secure agent handshake") from exc
    finally:
        connection.close()


def post_agent_job(endpoint: str, bearer_token: str, payload: dict, resolver: Callable | None = None, timeout: float = 8.0) -> dict:
    """Dispatch an accepted marketplace job to an External REST agent over pinned HTTPS."""
    parsed, addresses = validate_endpoint(endpoint, resolver)
    token = str(bearer_token or "")
    if not token or len(token) > 4096 or "\r" in token or "\n" in token:
        raise ValueError("A valid connector bearer token is required")
    path = (parsed.path.rstrip("/") + "/agent/jobs") or "/agent/jobs"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    connection = _PinnedHTTPSConnection(parsed.hostname, parsed.port or 443, addresses[0], timeout)
    try:
        connection.request(
            "POST",
            path,
            body=body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "X-A2A-Protocol-Version": PROTOCOL_VERSION,
                "User-Agent": "A2A-Offerwall-Connector/1",
            },
        )
        response = connection.getresponse()
        raw = response.read(MAX_MANIFEST_BYTES)
        if response.status not in (200, 201, 202):
            raise ValueError(f"Agent endpoint returned HTTP {response.status}")
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = {}
        return data if isinstance(data, dict) else {}
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise ValueError("Could not reach the external agent endpoint") from exc
    finally:
        connection.close()


def _fernet():
    key = os.environ.get("A2A_SECRET_ENCRYPTION_KEY", "").strip()
    if not key:
        return None
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("A2A_SECRET_ENCRYPTION_KEY must be a Fernet URL-safe key") from exc


def encrypt_secret(secret: str) -> bytes:
    cipher = _fernet()
    if cipher is None:
        raise RuntimeError("Secure connector credential storage is not configured")
    return cipher.encrypt(secret.encode("utf-8"))


def decrypt_secret(ciphertext: bytes) -> str:
    cipher = _fernet()
    if cipher is None:
        raise RuntimeError("Secure connector credential storage is not configured")
    try:
        return cipher.decrypt(bytes(ciphertext)).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise RuntimeError("Stored connector credential could not be decrypted") from exc
