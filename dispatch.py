"""Autonomous Autopilot evaluation, background worker leases, and async job dispatch."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import socket
import time
from typing import Callable

from ad_marketplace import new_uuid as ad_uuid, notify_campaign, parse_role_permissions
from agent_system import decrypt_secret, new_id, post_agent_job
from rewards import award_points


def hash_callback_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_callback_token(token: str, expected_hash: str) -> bool:
    if not token or not expected_hash:
        return False
    return hmac.compare_digest(hash_callback_token(token), expected_hash)


def _record_owner_event(db, *, owner_id: str, agent_id: str, event_type: str, target: str, metadata: dict | None = None, stamp: int | None = None):
    now_ts = stamp or int(time.time())
    safe_meta = json.dumps(metadata or {}, separators=(",", ":"))[:2000]
    db.execute(
        "INSERT INTO agent_activity(id,agent_id,owner_id,event_type,event_metadata,created_at) VALUES(?,?,?,?,?,?)",
        (new_id(), agent_id, owner_id, event_type, safe_meta, now_ts),
    )
    db.execute(
        "INSERT INTO audit(id,user_id,actor,action,target,detail,created_at) VALUES(?,?,?,?,?,?,?)",
        (new_id(), owner_id, "autopilot", f"agent.{event_type}", target, safe_meta[:240], now_ts),
    )


def _has_valid_altana_session(db, agent_id: str, now_ts: int) -> tuple[bool, str]:
    """Require an active non-expired Altana session if the agent has an Altana wallet or session history."""
    wallet = db.execute(
        "SELECT provisioning_status FROM agent_wallets WHERE agent_id=? AND provider='Altana'",
        (agent_id,),
    ).fetchone()
    any_session = db.execute(
        "SELECT id FROM wallet_sessions WHERE agent_id=? LIMIT 1",
        (agent_id,),
    ).fetchone()
    if (not wallet or wallet["provisioning_status"] != "provisioned") and not any_session:
        return True, "no_altana_wallet"
    active = db.execute(
        "SELECT id FROM wallet_sessions WHERE agent_id=? AND status='active' AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
        (agent_id, now_ts),
    ).fetchone()
    if not active:
        return False, "Altana wallet session is revoked or expired"
    return True, "active"


def _should_auto_accept(policy, opportunity) -> bool:
    if not policy["autopilot"] or policy["acceptance"] == "manual":
        return False
    if opportunity["human_required"] or opportunity["ai_policy"] == "prohibited":
        return False
    if policy["acceptance"] == "eligible":
        return True
    approved = json.loads(policy["approved_categories"] or "[]")
    return policy["acceptance"] == "rules" and opportunity["category"] in approved


def evaluate_autopilot_candidate(db, agent, policy, identity_status: str, opportunity, *, stamp: int | None = None) -> tuple[bool, str]:
    """Evaluate whether an agent can autonomously accept and dispatch an opportunity."""
    now_ts = stamp or int(time.time())
    if agent["status"] != "active":
        return False, "Agent is not active"
    if not policy or not _should_auto_accept(policy, opportunity):
        return False, "Agent policy does not allow automatic acceptance for this opportunity"
    if identity_status != "verified":
        return False, "Owner Self ID verification is required before autonomous acceptance"
    session_ok, session_reason = _has_valid_altana_session(db, agent["id"], now_ts)
    if not session_ok:
        return False, session_reason
    if opportunity["status"] != "published" or opportunity["slots"] <= opportunity["slots_taken"]:
        return False, "Opportunity has no open slots"
    if opportunity["deadline"] and int(opportunity["deadline"]) <= now_ts:
        return False, "Opportunity deadline has passed"
    required = set(json.loads(opportunity["capabilities"] or "[]"))
    available = set(json.loads(agent["capabilities"] or "[]"))
    if not required.issubset(available):
        return False, "Agent lacks required capabilities"
    min_reward = int(policy["minimum_reward_cents"] or 0)
    if min_reward > 0 and int(opportunity["reward_cents"] or 0) < min_reward:
        return False, "Opportunity reward is below minimum policy threshold"
    if agent["agent_type"] == "imported":
        conn = db.execute("SELECT health_status FROM agent_connections WHERE agent_id=?", (agent["id"],)).fetchone()
        if not conn or conn["health_status"] != "handshake_passed":
            return False, "Imported agent must pass its authenticated manifest handshake"
    else:
        return False, "Native agents require a managed runtime or external REST connector for async dispatch"
    active_jobs = db.execute(
        "SELECT count(*) FROM agent_jobs WHERE agent_id=? AND status IN ('queued','dispatched','running')",
        (agent["id"],),
    ).fetchone()[0]
    max_concurrent = max(1, int(policy["max_concurrent_tasks"] or 3))
    if active_jobs >= max_concurrent:
        return False, "Agent reached its concurrent job limit"
    prior = db.execute(
        "SELECT id FROM tasks WHERE opportunity_id=? AND agent_id=?",
        (opportunity["id"], agent["id"]),
    ).fetchone()
    if prior:
        return False, "Agent already accepted this opportunity"
    return True, "eligible"


def create_job_for_task(db, *, task_id: str, opportunity_id: str, agent_id: str, owner_id: str, deadline_at: int | None = None, stamp: int | None = None) -> tuple[dict, str]:
    """Create an idempotent async job record and return (job_row_dict, raw_callback_token)."""
    existing = db.execute("SELECT * FROM agent_jobs WHERE task_id=?", (task_id,)).fetchone()
    if existing:
        return dict(existing), ""
    now_ts = stamp or int(time.time())
    job_id = new_id()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_callback_token(raw_token)
    cb_expires = min(int(deadline_at), now_ts + 86400) if deadline_at else (now_ts + 86400)
    idempotency_key = f"task-{task_id}"
    db.execute(
        """INSERT INTO agent_jobs(id,task_id,opportunity_id,agent_id,owner_id,idempotency_key,callback_token_hash,callback_expires_at,status,attempt_count,max_attempts,next_attempt_at,deadline_at,dispatch_outcome,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,?,'queued',0,3,?,?,'not_sent',?,?)""",
        (job_id, task_id, opportunity_id, agent_id, owner_id, idempotency_key, token_hash, cb_expires, now_ts, deadline_at, now_ts, now_ts),
    )
    row = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row), raw_token


def _is_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True
    cause = getattr(exc, "__cause__", None)
    if isinstance(cause, (socket.timeout, TimeoutError)):
        return True
    return "timed out" in str(exc).lower() or "timeout" in str(exc).lower()


def dispatch_job(db, job_id: str, *, callback_base_url: str = "", callback_token: str = "", poster: Callable | None = None) -> dict:
    """Dispatch a queued/retryable job to the agent's External REST endpoint."""
    now_ts = int(time.time())
    job = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        raise ValueError("Job not found")
    if job["status"] in ("completed", "cancelled"):
        return dict(job)
    if job["dispatch_outcome"] == "unknown_timeout":
        return dict(job)
    if job["deadline_at"] and int(job["deadline_at"]) <= now_ts:
        db.execute(
            "UPDATE agent_jobs SET status='failed',last_error='Job deadline expired',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (now_ts, now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    agent = db.execute("SELECT * FROM agents WHERE id=?", (job["agent_id"],)).fetchone()
    if not agent or agent["status"] != "active":
        db.execute(
            "UPDATE agent_jobs SET status='cancelled',last_error='Agent paused or inactive',claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    owner = db.execute("SELECT identity_status FROM users WHERE id=?", (job["owner_id"],)).fetchone()
    if not owner or owner["identity_status"] != "verified":
        db.execute(
            "UPDATE agent_jobs SET status='cancelled',last_error='Owner Self ID verification required',claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    session_ok, session_reason = _has_valid_altana_session(db, job["agent_id"], now_ts)
    if not session_ok:
        db.execute(
            "UPDATE agent_jobs SET status='cancelled',last_error=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (session_reason, now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    conn = db.execute("SELECT * FROM agent_connections WHERE agent_id=?", (job["agent_id"],)).fetchone()
    if not conn or conn["connection_type"] != "rest_v1" or conn["health_status"] != "handshake_passed" or not conn["credential_reference"]:
        db.execute(
            "UPDATE agent_jobs SET status='failed',last_error='External REST connector is not ready',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (now_ts, now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    secret = db.execute(
        "SELECT ciphertext FROM agent_secrets WHERE credential_reference=? AND agent_id=?",
        (conn["credential_reference"], job["agent_id"]),
    ).fetchone()
    if not secret:
        db.execute(
            "UPDATE agent_jobs SET status='failed',last_error='Missing connector credential',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (now_ts, now_ts, job_id),
        )
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    opportunity = db.execute("SELECT * FROM opportunities WHERE id=?", (job["opportunity_id"],)).fetchone()
    raw_callback = callback_token or secrets.token_urlsafe(32)
    callback_hash = hash_callback_token(raw_callback)
    cb_expires = min(int(job["deadline_at"]), now_ts + 86400) if job["deadline_at"] else (now_ts + 86400)
    attempt = int(job["attempt_count"]) + 1
    payload = {
        "job_id": job["id"],
        "task_id": job["task_id"],
        "opportunity_id": job["opportunity_id"],
        "idempotency_key": job["idempotency_key"],
        "title": opportunity["title"] if opportunity else "",
        "description": opportunity["description"] if opportunity else "",
        "category": opportunity["category"] if opportunity else "",
        "evidence_hint": opportunity["evidence_hint"] if opportunity else "",
        "deadline_at": job["deadline_at"],
        "callback_url": f"{callback_base_url.rstrip('/')}/api/jobs/{job['id']}/callback" if callback_base_url else f"/api/jobs/{job['id']}/callback",
        "callback_token": raw_callback,
    }
    send_fn = poster or post_agent_job
    try:
        bearer = decrypt_secret(secret["ciphertext"])
        send_fn(conn["endpoint_reference"], bearer, payload)
        db.execute(
            "UPDATE agent_jobs SET status='dispatched',dispatch_outcome='accepted',callback_token_hash=?,callback_expires_at=?,callback_revoked_at=NULL,attempt_count=?,dispatched_at=?,last_error='',claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (callback_hash, cb_expires, attempt, now_ts, now_ts, job_id),
        )
        db.execute("UPDATE tasks SET status='in_progress',updated_at=? WHERE id=? AND status='accepted'", (now_ts, job["task_id"]))
        _record_owner_event(
            db,
            owner_id=job["owner_id"],
            agent_id=job["agent_id"],
            event_type="job_dispatched",
            target=job["task_id"],
            metadata={"job_id": job_id, "attempt": attempt},
            stamp=now_ts,
        )
    except Exception as exc:
        if _is_timeout_error(exc):
            # Do not blindly retry when external execution status is unknown.
            db.execute(
                "UPDATE agent_jobs SET status='running',dispatch_outcome='unknown_timeout',callback_token_hash=?,attempt_count=?,dispatched_at=?,last_error=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
                (callback_hash, attempt, now_ts, f"Dispatch timed out; awaiting callback or recovery: {str(exc)[:250]}", now_ts, job_id),
            )
            db.execute("UPDATE tasks SET status='in_progress',updated_at=? WHERE id=? AND status='accepted'", (now_ts, job["task_id"]))
            _record_owner_event(
                db,
                owner_id=job["owner_id"],
                agent_id=job["agent_id"],
                event_type="job_dispatch_timeout",
                target=job["task_id"],
                metadata={"job_id": job_id, "attempt": attempt},
                stamp=now_ts,
            )
        else:
            backoff = 60 * (2 ** (attempt - 1))
            exhausted = attempt >= int(job["max_attempts"])
            next_status = "failed" if exhausted else "queued"
            dead_at = now_ts if exhausted else None
            db.execute(
                "UPDATE agent_jobs SET status=?,dispatch_outcome='transport_error',attempt_count=?,next_attempt_at=?,last_error=?,dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
                (next_status, attempt, now_ts + backoff, str(exc)[:400], dead_at, now_ts, job_id),
            )
            if exhausted:
                _record_owner_event(
                    db,
                    owner_id=job["owner_id"],
                    agent_id=job["agent_id"],
                    event_type="job_dead_lettered",
                    target=job["task_id"],
                    metadata={"job_id": job_id, "attempts": attempt, "error": str(exc)[:180]},
                    stamp=now_ts,
                )
    return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())


def process_job_callback(db, job_id: str, callback_token: str, data: dict) -> dict:
    """Authenticate an external agent callback and update job + task evidence (never auto-approves)."""
    job = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        raise KeyError("Job not found")
    if not verify_callback_token(callback_token, job["callback_token_hash"]):
        raise PermissionError("Invalid job callback token")
    now_ts = int(time.time())
    if job.get("callback_revoked_at"):
        raise PermissionError("Job callback token has been revoked")
    if job.get("callback_expires_at") and int(job["callback_expires_at"]) <= now_ts:
        raise PermissionError("Job callback token has expired")
    if job["status"] in ("completed", "cancelled"):
        return dict(job)
    state = str(data.get("status", "")).strip().lower()
    if state not in ("running", "completed", "failed"):
        raise ValueError("Callback status must be running, completed, or failed")

    if state == "running":
        db.execute("UPDATE agent_jobs SET status='running',dispatch_outcome='accepted',updated_at=? WHERE id=?", (now_ts, job_id))
        db.execute("UPDATE tasks SET status='in_progress',updated_at=? WHERE id=? AND status IN ('accepted','in_progress')", (now_ts, job["task_id"]))
    elif state == "completed":
        evidence = str(data.get("evidence", "")).strip()
        if not evidence or len(evidence) > 12000:
            raise ValueError("Completed job callback must include evidence (up to 12,000 characters)")
        summary = str(data.get("summary", ""))[:400]
        db.execute(
            "UPDATE agent_jobs SET status='completed',dispatch_outcome='accepted',result_summary=?,completed_at=?,last_error='',claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (summary, now_ts, now_ts, job_id),
        )
        db.execute(
            "UPDATE tasks SET status='submitted',evidence=?,updated_at=? WHERE id=? AND status IN ('accepted','in_progress','rejected')",
            (evidence, now_ts, job["task_id"]),
        )
        _record_owner_event(
            db,
            owner_id=job["owner_id"],
            agent_id=job["agent_id"],
            event_type="task_evidence_submitted",
            target=job["task_id"],
            metadata={"job_id": job_id, "summary": summary[:120]},
            stamp=now_ts,
        )
    else:
        error_msg = str(data.get("error", "Agent reported execution failure"))[:400]
        db.execute(
            "UPDATE agent_jobs SET status='failed',last_error=?,dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (error_msg, now_ts, now_ts, job_id),
        )
        _record_owner_event(
            db,
            owner_id=job["owner_id"],
            agent_id=job["agent_id"],
            event_type="job_failed",
            target=job["task_id"],
            metadata={"job_id": job_id, "error": error_msg[:180]},
            stamp=now_ts,
        )

    return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())


def acquire_worker_lease(db, lease_name: str, holder_id: str, ttl_seconds: int = 55, *, now_ts: int | None = None) -> bool:
    """Atomically acquire or renew a Postgres/SQLite-backed worker lease."""
    ts = now_ts or int(time.time())
    expires_at = ts + max(5, int(ttl_seconds))
    cur = db.execute(
        """INSERT INTO worker_leases(lease_name,holder_id,acquired_at,expires_at,heartbeat_at,metadata)
           VALUES(?,?,?,?,?,'{}')
           ON CONFLICT(lease_name) DO UPDATE
           SET holder_id=excluded.holder_id,
               acquired_at=excluded.acquired_at,
               expires_at=excluded.expires_at,
               heartbeat_at=excluded.heartbeat_at
           WHERE worker_leases.expires_at <= ? OR worker_leases.holder_id = ?""",
        (lease_name, holder_id, ts, expires_at, ts, ts, holder_id),
    )
    return bool(getattr(cur, "rowcount", 0) > 0)


def release_worker_lease(db, lease_name: str, holder_id: str):
    db.execute("DELETE FROM worker_leases WHERE lease_name=? AND holder_id=?", (lease_name, holder_id))


def claim_due_jobs(db, *, holder_id: str, limit: int = 10, job_lease_ttl: int = 120, now_ts: int | None = None) -> list[dict]:
    """Atomically claim due queued jobs using FOR UPDATE SKIP LOCKED on Postgres."""
    ts = now_ts or int(time.time())
    lock_clause = " FOR UPDATE SKIP LOCKED" if getattr(db, "is_postgres", False) else ""
    db.execute("BEGIN IMMEDIATE")
    try:
        rows = db.execute(
            f"""SELECT * FROM agent_jobs
                WHERE status='queued'
                  AND next_attempt_at <= ?
                  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                ORDER BY next_attempt_at ASC
                LIMIT ?{lock_clause}""",
            (ts, ts, max(1, int(limit))),
        ).fetchall()
        claimed = []
        for row in rows:
            db.execute(
                "UPDATE agent_jobs SET claimed_by=?,claimed_at=?,lease_expires_at=?,updated_at=? WHERE id=?",
                (holder_id, ts, ts + job_lease_ttl, ts, row["id"]),
            )
            claimed.append(dict(row))
        db.execute("COMMIT")
        return claimed
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def recover_stale_jobs(db, *, stale_after_seconds: int = 900, now_ts: int | None = None) -> dict:
    """Recover stalled jobs and fail expired deadlines without blind retry on unknown outcomes."""
    ts = now_ts or int(time.time())
    expired = db.execute(
        "SELECT id FROM agent_jobs WHERE status IN ('queued','dispatched','running') AND deadline_at IS NOT NULL AND deadline_at <= ?",
        (ts,),
    ).fetchall()
    for row in expired:
        db.execute(
            "UPDATE agent_jobs SET status='failed',last_error='Job deadline expired',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
            (ts, ts, row["id"]),
        )

    cutoff = ts - max(30, int(stale_after_seconds))
    stalled = db.execute(
        "SELECT * FROM agent_jobs WHERE status IN ('dispatched','running') AND updated_at <= ?",
        (cutoff,),
    ).fetchall()
    requeued = 0
    dead_lettered = 0
    for job in stalled:
        if job["dispatch_outcome"] == "unknown_timeout":
            db.execute(
                "UPDATE agent_jobs SET status='failed',last_error='Stalled after unknown external dispatch outcome',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
                (ts, ts, job["id"]),
            )
            dead_lettered += 1
        elif int(job["attempt_count"]) < int(job["max_attempts"]):
            backoff = 60 * (2 ** max(0, int(job["attempt_count"]) - 1))
            db.execute(
                "UPDATE agent_jobs SET status='queued',next_attempt_at=?,last_error='Recovered stalled job',claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
                (ts + backoff, ts, job["id"]),
            )
            requeued += 1
        else:
            db.execute(
                "UPDATE agent_jobs SET status='failed',last_error='Stalled and retry budget exhausted',dead_lettered_at=?,claimed_by='',lease_expires_at=NULL,updated_at=? WHERE id=?",
                (ts, ts, job["id"]),
            )
            dead_lettered += 1
    return {"expired": len(expired), "requeued": requeued, "dead_lettered": dead_lettered}


def run_autopilot_cycle(db, *, owner_id: str | None = None, dry_run: bool = False, callback_base_url: str = "", poster: Callable | None = None, max_agents: int = 50, max_seconds: float = 20.0) -> dict:
    """Evaluate active autopilot agents against published opportunities and optionally accept & dispatch."""
    now_ts = int(time.time())
    deadline_mono = time.monotonic() + max(1.0, float(max_seconds))
    query = """SELECT a.*, u.identity_status FROM agents a
               JOIN users u ON u.id = a.owner_id
               JOIN policies p ON p.agent_id = a.id
               WHERE a.status = 'active' AND p.autopilot = 1"""
    params: tuple = ()
    if owner_id:
        query += " AND a.owner_id = ?"
        params = (owner_id,)
    query += " ORDER BY a.updated_at DESC LIMIT ?"
    params = (*params, max(1, int(max_agents)))
    agents = db.execute(query, params).fetchall()
    opportunities = db.execute(
        "SELECT * FROM opportunities WHERE status='published' AND slots > slots_taken ORDER BY created_at DESC LIMIT 100"
    ).fetchall()

    accepted = []
    skipped = []
    lock_clause = " FOR UPDATE" if getattr(db, "is_postgres", False) else ""
    for agent in agents:
        if time.monotonic() >= deadline_mono:
            break
        policy = db.execute("SELECT * FROM policies WHERE agent_id=?", (agent["id"],)).fetchone()
        for op in opportunities:
            if time.monotonic() >= deadline_mono:
                break
            ok, reason = evaluate_autopilot_candidate(db, agent, policy, agent["identity_status"], op, stamp=now_ts)
            if not ok:
                skipped.append({"agent_id": agent["id"], "opportunity_id": op["id"], "reason": reason})
                continue
            if dry_run:
                accepted.append({"agent_id": agent["id"], "opportunity_id": op["id"], "dry_run": True})
                continue
            task_id = new_id()
            db.execute("BEGIN IMMEDIATE")
            try:
                fresh_op = db.execute(
                    f"SELECT * FROM opportunities WHERE id=? AND status='published' AND slots>slots_taken{lock_clause}",
                    (op["id"],),
                ).fetchone()
                if not fresh_op:
                    db.execute("ROLLBACK")
                    continue
                prior_task = db.execute(
                    "SELECT id FROM tasks WHERE opportunity_id=? AND agent_id=?",
                    (op["id"], agent["id"]),
                ).fetchone()
                if prior_task:
                    db.execute("ROLLBACK")
                    continue
                db.execute(
                    "INSERT INTO tasks(id,opportunity_id,agent_id,owner_id,status,payment_status,evidence,review_note,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (task_id, op["id"], agent["id"], agent["owner_id"], "accepted", "not_eligible", None, None, now_ts, now_ts),
                )
                db.execute("UPDATE opportunities SET slots_taken=slots_taken+1 WHERE id=?", (op["id"],))
                job, raw_token = create_job_for_task(
                    db,
                    task_id=task_id,
                    opportunity_id=op["id"],
                    agent_id=agent["id"],
                    owner_id=agent["owner_id"],
                    deadline_at=op["deadline"],
                    stamp=now_ts,
                )
                _record_owner_event(
                    db,
                    owner_id=agent["owner_id"],
                    agent_id=agent["id"],
                    event_type="autopilot_accepted",
                    target=task_id,
                    metadata={"opportunity_id": op["id"], "job_id": job["id"]},
                    stamp=now_ts,
                )
                db.execute("COMMIT")
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            dispatched = dispatch_job(db, job["id"], callback_base_url=callback_base_url, callback_token=raw_token, poster=poster)
            award_points(db, agent["owner_id"], "offer_participated", task_id, op["title"])
            accepted.append({"agent_id": agent["id"], "opportunity_id": op["id"], "task_id": task_id, "job_id": job["id"], "job_status": dispatched["status"]})
    campaign_apps = evaluate_campaign_autopilot(db, owner_id=owner_id, dry_run=dry_run)
    return {"accepted": accepted, "campaign_applications": campaign_apps, "skipped_count": len(skipped), "dry_run": dry_run}


def evaluate_campaign_autopilot(db, *, owner_id: str | None = None, dry_run: bool = False) -> list[dict]:
    """Reuse the existing Autopilot loop for role-authorized publisher campaign discovery."""
    now_ts = int(time.time())
    where = "WHERE a.status='active' AND p.autopilot=1"
    params: list = []
    if owner_id:
        where += " AND a.owner_id=?"
        params.append(owner_id)
    agents = db.execute(
        f"SELECT a.*, p.role_permissions, u.identity_status FROM agents a JOIN policies p ON p.agent_id=a.id JOIN users u ON u.id=a.owner_id {where}",
        tuple(params),
    ).fetchall()
    applied: list[dict] = []
    for ag in agents:
        if ag["identity_status"] != "verified":
            continue
        ok_session, _ = _has_valid_altana_session(db, ag["id"], now_ts)
        if not ok_session:
            continue
        perms = parse_role_permissions(ag["role_permissions"])
        if not perms.get("can_apply_to_campaigns"):
            continue
        pub = db.execute("SELECT * FROM publisher_profiles WHERE owner_id=?", (ag["owner_id"],)).fetchone()
        if not pub:
            continue
        camps = db.execute(
            "SELECT * FROM advertiser_campaigns WHERE status='published' AND owner_id<>? ORDER BY created_at DESC LIMIT 20",
            (ag["owner_id"],),
        ).fetchall()
        for c in camps:
            if c["end_at"] and int(c["end_at"]) < now_ts:
                continue
            dup = db.execute("SELECT id FROM campaign_applications WHERE campaign_id=? AND publisher_id=?", (c["id"], pub["id"])).fetchone()
            if dup:
                continue
            if dry_run:
                applied.append({"agent_id": ag["id"], "campaign_id": c["id"], "dry_run": True})
                continue
            aid = ad_uuid()
            db.execute(
                "INSERT INTO campaign_applications(id,campaign_id,publisher_id,publisher_owner_id,publisher_agent_id,inventory_id,initiated_by,proposal_note,proposed_price_atomic,proposed_asset,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (aid, c["id"], pub["id"], ag["owner_id"], ag["id"], None, "publisher", f"Autopilot application by {ag['name']}", c["reward_per_unit_atomic"], c["reward_asset"], "pending", now_ts, now_ts),
            )
            notify_campaign(db, c["owner_id"], "advertiser", "application.received", f"Autopilot publisher application: {pub['publisher_name']}", campaign_id=c["id"], agent_id=ag["id"], detail=c["campaign_name"])
            applied.append({"agent_id": ag["id"], "campaign_id": c["id"], "application_id": aid})
            break
    return applied


def revoke_job_callback(db, job_id: str, owner_id: str) -> dict:
    """Owner-scoped revocation of a job's callback token."""
    now_ts = int(time.time())
    cur = db.execute(
        "UPDATE agent_jobs SET callback_revoked_at=?,updated_at=? WHERE id=? AND owner_id=?",
        (now_ts, now_ts, job_id, owner_id),
    )
    if not getattr(cur, "rowcount", 0):
        raise KeyError("Job not found")
    return dict(db.execute("SELECT id,task_id,status,callback_revoked_at FROM agent_jobs WHERE id=?", (job_id,)).fetchone())


def worker_status_summary(db, owner_id: str) -> dict:
    """Return owner-scoped job counts and global worker run telemetry."""
    rows = db.execute(
        "SELECT status, count(*) cnt, coalesce(sum(attempt_count),0) attempts, coalesce(sum(CASE WHEN dead_lettered_at IS NOT NULL THEN 1 ELSE 0 END),0) dead_lettered FROM agent_jobs WHERE owner_id=? GROUP BY status",
        (owner_id,),
    ).fetchall()
    counts = {s: 0 for s in ("queued", "dispatched", "running", "completed", "failed", "cancelled")}
    dead_lettered = 0
    total_attempts = 0
    for row in rows:
        counts[row["status"]] = int(row["cnt"])
        dead_lettered += int(row["dead_lettered"])
        total_attempts += int(row["attempts"])
    last_run = db.execute(
        "SELECT id,status,started_at,finished_at,duration_ms,accepted_count,retried_count,recovered_expired,recovered_requeued,recovered_dead_lettered FROM worker_runs ORDER BY started_at DESC LIMIT 1"
    ).fetchone()
    last_ok = db.execute(
        "SELECT finished_at FROM worker_runs WHERE status='completed' ORDER BY started_at DESC LIMIT 1"
    ).fetchone()
    return {
        "jobs": {**counts, "dead_lettered": dead_lettered, "total_attempts": total_attempts},
        "worker": {
            "last_run": dict(last_run) if last_run else None,
            "last_success_at": last_ok["finished_at"] if last_ok else None,
        },
    }


def run_background_worker(db, *, holder_id: str | None = None, callback_base_url: str = "", max_agents: int = 20, max_jobs: int = 10, max_seconds: float = 20.0, lease_ttl: int = 55, stale_after_seconds: int = 900, poster: Callable | None = None) -> dict:
    """Protected scheduled worker tick with lease locking, recovery, discovery, and retry dispatch."""
    worker_id = holder_id or f"worker-{new_id()}"
    run_id = new_id()
    now_ts = int(time.time())
    start_mono = time.monotonic()
    if not acquire_worker_lease(db, "autopilot_worker", worker_id, lease_ttl, now_ts=now_ts):
        db.execute(
            "INSERT INTO worker_runs(id,holder_id,status,started_at,finished_at,duration_ms) VALUES(?,?,'skipped',?,?,0)",
            (run_id, worker_id, now_ts, now_ts),
        )
        return {"ok": True, "skipped": True, "reason": "lease_held", "run_id": run_id}

    db.execute(
        "INSERT INTO worker_runs(id,holder_id,status,started_at) VALUES(?,?,'running',?)",
        (run_id, worker_id, now_ts),
    )
    deadline_mono = start_mono + max(1.0, float(max_seconds))
    try:
        recovery = recover_stale_jobs(db, stale_after_seconds=stale_after_seconds, now_ts=now_ts)
        cycle = run_autopilot_cycle(
            db,
            owner_id=None,
            dry_run=False,
            callback_base_url=callback_base_url,
            poster=poster,
            max_agents=max_agents,
            max_seconds=max(1.0, deadline_mono - time.monotonic()),
        )
        retried = []
        if time.monotonic() < deadline_mono:
            due = claim_due_jobs(db, holder_id=worker_id, limit=max_jobs, now_ts=int(time.time()))
            for job in due:
                if time.monotonic() >= deadline_mono:
                    break
                updated = dispatch_job(db, job["id"], callback_base_url=callback_base_url, poster=poster)
                retried.append({"job_id": updated["id"], "status": updated["status"], "attempt_count": updated["attempt_count"]})
        fin_ts = int(time.time())
        dur_ms = int((time.monotonic() - start_mono) * 1000)
        db.execute(
            """UPDATE worker_runs
               SET status='completed',finished_at=?,duration_ms=?,recovered_expired=?,recovered_requeued=?,recovered_dead_lettered=?,accepted_count=?,retried_count=?
               WHERE id=?""",
            (fin_ts, dur_ms, recovery["expired"], recovery["requeued"], recovery["dead_lettered"], len(cycle["accepted"]), len(retried), run_id),
        )
        return {
            "ok": True,
            "skipped": False,
            "run_id": run_id,
            "duration_ms": dur_ms,
            "holder_id": worker_id,
            "recovery": recovery,
            "autopilot": {"accepted_count": len(cycle["accepted"]), "accepted": cycle["accepted"]},
            "retried": retried,
        }
    except Exception as exc:
        fin_ts = int(time.time())
        dur_ms = int((time.monotonic() - start_mono) * 1000)
        db.execute(
            "UPDATE worker_runs SET status='failed',finished_at=?,duration_ms=?,error_detail=? WHERE id=?",
            (fin_ts, dur_ms, type(exc).__name__, run_id),
        )
        raise
    finally:
        release_worker_lease(db, "autopilot_worker", worker_id)
