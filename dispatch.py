"""Autonomous Autopilot evaluation and asynchronous job dispatch."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Callable

from agent_system import decrypt_secret, new_id, post_agent_job


def hash_callback_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_callback_token(token: str, expected_hash: str) -> bool:
    if not token or not expected_hash:
        return False
    return hmac.compare_digest(hash_callback_token(token), expected_hash)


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
    idempotency_key = f"task-{task_id}"
    db.execute(
        """INSERT INTO agent_jobs(id,task_id,opportunity_id,agent_id,owner_id,idempotency_key,callback_token_hash,status,attempt_count,max_attempts,next_attempt_at,deadline_at,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,'queued',0,3,?,?,?,?)""",
        (job_id, task_id, opportunity_id, agent_id, owner_id, idempotency_key, token_hash, now_ts, deadline_at, now_ts, now_ts),
    )
    row = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row), raw_token


def dispatch_job(db, job_id: str, *, callback_base_url: str = "", callback_token: str = "", poster: Callable | None = None) -> dict:
    """Dispatch a queued/retryable job to the agent's External REST endpoint."""
    now_ts = int(time.time())
    job = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        raise ValueError("Job not found")
    if job["status"] in ("completed", "cancelled"):
        return dict(job)
    if job["deadline_at"] and int(job["deadline_at"]) <= now_ts:
        db.execute("UPDATE agent_jobs SET status='failed',last_error='Job deadline expired',updated_at=? WHERE id=?", (now_ts, job_id))
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    agent = db.execute("SELECT * FROM agents WHERE id=?", (job["agent_id"],)).fetchone()
    if not agent or agent["status"] != "active":
        db.execute("UPDATE agent_jobs SET status='cancelled',last_error='Agent paused or inactive',updated_at=? WHERE id=?", (now_ts, job_id))
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    conn = db.execute("SELECT * FROM agent_connections WHERE agent_id=?", (job["agent_id"],)).fetchone()
    if not conn or conn["connection_type"] != "rest_v1" or conn["health_status"] != "handshake_passed" or not conn["credential_reference"]:
        db.execute("UPDATE agent_jobs SET status='failed',last_error='External REST connector is not ready',updated_at=? WHERE id=?", (now_ts, job_id))
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    secret = db.execute("SELECT ciphertext FROM agent_secrets WHERE credential_reference=? AND agent_id=?", (conn["credential_reference"], job["agent_id"])).fetchone()
    if not secret:
        db.execute("UPDATE agent_jobs SET status='failed',last_error='Missing connector credential',updated_at=? WHERE id=?", (now_ts, job_id))
        return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())

    opportunity = db.execute("SELECT * FROM opportunities WHERE id=?", (job["opportunity_id"],)).fetchone()
    raw_callback = callback_token or secrets.token_urlsafe(32)
    callback_hash = hash_callback_token(raw_callback)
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
            "UPDATE agent_jobs SET status='dispatched',callback_token_hash=?,attempt_count=?,dispatched_at=?,last_error='',updated_at=? WHERE id=?",
            (callback_hash, attempt, now_ts, now_ts, job_id),
        )
        db.execute("UPDATE tasks SET status='in_progress',updated_at=? WHERE id=? AND status='accepted'", (now_ts, job["task_id"]))
    except Exception as exc:
        backoff = 60 * (2 ** (attempt - 1))
        next_status = "queued" if attempt < int(job["max_attempts"]) else "failed"
        db.execute(
            "UPDATE agent_jobs SET status=?,attempt_count=?,next_attempt_at=?,last_error=?,updated_at=? WHERE id=?",
            (next_status, attempt, now_ts + backoff, str(exc)[:400], now_ts, job_id),
        )
    return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())


def process_job_callback(db, job_id: str, callback_token: str, data: dict) -> dict:
    """Authenticate an external agent callback and update job + task evidence."""
    job = db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        raise KeyError("Job not found")
    if not verify_callback_token(callback_token, job["callback_token_hash"]):
        raise PermissionError("Invalid job callback token")
    if job["status"] in ("completed", "cancelled"):
        return dict(job)

    now_ts = int(time.time())
    state = str(data.get("status", "")).strip().lower()
    if state not in ("running", "completed", "failed"):
        raise ValueError("Callback status must be running, completed, or failed")

    if state == "running":
        db.execute("UPDATE agent_jobs SET status='running',updated_at=? WHERE id=?", (now_ts, job_id))
        db.execute("UPDATE tasks SET status='in_progress',updated_at=? WHERE id=? AND status IN ('accepted','in_progress')", (now_ts, job["task_id"]))
    elif state == "completed":
        evidence = str(data.get("evidence", "")).strip()
        if not evidence or len(evidence) > 12000:
            raise ValueError("Completed job callback must include evidence (up to 12,000 characters)")
        summary = str(data.get("summary", ""))[:400]
        db.execute(
            "UPDATE agent_jobs SET status='completed',result_summary=?,completed_at=?,last_error='',updated_at=? WHERE id=?",
            (summary, now_ts, now_ts, job_id),
        )
        db.execute(
            "UPDATE tasks SET status='submitted',evidence=?,updated_at=? WHERE id=? AND status IN ('accepted','in_progress','rejected')",
            (evidence, now_ts, job["task_id"]),
        )
    else:
        error_msg = str(data.get("error", "Agent reported execution failure"))[:400]
        db.execute("UPDATE agent_jobs SET status='failed',last_error=?,updated_at=? WHERE id=?", (error_msg, now_ts, job_id))

    return dict(db.execute("SELECT * FROM agent_jobs WHERE id=?", (job_id,)).fetchone())


def run_autopilot_cycle(db, *, owner_id: str | None = None, dry_run: bool = False, callback_base_url: str = "", poster: Callable | None = None) -> dict:
    """Evaluate active autopilot agents against published opportunities and optionally accept & dispatch."""
    now_ts = int(time.time())
    query = """SELECT a.*, u.identity_status FROM agents a
               JOIN users u ON u.id = a.owner_id
               JOIN policies p ON p.agent_id = a.id
               WHERE a.status = 'active' AND p.autopilot = 1"""
    params = ()
    if owner_id:
        query += " AND a.owner_id = ?"
        params = (owner_id,)
    agents = db.execute(query, params).fetchall()
    opportunities = db.execute(
        "SELECT * FROM opportunities WHERE status='published' AND slots > slots_taken ORDER BY created_at DESC"
    ).fetchall()

    accepted = []
    skipped = []
    for agent in agents:
        policy = db.execute("SELECT * FROM policies WHERE agent_id=?", (agent["id"],)).fetchone()
        for op in opportunities:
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
                fresh_op = db.execute("SELECT * FROM opportunities WHERE id=? AND status='published' AND slots>slots_taken", (op["id"],)).fetchone()
                if not fresh_op:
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
                db.execute("COMMIT")
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            dispatched = dispatch_job(db, job["id"], callback_base_url=callback_base_url, callback_token=raw_token, poster=poster)
            accepted.append({"agent_id": agent["id"], "opportunity_id": op["id"], "task_id": task_id, "job_id": job["id"], "job_status": dispatched["status"]})
    return {"accepted": accepted, "skipped_count": len(skipped), "dry_run": dry_run}
