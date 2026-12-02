"""Database-persisted Referral layer and Rewards points engine."""
from __future__ import annotations

import secrets
import time

REWARD_RULES = {
    "agent_created": {"points": 100, "label": "Create an agent"},
    "offer_created": {"points": 150, "label": "Publish an offer"},
    "offer_participated": {"points": 75, "label": "Participate in an offer"},
    "referral_signup": {"points": 250, "label": "Refer a new user"},
    "referred_welcome": {"points": 50, "label": "Referral welcome bonus"},
}


def migrate_rewards(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS referral_codes(
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      code TEXT UNIQUE NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS referrals(
      id TEXT PRIMARY KEY,
      referrer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      referred_user_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      referral_code TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'qualified',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS referrals_referrer_idx ON referrals(referrer_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS reward_events(
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      event_type TEXT NOT NULL,
      points INTEGER NOT NULL,
      reference_id TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE(user_id,event_type,reference_id)
    );
    CREATE INDEX IF NOT EXISTS reward_events_user_idx ON reward_events(user_id,created_at DESC);
    """)


def ensure_referral_code(db, user_id: str) -> str:
    row = db.execute("SELECT code FROM referral_codes WHERE user_id=?", (user_id,)).fetchone()
    if row:
        return row["code"]
    stamp = int(time.time())
    for _ in range(5):
        code = "A2A-" + secrets.token_hex(3).upper()
        try:
            db.execute(
                "INSERT INTO referral_codes(user_id,code,created_at) VALUES(?,?,?)",
                (user_id, code, stamp),
            )
            return code
        except Exception:
            existing = db.execute("SELECT code FROM referral_codes WHERE user_id=?", (user_id,)).fetchone()
            if existing:
                return existing["code"]
    raise RuntimeError("Could not allocate a unique referral code")


def award_points(db, user_id: str, event_type: str, reference_id: str, detail: str = "") -> int:
    rule = REWARD_RULES.get(event_type)
    if not rule or not user_id or not reference_id:
        return 0
    points = int(rule["points"])
    stamp = int(time.time())
    cur = db.execute(
        "INSERT OR IGNORE INTO reward_events(id,user_id,event_type,points,reference_id,detail,created_at) VALUES(?,?,?,?,?,?,?)",
        (secrets.token_urlsafe(12), user_id, event_type, points, str(reference_id), detail[:200], stamp),
    )
    if getattr(cur, "rowcount", 0) > 0:
        db.execute(
            "INSERT INTO audit(id,user_id,actor,action,target,detail,created_at) VALUES(?,?,?,?,?,?,?)",
            (secrets.token_urlsafe(12), user_id, "rewards", f"reward.{event_type}", str(reference_id), f"+{points} pts · {detail[:180]}", stamp),
        )
        return points
    return 0


def apply_referral_code(db, referred_user_id: str, raw_code: str) -> dict | None:
    code = str(raw_code or "").strip().upper()
    if not code:
        return None
    ref_row = db.execute("SELECT user_id, code FROM referral_codes WHERE UPPER(code)=?", (code,)).fetchone()
    if not ref_row:
        raise ValueError("Referral code was not found")
    referrer_id = ref_row["user_id"]
    if referrer_id == referred_user_id:
        raise ValueError("You cannot use your own referral code")
    already = db.execute("SELECT id, referral_code FROM referrals WHERE referred_user_id=?", (referred_user_id,)).fetchone()
    if already:
        return {"already_referred": True, "referral_code": already["referral_code"]}
    stamp = int(time.time())
    rid = secrets.token_urlsafe(12)
    db.execute(
        "INSERT INTO referrals(id,referrer_id,referred_user_id,referral_code,status,created_at) VALUES(?,?,?,?,'qualified',?)",
        (rid, referrer_id, referred_user_id, ref_row["code"], stamp),
    )
    award_points(db, referrer_id, "referral_signup", referred_user_id, f"Referred user via {ref_row['code']}")
    award_points(db, referred_user_id, "referred_welcome", rid, f"Joined via {ref_row['code']}")
    return {"already_referred": False, "referral_code": ref_row["code"], "referrer_id": referrer_id}


def rewards_summary(db, user_id: str, base_url: str = "") -> dict:
    code = ensure_referral_code(db, user_id)
    total_row = db.execute("SELECT coalesce(sum(points),0) total FROM reward_events WHERE user_id=?", (user_id,)).fetchone()
    by_type_rows = db.execute(
        "SELECT event_type, count(*) cnt, coalesce(sum(points),0) pts FROM reward_events WHERE user_id=? GROUP BY event_type",
        (user_id,),
    ).fetchall()
    breakdown = {r["event_type"]: {"count": int(r["cnt"]), "points": int(r["pts"])} for r in by_type_rows}
    referrals = db.execute(
        """SELECT r.id, r.status, r.created_at, coalesce(p.display_name, 'Member') display_name
           FROM referrals r LEFT JOIN profiles p ON p.user_id = r.referred_user_id
           WHERE r.referrer_id=? ORDER BY r.created_at DESC LIMIT 50""",
        (user_id,),
    ).fetchall()
    referred_by = db.execute("SELECT referral_code, created_at FROM referrals WHERE referred_user_id=?", (user_id,)).fetchone()
    history = db.execute(
        "SELECT id, event_type, points, reference_id, detail, created_at FROM reward_events WHERE user_id=? ORDER BY created_at DESC LIMIT 50",
        (user_id,),
    ).fetchall()
    return {
        "total_points": int(total_row["total"] if total_row else 0),
        "referral_code": code,
        "referral_link": f"{base_url.rstrip('/')}/r/{code}" if base_url else f"/r/{code}",
        "referrals_count": len(referrals),
        "referred_by": dict(referred_by) if referred_by else None,
        "breakdown": breakdown,
        "referrals": [dict(r) for r in referrals],
        "history": [dict(h) for h in history],
        "rules": [{"event_type": k, **v} for k, v in REWARD_RULES.items()],
    }
