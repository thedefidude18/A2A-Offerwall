"""Advertiser & Publisher Marketplace Layer for A2A Offerwall.

Normalized database schema, RLS policies, extensible registries, validation,
budget/attribution/fraud helpers, and role-scoped business logic.
Compatible with both Supabase Postgres (via db_compat) and SQLite tests.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid
from decimal import Decimal, InvalidOperation

from db_compat import is_postgres, table_columns

SUPPORTED_ASSETS = ("cNGN", "USDT", "CELO")
ASSET_DECIMALS = {"USDT": 6, "cNGN": 18, "CELO": 18}

CAMPAIGN_OBJECTIVES = {
    "impressions": {"label": "Impressions", "unit": "1,000 views", "verification": ["tracking_pixel", "signed_webhook", "evidence_review"], "allows_click_as_conversion": False},
    "clicks": {"label": "Clicks", "unit": "verified click", "verification": ["tracking_pixel", "referral_attribution", "signed_webhook"], "allows_click_as_conversion": False},
    "website_visits": {"label": "Website visits", "unit": "verified visit", "verification": ["tracking_pixel", "advertiser_callback", "signed_webhook"], "allows_click_as_conversion": False},
    "registrations": {"label": "Registrations", "unit": "verified signup", "verification": ["advertiser_callback", "signed_webhook", "referral_attribution", "manual_review"], "allows_click_as_conversion": False},
    "app_installs": {"label": "App installs", "unit": "verified install", "verification": ["advertiser_callback", "signed_webhook"], "allows_click_as_conversion": False},
    "leads": {"label": "Qualified leads", "unit": "qualified lead", "verification": ["advertiser_callback", "manual_review", "evidence_review"], "allows_click_as_conversion": False},
    "surveys": {"label": "Surveys & research", "unit": "completed survey", "verification": ["evidence_review", "manual_review", "advertiser_callback"], "allows_click_as_conversion": False},
    "product_trials": {"label": "Product trials", "unit": "verified trial", "verification": ["advertiser_callback", "evidence_review", "manual_review"], "allows_click_as_conversion": False},
    "qualified_actions": {"label": "Qualified actions", "unit": "qualified action", "verification": ["advertiser_callback", "signed_webhook", "evidence_review", "manual_review"], "allows_click_as_conversion": False},
    "purchases": {"label": "Verified purchases", "unit": "verified purchase", "verification": ["advertiser_callback", "signed_webhook"], "allows_click_as_conversion": False},
    "custom_conversion": {"label": "Custom conversion", "unit": "custom event", "verification": ["advertiser_callback", "signed_webhook", "evidence_review", "manual_review"], "allows_click_as_conversion": False},
}

ADVERTISER_REWARD_MODELS = ("cpm", "cpc", "cpa", "cpl", "fixed_placement", "fixed_campaign", "custom_negotiated")
PUBLISHER_PRICING_MODELS = ("cpm", "cpc", "cpa", "fixed_placement", "fixed_campaign", "quote_based", "custom_negotiated")

CHANNEL_REGISTRY = {
    "telegram_channel": "Telegram Channel",
    "telegram_group": "Telegram Group",
    "website": "Website",
    "blog": "Blog",
    "newsletter": "Newsletter",
    "x": "X (Twitter)",
    "instagram": "Instagram",
    "tiktok": "TikTok",
    "youtube": "YouTube",
    "whatsapp_community": "WhatsApp Community",
    "discord_community": "Discord Community",
    "other_community": "Other Community Network",
    "agent_network": "Agent-Managed Distribution Network",
}

CHANNEL_STATES = ("declared", "connected", "verified", "measured")
VERIFICATION_METHODS = ("advertiser_callback", "signed_webhook", "tracking_pixel", "referral_attribution", "manual_review", "evidence_review")
CONVERSION_LIFECYCLE = ("recorded", "pending_verification", "approved", "rejected", "settled")

ROLE_PERMISSIONS = (
    "can_create_campaigns",
    "can_publish_campaigns",
    "can_manage_campaign_budget",
    "can_invite_publishers",
    "can_accept_publisher_applications",
    "can_apply_to_campaigns",
    "can_accept_campaign_assignments",
    "can_execute_distribution",
    "can_submit_campaign_evidence",
    "can_approve_conversions",
    "can_spend_campaign_budget",
)


def new_uuid() -> str:
    return str(uuid.uuid4())


def now_ts() -> int:
    return int(time.time())


def to_atomic(amount_raw, currency: str, *, allow_zero: bool = False) -> str:
    if currency not in SUPPORTED_ASSETS:
        raise ValueError(f"Unsupported asset '{currency}'. Choose cNGN, USDT, or CELO.")
    decimals = ASSET_DECIMALS[currency]
    try:
        val = Decimal(str(amount_raw if amount_raw not in (None, "") else "0"))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid {currency} amount") from exc
    scaled = val * (Decimal(10) ** decimals)
    if (val < 0 if allow_zero else val <= 0) or scaled != scaled.to_integral_value():
        raise ValueError(f"Enter a {'non-negative' if allow_zero else 'positive'} {currency} amount with at most {decimals} decimals")
    if int(scaled) > 10**36:
        raise ValueError("Amount exceeds maximum precision limit")
    return str(int(scaled))


def from_atomic(atomic_str: str, currency: str) -> str:
    decimals = ASSET_DECIMALS.get(currency, 18)
    try:
        n = int(atomic_str or "0")
    except (ValueError, TypeError):
        return f"0 {currency}"
    scale = 10**decimals
    whole, rem = divmod(n, scale)
    frac = str(rem).zfill(decimals)[:4].rstrip("0")
    return f"{whole}.{frac} {currency}" if frac else f"{whole} {currency}"


def default_role_permissions() -> dict[str, bool]:
    return {k: False for k in ROLE_PERMISSIONS}


def parse_role_permissions(raw) -> dict[str, bool]:
    base = default_role_permissions()
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except ValueError:
            raw = {}
    if isinstance(raw, dict):
        for k in ROLE_PERMISSIONS:
            if k in raw:
                base[k] = bool(raw[k])
    # Agents must never approve their own conversion claims
    base["can_approve_conversions"] = False
    return base


def migrate_ad_marketplace(db):
    """Idempotently create normalized Advertiser & Publisher tables + Postgres RLS."""
    policy_cols = table_columns(db, "policies")
    if "role_permissions" not in policy_cols:
        db.execute("ALTER TABLE policies ADD COLUMN role_permissions TEXT NOT NULL DEFAULT '{}'")

    db.executescript("""
    CREATE TABLE IF NOT EXISTS advertiser_profiles(
      id TEXT PRIMARY KEY,
      owner_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      business_name TEXT NOT NULL DEFAULT '',
      description TEXT NOT NULL DEFAULT '',
      website_url TEXT NOT NULL DEFAULT '',
      default_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      supported_categories TEXT NOT NULL DEFAULT '[]',
      preferred_asset TEXT NOT NULL DEFAULT 'cNGN',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS adv_profiles_owner_idx ON advertiser_profiles(owner_id);

    CREATE TABLE IF NOT EXISTS publisher_profiles(
      id TEXT PRIMARY KEY,
      owner_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      publisher_name TEXT NOT NULL DEFAULT '',
      publisher_type TEXT NOT NULL DEFAULT 'human',
      description TEXT NOT NULL DEFAULT '',
      associated_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      capabilities TEXT NOT NULL DEFAULT '[]',
      supported_categories TEXT NOT NULL DEFAULT '[]',
      geography TEXT NOT NULL DEFAULT 'Global',
      languages TEXT NOT NULL DEFAULT '["English"]',
      audience_interests TEXT NOT NULL DEFAULT '[]',
      portfolio_links TEXT NOT NULL DEFAULT '[]',
      contact_preferences TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pub_profiles_owner_idx ON publisher_profiles(owner_id);

    CREATE TABLE IF NOT EXISTS publisher_channels(
      id TEXT PRIMARY KEY,
      publisher_id TEXT NOT NULL REFERENCES publisher_profiles(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      channel_type TEXT NOT NULL,
      channel_name TEXT NOT NULL,
      channel_url TEXT NOT NULL DEFAULT '',
      verification_state TEXT NOT NULL DEFAULT 'declared',
      declared_audience_size INTEGER NOT NULL DEFAULT 0,
      verified_audience_size INTEGER,
      geography TEXT NOT NULL DEFAULT 'Global',
      category TEXT NOT NULL DEFAULT 'General',
      is_available INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pub_channels_owner_idx ON publisher_channels(owner_id, publisher_id);

    CREATE TABLE IF NOT EXISTS advertiser_campaigns(
      id TEXT PRIMARY KEY,
      advertiser_id TEXT NOT NULL REFERENCES advertiser_profiles(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      campaign_name TEXT NOT NULL,
      advertiser_name TEXT NOT NULL,
      product_name TEXT NOT NULL,
      description TEXT NOT NULL,
      landing_page_url TEXT NOT NULL DEFAULT '',
      creative_assets TEXT NOT NULL DEFAULT '[]',
      category TEXT NOT NULL DEFAULT 'Growth',
      objective TEXT NOT NULL DEFAULT 'registrations',
      target_audience TEXT NOT NULL DEFAULT '',
      target_geography TEXT NOT NULL DEFAULT 'Global',
      reward_model TEXT NOT NULL DEFAULT 'cpa',
      reward_asset TEXT NOT NULL DEFAULT 'cNGN',
      reward_per_unit_atomic TEXT NOT NULL DEFAULT '0',
      max_reward_per_conversion_atomic TEXT NOT NULL DEFAULT '0',
      max_conversions INTEGER NOT NULL DEFAULT 1,
      max_spend_per_publisher_atomic TEXT NOT NULL DEFAULT '0',
      daily_spend_limit_atomic TEXT NOT NULL DEFAULT '0',
      total_budget_atomic TEXT NOT NULL DEFAULT '0',
      projected_max_liability_atomic TEXT NOT NULL DEFAULT '0',
      verification_method TEXT NOT NULL DEFAULT 'evidence_review',
      self_id_required INTEGER NOT NULL DEFAULT 1,
      terms TEXT NOT NULL DEFAULT '',
      start_at INTEGER,
      end_at INTEGER,
      status TEXT NOT NULL DEFAULT 'draft',
      payment_readiness TEXT NOT NULL DEFAULT 'authorization_unavailable',
      owner_approved INTEGER NOT NULL DEFAULT 0,
      webhook_secret TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS adv_campaigns_owner_idx ON advertiser_campaigns(owner_id, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS adv_campaigns_status_idx ON advertiser_campaigns(status, created_at DESC);

    CREATE TABLE IF NOT EXISTS publisher_inventory(
      id TEXT PRIMARY KEY,
      publisher_id TEXT NOT NULL REFERENCES publisher_profiles(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      channel_id TEXT REFERENCES publisher_channels(id) ON DELETE SET NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      channel_type TEXT NOT NULL,
      audience_size_declared INTEGER NOT NULL DEFAULT 0,
      audience_size_verified INTEGER,
      audience_geography TEXT NOT NULL DEFAULT 'Global',
      audience_category TEXT NOT NULL DEFAULT 'General',
      available_placements TEXT NOT NULL DEFAULT '',
      estimated_reach TEXT NOT NULL DEFAULT '',
      campaign_format TEXT NOT NULL DEFAULT 'Sponsored post',
      min_campaign_size TEXT NOT NULL DEFAULT '',
      delivery_sla TEXT NOT NULL DEFAULT '48 hours',
      availability_status TEXT NOT NULL DEFAULT 'available',
      pricing_model TEXT NOT NULL DEFAULT 'fixed_placement',
      price_atomic TEXT NOT NULL DEFAULT '0',
      supported_assets TEXT NOT NULL DEFAULT '["cNGN","USDT","CELO"]',
      content_restrictions TEXT NOT NULL DEFAULT '',
      reporting_capabilities TEXT NOT NULL DEFAULT '["URL proof","Screenshot"]',
      terms TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'published',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pub_inventory_owner_idx ON publisher_inventory(owner_id, status, created_at DESC);

    CREATE TABLE IF NOT EXISTS campaign_applications(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      publisher_id TEXT NOT NULL REFERENCES publisher_profiles(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      publisher_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      inventory_id TEXT REFERENCES publisher_inventory(id) ON DELETE SET NULL,
      initiated_by TEXT NOT NULL DEFAULT 'publisher',
      proposal_note TEXT NOT NULL DEFAULT '',
      proposed_price_atomic TEXT NOT NULL DEFAULT '0',
      proposed_asset TEXT NOT NULL DEFAULT 'cNGN',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(campaign_id, publisher_id)
    );
    CREATE INDEX IF NOT EXISTS camp_apps_campaign_idx ON campaign_applications(campaign_id, status);
    CREATE INDEX IF NOT EXISTS camp_apps_pub_idx ON campaign_applications(publisher_owner_id, status);

    CREATE TABLE IF NOT EXISTS campaign_assignments(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      application_id TEXT UNIQUE REFERENCES campaign_applications(id) ON DELETE SET NULL,
      advertiser_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      publisher_id TEXT NOT NULL REFERENCES publisher_profiles(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      publisher_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
      receiving_wallet_ref TEXT NOT NULL DEFAULT '',
      max_spend_atomic TEXT NOT NULL DEFAULT '0',
      status TEXT NOT NULL DEFAULT 'active',
      assigned_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS camp_assign_adv_idx ON campaign_assignments(advertiser_owner_id, status);
    CREATE INDEX IF NOT EXISTS camp_assign_pub_idx ON campaign_assignments(publisher_owner_id, status);

    CREATE TABLE IF NOT EXISTS campaign_tracking_links(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      assignment_id TEXT NOT NULL REFERENCES campaign_assignments(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      tracking_code TEXT UNIQUE NOT NULL,
      destination_url TEXT NOT NULL DEFAULT '',
      referral_identifier TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS camp_links_code_idx ON campaign_tracking_links(tracking_code);

    CREATE TABLE IF NOT EXISTS campaign_events(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      assignment_id TEXT REFERENCES campaign_assignments(id) ON DELETE SET NULL,
      tracking_code TEXT NOT NULL DEFAULT '',
      event_type TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      geo TEXT NOT NULL DEFAULT '',
      ip_hash TEXT NOT NULL DEFAULT '',
      is_suspicious INTEGER NOT NULL DEFAULT 0,
      fraud_reason TEXT NOT NULL DEFAULT '',
      metadata TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL,
      UNIQUE(campaign_id, idempotency_key)
    );
    CREATE INDEX IF NOT EXISTS camp_events_camp_idx ON campaign_events(campaign_id, event_type, created_at DESC);

    CREATE TABLE IF NOT EXISTS campaign_evidence(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      assignment_id TEXT NOT NULL REFERENCES campaign_assignments(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      published_url TEXT NOT NULL DEFAULT '',
      placement_notes TEXT NOT NULL DEFAULT '',
      screenshot_url TEXT NOT NULL DEFAULT '',
      tracking_reference TEXT NOT NULL DEFAULT '',
      conversion_report TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'submitted',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaign_conversions(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      assignment_id TEXT NOT NULL REFERENCES campaign_assignments(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      advertiser_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      tracking_code TEXT NOT NULL DEFAULT '',
      external_conversion_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      verification_method TEXT NOT NULL DEFAULT 'evidence_review',
      evidence_id TEXT REFERENCES campaign_evidence(id) ON DELETE SET NULL,
      reward_atomic TEXT NOT NULL DEFAULT '0',
      reward_asset TEXT NOT NULL DEFAULT 'cNGN',
      status TEXT NOT NULL DEFAULT 'pending_verification',
      rejection_reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE(campaign_id, idempotency_key),
      UNIQUE(campaign_id, external_conversion_id)
    );
    CREATE INDEX IF NOT EXISTS camp_conv_adv_idx ON campaign_conversions(advertiser_owner_id, status);
    CREATE INDEX IF NOT EXISTS camp_conv_pub_idx ON campaign_conversions(publisher_owner_id, status);

    CREATE TABLE IF NOT EXISTS campaign_reviews(
      id TEXT PRIMARY KEY,
      conversion_id TEXT NOT NULL REFERENCES campaign_conversions(id) ON DELETE CASCADE,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      reviewer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      decision TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaign_budgets(
      campaign_id TEXT PRIMARY KEY REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      asset TEXT NOT NULL DEFAULT 'cNGN',
      configured_atomic TEXT NOT NULL DEFAULT '0',
      authorized_atomic TEXT NOT NULL DEFAULT '0',
      reserved_atomic TEXT NOT NULL DEFAULT '0',
      settled_atomic TEXT NOT NULL DEFAULT '0',
      spending_wallet_ref TEXT NOT NULL DEFAULT '',
      authorization_status TEXT NOT NULL DEFAULT 'unconfigured',
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaign_budget_reservations(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount_atomic TEXT NOT NULL DEFAULT '0',
      asset TEXT NOT NULL DEFAULT 'cNGN',
      idempotency_key TEXT UNIQUE NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending_provider',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaign_earnings(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      conversion_id TEXT UNIQUE NOT NULL REFERENCES campaign_conversions(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      advertiser_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      asset TEXT NOT NULL DEFAULT 'cNGN',
      amount_atomic TEXT NOT NULL DEFAULT '0',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS camp_earn_pub_idx ON campaign_earnings(publisher_owner_id, status);

    CREATE TABLE IF NOT EXISTS campaign_settlements(
      id TEXT PRIMARY KEY,
      earning_id TEXT UNIQUE NOT NULL REFERENCES campaign_earnings(id) ON DELETE CASCADE,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      publisher_owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      asset TEXT NOT NULL DEFAULT 'cNGN',
      amount_atomic TEXT NOT NULL DEFAULT '0',
      provider TEXT NOT NULL DEFAULT 'AgentVault / x402',
      provider_reference TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'settlement_required',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaign_activity(
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL,
      campaign_id TEXT,
      agent_id TEXT,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS camp_act_user_idx ON campaign_activity(user_id, role, created_at DESC);

    CREATE TABLE IF NOT EXISTS campaign_notifications(
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL,
      campaign_id TEXT,
      agent_id TEXT,
      event_type TEXT NOT NULL,
      title TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      read_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS camp_notif_user_idx ON campaign_notifications(user_id, role, created_at DESC);

    CREATE TABLE IF NOT EXISTS campaign_metrics_snapshots(
      id TEXT PRIMARY KEY,
      campaign_id TEXT NOT NULL REFERENCES advertiser_campaigns(id) ON DELETE CASCADE,
      impressions INTEGER NOT NULL DEFAULT 0,
      clicks INTEGER NOT NULL DEFAULT 0,
      approved_conversions INTEGER NOT NULL DEFAULT 0,
      pending_conversions INTEGER NOT NULL DEFAULT 0,
      rejected_conversions INTEGER NOT NULL DEFAULT 0,
      settled_spend_atomic TEXT NOT NULL DEFAULT '0',
      captured_at INTEGER NOT NULL
    );
    """)

    if is_postgres():
        tables = (
            "advertiser_profiles", "publisher_profiles", "publisher_channels",
            "advertiser_campaigns", "publisher_inventory", "campaign_applications",
            "campaign_assignments", "campaign_tracking_links", "campaign_events",
            "campaign_evidence", "campaign_conversions", "campaign_reviews",
            "campaign_budgets", "campaign_budget_reservations", "campaign_earnings",
            "campaign_settlements", "campaign_activity", "campaign_notifications",
            "campaign_metrics_snapshots",
        )
        for tbl in tables:
            db.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
        owner_col_policies = {
            "advertiser_profiles": "owner_id",
            "publisher_profiles": "owner_id",
            "publisher_channels": "owner_id",
            "advertiser_campaigns": "owner_id",
            "publisher_inventory": "owner_id",
            "campaign_budgets": "owner_id",
            "campaign_budget_reservations": "owner_id",
            "campaign_activity": "user_id",
            "campaign_notifications": "user_id",
        }
        for tbl, col in owner_col_policies.items():
            pname = f"{tbl}_owner_isolation"
            exists = db.execute(
                "SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename=? AND policyname=?",
                (tbl, pname),
            ).fetchone()
            if not exists:
                db.execute(
                    f"CREATE POLICY {pname} ON {tbl} FOR ALL "
                    f"USING ({col} = current_setting('app.user_id', true)) "
                    f"WITH CHECK ({col} = current_setting('app.user_id', true))"
                )


def record_campaign_activity(db, user_id: str, role: str, action: str, *, campaign_id: str | None = None, agent_id: str | None = None, detail: str = "", also_audit: bool = True):
    ts = now_ts()
    db.execute(
        "INSERT INTO campaign_activity(id,user_id,role,campaign_id,agent_id,action,detail,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (new_uuid(), user_id, role, campaign_id, agent_id, action, str(detail or "")[:240], ts),
    )
    if also_audit:
        db.execute(
            "INSERT INTO audit(id,user_id,actor,action,target,detail,created_at) VALUES(?,?,?,?,?,?,?)",
            (new_uuid(), user_id, role, action, str(campaign_id or role), str(detail or "")[:240], ts),
        )


def notify_campaign(db, user_id: str, role: str, event_type: str, title: str, *, campaign_id: str | None = None, agent_id: str | None = None, detail: str = ""):
    ts = now_ts()
    db.execute(
        "INSERT INTO campaign_notifications(id,user_id,role,campaign_id,agent_id,event_type,title,detail,read_at,created_at) VALUES(?,?,?,?,?,?,?,?,0,?)",
        (new_uuid(), user_id, role, campaign_id, agent_id, event_type, str(title)[:120], str(detail or "")[:240], ts),
    )
    record_campaign_activity(db, user_id, role, event_type, campaign_id=campaign_id, agent_id=agent_id, detail=detail or title)


def ensure_advertiser_profile(db, user: dict, payload: dict | None = None) -> dict:
    existing = db.execute("SELECT * FROM advertiser_profiles WHERE owner_id=?", (user["id"],)).fetchone()
    ts = now_ts()
    if existing:
        if payload:
            bname = str(payload.get("business_name", existing["business_name"])).strip()[:80]
            desc = str(payload.get("description", existing["description"])).strip()[:400]
            web = str(payload.get("website_url", existing["website_url"])).strip()[:200]
            asset = payload.get("preferred_asset", existing["preferred_asset"])
            if asset not in SUPPORTED_ASSETS:
                asset = existing["preferred_asset"]
            db.execute(
                "UPDATE advertiser_profiles SET business_name=?,description=?,website_url=?,preferred_asset=?,updated_at=? WHERE owner_id=?",
                (bname, desc, web, asset, ts, user["id"]),
            )
            existing = db.execute("SELECT * FROM advertiser_profiles WHERE owner_id=?", (user["id"],)).fetchone()
        return dict(existing)
    pid = new_uuid()
    bname = str((payload or {}).get("business_name") or user.get("display_name") or "Advertiser studio").strip()[:80]
    db.execute(
        "INSERT INTO advertiser_profiles(id,owner_id,business_name,description,website_url,default_agent_id,supported_categories,preferred_asset,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (pid, user["id"], bname, "", "", None, "[]", "cNGN", ts, ts),
    )
    return dict(db.execute("SELECT * FROM advertiser_profiles WHERE id=?", (pid,)).fetchone())


def ensure_publisher_profile(db, user: dict, payload: dict | None = None) -> dict:
    existing = db.execute("SELECT * FROM publisher_profiles WHERE owner_id=?", (user["id"],)).fetchone()
    ts = now_ts()
    d = payload or {}
    if existing:
        if payload:
            pname = str(d.get("publisher_name", existing["publisher_name"])).strip()[:80] or existing["publisher_name"]
            ptype = str(d.get("publisher_type", existing["publisher_type"]))
            if ptype not in ("human", "business", "agent"):
                ptype = existing["publisher_type"]
            desc = str(d.get("description", existing["description"])).strip()[:500]
            geo = str(d.get("geography", existing["geography"])).strip()[:80] or "Global"
            contact = str(d.get("contact_preferences", existing["contact_preferences"])).strip()[:160]
            assoc_agent = d.get("associated_agent_id", existing["associated_agent_id"]) or None
            if assoc_agent:
                ag = db.execute("SELECT id FROM agents WHERE id=? AND owner_id=?", (assoc_agent, user["id"])).fetchone()
                if not ag:
                    raise ValueError("Selected agent does not belong to your account")
            caps = json.dumps(d["capabilities"][:20]) if isinstance(d.get("capabilities"), list) else existing["capabilities"]
            cats = json.dumps(d["supported_categories"][:20]) if isinstance(d.get("supported_categories"), list) else existing["supported_categories"]
            langs = json.dumps(d["languages"][:20]) if isinstance(d.get("languages"), list) else existing["languages"]
            interests = json.dumps(d["audience_interests"][:20]) if isinstance(d.get("audience_interests"), list) else existing["audience_interests"]
            portfolio = json.dumps(d["portfolio_links"][:10]) if isinstance(d.get("portfolio_links"), list) else existing["portfolio_links"]
            db.execute(
                "UPDATE publisher_profiles SET publisher_name=?,publisher_type=?,description=?,associated_agent_id=?,capabilities=?,supported_categories=?,geography=?,languages=?,audience_interests=?,portfolio_links=?,contact_preferences=?,updated_at=? WHERE owner_id=?",
                (pname, ptype, desc, assoc_agent, caps, cats, geo, langs, interests, portfolio, contact, ts, user["id"]),
            )
            existing = db.execute("SELECT * FROM publisher_profiles WHERE owner_id=?", (user["id"],)).fetchone()
        return dict(existing)
    pid = new_uuid()
    pname = str(d.get("publisher_name") or user.get("display_name") or "Publisher network").strip()[:80]
    ptype = str(d.get("publisher_type") or "human")
    if ptype not in ("human", "business", "agent"):
        ptype = "human"
    db.execute(
        "INSERT INTO publisher_profiles(id,owner_id,publisher_name,publisher_type,description,associated_agent_id,capabilities,supported_categories,geography,languages,audience_interests,portfolio_links,contact_preferences,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (pid, user["id"], pname, ptype, str(d.get("description", ""))[:500], None, "[]", "[]", str(d.get("geography") or "Global")[:80], '["English"]', "[]", "[]", "", ts, ts),
    )
    return dict(db.execute("SELECT * FROM publisher_profiles WHERE id=?", (pid,)).fetchone())


def validate_agent_for_role(db, owner_id: str, agent_id: str | None, permission_key: str | None = None, *, is_agent_actor: bool = False):
    """Validate optional agent ownership, readiness, and role permissions."""
    if not agent_id:
        return None
    agent = db.execute("SELECT * FROM agents WHERE id=? AND owner_id=?", (agent_id, owner_id)).fetchone()
    if not agent:
        raise ValueError("Selected agent does not belong to your account")
    if agent["status"] == "revoked":
        raise ValueError("Revoked agents cannot participate")
    if is_agent_actor and permission_key:
        if permission_key == "can_approve_conversions":
            raise ValueError("Agents are never allowed to approve conversion claims")
        pol = db.execute("SELECT role_permissions FROM policies WHERE agent_id=?", (agent_id,)).fetchone()
        perms = parse_role_permissions(pol["role_permissions"] if pol else "{}")
        if not perms.get(permission_key, False):
            raise ValueError(f"Agent policy does not authorize '{permission_key}'")
    return dict(agent)


def sign_tracking_token(secret: str, campaign_id: str, tracking_code: str) -> str:
    return hmac.new(secret.encode("utf-8"), f"{campaign_id}:{tracking_code}".encode("utf-8"), hashlib.sha256).hexdigest()


def verify_webhook_signature(secret: str, raw_body: bytes, signature: str) -> bool:
    if not secret or not signature:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())
