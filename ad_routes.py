"""API route handlers for the Advertiser & Publisher Marketplace Layer."""
from __future__ import annotations

import hashlib
import json
import secrets
from urllib.parse import parse_qs

from ad_marketplace import (
    ADVERTISER_REWARD_MODELS,
    CAMPAIGN_OBJECTIVES,
    CHANNEL_REGISTRY,
    PUBLISHER_PRICING_MODELS,
    ROLE_PERMISSIONS,
    SUPPORTED_ASSETS,
    VERIFICATION_METHODS,
    ensure_advertiser_profile,
    ensure_publisher_profile,
    from_atomic,
    new_uuid,
    notify_campaign,
    now_ts,
    record_campaign_activity,
    sign_tracking_token,
    to_atomic,
    validate_agent_for_role,
    verify_webhook_signature,
)
from rewards import award_points


def _safe_json_list(raw) -> list:
    if isinstance(raw, list):
        return raw
    try:
        val = json.loads(raw or "[]")
        return val if isinstance(val, list) else []
    except ValueError:
        return []


def _parse_int(val, default: int = 0, *, minimum: int = 0, maximum: int = 10_000_000) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, n))


def _check_agent_wallet_ready(db, agent_id: str | None) -> tuple[bool, str]:
    if not agent_id:
        return True, "owner_direct"
    w = db.execute("SELECT provisioning_status, wallet_reference FROM agent_wallets WHERE agent_id=? AND provider='Altana'", (agent_id,)).fetchone()
    if not w or w["provisioning_status"] not in ("provisioned", "passkey_created"):
        return False, "Altana wallet not provisioned"
    return True, w["wallet_reference"] or "provisioned"


def _budget_summary_for_campaign(db, campaign: dict) -> dict:
    b = db.execute("SELECT * FROM campaign_budgets WHERE campaign_id=?", (campaign["id"],)).fetchone()
    asset = campaign["reward_asset"]
    if not b:
        return {
            "asset": asset,
            "configured_atomic": campaign["total_budget_atomic"],
            "authorized_atomic": "0",
            "reserved_atomic": "0",
            "settled_atomic": "0",
            "remaining_authorized_atomic": "0",
            "authorization_status": "unconfigured",
            "configured_display": from_atomic(campaign["total_budget_atomic"], asset),
            "authorized_display": from_atomic("0", asset),
            "reserved_display": from_atomic("0", asset),
            "settled_display": from_atomic("0", asset),
            "remaining_display": from_atomic("0", asset),
        }
    auth_i = int(b["authorized_atomic"] or "0")
    res_i = int(b["reserved_atomic"] or "0")
    set_i = int(b["settled_atomic"] or "0")
    rem_i = max(0, auth_i - res_i - set_i)
    return {
        "asset": asset,
        "configured_atomic": b["configured_atomic"],
        "authorized_atomic": b["authorized_atomic"],
        "reserved_atomic": b["reserved_atomic"],
        "settled_atomic": b["settled_atomic"],
        "remaining_authorized_atomic": str(rem_i),
        "authorization_status": b["authorization_status"],
        "spending_wallet_ref": b["spending_wallet_ref"],
        "configured_display": from_atomic(b["configured_atomic"], asset),
        "authorized_display": from_atomic(b["authorized_atomic"], asset),
        "reserved_display": from_atomic(b["reserved_atomic"], asset),
        "settled_display": from_atomic(b["settled_atomic"], asset),
        "remaining_display": from_atomic(str(rem_i), asset),
    }


def _campaign_metrics(db, campaign_id: str) -> dict:
    impr = db.execute("SELECT count(*) c FROM campaign_events WHERE campaign_id=? AND event_type='impression' AND is_suspicious=0", (campaign_id,)).fetchone()["c"]
    clicks = db.execute("SELECT count(*) c FROM campaign_events WHERE campaign_id=? AND event_type IN ('click','visit') AND is_suspicious=0", (campaign_id,)).fetchone()["c"]
    conv_rows = db.execute("SELECT status, count(*) c FROM campaign_conversions WHERE campaign_id=? GROUP BY status", (campaign_id,)).fetchall()
    counts = {r["status"]: r["c"] for r in conv_rows}
    approved = counts.get("approved", 0) + counts.get("settled", 0)
    pending = counts.get("pending_verification", 0) + counts.get("recorded", 0)
    rejected = counts.get("rejected", 0)
    ctr = round((clicks / impr) * 100, 2) if impr > 0 else 0.0
    conv_rate = round((approved / clicks) * 100, 2) if clicks > 0 else 0.0
    return {
        "impressions": impr,
        "clicks": clicks,
        "ctr_percent": ctr,
        "approved_conversions": approved,
        "pending_conversions": pending,
        "rejected_conversions": rejected,
        "settled_conversions": counts.get("settled", 0),
        "conversion_rate_percent": conv_rate,
    }


def handle_public_ad_route(handler, db, path: str, method: str, query_str: str, api_error_cls):
    """Handle public/webhook campaign tracking & signed conversion callbacks."""
    if path == "/api/ad-marketplace/registries" and method == "GET":
        readiness = handler.tracks.readiness()
        handler.send_json({
            "supported_assets": list(SUPPORTED_ASSETS),
            "objectives": CAMPAIGN_OBJECTIVES,
            "advertiser_reward_models": list(ADVERTISER_REWARD_MODELS),
            "publisher_pricing_models": list(PUBLISHER_PRICING_MODELS),
            "channels": CHANNEL_REGISTRY,
            "verification_methods": list(VERIFICATION_METHODS),
            "role_permissions": list(ROLE_PERMISSIONS),
            "payment_adapter": readiness.get("payments", {}),
        })
        return True

    parts = path.split("/")
    if len(parts) == 5 and parts[1] == "api" and parts[2] == "campaigns" and parts[4] == "tracking-events" and method == "POST":
        cid = parts[3]
        d = handler.body()
        tcode = str(d.get("tracking_code", "")).strip()
        etype = str(d.get("event_type", "click")).strip().lower()
        idem = str(d.get("idempotency_key", "")).strip()[:120]
        if etype not in ("impression", "click", "visit"):
            raise api_error_cls(400, "event_type must be impression, click, or visit")
        if not tcode or not idem:
            raise api_error_cls(400, "tracking_code and idempotency_key are required")
        camp = db.execute("SELECT * FROM advertiser_campaigns WHERE id=?", (cid,)).fetchone()
        if not camp or camp["status"] != "published":
            raise api_error_cls(404, "Active campaign not found")
        ts = now_ts()
        if camp["end_at"] and int(camp["end_at"]) < ts:
            raise api_error_cls(409, "Campaign has expired")
        link = db.execute("SELECT * FROM campaign_tracking_links WHERE campaign_id=? AND tracking_code=? AND status='active'", (cid, tcode)).fetchone()
        if not link:
            raise api_error_cls(403, "Invalid tracking identifier")
        dup = db.execute("SELECT id FROM campaign_events WHERE campaign_id=? AND idempotency_key=?", (cid, idem)).fetchone()
        if dup:
            handler.send_json({"id": dup["id"], "duplicate": True, "counted_as_conversion": False})
            return True
        geo = str(d.get("geo", "")).strip()[:64]
        ip_raw = str(handler.headers.get("X-Forwarded-For", handler.client_address[0] if handler.client_address else "")).split(",")[0].strip()
        ip_hash = hashlib.sha256(f"{cid}:{ip_raw}".encode("utf-8")).hexdigest()[:24] if ip_raw else ""
        recent_same_ip = 0
        if ip_hash:
            recent_same_ip = db.execute(
                "SELECT count(*) c FROM campaign_events WHERE campaign_id=? AND ip_hash=? AND created_at>?",
                (cid, ip_hash, ts - 60),
            ).fetchone()["c"]
        suspicious = 1 if recent_same_ip >= 20 else 0
        fraud_reason = "rate_limit_exceeded" if suspicious else ""
        if camp["target_geography"] and camp["target_geography"].lower() != "global" and geo and geo.lower() != camp["target_geography"].lower():
            suspicious = 1
            fraud_reason = "geography_mismatch"
        eid = new_uuid()
        db.execute(
            "INSERT INTO campaign_events(id,campaign_id,assignment_id,tracking_code,event_type,idempotency_key,geo,ip_hash,is_suspicious,fraud_reason,metadata,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, cid, link["assignment_id"], tcode, etype, idem, geo, ip_hash, suspicious, fraud_reason, json.dumps(d.get("metadata", {}))[:500], ts),
        )
        handler.send_json({"id": eid, "event_type": etype, "suspicious": bool(suspicious), "counted_as_conversion": False}, 201)
        return True

    if len(parts) == 5 and parts[1] == "api" and parts[2] == "campaigns" and parts[4] == "conversions" and method == "POST":
        cid = parts[3]
        raw = getattr(handler, "_last_raw_body", None)
        d = handler.body()
        camp = db.execute("SELECT * FROM advertiser_campaigns WHERE id=?", (cid,)).fetchone()
        if not camp:
            raise api_error_cls(404, "Campaign not found")
        sig = handler.headers.get("X-Campaign-Signature", "")
        user = handler.current_user(db)
        authed_advertiser = bool(user and user["id"] == camp["owner_id"])
        raw_bytes = raw if isinstance(raw, bytes) else json.dumps(d, separators=(",", ":")).encode("utf-8")
        if not authed_advertiser and not verify_webhook_signature(camp["webhook_secret"], raw_bytes, sig):
            raise api_error_cls(403, "Invalid campaign webhook signature or unauthorized caller")
        if camp["status"] != "published":
            raise api_error_cls(409, "Campaign is not active")
        ts = now_ts()
        if camp["end_at"] and int(camp["end_at"]) < ts:
            raise api_error_cls(409, "Campaign has expired")
        tcode = str(d.get("tracking_code", "")).strip()
        ext_id = str(d.get("external_conversion_id", "")).strip()[:120]
        idem = str(d.get("idempotency_key", ext_id)).strip()[:120]
        method_used = str(d.get("verification_method", camp["verification_method"] or "advertiser_callback")).strip()
        if method_used not in VERIFICATION_METHODS:
            raise api_error_cls(400, "Unsupported verification_method")
        if not tcode or not ext_id or not idem:
            raise api_error_cls(400, "tracking_code, external_conversion_id, and idempotency_key are required")
        link = db.execute("SELECT * FROM campaign_tracking_links WHERE campaign_id=? AND tracking_code=? AND status='active'", (cid, tcode)).fetchone()
        if not link:
            raise api_error_cls(403, "Invalid tracking identifier")
        assign = db.execute("SELECT * FROM campaign_assignments WHERE id=? AND status='active'", (link["assignment_id"],)).fetchone()
        if not assign:
            raise api_error_cls(409, "Publisher assignment is not active")
        dup = db.execute("SELECT id,status FROM campaign_conversions WHERE campaign_id=? AND (idempotency_key=? OR external_conversion_id=?)", (cid, idem, ext_id)).fetchone()
        if dup:
            handler.send_json({"id": dup["id"], "status": dup["status"], "duplicate": True})
            return True
        conv_count = db.execute("SELECT count(*) c FROM campaign_conversions WHERE campaign_id=? AND status IN ('pending_verification','approved','settled')", (cid,)).fetchone()["c"]
        if conv_count >= int(camp["max_conversions"] or 1):
            raise api_error_cls(409, "Campaign conversion cap reached")
        reward_atomic = str(camp["max_reward_per_conversion_atomic"] or camp["reward_per_unit_atomic"] or "0")
        pub_spent = sum(
            int(r["reward_atomic"] or "0")
            for r in db.execute("SELECT reward_atomic FROM campaign_conversions WHERE assignment_id=? AND status IN ('pending_verification','approved','settled')", (assign["id"],)).fetchall()
        )
        max_pub = int(camp["max_spend_per_publisher_atomic"] or "0")
        if max_pub > 0 and pub_spent + int(reward_atomic) > max_pub:
            raise api_error_cls(409, "Publisher spend cap reached for this campaign")
        conv_id = new_uuid()
        db.execute(
            "INSERT INTO campaign_conversions(id,campaign_id,assignment_id,publisher_owner_id,advertiser_owner_id,tracking_code,external_conversion_id,idempotency_key,verification_method,evidence_id,reward_atomic,reward_asset,status,rejection_reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (conv_id, cid, assign["id"], assign["publisher_owner_id"], camp["owner_id"], tcode, ext_id, idem, method_used, None, reward_atomic, camp["reward_asset"], "pending_verification", "", ts, ts),
        )
        db.execute(
            "INSERT INTO campaign_earnings(id,campaign_id,conversion_id,publisher_owner_id,advertiser_owner_id,asset,amount_atomic,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (new_uuid(), cid, conv_id, assign["publisher_owner_id"], camp["owner_id"], camp["reward_asset"], reward_atomic, "pending", ts, ts),
        )
        notify_campaign(db, camp["owner_id"], "advertiser", "conversion.pending", f"Conversion pending review ({camp['campaign_name']})", campaign_id=cid, detail=f"Ref {ext_id}")
        handler.send_json({"id": conv_id, "status": "pending_verification"}, 201)
        return True

    return False


def handle_authed_ad_route(handler, db, user: dict, path: str, method: str, query_str: str, api_error_cls) -> bool:
    """Handle authenticated Advertiser, Publisher, and Campaign lifecycle routes."""
    qs = parse_qs(query_str or "")
    parts = path.split("/")

    # ---------------- ADVERTISER ----------------
    if path == "/api/advertiser/overview" and method == "GET":
        ensure_advertiser_profile(db, user)
        campaigns = db.execute("SELECT * FROM advertiser_campaigns WHERE owner_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()
        total = len(campaigns)
        active = sum(1 for c in campaigns if c["status"] == "published")
        drafts = sum(1 for c in campaigns if c["status"] == "draft")
        totals_by_asset = {}
        impressions = clicks = approved = pending = rejected = 0
        for c in campaigns:
            asset = c["reward_asset"]
            b = _budget_summary_for_campaign(db, dict(c))
            slot = totals_by_asset.setdefault(asset, {"configured": 0, "authorized": 0, "reserved": 0, "settled": 0, "remaining": 0})
            slot["configured"] += int(b["configured_atomic"])
            slot["authorized"] += int(b["authorized_atomic"])
            slot["reserved"] += int(b["reserved_atomic"])
            slot["settled"] += int(b["settled_atomic"])
            slot["remaining"] += int(b["remaining_authorized_atomic"])
            m = _campaign_metrics(db, c["id"])
            impressions += m["impressions"]
            clicks += m["clicks"]
            approved += m["approved_conversions"]
            pending += m["pending_conversions"]
            rejected += m["rejected_conversions"]
        budget_display = {
            a: {
                "configured": from_atomic(str(v["configured"]), a),
                "authorized": from_atomic(str(v["authorized"]), a),
                "reserved": from_atomic(str(v["reserved"]), a),
                "settled": from_atomic(str(v["settled"]), a),
                "remaining": from_atomic(str(v["remaining"]), a),
            }
            for a, v in totals_by_asset.items()
        }
        handler.send_json({
            "total_campaigns": total,
            "active_campaigns": active,
            "draft_campaigns": drafts,
            "budgets_by_asset": budget_display,
            "impressions": impressions,
            "clicks": clicks,
            "approved_conversions": approved,
            "pending_conversions": pending,
            "rejected_conversions": rejected,
            "payment_adapter": handler.tracks.readiness().get("payments", {}),
        })
        return True

    if path == "/api/advertiser/campaigns" and method == "GET":
        rows = db.execute("SELECT * FROM advertiser_campaigns WHERE owner_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["budget"] = _budget_summary_for_campaign(db, d)
            d["metrics"] = _campaign_metrics(db, d["id"])
            out.append(d)
        handler.send_json(out)
        return True

    if path == "/api/advertiser/campaigns" and method == "POST":
        d = handler.body()
        prof = ensure_advertiser_profile(db, user, {"business_name": d.get("advertiser_name") or user.get("display_name")})
        cname = str(d.get("campaign_name", "")).strip()[:120]
        aname = str(d.get("advertiser_name") or prof["business_name"] or "Advertiser studio").strip()[:80]
        pname = str(d.get("product_name", "")).strip()[:120]
        desc = str(d.get("description", "")).strip()[:2000]
        landing = str(d.get("landing_page_url", "")).strip()[:300]
        cat = str(d.get("category", "Growth")).strip()[:40]
        obj = str(d.get("objective", "registrations")).strip()
        rmodel = str(d.get("reward_model", "cpa")).strip()
        asset = str(d.get("reward_asset", "cNGN")).strip()
        save_draft = bool(d.get("save_as_draft", False))
        agent_id = d.get("agent_id") or None
        is_agent_actor = bool(d.get("is_agent_actor", False))

        if not cname or not pname or not desc:
            raise api_error_cls(400, "Campaign name, product name, and description are required")
        if landing and not landing.startswith(("https://", "http://")):
            raise api_error_cls(400, "Landing page URL must start with https:// or http://")
        if obj not in CAMPAIGN_OBJECTIVES:
            raise api_error_cls(400, "Unsupported campaign objective")
        if rmodel not in ADVERTISER_REWARD_MODELS:
            raise api_error_cls(400, "Unsupported reward model")
        if asset not in SUPPORTED_ASSETS:
            raise api_error_cls(400, "Supported reward assets are cNGN, USDT, and CELO")

        vmethod = str(d.get("verification_method") or CAMPAIGN_OBJECTIVES[obj]["verification"][0])
        if vmethod not in VERIFICATION_METHODS:
            raise api_error_cls(400, "Unsupported verification method")

        try:
            validate_agent_for_role(db, user["id"], agent_id, "can_create_campaigns", is_agent_actor=is_agent_actor)
            if not save_draft and is_agent_actor:
                validate_agent_for_role(db, user["id"], agent_id, "can_publish_campaigns", is_agent_actor=True)
            reward_per_unit_atomic = to_atomic(d.get("reward_per_conversion", "1"), asset)
            max_conv = _parse_int(d.get("max_conversions", 1), 1, minimum=1, maximum=1_000_000)
            total_budget_atomic = to_atomic(d.get("total_budget") or (int(reward_per_unit_atomic) * max_conv) / (10 ** (6 if asset == "USDT" else 18)), asset)
            max_per_pub_atomic = to_atomic(d.get("max_spend_per_publisher", 0), asset, allow_zero=True)
            daily_limit_atomic = to_atomic(d.get("daily_spend_limit", 0), asset, allow_zero=True)
        except ValueError as exc:
            raise api_error_cls(400, str(exc))

        projected_liability = str(int(reward_per_unit_atomic) * max_conv)
        if int(total_budget_atomic) < int(reward_per_unit_atomic):
            raise api_error_cls(400, "Total budget must cover at least one conversion reward")

        if not save_draft and user.get("identity_status") != "verified":
            raise api_error_cls(403, "Complete Self ID verification before publishing an advertiser campaign")

        status = "draft" if save_draft else "published"
        pay_ready = "ready" if handler.tracks.readiness().get("payments", {}).get("configured") else "authorization_unavailable"
        cid = new_uuid()
        ts = now_ts()
        creatives = json.dumps(d.get("creative_assets", [])[:10]) if isinstance(d.get("creative_assets"), list) else "[]"
        db.execute(
            """INSERT INTO advertiser_campaigns(
              id,advertiser_id,owner_id,agent_id,campaign_name,advertiser_name,product_name,description,
              landing_page_url,creative_assets,category,objective,target_audience,target_geography,
              reward_model,reward_asset,reward_per_unit_atomic,max_reward_per_conversion_atomic,
              max_conversions,max_spend_per_publisher_atomic,daily_spend_limit_atomic,total_budget_atomic,
              projected_max_liability_atomic,verification_method,self_id_required,terms,start_at,end_at,
              status,payment_readiness,owner_approved,webhook_secret,created_at,updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                cid, prof["id"], user["id"], agent_id, cname, aname, pname, desc,
                landing, creatives, cat, obj, str(d.get("target_audience", ""))[:240], str(d.get("target_geography", "Global"))[:80],
                rmodel, asset, reward_per_unit_atomic, reward_per_unit_atomic,
                max_conv, max_per_pub_atomic, daily_limit_atomic, total_budget_atomic,
                projected_liability, vmethod, 1, str(d.get("terms", ""))[:1000],
                d.get("start_at") or ts, d.get("end_at"), status, pay_ready,
                0 if is_agent_actor else 1, secrets.token_hex(24), ts, ts,
            ),
        )
        _, wallet_ref = _check_agent_wallet_ready(db, agent_id)
        db.execute(
            "INSERT INTO campaign_budgets(campaign_id,owner_id,asset,configured_atomic,authorized_atomic,reserved_atomic,settled_atomic,spending_wallet_ref,authorization_status,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (cid, user["id"], asset, total_budget_atomic, "0", "0", "0", wallet_ref, pay_ready, ts),
        )
        record_campaign_activity(db, user["id"], "advertiser", f"campaign.{status}", campaign_id=cid, agent_id=agent_id, detail=cname)
        if status == "published":
            notify_campaign(db, user["id"], "advertiser", "campaign.published", f"Campaign published: {cname}", campaign_id=cid, agent_id=agent_id, detail=f"Budget {from_atomic(total_budget_atomic, asset)} ({pay_ready})")
            award_points(db, user["id"], "offer_created", cid, f"Campaign: {cname}")
        handler.send_json({
            "id": cid,
            "status": status,
            "payment_readiness": pay_ready,
            "projected_max_liability_display": from_atomic(projected_liability, asset),
        }, 201)
        return True

    if path == "/api/advertiser/publishers" and method == "GET":
        ch_filter = (qs.get("channel_type", [""])[0] or "").strip()
        geo_filter = (qs.get("geography", [""])[0] or "").strip().lower()
        cat_filter = (qs.get("category", [""])[0] or "").strip().lower()
        q = (qs.get("q", [""])[0] or "").strip().lower()
        verified_only = qs.get("verified_only", [""])[0] == "1"

        profiles = db.execute(
            """SELECT p.*, u.identity_status owner_identity_status
               FROM publisher_profiles p JOIN users u ON u.id=p.owner_id
               ORDER BY p.updated_at DESC LIMIT 100"""
        ).fetchall()
        results = []
        for p in profiles:
            channels = [dict(c) for c in db.execute("SELECT * FROM publisher_channels WHERE publisher_id=?", (p["id"],)).fetchall()]
            offers = [dict(o) for o in db.execute("SELECT * FROM publisher_inventory WHERE publisher_id=? AND status='published'", (p["id"],)).fetchall()]
            if ch_filter and not any(c["channel_type"] == ch_filter for c in channels) and not any(o["channel_type"] == ch_filter for o in offers):
                continue
            if geo_filter and geo_filter not in (p["geography"] or "").lower():
                continue
            if cat_filter and cat_filter not in (p["supported_categories"] or "").lower() and not any(cat_filter in (o["audience_category"] or "").lower() for o in offers):
                continue
            if verified_only and not any(c["verification_state"] == "verified" for c in channels):
                continue
            if q and q not in f"{p['publisher_name']} {p['description']} {p['geography']}".lower() and not any(q in f"{o['title']} {o['description']}".lower() for o in offers):
                continue
            settled_count = db.execute("SELECT count(*) c FROM campaign_earnings WHERE publisher_owner_id=? AND status='settled'", (p["owner_id"],)).fetchone()["c"]
            approved_count = db.execute("SELECT count(*) c FROM campaign_conversions WHERE publisher_owner_id=? AND status IN ('approved','settled')", (p["owner_id"],)).fetchone()["c"]
            d = dict(p)
            d["channels"] = channels
            d["offers"] = offers
            d["approved_conversions"] = approved_count
            d["settled_payouts"] = settled_count
            results.append(d)
        handler.send_json(results)
        return True

    if path == "/api/advertiser/notifications" and method == "GET":
        rows = db.execute("SELECT * FROM campaign_notifications WHERE user_id=? AND role='advertiser' ORDER BY created_at DESC LIMIT 50", (user["id"],)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    if path == "/api/advertiser/activity" and method == "GET":
        rows = db.execute("SELECT * FROM campaign_activity WHERE user_id=? AND role='advertiser' ORDER BY created_at DESC LIMIT 50", (user["id"],)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    if len(parts) >= 5 and parts[1] == "api" and parts[2] == "advertiser" and parts[3] == "campaigns":
        cid = parts[4]
        camp = db.execute("SELECT * FROM advertiser_campaigns WHERE id=? AND owner_id=?", (cid, user["id"])).fetchone()
        if not camp:
            raise api_error_cls(404, "Campaign not found")
        if len(parts) == 5 and method == "GET":
            apps = [dict(r) for r in db.execute(
                """SELECT a.*, p.publisher_name, p.publisher_type, p.geography, u.identity_status publisher_identity_status
                   FROM campaign_applications a
                   JOIN publisher_profiles p ON p.id=a.publisher_id
                   JOIN users u ON u.id=a.publisher_owner_id
                   WHERE a.campaign_id=? ORDER BY a.created_at DESC""",
                (cid,),
            ).fetchall()]
            assigns = [dict(r) for r in db.execute(
                """SELECT s.*, p.publisher_name, l.tracking_code
                   FROM campaign_assignments s
                   JOIN publisher_profiles p ON p.id=s.publisher_id
                   LEFT JOIN campaign_tracking_links l ON l.assignment_id=s.id
                   WHERE s.campaign_id=? ORDER BY s.assigned_at DESC""",
                (cid,),
            ).fetchall()]
            convs = [dict(r) for r in db.execute(
                """SELECT c.*, e.published_url, e.placement_notes, e.screenshot_url, e.tracking_reference, e.conversion_report, p.publisher_name
                   FROM campaign_conversions c
                   LEFT JOIN campaign_evidence e ON e.id=c.evidence_id
                   LEFT JOIN publisher_profiles p ON p.owner_id=c.publisher_owner_id
                   WHERE c.campaign_id=? ORDER BY c.created_at DESC""",
                (cid,),
            ).fetchall()]
            d = dict(camp)
            d["budget"] = _budget_summary_for_campaign(db, d)
            d["metrics"] = _campaign_metrics(db, cid)
            d["applications"] = apps
            d["assignments"] = assigns
            d["conversions"] = convs
            handler.send_json(d)
            return True

        if len(parts) == 5 and method == "PATCH":
            if camp["status"] not in ("draft", "paused"):
                raise api_error_cls(409, "Pause the campaign before editing")
            d = handler.body()
            if d.get("is_agent_actor"):
                try:
                    validate_agent_for_role(db, user["id"], camp["agent_id"], "can_manage_campaign_budget", is_agent_actor=True)
                except ValueError as exc:
                    raise api_error_cls(403, str(exc))
            cname = str(d.get("campaign_name", camp["campaign_name"])).strip()[:120]
            desc = str(d.get("description", camp["description"])).strip()[:2000]
            landing = str(d.get("landing_page_url", camp["landing_page_url"])).strip()[:300]
            ts = now_ts()
            db.execute("UPDATE advertiser_campaigns SET campaign_name=?,description=?,landing_page_url=?,updated_at=? WHERE id=? AND owner_id=?", (cname, desc, landing, ts, cid, user["id"]))
            record_campaign_activity(db, user["id"], "advertiser", "campaign.updated", campaign_id=cid, detail=cname)
            handler.send_json({"id": cid, "updated": True})
            return True

        if len(parts) == 6 and method == "POST":
            action = parts[5]
            ts = now_ts()
            if action == "publish":
                if user.get("identity_status") != "verified":
                    raise api_error_cls(403, "Complete Self ID verification before publishing")
                db.execute("UPDATE advertiser_campaigns SET status='published',owner_approved=1,updated_at=? WHERE id=? AND owner_id=?", (ts, cid, user["id"]))
                notify_campaign(db, user["id"], "advertiser", "campaign.published", f"Campaign published: {camp['campaign_name']}", campaign_id=cid)
                award_points(db, user["id"], "offer_created", cid, f"Campaign: {camp['campaign_name']}")
                handler.send_json({"id": cid, "status": "published"})
                return True
            if action == "pause":
                db.execute("UPDATE advertiser_campaigns SET status='paused',updated_at=? WHERE id=? AND owner_id=?", (ts, cid, user["id"]))
                record_campaign_activity(db, user["id"], "advertiser", "campaign.paused", campaign_id=cid, detail=camp["campaign_name"])
                handler.send_json({"id": cid, "status": "paused"})
                return True
            if action == "resume":
                db.execute("UPDATE advertiser_campaigns SET status='published',updated_at=? WHERE id=? AND owner_id=?", (ts, cid, user["id"]))
                record_campaign_activity(db, user["id"], "advertiser", "campaign.resumed", campaign_id=cid, detail=camp["campaign_name"])
                handler.send_json({"id": cid, "status": "published"})
                return True
            if action == "end":
                db.execute("UPDATE advertiser_campaigns SET status='ended',updated_at=? WHERE id=? AND owner_id=?", (ts, cid, user["id"]))
                record_campaign_activity(db, user["id"], "advertiser", "campaign.ended", campaign_id=cid, detail=camp["campaign_name"])
                handler.send_json({"id": cid, "status": "ended"})
                return True
            if action == "duplicate":
                new_id = new_uuid()
                db.execute(
                    """INSERT INTO advertiser_campaigns(
                      id,advertiser_id,owner_id,agent_id,campaign_name,advertiser_name,product_name,description,
                      landing_page_url,creative_assets,category,objective,target_audience,target_geography,
                      reward_model,reward_asset,reward_per_unit_atomic,max_reward_per_conversion_atomic,
                      max_conversions,max_spend_per_publisher_atomic,daily_spend_limit_atomic,total_budget_atomic,
                      projected_max_liability_atomic,verification_method,self_id_required,terms,start_at,end_at,
                      status,payment_readiness,owner_approved,webhook_secret,created_at,updated_at
                    ) SELECT ?,advertiser_id,owner_id,agent_id,?,advertiser_name,product_name,description,
                      landing_page_url,creative_assets,category,objective,target_audience,target_geography,
                      reward_model,reward_asset,reward_per_unit_atomic,max_reward_per_conversion_atomic,
                      max_conversions,max_spend_per_publisher_atomic,daily_spend_limit_atomic,total_budget_atomic,
                      projected_max_liability_atomic,verification_method,self_id_required,terms,start_at,end_at,
                      'draft',payment_readiness,0,?,?,? FROM advertiser_campaigns WHERE id=?""",
                    (new_id, f"{camp['campaign_name']} (Copy)"[:120], secrets.token_hex(24), ts, ts, cid),
                )
                db.execute(
                    "INSERT INTO campaign_budgets(campaign_id,owner_id,asset,configured_atomic,authorized_atomic,reserved_atomic,settled_atomic,spending_wallet_ref,authorization_status,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (new_id, user["id"], camp["reward_asset"], camp["total_budget_atomic"], "0", "0", "0", "", camp["payment_readiness"], ts),
                )
                handler.send_json({"id": new_id, "status": "draft"}, 201)
                return True
            if action == "invite":
                d = handler.body()
                pub_id = str(d.get("publisher_id", "")).strip()
                pub = db.execute("SELECT * FROM publisher_profiles WHERE id=?", (pub_id,)).fetchone()
                if not pub:
                    raise api_error_cls(404, "Publisher not found")
                if pub["owner_id"] == user["id"]:
                    raise api_error_cls(400, "Cannot invite your own publisher profile to your own campaign")
                existing = db.execute("SELECT id FROM campaign_applications WHERE campaign_id=? AND publisher_id=?", (cid, pub_id)).fetchone()
                if existing:
                    raise api_error_cls(409, "Publisher already applied or invited")
                aid = new_uuid()
                db.execute(
                    "INSERT INTO campaign_applications(id,campaign_id,publisher_id,publisher_owner_id,publisher_agent_id,inventory_id,initiated_by,proposal_note,proposed_price_atomic,proposed_asset,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (aid, cid, pub_id, pub["owner_id"], pub["associated_agent_id"], d.get("inventory_id"), "advertiser", str(d.get("note", ""))[:400], camp["reward_per_unit_atomic"], camp["reward_asset"], "invited", ts, ts),
                )
                notify_campaign(db, pub["owner_id"], "publisher", "campaign.invited", f"Campaign invitation: {camp['campaign_name']}", campaign_id=cid, detail=camp["advertiser_name"])
                handler.send_json({"id": aid, "status": "invited"}, 201)
                return True

        if len(parts) == 6 and parts[5] == "analytics" and method == "GET":
            m = _campaign_metrics(db, cid)
            by_pub = db.execute(
                """SELECT s.id assignment_id, p.publisher_name,
                   (SELECT count(*) FROM campaign_events e WHERE e.assignment_id=s.id AND e.event_type='impression' AND e.is_suspicious=0) impressions,
                   (SELECT count(*) FROM campaign_events e WHERE e.assignment_id=s.id AND e.event_type IN ('click','visit') AND e.is_suspicious=0) clicks,
                   (SELECT count(*) FROM campaign_conversions c WHERE c.assignment_id=s.id AND c.status IN ('approved','settled')) approved_conversions
                   FROM campaign_assignments s JOIN publisher_profiles p ON p.id=s.publisher_id
                   WHERE s.campaign_id=?""",
                (cid,),
            ).fetchall()
            handler.send_json({**m, "budget": _budget_summary_for_campaign(db, dict(camp)), "by_publisher": [dict(r) for r in by_pub]})
            return True

        if len(parts) == 8 and parts[5] == "applications" and parts[7] in ("approve", "reject") and method == "POST":
            app_id = parts[6]
            decision = parts[7]
            app_row = db.execute("SELECT * FROM campaign_applications WHERE id=? AND campaign_id=?", (app_id, cid)).fetchone()
            if not app_row:
                raise api_error_cls(404, "Application not found")
            ts = now_ts()
            if decision == "reject":
                db.execute("UPDATE campaign_applications SET status='rejected',updated_at=? WHERE id=?", (ts, app_id))
                notify_campaign(db, app_row["publisher_owner_id"], "publisher", "application.rejected", f"Application declined for {camp['campaign_name']}", campaign_id=cid)
                handler.send_json({"id": app_id, "status": "rejected"})
                return True
            if user.get("identity_status") != "verified":
                raise api_error_cls(403, "Complete Self ID verification before approving publishers")
            db.execute("UPDATE campaign_applications SET status='approved',updated_at=? WHERE id=?", (ts, app_id))
            existing_assign = db.execute("SELECT id FROM campaign_assignments WHERE application_id=?", (app_id,)).fetchone()
            if existing_assign:
                handler.send_json({"id": app_id, "status": "approved", "assignment_id": existing_assign["id"]})
                return True
            assign_id = new_uuid()
            _, wallet_ref = _check_agent_wallet_ready(db, app_row["publisher_agent_id"])
            db.execute(
                "INSERT INTO campaign_assignments(id,campaign_id,application_id,advertiser_owner_id,publisher_id,publisher_owner_id,publisher_agent_id,receiving_wallet_ref,max_spend_atomic,status,assigned_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (assign_id, cid, app_id, user["id"], app_row["publisher_id"], app_row["publisher_owner_id"], app_row["publisher_agent_id"], wallet_ref, camp["max_spend_per_publisher_atomic"], "active", ts, ts),
            )
            tcode = f"a2a_{secrets.token_hex(6)}"
            db.execute(
                "INSERT INTO campaign_tracking_links(id,campaign_id,assignment_id,publisher_owner_id,tracking_code,destination_url,referral_identifier,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (new_uuid(), cid, assign_id, app_row["publisher_owner_id"], tcode, camp["landing_page_url"], sign_tracking_token(camp["webhook_secret"] or cid, cid, tcode)[:16], "active", ts),
            )
            notify_campaign(db, app_row["publisher_owner_id"], "publisher", "application.approved", f"Approved for {camp['campaign_name']}", campaign_id=cid, detail=f"Tracking code: {tcode}")
            handler.send_json({"id": app_id, "status": "approved", "assignment_id": assign_id, "tracking_code": tcode})
            return True

    # ---------------- PUBLISHER ----------------
    if path == "/api/publisher/overview" and method == "GET":
        prof = ensure_publisher_profile(db, user)
        active_offers = db.execute("SELECT count(*) c FROM publisher_inventory WHERE owner_id=? AND status='published'", (user["id"],)).fetchone()["c"]
        pending_apps = db.execute("SELECT count(*) c FROM campaign_applications WHERE publisher_owner_id=? AND status IN ('pending','invited')", (user["id"],)).fetchone()["c"]
        active_assigns = db.execute("SELECT count(*) c FROM campaign_assignments WHERE publisher_owner_id=? AND status='active'", (user["id"],)).fetchone()["c"]
        deliveries = db.execute("SELECT count(*) c FROM campaign_evidence WHERE publisher_owner_id=?", (user["id"],)).fetchone()["c"]
        pending_rev = db.execute("SELECT count(*) c FROM campaign_conversions WHERE publisher_owner_id=? AND status='pending_verification'", (user["id"],)).fetchone()["c"]
        approved_conv = db.execute("SELECT count(*) c FROM campaign_conversions WHERE publisher_owner_id=? AND status IN ('approved','settled')", (user["id"],)).fetchone()["c"]
        earn_rows = db.execute("SELECT asset, status, amount_atomic FROM campaign_earnings WHERE publisher_owner_id=?", (user["id"],)).fetchall()
        totals = {}
        for r in earn_rows:
            slot = totals.setdefault(r["asset"], {"pending": 0, "approved": 0, "settled": 0, "rejected": 0})
            if r["status"] in slot:
                slot[r["status"]] += int(r["amount_atomic"] or "0")
        earnings_display = {
            a: {k: from_atomic(str(v), a) for k, v in vals.items()}
            for a, vals in totals.items()
        }
        handler.send_json({
            "profile": prof,
            "active_offers": active_offers,
            "pending_applications": pending_apps,
            "active_assignments": active_assigns,
            "completed_deliveries": deliveries,
            "pending_reviews": pending_rev,
            "approved_conversions": approved_conv,
            "earnings_by_asset": earnings_display,
        })
        return True

    if path == "/api/publisher/profile" and method == "GET":
        prof = ensure_publisher_profile(db, user)
        channels = [dict(c) for c in db.execute("SELECT * FROM publisher_channels WHERE owner_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()]
        handler.send_json({**prof, "channels": channels})
        return True

    if path == "/api/publisher/profile" and method in ("POST", "PATCH"):
        try:
            prof = ensure_publisher_profile(db, user, handler.body())
        except ValueError as exc:
            raise api_error_cls(400, str(exc))
        record_campaign_activity(db, user["id"], "publisher", "publisher.profile_updated", detail=prof["publisher_name"])
        handler.send_json(prof)
        return True

    if path == "/api/publisher/channels" and method == "POST":
        prof = ensure_publisher_profile(db, user)
        d = handler.body()
        ctype = str(d.get("channel_type", "")).strip()
        cname = str(d.get("channel_name", "")).strip()[:80]
        curl = str(d.get("channel_url", "")).strip()[:240]
        if ctype not in CHANNEL_REGISTRY:
            raise api_error_cls(400, "Unsupported distribution channel type")
        if not cname:
            raise api_error_cls(400, "Channel name is required")
        ts = now_ts()
        chid = new_uuid()
        # Never claim verified merely because URL was entered
        db.execute(
            "INSERT INTO publisher_channels(id,publisher_id,owner_id,channel_type,channel_name,channel_url,verification_state,declared_audience_size,verified_audience_size,geography,category,is_available,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (chid, prof["id"], user["id"], ctype, cname, curl, "declared", _parse_int(d.get("declared_audience_size", 0)), None, str(d.get("geography", "Global"))[:80], str(d.get("category", "General"))[:60], 1, ts, ts),
        )
        handler.send_json({"id": chid, "verification_state": "declared"}, 201)
        return True

    if path == "/api/publisher/offers" and method == "GET":
        rows = db.execute("SELECT * FROM publisher_inventory WHERE owner_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    if path == "/api/publisher/offers" and method == "POST":
        d = handler.body()
        prof = ensure_publisher_profile(db, user, {"publisher_name": d.get("publisher_name") or user.get("display_name")})
        title = str(d.get("title", "")).strip()[:120]
        desc = str(d.get("description", "")).strip()[:2000]
        ctype = str(d.get("channel_type", "telegram_channel")).strip()
        pmodel = str(d.get("pricing_model", "fixed_placement")).strip()
        asset = str(d.get("asset", "cNGN")).strip()
        save_draft = bool(d.get("save_as_draft", False))
        agent_id = d.get("agent_id") or None
        if not title or not desc:
            raise api_error_cls(400, "Offer title and description are required")
        if ctype not in CHANNEL_REGISTRY:
            raise api_error_cls(400, "Unsupported channel type")
        if pmodel not in PUBLISHER_PRICING_MODELS:
            raise api_error_cls(400, "Unsupported pricing model")
        if asset not in SUPPORTED_ASSETS:
            raise api_error_cls(400, "Choose cNGN, USDT, or CELO")
        try:
            validate_agent_for_role(db, user["id"], agent_id)
            price_atomic = to_atomic(d.get("price_amount", 0), asset, allow_zero=(pmodel in ("quote_based", "custom_negotiated")))
        except ValueError as exc:
            raise api_error_cls(400, str(exc))
        if not save_draft and user.get("identity_status") != "verified":
            raise api_error_cls(403, "Complete Self ID verification before publishing a distribution offer")
        ts = now_ts()
        oid = new_uuid()
        status = "draft" if save_draft else "published"
        db.execute(
            """INSERT INTO publisher_inventory(
              id,publisher_id,owner_id,agent_id,channel_id,title,description,channel_type,
              audience_size_declared,audience_size_verified,audience_geography,audience_category,
              available_placements,estimated_reach,campaign_format,min_campaign_size,delivery_sla,
              availability_status,pricing_model,price_atomic,supported_assets,content_restrictions,
              reporting_capabilities,terms,status,created_at,updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                oid, prof["id"], user["id"], agent_id, d.get("channel_id") or None, title, desc, ctype,
                _parse_int(d.get("audience_size_declared", 0)), None,
                str(d.get("audience_geography", prof["geography"]))[:80], str(d.get("audience_category", "General"))[:60],
                str(d.get("available_placements", "1 placement / week"))[:120], str(d.get("estimated_reach", "Declared only"))[:80],
                str(d.get("campaign_format", "Sponsored post"))[:80], str(d.get("min_campaign_size", ""))[:80],
                str(d.get("delivery_sla", "48 hours"))[:60], "available", pmodel, price_atomic,
                json.dumps([asset]), str(d.get("content_restrictions", ""))[:240],
                json.dumps(["URL proof", "Tracking link"]), str(d.get("terms", ""))[:500], status, ts, ts,
            ),
        )
        record_campaign_activity(db, user["id"], "publisher", f"inventory.{status}", agent_id=agent_id, detail=title)
        if status == "published":
            award_points(db, user["id"], "offer_created", oid, f"Distribution: {title}")
        handler.send_json({"id": oid, "status": status}, 201)
        return True

    if len(parts) == 5 and parts[1] == "api" and parts[2] == "publisher" and parts[3] == "offers":
        oid = parts[4]
        row = db.execute("SELECT * FROM publisher_inventory WHERE id=? AND owner_id=?", (oid, user["id"])).fetchone()
        if not row:
            raise api_error_cls(404, "Distribution offer not found")
        if method == "DELETE":
            if row["status"] != "draft":
                raise api_error_cls(409, "Only draft distribution offers can be deleted")
            db.execute("DELETE FROM publisher_inventory WHERE id=? AND owner_id=?", (oid, user["id"]))
            handler.send_json({"deleted": True})
            return True
        if method == "PATCH":
            d = handler.body()
            ts = now_ts()
            new_status = d.get("status", row["status"])
            if new_status not in ("draft", "published", "paused"):
                raise api_error_cls(400, "Invalid status")
            if new_status == "published" and user.get("identity_status") != "verified":
                raise api_error_cls(403, "Complete Self ID verification before publishing")
            avail = d.get("availability_status", row["availability_status"])
            db.execute("UPDATE publisher_inventory SET status=?,availability_status=?,title=?,updated_at=? WHERE id=? AND owner_id=?", (new_status, avail, str(d.get("title", row["title"]))[:120], ts, oid, user["id"]))
            handler.send_json({"id": oid, "status": new_status})
            return True

    if path == "/api/publisher/campaigns" and method == "GET":
        cat = (qs.get("category", [""])[0] or "").strip().lower()
        rmodel = (qs.get("reward_model", [""])[0] or "").strip()
        asset = (qs.get("asset", [""])[0] or "").strip()
        geo = (qs.get("geography", [""])[0] or "").strip().lower()
        q = (qs.get("q", [""])[0] or "").strip().lower()
        prof = ensure_publisher_profile(db, user)
        rows = db.execute("SELECT * FROM advertiser_campaigns WHERE status='published' ORDER BY created_at DESC LIMIT 100").fetchall()
        out = []
        for r in rows:
            if cat and cat not in (r["category"] or "").lower():
                continue
            if rmodel and r["reward_model"] != rmodel:
                continue
            if asset and r["reward_asset"] != asset:
                continue
            if geo and geo not in (r["target_geography"] or "").lower():
                continue
            if q and q not in f"{r['campaign_name']} {r['product_name']} {r['description']}".lower():
                continue
            d = dict(r)
            d.pop("webhook_secret", None)
            app_row = db.execute("SELECT id, status, initiated_by FROM campaign_applications WHERE campaign_id=? AND publisher_id=?", (r["id"], prof["id"])).fetchone()
            d["my_application"] = dict(app_row) if app_row else None
            d["reward_display"] = from_atomic(r["reward_per_unit_atomic"], r["reward_asset"])
            d["budget_display"] = from_atomic(r["total_budget_atomic"], r["reward_asset"])
            out.append(d)
        handler.send_json(out)
        return True

    if len(parts) == 6 and parts[1] == "api" and parts[2] == "publisher" and parts[3] == "campaigns" and parts[5] in ("apply", "accept", "decline") and method == "POST":
        cid = parts[4]
        action = parts[5]
        camp = db.execute("SELECT * FROM advertiser_campaigns WHERE id=? AND status='published'", (cid,)).fetchone()
        if not camp:
            raise api_error_cls(404, "Published campaign not found")
        if camp["owner_id"] == user["id"]:
            raise api_error_cls(400, "Cannot apply to your own campaign")
        prof = ensure_publisher_profile(db, user)
        d = handler.body()
        ts = now_ts()
        if action == "apply":
            if user.get("identity_status") != "verified":
                raise api_error_cls(403, "Complete Self ID verification before applying to campaigns")
            agent_id = d.get("agent_id") or prof.get("associated_agent_id")
            try:
                validate_agent_for_role(db, user["id"], agent_id, "can_apply_to_campaigns", is_agent_actor=bool(d.get("is_agent_actor")))
            except ValueError as exc:
                raise api_error_cls(403, str(exc))
            dup = db.execute("SELECT id FROM campaign_applications WHERE campaign_id=? AND publisher_id=?", (cid, prof["id"])).fetchone()
            if dup:
                raise api_error_cls(409, "Already applied or invited to this campaign")
            aid = new_uuid()
            db.execute(
                "INSERT INTO campaign_applications(id,campaign_id,publisher_id,publisher_owner_id,publisher_agent_id,inventory_id,initiated_by,proposal_note,proposed_price_atomic,proposed_asset,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (aid, cid, prof["id"], user["id"], agent_id, d.get("inventory_id"), "publisher", str(d.get("proposal_note", ""))[:400], camp["reward_per_unit_atomic"], camp["reward_asset"], "pending", ts, ts),
            )
            notify_campaign(db, camp["owner_id"], "advertiser", "application.received", f"New publisher application: {prof['publisher_name']}", campaign_id=cid, detail=camp["campaign_name"])
            award_points(db, user["id"], "offer_participated", aid, f"Applied: {camp['campaign_name']}")
            handler.send_json({"id": aid, "status": "pending"}, 201)
            return True

        inv = db.execute("SELECT * FROM campaign_applications WHERE campaign_id=? AND publisher_id=? AND status='invited'", (cid, prof["id"])).fetchone()
        if not inv:
            raise api_error_cls(404, "No pending invitation found")
        if action == "decline":
            db.execute("UPDATE campaign_applications SET status='declined',updated_at=? WHERE id=?", (ts, inv["id"]))
            handler.send_json({"id": inv["id"], "status": "declined"})
            return True
        if user.get("identity_status") != "verified":
            raise api_error_cls(403, "Complete Self ID verification before accepting invitations")
        db.execute("UPDATE campaign_applications SET status='approved',updated_at=? WHERE id=?", (ts, inv["id"]))
        assign_id = new_uuid()
        tcode = f"a2a_{secrets.token_hex(6)}"
        db.execute(
            "INSERT INTO campaign_assignments(id,campaign_id,application_id,advertiser_owner_id,publisher_id,publisher_owner_id,publisher_agent_id,receiving_wallet_ref,max_spend_atomic,status,assigned_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (assign_id, cid, inv["id"], camp["owner_id"], prof["id"], user["id"], inv["publisher_agent_id"], "", camp["max_spend_per_publisher_atomic"], "active", ts, ts),
        )
        db.execute(
            "INSERT INTO campaign_tracking_links(id,campaign_id,assignment_id,publisher_owner_id,tracking_code,destination_url,referral_identifier,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (new_uuid(), cid, assign_id, user["id"], tcode, camp["landing_page_url"], sign_tracking_token(camp["webhook_secret"] or cid, cid, tcode)[:16], "active", ts),
        )
        notify_campaign(db, camp["owner_id"], "advertiser", "invitation.accepted", f"{prof['publisher_name']} accepted invitation", campaign_id=cid)
        handler.send_json({"assignment_id": assign_id, "tracking_code": tcode, "status": "active"})
        return True

    if path == "/api/publisher/assignments" and method == "GET":
        rows = db.execute(
            """SELECT s.*, c.campaign_name, c.advertiser_name, c.reward_asset, c.reward_per_unit_atomic, c.objective, l.tracking_code
               FROM campaign_assignments s
               JOIN advertiser_campaigns c ON c.id=s.campaign_id
               LEFT JOIN campaign_tracking_links l ON l.assignment_id=s.id
               WHERE s.publisher_owner_id=? ORDER BY s.assigned_at DESC""",
            (user["id"],),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence"] = [dict(e) for e in db.execute("SELECT * FROM campaign_evidence WHERE assignment_id=? ORDER BY created_at DESC", (r["id"],)).fetchall()]
            d["reward_display"] = from_atomic(r["reward_per_unit_atomic"], r["reward_asset"])
            out.append(d)
        handler.send_json(out)
        return True

    if len(parts) == 6 and parts[1] == "api" and parts[2] == "publisher" and parts[3] == "assignments" and parts[5] == "submit" and method == "POST":
        assign_id = parts[4]
        assign = db.execute("SELECT * FROM campaign_assignments WHERE id=? AND publisher_owner_id=?", (assign_id, user["id"])).fetchone()
        if not assign:
            raise api_error_cls(404, "Assignment not found")
        camp = db.execute("SELECT * FROM advertiser_campaigns WHERE id=?", (assign["campaign_id"],)).fetchone()
        d = handler.body()
        pub_url = str(d.get("published_url", "")).strip()[:400]
        notes = str(d.get("placement_notes", "")).strip()[:1000]
        shot = str(d.get("screenshot_url", "")).strip()[:400]
        tref = str(d.get("tracking_reference", "")).strip()[:120]
        report = str(d.get("conversion_report", "")).strip()[:1000]
        if not pub_url and not notes and not report:
            raise api_error_cls(400, "Provide a published URL, placement notes, or delivery report")
        if d.get("is_agent_actor"):
            try:
                validate_agent_for_role(db, user["id"], assign["publisher_agent_id"], "can_submit_campaign_evidence", is_agent_actor=True)
            except ValueError as exc:
                raise api_error_cls(403, str(exc))
        ts = now_ts()
        ev_id = new_uuid()
        db.execute(
            "INSERT INTO campaign_evidence(id,campaign_id,assignment_id,publisher_owner_id,published_url,placement_notes,screenshot_url,tracking_reference,conversion_report,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (ev_id, camp["id"], assign_id, user["id"], pub_url, notes, shot, tref, report, "submitted", ts),
        )
        conv_id = new_uuid()
        link = db.execute("SELECT tracking_code FROM campaign_tracking_links WHERE assignment_id=? LIMIT 1", (assign_id,)).fetchone()
        tcode = link["tracking_code"] if link else ""
        reward_atomic = str(camp["reward_per_unit_atomic"] or "0")
        db.execute(
            "INSERT INTO campaign_conversions(id,campaign_id,assignment_id,publisher_owner_id,advertiser_owner_id,tracking_code,external_conversion_id,idempotency_key,verification_method,evidence_id,reward_atomic,reward_asset,status,rejection_reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (conv_id, camp["id"], assign_id, user["id"], camp["owner_id"], tcode, ev_id, f"ev:{ev_id}", "evidence_review", ev_id, reward_atomic, camp["reward_asset"], "pending_verification", "", ts, ts),
        )
        db.execute(
            "INSERT INTO campaign_earnings(id,campaign_id,conversion_id,publisher_owner_id,advertiser_owner_id,asset,amount_atomic,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (new_uuid(), camp["id"], conv_id, user["id"], camp["owner_id"], camp["reward_asset"], reward_atomic, "pending", ts, ts),
        )
        notify_campaign(db, camp["owner_id"], "advertiser", "delivery.submitted", f"Delivery proof submitted for {camp['campaign_name']}", campaign_id=camp["id"], detail=pub_url or notes[:80])
        handler.send_json({"evidence_id": ev_id, "conversion_id": conv_id, "status": "pending_verification"}, 201)
        return True

    if path == "/api/publisher/earnings" and method == "GET":
        rows = db.execute(
            """SELECT e.*, c.campaign_name, c.advertiser_name
               FROM campaign_earnings e JOIN advertiser_campaigns c ON c.id=e.campaign_id
               WHERE e.publisher_owner_id=? ORDER BY e.created_at DESC""",
            (user["id"],),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["amount_display"] = from_atomic(r["amount_atomic"], r["asset"])
            out.append(d)
        handler.send_json(out)
        return True

    if path == "/api/publisher/analytics" and method == "GET":
        impr = db.execute("SELECT count(*) c FROM campaign_events e JOIN campaign_assignments s ON s.id=e.assignment_id WHERE s.publisher_owner_id=? AND e.event_type='impression' AND e.is_suspicious=0", (user["id"],)).fetchone()["c"]
        clicks = db.execute("SELECT count(*) c FROM campaign_events e JOIN campaign_assignments s ON s.id=e.assignment_id WHERE s.publisher_owner_id=? AND e.event_type IN ('click','visit') AND e.is_suspicious=0", (user["id"],)).fetchone()["c"]
        approved = db.execute("SELECT count(*) c FROM campaign_conversions WHERE publisher_owner_id=? AND status IN ('approved','settled')", (user["id"],)).fetchone()["c"]
        rejected = db.execute("SELECT count(*) c FROM campaign_conversions WHERE publisher_owner_id=? AND status='rejected'", (user["id"],)).fetchone()["c"]
        handler.send_json({"impressions": impr, "clicks": clicks, "approved_conversions": approved, "rejected_conversions": rejected})
        return True

    if path == "/api/publisher/notifications" and method == "GET":
        rows = db.execute("SELECT * FROM campaign_notifications WHERE user_id=? AND role='publisher' ORDER BY created_at DESC LIMIT 50", (user["id"],)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    if path == "/api/publisher/activity" and method == "GET":
        rows = db.execute("SELECT * FROM campaign_activity WHERE user_id=? AND role='publisher' ORDER BY created_at DESC LIMIT 50", (user["id"],)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    # ---------------- CONVERSION REVIEW & CAMPAIGN ACTIVITY ----------------
    if len(parts) == 5 and parts[1] == "api" and parts[2] == "campaign-conversions" and parts[4] == "review" and method == "POST":
        conv_id = parts[3]
        conv = db.execute("SELECT * FROM campaign_conversions WHERE id=?", (conv_id,)).fetchone()
        if not conv:
            raise api_error_cls(404, "Conversion not found")
        if conv["advertiser_owner_id"] != user["id"] or conv["publisher_owner_id"] == user["id"]:
            raise api_error_cls(403, "Only the independent advertiser owner can review this conversion")
        d = handler.body()
        if d.get("is_agent_actor"):
            raise api_error_cls(403, "Agents cannot approve conversion claims")
        decision = str(d.get("decision", "")).strip().lower()
        reason = str(d.get("reason", "")).strip()[:240]
        if decision not in ("approved", "rejected"):
            raise api_error_cls(400, "Decision must be approved or rejected")
        if conv["status"] not in ("pending_verification", "recorded"):
            raise api_error_cls(409, "Conversion has already been reviewed")
        ts = now_ts()
        db.execute("UPDATE campaign_conversions SET status=?,rejection_reason=?,updated_at=? WHERE id=?", (decision, reason if decision == "rejected" else "", ts, conv_id))
        db.execute("INSERT INTO campaign_reviews(id,conversion_id,campaign_id,reviewer_user_id,decision,reason,created_at) VALUES(?,?,?,?,?,?,?)", (new_uuid(), conv_id, conv["campaign_id"], user["id"], decision, reason, ts))
        earn_status = "approved" if decision == "approved" else "rejected"
        db.execute("UPDATE campaign_earnings SET status=?,updated_at=? WHERE conversion_id=?", (earn_status, ts, conv_id))
        if decision == "approved":
            earn = db.execute("SELECT id FROM campaign_earnings WHERE conversion_id=?", (conv_id,)).fetchone()
            if earn:
                db.execute(
                    "INSERT INTO campaign_settlements(id,earning_id,campaign_id,publisher_owner_id,asset,amount_atomic,provider,provider_reference,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(earning_id) DO NOTHING",
                    (new_uuid(), earn["id"], conv["campaign_id"], conv["publisher_owner_id"], conv["reward_asset"], conv["reward_atomic"], "AgentVault / x402", "", "settlement_required", ts, ts),
                )
        notify_campaign(db, conv["publisher_owner_id"], "publisher", f"conversion.{decision}", f"Conversion {decision}", campaign_id=conv["campaign_id"], detail=reason or conv["external_conversion_id"])
        handler.send_json({"id": conv_id, "status": decision, "settlement_status": "settlement_required" if decision == "approved" else "none"})
        return True

    if len(parts) == 5 and parts[1] == "api" and parts[2] == "campaigns" and parts[4] == "activity" and method == "GET":
        cid = parts[3]
        camp = db.execute("SELECT owner_id FROM advertiser_campaigns WHERE id=?", (cid,)).fetchone()
        if not camp:
            raise api_error_cls(404, "Campaign not found")
        is_pub = db.execute("SELECT 1 FROM campaign_assignments WHERE campaign_id=? AND publisher_owner_id=?", (cid, user["id"])).fetchone()
        if camp["owner_id"] != user["id"] and not is_pub:
            raise api_error_cls(403, "Access denied")
        rows = db.execute("SELECT * FROM campaign_activity WHERE campaign_id=? ORDER BY created_at DESC LIMIT 50", (cid,)).fetchall()
        handler.send_json([dict(r) for r in rows])
        return True

    return False
