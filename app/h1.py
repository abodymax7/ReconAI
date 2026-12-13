"""HackerOne Hacker API client (https://api.hackerone.com/v1/hackers/...)."""
import json

import httpx

from . import db

API = "https://api.hackerone.com/v1/hackers"


class H1Error(Exception):
    pass


def _creds() -> tuple[str, str]:
    user = db.get_setting("h1_username") or ""
    token = db.get_setting("h1_token") or ""
    if not user or not token:
        raise H1Error("HackerOne credentials are not configured (Settings → HackerOne).")
    return user, token


async def _get_all(path: str, params: dict | None = None, max_pages: int = 50) -> list[dict]:
    user, token = _creds()
    items: list[dict] = []
    url = f"{API}{path}"
    params = {"page[size]": 100, **(params or {})}
    async with httpx.AsyncClient(auth=(user, token), timeout=30,
                                 headers={"Accept": "application/json"}) as client:
        for _ in range(max_pages):
            r = await client.get(url, params=params)
            if r.status_code == 401:
                raise H1Error("HackerOne rejected the credentials (401). Check username and API token.")
            if r.status_code == 429:
                raise H1Error("HackerOne rate limit hit (429). Try again in a minute.")
            if r.status_code >= 400:
                raise H1Error(f"HackerOne API error {r.status_code}: {r.text[:300]}")
            body = r.json()
            items.extend(body.get("data", []))
            nxt = (body.get("links") or {}).get("next")
            if not nxt:
                break
            url, params = nxt, None
    return items


async def test_connection() -> dict:
    user, token = _creds()
    async with httpx.AsyncClient(auth=(user, token), timeout=20) as client:
        r = await client.get(f"{API}/programs", params={"page[size]": 1})
    if r.status_code == 200:
        return {"ok": True, "message": "Connected to HackerOne."}
    return {"ok": False, "message": f"HackerOne returned HTTP {r.status_code}."}


async def sync_programs() -> int:
    items = await _get_all("/programs")
    ts = db.now()
    for it in items:
        a = it.get("attributes", {})
        handle = a.get("handle")
        if not handle:
            continue
        data = {
            "id": it.get("id"),
            "offers_bounties": a.get("offers_bounties"),
            "submission_state": a.get("submission_state"),
            "state": a.get("state"),
            "currency": a.get("currency"),
            "bookmarked": a.get("bookmarked"),
            "triage_active": a.get("triage_active"),
            "open_scope": a.get("open_scope"),
            "fast_payments": a.get("fast_payments"),
            "gold_standard_safe_harbor": a.get("gold_standard_safe_harbor"),
            "started_accepting_at": a.get("started_accepting_at"),
            "allows_bounty_splitting": a.get("allows_bounty_splitting"),
            "number_of_reports_for_user": a.get("number_of_reports_for_user"),
            "bounty_earned_for_user": a.get("bounty_earned_for_user"),
            "profile_picture": a.get("profile_picture"),
            "policy": a.get("policy"),
        }
        db.ex("""INSERT INTO programs(handle,name,data,synced) VALUES(?,?,?,?)
                 ON CONFLICT(handle) DO UPDATE SET name=excluded.name, data=excluded.data, synced=excluded.synced""",
              (handle, a.get("name") or handle, json.dumps(data), ts))
    return len(items)


async def sync_scopes(handle: str) -> int:
    items = await _get_all(f"/programs/{handle}/structured_scopes")
    rows = []
    for it in items:
        a = it.get("attributes", {})
        rows.append((handle, (a.get("asset_identifier") or "").strip(), a.get("asset_type"),
                     1 if a.get("eligible_for_submission") else 0,
                     1 if a.get("eligible_for_bounty") else 0,
                     a.get("max_severity"), a.get("instruction"), json.dumps(a)))
    db.ex("DELETE FROM scopes WHERE program=?", (handle,))
    db.many("""INSERT INTO scopes(program,identifier,asset_type,in_scope,bounty,max_severity,instruction,data)
               VALUES(?,?,?,?,?,?,?,?)""", rows)
    db.ex("UPDATE programs SET scopes_synced=? WHERE handle=?", (db.now(), handle))
    return len(rows)
