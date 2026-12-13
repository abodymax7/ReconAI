"""ReconAI — FastAPI application."""
import asyncio
import csv
import hashlib
import hmac
import io
import json
import re
import secrets
import shutil
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from datetime import datetime

from . import agent, ai, db, h1, llm, router, skills
from .config import DEFAULT_AI_MODEL, SCANS_DIR, SESSION_DAYS, STATIC_DIR, WORDLISTS_DIR
from .events import bus
from .scanner import manager, publish_scan, scan_row
from .scope import normalize_target
from .tools import REGISTRY, list_wordlists

COOKIE = "reconai_session"


def _first_run_password():
    """No admin password yet (fresh install): generate one and write it to data/initial-admin-password.txt (0600).
    It is never printed to the log; change it in Settings → Password after the first login."""
    if db.get_setting("admin_password"):
        return
    import logging
    from .config import DATA_DIR
    pw = secrets.token_urlsafe(18)
    db.set_setting("admin_password", hash_password(pw))
    f = DATA_DIR / "initial-admin-password.txt"
    f.write_text(pw + "\n")
    f.chmod(0o600)
    logging.getLogger("uvicorn.error").warning("ReconAI first run: admin password written to %s", f)


@asynccontextmanager
async def lifespan(app):
    manager.recover()
    agent.recover()
    db.ex("UPDATE ai_reports SET status='failed', error='Interrupted by restart' WHERE status IN ('queued','running')")
    router.backfill_history()  # one-time: import usage already recorded by scans before the router existed
    _first_run_password()
    import asyncio as _aio

    async def _prices():
        try:
            await router.refresh_pricing()
        except Exception:  # noqa: BLE001 – pricing is optional; estimates fall back to stored values
            pass
    _aio.get_running_loop().create_task(_prices())
    yield


app = FastAPI(title="ReconAI", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# ======================================================================= auth
def hash_password(pw: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 310_000).hex()
    return f"{salt}${h}"


def check_password(pw: str) -> bool:
    stored = db.get_setting("admin_password") or ""
    if "$" not in stored:
        return False
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(pw, salt), stored)


def _valid_session(token: str | None) -> bool:
    if not token:
        return False
    row = db.one("SELECT expires FROM sessions WHERE token=?", (hashlib.sha256(token.encode()).hexdigest(),))
    return bool(row and row["expires"] > time.time())


def auth(request: Request):
    if not _valid_session(request.cookies.get(COOKIE)):
        raise HTTPException(401, "Not authenticated")


_fails: dict[str, list[float]] = defaultdict(list)


class LoginIn(BaseModel):
    password: str


@app.post("/api/login")
async def login(body: LoginIn, request: Request, response: Response):
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()
    recent = [t for t in _fails[ip] if t > time.time() - 900]
    _fails[ip] = recent
    if len(recent) >= 8:
        raise HTTPException(429, "Too many failed attempts. Wait 15 minutes.")
    if not check_password(body.password):
        _fails[ip].append(time.time())
        await asyncio.sleep(1)
        raise HTTPException(401, "Wrong password")
    _fails.pop(ip, None)
    token = secrets.token_urlsafe(32)
    db.ex("DELETE FROM sessions WHERE expires<?", (time.time(),))
    db.ex("INSERT INTO sessions(token,expires) VALUES(?,?)",
          (hashlib.sha256(token.encode()).hexdigest(), time.time() + SESSION_DAYS * 86400))
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True, samesite="strict", secure=secure)
    return {"ok": True}


@app.post("/api/logout")
async def logout(request: Request, response: Response):
    tok = request.cookies.get(COOKIE)
    if tok:
        db.ex("DELETE FROM sessions WHERE token=?", (hashlib.sha256(tok.encode()).hexdigest(),))
    response.delete_cookie(COOKIE)
    return {"ok": True}


@app.get("/api/me")
async def me(request: Request):
    return {"authenticated": _valid_session(request.cookies.get(COOKIE))}


# =================================================================== settings
def _mask(v: str | None) -> str:
    if not v:
        return ""
    return v[:4] + "…" + v[-4:] if len(v) > 10 else "••••"


SECRETS = ("h1_token", "ai_api_key", "openrouter_api_key")


@app.get("/api/settings", dependencies=[Depends(auth)])
async def get_settings():
    return {
        "h1_username": db.get_setting("h1_username", ""),
        "h1_token_set": bool(db.get_setting("h1_token")),
        "h1_token_hint": _mask(db.get_setting("h1_token")),
        "ai_provider": llm.provider_name(),
        "openrouter_api_key_set": bool(db.get_setting("openrouter_api_key")),
        "openrouter_api_key_hint": _mask(db.get_setting("openrouter_api_key")),
        "openrouter_model": db.get_setting("openrouter_model", ""),
        "openrouter_model_fast": llm.fast_model() if llm.provider_name() == "openrouter" else
        db.get_setting("openrouter_model_fast", llm.DEFAULT_FAST_MODEL),
        "ai_model_fast": db.get_setting("ai_model_fast", ""),
        "model_routing": llm.routing(),
        "model_escalation": llm.escalation_enabled(),
        **{k: v for k, v in router.cfg().items() if k != "model_escalation"},
        "ai_api_key_set": bool(db.get_setting("ai_api_key")),
        "ai_api_key_hint": _mask(db.get_setting("ai_api_key")),
        "ai_model": db.get_setting("ai_model", DEFAULT_AI_MODEL),
        "ai_configured": llm.configured(),
        "agent_max_turns": db.get_setting("agent_max_turns", 6),
        "agent_auto_approve": bool(db.get_setting("agent_auto_approve", False)),
        "agent_auto_approve_recon": bool(db.get_setting("agent_auto_approve_recon", False)),
        "ai_auto_default": bool(db.get_setting("ai_auto_default", True)),
        "default_headers": db.get_setting("default_headers", []),
        "default_rate_limit": db.get_setting("default_rate_limit", 50),
        "default_threads": db.get_setting("default_threads", 10),
    }


class SettingsIn(BaseModel):
    h1_username: str | None = None
    h1_token: str | None = None
    ai_api_key: str | None = None
    ai_model: str | None = None
    ai_provider: str | None = None
    openrouter_api_key: str | None = None
    openrouter_model: str | None = Field(None, max_length=200)
    openrouter_model_fast: str | None = Field(None, max_length=200)
    ai_model_fast: str | None = Field(None, max_length=200)
    model_routing: dict[str, str] | None = None
    model_escalation: bool | None = None
    ai_cost_mode: str | None = None
    ai_scan_budget_usd: float | None = Field(None, ge=0, le=1000)
    ai_budget_warn_pct: int | None = Field(None, ge=0, le=100)
    ai_pro_max_calls: int | None = Field(None, ge=0, le=100)
    ai_pro_budget_usd: float | None = Field(None, ge=0, le=1000)
    ai_cache_enabled: bool | None = None
    agent_max_turns: int | None = Field(None, ge=1, le=30)
    agent_auto_approve: bool | None = None
    agent_auto_approve_recon: bool | None = None
    ai_auto_default: bool | None = None
    default_headers: list[str] | None = None
    default_rate_limit: int | None = None
    default_threads: int | None = None


@app.put("/api/settings", dependencies=[Depends(auth)])
async def put_settings(body: SettingsIn):
    data = body.model_dump(exclude_none=True)
    if "ai_provider" in data and data["ai_provider"] not in llm.PROVIDERS:
        raise HTTPException(400, "Unknown AI provider")
    if "ai_cost_mode" in data and data["ai_cost_mode"] not in ("auto", "economical"):
        raise HTTPException(400, "ai_cost_mode must be 'auto' or 'economical'")
    if "model_routing" in data:
        r = data["model_routing"]
        if set(r) - set(llm.STAGES) or any(v not in ("fast", "strong") for v in r.values()):
            raise HTTPException(400, "model_routing maps recon/analysis/testing to 'fast' or 'strong'")
    for k, v in data.items():
        if k in SECRETS and not v.strip():
            continue  # blank = keep existing secret
        if isinstance(v, str):
            v = v.strip()
        db.set_setting(k, v)
    return await get_settings()


@app.delete("/api/settings/{key}", dependencies=[Depends(auth)])
async def clear_secret(key: str):
    if key not in SECRETS:
        raise HTTPException(400, "Unknown key")
    db.ex("DELETE FROM settings WHERE key=?", (key,))
    return {"ok": True}


class PasswordIn(BaseModel):
    current: str
    new: str = Field(min_length=10)


@app.post("/api/password", dependencies=[Depends(auth)])
async def change_password(body: PasswordIn):
    if not check_password(body.current):
        raise HTTPException(400, "Current password is wrong")
    db.set_setting("admin_password", hash_password(body.new))
    return {"ok": True}


@app.post("/api/settings/test-h1", dependencies=[Depends(auth)])
async def test_h1():
    try:
        return await h1.test_connection()
    except h1.H1Error as e:
        return {"ok": False, "message": str(e)}
    except Exception as e:
        return {"ok": False, "message": f"Connection failed: {e}"}


@app.post("/api/settings/test-ai", dependencies=[Depends(auth)])
async def test_ai():
    try:
        return await llm.test_connection()
    except Exception as e:  # noqa: BLE001 – never echo request details (they carry the key)
        return {"ok": False, "message": f"Connection test failed ({e.__class__.__name__})."}


@app.get("/api/ai/models", dependencies=[Depends(auth)])
async def ai_models():
    return await llm.list_models()


# =================================================================== programs
def _program_out(p: dict) -> dict:
    p = dict(p)
    p["data"] = json.loads(p.get("data") or "{}")
    return p


@app.get("/api/programs", dependencies=[Depends(auth)])
async def programs():
    rows = db.q("""SELECT p.*, (SELECT COUNT(*) FROM scopes s WHERE s.program=p.handle AND s.in_scope=1) AS scope_count,
                  (SELECT COUNT(*) FROM scans c WHERE c.program=p.handle) AS scan_count,
                  (SELECT MAX(created) FROM scans c WHERE c.program=p.handle) AS last_scan
                  FROM programs p""")
    for r in rows:
        d = json.loads(r.get("data") or "{}")
        d.pop("policy", None)  # keep list payload small
        r["data"] = d
        r["launched"] = _launched(r, d)
    # default order: newest launch first; programs without a date go last
    rows.sort(key=lambda r: (r["launched"] is None, -(r["launched"] or 0), r["name"].lower()))
    return rows


def _launched(p: dict, d: dict) -> float | None:
    """Program launch date (HackerOne started_accepting_at); creation time for custom programs."""
    ts = d.get("started_accepting_at")
    if ts:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return p.get("synced") if p.get("is_custom") else None


@app.post("/api/programs/sync", dependencies=[Depends(auth)])
async def sync_programs():
    try:
        n = await h1.sync_programs()
    except h1.H1Error as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "count": n}


@app.get("/api/programs/{handle}", dependencies=[Depends(auth)])
async def program(handle: str):
    p = db.one("SELECT * FROM programs WHERE handle=?", (handle,))
    if not p:
        raise HTTPException(404, "Program not found")
    scopes = db.q("SELECT * FROM scopes WHERE program=? ORDER BY in_scope DESC, bounty DESC, asset_type, identifier",
                  (handle,))
    for s in scopes:
        s.pop("data", None)
        s["target"] = normalize_target(s["identifier"], s["asset_type"]) if s["in_scope"] else None
    counts = {r["kind"]: r["n"] for r in db.q("SELECT kind, COUNT(DISTINCT value) n FROM results WHERE program=? GROUP BY kind", (handle,))}
    out = _program_out(p)
    out["launched"] = _launched(p, out["data"])
    return {**out, "scopes": scopes, "counts": counts}


@app.post("/api/programs/{handle}/sync-scopes", dependencies=[Depends(auth)])
async def sync_scopes(handle: str):
    p = db.one("SELECT is_custom FROM programs WHERE handle=?", (handle,))
    if not p:
        raise HTTPException(404, "Program not found")
    if p["is_custom"]:
        raise HTTPException(400, "Custom programs are not synced from HackerOne")
    try:
        n = await h1.sync_scopes(handle)
    except h1.H1Error as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "count": n}


class CustomProgramIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    in_scope: list[str] = []
    out_scope: list[str] = []


@app.post("/api/programs", dependencies=[Depends(auth)])
async def create_program(body: CustomProgramIn):
    handle = "custom-" + (re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-") or secrets.token_hex(3))
    if db.one("SELECT 1 FROM programs WHERE handle=?", (handle,)):
        handle += "-" + secrets.token_hex(2)
    db.ex("INSERT INTO programs(handle,name,data,synced,is_custom,scopes_synced) VALUES(?,?,?,?,1,?)",
          (handle, body.name, json.dumps({"custom": True}), db.now(), db.now()))
    _set_custom_scopes(handle, body.in_scope, body.out_scope)
    return {"handle": handle}


def _set_custom_scopes(handle, ins, outs):
    db.ex("DELETE FROM scopes WHERE program=?", (handle,))
    rows = []
    for ident, flag in [(i, 1) for i in ins] + [(o, 0) for o in outs]:
        ident = ident.strip()
        if not ident:
            continue
        t = "WILDCARD" if "*" in ident else ("URL" if ident.startswith("http") else
                                             ("CIDR" if "/" in ident and ident[0].isdigit() else "DOMAIN"))
        rows.append((handle, ident, t, flag, 0, None, None, None))
    db.many("INSERT INTO scopes(program,identifier,asset_type,in_scope,bounty,max_severity,instruction,data) "
            "VALUES(?,?,?,?,?,?,?,?)", rows)


@app.put("/api/programs/{handle}/scopes", dependencies=[Depends(auth)])
async def update_custom_scopes(handle: str, body: CustomProgramIn):
    p = db.one("SELECT is_custom FROM programs WHERE handle=?", (handle,))
    if not p or not p["is_custom"]:
        raise HTTPException(400, "Only custom programs can be edited")
    db.ex("UPDATE programs SET name=? WHERE handle=?", (body.name, handle))
    _set_custom_scopes(handle, body.in_scope, body.out_scope)
    return {"ok": True}


@app.delete("/api/programs/{handle}", dependencies=[Depends(auth)])
async def delete_program(handle: str):
    p = db.one("SELECT is_custom FROM programs WHERE handle=?", (handle,))
    if not p or not p["is_custom"]:
        raise HTTPException(400, "Only custom programs can be deleted")
    db.ex("DELETE FROM programs WHERE handle=?", (handle,))
    return {"ok": True}


# ====================================================================== tools
@app.get("/api/tools", dependencies=[Depends(auth)])
async def tools():
    return {"tools": [t.meta() for t in sorted(REGISTRY.values(), key=lambda t: t.stage)],
            "wordlists": list_wordlists()}


@app.post("/api/wordlists", dependencies=[Depends(auth)])
async def upload_wordlist(file: UploadFile = File(...)):
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(file.filename or "wordlist.txt").name)
    if not name.endswith(".txt"):
        name += ".txt"
    dest = WORDLISTS_DIR / "custom" / name
    size = 0
    with dest.open("wb") as fh:
        while chunk := await file.read(1 << 20):
            size += len(chunk)
            if size > 200 * 1024 * 1024:
                fh.close(); dest.unlink(missing_ok=True)
                raise HTTPException(413, "Wordlist larger than 200 MB")
            fh.write(chunk)
    return {"ok": True, "path": f"custom/{name}"}


# ===================================================================== skills
class SkillIn(BaseModel):
    category: str = "analysis"
    id: str | None = Field(None, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=500)
    triggers: str = Field("", max_length=500)
    tools: str = Field("", max_length=500)
    always: bool = False
    source: str = Field("", max_length=300)
    kind: str = Field("", max_length=20)
    classes: str = Field("", max_length=300)
    related: str = Field("", max_length=500)
    body: str = Field(min_length=1, max_length=180_000)


def _cat(category: str) -> str:
    if category not in skills.CATEGORIES:
        raise HTTPException(400, "category must be analysis or testing")
    return category


@app.get("/api/skills", dependencies=[Depends(auth)])
async def list_skills(category: str | None = None):
    return skills.list_skills(_cat(category) if category else None)


@app.get("/api/skills/{category}/{sid}", dependencies=[Depends(auth)])
async def get_skill(category: str, sid: str):
    s = skills.get(_cat(category), sid)
    if not s:
        raise HTTPException(404, "Skill not found")
    return s


@app.post("/api/skills", dependencies=[Depends(auth)])
async def save_skill(body: SkillIn):
    sid = body.id or skills.slugify(body.name)
    if body.kind and body.kind not in skills.KINDS:
        raise HTTPException(400, "kind must be one of " + ", ".join(skills.KINDS))
    try:
        return skills.save(_cat(body.category), sid, skills.compose(body.name, body.description, body.triggers,
                                                                     body.tools, body.always, body.body, body.source,
                                                                     body.kind if body.category == "testing" else "",
                                                                     body.classes, body.related))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/skills/upload", dependencies=[Depends(auth)])
async def upload_skill(category: str = "analysis", file: UploadFile = File(...)):
    _cat(category)
    name = Path(file.filename or "skill.md").name
    if not name.lower().endswith((".md", ".txt", ".markdown")):
        raise HTTPException(400, "Upload a .md or .txt file")
    data = await file.read(skills.MAX_SKILL_BYTES + 1)
    if len(data) > skills.MAX_SKILL_BYTES:
        raise HTTPException(413, "Skill file larger than 200 KB")
    text = data.decode("utf-8", errors="replace")
    meta, _ = skills.parse(text)
    sid = skills.slugify(meta.get("name") or name.rsplit(".", 1)[0])
    if skills.get(category, sid):
        sid = f"{sid[:58]}-{secrets.token_hex(2)}"
    try:
        return skills.save(category, sid, text)
    except ValueError as e:
        raise HTTPException(400, str(e))


class ToggleIn(BaseModel):
    enabled: bool


@app.put("/api/skills/{category}/{sid}/enabled", dependencies=[Depends(auth)])
async def toggle_skill(category: str, sid: str, body: ToggleIn):
    if not skills.get(_cat(category), sid):
        raise HTTPException(404, "Skill not found")
    skills.set_enabled(category, sid, body.enabled)
    return {"ok": True}


@app.delete("/api/skills/{category}/{sid}", dependencies=[Depends(auth)])
async def delete_skill(category: str, sid: str):
    if not skills.get(_cat(category), sid):
        raise HTTPException(404, "Skill not found")
    skills.delete(category, sid)
    return {"ok": True}


# ====================================================================== scans
class ScanIn(BaseModel):
    program: str | None = None
    name: str | None = None
    targets: list[str]
    exclusions: list[str] = []
    tools: dict[str, dict] = {}
    settings: dict = {}
    ai_auto: bool | None = None
    recon_mode: str = "manual"   # "ai": fingerprint only, then the AI picks recon tools from the Recon Skills


def _scan_out(s: dict) -> dict:
    s["steps"] = db.q("SELECT * FROM steps WHERE scan_id=? ORDER BY position", (s["id"],))
    r = agent.latest_run(s["id"])
    s["agent"] = {"status": r["status"], "turn": r["turn"], "mode": r.get("mode") or "analysis",
                  "tests": db.one("SELECT COUNT(*) n FROM agent_actions WHERE run_id=? AND kind='test' AND status "
                                  "IN ('completed','failed','skipped','running')", (r["id"],))["n"],
                  "pending": db.one("SELECT COUNT(*) n FROM agent_actions WHERE run_id=? AND status='proposed'",
                                    (r["id"],))["n"]} if r else None
    s["counts"] = {r["kind"]: r["n"] for r in db.q("SELECT kind, COUNT(*) n FROM results WHERE scan_id=? GROUP BY kind", (s["id"],))}
    return s


@app.get("/api/scans", dependencies=[Depends(auth)])
async def scans(program: str | None = None, limit: int = 100):
    sql = "SELECT s.*, p.name AS program_name FROM scans s LEFT JOIN programs p ON p.handle=s.program"
    args: list = []
    if program:
        sql += " WHERE s.program=?"
        args.append(program)
    sql += " ORDER BY s.id DESC LIMIT ?"
    args.append(min(limit, 500))
    rows = db.q(sql, args)
    for r in rows:
        r["config"] = json.loads(r["config"] or "{}")
        _scan_out(r)
    return rows


@app.post("/api/scans", dependencies=[Depends(auth)])
async def create_scan(body: ScanIn):
    targets = list(dict.fromkeys(t.strip() for t in body.targets if t.strip()))
    if not targets:
        raise HTTPException(400, "Pick at least one target")
    bad = [t for t in targets if not normalize_target(t)]
    if bad:
        raise HTTPException(400, f"Not a scannable target: {', '.join(bad[:5])}")
    if body.recon_mode == "ai":
        if not llm.configured():
            raise HTTPException(400, "AI-driven recon needs the AI provider configured (Settings → AI)")
        # fingerprint baseline only; subdomain enumeration first when a wildcard/root domain is given
        base = ["httpx"] + (["subfinder"] if any(t.startswith("*.") for t in targets) else [])
        body.tools = {t: body.tools.get(t, {}) for t in base}
        body.ai_auto = True
    selected = [REGISTRY[t] for t in body.tools if t in REGISTRY]
    testing = [t.name for t in selected if t.phase == "testing"]
    if testing:
        raise HTTPException(400, f"{', '.join(testing)}: testing tools are planned and run by the AI in the Testing "
                                 "section, not in the recon pipeline")
    if not selected:
        raise HTTPException(400, "Pick at least one tool")
    missing = [t.name for t in selected if not t.available()]
    if missing:
        raise HTTPException(400, f"Tool binary not found: {', '.join(missing)}")
    if body.program and not db.one("SELECT 1 FROM programs WHERE handle=?", (body.program,)):
        raise HTTPException(404, "Unknown program")
    settings = {
        "rate_limit": int(body.settings.get("rate_limit") or db.get_setting("default_rate_limit", 50)),
        "threads": int(body.settings.get("threads") or db.get_setting("default_threads", 10)),
        "step_timeout": int(body.settings.get("step_timeout") or 60),
        "headers": [h for h in body.settings.get("headers", db.get_setting("default_headers", [])) if ":" in h],
        "strict_scope": bool(body.settings.get("strict_scope", True)),
        "filter_static": bool(body.settings.get("filter_static", True)),
    }
    ai_auto = body.ai_auto if body.ai_auto is not None else bool(db.get_setting("ai_auto_default", True))
    cfg = {"targets": targets, "exclusions": [e.strip() for e in body.exclusions if e.strip()],
           "tools": {t.id: body.tools.get(t.id) or {} for t in selected}, "settings": settings,
           "ai_auto": ai_auto, "recon_mode": "ai" if body.recon_mode == "ai" else "manual"}
    name = (body.name or "").strip() or f"{', '.join(t.name for t in selected)} · {targets[0]}" + \
        (f" +{len(targets) - 1}" if len(targets) > 1 else "")
    sid = db.ex("INSERT INTO scans(program,name,status,config,created) VALUES(?,?,?,?,?)",
                (body.program, name[:200], "queued", json.dumps(cfg), db.now()))
    for pos, t in enumerate(sorted(selected, key=lambda t: t.stage)):
        db.ex("INSERT INTO steps(scan_id,tool,position,status,phase) VALUES(?,?,?,?,?)",
              (sid, t.id, pos, "pending", "recon"))
    manager.start(sid)
    publish_scan(sid)
    return {"id": sid}


class AiScanIn(BaseModel):
    program: str | None = None
    targets: list[str]


def _ai_plan(program: str | None) -> dict:
    """Settings AI mode derives from the program policy + defaults (shown before start, applied at start)."""
    from . import policy as pol
    p = db.one("SELECT data FROM programs WHERE handle=?", (program,)) if program else None
    text = (json.loads(p["data"] or "{}").get("policy") if p else "") or ""
    r = pol.rules(text, db.get_setting("h1_username", "") or "")
    default_rate = int(db.get_setting("default_rate_limit", 50) or 50)
    rate = min(default_rate, r["rate_limit"]) if r["rate_limit"] else min(default_rate, 20)
    headers = list(dict.fromkeys([h for h in db.get_setting("default_headers", []) or [] if ":" in h] + r["headers"]))
    notes = list(r["notes"])
    if not r["rate_limit"]:
        notes.append(f"No rate limit found in the policy — AI mode uses a conservative {rate} req/s")
    return {"rate_limit": rate, "headers": headers, "no_automation": r["no_automation"], "notes": notes,
            "has_policy": bool(text.strip())}


@app.get("/api/ai-scan/plan", dependencies=[Depends(auth)])
async def ai_scan_plan(program: str | None = None):
    return {**_ai_plan(program), "ai_configured": llm.configured(),
            "models": router.models(),
            "cost_mode": router.cfg()["ai_cost_mode"],
            "scan_budget": router.cfg()["ai_scan_budget_usd"]}


@app.post("/api/scans/ai", dependencies=[Depends(auth)])
async def create_ai_scan(body: AiScanIn):
    """AI mode: the hunter picks program + scope only; everything else is decided by the AI under the policy."""
    if not llm.configured():
        raise HTTPException(400, "AI is not configured — add your OpenRouter key and model in Settings → AI")
    plan = _ai_plan(body.program)
    settings = {"rate_limit": plan["rate_limit"], "threads": min(10, int(db.get_setting("default_threads", 10) or 10)),
                "step_timeout": 45, "headers": plan["headers"], "strict_scope": True, "filter_static": True}
    p = db.one("SELECT name FROM programs WHERE handle=?", (body.program,)) if body.program else None
    name = f"AI · {(p['name'] if p else 'ad-hoc')} · {len(body.targets)} asset{'s' if len(body.targets) != 1 else ''}"
    r = await create_scan(ScanIn(program=body.program, name=name, targets=body.targets, settings=settings,
                                 ai_auto=True, recon_mode="ai"))
    sc = db.one("SELECT config FROM scans WHERE id=?", (r["id"],))
    cfg = json.loads(sc["config"])
    cfg.update({"mode": "ai", "full_auto": True, "policy_rules": plan})
    db.ex("UPDATE scans SET config=? WHERE id=?", (json.dumps(cfg), r["id"]))
    return r


@app.get("/api/scans/{sid}", dependencies=[Depends(auth)])
async def get_scan(sid: int):
    s = scan_row(sid)
    if not s:
        raise HTTPException(404, "Scan not found")
    if s["program"]:
        p = db.one("SELECT name FROM programs WHERE handle=?", (s["program"],))
        s["program_name"] = p["name"] if p else s["program"]
    return _scan_out(s)


@app.post("/api/scans/{sid}/stop", dependencies=[Depends(auth)])
async def stop_scan(sid: int):
    if not manager.stop(sid):
        raise HTTPException(400, "Scan is not running")
    return {"ok": True}


@app.post("/api/scans/{sid}/skip", dependencies=[Depends(auth)])
async def skip_step(sid: int, step_id: int | None = None):
    if not manager.skip(sid, step_id):
        raise HTTPException(400, "Scan is not running")
    return {"ok": True}


@app.post("/api/scans/{sid}/rerun", dependencies=[Depends(auth)])
async def rerun_scan(sid: int):
    s = scan_row(sid)
    if not s:
        raise HTTPException(404, "Scan not found")
    c = s["config"]
    return await create_scan(ScanIn(program=s["program"], name=s["name"] + " (re-run)", targets=c["targets"],
                                    exclusions=c.get("exclusions", []),
                                    tools={k: v for k, v in c["tools"].items()
                                           if k in REGISTRY and REGISTRY[k].phase == "recon"},
                                    settings=c["settings"],
                                    ai_auto=c.get("ai_auto"), recon_mode=c.get("recon_mode", "manual")))


@app.delete("/api/scans/{sid}", dependencies=[Depends(auth)])
async def delete_scan(sid: int):
    if sid in manager.runs:
        raise HTTPException(400, "Stop the scan before deleting it")
    r = agent.latest_run(sid)
    if r and r["status"] in ("thinking", "executing"):
        raise HTTPException(400, "Stop the AI testing phase before deleting the scan")
    db.ex("DELETE FROM scans WHERE id=?", (sid,))
    shutil.rmtree(SCANS_DIR / str(sid), ignore_errors=True)
    return {"ok": True}


@app.get("/api/scans/{sid}/steps/{step_id}/log", dependencies=[Depends(auth)])
async def step_log(sid: int, step_id: int, tail: int = 300):
    st = db.one("SELECT tool FROM steps WHERE id=? AND scan_id=?", (step_id, sid))
    if not st:
        raise HTTPException(404, "Step not found")
    p = SCANS_DIR / str(sid) / f"step-{step_id}-{st['tool']}.log"
    if not p.exists():
        return PlainTextResponse("")
    with p.open("rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(max(0, size - 400_000))
        lines = fh.read().decode(errors="replace").splitlines()
    return PlainTextResponse("\n".join(lines[-max(1, min(tail, 5000)):]))


# ================================================================ AI testing
def _agent_call(coro_fn):
    async def run(*a, **kw):
        try:
            return await coro_fn(*a, **kw)
        except agent.AgentError as e:
            raise HTTPException(400, str(e))
    return run


class AgentMsgIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class DecisionIn(BaseModel):
    approve: bool
    note: str | None = Field(None, max_length=1000)


@app.get("/api/scans/{sid}/agent", dependencies=[Depends(auth)])
async def agent_state(sid: int):
    if not db.one("SELECT 1 FROM scans WHERE id=?", (sid,)):
        raise HTTPException(404, "Scan not found")
    return agent.state(sid)


@app.post("/api/scans/{sid}/agent/start", dependencies=[Depends(auth)])
async def agent_start(sid: int):
    return {"run_id": await _agent_call(agent.start)(sid)}


@app.post("/api/scans/{sid}/agent/message", dependencies=[Depends(auth)])
async def agent_message(sid: int, body: AgentMsgIn):
    return await _agent_call(agent.message)(sid, body.text.strip())


@app.post("/api/scans/{sid}/agent/stop", dependencies=[Depends(auth)])
async def agent_stop(sid: int):
    await _agent_call(agent.stop)(sid)
    return {"ok": True}


@app.post("/api/scans/{sid}/agent/actions/{aid}", dependencies=[Depends(auth)])
async def agent_decide(sid: int, aid: int, body: DecisionIn):
    if not db.one("SELECT 1 FROM agent_actions WHERE id=? AND scan_id=?", (aid, sid)):
        raise HTTPException(404, "Action not found")
    await _agent_call(agent.decide)(aid, body.approve, body.note)
    return {"ok": True}


@app.post("/api/scans/{sid}/agent/decide-all", dependencies=[Depends(auth)])
async def agent_decide_all(sid: int, body: DecisionIn):
    await _agent_call(agent.decide_all)(sid, body.approve)
    return {"ok": True}


# ==================================================================== CVE Execution Engine
class CveRunIn(BaseModel):
    level: int = 3
    component: str | None = None


@app.get("/api/scans/{sid}/cve", dependencies=[Depends(auth)])
async def cve_state(sid: int):
    if not db.one("SELECT 1 FROM scans WHERE id=?", (sid,)):
        raise HTTPException(404, "Scan not found")
    from . import cve_engine
    return cve_engine.state(sid)


@app.post("/api/scans/{sid}/cve/run", dependencies=[Depends(auth)])
async def cve_run(sid: int, body: CveRunIn):
    if not db.one("SELECT 1 FROM scans WHERE id=?", (sid,)):
        raise HTTPException(404, "Scan not found")
    if manager.busy(sid):
        raise HTTPException(400, "Scan is busy — try again when it finishes")
    from . import cve_engine
    summary = await cve_engine.run(sid, {"level": max(1, min(3, body.level)),
                                         "component": (body.component or "").strip()})
    if llm.configured():
        summary["ai_assessment"] = await cve_engine.assess(sid)
    publish_scan(sid)
    return {"ok": True, "summary": summary}


# ==================================================================== AI costs
class PriceIn(BaseModel):
    model: str = Field(min_length=1, max_length=200)
    prompt_per_m: float = Field(ge=0)
    completion_per_m: float = Field(ge=0)
    cache_per_m: float | None = Field(None, ge=0)


@app.get("/api/ai/costs", dependencies=[Depends(auth)])
async def ai_costs(days: int = 30):
    return router.platform_summary(max(1, min(365, days)))


@app.get("/api/scans/{sid}/costs", dependencies=[Depends(auth)])
async def scan_costs(sid: int):
    return router.scan_summary(sid)


@app.post("/api/ai/pricing/refresh", dependencies=[Depends(auth)])
async def pricing_refresh():
    return await router.refresh_pricing()


@app.put("/api/ai/pricing", dependencies=[Depends(auth)])
async def pricing_set(body: PriceIn):
    return {"pricing": router.set_manual_price(body.model.strip(), body.prompt_per_m, body.completion_per_m,
                                                body.cache_per_m)}


@app.delete("/api/ai/pricing/{model:path}", dependencies=[Depends(auth)])
async def pricing_reset(model: str):
    t = router.pricing_table()
    t.pop(model, None)
    db.set_setting("model_pricing", t)
    return await router.refresh_pricing()


# ==================================================================== results
SORTS = {"newest": "id DESC", "value": "value COLLATE NOCASE", "status": "status IS NULL, status",
         "length": "length IS NULL, length DESC", "host": "host, value"}


def _filters(scan_id, program, kind, q, tag, status, source, host):
    where, args = [], []
    if scan_id:
        where.append("scan_id=?"); args.append(scan_id)
    if program:
        where.append("program=?"); args.append(program)
    if kind:
        where.append("kind=?"); args.append(kind)
    if q:
        for term in q.split()[:5]:
            neg = term.startswith("-") and len(term) > 1
            term = term[1:] if neg else term
            where.append(f"(value {'NOT ' if neg else ''}LIKE ? ESCAPE '\\'" +
                         ("" if neg else " OR title LIKE ? ESCAPE '\\' OR tech LIKE ? ESCAPE '\\'") + ")")
            like = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            args += [like] if neg else [like, like, like]
    if tag:
        for t in tag.split(","):
            where.append("(',' || tags || ',') LIKE ?"); args.append(f"%,{t},%")
    if status:
        if status.endswith("xx") and status[0].isdigit():
            b = int(status[0]) * 100
            where.append("status>=? AND status<?"); args += [b, b + 100]
        elif status.isdigit():
            where.append("status=?"); args.append(int(status))
    if source:
        where.append("source=?"); args.append(source)
    if host:
        where.append("host=?"); args.append(host)
    return (" WHERE " + " AND ".join(where)) if where else "", args


@app.get("/api/results", dependencies=[Depends(auth)])
async def results(scan_id: int | None = None, program: str | None = None, kind: str | None = None,
                  q: str | None = None, tag: str | None = None, status: str | None = None,
                  source: str | None = None, host: str | None = None, sort: str = "newest",
                  limit: int = 100, offset: int = 0, distinct: bool = False):
    w, a = _filters(scan_id, program, kind, q, tag, status, source, host)
    order = SORTS.get(sort, SORTS["newest"])
    if distinct:  # program-wide view: collapse duplicates across scans
        base = f"SELECT MAX(id) id FROM results{w} GROUP BY kind, value"
        total = db.one(f"SELECT COUNT(*) n FROM ({base})", a)["n"]
        items = db.q(f"SELECT * FROM results WHERE id IN ({base}) ORDER BY {order} LIMIT ? OFFSET ?",
                     a + [min(limit, 1000), max(0, offset)])
    else:
        total = db.one(f"SELECT COUNT(*) n FROM results{w}", a)["n"]
        items = db.q(f"SELECT * FROM results{w} ORDER BY {order} LIMIT ? OFFSET ?", a + [min(limit, 1000), max(0, offset)])
    for i in items:
        i["data"] = json.loads(i["data"]) if i["data"] else None
    # facets on the unfiltered-by-tag/status set for the current scope+kind
    fw, fa = _filters(scan_id, program, kind, None, None, None, None, None)
    tag_counts: dict[str, int] = defaultdict(int)
    for r in db.q(f"SELECT tags, COUNT(*) n FROM results{fw} GROUP BY tags", fa):
        for t in (r["tags"] or "").split(","):
            if t:
                tag_counts[t] += r["n"]
    statuses = db.q(f"SELECT status, COUNT(*) n FROM results{fw}{' AND' if fw else ' WHERE'} status IS NOT NULL "
                    "GROUP BY status ORDER BY status", fa)
    sources = db.q(f"SELECT source, COUNT(*) n FROM results{fw} GROUP BY source ORDER BY n DESC", fa)
    kinds = db.q(f"SELECT kind, COUNT(*) n FROM results{_filters(scan_id, program, None, None, None, None, None, None)[0]} "
                 "GROUP BY kind", _filters(scan_id, program, None, None, None, None, None, None)[1])
    return {"total": total, "items": items,
            "facets": {"tags": sorted(tag_counts.items(), key=lambda x: -x[1]), "status": statuses,
                       "sources": sources, "kinds": {k["kind"]: k["n"] for k in kinds}}}


@app.get("/api/results/export", dependencies=[Depends(auth)])
async def export(format: str = "csv", scan_id: int | None = None, program: str | None = None,
                 kind: str | None = None, q: str | None = None, tag: str | None = None,
                 status: str | None = None, source: str | None = None, host: str | None = None):
    w, a = _filters(scan_id, program, kind, q, tag, status, source, host)
    rows = db.q(f"SELECT kind, value, host, source, status, title, tech, length, tags, data FROM results{w} "
                "ORDER BY kind, value", a)
    stem = f"reconai-{program or 'all'}-{scan_id or 'all'}-{kind or 'all'}"
    if format == "txt":
        body = "\n".join(dict.fromkeys(r["value"] for r in rows)) + "\n"
        return Response(body, media_type="text/plain",
                        headers={"Content-Disposition": f'attachment; filename="{stem}.txt"'})
    if format == "json":
        for r in rows:
            r["data"] = json.loads(r["data"]) if r["data"] else None
        return Response(json.dumps(rows, indent=1), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{stem}.json"'})
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["kind", "value", "host", "source", "status", "title", "tech", "length", "tags"])
    for r in rows:
        wr.writerow([r["kind"], r["value"], r["host"], r["source"], r["status"], r["title"], r["tech"],
                     r["length"], r["tags"]])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{stem}.csv"'})


# ================================================================== dashboard
@app.get("/api/dashboard", dependencies=[Depends(auth)])
async def dashboard():
    totals = {r["kind"]: r["n"] for r in db.q("SELECT kind, COUNT(*) n FROM results GROUP BY kind")}
    return {
        "programs": db.one("SELECT COUNT(*) n FROM programs")["n"],
        "scans": db.one("SELECT COUNT(*) n FROM scans")["n"],
        "running": db.one("SELECT COUNT(*) n FROM scans WHERE status IN ('running','queued')")["n"],
        "totals": totals,
        "recent": await scans(limit=8),
        "h1_configured": bool(db.get_setting("h1_username") and db.get_setting("h1_token")),
        "ai_configured": llm.configured(),
        "approvals": agent.pending_approvals(),
        "tools": [t.meta() for t in sorted(REGISTRY.values(), key=lambda t: t.stage)],
    }


# ========================================================================= AI
class AIIn(BaseModel):
    scan_id: int | None = None
    program: str | None = None
    focus: str | None = Field(None, max_length=2000)


@app.post("/api/ai", dependencies=[Depends(auth)])
async def create_report(body: AIIn):
    program = body.program
    if body.scan_id:
        s = db.one("SELECT program FROM scans WHERE id=?", (body.scan_id,))
        if not s:
            raise HTTPException(404, "Scan not found")
        program = s["program"]
    if not body.scan_id and not program:
        raise HTTPException(400, "Choose a scan or a program")
    if not llm.configured():
        raise HTTPException(400, "AI provider is not configured — add an OpenRouter API key and model in Settings → AI.")
    rid = db.ex("INSERT INTO ai_reports(scan_id,program,status,model,focus,content,created) VALUES(?,?,?,?,?,?,?)",
                (body.scan_id, program, "queued", llm.current_model(), body.focus, "", db.now()))
    asyncio.get_running_loop().create_task(ai.run_report(rid))
    return {"id": rid}


@app.get("/api/ai", dependencies=[Depends(auth)])
async def list_reports(scan_id: int | None = None, program: str | None = None):
    if scan_id:
        return db.q("SELECT * FROM ai_reports WHERE scan_id=? ORDER BY id DESC", (scan_id,))
    if program:
        return db.q("SELECT * FROM ai_reports WHERE program=? ORDER BY id DESC", (program,))
    return db.q("SELECT * FROM ai_reports ORDER BY id DESC LIMIT 50")


@app.delete("/api/ai/{rid}", dependencies=[Depends(auth)])
async def delete_report(rid: int):
    db.ex("DELETE FROM ai_reports WHERE id=?", (rid,))
    return {"ok": True}


# ================================================================== websocket
@app.websocket("/ws")
async def ws(websocket: WebSocket):
    if not _valid_session(websocket.cookies.get(COOKIE)):
        await websocket.close(code=4401)
        return
    await websocket.accept()
    q = bus.subscribe()
    try:
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=25)
                await websocket.send_text(msg)
            except asyncio.TimeoutError:
                await websocket.send_text('{"type":"ping"}')
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        bus.unsubscribe(q)


# ===================================================================== static
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/{path:path}", include_in_schema=False)
async def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
                            "img-src 'self' data: https:; connect-src 'self' ws: wss:; frame-ancestors 'none'")
    return resp
