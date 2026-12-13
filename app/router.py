"""Central Model Router and AI cost control — every AI request in the platform goes through `call()`.

Two tiers, both taken from Settings (never hard-coded here):
  flash – the configured fast model (openrouter_model_fast), the default for everything routine
  pro   – the configured strong model (openrouter_model), reserved for work that needs deeper reasoning

How a tier is chosen (`decide()`), in order:
  1. Deterministic evidence signals computed from the database with plain code (`signals()`), no AI involved:
       conflicts     – tools disagree (e.g. Nuclei reports a CVE the CVE engine's safe check refuted; the same tool
                       on the same target was positive once and negative once)
       critical      – a new high/critical, in-scope, non-noise finding, or a confirmed high/critical CVE
       cve_complex   – a high-CVSS CVE whose exploitability depends on conditions code cannot settle
       reportable    – confirmed / high-impact results that need a final reportability & severity judgement
     In AUTOMATIC mode a *new* conflict/critical/complex-CVE signal sends that turn straight to Pro (a Flash call
     would only escalate anyway). In ECONOMICAL mode Flash always goes first.
  2. Otherwise Flash. Flash may ask for escalation ("escalate": {reason, question}); `may_escalate()` grants it only
     if escalation is enabled, the per-scan Pro call limit and Pro budget allow it, the scan budget allows it, the
     evidence changed since the last escalation (no ping-pong without new information) and — in economical mode —
     a deterministic signal backs the request. Pro then gets a FOCUSED context (the question, Flash's analysis and the
     relevant evidence), not the whole scan history.

Cost control: every request is written to `ai_calls` with tokens, cached tokens, OpenRouter's actual cost when it is
returned, an estimate from configurable/refreshable pricing, the reason for the model choice, escalation and fallback.
A per-scan budget (with a warning threshold) is enforced before each call; when it is reached `BudgetExceeded` is
raised so the caller can pause and report what is unfinished — work is never silently marked complete.
Identical requests (same model + same prompt) are answered from `ai_cache` without a new request.
Fallback: Pro failing → Flash; Flash failing → Pro if limits allow; both recorded.
"""
import asyncio
import hashlib
import json
import re
import time
from datetime import datetime, timezone

import httpx

from . import db, llm
from .events import bus

TIERS = ("flash", "pro")
CACHE_TTL = 24 * 3600

DEFAULTS = {
    "ai_cost_mode": "auto",            # auto | economical
    "ai_scan_budget_usd": 1.00,        # 0 = no limit
    "ai_budget_warn_pct": 80,
    "ai_pro_max_calls": 4,             # Pro requests per scan (direct + escalations); 0 = Pro disabled
    "ai_pro_budget_usd": 0.40,         # Pro spend per scan; 0 = no separate Pro cap
    "ai_cache_enabled": True,
    "model_escalation": True,
}


def money(v: float) -> str:
    return f"${v:.2f}" if v >= 1 else f"${v:.4f}"


class BudgetExceeded(Exception):
    def __init__(self, scan_id, spent, limit, what=""):
        self.scan_id, self.spent, self.limit, self.what = scan_id, spent, limit, what
        super().__init__(f"AI budget reached for scan #{scan_id}: {money(spent)} of {money(limit)}"
                         + (f" — skipped: {what}" if what else ""))


# ------------------------------------------------------------------ settings / models
def cfg() -> dict:
    out = {}
    for k, v in DEFAULTS.items():
        val = db.get_setting(k, v)
        out[k] = v if val is None else val
    out["ai_cost_mode"] = out["ai_cost_mode"] if out["ai_cost_mode"] in ("auto", "economical") else "auto"
    for k in ("ai_scan_budget_usd", "ai_pro_budget_usd"):
        try:
            out[k] = max(0.0, float(out[k]))
        except (TypeError, ValueError):
            out[k] = DEFAULTS[k]
    for k in ("ai_budget_warn_pct", "ai_pro_max_calls"):
        try:
            out[k] = max(0, int(out[k]))
        except (TypeError, ValueError):
            out[k] = DEFAULTS[k]
    return out


def models() -> dict:
    pro = llm.current_model()
    return {"flash": llm.fast_model() or pro, "pro": pro or llm.fast_model()}


def model_of(tier: str) -> str:
    return models()["pro" if tier == "pro" else "flash"]


# ------------------------------------------------------------------ pricing (configurable + refreshable)
def pricing_table() -> dict:
    return db.get_setting("model_pricing", {}) or {}


async def refresh_pricing() -> dict:
    """Pull current prices for the configured models from OpenRouter's public catalogue. Manual overrides win."""
    table = pricing_table()
    try:
        async with httpx.AsyncClient(timeout=25) as client:
            r = await client.get(f"{llm.OPENROUTER}/models")
        r.raise_for_status()
        data = {m.get("id"): m for m in r.json().get("data", [])}
    except (httpx.HTTPError, ValueError) as e:
        return {"ok": False, "message": f"Could not fetch OpenRouter pricing ({e.__class__.__name__})", "pricing": table}
    now = time.time()
    for mid in set(models().values()) | set(table):
        m = data.get(mid)
        if not m:
            continue
        if (table.get(mid) or {}).get("source") == "manual":
            continue
        p = m.get("pricing") or {}
        table[mid] = {"prompt": _f(p.get("prompt")), "completion": _f(p.get("completion")),
                      "cache_read": _f(p.get("input_cache_read")), "overrides": p.get("overrides") or [],
                      "source": "openrouter", "fetched": now}
    db.set_setting("model_pricing", table)
    return {"ok": True, "message": f"Pricing refreshed for {len(table)} model(s)", "pricing": table}


def set_manual_price(model: str, prompt_per_m: float, completion_per_m: float, cache_per_m: float | None) -> dict:
    table = pricing_table()
    table[model] = {"prompt": prompt_per_m / 1e6, "completion": completion_per_m / 1e6,
                    "cache_read": (cache_per_m / 1e6) if cache_per_m is not None else None,
                    "overrides": [], "source": "manual", "fetched": time.time()}
    db.set_setting("model_pricing", table)
    return table


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _rate(p: dict, when: datetime) -> dict:
    """OpenRouter publishes time-of-day overrides (utc_days + HHMM utc_start/utc_end); apply the matching one."""
    day = when.strftime("%A").lower()
    hhmm = when.hour * 100 + when.minute
    for o in p.get("overrides") or []:
        if o.get("utc_days") and day not in o["utc_days"]:
            continue
        start, end = o.get("utc_start"), o.get("utc_end")
        if start is not None and end is not None:
            end = 2400 if end == 0 else end
            if not (start <= hhmm < end):
                continue
        return {"prompt": _f(o.get("prompt")) or p.get("prompt"), "completion": _f(o.get("completion")) or p.get("completion"),
                "cache_read": _f(o.get("input_cache_read")) if o.get("input_cache_read") is not None else p.get("cache_read")}
    return p


def estimate(model: str, prompt: int, completion: int, cached: int = 0, when: float | None = None) -> float | None:
    p = pricing_table().get(model)
    if not p or p.get("prompt") is None:
        return None
    r = _rate(p, datetime.fromtimestamp(when or time.time(), tz=timezone.utc))
    cached = min(cached or 0, prompt or 0)
    cache_price = r.get("cache_read") if r.get("cache_read") is not None else r["prompt"]
    return round((prompt - cached) * r["prompt"] + cached * cache_price + completion * (r.get("completion") or 0), 8)


# ------------------------------------------------------------------ ledger
def record(**kw) -> int:
    cols = ("scan_id", "run_id", "turn", "stage", "operation", "model", "tier", "reason", "escalation", "fallback",
            "cache_hit", "status", "prompt_tokens", "completion_tokens", "cached_tokens", "reasoning_tokens",
            "cost_actual", "cost_estimated", "cost_source", "duration_ms", "input_hash", "error", "evidence_fp",
            "signal_sig")
    kw.setdefault("created", time.time())
    keys = [c for c in cols if c in kw] + ["created"]
    rid = db.ex(f"INSERT INTO ai_calls({','.join(keys)}) VALUES({','.join('?' * len(keys))})", [kw[k] for k in keys])
    if kw.get("scan_id"):
        bus.publish({"type": "ai_cost", "scan_id": kw["scan_id"]})
    return rid


COST = "COALESCE(cost_actual, cost_estimated, 0)"


def scan_spend(scan_id: int | None) -> dict:
    if not scan_id:
        return {"total": 0.0, "pro": 0.0, "pro_calls": 0}
    r = db.one(f"SELECT COALESCE(SUM({COST}),0) total, "
               f"COALESCE(SUM(CASE WHEN tier='pro' THEN {COST} END),0) pro, "
               "SUM(CASE WHEN tier='pro' AND status='ok' AND cache_hit=0 THEN 1 ELSE 0 END) pro_calls "
               "FROM ai_calls WHERE scan_id=?", (scan_id,))
    return {"total": r["total"] or 0.0, "pro": r["pro"] or 0.0, "pro_calls": r["pro_calls"] or 0}


def _usage_tokens(u: dict) -> tuple[int, int, int, int]:
    u = u or {}
    pt = int(u.get("prompt_tokens") or u.get("input_tokens") or 0)
    ct = int(u.get("completion_tokens") or u.get("output_tokens") or 0)
    cached = int(((u.get("prompt_tokens_details") or {}).get("cached_tokens")) or u.get("cache_read_input_tokens") or 0)
    rt = int(((u.get("completion_tokens_details") or {}).get("reasoning_tokens")) or 0)
    return pt, ct, cached, rt


# ------------------------------------------------------------------ deterministic signals (no AI)
NOISE_TAGS = {"likely-false-positive", "version-only", "out-of-scope", "unscoped", "scope-conflict"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def evidence_fingerprint(scan_id: int) -> str:
    a = db.one("SELECT COUNT(*) n, COALESCE(MAX(id),0) m FROM results WHERE scan_id=?", (scan_id,))
    b = db.one("SELECT COUNT(*) n, COALESCE(MAX(id),0) m, "
               "SUM(CASE WHEN status IN ('completed','failed','skipped','cancelled') THEN 1 ELSE 0 END) d "
               "FROM steps WHERE scan_id=?", (scan_id,))
    c = db.one("SELECT COUNT(*) n, COALESCE(MAX(updated),0) u FROM cve_findings WHERE scan_id=?", (scan_id,))
    n = db.one("SELECT COUNT(*) n FROM agent_events WHERE scan_id=? AND kind='user_note'", (scan_id,))
    return hashlib.sha1(json.dumps([a, b, c, n], default=str, sort_keys=True).encode()).hexdigest()[:16]


def signals(scan_id: int) -> dict:
    out = {"conflicts": [], "critical": [], "cve_complex": [], "reportable": [], "leads": []}
    findings = db.q("SELECT id, value, host, source, title, tags, data FROM results WHERE scan_id=? AND kind='finding'",
                    (scan_id,))
    cves = db.q("SELECT * FROM cve_findings WHERE scan_id=?", (scan_id,))
    # conflict (a): a tool reports a CVE that the CVE engine's safe validation refuted / could not reproduce
    refuted = {(r["cve"].upper(), r["host"]) for r in cves if r["status"] in ("not_applicable", "false_positive")}
    for f in findings:
        if f["source"] == "cve-engine":
            continue
        text = f"{f['title'] or ''} {f['value'] or ''} {f['data'] or ''}"
        for cid in {m.upper() for m in CVE_RE.findall(text)}:
            if (cid, f["host"]) in refuted:
                out["conflicts"].append({"id": f"cve:{cid}:{f['host']}", "text":
                                         f"{f['source']} reports {cid} on {f['host']}, but the CVE engine's safe check "
                                         "did not reproduce it"})
    # conflict (b): the same tool on the same targets was positive once and negative once
    seen = {}
    for s in db.q("SELECT s.id, s.tool, s.result_state, a.targets FROM steps s LEFT JOIN agent_actions a "
                  "ON a.id=s.action_id WHERE s.scan_id=? AND s.result_state IN ('positive','negative')", (scan_id,)):
        key = (s["tool"], s["targets"] or "")
        seen.setdefault(key, set()).add((s["result_state"], s["id"]))
    for (tool, tg), states in seen.items():
        if {x[0] for x in states} == {"positive", "negative"}:
            out["conflicts"].append({"id": f"state:{tool}:{hashlib.sha1(tg.encode()).hexdigest()[:8]}",
                                     "text": f"{tool} was positive in one run and negative in another on the same "
                                             f"targets ({', '.join(json.loads(tg)[:3]) if tg else 'pipeline'})"})
    for f in findings:
        tags = set((f["tags"] or "").split(","))
        if tags & NOISE_TAGS or f["source"] == "cve-engine":
            continue
        d = json.loads(f["data"] or "{}")
        sev = d.get("severity")
        text = f"[{sev}] {f['source']}: {f['title']} @ {d.get('url', f['host'])}"
        # Only VALIDATED evidence sends work straight to Pro: positives from the Testing tools (dalfox, sqlmap, crlfuzz,
        # nuclei testing profile) and high-confidence secrets. A recon tool's unverified "high" (a regex match, an info
        # template) is a lead: Flash reads it first and escalates only if it judges the impact needs deep analysis.
        validated = "via-testing" in tags or "confidence-high-confidence-secret" in tags
        if sev in ("high", "critical"):
            if validated:
                out["critical"].append({"id": f"f:{f['id']}", "text": text})
                out["reportable"].append({"id": f"f:{f['id']}", "text": f"[{sev}] {f['title']}"})
            else:
                out["leads"].append({"id": f"l:{f['id']}", "text": text + " (unverified lead)"})
        elif sev == "medium" and validated:
            out["reportable"].append({"id": f"f:{f['id']}", "text": f"[medium] {f['title']}"})
    for r in cves:
        sev = (r["severity"] or "").lower()
        if r["status"] == "confirmed":
            out["reportable"].append({"id": f"cve:{r['id']}", "text": f"confirmed {r['cve']} ({sev}) on {r['target']}"})
            if sev in ("high", "critical"):
                out["critical"].append({"id": f"cve:{r['id']}", "text": f"confirmed {r['cve']} ({sev}) on {r['target']}"})
        poc = json.loads(r["poc"] or "{}") if isinstance(r["poc"], str) else (r["poc"] or {})
        if (r["status"] in ("poc_found", "manual_approval_required", "inconclusive") and (r["cvss"] or 0) >= 7
                and poc.get("conditions") and r.get("ai_verdict") in (None, "", "needs_pro")):
            out["cve_complex"].append({"id": f"cvec:{r['id']}", "text": f"{r['cve']} (CVSS {r['cvss']}) on {r['target']}: "
                                                                     f"{(poc.get('conditions') or '')[:160]}"})
    return out


def _sig(items: list[dict]) -> str:
    return hashlib.sha1(json.dumps(sorted(i["id"] for i in items)).encode()).hexdigest()[:16] if items else ""


def _seen_by_pro(scan_id: int) -> set[str]:
    """Signal ids already handed to Pro on this scan (so the same evidence doesn't trigger Pro twice)."""
    out = set()
    for r in db.q("SELECT signal_sig FROM ai_calls WHERE scan_id=? AND tier='pro' AND status='ok' AND signal_sig IS NOT NULL",
                  (scan_id,)):
        out |= set((r["signal_sig"] or "").split("|"))
    return out


def new_signals(scan_id: int, sig: dict, kinds=("conflicts", "critical", "cve_complex")) -> list[dict]:
    seen = _seen_by_pro(scan_id)
    return [i for k in kinds for i in sig.get(k, []) if i["id"] not in seen]


def signal_ids(items: list[dict]) -> str:
    return "|".join(sorted({i["id"] for i in items}))


# ------------------------------------------------------------------ decisions
def pro_allowed(scan_id: int | None) -> tuple[bool, str]:
    c = cfg()
    if not models()["pro"] or models()["pro"] == models()["flash"]:
        return False, "no separate Pro model configured"
    if c["ai_pro_max_calls"] <= 0:
        return False, "Pro is disabled (Pro call limit 0)"
    if scan_id:
        sp = scan_spend(scan_id)
        if sp["pro_calls"] >= c["ai_pro_max_calls"]:
            return False, f"Pro call limit reached ({sp['pro_calls']}/{c['ai_pro_max_calls']} this scan)"
        if c["ai_pro_budget_usd"] and sp["pro"] >= c["ai_pro_budget_usd"]:
            return False, f"Pro budget reached ({money(sp['pro'])} of {money(c['ai_pro_budget_usd'])})"
    return True, ""


def decide(scan_id: int | None, stage: str, operation: str, sig: dict | None = None) -> tuple[str, str, str]:
    """Return (tier, reason, signal_ids_addressed)."""
    c = cfg()
    mode = c["ai_cost_mode"]
    sig = sig or {}
    if operation in ("agent_turn",) and mode == "auto" and scan_id:
        fresh = new_signals(scan_id, sig)
        if fresh:
            ok, why = pro_allowed(scan_id)
            kinds = sorted({k for k in ("conflicts", "critical", "cve_complex")
                            for i in sig.get(k, []) if i in fresh})
            if ok:
                return "pro", (f"new {', '.join(kinds)} evidence needs deep reasoning: "
                               + "; ".join(i["text"] for i in fresh[:3])), signal_ids(fresh)
            return "flash", f"Pro wanted ({', '.join(kinds)}) but {why} — Flash handles it", ""
    if operation == "report":
        rep = sig.get("reportable") or []
        if rep and (mode == "auto" or sig.get("critical")):
            ok, why = pro_allowed(scan_id)
            if ok:
                return "pro", f"final reportability/severity assessment of {len(rep)} result(s)", signal_ids(rep)
            return "flash", f"report on Flash ({why})", ""
        return "flash", "routine summary/report — no reportable high-impact results", ""
    if operation == "final_assessment":
        return "pro", "final reportability and severity assessment", signal_ids(sig.get("reportable") or [])
    routine = {"agent_turn": f"routine {stage} decision", "cve_assess": "routine CVE applicability batch",
               "test_connection": "connection test"}
    return "flash", routine.get(operation, f"routine {operation}"), ""


def may_escalate(scan_id: int | None, sig: dict | None = None) -> tuple[bool, str]:
    c = cfg()
    if not c["model_escalation"]:
        return False, "escalation is disabled in Settings"
    ok, why = pro_allowed(scan_id)
    if not ok:
        return False, why
    if scan_id:
        fp = evidence_fingerprint(scan_id)
        last = db.one("SELECT evidence_fp FROM ai_calls WHERE scan_id=? AND escalation=1 AND status='ok' "
                      "ORDER BY id DESC LIMIT 1", (scan_id,))
        if last and last["evidence_fp"] == fp:
            return False, "no new evidence since the last escalation"
        if c["ai_cost_mode"] == "economical":
            g = sig or {}
            backing = g.get("conflicts") or g.get("critical") or g.get("cve_complex") or g.get("leads")
            if not backing:
                return False, "economical mode: escalation needs a conflict, high-impact finding/lead or complex CVE"
        if c["ai_scan_budget_usd"] and scan_spend(scan_id)["total"] >= c["ai_scan_budget_usd"]:
            return False, "scan budget reached"
    return True, ""


def check_budget(scan_id: int | None, what: str = "") -> dict:
    """Raise BudgetExceeded when the scan budget is used; emit a one-time warning near the threshold."""
    c = cfg()
    if not scan_id or not c["ai_scan_budget_usd"]:
        return {"limit": 0, "spent": scan_spend(scan_id)["total"] if scan_id else 0}
    spent = scan_spend(scan_id)["total"]
    limit = c["ai_scan_budget_usd"]
    if spent >= limit:
        raise BudgetExceeded(scan_id, spent, limit, what)
    if c["ai_budget_warn_pct"] and spent >= limit * c["ai_budget_warn_pct"] / 100:
        if not db.one("SELECT 1 FROM ai_calls WHERE scan_id=? AND status='budget_warning'", (scan_id,)):
            record(scan_id=scan_id, stage="system", operation="budget_warning", status="budget_warning",
                   reason=f"AI spend {money(spent)} reached {c['ai_budget_warn_pct']}% of the {money(limit)} scan budget",
                   cost_source="none")
            bus.publish({"type": "agent", "scan_id": scan_id,
                         "note": f"AI budget warning: {money(spent)} of {money(limit)} used"})
    return {"limit": limit, "spent": spent}


# ------------------------------------------------------------------ the call
RETRY_DELAYS = (2, 6)  # seconds between same-model retries for transient errors


def error_kind(e) -> str:
    """fatal (account/key: stop), transient (network/timeout/rate limit: retry same model), model (switch tiers)."""
    t = str(e or "")
    if any(c in t for c in ("(401)", "(402)", "(403)", "No OpenRouter API key")):
        return "fatal"
    if any(c in t for c in ("Could not reach", "timed out", "(408)", "(429)", "stream error")):
        return "transient"
    return "model"


def _hash(model: str, system: str, messages: list[dict], max_tokens: int) -> str:
    return hashlib.sha256(json.dumps([model, system, messages, max_tokens], sort_keys=True).encode()).hexdigest()


async def call(*, scan_id: int | None, stage: str, operation: str, system: str, messages: list[dict],
               tier: str = "flash", reason: str = "", on_text=None, max_tokens: int = 16000,
               run_id: int | None = None, turn: int | None = None, escalation: bool = False,
               signal_sig: str = "", use_cache: bool = True, validate=None) -> llm.ChatResult:
    """Single entry point for model requests. Returns llm.ChatResult with extra attributes:
    .tier .reason .fallback .cache_hit .call_id .cost."""
    check_budget(scan_id, f"{stage} {operation}")
    c = cfg()
    if tier == "pro":
        ok, why = pro_allowed(scan_id)
        if not ok:
            tier, reason = "flash", f"{reason} → downgraded to Flash: {why}"
    model = model_of(tier)
    fp = evidence_fingerprint(scan_id) if scan_id else None
    h = _hash(model, system, messages, max_tokens)
    if use_cache and c["ai_cache_enabled"]:
        hit = db.one("SELECT * FROM ai_cache WHERE input_hash=? AND created>?", (h, time.time() - CACHE_TTL))
        if hit:
            res = llm.ChatResult(text=hit["text"], reasoning=hit["reasoning"] or "", finish="stop", model=hit["model"])
            if on_text and res.text:
                r = on_text("text", res.text)
                if hasattr(r, "__await__"):
                    await r
            res.tier, res.reason, res.fallback, res.cache_hit, res.cost = tier, reason, None, True, 0.0
            res.call_id = record(scan_id=scan_id, run_id=run_id, turn=turn, stage=stage, operation=operation,
                                 model=model, tier=tier, reason=f"identical request answered from cache ({reason})",
                                 escalation=int(escalation), cache_hit=1, status="ok", cost_actual=0.0,
                                 cost_estimated=0.0, cost_source="actual", input_hash=h, evidence_fp=fp,
                                 signal_sig=signal_sig or None)
            return res
    fallback = None
    t0 = time.time()

    async def attempt(mdl: str, tr: str):
        """Same model, with retries for transient errors (network, timeout, 429) — another model can't fix those."""
        nonlocal t0
        for n in range(len(RETRY_DELAYS) + 1):
            t0 = time.time()
            try:
                return await llm.stream_chat(system, messages, on_text, max_tokens=max_tokens, model=mdl), None
            except llm.LLMError as e:
                kind = error_kind(e)
                record(scan_id=scan_id, run_id=run_id, turn=turn, stage=stage, operation=operation, model=mdl, tier=tr,
                       reason=reason, escalation=int(escalation), status="error",
                       error=f"[{kind}{' · retrying' if kind == 'transient' and n < len(RETRY_DELAYS) else ''}] {str(e)[:480]}",
                       cost_source="none", duration_ms=int((time.time() - t0) * 1000), input_hash=h, evidence_fp=fp)
                if kind == "transient" and n < len(RETRY_DELAYS):
                    await asyncio.sleep(RETRY_DELAYS[n])
                    continue
                return None, e
        return None, None

    res, err = await attempt(model, tier)
    if res is None:
        # Only a MODEL-specific failure (unknown model, no provider, provider down) justifies switching tiers.
        other = "flash" if tier == "pro" else "pro"
        ok = True if other == "flash" else pro_allowed(scan_id)[0]
        if error_kind(err) != "model" or not ok or model_of(other) == model:
            raise err
        fallback = f"{tier}→{other}: {str(err)[:160]}"
        tier, model = other, model_of(other)
        res, err2 = await attempt(model, tier)
        if res is None:
            raise err2
    pt, ct, cached, rt = _usage_tokens(res.usage)
    actual = (res.usage or {}).get("cost")
    actual = float(actual) if isinstance(actual, (int, float)) else None
    est = estimate(res.model or model, pt, ct, cached) if pt or ct else None
    if est is None and (pt or ct):
        est = estimate(model, pt, ct, cached)
    res.tier, res.reason, res.fallback, res.cache_hit = tier, reason, fallback, False
    res.cost = actual if actual is not None else (est or 0.0)
    res.call_id = record(scan_id=scan_id, run_id=run_id, turn=turn, stage=stage, operation=operation,
                         model=res.model or model, tier=tier, reason=reason, escalation=int(escalation),
                         fallback=fallback, status="ok", prompt_tokens=pt, completion_tokens=ct, cached_tokens=cached,
                         reasoning_tokens=rt, cost_actual=actual, cost_estimated=est,
                         cost_source="actual" if actual is not None else ("estimate" if est is not None else "none"),
                         duration_ms=int((time.time() - t0) * 1000), input_hash=h, evidence_fp=fp,
                         signal_sig=signal_sig or None)
    valid = validate(res.text) if validate else True
    if use_cache and c["ai_cache_enabled"] and res.text and valid and res.finish not in ("max_tokens",):
        db.ex("INSERT OR REPLACE INTO ai_cache(input_hash,model,text,reasoning,usage,created) VALUES(?,?,?,?,?,?)",
              (h, res.model or model, res.text, res.reasoning[-20000:], json.dumps(res.usage or {}), time.time()))
    return res


# ------------------------------------------------------------------ reporting
def scan_summary(scan_id: int) -> dict:
    rows = db.q("SELECT * FROM ai_calls WHERE scan_id=? ORDER BY id", (scan_id,))
    c = cfg()
    tot = {"total": 0.0, "actual": 0.0, "estimated_only": 0.0, "prompt_tokens": 0, "completion_tokens": 0,
           "cached_tokens": 0, "calls": 0, "cache_hits": 0, "escalations": 0, "errors": 0, "fallbacks": 0}
    by_tier = {t: {"cost": 0.0, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0} for t in TIERS}
    by_stage, by_op = {}, {}
    for r in rows:
        if r["status"] in ("budget_warning",):
            continue
        cost = r["cost_actual"] if r["cost_actual"] is not None else (r["cost_estimated"] or 0.0)
        if r["status"] == "error":
            tot["errors"] += 1
            continue
        if r["status"] != "ok":
            continue
        tot["total"] += cost
        if r["cost_actual"] is not None:
            tot["actual"] += cost
        else:
            tot["estimated_only"] += cost
        tot["calls"] += 0 if r["cache_hit"] else 1
        tot["cache_hits"] += r["cache_hit"] or 0
        tot["escalations"] += r["escalation"] or 0
        tot["fallbacks"] += 1 if r["fallback"] else 0
        for k in ("prompt_tokens", "completion_tokens", "cached_tokens"):
            tot[k] += r[k] or 0
        t = by_tier.setdefault(r["tier"] or "flash", {"cost": 0.0, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0})
        t["cost"] += cost
        t["calls"] += 0 if r["cache_hit"] else 1
        t["prompt_tokens"] += r["prompt_tokens"] or 0
        t["completion_tokens"] += r["completion_tokens"] or 0
        by_stage[r["stage"]] = by_stage.get(r["stage"], 0.0) + cost
        by_op[r["operation"]] = by_op.get(r["operation"], 0.0) + cost
    pro_events = [{"id": r["id"], "turn": r["turn"], "stage": r["stage"], "operation": r["operation"],
                   "reason": r["reason"], "escalation": bool(r["escalation"]), "fallback": r["fallback"],
                   "cost": r["cost_actual"] if r["cost_actual"] is not None else r["cost_estimated"]}
                  for r in rows if r["tier"] == "pro" and r["status"] == "ok"]
    notes = [{"turn": r["turn"], "operation": r["operation"], "status": r["status"], "reason": r["reason"]}
             for r in rows if r["status"] in ("skipped_budget", "skipped_duplicate", "budget_warning", "declined")]
    incidents = [{"turn": r["turn"], "operation": r["operation"], "model": r["model"], "tier": r["tier"],
                  "kind": "error" if r["status"] == "error" else "fallback",
                  "detail": (r["error"] if r["status"] == "error" else r["fallback"]) or ""}
                 for r in rows if r["status"] == "error" or (r["fallback"] and r["status"] == "ok")]
    return {"totals": tot, "by_tier": by_tier, "by_stage": by_stage, "by_operation": by_op,
            "pro_calls": pro_events, "notes": notes, "incidents": incidents, "budget": c["ai_scan_budget_usd"],
            "pro_budget": c["ai_pro_budget_usd"], "pro_max_calls": c["ai_pro_max_calls"], "mode": c["ai_cost_mode"],
            "calls": [{k: r[k] for k in ("id", "turn", "stage", "operation", "model", "tier", "reason", "escalation",
                                          "fallback", "cache_hit", "status", "prompt_tokens", "completion_tokens",
                                          "cached_tokens", "cost_actual", "cost_estimated", "cost_source", "created")}
                      for r in rows[-200:]]}


def platform_summary(days: int = 30) -> dict:
    ok = "status='ok'"
    tot = db.one(f"SELECT COALESCE(SUM({COST}),0) cost, COUNT(DISTINCT scan_id) scans, "
                 "SUM(CASE WHEN cache_hit=0 THEN 1 ELSE 0 END) calls, SUM(prompt_tokens) pt, SUM(completion_tokens) ct, "
                 "SUM(cached_tokens) cached, "
                 "COALESCE(SUM(CASE WHEN cost_actual IS NOT NULL THEN cost_actual END),0) actual "
                 f"FROM ai_calls WHERE {ok}")
    tiers = {r["tier"] or "flash": {"cost": r["cost"], "calls": r["calls"]} for r in db.q(
        f"SELECT tier, COALESCE(SUM({COST}),0) cost, SUM(CASE WHEN cache_hit=0 THEN 1 ELSE 0 END) calls "
        f"FROM ai_calls WHERE {ok} GROUP BY tier")}
    stages = db.q(f"SELECT stage, COALESCE(SUM({COST}),0) cost, COUNT(*) calls FROM ai_calls WHERE {ok} "
                  "GROUP BY stage ORDER BY cost DESC")
    ops = db.q(f"SELECT operation, COALESCE(SUM({COST}),0) cost, COUNT(*) calls FROM ai_calls WHERE {ok} "
               "GROUP BY operation ORDER BY cost DESC LIMIT 10")
    since = time.time() - days * 86400
    trend = db.q(f"SELECT date(created,'unixepoch') day, COALESCE(SUM({COST}),0) cost, "
                 f"COALESCE(SUM(CASE WHEN tier='pro' THEN {COST} END),0) pro FROM ai_calls WHERE {ok} AND created>? "
                 "GROUP BY day ORDER BY day", (since,))
    per_scan = db.q(f"SELECT a.scan_id, s.name, COALESCE(SUM({COST}),0) cost, "
                    f"COALESCE(SUM(CASE WHEN a.tier='pro' THEN {COST} END),0) pro, COUNT(*) calls "
                    "FROM ai_calls a LEFT JOIN scans s ON s.id=a.scan_id "
                    f"WHERE a.{ok} AND a.scan_id IS NOT NULL GROUP BY a.scan_id ORDER BY a.scan_id DESC LIMIT 20")
    scans = tot["scans"] or 0
    in_scans = db.one(f"SELECT COALESCE(SUM({COST}),0) c FROM ai_calls WHERE {ok} AND scan_id IS NOT NULL")["c"] or 0.0
    return {"total": tot["cost"], "actual": tot["actual"], "calls": tot["calls"] or 0, "scans": scans,
            "scan_total": in_scans, "outside_scans": (tot["cost"] or 0.0) - in_scans,
            "avg_per_scan": (in_scans / scans) if scans else 0.0, "prompt_tokens": tot["pt"] or 0,
            "completion_tokens": tot["ct"] or 0, "cached_tokens": tot["cached"] or 0, "by_tier": tiers,
            "by_stage": stages, "top_operations": ops, "trend": trend, "per_scan": per_scan,
            "models": models(), "mode": cfg()["ai_cost_mode"], "pricing": pricing_table()}


def backfill_history() -> int:
    """One-time import of usage already stored in agent_events (scans before the router existed)."""
    if db.get_setting("ai_calls_backfilled"):
        return 0
    n = 0
    for e in db.q("SELECT run_id, scan_id, turn, data, created FROM agent_events WHERE kind='analysis' ORDER BY id"):
        d = json.loads(e["data"] or "{}")
        u = d.get("usage") or {}
        if not u:
            continue
        pt, ct, cached, rt = _usage_tokens(u)
        model = d.get("model") or ""
        tier = "flash" if d.get("tier") == "fast" else ("pro" if d.get("tier") == "strong" else
                                                        ("flash" if "flash" in model else "pro"))
        actual = u.get("cost") if isinstance(u.get("cost"), (int, float)) else None
        stage = d.get("stage") if d.get("stage") in ("recon", "analysis", "testing") else "analysis"
        record(scan_id=e["scan_id"], run_id=e["run_id"], turn=e["turn"], stage=stage, operation="agent_turn",
               model=model, tier=tier, reason="legacy per-stage routing (before the Model Router)", status="ok",
               prompt_tokens=pt, completion_tokens=ct, cached_tokens=cached, reasoning_tokens=rt,
               cost_actual=actual, cost_estimated=estimate(model, pt, ct, cached, e["created"]),
               cost_source="actual" if actual is not None else "estimate", created=e["created"])
        n += 1
    db.set_setting("ai_calls_backfilled", True)
    return n
