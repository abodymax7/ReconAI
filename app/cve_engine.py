"""CVE Execution Engine.

Goes beyond "this version has known CVEs". For every technology/version discovered during recon it:

  1. Correlates the component + version with known CVEs (a curated local knowledge base, plus OSV.dev when the host
     has outbound access — never a single source).
  2. Decides version applicability — a CVE is only relevant if the detected version is actually in the affected range.
  3. Finds PoCs / technical detail (curated safe checks + the advisory references), recording source, author/date,
     affected versions, conditions, type, expected proof, verification status and side effects.
  4. Validates safely, in levels, and only ever runs curated, declarative, READ-ONLY checks — it never downloads or
     executes arbitrary exploit code:
        L1 passive            – version/ component applicability only, no request to the target.
        L2 non-invasive       – a safe HTTP check with a control request (soft-200 aware).
        L3 safe proof         – a harmless unique marker where the class allows it (reflected value, benign redirect).
     Anything destructive/intrusive (RCE, data extraction, DoS, auth brute force, state change) is never executed:
     it becomes `manual_approval_required`.
  5. Confirms only on reproduced evidence. A vulnerable version, an online PoC or a template match is NOT a
     confirmation on its own.

Everything respects the program policy, selected scope, required headers, rate limit and exclusions enforced by the
rest of the platform. Statuses: candidate · poc_found · validated_for_target · confirmed · not_applicable ·
inconclusive · blocked_by_policy · manual_approval_required · false_positive.
"""
import asyncio
import json
import re
import secrets
import time

import httpx

from . import db
from .config import DATA_DIR
from .scanner import build_scope
from .scope import host_of

KB_PATH = DATA_DIR / "cve-kb.json"

STATUS = ("candidate", "poc_found", "validated_for_target", "confirmed", "not_applicable", "inconclusive",
          "blocked_by_policy", "manual_approval_required", "false_positive")

# vuln classes we can prove with a harmless marker; everything else that needs active proof → manual approval
SAFE_PROOF_CLASSES = {"reflected-xss", "open-redirect", "info-disclosure", "path-disclosure", "version-disclosure"}
DESTRUCTIVE_CLASSES = {"rce", "sqli", "deserialization", "ssrf", "lfi", "file-write", "auth-bypass", "dos",
                       "xxe", "command-injection"}


# ------------------------------------------------------------------ knowledge base
def load_kb() -> dict:
    try:
        return json.loads(KB_PATH.read_text())
    except (OSError, ValueError):
        return {}


def _norm_component(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (name or "").lower())


# ------------------------------------------------------------------ version maths
def _ver_tuple(v: str) -> tuple:
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts[:5]) or (0,)


def version_lt(a: str, b: str) -> bool:
    return _ver_tuple(a) < _ver_tuple(b)


def affected(version: str, entry: dict) -> bool:
    """Is `version` within the CVE's affected range? Supports {below, atleast, exact[]}.
    Unknown version → treated as affected (conservative) but flagged by the caller."""
    if not version:
        return True
    if entry.get("ranges"):  # several affected branches, e.g. Struts 2.3.5–2.3.31 and 2.5–2.5.10
        return any(affected(version, r) for r in entry["ranges"])
    if entry.get("exact") and version in entry["exact"]:
        return True
    below = entry.get("below") or entry.get("fixed")
    atleast = entry.get("atleast") or entry.get("introduced")
    ok = True
    if below:
        ok = ok and version_lt(version, below)
    if atleast:
        ok = ok and not version_lt(version, atleast)
    if not below and not atleast and not entry.get("exact"):
        return True
    return ok


# ------------------------------------------------------------------ candidate gathering
def gather_candidates(scan_id: int) -> list[dict]:
    """Components + versions discovered during recon, from Retire.js, Nuclei tech, httpx tech and wpprobe."""
    out, seen = [], set()

    def add(component, version, target, host, src):
        if not component:
            return
        key = (_norm_component(component), version or "", host or "")
        if key in seen:
            return
        seen.add(key)
        out.append({"component": component, "version": version or "", "target": target, "host": host, "source": src})

    for r in db.q("SELECT value, host, data FROM results WHERE scan_id=? AND kind='finding' AND source='retirejs'",
                  (scan_id,)):
        d = json.loads(r["data"] or "{}")
        comp, ver = d.get("component"), d.get("version")
        url = d.get("url") or (f"https://{r['host']}" if r["host"] else None)
        add(comp, ver, url, r["host"] or host_of(url or ""), "retirejs")
    # httpx tech column (e.g. "jQuery:3.7.1,Bootstrap")
    for r in db.q("SELECT value, host, tech FROM results WHERE scan_id=? AND kind='live' AND tech IS NOT NULL",
                  (scan_id,)):
        for t in (r["tech"] or "").split(","):
            t = t.strip()
            if not t:
                continue
            m = re.match(r"(.+?)[:/ ]v?(\d[\d.]*)$", t)
            comp, ver = (m.group(1), m.group(2)) if m else (t, "")
            add(comp, ver, r["value"], r["host"], "httpx")
    # nuclei tech findings often carry the matched product/version in data
    for r in db.q("SELECT value, host, data FROM results WHERE scan_id=? AND kind='finding' AND source='nuclei-analysis'",
                  (scan_id,)):
        d = json.loads(r["data"] or "{}")
        meta = d.get("metadata") or {}
        comp = meta.get("product") or d.get("product")
        ver = meta.get("version") or d.get("version")
        if comp:
            add(comp, ver, d.get("url"), r["host"], "nuclei")
    return out


# ------------------------------------------------------------------ CVE correlation (KB + OSV)
OSV_ECOSYSTEM = {"jquery": "npm", "bootstrap": "npm", "lodash": "npm", "angular": "npm", "angularjs": "npm",
                 "vue": "npm", "react": "npm", "moment": "npm", "axios": "npm", "jquery-ui": "npm",
                 "handlebars": "npm", "dompurify": "npm"}


async def _osv_cves(client: httpx.AsyncClient, component: str, version: str) -> list[dict]:
    eco = OSV_ECOSYSTEM.get(_norm_component(component))
    if not eco or not version:
        return []
    try:
        r = await client.post("https://api.osv.dev/v1/query",
                              json={"version": version, "package": {"name": component.lower(), "ecosystem": eco}},
                              timeout=12)
        if r.status_code != 200:
            return []
        vulns = r.json().get("vulns") or []
    except Exception:  # noqa: BLE001  (OSV optional; offline falls back to the KB)
        return []
    out = []
    for v in vulns[:12]:
        aliases = v.get("aliases") or []
        cve = next((a for a in aliases if a.startswith("CVE-")), v.get("id"))
        sev = (v.get("database_specific") or {}).get("severity") or ""
        cvss = None
        for s in v.get("severity") or []:
            if s.get("type", "").startswith("CVSS"):
                m = re.search(r"\d+\.\d+", s.get("score", ""))
                cvss = float(m.group()) if m else None
        out.append({"cve": cve, "summary": (v.get("summary") or "")[:300], "cvss": cvss,
                    "severity": (sev or "").lower() or _sev_from_cvss(cvss), "source": "osv",
                    "refs": [x.get("url") for x in (v.get("references") or [])][:8], "vuln_type": "",
                    "safe_check": None, "below": None})
    return out


def _sev_from_cvss(cvss) -> str:
    if cvss is None:
        return "medium"
    return ("critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low")


def kb_cves(component: str, version: str) -> list[dict]:
    kb = load_kb()
    entry = kb.get(_norm_component(component))
    if not entry:
        return []
    out = []
    for c in entry.get("cves", []):
        out.append({**c, "source": "kb", "component_display": entry.get("display", component)})
    return out


# ------------------------------------------------------------------ safe validation (declarative checks only)
class Rate:
    def __init__(self, rate: float):
        self.delay = 1.0 / max(0.1, rate)
        self.last = 0.0

    async def wait(self):
        now = time.monotonic()
        gap = self.last + self.delay - now
        if gap > 0:
            await asyncio.sleep(gap)
        self.last = time.monotonic()


async def _fetch(client, method, url, headers, rate, timeout=12):
    await rate.wait()
    try:
        r = await client.request(method, url, headers=headers, timeout=timeout, follow_redirects=False)
        body = r.text[:200_000]
        return {"status": r.status_code, "body": body, "headers": dict(r.headers), "len": len(body)}
    except Exception as e:  # noqa: BLE001
        return {"status": 0, "body": "", "headers": {}, "len": 0, "error": e.__class__.__name__}


def _match(resp: dict, spec: dict, marker: str | None) -> bool:
    if not resp or not spec:
        return False
    if "status" in spec and resp["status"] != spec["status"]:
        return False
    if spec.get("status_in") and resp["status"] not in spec["status_in"]:
        return False
    body = resp.get("body") or ""
    needle = spec.get("body_contains")
    if needle:
        needle = needle.replace("{{marker}}", marker or "")
        if needle not in body:
            return False
    hdr = spec.get("header_contains")
    if hdr:
        joined = " ".join(f"{k}: {v}" for k, v in (resp.get("headers") or {}).items())
        if hdr.replace("{{marker}}", marker or "") not in joined:
            return False
    loc = spec.get("location_contains")
    if loc:
        if (loc.replace("{{marker}}", marker or "")) not in (resp.get("headers") or {}).get("location", ""):
            return False
    return True


async def _run_safe_check(client, base, check, headers, rate, policy_active: bool) -> dict:
    """Execute one curated, read-only check. Returns an evidence dict with a verdict.
    verdict ∈ reproduced | not_reproduced | inconclusive | blocked_by_policy | needs_manual."""
    level = int(check.get("level", 2))
    vclass = check.get("class", "")
    if vclass in DESTRUCTIVE_CLASSES or check.get("destructive"):
        return {"verdict": "needs_manual", "reason": f"class '{vclass}' needs intrusive actions — manual approval"}
    if level >= 2 and not policy_active:
        return {"verdict": "blocked_by_policy", "reason": "policy does not permit active testing; passive only"}
    if level == 3 and vclass not in SAFE_PROOF_CLASSES:
        return {"verdict": "needs_manual", "reason": f"safe proof not defined for class '{vclass}'"}
    # For a safe reflected/marker proof the marker carries the characters that output-encoding would neutralise, so a
    # properly-escaping (patched) target is correctly NOT confirmed. The marker is harmless (no script execution).
    marker = None
    if level == 3:
        tok = "reconai" + secrets.token_hex(4)
        marker = f"<{tok}>" if vclass == "reflected-xss" else tok
    from urllib.parse import quote
    path = (check.get("path") or "/").replace("{{marker}}", quote(marker, safe="") if marker else "")
    method = check.get("method", "GET").upper()
    url = base.rstrip("/") + ("" if path.startswith("/") else "/") + path
    test = await _fetch(client, method, url, headers, rate)
    ok = _match(test, check.get("match") or {}, marker)
    ev = {"url": url, "method": method, "marker": marker, "test_status": test.get("status"),
          "test_excerpt": (test.get("body") or "")[:400], "side_effects": check.get("side_effects", "read-only")}
    if test.get("error"):
        ev["error"] = test["error"]
        return {"verdict": "inconclusive", "reason": f"request error: {test['error']}", "evidence": ev}
    # control request guards against soft-200 / generic pages
    ctrl_path = (check.get("control_path") or f"/reconai-{secrets.token_hex(5)}")
    control = await _fetch(client, method, base.rstrip("/") + ctrl_path, headers, rate)
    ctrl_match = _match(control, check.get("match") or {}, marker)
    ev["control_status"] = control.get("status")
    if ok and ctrl_match:
        return {"verdict": "inconclusive", "reason": "control request also matched (soft-404 / generic page)",
                "evidence": ev}
    if ok:
        return {"verdict": "reproduced", "reason": check.get("expected", "safe check reproduced on target"),
                "evidence": ev, "level": level}
    return {"verdict": "not_reproduced", "reason": "safe check did not reproduce on the target", "evidence": ev}


# ------------------------------------------------------------------ orchestration
def _policy_active(cfg: dict) -> bool:
    rules = cfg.get("policy_rules") or {}
    return not rules.get("no_automation", False)


async def run(scan_id: int, options: dict | None = None, emit=None) -> dict:
    """Investigate CVEs for a scan's discovered components. Writes cve_findings and mirrors confirmed/high results
    into the findings table so Analysis sees them. Returns a summary dict."""
    options = options or {}
    s = db.one("SELECT program, config FROM scans WHERE id=?", (scan_id,))
    if not s:
        return {"error": "scan not found"}
    cfg = json.loads(s["config"] or "{}")
    program = s["program"]
    sc = build_scope(cfg, program)
    guard = sc["guard"]
    st = cfg.get("settings", {})
    headers = {}
    for h in st.get("headers", []):
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    rate = Rate(st.get("rate_limit", 5))
    policy_active = _policy_active(cfg)
    max_level = int(options.get("level", 3))
    comp_filter = _norm_component(options.get("component", "")) if options.get("component") else None

    candidates = gather_candidates(scan_id)
    if comp_filter:
        candidates = [c for c in candidates if comp_filter in _norm_component(c["component"])]
    summary = {"candidates": len(candidates), "cve_rows": 0, "confirmed": 0, "not_applicable": 0,
               "manual": 0, "blocked": 0, "poc_found": 0, "inconclusive": 0}

    def _emit(msg):
        if emit:
            emit(msg)

    async with httpx.AsyncClient(verify=False, headers={"User-Agent": "Mozilla/5.0 (compatible; ReconAI)"}) as client:
        for cand in candidates:
            comp, ver = cand["component"], cand["version"]
            target = cand["target"] or (f"https://{cand['host']}" if cand["host"] else None)
            cves = kb_cves(comp, ver) + await _osv_cves(client, comp, ver)
            # dedup by cve id
            byid = {}
            for c in cves:
                byid.setdefault(c.get("cve") or c.get("summary", "")[:40], c)
            for cve in byid.values():
                is_affected = affected(ver, cve)
                status, level, conclusion, manual_reason, evidence = "candidate", 1, "", None, {}
                poc = {"source": cve.get("source"), "refs": cve.get("refs", []),
                       "safe_check": bool(cve.get("safe_check")), "vuln_type": cve.get("vuln_type", ""),
                       "verified": cve.get("verified", "unverified"), "author": cve.get("author"),
                       "published": cve.get("published"),
                       "affected": cve.get("ranges") or cve.get("below"),
                       "conditions": cve.get("conditions"), "side_effects": (cve.get("safe_check") or {}).get("side_effects")}
                if not is_affected:
                    status = "not_applicable"
                    conclusion = f"Detected {comp} {ver} is not in the affected range (fixed {cve.get('below')})."
                    summary["not_applicable"] += 1
                else:
                    check = cve.get("safe_check")
                    if check:
                        status = "poc_found"
                        poc["safe_check"] = True
                    else:
                        status = "poc_found" if (cve.get("refs")) else "candidate"
                    # validate
                    if check and target and max_level >= 2:
                        if guard.classify(target) != "in":
                            status = "blocked_by_policy"
                            conclusion = "Target is not confirmed in scope (out-of-scope or conflict) — not tested."
                            summary["blocked"] += 1
                        else:
                            res = await _run_safe_check(client, target, check, headers, rate, policy_active)
                            evidence = res.get("evidence", {})
                            evidence["check_reason"] = res.get("reason")
                            v = res["verdict"]
                            level = max(level, res.get("level", 2) if v == "reproduced" else 1)
                            if v == "reproduced":
                                status, conclusion = "confirmed", f"Safe validation reproduced the issue: {res['reason']}"
                                summary["confirmed"] += 1
                            elif v == "not_reproduced":
                                status = "not_applicable"
                                conclusion = "Vulnerable version present but the safe check did not reproduce — likely not exploitable here."
                                summary["not_applicable"] += 1
                            elif v == "blocked_by_policy":
                                status, conclusion = "blocked_by_policy", res["reason"]
                                summary["blocked"] += 1
                            elif v == "needs_manual":
                                status, manual_reason = "manual_approval_required", res["reason"]
                                conclusion = "Validation needs a higher-risk action — left for manual approval."
                                summary["manual"] += 1
                            else:
                                status, conclusion = "inconclusive", res["reason"]
                                summary["inconclusive"] += 1
                    elif cve.get("vuln_type") in DESTRUCTIVE_CLASSES or (check and int(check.get("level", 2)) > max_level):
                        status, manual_reason = "manual_approval_required", "intrusive validation required"
                        conclusion = "Exploitation would need intrusive actions — manual approval required."
                        summary["manual"] += 1
                    else:
                        # version-only match with references but no safe check: a lead, not a confirmation
                        conclusion = ("Affected version detected. No safe automated proof exists for this CVE — "
                                      "needs manual validation of whether the vulnerable functionality is used/reachable.")
                        if status == "poc_found":
                            summary["poc_found"] += 1

                cvss = cve.get("cvss")
                sev = cve.get("severity") or _sev_from_cvss(cvss)
                _save(scan_id, program, cve.get("cve") or "(no id)", comp, ver, target, cand["host"], cvss, sev,
                      cve.get("source", "kb"), cve.get("vuln_type", ""), status, level, poc, evidence,
                      conclusion, manual_reason)
                summary["cve_rows"] += 1
                _emit({"cve": cve.get("cve"), "component": comp, "version": ver, "status": status,
                       "target": target, "conclusion": conclusion})
                # mirror confirmed (and high-manual) results into the findings table for Analysis / Findings
                if status in ("confirmed", "manual_approval_required") and target:
                    _mirror_finding(scan_id, program, cve, comp, ver, target, status, sev, conclusion, evidence)
    return summary


def _save(scan_id, program, cve, comp, ver, target, host, cvss, sev, src, vtype, status, level, poc, evidence,
          conclusion, manual_reason):
    now = db.now()
    db.ex("""INSERT INTO cve_findings(scan_id,program,cve,component,version,target,host,cvss,severity,cvss_source,
             vuln_type,status,level,poc,evidence,conclusion,manual_reason,created,updated)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(scan_id,cve,component,version,target) DO UPDATE SET
               status=excluded.status, level=excluded.level, poc=excluded.poc, evidence=excluded.evidence,
               conclusion=excluded.conclusion, manual_reason=excluded.manual_reason, cvss=excluded.cvss,
               severity=excluded.severity, updated=excluded.updated""",
          (scan_id, program, cve, comp, ver, target, host, cvss, sev, src, vtype, status, level,
           json.dumps(poc), json.dumps(evidence), conclusion, manual_reason, now, now))


def _mirror_finding(scan_id, program, cve, comp, ver, target, status, sev, conclusion, evidence):
    from .tools import finding
    title = f"CVE engine [{status}]: {cve.get('cve')} in {comp} {ver}".strip()
    rec = finding("cve-engine", f"{cve.get('cve')}:{comp}@{ver}", target, title,
                  sev if status == "confirmed" else "info", conclusion, category="cve",
                  cve=cve.get("cve"), component=comp, version=ver, cve_status=status, evidence_detail=evidence)
    from .analysis import tag_record
    rec = tag_record(rec)
    db.ex("""INSERT OR IGNORE INTO results(scan_id,program,kind,value,host,source,status,title,tech,length,tags,data,created)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (scan_id, program, "finding", rec["value"][:4000], host_of(target), "cve-engine", None, title[:300],
           None, None, ",".join(rec["tags"]), json.dumps(rec.get("data")), db.now()))


ASSESS_SYSTEM = """You assess CVE applicability for an authorized bug bounty platform. The CVE engine has already done \
everything deterministic (version-range checks, safe read-only validation). You receive only the CVEs that code could \
not settle, with the recon evidence. For each, judge whether the vulnerable component/functionality is plausibly \
present and reachable by an unauthenticated attacker on this target. You CANNOT confirm exploitation — only the \
engine's safe checks confirm; never claim a CVE is exploitable. Set "escalate": true only for a CVE whose \
conditions are genuinely complex (multi-step, configuration- or chain-dependent, PoC needs careful evaluation) and \
you cannot decide; put the exact open question in "question".
Reply with ONE JSON object only:
{"assessments": [{"id": 0, "verdict": "likely_applicable|unlikely|needs_manual", "confidence": "low|medium|high",
  "reasoning": "1-3 sentences citing the evidence", "next_step": "what would settle it", "escalate": false,
  "question": ""}]}"""


def _assess_rows(scan_id: int, limit: int) -> list[dict]:
    return db.q("SELECT * FROM cve_findings WHERE scan_id=? AND status IN "
                "('candidate','poc_found','inconclusive','manual_approval_required') "
                "AND (ai_verdict IS NULL OR ai_verdict='needs_pro') ORDER BY cvss DESC NULLS LAST LIMIT ?",
                (scan_id, limit))


def _assess_prompt(scan_id: int, rows: list[dict], question: str = "") -> str:
    items = []
    for r in rows:
        poc = json.loads(r["poc"] or "{}")
        where = db.q("SELECT value FROM results WHERE scan_id=? AND kind IN ('url','live') AND value LIKE ? LIMIT 5",
                     (scan_id, f"%{(r['component'] or '').split()[0].lower()}%"))
        items.append({"id": r["id"], "cve": r["cve"], "component": r["component"], "version": r["version"],
                      "target": r["target"], "engine_status": r["status"], "cvss": r["cvss"], "type": r["vuln_type"],
                      "conditions": poc.get("conditions"), "engine_conclusion": r["conclusion"],
                      "refs": (poc.get("refs") or [])[:2], "seen_at": [w["value"] for w in where]})
    live = db.q("SELECT value, tech FROM results WHERE scan_id=? AND kind='live' LIMIT 20", (scan_id,))
    head = f"Open question from the fast model: {question}\n\n" if question else ""
    return (head + "Live services: " + json.dumps([{"url": l["value"], "tech": l["tech"]} for l in live]) +
            "\n\nCVEs to assess:\n" + json.dumps(items, default=str))


def _parse_json(text: str) -> dict | None:
    from .agent import parse_reply
    t = (text or "").strip()
    try:
        return json.loads(t[t.index("{"): t.rindex("}") + 1])
    except (ValueError, json.JSONDecodeError):
        return parse_reply(t)


async def assess(scan_id: int, max_items: int = 25) -> dict:
    """AI opinion on the CVEs code could not settle: ONE batched Flash call; Pro only for genuinely complex ones.
    Advisory only — stored as ai_verdict/ai_note; it never changes an engine status (only evidence confirms)."""
    from . import llm, router
    rows = _assess_rows(scan_id, max_items)
    if not rows:
        return {"assessed": 0, "note": "nothing to assess — every CVE row was settled deterministically"}
    if not llm.configured():
        return {"assessed": 0, "note": "AI not configured"}
    try:
        res = await router.call(scan_id=scan_id, stage="cve", operation="cve_assess", system=ASSESS_SYSTEM,
                                messages=[{"role": "user", "content": _assess_prompt(scan_id, rows)}], tier="flash",
                                reason=f"routine CVE applicability batch ({len(rows)} CVE(s))", max_tokens=6000,
                                validate=lambda t: bool((_parse_json(t) or {}).get("assessments")))
    except router.BudgetExceeded as e:
        router.record(scan_id=scan_id, stage="cve", operation="cve_assess", status="skipped_budget",
                      cost_source="none", reason=f"{e} — {len(rows)} CVE assessment(s) deferred")
        return {"assessed": 0, "deferred": len(rows), "note": str(e)}
    data = _parse_json(res.text) or {}
    by_id = {r["id"]: r for r in rows}
    complex_rows, questions, out = [], [], {"assessed": 0, "escalated": 0}
    for a in data.get("assessments") or []:
        r = by_id.get(a.get("id"))
        if not r:
            continue
        verdict = a.get("verdict") if a.get("verdict") in ("likely_applicable", "unlikely", "needs_manual") else "needs_manual"
        note = f"[{a.get('confidence', '?')}] {a.get('reasoning', '')}" + (f" Next: {a['next_step']}" if a.get("next_step") else "")
        hard = bool(a.get("escalate")) or ((r["cvss"] or 0) >= 7 and a.get("confidence") == "low"
                                           and (json.loads(r["poc"] or "{}").get("conditions")))
        db.ex("UPDATE cve_findings SET ai_verdict=?, ai_note=?, ai_model=? WHERE id=?",
              ("needs_pro" if hard else verdict, note[:1500], res.model, r["id"]))
        out["assessed"] += 1
        if hard:
            complex_rows.append(r)
            if a.get("question"):
                questions.append(f"{r['cve']}: {a['question']}")
    if complex_rows:
        ok, why = router.may_escalate(scan_id, router.signals(scan_id))
        if ok:
            try:
                res2 = await router.call(
                    scan_id=scan_id, stage="cve", operation="escalation", system=ASSESS_SYSTEM,
                    messages=[{"role": "user", "content": "You are the strong model; do not set escalate.\n"
                               + _assess_prompt(scan_id, complex_rows, "; ".join(questions))}],
                    tier="pro", reason=f"complex CVE applicability ({', '.join(r['cve'] for r in complex_rows[:4])})",
                    escalation=True, max_tokens=6000,
                    validate=lambda t: bool((_parse_json(t) or {}).get("assessments")),
                    signal_sig=router.signal_ids([{"id": f"cvec:{r['id']}"} for r in complex_rows]))
                d2 = _parse_json(res2.text) or {}
                for a in d2.get("assessments") or []:
                    if a.get("id") in by_id:
                        v = a.get("verdict") if a.get("verdict") in ("likely_applicable", "unlikely", "needs_manual") else "needs_manual"
                        db.ex("UPDATE cve_findings SET ai_verdict=?, ai_note=?, ai_model=? WHERE id=?",
                              (v, f"[pro · {a.get('confidence', '?')}] {a.get('reasoning', '')}"[:1500], res2.model, a["id"]))
                out["escalated"] = len(complex_rows)
            except router.BudgetExceeded as e:
                out["note"] = f"Pro assessment deferred: {e}"
        else:
            out["note"] = f"{len(complex_rows)} complex CVE(s) kept for Pro/manual — escalation declined: {why}"
    return out


def state(scan_id: int) -> dict:
    rows = db.q("SELECT * FROM cve_findings WHERE scan_id=? ORDER BY "
                "CASE status WHEN 'confirmed' THEN 0 WHEN 'manual_approval_required' THEN 1 "
                "WHEN 'poc_found' THEN 2 WHEN 'validated_for_target' THEN 2 WHEN 'inconclusive' THEN 3 "
                "WHEN 'candidate' THEN 4 WHEN 'blocked_by_policy' THEN 5 ELSE 6 END, cvss DESC NULLS LAST, id",
                (scan_id,))
    for r in rows:
        for k in ("poc", "evidence"):
            try:
                r[k] = json.loads(r[k]) if r[k] else {}
            except (TypeError, ValueError):
                r[k] = {}
    return {"findings": rows, "candidates": len(gather_candidates(scan_id))}
