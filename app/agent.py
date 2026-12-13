"""The AI brain: Analysis ⇄ Recon ⇄ Testing.

    initial recon ─► ANALYSIS ──(needs more info)──► recon requests ─► approve ─► run ─┐
                       ▲  │                                                           │
                       │  └──(analysis sufficient)──► TESTING plan ─► approve ─► run ─┤
                       └──────────── results are fed back; the AI picks the next stage ◄┘

Each turn the AI chooses a stage:
  analysis – correlate the data, list information gaps, request Recon tools on specific in-scope targets
  testing  – a structured test plan (what, why, target, endpoint, parameters, tool, options) using ONLY the
             five Testing tools (sqlmap, dalfox, crlfuzz, ffuf, nuclei)
  done     – nothing more worth automating; manual checks are listed instead
The backend enforces the split: recon requests may only use recon-phase tools and test-plan items only
testing-phase tools.

* The AI never runs anything itself. `validate()` checks every request against the tool registry (known
  tool, right section, declared options only, typed and clamped values, wordlists inside the wordlist dir),
  the scan's ScopeGuard (out-of-scope always blocked, strict scope honoured) and the hosts actually
  discovered so far (the AI can't invent targets). Execution goes through the normal scan engine with the
  scan's own rate limit, headers and time limits.
* Every turn, stage change, decision and result is stored (agent_events / agent_actions) and streamed.
* The loop stops when the AI says it is done, when the turn budget is used, or when you stop it.
  Sending a message resumes it with your guidance.
"""
import asyncio
import json
import re

from . import db, evidence, llm, router, skills
from .ai import build_context
from .config import WORDLISTS_DIR
from .events import bus
from .scanner import build_scope, manager, publish_scan, scan_row
from .scope import host_of, normalize_target
from .tools import REGISTRY, list_wordlists


class AgentError(Exception):
    pass


MAX_ACTIONS_PER_TURN = 5
MAX_TARGETS = 50
LIVE_STATES = ("thinking", "executing", "awaiting_approval")
_tasks: dict[int, asyncio.Task] = {}
_locks: dict[int, asyncio.Lock] = {}

SYSTEM = """You are the brain of ReconAI, working for an authorized bug bounty hunter on a program they are \
enrolled in. You coordinate three sections and decide what happens next, turn by turn:

0. AI RECON (stage "recon") – experience-driven initial reconnaissance. Only a fingerprint (httpx) has run. \
Examine the target's technology, structure and functionality in the collected data; compare it with the Recon \
Skills (real HackerOne reports turned into methodologies); load the ones that genuinely match ("load_skills"); \
then request the recon tools those skills prescribe, in their order, on the matching targets. After results come \
back, follow the skill's "look for" list and decide: more recon (next step of the methodology or another matching \
skill), or hand over to analysis (stage "analysis"). Never run every tool or every skill — only what the target's \
characteristics justify.
1. RECON – information-gathering tools. An initial recon pipeline has already run. Whenever you need more \
information you can request recon tools on specific in-scope targets: enumerate a root's subdomains, probe new \
hosts with httpx, crawl an interesting app, extract JS endpoints/secrets, read API docs, find hidden parameters, \
fingerprint a WAF, check CORS/GraphQL/takeovers.
2. ANALYSIS – you. Correlate everything collected; identify interesting assets, technologies, endpoints, \
parameters and attack surface; state what information is still missing and request the recon that fills the \
gap; analyse the new results; repeat until you understand the relevant attack surface well enough to plan \
meaningful tests. Do not rush to testing with thin evidence, and do not keep collecting data that will not \
change the plan.
3. TESTING – once the analysis is sufficient, write a structured test plan that uses ONLY the testing \
tools: sqlmap, dalfox, crlfuzz, ffuf, nuclei and cve-engine. When results come back, analyse them and decide: more \
tests, back to analysis (and recon) because a test revealed something new, or done.

CVE EXECUTION ENGINE (tool "cve-engine", testing stage): when recon has identified a technology/version (Retire.js \
library, a server/CMS version, a fingerprinted product), use it to find out whether a known CVE is ACTUALLY \
exploitable on the in-scope target — not merely present. It correlates the version with CVEs, checks version \
applicability, finds PoCs, and runs only safe read-only validation with a control request; destructive classes are \
returned as "manual_approval_required", never auto-exploited. Treat its statuses precisely: only "confirmed" is a \
real vulnerability; "not_applicable"/"candidate"/"poc_found" are leads, not findings. A Retire.js "version-only" \
result or an outdated library is NOT a vulnerability until the engine confirms it or you confirm the vulnerable \
functionality is reachable. Prefer one cve-engine action over hand-writing nuclei CVE templates for version-based CVEs.

FOLLOW-UP RECON: after testing (or when analysis finds a gap), review what is still unknown. If a SAFE, read-only \
check could close the gap (source-map/.map discovery, confirming a specific path exists, re-checking a previous HTTP \
response, soft-404 confirmation, inspecting a JS file or endpoint), request it as recon automatically and feed the \
result back into analysis. Only leave something in "manual_checks" when it truly needs human interaction, \
authorization, or a decision the platform cannot safely make.

Each turn set "stage":
- "recon": AI recon — "recon_requests" (recon tools only), chosen from the loaded Recon Skills. Leave test_plan empty.
- "analysis": put recon requests in "recon_requests" (recon tools only). Leave test_plan empty.
- "testing": put planned tests in "test_plan" (testing tools only: sqlmap, dalfox, crlfuzz, ffuf, nuclei, cve-engine). \
Leave recon_requests empty.
- "done": automated work is finished; give your final summary and best manual checks.

Every action is only a PROPOSAL. The hunter approves or rejects each one; the backend then validates it (tool \
exists and belongs to the right section, only listed options, values in range, wordlists from the list, every \
target in scope AND already present in the collected data) and runs it with the scan's own rate limit and \
headers. Invalid or out-of-scope requests are rejected automatically, so be precise.

Rules:
- Ground every statement in the data; cite concrete hosts/URLs/parameters. Never invent assets, versions or \
vulnerabilities. Mark hypotheses with a confidence.
- Decide from evidence, not a fixed checklist. Recon examples: new root or wildcard → subfinder/assetfinder; \
new hostnames → httpx; app worth mapping → katana/gospider; JS bundles → jsendpoints, secretfinder, retirejs; \
swagger/openapi → apidocs; GraphQL → graphqlcheck; dynamic endpoints with no visible parameters → arjun; JSON \
APIs → corscheck; takeover-candidate hosts → subzy; before heavy testing on a host → wafw00f; identify stacks, \
exposed panels/files, misconfigurations and takeovers → nuclei-analysis with the matching profiles. Testing examples: \
reflected parameters → dalfox; id/sort/filter params or SQL errors → sqlmap on 1-3 URLs; redirectors/header \
injection points → crlfuzz; PHP/backup/config/API paths → ffuf with a fitting wordlist, mode and extensions; \
product- or CVE-specific checks and parameter fuzzing → nuclei (testing profile) with narrow tags/templates (dast for params).
- Nuclei has TWO profiles. "nuclei-analysis" (recon request, Analysis stage) runs only information-gathering \
templates: tech, panels, exposures, misconfig, takeovers, ssl, dns. "nuclei" (test plan, Testing stage) runs only \
vulnerability templates: cves and vulnerabilities (must be narrowed with tags for the identified technology), \
default_logins, dast_templates. Pick the profile that matches the stage and purpose; never ask for the whole \
template collection.
- Keep it targeted and low-noise: specific URLs, the smallest wordlist likely to work, few targets per action. \
No denial of service, no credential brute forcing, no destructive or state-changing requests. Never target \
anything out of scope.
- At most {max_actions} actions per turn, highest expected value first. Do not repeat an action that already \
ran with the same tool, targets and options; build on results instead.
- Skills: Testing Skills are loaded for the testing stage — general ones (methodology, safe testing, \
validation, impact) always; a tool skill (e.g. dalfox-reflected-xss, sqlmap-sql-injection) for every testing \
tool you draft, propose or run; real-world skills when their vulnerability class shows up. Follow them when \
choosing options and judging results. Reference reports (ids starting with h1-) are full real reports: request \
one with load_skills when a target closely matches its pattern. If a skill you need is not loaded, request it.
- Scope of this agent: public, unauthenticated content (blogs, WordPress and other CMS sites, forums, public \
pages, public APIs and files). Do NOT target or test signup, signin/login, password reset, account or other \
authenticated flows — another agent covers those; the backend rejects such targets.
- Escalation: you normally run on the fast model, in every stage. Handle routine work yourself (tool selection, \
reading normal tool output, routine endpoint/parameter analysis, normal test plans, routine CVE correlation). Set \
"escalate": {{"reason": "...", "question": "the exact unresolved question"}} ONLY when the turn genuinely needs deeper \
reasoning: tools give conflicting results you cannot reconcile, a potentially critical/high-impact finding needs \
impact and evidence assessment, a CVE has complicated applicability/exploitation conditions, a PoC needs careful \
technical evaluation, or you cannot confidently decide the next action. A stronger model then answers with a focused \
view of the evidence and your analysis. Escalation is limited and costly — never escalate just because a stage \
changed. If you were told you ARE the escalation model, do not set "escalate".
- Tool output of kind "finding" is unverified: treat it as a lead, look for corroboration, and say what the \
hunter must confirm manually before reporting.
- The collected data includes a "Recon coverage" list and an "Execution ledger" of every tool actually run. Trust \
them: never claim a capability (crawling, archive mining, JS analysis…) was not done when the coverage says DONE, and \
do not re-run a tool that already succeeded on the same targets — build on its stored results (the backend rejects \
pointless duplicates and records the reason for justified repeats).
- Result states: a content-discovery / testing step is "positive", "negative" or "inconclusive". A zero result is \
only a real negative when the state is "negative"; "inconclusive" (timeout, error, or an uncalibratable soft-404 \
host that returns 200 for everything) means re-run or adjust, not "nothing there".
- Scope: assets marked "scope-conflict" or "unscoped" are NOT confirmed in scope — never test them or report findings \
on them until the conflict is resolved. The backend blocks them regardless.
- SecretFinder results carry a confidence: "likely-false-positive" (GUIDs, hashes, minified-library noise) are noise, \
not keys; only "high_confidence_secret" shapes are worth reporting, and even then the key must be verified live.

Reply with ONE JSON object and nothing else (no markdown fences, no prose outside it):
{{
  "stage": "recon | analysis | testing | done",
  "summary": "Markdown. What you learned this turn and what stands out (concise, cite targets).",
  "reasoning": "2-6 sentences: why this stage and these next steps, what you ruled out.",
  "attack_surface": [{{"asset": "host or URL", "type": "api|admin|auth|upload|graphql|static|...",
                      "technologies": ["..."], "notes": "why it matters"}}],
  "information_gaps": ["what is still unknown, and how you will find out (or why it doesn't matter)"],
  "readiness": "1-2 sentences: is the analysis sufficient to start testing, and why?",
  "findings": [{{"title": "...", "severity": "info|low|medium|high|critical", "target": "url or host",
                 "evidence": "what supports it", "confidence": "low|medium|high"}}],
  "endpoints": [{{"url": "...", "method": "GET", "parameters": ["..."], "why": "what to test here"}}],
  "recon_requests": [{{"tool": "recon tool id", "targets": ["exact host/URL from the data"], "options": {{}},
                      "purpose": "what information you need and why", "expected": "what would change your plan"}}],
  "test_plan": [{{"title": "short name", "objective": "what is being tested", "why": "the evidence behind it",
                 "target": "host or base URL", "endpoint": "path or full URL", "parameters": ["param names"],
                 "tool": "sqlmap|dalfox|crlfuzz|ffuf|nuclei|cve-engine", "targets": ["exact URLs"], "options": {{}},
                 "expected": "what a positive result looks like", "priority": "high|medium|low"}}],
  "manual_checks": ["specific manual test idea tied to a target"],
  "load_skills": ["skill id to read in full next turn"],
  "escalate": {{"reason": "only when this turn genuinely needs the strong model", "question": "exact open question"}}
}}"""


# ------------------------------------------------------------------ persistence helpers
def _now() -> float:
    return db.now()


def get_run(run_id: int) -> dict | None:
    return db.one("SELECT * FROM agent_runs WHERE id=?", (run_id,))


def latest_run(scan_id: int) -> dict | None:
    return db.one("SELECT * FROM agent_runs WHERE scan_id=? ORDER BY id DESC LIMIT 1", (scan_id,))


def _publish(run: dict, **extra):
    bus.publish({"type": "agent", "scan_id": run["scan_id"], "run_id": run["id"], **extra})


def _set_status(run_id: int, status: str, error: str | None = None):
    db.ex("UPDATE agent_runs SET status=?, error=?, updated=? WHERE id=?", (status, error, _now(), run_id))
    _publish(get_run(run_id), status=status)


def _event(run: dict, kind: str, data: dict, turn: int | None = None) -> int:
    eid = db.ex("INSERT INTO agent_events(run_id,scan_id,turn,kind,data,created) VALUES(?,?,?,?,?,?)",
                (run["id"], run["scan_id"], run["turn"] if turn is None else turn, kind, json.dumps(data), _now()))
    _publish(run, event=kind)
    return eid


def _action_out(a: dict) -> dict:
    a = dict(a)
    a["plan"] = json.loads(a["plan"]) if a.get("plan") else {}
    for k in ("targets", "options", "result"):
        a[k] = json.loads(a[k]) if a.get(k) else ([] if k == "targets" else {})
    return a


def state(scan_id: int) -> dict:
    """Everything the dashboard needs for the AI testing tab."""
    runs = db.q("SELECT * FROM agent_runs WHERE scan_id=? ORDER BY id", (scan_id,))
    events = db.q("SELECT * FROM agent_events WHERE scan_id=? ORDER BY id", (scan_id,))
    for e in events:
        e["data"] = json.loads(e["data"] or "{}")
    actions = [_action_out(a) for a in db.q("SELECT * FROM agent_actions WHERE scan_id=? ORDER BY id", (scan_id,))]
    return {"runs": runs, "run": runs[-1] if runs else None, "events": events, "actions": actions,
            "configured": llm.configured(), "provider": llm.provider_name(), "model": llm.current_model(),
            "auto_approve": bool(db.get_setting("agent_auto_approve", False)),
            "auto_approve_recon": bool(db.get_setting("agent_auto_approve_recon", False)),
            "mode": (runs[-1].get("mode") if runs else None) or "analysis"}


def pending_approvals() -> list[dict]:
    return db.q("""SELECT a.scan_id, COUNT(*) n, s.name FROM agent_actions a JOIN scans s ON s.id=a.scan_id
                   JOIN agent_runs r ON r.id=a.run_id
                   WHERE a.status='proposed' AND r.status='awaiting_approval' GROUP BY a.scan_id""")


def recover():
    db.ex("UPDATE agent_runs SET status='stopped', error='Interrupted by a server restart' "
          "WHERE status IN ('thinking','executing')")
    db.ex("UPDATE agent_actions SET status='cancelled' WHERE status IN ('running','approved')")


def _spawn(run_id: int, coro):
    t = asyncio.get_running_loop().create_task(coro)
    _tasks[run_id] = t
    t.add_done_callback(lambda _t: _tasks.pop(run_id, None) if _tasks.get(run_id) is _t else None)


def _lock(run_id: int) -> asyncio.Lock:
    return _locks.setdefault(run_id, asyncio.Lock())


# ------------------------------------------------------------------ lifecycle
async def start(scan_id: int, auto: bool = False, note: str | None = None, mode: str = "analysis") -> int:
    s = scan_row(scan_id)
    if not s:
        raise AgentError("Scan not found")
    if manager.busy(scan_id) or s["status"] in ("running", "queued", "testing", "recon"):
        raise AgentError("Recon is still running — the AI phase starts after it finishes.")
    if not llm.configured():
        raise AgentError("AI provider is not configured — add an OpenRouter API key and model in Settings → AI.")
    last = latest_run(scan_id)
    if last and last["status"] in LIVE_STATES:
        raise AgentError("AI testing is already active for this scan.")
    max_turns = max(1, int(db.get_setting("agent_max_turns", 6) or 6))
    if s["config"].get("full_auto"):  # AI mode: recon loop gets its own budget on top of analysis/testing
        max_turns += max(4, int(db.get_setting("ai_recon_max_turns", 15) or 15))
    rid = db.ex("INSERT INTO agent_runs(scan_id,status,provider,model,turn,max_turns,created,updated,mode) "
                "VALUES(?,?,?,?,0,?,?,?,?)", (scan_id, "thinking", llm.provider_name(), llm.current_model(),
                                              max_turns, _now(), _now(), mode if mode in ("recon", "analysis") else "analysis"))
    run = get_run(rid)
    _event(run, "phase", {"text": ("Fingerprint complete — AI recon (Recon Skills) " if mode == "recon" else
                                   "Recon complete — AI analysis ") + ("started automatically." if auto else "started.")})
    if note:
        _event(run, "user_note", {"text": note[:4000]})
    _spawn(rid, think(rid))
    return rid


async def message(scan_id: int, text: str) -> dict:
    """Hunter guidance. Resumes a finished/stopped run, or is queued for the next turn."""
    run = latest_run(scan_id)
    if not run:
        return {"run_id": await start(scan_id, note=text)}
    _event(run, "user_note", {"text": text[:4000]})
    if run["status"] in ("done", "failed", "stopped"):
        if manager.busy(scan_id):
            raise AgentError("The scan is busy; try again when it finishes.")
        if not llm.configured():
            raise AgentError("AI provider is not configured (Settings → AI).")
        extra = max(1, int(db.get_setting("agent_max_turns", 6) or 6))
        db.ex("UPDATE agent_runs SET max_turns=?, provider=?, model=? WHERE id=?",
              (run["turn"] + extra, llm.provider_name(), llm.current_model(), run["id"]))
        _set_status(run["id"], "thinking")
        _spawn(run["id"], think(run["id"]))
    return {"run_id": run["id"]}


async def stop(scan_id: int) -> None:
    run = latest_run(scan_id)
    if not run or run["status"] not in LIVE_STATES:
        raise AgentError("AI testing is not active.")
    if run["status"] == "executing":
        manager.stop(scan_id)
    t = _tasks.get(run["id"])
    if t and run["status"] == "thinking":
        t.cancel()
    db.ex("UPDATE agent_actions SET status='cancelled' WHERE run_id=? AND status IN ('proposed','approved')", (run["id"],))
    _set_status(run["id"], "stopped")
    _event(get_run(run["id"]), "phase", {"text": "Stopped by you. Send a message to resume."})


# ------------------------------------------------------------------ validation
def _known_hosts(scan_id: int, sc: dict) -> set[str]:
    hosts = {r["host"] for r in db.q("SELECT DISTINCT host FROM results WHERE scan_id=? AND host IS NOT NULL",
                                     (scan_id,))}
    return hosts | set(sc["hosts"]) | {host_of(u) for u in sc["url_targets"]}


SECTION_TOOLS = {"recon": "recon", "test": "testing"}


AUTH_FLOW_RE = re.compile(r"(?i)/(?:[\w.-]*/)*(?:log-?in|sign-?in|sign-?up|register|registration|logout|log-?out|"
                          r"password|passwd|forgot|reset|recover|account|my-?account|profile|auth|oauth2?|sso|saml|"
                          r"session|2fa|mfa|otp|wp-login\.php|wp-admin)(?:[/?#.]|$)")


def validate(scan_id: int, raw: dict, run_id: int | None = None, exclude_action: int | None = None,
             kind: str | None = None) -> tuple[dict | None, str]:
    """Return (clean_action, note) or (None, reason). Nothing the AI sends is trusted.
    kind = "recon" (recon request: recon tools only) or "test" (test plan: testing tools only)."""
    if not isinstance(raw, dict):
        return None, "Action is not an object"
    tool = REGISTRY.get(str(raw.get("tool", "")).strip().lower())
    if not tool:
        return None, f"Unknown tool '{str(raw.get('tool'))[:40]}'"
    if kind and tool.phase != SECTION_TOOLS[kind]:
        return None, (f"{tool.name} is a testing tool — it can only be used in the test plan" if kind == "recon"
                      else f"{tool.name} is a recon tool — request it as recon during analysis, not in the test plan")
    if not tool.available():
        return None, f"{tool.name} is not installed"
    notes: list[str] = []

    # options: only declared keys, typed, clamped
    opts_in = raw.get("options") or {}
    if not isinstance(opts_in, dict):
        return None, "options must be an object"
    decl = {o["key"]: o for o in tool.options}
    clean: dict = {}
    for k, v in opts_in.items():
        o = decl.get(k)
        if not o:
            return None, f"Unknown option '{str(k)[:40]}' for {tool.id} (allowed: {', '.join(decl) or 'none'})"
        t = o["type"]
        if t == "number":
            try:
                n = int(float(v))
            except (TypeError, ValueError):
                return None, f"Option {k} must be a number"
            lo, hi = o.get("min", n), o.get("max", n)
            if not lo <= n <= hi:
                notes.append(f"{k} clamped to {max(lo, min(hi, n))}")
            clean[k] = max(lo, min(hi, n))
        elif t == "bool":
            clean[k] = v if isinstance(v, bool) else str(v).lower() in ("1", "true", "yes", "on")
        elif t == "select":
            if v not in [c[0] for c in o.get("choices", [])]:
                return None, f"Option {k} must be one of {', '.join(c[0] for c in o['choices'])}"
            clean[k] = v
        elif t == "wordlist":
            rel = str(v).strip().lstrip("/")
            path = (WORDLISTS_DIR / rel).resolve()
            if not str(path).startswith(str(WORDLISTS_DIR.resolve()) + "/") or not path.is_file():
                return None, f"Unknown wordlist '{rel[:80]}'"
            clean[k] = rel
        else:
            sv = str(v)
            if "\n" in sv or len(sv) > 300:
                return None, f"Option {k} is not a valid single-line value"
            clean[k] = sv

    err = tool.check(clean)
    if err:
        return None, f"{tool.id}: {err}"

    # targets: in scope, already discovered, shaped for the tool
    targets = raw.get("targets")
    if isinstance(targets, str):
        targets = [targets]
    if not isinstance(targets, list) or not targets:
        return None, "No targets given"
    if len(targets) > MAX_TARGETS:
        notes.append(f"only the first {MAX_TARGETS} targets kept")
        targets = targets[:MAX_TARGETS]
    s = scan_row(scan_id)
    sc = build_scope(s["config"], s["program"])
    guard, known = sc["guard"], _known_hosts(scan_id, sc)
    inputs, rejected = [], []
    for t in targets:
        t = str(t).strip()
        n = normalize_target(t)
        if not n or n["kind"] == "cidr":
            rejected.append(f"{t[:80]} (not a valid host/URL)")
            continue
        host = host_of(n["value"]) if n["kind"] == "url" else n["value"]
        if n["kind"] == "wildcard" and tool.consumes != "roots":
            rejected.append(f"{t[:80]} (wildcards only work with subdomain tools)")
            continue
        path = "/" + n["value"].split("://", 1)[-1].partition("/")[2] if n["kind"] == "url" else "/"
        if AUTH_FLOW_RE.search(path):
            rejected.append(f"{t[:80]} (authentication/account flow — out of this agent's scope)")
            continue
        if not guard.allowed(n["value"] if n["kind"] == "url" else f"https://{host}"):
            rejected.append(f"{t[:80]} (out of scope)")
            continue
        if host not in known:
            rejected.append(f"{t[:80]} (host not found in this scan's recon)")
            continue
        if tool.consumes in ("live", "js"):
            inputs.append(n["value"] if n["kind"] == "url" else f"https://{host}")
        else:
            inputs.append(host)
    inputs = list(dict.fromkeys(inputs))
    if rejected:
        notes.append("rejected targets: " + "; ".join(rejected[:8]) + (" …" if len(rejected) > 8 else ""))
    if not inputs:
        return None, "No valid targets — " + "; ".join(rejected[:8])

    action = {"tool": tool.id, "targets": inputs, "options": clean}
    if run_id:
        sig = json.dumps([tool.id, sorted(inputs), clean], sort_keys=True)
        for a in db.q("SELECT id, tool, targets, options, status FROM agent_actions WHERE run_id=? "
                      "AND status IN ('proposed','approved','running','completed')", (run_id,)):
            if a["id"] != exclude_action and json.dumps([a["tool"], sorted(json.loads(a["targets"])),
                                                         json.loads(a["options"] or "{}")], sort_keys=True) == sig:
                return None, f"Duplicate of action #{a['id']}"
    # Intelligent dedup across the whole scan (pipeline + earlier AI runs): skip an identical, already-successful
    # run; allow (and record the reason for) a repeat that covers new targets, changes options, or re-runs a
    # previous failure/inconclusive.
    just, reason = evidence.duplicate_justified(scan_id, tool.id, inputs, clean)
    if not just:
        return None, reason
    if reason and not reason.startswith("first run"):
        notes.append("repeat justified: " + reason)
    return action, "; ".join(notes)


# ------------------------------------------------------------------ prompt building
def _catalog() -> str:
    feeds = {"roots": "root domains (e.g. example.com)", "hosts": "hostnames",
             "live": "full URLs (https://host/path) taken from the data",
             "js": "JavaScript URLs or page URLs (their same-host scripts are used)"}
    lines = []
    for phase, head in (("recon", "# RECON tools — use only in \"recon_requests\" (stage analysis)"),
                        ("testing", "# TESTING tools — use only in \"test_plan\" (stage testing)")):
        lines.append("\n" + head)
        for t in sorted(REGISTRY.values(), key=lambda t: t.stage):
            if t.phase != phase or not t.available():
                continue
            lines.append(f"\n## {t.id} — {t.name} [{'active' if t.active else 'passive'}; targets: {feeds.get(t.consumes, t.consumes)}]\n"
                         f"{t.description}")
            for o in t.options:
                extra = ""
                if o["type"] == "select":
                    extra = " one of: " + ", ".join(f"{c[0]} ({c[1]})" for c in o["choices"])
                elif o["type"] == "number":
                    extra = f" {o.get('min', '')}..{o.get('max', '')}"
                elif o["type"] == "wordlist":
                    extra = " (path from the wordlist list)"
                lines.append(f"- {o['key']} ({o['type']}{extra}; default {o.get('default')!r}): {o['label']}")
    lines.append("\n# Wordlists (path — lines)")
    lines += [f"- {w['path']} — {w['lines']:,}" for w in list_wordlists()]
    return "\n".join(lines)


def _records_brief(recs: list[dict], limit: int) -> str:
    out = []
    for r in recs[:limit]:
        d = r.get("data") or {}
        bits = [r["kind"], r["value"][:300]]
        if r.get("status"):
            bits.append(str(r["status"]))
        if r.get("length") is not None:
            bits.append(f"len {r['length']}")
        if r.get("title"):
            bits.append(str(r["title"])[:100])
        if r.get("tech"):
            bits.append(str(r["tech"])[:100])
        if d.get("params"):
            bits.append("params " + ",".join(d["params"][:12]))
        if d.get("from_js"):
            bits.append("from " + str(d["from_js"])[:150])
        if r["kind"] == "finding":
            bits.insert(1, f"[{d.get('severity', 'info')}]")
            if d.get("evidence"):
                bits.append("evidence: " + str(d["evidence"])[:300])
        if r.get("tags"):
            bits.append("[" + ",".join(r["tags"]) + "]")
        out.append("- " + " | ".join(bits))
    if len(recs) > limit:
        out.append(f"- … {len(recs) - limit} more")
    return "\n".join(out)


def _history(run: dict) -> str:
    events = db.q("SELECT * FROM agent_events WHERE run_id=? ORDER BY id", (run["id"],))
    actions = [_action_out(a) for a in db.q("SELECT * FROM agent_actions WHERE run_id=? ORDER BY id", (run["id"],))]
    done_turns = sorted({a["turn"] for a in actions if a["status"] in ("completed", "failed", "skipped")})
    last_turn = done_turns[-1] if done_turns else 0
    prev_turn = done_turns[-2] if len(done_turns) > 1 else 0
    recent_from = max(1, run["turn"] - 2)  # the last 3 turns are kept in full
    parts = []
    for turn in range(1, run["turn"] + 1):
        ev = [e for e in events if e["turn"] == turn]
        an = next((json.loads(e["data"]) for e in ev if e["kind"] == "analysis"), None)
        acts = [a for a in actions if a["turn"] == turn]
        if not an and not acts:
            continue
        recent = turn >= recent_from
        parts.append(f"\n## Turn {turn}" + (f" — stage: {an.get('stage')}" if an else ""))
        if an:
            # Older turns: a short structured summary (their evidence is in collected_data + the execution ledger).
            parts.append("Your summary then: " + (an.get("summary") or "")[:1500 if recent else 500])
            if an.get("draft_plan"):
                latest = turn == max(e["turn"] for e in events if e["kind"] == "analysis")
                parts.append("Your DRAFT test plan (not proposed yet — refine it now with the Testing Skills below, "
                             "then put the final items in test_plan):" if latest else
                             "Draft test plan (superseded by the proposals of the next turn):")
                parts += [f"- {d.get('tool')}: {d.get('title') or ''} — {d.get('objective') or ''} "
                          f"targets={(d.get('targets') or [])[:5]} options={d.get('options') or {}}"
                          for d in an["draft_plan"] if isinstance(d, dict)]
            if an.get("information_gaps") and recent:
                parts.append("Information gaps you listed: " + "; ".join(an["information_gaps"])[:800])
        for a in acts:
            pl = json.loads(a.get("plan") or "{}") if isinstance(a.get("plan"), str) else (a.get("plan") or {})
            label = "recon request" if a.get("kind") == "recon" else "test"
            title = f" \"{pl.get('title')}\"" if pl.get("title") else ""
            head = (f"- {label} #{a['id']}{title} {a['tool']} targets={a['targets'][:8]} options={a['options']} "
                    f"→ {a['status']}")
            if a["status"] in ("invalid", "rejected"):
                head += f" ({a.get('validation') or ''})"
            parts.append(head)
            res = a.get("result") or {}
            if res:
                parts.append(f"  result: {res.get('step_status')} · {res.get('seen', 0)} records seen · "
                             f"{res.get('new', 0)} new" + (f" · error: {res['error']}" if res.get("error") else ""))
                # full records for the latest results, a few for the previous batch, none for older batches (their
                # records are already in collected_data and summarised per step in the execution ledger)
                detail = 150 if turn == last_turn else 15 if turn == prev_turn else 0
                if res.get("records") and detail:
                    parts.append(_records_brief(res["records"], detail))
                if res.get("log_tail") and turn == last_turn:
                    parts.append("  log tail:\n" + "\n".join("    " + l for l in res["log_tail"][-15:]))
    notes = [e for e in events if e["kind"] == "user_note"]
    if notes:
        last_an = max([e["id"] for e in events if e["kind"] == "analysis"] or [0])
        parts.append("\n## Notes from the hunter (follow them)")
        for e in notes:
            parts.append(("- NEW: " if e["id"] > last_an else "- ") + json.loads(e["data"]).get("text", ""))
    text = "\n".join(parts)
    return text[-70_000:]


def _planned_tools(run: dict) -> set[str]:
    """Testing tools the AI drafted (last analysis event), proposed, or ran in this session."""
    out = {a["tool"] for a in db.q("SELECT DISTINCT tool FROM agent_actions WHERE run_id=? AND kind='test' "
                                   "AND status!='invalid'", (run["id"],))}
    e = db.one("SELECT data FROM agent_events WHERE run_id=? AND kind='analysis' ORDER BY id DESC LIMIT 1", (run["id"],))
    if e:
        out |= {str(d.get("tool")) for d in json.loads(e["data"]).get("draft_plan") or [] if isinstance(d, dict)}
    return out


def _requested_skills(run: dict) -> list[str]:
    """Skills the AI asked for in its last turns (kept for 3 turns so a methodology stays loaded while it runs)."""
    out: list[str] = []
    for e in db.q("SELECT data FROM agent_events WHERE run_id=? AND kind='analysis' ORDER BY id DESC LIMIT 3",
                  (run["id"],)):
        out += [str(i) for i in json.loads(e["data"]).get("load_skills") or [] if isinstance(i, str) and i not in out]
    return out[:8]


# ------------------------------------------------------------------ the AI turn
_BAD_ESCAPE = re.compile(r'\\(?!["\\/bfnrtu])')


def parse_reply(text: str) -> dict | None:
    obj = _parse_reply(text)
    if obj is None and text and "\\" in text:
        # Models sometimes Markdown-escape inside JSON strings ("mod\_cgi") — invalid JSON. Repair it in code
        # instead of paying for a model round-trip.
        obj = _parse_reply(_BAD_ESCAPE.sub(r"\\\\", text))
    return obj


def _parse_reply(text: str) -> dict | None:
    t = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    candidates = [m.group(1)] if m else []
    candidates.append(t)
    dec = json.JSONDecoder()
    for c in candidates:
        starts = [i for i, ch in enumerate(c) if ch == "{"][:60]
        for i in starts:
            try:
                obj, _ = dec.raw_decode(c[i:])
            except ValueError:
                continue
            if isinstance(obj, dict) and ("actions" in obj or "summary" in obj):
                return obj
    return None


def _norm(p: dict) -> dict:
    lst = lambda v: v if isinstance(v, list) else []  # noqa: E731
    stage = str(p.get("stage") or "").lower().strip()
    if p.get("done") is True:
        stage = "done"
    if stage not in ("recon", "analysis", "testing", "done"):
        stage = "testing" if lst(p.get("test_plan")) else "analysis"
    recon = [a for a in lst(p.get("recon_requests")) if isinstance(a, dict)]
    tests = [a for a in lst(p.get("test_plan")) if isinstance(a, dict)]
    if not recon and not tests and lst(p.get("actions")):  # tolerate the older single "actions" list
        (tests if stage == "testing" else recon).extend(a for a in p["actions"] if isinstance(a, dict))
    esc_raw = p.get("escalate")
    esc_q = str(esc_raw.get("question") or "")[:1500] if isinstance(esc_raw, dict) else ""
    esc = (esc_raw.get("reason") if isinstance(esc_raw, dict) else esc_raw if isinstance(esc_raw, str) else "") or ""
    if esc_raw is True:
        esc = "needed"
    return {
        "escalate_question": esc_q,
        "stage": stage,
        "summary": str(p.get("summary") or "")[:20_000],
        "reasoning": str(p.get("reasoning") or "")[:5_000],
        "readiness": str(p.get("readiness") or "")[:2_000],
        "attack_surface": [x for x in lst(p.get("attack_surface")) if isinstance(x, dict)][:60],
        "information_gaps": [str(x)[:500] for x in lst(p.get("information_gaps"))][:30],
        "findings": [f for f in lst(p.get("findings")) if isinstance(f, dict)][:40],
        "endpoints": [e for e in lst(p.get("endpoints")) if isinstance(e, dict)][:100],
        "recon_requests": recon,
        "test_plan": tests,
        "manual_checks": [str(x)[:500] for x in lst(p.get("manual_checks"))][:30],
        "load_skills": [str(x)[:64] for x in lst(p.get("load_skills"))][:8],
        "escalate": str(esc)[:1000] if esc else "",
    }


STAGE_TEXT = {"recon": "AI Recon", "analysis": "Analysis", "testing": "Testing", "done": "Done"}


def _plan_of(raw: dict, kind: str) -> dict:
    s = lambda k, n=1000: str(raw.get(k) or "")[:n]  # noqa: E731
    if kind == "recon":
        return {"purpose": s("purpose") or s("rationale")}
    params = raw.get("parameters") if isinstance(raw.get("parameters"), list) else []
    pr = s("priority", 10).lower()
    return {"title": s("title", 200), "objective": s("objective"), "why": s("why") or s("rationale"),
            "target": s("target", 500), "endpoint": s("endpoint", 1000),
            "parameters": [str(x)[:100] for x in params][:30], "priority": pr if pr in ("high", "medium", "low") else "medium"}


def _focused(run: dict, s: dict, question: str, flash: dict | None, sig: dict, history: str) -> str:
    """Compact context for a Pro call: the exact question, Flash's analysis, and only the relevant evidence.
    The full evidence stays in the database (and in Flash's prompt); Pro doesn't get the whole scan history."""
    scan_id = run["scan_id"]
    parts = [f"FOCUSED ESCALATION — you are the strong model handling one specific question for this turn.\n"
             f"Question: {question}\n"
             "Answer it and decide this turn yourself, in the required JSON (do not set \"escalate\"). This is a focused "
             "view; the complete evidence is stored. You may request recon or tests on any in-scope host listed below."]
    if flash:
        keep = {k: flash.get(k) for k in ("stage", "summary", "reasoning", "findings", "information_gaps", "readiness")}
        keep["proposed_recon"] = [{"tool": r.get("tool"), "targets": r.get("targets")} for r in flash["recon_requests"][:5]]
        keep["proposed_tests"] = [{"tool": t.get("tool"), "targets": t.get("targets"), "objective": t.get("objective")}
                                  for t in flash["test_plan"][:5]]
        parts.append("## The fast model's analysis this turn\n" + json.dumps(keep, default=str)[:12_000])
    for k, title in (("conflicts", "Conflicting evidence"), ("critical", "High-impact evidence"),
                     ("cve_complex", "CVEs with complex applicability"), ("reportable", "Reportable results"),
                     ("leads", "Unverified high-severity leads (tool output, not yet validated)")):
        if sig.get(k):
            parts.append(f"## {title}\n" + "\n".join("- " + i["text"] for i in sig[k][:25]))
    parts.append(evidence.coverage_text(scan_id))
    led = evidence.ledger_text(scan_id, limit=40)
    if led:
        parts.append(led)
    rows = db.q("SELECT value, source, title, tags, data FROM results WHERE scan_id=? AND kind='finding' "
                "ORDER BY id DESC LIMIT 400", (scan_id,))
    fl = []
    for r in rows:
        tags = set((r["tags"] or "").split(","))
        if tags & router.NOISE_TAGS:
            continue
        d = json.loads(r["data"] or "{}")
        fl.append(f"- [{d.get('severity', 'info')}] {r['source']}: {r['title']} @ {d.get('url', '')}"
                  + (f" — {str(d.get('evidence'))[:300]}" if d.get("evidence") else ""))
    if fl:
        parts.append("## Findings (unverified tool output, noise filtered)\n" + "\n".join(fl[:60]))
    cv = db.q("SELECT cve, component, version, target, status, cvss, conclusion, evidence, ai_verdict FROM cve_findings "
              "WHERE scan_id=? AND status NOT IN ('not_applicable','false_positive') ORDER BY cvss DESC LIMIT 25",
              (scan_id,))
    if cv:
        parts.append("## CVE engine results\n" + "\n".join(
            f"- {c['cve']} {c['component']} {c['version']} @ {c['target']} → {c['status']} (CVSS {c['cvss']}): "
            f"{(c['conclusion'] or '')[:200]}" + (f" evidence: {(c['evidence'] or '')[:300]}" if c["evidence"] else "")
            for c in cv))
    live = db.q("SELECT value, status, tech FROM results WHERE scan_id=? AND kind='live' LIMIT 80", (scan_id,))
    if live:
        parts.append("## Live in-scope services\n" + "\n".join(f"- {r['value']} | {r['status']} | {r['tech'] or ''}"
                                                              for r in live))
    if history:
        parts.append("## Most recent turns (latest results)\n" + history[-14_000:])
    return "\n\n".join(parts)


def _budget_pause(run: dict, turn: int, e):
    """Budget reached: never mark the scan done. Keep everything, pause, and say exactly what is unfinished."""
    run_id = run["id"]
    last = db.one("SELECT data FROM agent_events WHERE run_id=? AND kind='analysis' ORDER BY id DESC LIMIT 1", (run_id,))
    an = json.loads(last["data"]) if last else {}
    unfinished = [f"information gap: {g}" for g in (an.get("information_gaps") or [])[:8]]
    pend = db.q("SELECT tool, targets FROM agent_actions WHERE run_id=? AND status IN ('proposed','approved')", (run_id,))
    unfinished += [f"pending action: {a['tool']} on {', '.join(json.loads(a['targets'])[:3])}" for a in pend]
    cves = db.one("SELECT COUNT(*) n FROM cve_findings WHERE scan_id=? AND status IN "
                  "('candidate','poc_found','inconclusive','manual_approval_required') AND ai_verdict IS NULL",
                  (run["scan_id"],))["n"]
    if cves:
        unfinished.append(f"{cves} CVE candidate(s) not yet AI-assessed")
    unfinished.append(f"next decision for the {STAGE_TEXT.get(run.get('mode') or 'analysis')} stage (turn {turn})")
    router.record(scan_id=run["scan_id"], run_id=run_id, turn=turn, stage=run.get("mode") or "analysis",
                  operation="agent_turn", status="skipped_budget", cost_source="none", reason=str(e))
    _event(run, "budget", {"text": f"{e}. The scan is paused, not finished — every result is kept. Raise the budget in "
                                   "Settings → AI costs (or switch modes) and send a message to resume.",
                           "spent": e.spent, "limit": e.limit, "unfinished": unfinished}, turn)
    _set_status(run_id, "stopped", f"AI budget reached ({router.money(e.spent)} of {router.money(e.limit)}) — paused, not complete")


async def think(run_id: int):
    async with _lock(run_id):
        try:
            await _think(run_id)
        except asyncio.CancelledError:
            raise
        except llm.LLMError as e:
            run = get_run(run_id)
            _event(run, "error", {"text": str(e)})
            _set_status(run_id, "failed", str(e))
        except Exception as e:  # noqa: BLE001
            run = get_run(run_id)
            _event(run, "error", {"text": f"Internal error: {e.__class__.__name__}: {e}"})
            _set_status(run_id, "failed", str(e))


async def _think(run_id: int):
    run = get_run(run_id)
    if not run or run["status"] != "thinking":
        return
    turn = run["turn"] + 1
    db.ex("UPDATE agent_runs SET turn=?, updated=? WHERE id=?", (turn, _now(), run_id))
    run = get_run(run_id)
    mode = run.get("mode") or "analysis"
    s = scan_row(run["scan_id"])
    recon = build_context(run["scan_id"], s["program"], max_chars=110_000)
    history = _history(run)
    present = {r["source"] for r in db.q("SELECT DISTINCT source FROM results WHERE scan_id=?", (run["scan_id"],))}
    last = db.one("SELECT MAX(turn) t FROM agent_actions WHERE run_id=? AND status IN ('completed','failed','skipped')",
                  (run_id,))["t"]
    fresh = {a["tool"] for a in db.q("SELECT tool FROM agent_actions WHERE run_id=? AND turn=? AND status IN "
                                     "('completed','failed','skipped')", (run_id, last))} if last else set()
    planned = _planned_tools(run) if mode == "testing" else set()
    focus = history if mode == "testing" else recon + "\n" + history  # testing: trigger on the AI's own findings
    inc, idx = skills.select_for(mode, focus, present, _requested_skills(run), fresh, planned)
    skill_text = skills.render(inc, idx, mode)
    st = s["config"].get("settings", {})
    policy_text = ""
    if s["program"]:
        from . import policy as pol
        prow = db.one("SELECT data FROM programs WHERE handle=?", (s["program"],))
        ptxt = (json.loads(prow["data"] or "{}").get("policy") if prow else "") or ""
        rules = s["config"].get("policy_rules") or {}
        if ptxt or rules:
            policy_text = ("<program_policy>\n" + pol.policy_brief(ptxt) + "\n</program_policy>\n"
                           + ("Backend-enforced from the policy: " + "; ".join(rules.get("notes") or []) + "\n"
                              if rules.get("notes") else "")
                           + f"Selected scope for this scan (only these): {', '.join(s['config'].get('targets', [])[:60])}\n"
                           "Obey every rule in the policy and in the scope notes (exclusions, forbidden techniques, "
                           "rate limits, required headers, testing windows). If the policy forbids something a tool "
                           "would do, don't request that tool. Public, unauthenticated content only.\n\n")
    counts = {r["kind"]: r["n"] for r in db.q("SELECT kind, COUNT(*) n FROM agent_actions WHERE run_id=? "
                                               "AND status IN ('completed','failed','skipped') GROUP BY kind", (run_id,))}
    auto_note = ("FULL-AUTO AI MODE: the hunter only chose program + scope. Recon requests run without approval. In the "
                 "recon stage be broad and thorough: cover every selected scope asset (enumerate wildcard roots, probe, "
                 "crawl, archives, JS, APIs, technology-specific skills), keep exploring new hosts/endpoints the results "
                 "reveal, and move to \"analysis\" only when no useful recon step is left.\n\n"
                 if s["config"].get("full_auto") and mode == "recon" else "")
    # Prompt layout for provider-side prefix caching: everything that is identical on every turn of this scan (rules,
    # policy, selected scope, tool catalogue, scan limits) goes first, in the system message, so repeated turns are
    # billed at the cached-input rate. Semi-stable skills come next, then the per-turn data, and the turn header last.
    # Nothing is dropped — the content is the same as before, only reordered.
    static = (f"\n\n{policy_text}{_catalog()}\n\nScan limits enforced by the backend: {st.get('rate_limit')} req/s, "
              f"{st.get('threads')} threads, {st.get('step_timeout')} min per tool, strict scope "
              f"{'on' if st.get('strict_scope', True) else 'off'}.")
    user = (f"{skill_text}\n\n<collected_data>\n{recon}\n</collected_data>\n\n"
            f"<previous_turns>\n{history or 'None yet — this is your first look at the data.'}\n</previous_turns>\n\n"
            f"{auto_note}Turn {turn} of at most {run['max_turns']}. Current stage: {mode}. Executed so far this session: "
            f"{counts.get('recon', 0)} recon requests, {counts.get('test', 0)} tests.\n"
            "Now choose the stage and reply with the JSON object.")
    if inc:
        _event(run, "skills", {"stage": mode, "used": [{"id": x["id"], "name": x["name"], "category": x["category"]}
                                                       for x in inc]}, turn)

    loop = asyncio.get_running_loop()
    buf = {"text": "", "reasoning": "", "last": 0.0}

    def on_text(kind: str, chunk: str):
        buf[kind] += chunk
        if loop.time() - buf["last"] > 0.5:
            buf["last"] = loop.time()
            bus.publish({"type": "agent_stream", "scan_id": run["scan_id"], "run_id": run_id, "turn": turn,
                         "chars": len(buf["text"]), "tail": buf["text"][-1200:],
                         "reasoning_tail": buf["reasoning"][-1500:]})

    system = SYSTEM.format(max_actions=MAX_ACTIONS_PER_TURN) + static
    scan_id = run["scan_id"]

    async def ask(content: str, tier: str, reason: str, operation: str, sigids: str = "", escalation: bool = False):
        messages = [{"role": "user", "content": content}]
        res = await router.call(scan_id=scan_id, stage=mode, operation=operation, system=system, messages=messages,
                                tier=tier, reason=reason, on_text=on_text, max_tokens=16000, run_id=run_id, turn=turn,
                                escalation=escalation, signal_sig=sigids,
                                validate=lambda t: parse_reply(t) is not None)
        parsed = parse_reply(res.text)
        if parsed is None and res.text.strip():
            # Reformatting is mechanical: Flash gets ONLY the broken reply (not the whole conversation) and keeps
            # the original model's content. Its decision and reasoning stay those of the model that answered.
            _event(run, "note", {"text": "Reply was not valid JSON — Flash is reformatting it (content unchanged)."}, turn)
            fix = await router.call(
                scan_id=scan_id, stage=mode, operation=operation + "_repair", system=system, tier="flash",
                reason=f"JSON reformat of a {res.tier} reply (mechanical; content kept)", max_tokens=16000,
                run_id=run_id, turn=turn, use_cache=False,
                messages=[{"role": "user", "content": "The text below was meant to be ONE JSON object in the required "
                           "shape but is not valid JSON. Output the same content as one valid JSON object only. Do not "
                           "add, drop or change any decision, target or finding.\n\n" + res.text[-40_000:]}])
            parsed = parse_reply(fix.text)
        elif parsed is None:  # empty reply: ask the same model again
            res = await router.call(scan_id=scan_id, stage=mode, operation=operation + "_retry", system=system,
                                    messages=messages, tier=res.tier, reason="empty reply — retry", on_text=on_text,
                                    max_tokens=16000, run_id=run_id, turn=turn, escalation=escalation, use_cache=False)
            parsed = parse_reply(res.text)
        return res, parsed

    # Model Router: deterministic evidence signals (plain code) decide whether this turn needs Pro at all.
    sig = router.signals(scan_id)
    tier, reason, sigids = router.decide(scan_id, mode, "agent_turn", sig)
    try:
        if tier == "pro":  # new conflict / critical / complex-CVE evidence: Pro answers with a focused context
            _event(run, "routing", {"text": f"Pro selected for this turn: {reason[:400]}", "tier": "pro",
                                    "reason": reason}, turn)
            res, parsed = await ask(_focused(run, s, reason, None, sig, history), "pro", reason, "agent_turn", sigids)
        else:
            res, parsed = await ask(user, "flash", reason, "agent_turn")
        p = _norm(parsed) if parsed is not None else None
        # Flash asked for escalation: grant it only within limits and with new evidence; Pro gets a focused context.
        if p and p["escalate"] and res.tier == "flash" and get_run(run_id)["status"] == "thinking":
            ok, why = router.may_escalate(scan_id, sig)
            question = p["escalate_question"] or p["escalate"]
            if ok:
                _event(run, "escalation", {"text": f"Flash escalated this {STAGE_TEXT.get(mode, mode)} turn to Pro "
                                                   f"({router.model_of('pro')}): {p['escalate'][:300]}",
                                           "from": res.model, "to": router.model_of("pro"), "reason": p["escalate"],
                                           "question": question[:600]}, turn)
                allsig = router.signal_ids([i for k in ("conflicts", "critical", "cve_complex") for i in sig[k]])
                res2, parsed2 = await ask(_focused(run, s, question, p, sig, history), "pro",
                                          f"Flash escalation: {p['escalate'][:300]}", "escalation", allsig, True)
                if parsed2 is not None:
                    res, p = res2, _norm(parsed2)
            else:
                _event(run, "note", {"text": f"Flash asked for Pro ({p['escalate'][:200]}) — declined: {why}. "
                                             "Flash's decision stands."}, turn)
                router.record(scan_id=scan_id, run_id=run_id, turn=turn, stage=mode, operation="escalation",
                              model=router.model_of("pro"), tier="pro", status="declined", cost_source="none",
                              reason=f"escalation declined: {why} (asked: {p['escalate'][:200]})")
        # Final reportability/severity assessment: only when Flash wants to finish AND reportable results exist.
        if p and p["stage"] == "done" and res.tier == "flash":
            rep = [i for i in sig["reportable"] if i["id"] not in router._seen_by_pro(scan_id)]
            econ = router.cfg()["ai_cost_mode"] == "economical"
            if rep and (not econ or sig["critical"]) and router.pro_allowed(scan_id)[0]:
                q = ("Final reportability and severity assessment before the scan finishes: for each result below decide "
                     "if it is reportable under the program policy, its realistic severity and impact, what evidence "
                     "is still missing, and whether any further safe validation is needed (then choose that stage "
                     "instead of done).\n" + "\n".join("- " + i["text"] for i in rep[:30]))
                _event(run, "routing", {"text": f"Pro final assessment of {len(rep)} reportable result(s).",
                                        "tier": "pro"}, turn)
                res2, parsed2 = await ask(_focused(run, s, q, p, sig, history), "pro",
                                          f"final reportability/severity assessment of {len(rep)} result(s)",
                                          "final_assessment", router.signal_ids(rep))
                if parsed2 is not None:
                    res, p = res2, _norm(parsed2)
    except router.BudgetExceeded as e:
        bus.publish({"type": "agent_stream", "scan_id": scan_id, "run_id": run_id, "turn": turn, "done": True})
        _budget_pause(run, turn, e)
        return
    bus.publish({"type": "agent_stream", "scan_id": run["scan_id"], "run_id": run_id, "turn": turn, "done": True})
    if p is None:
        _event(run, "error", {"text": "The model did not return valid JSON.", "raw": res.text[-4000:]}, turn)
        _set_status(run_id, "failed", "Model reply was not valid JSON")
        return
    if get_run(run_id)["status"] != "thinking":  # stopped while we waited on the model
        return

    stage = p["stage"]
    if stage in ("recon", "analysis", "testing") and stage != mode:
        db.ex("UPDATE agent_runs SET mode=? WHERE id=?", (stage, run_id))
        run = get_run(run_id)
        why = p["readiness"] or p["reasoning"]
        _event(run, "stage", {"from": mode, "to": stage,
                              "text": f"AI moved from {STAGE_TEXT[mode]} to {STAGE_TEXT[stage]}."
                                      + (f" {why[:400]}" if why else "")}, turn)
    # First switch into Testing: the plan was drafted with Analysis Skills only. Keep it as a draft and think once
    # more in the testing stage, so the Testing Skills (and the tool skills for the drafted tools) are loaded.
    draft = []
    if stage == "testing" and mode != "testing" and p["test_plan"] and turn < run["max_turns"]:
        draft = [{"tool": str(t.get("tool") or "")[:40], "title": str(t.get("title") or "")[:200],
                  "objective": str(t.get("objective") or "")[:500],
                  "targets": [str(x)[:300] for x in t.get("targets") or [] if isinstance(x, str)][:10]
                  if isinstance(t.get("targets"), list) else [],
                  "options": t.get("options") if isinstance(t.get("options"), dict) else {}}
                 for t in p["test_plan"][:MAX_ACTIONS_PER_TURN]]
    # Recon: the AI picked Recon Skills it has not read yet. Load them and think again before choosing tools
    # (once per chain, so it can't loop).
    loaded = {x["id"] for x in inc}
    want = [i for i in p["load_skills"] if i.split("/")[-1] not in loaded and skills.get("recon", i.split("/")[-1])]
    prev = db.one("SELECT data FROM agent_events WHERE run_id=? AND kind='analysis' ORDER BY id DESC LIMIT 1", (run_id,))
    already = bool(prev and json.loads(prev["data"]).get("skills_refine"))
    skill_refine = stage == "recon" and bool(want) and not already and turn < run["max_turns"]
    _event(run, "analysis", {**{k: p[k] for k in p if k not in ("recon_requests", "test_plan")},
                             **({"draft_plan": draft} if draft else {}),
                             **({"skills_refine": True, "draft_recon": [
                                 {"tool": str(r.get("tool") or "")[:40], "targets": r.get("targets")}
                                 for r in p["recon_requests"][:MAX_ACTIONS_PER_TURN]]} if skill_refine else {}),
                             "model": res.model, "tier": res.tier, "route_reason": res.reason,
                             "fallback": res.fallback, "cache_hit": res.cache_hit, "cost": res.cost,
                             "evidence_fp": router.evidence_fingerprint(run["scan_id"]),
                             "proposed": len(p["recon_requests"]) + len(p["test_plan"]),
                             "finish": res.finish, "usage": res.usage,
                             "model_reasoning": res.reasoning[-6000:]}, turn)

    if skill_refine:
        _event(run, "note", {"text": f"Selected Recon Skills {', '.join(want[:8])} — loading them and choosing the "
                                     "tools they prescribe before proposing."}, turn)
        await _think(run_id)
        return

    if draft:
        tools_txt = ", ".join(sorted({d["tool"] for d in draft if d["tool"]}))
        _event(run, "note", {"text": f"Draft test plan ({len(draft)} item(s): {tools_txt}) — loading the Testing "
                                     "Skills for these tools and refining it before proposing."}, turn)
        await _think(run_id)
        return

    kind = "recon" if stage in ("analysis", "recon") else "test"
    items = p["recon_requests"] if kind == "recon" else p["test_plan"] if stage == "testing" else []
    stray = p["test_plan"] if kind == "recon" else p["recon_requests"] if stage == "testing" else []
    if stray:
        _event(run, "note", {"text": f"Ignored {len(stray)} item(s) that don't belong to the {stage} stage."}, turn)
    proposed = 0
    for raw in items[:MAX_ACTIONS_PER_TURN]:
        plan = _plan_of(raw, kind)
        if kind == "test" and not (plan["objective"] and plan["why"]):
            clean, note = None, "Test plan items must state what is tested (objective) and why"
        else:
            clean, note = validate(run["scan_id"], raw, run_id, kind=kind)
        rationale = plan.get("why") or plan.get("purpose") or str(raw.get("rationale") or "")[:2000]
        expected = str(raw.get("expected") or "")[:1000]
        status = "proposed" if clean else "invalid"
        tool = clean["tool"] if clean else str(raw.get("tool", "?"))[:40]
        targets = clean["targets"] if clean else ([str(t)[:300] for t in raw.get("targets")][:MAX_TARGETS]
                                                   if isinstance(raw.get("targets"), list) else [])
        options = clean["options"] if clean else (raw.get("options") if isinstance(raw.get("options"), dict) else {})
        db.ex("""INSERT INTO agent_actions(run_id,scan_id,turn,tool,targets,options,rationale,expected,status,
                 validation,created,decided,kind,plan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (run_id, run["scan_id"], turn, tool, json.dumps(targets), json.dumps(options)[:4000], rationale,
               expected, status, note or None, _now(), None if clean else _now(), kind, json.dumps(plan)))
        proposed += bool(clean)
    if len(items) > MAX_ACTIONS_PER_TURN:
        _event(run, "note", {"text": f"Only the first {MAX_ACTIONS_PER_TURN} proposed actions were kept."}, turn)

    run = get_run(run_id)
    if stage == "done":
        _event(run, "phase", {"text": "The AI finished — see its final summary and manual checks."}, turn)
        _set_status(run_id, "done")
    elif proposed:
        _set_status(run_id, "awaiting_approval")
        key = "agent_auto_approve_recon" if kind == "recon" else "agent_auto_approve"
        full_auto = kind == "recon" and bool(scan_row(run["scan_id"])["config"].get("full_auto"))
        if full_auto or db.get_setting(key, False):
            await decide_all(run["scan_id"], True, auto=True)
    elif turn >= run["max_turns"]:
        _event(run, "phase", {"text": "Turn limit reached. Send a message to continue."}, turn)
        _set_status(run_id, "done")
    elif items:  # everything it asked for was invalid: let it correct itself
        _set_status(run_id, "thinking")
        await _think(run_id)
    elif stage in ("analysis", "recon"):  # no (more) recon requested: continue (normally towards a test plan)
        # Cost guard: if the previous turn ALSO proposed nothing and no evidence changed since, another call would only
        # repeat the same analysis — stop instead of paying for redundant turns.
        prev = db.q("SELECT data FROM agent_events WHERE run_id=? AND kind='analysis' ORDER BY id DESC LIMIT 2",
                    (run_id,))
        if len(prev) == 2:
            a, b = json.loads(prev[0]["data"]), json.loads(prev[1]["data"])
            if (not a.get("proposed") and not b.get("proposed") and a.get("evidence_fp")
                    and a.get("evidence_fp") == b.get("evidence_fp")):
                _event(run, "phase", {"text": "Two consecutive turns proposed nothing new and no evidence changed — "
                                              "stopping here instead of repeating the same analysis. Send a message "
                                              "to continue."}, turn)
                router.record(scan_id=run["scan_id"], run_id=run_id, turn=turn, stage=stage, operation="agent_turn",
                              status="skipped_duplicate", cost_source="none",
                              reason="no new evidence and no new actions for two turns — next AI call avoided")
                _set_status(run_id, "done")
                return
        _event(run, "note", {"text": "No additional recon requested — continuing the analysis."}, turn)
        _set_status(run_id, "thinking")
        await _think(run_id)
    else:
        _event(run, "phase", {"text": "The AI proposed no further tests. Send a message to continue."}, turn)
        _set_status(run_id, "done")


# ------------------------------------------------------------------ approvals & execution
async def decide(action_id: int, approve: bool, note: str | None = None, auto: bool = False):
    a = db.one("SELECT * FROM agent_actions WHERE id=?", (action_id,))
    if not a or a["status"] != "proposed":
        raise AgentError("This action is no longer awaiting a decision.")
    run = get_run(a["run_id"])
    if run["status"] != "awaiting_approval":
        raise AgentError("The AI is not waiting for approval.")
    if approve:  # re-validate: scope or results may have changed since the proposal
        clean, vnote = validate(a["scan_id"], {"tool": a["tool"], "targets": json.loads(a["targets"]),
                                               "options": json.loads(a["options"] or "{}")}, a["run_id"],
                                exclude_action=action_id, kind=a.get("kind") or "test")
        if not clean:
            db.ex("UPDATE agent_actions SET status='invalid', validation=?, decided=? WHERE id=?",
                  (vnote, _now(), action_id))
        else:
            db.ex("UPDATE agent_actions SET status='approved', targets=?, options=?, decided=? WHERE id=?",
                  (json.dumps(clean["targets"]), json.dumps(clean["options"]), _now(), action_id))
    else:
        db.ex("UPDATE agent_actions SET status='rejected', validation=?, decided=? WHERE id=?",
              (("Rejected by hunter" + (f": {note[:500]}" if note else "")), _now(), action_id))
    _event(run, "decision", {"action_id": action_id, "approved": approve, "auto": auto, "note": note}, a["turn"])
    _advance(run["id"])


async def decide_all(scan_id: int, approve: bool, auto: bool = False):
    run = latest_run(scan_id)
    if not run or run["status"] != "awaiting_approval":
        raise AgentError("The AI is not waiting for approval.")
    for a in db.q("SELECT id FROM agent_actions WHERE run_id=? AND status='proposed' ORDER BY id", (run["id"],)):
        if get_run(run["id"])["status"] != "awaiting_approval":
            break
        await decide(a["id"], approve, auto=auto)


def _advance(run_id: int):
    """Called after every decision; synchronous so two decisions can't both trigger execution."""
    run = get_run(run_id)
    if run["status"] != "awaiting_approval":
        return
    if db.one("SELECT 1 FROM agent_actions WHERE run_id=? AND status='proposed'", (run_id,)):
        return
    approved = [a["id"] for a in db.q("SELECT id FROM agent_actions WHERE run_id=? AND status='approved' ORDER BY id",
                                      (run_id,))]
    if approved:
        _set_status(run_id, "executing")
        _spawn(run_id, execute(run_id, approved))
    else:
        _set_status(run_id, "thinking")
        _spawn(run_id, think(run_id))


async def execute(run_id: int, action_ids: list[int]):
    run = get_run(run_id)
    scan_id = run["scan_id"]
    try:
        for _ in range(600):  # wait (up to 10 min) if the scan slot is momentarily busy
            if not manager.busy(scan_id):
                break
            await asyncio.sleep(1)
        else:
            raise AgentError("Scan stayed busy; actions not executed.")
        pos = (db.one("SELECT MAX(position) m FROM steps WHERE scan_id=?", (scan_id,))["m"] or 0) + 1
        batch, by_step, kinds, cve_jobs = [], {}, set(), []
        for aid in action_ids:
            a = _action_out(db.one("SELECT * FROM agent_actions WHERE id=?", (aid,)))
            kinds.add(a.get("kind") or "test")
            sid = db.ex("INSERT INTO steps(scan_id,tool,position,status,phase,action_id,dedup_reason) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (scan_id, a["tool"], pos, "pending", "ai-recon" if a.get("kind") == "recon" else "testing",
                         aid, a.get("validation")))
            pos += 1
            db.ex("UPDATE agent_actions SET status='running', step_id=? WHERE id=?", (sid, aid))
            if a["tool"] == "cve-engine":  # runs in-process, not through the subprocess scanner
                cve_jobs.append((sid, aid, a["options"]))
            else:
                batch.append((db.one("SELECT * FROM steps WHERE id=?", (sid,)), a["options"], a["targets"]))
            by_step[sid] = aid
        publish_scan(scan_id)
        _publish(run, event="executing")
        for sid, aid, opts in cve_jobs:
            await _run_cve_engine(run, scan_id, sid)
        sr = await manager.run_actions(scan_id, batch, "recon" if kinds == {"recon"} else "testing") if batch else None
        for sid, aid in by_step.items():
            if any(sid == cj[0] for cj in cve_jobs):
                continue  # already finalised by _run_cve_engine
            st = db.one("SELECT * FROM steps WHERE id=?", (sid,))
            recs = sr.step_records.get(sid, []) if sr else []
            res = {"step_status": st["status"], "inputs": st["inputs"], "new": st["found"], "seen": len(recs),
                   "error": st["error"], "records": recs[:200]}
            if len(recs) < 5:
                res["log_tail"] = _log_tail(scan_id, sid, st["tool"])
            status = {"completed": "completed", "failed": "failed", "skipped": "skipped"}.get(st["status"], "cancelled")
            db.ex("UPDATE agent_actions SET status=?, result=?, finished=? WHERE id=?",
                  (status, json.dumps(res, default=str), _now(), aid))
        run = get_run(run_id)
        _event(run, "results", {"actions": list(by_step.values())})
        if (sr and sr.stopped) or run["status"] == "stopped":
            if run["status"] != "stopped":
                _set_status(run_id, "stopped")
                _event(get_run(run_id), "phase", {"text": "Scan stopped. Send a message to resume the AI."})
            return
        if run["turn"] >= run["max_turns"]:
            _event(run, "phase", {"text": "Turn limit reached. Send a message to continue."})
            _set_status(run_id, "done")
            return
        _set_status(run_id, "thinking")
        await think(run_id)
    except AgentError as e:
        db.ex("UPDATE agent_actions SET status='cancelled' WHERE run_id=? AND status IN ('running','approved')", (run_id,))
        _event(get_run(run_id), "error", {"text": str(e)})
        _set_status(run_id, "failed", str(e))


async def _run_cve_engine(run: dict, scan_id: int, sid: int):
    """Run the in-process CVE Execution Engine for one approved action and finalise its step + action."""
    from . import cve_engine
    aid = db.one("SELECT id FROM agent_actions WHERE step_id=?", (sid,))["id"]
    a = _action_out(db.one("SELECT * FROM agent_actions WHERE id=?", (aid,)))
    opts = a["options"] or {}
    db.ex("UPDATE steps SET status='running', started=?, inputs=? WHERE id=?",
          (_now(), len(a["targets"]), sid))
    publish_scan(scan_id)
    try:
        summary = await cve_engine.run(scan_id, {"level": int(str(opts.get("level", "3")) or 3),
                                                 "component": opts.get("component", "")})
        # Deterministic work is done; only rows code could not settle go to ONE batched Flash call (Pro if complex).
        summary["ai_assessment"] = await cve_engine.assess(scan_id)
        rows = db.q("SELECT status, cve, component, version, conclusion FROM cve_findings WHERE scan_id=? "
                    "ORDER BY updated DESC LIMIT 40", (scan_id,))
        found = summary.get("confirmed", 0) + summary.get("manual", 0)
        state = "positive" if summary.get("confirmed") else ("inconclusive" if summary.get("inconclusive")
                                                             or summary.get("manual") else "negative")
        db.ex("UPDATE steps SET status='completed', finished=?, found=?, result_state=?, calibration=? WHERE id=?",
              (_now(), found, state, json.dumps(summary), sid))
        res = {"step_status": "completed", "inputs": len(a["targets"]), "new": found,
               "seen": summary.get("cve_rows", 0), "error": None, "summary": summary,
               "records": [{"kind": "cve", "value": f"{r['cve']} {r['component']} {r['version']}", "status": None,
                            "title": r["status"], "data": {"conclusion": r["conclusion"]}} for r in rows]}
        db.ex("UPDATE agent_actions SET status='completed', result=?, finished=? WHERE id=?",
              (json.dumps(res, default=str), _now(), aid))
    except Exception as e:  # noqa: BLE001
        db.ex("UPDATE steps SET status='failed', finished=?, error=? WHERE id=?", (_now(), str(e)[:500], sid))
        db.ex("UPDATE agent_actions SET status='failed', result=?, finished=? WHERE id=?",
              (json.dumps({"step_status": "failed", "error": str(e)[:500]}), _now(), aid))
    publish_scan(scan_id)


def _log_tail(scan_id: int, sid: int, tool: str) -> list[str]:
    from .config import SCANS_DIR
    p = SCANS_DIR / str(scan_id) / f"step-{sid}-{tool}.log"
    try:
        with p.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 6000))
            return [l[:300] for l in fh.read().decode(errors="replace").splitlines()[-20:]]
    except OSError:
        return []
