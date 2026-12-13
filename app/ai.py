"""AI analysis of recon results with Claude, streamed to the dashboard."""
import asyncio
import json
from collections import Counter

from . import db, llm, skills
from .events import bus

MAX_CONTEXT_CHARS = 180_000

SYSTEM = """You are a senior offensive-security researcher helping an authorized bug bounty hunter triage \
reconnaissance output for a program they are enrolled in. You receive structured recon data collected by \
subdomain enumeration, HTTP probing, crawling, historical URL sources and content fuzzing.

Your job: turn the noise into a prioritized hunting plan. Ground every claim in the data provided — cite the \
concrete host/URL/parameter. Never invent assets, versions or findings. When something is a hypothesis, say so \
and give a confidence (high/medium/low). Respect the scope: never suggest testing anything listed as out of scope, \
and avoid suggesting denial-of-service or destructive testing.

Write in GitHub-flavored Markdown with these sections:
1. **Summary** – 3-6 bullets on the attack surface and the best opportunities.
2. **Priority targets** – a table: Target | Why it stands out | What to test first. Rank by expected value.
3. **Interesting endpoints & parameters** – grouped by bug class (IDOR, SSRF, open redirect, XSS, LFI/path \
traversal, SQLi, auth/session, file upload, info disclosure, API/GraphQL…). Include concrete URLs and params.
4. **Technology observations** – notable stacks, versions, servers, CDNs, third-party services; known weak \
points or misconfigurations to check; possible subdomain takeovers.
5. **Exposures & quick wins** – exposed files, debug/admin panels, backups, source maps, directory listings, \
secrets in URLs, 401/403 surfaces worth bypass attempts.
6. **Next recon steps** – specific follow-ups using the platform's tools (subfinder, assetfinder, httpx, katana, \
gospider, waybackurls, gau, ffuf with which wordlist/mode, jsendpoints, apidocs) or manual checks, each tied to a target.
Keep it dense and actionable; skip sections that have nothing real to say."""


def build_context(scan_id: int | None, program: str | None, max_chars: int = MAX_CONTEXT_CHARS) -> str:
    where, params = ("scan_id=?", (scan_id,)) if scan_id else ("program=?", (program,))
    parts: list[str] = []

    if program:
        p = db.one("SELECT name FROM programs WHERE handle=?", (program,))
        parts.append(f"# Program: {p['name'] if p else program} ({program})")
        scopes = db.q("SELECT identifier, asset_type, in_scope, bounty, max_severity, instruction FROM scopes "
                      "WHERE program=?", (program,))
        if scopes:
            parts.append("## Scope")
            for s in scopes:
                flag = "IN SCOPE" if s["in_scope"] else "OUT OF SCOPE"
                b = "bounty" if s["bounty"] else "no bounty"
                ins = (s["instruction"] or "").replace("\n", " ")[:300]
                parts.append(f"- [{flag}, {b}, max {s['max_severity'] or '?'}] {s['asset_type']}: {s['identifier']}"
                             + (f" — {ins}" if ins else ""))
    if scan_id:
        s = db.one("SELECT name, config FROM scans WHERE id=?", (scan_id,))
        cfg = json.loads(s["config"] or "{}")
        parts.append(f"\n# Scan #{scan_id}: {s['name']}\nTargets: {', '.join(cfg.get('targets', [])[:50])}\n"
                     f"Tools run: {', '.join(cfg.get('tools', {}).keys())}")

    counts = db.q(f"SELECT kind, COUNT(*) n FROM results WHERE {where} GROUP BY kind", params)
    parts.append("\n## Totals\n" + ", ".join(f"{c['kind']}: {c['n']}" for c in counts))

    if scan_id:
        from . import evidence
        from .scanner import build_scope
        parts.append("\n" + evidence.coverage_text(scan_id))
        led = evidence.ledger_text(scan_id)
        if led:
            parts.append("\n" + led)
        try:
            sc = build_scope(json.loads(db.one("SELECT config FROM scans WHERE id=?", (scan_id,))["config"]), program)
            if sc.get("scope_notes"):
                parts.append("\n## Scope resolution (enforced by the backend before every tool run)\n"
                             + "\n".join("- " + n for n in sc["scope_notes"]))
            if sc.get("conflicts"):
                parts.append("Assets with an uncertain scope status are NEVER tested until resolved; findings on "
                             "them would be invalid. Do not propose tests against: " + ", ".join(sc["conflicts"][:20]))
        except Exception:  # noqa: BLE001  (never let the summary break the context)
            pass

    live = db.q(f"SELECT value, status, title, tech, length, tags, data FROM results WHERE {where} AND kind='live' "
                "ORDER BY (tags!='') DESC, status LIMIT 400", params)
    if live:
        parts.append("\n## Live web services (url | status | title | tech | server | cname | tags)")
        for r in live:
            d = json.loads(r["data"] or "{}")
            cname = ",".join(d.get("cname") or [])
            parts.append(f"- {r['value']} | {r['status']} | {(r['title'] or '')[:80]} | {r['tech'] or ''} | "
                         f"{d.get('webserver') or ''} | {cname} | {r['tags']}")
        techs = Counter(t.strip() for r in live for t in (r["tech"] or "").split(",") if t.strip())
        parts.append("\nTech frequency: " + ", ".join(f"{t} ({n})" for t, n in techs.most_common(60)))

    subs = db.q(f"SELECT value, tags FROM results WHERE {where} AND kind='subdomain' "
                "ORDER BY (tags LIKE '%interesting%') DESC, value LIMIT 600", params)
    if subs:
        parts.append(f"\n## Subdomains (showing {len(subs)})\n" + "\n".join(
            s["value"] + (f"  [{s['tags']}]" if s["tags"] else "") for s in subs))

    fuzz = db.q(f"SELECT value, status, length, data FROM results WHERE {where} AND kind='fuzz' "
                "ORDER BY status LIMIT 400", params)
    if fuzz:
        parts.append("\n## Content discovery hits (url | status | length)")
        parts += [f"- {f['value']} | {f['status']} | {f['length']}" for f in fuzz]

    fnd = db.q(f"SELECT value, source, title, data FROM results WHERE {where} AND kind='finding' LIMIT 1500", params)
    if fnd:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        rows = sorted(((json.loads(f["data"] or "{}"), f) for f in fnd), key=lambda x: order.get(x[0].get("severity"), 5))
        parts.append(f"\n## Findings from testing tools ({len(fnd)}; unverified tool output — confirm before reporting)")
        for d, f in rows[:300]:
            parts.append(f"- [{d.get('severity', 'info')}] {f['source']}: {f['title']} @ {d.get('url', '')}"
                         + (f" — {str(d.get('evidence'))[:200]}" if d.get("evidence") else ""))

    # URLs: sample per tag so every bug class is represented
    tagged = db.q(f"SELECT value, tags, status FROM results WHERE {where} AND kind='url' AND tags!='' LIMIT 20000",
                  params)
    by_tag: dict[str, list[str]] = {}
    for r in tagged:
        for t in r["tags"].split(","):
            if t and len(by_tag.setdefault(t, [])) < 40:
                by_tag[t].append(r["value"])
    if by_tag:
        parts.append("\n## Tagged URLs (sampled, up to 40 per tag)")
        for t in sorted(by_tag, key=lambda k: -len(by_tag[k])):
            parts.append(f"\n### {t}\n" + "\n".join(u[:300] for u in by_tag[t]))

    prm = db.q(f"SELECT value, data FROM results WHERE {where} AND kind='param' LIMIT 500", params)
    if prm:
        parts.append("\n## Parameter names seen (name → example)")
        parts += [f"- {p['value']} → {json.loads(p['data'] or '{}').get('example', '')[:200]}" for p in prm]

    text = "\n".join(parts)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n\n[context truncated to fit — totals above are complete]"
    return text


async def run_report(report_id: int):
    rep = db.one("SELECT * FROM ai_reports WHERE id=?", (report_id,))
    context = build_context(rep["scan_id"], rep["program"])
    where, arg = ("scan_id=?", rep["scan_id"]) if rep["scan_id"] else ("program=?", rep["program"])
    present = {r["source"] for r in db.q(f"SELECT DISTINCT source FROM results WHERE {where}", (arg,))}
    inc, idx = skills.select_for("analysis", context, present)
    user = f"Here is the recon data:\n\n<recon>\n{context}\n</recon>"
    if inc:
        user += "\n\n" + skills.render(inc, [], "analysis")
    if rep["focus"]:
        user += f"\n\nThe hunter specifically asks: {rep['focus']}\nAnswer that directly first, then give the rest."

    def emit(status: str, content: str, error: str | None = None):
        bus.publish({"type": "ai", "report_id": report_id, "scan_id": rep["scan_id"],
                     "status": status, "content": content, "error": error})

    db.ex("UPDATE ai_reports SET status='running', model=? WHERE id=?", (llm.current_model(), report_id))
    state = {"content": "", "last": 0.0}
    loop = asyncio.get_running_loop()

    def on_text(kind: str, chunk: str):
        if kind != "text":
            return
        state["content"] += chunk
        if loop.time() - state["last"] > 0.4:
            state["last"] = loop.time()
            emit("running", state["content"])
            db.ex("UPDATE ai_reports SET content=? WHERE id=?", (state["content"], report_id))

    from . import router
    sig = router.signals(rep["scan_id"]) if rep["scan_id"] else {}
    tier, reason, sigids = router.decide(rep["scan_id"], "analysis", "report", sig)
    try:
        res = await router.call(scan_id=rep["scan_id"], stage="report", operation="report", system=SYSTEM,
                                messages=[{"role": "user", "content": user}], tier=tier, reason=reason,
                                on_text=on_text, max_tokens=32000, signal_sig=sigids)
        content = res.text
        if res.finish == "max_tokens":
            content += "\n\n_[response truncated at the output limit]_"
        db.ex("UPDATE ai_reports SET status='completed', content=?, model=?, finished=? WHERE id=?",
              (content, res.model or rep["model"], db.now(), report_id))
        emit("completed", content)
    except router.BudgetExceeded as e:
        _fail(report_id, state["content"], f"{e}. Report not generated — raise the budget in Settings → AI costs.", emit)
    except llm.LLMError as e:
        _fail(report_id, state["content"], str(e), emit)
    except Exception as e:  # noqa: BLE001
        _fail(report_id, state["content"], str(e) or e.__class__.__name__, emit)


def _fail(report_id, content, msg, emit):
    db.ex("UPDATE ai_reports SET status='failed', content=?, error=?, finished=? WHERE id=?",
          (content, msg, db.now(), report_id))
    emit("failed", content, msg)
