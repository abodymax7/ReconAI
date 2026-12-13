"""Unified evidence store — one authoritative view of what has actually been executed on a scan.

Every tool run (the recon pipeline, AI-requested recon, the CVE engine and the testing plan) lands in the `steps`
table with its tool, phase, status, timing, calibrated result state and record count; AI actions add the exact
targets and options in `agent_actions`. This module reads both and produces:

  * `coverage()`   – which recon *capabilities* have run (crawling, archive mining, JS analysis, …) and with which
                     tools, so Analysis can never claim a capability was skipped when it actually ran.
  * `ledger()`     – a chronological execution log: tool · phase · status · result state · targets · found · time.
  * `prior_runs()` – every previous run of a tool with its targets/options/outcome, so a repeat can be justified or
                     skipped (intelligent deduplication).

Nothing here sends traffic; it only summarises stored facts. The text blocks are injected into the AI context so
its reasoning stays tied to real tool output rather than to an out-of-date summary.
"""
import json

from . import db

# recon capability → the tools that provide it (used for the coverage matrix the AI sees)
CAPABILITIES = {
    "subdomain enumeration": ["subfinder", "assetfinder"],
    "live-host probing": ["httpx"],
    "crawling": ["katana", "gospider"],
    "archive / historical URL mining": ["gau", "waybackurls"],
    "javascript analysis": ["jsendpoints", "secretfinder", "retirejs"],
    "parameter discovery": ["arjun"],
    "content / exposure discovery": ["ffuf", "ffuf-exposure"],
    "technology fingerprinting": ["nuclei-analysis", "wafw00f"],
    "api & graphql discovery": ["apidocs", "graphqlcheck"],
    "cors / takeover checks": ["corscheck", "subzy"],
    "document / link intelligence": ["pdfmeta", "extlinks", "wpprobe"],
    "cve validation": ["cve-engine"],
    "vulnerability testing": ["nuclei", "dalfox", "sqlmap", "crlfuzz"],
}


def _steps(scan_id: int) -> list[dict]:
    return db.q("SELECT * FROM steps WHERE scan_id=? ORDER BY COALESCE(started, 0), id", (scan_id,))


def _targets_by_action(scan_id: int) -> dict[int, dict]:
    out = {}
    for a in db.q("SELECT id, tool, targets, options FROM agent_actions WHERE scan_id=?", (scan_id,)):
        out[a["id"]] = a
    return out


def coverage(scan_id: int) -> list[dict]:
    """For each capability: has it run, with which tools, and how many records it produced in total."""
    steps = _steps(scan_id)
    done = {}
    for s in steps:
        done.setdefault(s["tool"], {"runs": 0, "ok": 0, "found": 0})
        d = done[s["tool"]]
        d["runs"] += 1
        d["ok"] += 1 if s["status"] == "completed" else 0
        d["found"] += s["found"] or 0
    rows = []
    for cap, tools in CAPABILITIES.items():
        ran = [t for t in tools if t in done]
        found = sum(done[t]["found"] for t in ran)
        rows.append({"capability": cap, "ran": bool(ran), "tools": ran,
                     "runs": sum(done[t]["runs"] for t in ran), "found": found})
    return rows


def coverage_text(scan_id: int) -> str:
    rows = coverage(scan_id)
    lines = ["## Recon coverage (what has actually executed on this scan)"]
    for r in rows:
        if r["ran"]:
            lines.append(f"- DONE  {r['capability']}: {', '.join(r['tools'])} "
                         f"({r['runs']} run(s), {r['found']} record(s))")
        else:
            lines.append(f"- not run  {r['capability']}")
    lines.append("Treat 'DONE' capabilities as already performed — do not claim or imply they were skipped. "
                 "Re-run a done tool only with a concrete reason (new target/params, prior failure).")
    return "\n".join(lines)


def ledger(scan_id: int, limit: int = 120) -> list[dict]:
    steps = _steps(scan_id)
    acts = _targets_by_action(scan_id)
    out = []
    for s in steps:
        a = acts.get(s["action_id"]) if s["action_id"] else None
        targets = json.loads(a["targets"]) if a and a.get("targets") else []
        dur = int((s["finished"] or 0) - (s["started"] or 0)) if s["started"] and s["finished"] else None
        out.append({"step": s["id"], "tool": s["tool"], "phase": s["phase"] or "recon", "status": s["status"],
                    "result_state": s.get("result_state"), "found": s["found"] or 0, "inputs": s["inputs"] or 0,
                    "targets": targets[:6], "duration_s": dur, "error": s["error"]})
    return out[-limit:]


def ledger_text(scan_id: int, limit: int = 120) -> str:
    rows = ledger(scan_id, limit)
    if not rows:
        return ""
    lines = ["## Execution ledger (every tool run so far — authoritative; status/result come from the engine)"]
    for r in rows:
        tgt = (", ".join(r["targets"]) or f"{r['inputs']} pipeline input(s)")[:160]
        rs = f" · {r['result_state']}" if r["result_state"] else ""
        dur = f" · {r['duration_s']}s" if r["duration_s"] is not None else ""
        err = f" · ERROR: {r['error']}" if r["error"] else ""
        lines.append(f"- #{r['step']} {r['tool']} [{r['phase']}] → {r['status']}{rs} · {r['found']} found{dur} "
                     f"· {tgt}{err}")
    return "\n".join(lines)


def prior_runs(scan_id: int, tool: str) -> list[dict]:
    """Every previous execution of `tool` on this scan (pipeline + AI), with targets/options and outcome."""
    out = []
    acts = _targets_by_action(scan_id)
    for s in db.q("SELECT * FROM steps WHERE scan_id=? AND tool=? ORDER BY id", (scan_id, tool)):
        a = acts.get(s["action_id"]) if s["action_id"] else None
        out.append({"step": s["id"], "status": s["status"], "result_state": s.get("result_state"),
                    "found": s["found"] or 0, "targets": json.loads(a["targets"]) if a and a.get("targets") else [],
                    "options": json.loads(a["options"]) if a and a.get("options") else {}})
    return out


def duplicate_justified(scan_id: int, tool: str, targets: list[str], options: dict) -> tuple[bool, str]:
    """Decide whether repeating `tool` on `targets`/`options` is worthwhile.

    A repeat is justified when it brings something new: a target not covered before, changed options, or a prior
    run that failed / timed out / was inconclusive. An identical, already-successful run is not — the caller should
    skip it and build on the stored results instead.
    Returns (justified, reason). `reason` is recorded on the step for the audit trail.
    """
    prev = prior_runs(scan_id, tool)
    if not prev:
        return True, "first run of this tool on the scan"
    tset = {t.rstrip("/").lower() for t in targets}
    for p in prev:
        if p["status"] in ("failed", "skipped", "cancelled") or p["result_state"] == "inconclusive":
            continue
        pset = {t.rstrip("/").lower() for t in p["targets"]}
        new_targets = tset - pset
        if not new_targets and options == p["options"]:
            return False, (f"identical to step #{p['step']} (same tool, targets and options, which "
                           f"{p['status']} with {p['found']} result(s)) — build on those results instead")
    new = tset - {t.rstrip("/").lower() for p in prev for t in p["targets"]}
    if new:
        return True, f"covers {len(new)} target(s) not scanned before"
    if any(p["status"] in ("failed", "skipped", "cancelled") or p["result_state"] == "inconclusive" for p in prev):
        return True, "a previous run failed / was inconclusive — re-running to get a definitive result"
    return True, "configuration differs from previous runs"
