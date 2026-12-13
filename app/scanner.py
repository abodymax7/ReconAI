"""Scan engine.

Recon – the selected recon tools run in a dependency-ordered sequence of stages:

    stage 1  roots  ─► subfinder · assetfinder · waybackurls · gau      (passive, run in parallel)
    stage 2  hosts  ─► httpx · subzy                                    (needs stage-1 subdomains)
    stage 3  live   ─► wafw00f · katana · gospider · apidocs · arjun · corscheck · graphqlcheck
    stage 4  js     ─► jsendpoints · secretfinder · retirejs            (live pages + JS found by the crawlers)

Inside a stage, passive tools run concurrently (they never touch the target); active tools run one after
another so the scan's rate limit really is the rate the target sees. If a feeding tool isn't selected,
its pool is seeded from the targets directly. Active tools only ever receive inputs that pass the scope guard.

AI actions – during Analysis the AI can request more recon (steps with phase "ai-recon"); in Testing it runs its
test plan (phase "testing"). Both are validated by app.agent and executed here on the same scan with the same
guard, rate limit, headers and time limits.
"""
import asyncio
import json
import os
import re
import signal
import time
import traceback

from . import db
from .analysis import params_of, tag_record
from .config import MAX_CONCURRENT_SCANS, SCANS_DIR
from .events import bus
from .scope import ScopeGuard, expand_instruction, host_of, normalize_target
from .tools import REGISTRY, Ctx, Invocation, is_static, url_ext

INSERT_RESULT = """INSERT OR IGNORE INTO results
  (scan_id, program, kind, value, host, source, status, title, tech, length, tags, data, created, step_id)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""

STAGE_OF = {"roots": 1, "hosts": 2, "live": 3, "js": 4}
# Tools whose outcome is a yes/no on a target, so a calibrated three-state verdict is meaningful.
RESULT_STATE_TOOLS = {"ffuf", "ffuf-exposure", "nuclei", "dalfox", "sqlmap", "crlfuzz", "arjun", "cve-engine"}


def _result_state(tool_id: str, status: str, err: str | None, found: int, uncalibratable: bool) -> str | None:
    """positive / negative / inconclusive — so zero results aren't mistaken for a confirmed negative when the run
    didn't actually complete cleanly (timeout, failure, malformed command, or an uncalibratable soft-404 host)."""
    if tool_id not in RESULT_STATE_TOOLS:
        return None
    if status in ("failed", "cancelled", "skipped") or (err and "time limit" in err.lower()):
        return "inconclusive"
    if found > 0:
        return "positive"
    return "inconclusive" if uncalibratable else "negative"
STAGE_LABEL = {1: "Discovery", 2: "Probing", 3: "Crawling & content", 4: "JavaScript analysis"}
JS_POOL_MAX = 300


def scan_row(scan_id: int) -> dict | None:
    s = db.one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if s:
        s["config"] = json.loads(s["config"] or "{}")
    return s


def publish_scan(scan_id: int) -> None:
    s = scan_row(scan_id)
    if s:
        steps = db.q("SELECT * FROM steps WHERE scan_id=? ORDER BY position", (scan_id,))
        bus.publish({"type": "scan", "scan": s, "steps": steps})


def build_scope(cfg: dict, program: str | None) -> dict:
    """Turn scan targets + program scope into data pools and a ScopeGuard (shared by recon and AI testing)."""
    st = cfg.get("settings", {})
    roots, wildcards, hosts, url_targets, exact_in = set(), set(), set(), [], []
    for t in cfg.get("targets", []):
        n = normalize_target(t)
        if not n:
            continue
        if n["kind"] == "wildcard":
            roots.add(n["value"]); wildcards.add(n["value"]); hosts.add(n["value"])
        elif n["kind"] == "domain":
            roots.add(n["value"]); hosts.add(n["value"]); exact_in.append(n["value"])
        elif n["kind"] == "url":
            url_targets.append(n["value"]); h = host_of(n["value"])
            roots.add(h); hosts.add(h); exact_in.append(h)
    in_scope, program_out, user_out = [], [], [e for e in cfg.get("exclusions", []) if e]
    notes: list[str] = []
    if program:
        for sc in db.q("SELECT identifier, asset_type, in_scope, instruction FROM scopes WHERE program=?", (program,)):
            if sc["in_scope"]:
                in_scope.append(sc["identifier"])
                # "All subdomains are in scope for X" → the *.X wildcard the policy means, so strict scope
                # doesn't reject every subdomain of an apex that was only listed as a bare URL/domain asset.
                for extra in expand_instruction(sc["identifier"], sc["asset_type"], sc["instruction"]):
                    if extra not in in_scope:
                        in_scope.append(extra)
                        wildcards.add(extra[2:]); roots.add(extra[2:])
                        notes.append(f"Instruction on {sc['identifier']} → treating {extra} as in scope "
                                     "(all subdomains).")
            else:
                program_out.append(sc["identifier"])
    out_scope = program_out + user_out
    # Scope conflicts: a host explicitly in scope that a program out-of-scope rule also matches. Uncertain, so the
    # guard holds it back (never tested) instead of silently trusting either side. User exclusions are intentional.
    probe = ScopeGuard(in_scope + exact_in, [], sorted(wildcards), strict=True)
    conflicts: list[str] = []
    for ident in in_scope + exact_in:
        h = host_of(ident) if "://" in ident else re.sub(r"^\*\.", "", ident).split("/")[0].lower()
        if not h or "*" in h:
            continue
        g = ScopeGuard([], program_out, [], strict=False)
        if g.classify(f"https://{h}") == "out":
            conflicts.append(h)
    if conflicts:
        notes.append("Scope conflict — explicitly in-scope but also matched by an out-of-scope rule (held back, not "
                     "tested until resolved): " + ", ".join(sorted(set(conflicts))[:20]))
    guard = ScopeGuard(in_scope + exact_in, out_scope, sorted(wildcards),
                       strict=st.get("strict_scope", True), conflicts=conflicts)
    return {"roots": roots, "wildcards": wildcards, "hosts": hosts, "url_targets": url_targets, "guard": guard,
            "scope_notes": notes, "conflicts": sorted(set(conflicts)), "in_scope": in_scope, "out_scope": out_scope}


class ScanRun:
    def __init__(self, scan_id: int):
        self.scan_id = scan_id
        self.stopped = False
        self.procs: set[asyncio.subprocess.Process] = set()
        self.step_procs: dict[int, set] = {}
        self.skipping: set[int] = set()
        self.running: set[int] = set()
        self.found: dict[int, int] = {}
        self.step_records: dict[int, list[dict]] = {}
        self.workdir = SCANS_DIR / str(scan_id)
        self.workdir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------ control
    def _kill(self, procs):
        for p in list(procs):
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

    def stop(self):
        self.stopped = True
        self._kill(self.procs)

    def skip(self, step_id: int | None = None):
        """Skip one running step, or every running step when no id is given."""
        ids = [step_id] if step_id else list(self.running)
        for sid in ids:
            if sid in self.running:
                self.skipping.add(sid)
                self._kill(self.step_procs.get(sid, ()))

    # ------------------------------------------------------------ setup
    def setup(self):
        s = scan_row(self.scan_id)
        self.cfg = cfg = s["config"]
        st = cfg.get("settings", {})
        self.program = s["program"]
        self.filter_static = st.get("filter_static", True)
        self.rate_limit = max(1, int(st.get("rate_limit", 50)))
        self.threads = max(1, int(st.get("threads", 10)))
        self.step_timeout = max(1, int(st.get("step_timeout", 60))) * 60
        self.headers = [h.strip() for h in st.get("headers", []) if h and ":" in h]
        sc = build_scope(cfg, self.program)
        self.roots, self.wildcards, self.hosts = sc["roots"], sc["wildcards"], sc["hosts"]
        self.url_targets, self.guard = sc["url_targets"], sc["guard"]
        self.live: list[str] = []
        self.js: list[str] = []

    # ------------------------------------------------------------ phase 1: recon
    async def run(self):
        self.setup()
        db.ex("UPDATE scans SET status='running', started=? WHERE id=?", (db.now(), self.scan_id))
        publish_scan(self.scan_id)
        status, error = "completed", None
        try:
            steps = db.q("SELECT * FROM steps WHERE scan_id=? AND COALESCE(phase,'recon')='recon' AND action_id IS NULL "
                         "ORDER BY position",
                         (self.scan_id,))
            stages: dict[int, list[dict]] = {}
            for step in steps:
                stages.setdefault(STAGE_OF.get(REGISTRY[step["tool"]].consumes, 3), []).append(step)
            for n in sorted(stages):
                if self.stopped:
                    break
                await self.run_stage(stages[n])
            if self.stopped:
                status = "stopped"
                db.ex("UPDATE steps SET status='cancelled' WHERE scan_id=? AND status='pending'", (self.scan_id,))
        except Exception as e:  # keep the platform alive whatever a tool does
            status, error = "failed", f"{e}"
            (self.workdir / "error.log").write_text(traceback.format_exc())
        db.ex("UPDATE scans SET status=?, finished=?, error=? WHERE id=?", (status, db.now(), error, self.scan_id))
        publish_scan(self.scan_id)
        self.auto_ai = status == "completed" and bool(self.cfg.get("ai_auto"))

    async def run_stage(self, steps: list[dict]):
        passive = [s for s in steps if not REGISTRY[s["tool"]].active]
        active = [s for s in steps if REGISTRY[s["tool"]].active]

        async def serial():
            for s in active:
                if self.stopped:
                    db.ex("UPDATE steps SET status='cancelled' WHERE id=?", (s["id"],))
                    continue
                await self.run_step(s, self.cfg.get("tools", {}).get(s["tool"], {}))

        await asyncio.gather(*[self.run_step(s, self.cfg.get("tools", {}).get(s["tool"], {})) for s in passive],
                             serial())

    def inputs_for(self, tool) -> list[str]:
        if tool.consumes == "roots":
            items = sorted(self.roots)
        elif tool.consumes == "hosts":
            items = sorted(self.hosts) + self.url_targets
        else:  # live (and js = live pages + JavaScript URLs collected so far)
            items = list(dict.fromkeys(self.live)) if self.live else \
                list(dict.fromkeys(self.url_targets + [f"https://{h}" for h in sorted(self.hosts)]))
            if tool.consumes == "js":
                items += list(dict.fromkeys(self.js))[:JS_POOL_MAX]
        if tool.active:
            items = [i for i in items if self.guard.allowed(i)]
        return list(dict.fromkeys(items))

    # ------------------------------------------------------------ phase 2: approved AI actions
    async def run_actions(self, steps: list[tuple[dict, dict, list[str]]], status: str = "testing"):
        """steps = [(step_row, options, validated_inputs)], executed one at a time.
        status = scan status while they run: "recon" (AI-requested recon) or "testing"."""
        self.setup()
        db.ex("UPDATE scans SET status=?, error=NULL WHERE id=?", (status, self.scan_id))
        publish_scan(self.scan_id)
        try:
            for step, options, inputs in steps:
                if self.stopped:
                    db.ex("UPDATE steps SET status='cancelled' WHERE id=?", (step["id"],))
                    continue
                await self.run_step(step, options, inputs=inputs)
        finally:
            db.ex("UPDATE scans SET status=?, finished=? WHERE id=?",
                  ("stopped" if self.stopped else "completed", db.now(), self.scan_id))
            publish_scan(self.scan_id)

    # ------------------------------------------------------------ one step
    async def run_step(self, step: dict, options: dict, inputs: list[str] | None = None):
        tool = REGISTRY[step["tool"]]
        sid = step["id"]
        log_path = self.workdir / f"step-{sid}-{tool.id}.log"
        if inputs is None:
            inputs = self.inputs_for(tool)
        else:  # AI action: re-check every input against the guard right before running
            inputs = [i for i in inputs if self.guard.allowed(i)]
        self.found[sid] = 0
        self.step_records[sid] = []
        db.ex("UPDATE steps SET status='running', started=?, inputs=? WHERE id=?", (db.now(), len(inputs), sid))
        publish_scan(self.scan_id)
        if not inputs:
            db.ex("UPDATE steps SET status='skipped', finished=?, error=? WHERE id=?",
                  (db.now(), "No in-scope inputs for this tool", sid))
            publish_scan(self.scan_id)
            return
        stepdir = self.workdir / f"step-{sid}"
        stepdir.mkdir(exist_ok=True)
        ctx = Ctx(workdir=stepdir, inputs=inputs, options=options or {}, rate_limit=self.rate_limit,
                  threads=self.threads, headers=self.headers, wildcard_roots=self.wildcards)
        self.running.add(sid)
        self.step_procs[sid] = set()
        status, err = "completed", None
        calibration, uncalibratable = None, False
        try:
            with log_path.open("a", buffering=1) as log:
                try:
                    invocations = tool.build(ctx)
                except ValueError as e:
                    invocations, status, err = [], "failed", str(e)
                    log.write(f"[!] {e}\n")
                calibs = [i.state["calibration"] for i in invocations if i.state.get("calibration")]
                calibration = calibs or None
                uncalibratable = any(c.get("unstable") for c in calibs)
                cmds = " ; ".join(" ".join(i.cmd) for i in invocations[:3]) + (" ; …" if len(invocations) > 3 else "")
                db.ex("UPDATE steps SET command=? WHERE id=?", (cmds[:4000], sid))
                deadline = time.monotonic() + self.step_timeout
                bad_exit = None
                for n, inv in enumerate(invocations, 1):
                    if self.stopped or sid in self.skipping:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        status, err = "completed", "Step time limit reached"
                        break
                    log.write(f"\n$ {' '.join(inv.cmd)}\n")
                    if len(invocations) > 1:
                        self._log(sid, [f"[{n}/{len(invocations)}] {inv.label}"])
                    rc = await self._exec(tool, inv, sid, log, remaining)
                    recs = tool.parse_file(inv)
                    if recs:
                        self._store(sid, recs)
                    if rc not in (0, None) and not (self.stopped or sid in self.skipping):
                        log.write(f"[exit code {rc}]\n")
                        bad_exit = rc
            if status == "completed" and bad_exit is not None:
                err = f"Tool exited with code {bad_exit} — see log"
                if not self.found[sid]:
                    status = "failed"
            if self.stopped:
                status = "cancelled"
            elif sid in self.skipping:
                status, err = "skipped", "Skipped by user"
        finally:
            self.running.discard(sid)
            self.skipping.discard(sid)
            self.step_procs.pop(sid, None)
            found = self.found.get(sid, 0)
            result_state = _result_state(tool.id, status, err, found, uncalibratable)
            db.ex("UPDATE steps SET status=?, finished=?, found=?, error=?, result_state=?, calibration=? WHERE id=?",
                  (status, db.now(), found, err, result_state,
                   json.dumps(calibration) if calibration else None, sid))
            publish_scan(self.scan_id)

    async def _exec(self, tool, inv: Invocation, sid: int, log, timeout: float) -> int | None:
        proc = await asyncio.create_subprocess_exec(
            *inv.cmd, cwd=str(self.workdir),
            stdin=asyncio.subprocess.PIPE if inv.stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True, limit=4 * 1024 * 1024)
        self.procs.add(proc)
        self.step_procs.setdefault(sid, set()).add(proc)
        buf: list[dict] = []
        tail: list[str] = []
        last_flush = time.monotonic()

        def flush(force=False):
            nonlocal buf, tail, last_flush
            if force or len(buf) >= 300 or time.monotonic() - last_flush > 1.0:
                if buf:
                    self._store(sid, buf)
                    buf = []
                if tail:
                    self._log(sid, tail[-40:])
                    tail = []
                last_flush = time.monotonic()

        async def feed_stdin():
            try:
                proc.stdin.write(inv.stdin.encode())
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                proc.stdin.close()

        async def read_out():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode(errors="replace").rstrip("\n")
                log.write(text + "\n")
                tail.append(text[:500])
                buf.extend(tool.parse_line(text, inv))
                flush()

        async def read_err():
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                text = line.decode(errors="replace").rstrip("\n")
                log.write("[stderr] " + text + "\n")
                tail.append(text[:500])

        tasks = [read_out(), read_err()] + ([feed_stdin()] if inv.stdin is not None else [])
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
            rc = await proc.wait()
        except asyncio.TimeoutError:
            log.write("[!] time limit reached, terminating\n")
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            rc = None
        finally:
            try:
                await asyncio.wait_for(proc.wait(), 10)
            except asyncio.TimeoutError:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            self.procs.discard(proc)
            self.step_procs.get(sid, set()).discard(proc)
            flush(force=True)
        return rc

    def _log(self, sid: int, lines: list[str]):
        bus.publish({"type": "log", "scan_id": self.scan_id, "step_id": sid, "lines": lines})

    def _store(self, sid: int, recs: list[dict]):
        ts = db.now()
        rows, params = [], {}
        kept = self.step_records.setdefault(sid, [])
        for r in recs:
            v = r["value"]
            if r["kind"] in ("url", "fuzz"):
                if self.filter_static and is_static(v):
                    continue
                if not self.guard.allowed(v):
                    continue  # don't keep out-of-scope noise
            if r["kind"] == "subdomain":
                h = r["host"]
                if not any(h == root or h.endswith("." + root) for root in self.roots):
                    continue
            if r["kind"] == "finding":  # remember which section produced it
                section = getattr(REGISTRY.get(r["source"]), "phase", "recon")
                r.setdefault("data", {})["section"] = section
                r.setdefault("extra_tags", []).append(f"via-{section}")
            tag_record(r)
            scope_val = (r.get("data") or {}).get("url") or v if r["kind"] == "finding" else v
            status = self.guard.classify(scope_val)
            allowed = status == "in"
            if status != "in":
                # Separate out-of-scope references and uncertain assets from real in-scope findings so the
                # dashboard and the AI never treat them as confirmed results on an in-scope target.
                tag = {"out": "out-of-scope", "conflict": "scope-conflict", "unknown": "unscoped"}[status]
                r["tags"] = sorted(set(r["tags"]) | {tag})
            rows.append((self.scan_id, self.program, r["kind"], v[:4000], r.get("host"), r["source"],
                         r.get("status"), r.get("title"), r.get("tech"), r.get("length"),
                         ",".join(r["tags"]), json.dumps(r.get("data")) if r.get("data") else None, ts, sid))
            if len(kept) < 500:  # what this step saw, even if an earlier step already stored it
                kept.append({k: r.get(k) for k in ("kind", "value", "status", "length", "title", "tech", "tags", "data")})
            # update pools for later steps
            if r["kind"] == "subdomain" and allowed:
                self.hosts.add(r["host"])
            elif r["kind"] == "live" and allowed:
                self.live.append(v)
            elif r["kind"] == "url" and allowed and url_ext(v) in ("js", "mjs"):
                self.js.append(v)
            if r["kind"] in ("url", "fuzz"):
                for p in params_of(v):
                    params.setdefault(p, v)
        added = db.many(INSERT_RESULT, rows)
        if params:
            db.many(INSERT_RESULT, [(self.scan_id, self.program, "param", p, host_of(u), "derived",
                                     None, None, None, None, "", json.dumps({"example": u[:2000]}), ts, sid)
                                    for p, u in params.items()])
        if added:
            self.found[sid] = self.found.get(sid, 0) + added
            db.ex("UPDATE steps SET found=? WHERE id=?", (self.found[sid], sid))
            bus.publish({"type": "found", "scan_id": self.scan_id, "step_id": sid, "found": self.found[sid]})


class Manager:
    def __init__(self):
        self.runs: dict[int, ScanRun] = {}
        self.sem = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

    def recover(self):
        db.ex("UPDATE scans SET status='interrupted', finished=? WHERE status IN ('running','queued','testing','recon')",
              (db.now(),))
        db.ex("UPDATE steps SET status='cancelled' WHERE status IN ('running','pending')")

    def busy(self, scan_id: int) -> bool:
        return scan_id in self.runs

    def start(self, scan_id: int):
        run = ScanRun(scan_id)
        self.runs[scan_id] = run

        async def go():
            try:
                async with self.sem:
                    if not run.stopped:
                        await run.run()
                    else:
                        db.ex("UPDATE scans SET status='stopped', finished=? WHERE id=?", (db.now(), scan_id))
                        db.ex("UPDATE steps SET status='cancelled' WHERE scan_id=? AND status='pending'", (scan_id,))
                        publish_scan(scan_id)
            finally:
                if self.runs.get(scan_id) is run:
                    self.runs.pop(scan_id, None)
            # Phase 2 hand-off happens after the scan slot is released
            if getattr(run, "auto_ai", False):
                from . import agent  # late import: agent depends on this module
                try:
                    await agent.start(scan_id, auto=True,
                                      mode="recon" if run.cfg.get("recon_mode") == "ai" else "analysis")
                except agent.AgentError as e:
                    bus.publish({"type": "agent", "scan_id": scan_id, "note": str(e)})

        asyncio.get_running_loop().create_task(go())

    async def run_actions(self, scan_id: int, steps: list[tuple[dict, dict, list[str]]], status: str = "testing") -> ScanRun:
        """Execute approved AI actions on an idle scan; returns when they have all finished."""
        if scan_id in self.runs:
            raise RuntimeError("Scan is busy")
        run = ScanRun(scan_id)
        self.runs[scan_id] = run
        try:
            async with self.sem:
                await run.run_actions(steps, status)
        finally:
            if self.runs.get(scan_id) is run:
                self.runs.pop(scan_id, None)
        return run

    def stop(self, scan_id: int) -> bool:
        r = self.runs.get(scan_id)
        if r:
            r.stop()
            return True
        return False

    def skip(self, scan_id: int, step_id: int | None = None) -> bool:
        r = self.runs.get(scan_id)
        if r:
            r.skip(step_id)
            return True
        return False


manager = Manager()
