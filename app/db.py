"""SQLite storage. Small, single-file, thread-safe enough for a single-user platform."""
import json
import sqlite3
import threading
import time
from typing import Any, Iterable

from .config import DB_PATH

_lock = threading.RLock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
_conn.row_factory = sqlite3.Row
_conn.execute("PRAGMA journal_mode=WAL")
_conn.execute("PRAGMA foreign_keys=ON")
_conn.execute("PRAGMA busy_timeout=5000")

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires REAL);

CREATE TABLE IF NOT EXISTS programs (
  handle TEXT PRIMARY KEY, name TEXT, data TEXT, scopes_synced REAL, synced REAL,
  is_custom INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scopes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program TEXT REFERENCES programs(handle) ON DELETE CASCADE,
  identifier TEXT, asset_type TEXT, in_scope INTEGER, bounty INTEGER,
  max_severity TEXT, instruction TEXT, data TEXT
);
CREATE INDEX IF NOT EXISTS ix_scopes_program ON scopes(program);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program TEXT, name TEXT, status TEXT, config TEXT,
  created REAL, started REAL, finished REAL, error TEXT
);
CREATE TABLE IF NOT EXISTS steps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  tool TEXT, position INTEGER, status TEXT, command TEXT,
  started REAL, finished REAL, found INTEGER DEFAULT 0, inputs INTEGER DEFAULT 0, error TEXT
);
CREATE INDEX IF NOT EXISTS ix_steps_scan ON steps(scan_id);

CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  program TEXT, kind TEXT, value TEXT, host TEXT, source TEXT,
  status INTEGER, title TEXT, tech TEXT, length INTEGER,
  tags TEXT, data TEXT, created REAL,
  UNIQUE(scan_id, kind, value)
);
CREATE INDEX IF NOT EXISTS ix_results_scan_kind ON results(scan_id, kind);
CREATE INDEX IF NOT EXISTS ix_results_program_kind ON results(program, kind);

CREATE TABLE IF NOT EXISTS ai_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  program TEXT, status TEXT, model TEXT, focus TEXT, content TEXT, error TEXT,
  created REAL, finished REAL
);

-- Phase 2: AI-driven testing loop
CREATE TABLE IF NOT EXISTS agent_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  status TEXT, provider TEXT, model TEXT, turn INTEGER DEFAULT 0, max_turns INTEGER DEFAULT 8,
  created REAL, updated REAL, error TEXT
);
CREATE INDEX IF NOT EXISTS ix_agent_runs_scan ON agent_runs(scan_id);
CREATE TABLE IF NOT EXISTS agent_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER REFERENCES agent_runs(id) ON DELETE CASCADE,
  scan_id INTEGER, turn INTEGER, kind TEXT, data TEXT, created REAL
);
CREATE INDEX IF NOT EXISTS ix_agent_events_run ON agent_events(run_id);
CREATE TABLE IF NOT EXISTS agent_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER REFERENCES agent_runs(id) ON DELETE CASCADE,
  scan_id INTEGER, turn INTEGER, tool TEXT, targets TEXT, options TEXT,
  rationale TEXT, expected TEXT, status TEXT, validation TEXT, step_id INTEGER, result TEXT,
  created REAL, decided REAL, finished REAL
);
CREATE INDEX IF NOT EXISTS ix_agent_actions_run ON agent_actions(run_id);

-- CVE Execution Engine: one row per (component/version, CVE) candidate investigated on a target.
CREATE TABLE IF NOT EXISTS cve_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
  program TEXT, cve TEXT, component TEXT, version TEXT, target TEXT, host TEXT,
  cvss REAL, severity TEXT, cvss_source TEXT, vuln_type TEXT,
  status TEXT,            -- candidate|poc_found|validated_for_target|confirmed|not_applicable|inconclusive|blocked_by_policy|manual_approval_required|false_positive
  level INTEGER,          -- highest validation level reached (1 passive, 2 non-invasive, 3 safe proof)
  poc TEXT,               -- json: source/url/author/date/affected/conditions/verified/side_effects
  evidence TEXT,          -- json: what was observed (control vs test, response excerpts)
  conclusion TEXT, manual_reason TEXT,
  created REAL, updated REAL,
  UNIQUE(scan_id, cve, component, version, target)
);
CREATE INDEX IF NOT EXISTS ix_cve_findings_scan ON cve_findings(scan_id);

-- AI cost ledger: one row per model request (or cache hit / budget skip). No FK on scan_id on purpose: deleting a
-- scan must not erase what was spent, so platform-wide totals stay correct.
CREATE TABLE IF NOT EXISTS ai_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER, run_id INTEGER, turn INTEGER,
  stage TEXT,              -- recon | analysis | testing | cve | report | system
  operation TEXT,          -- agent_turn | escalation | report | cve_assess | test_connection | ...
  model TEXT, tier TEXT,   -- tier: flash | pro
  reason TEXT,             -- why this model was chosen
  escalation INTEGER DEFAULT 0,
  fallback TEXT,           -- set when another model had to stand in (e.g. "pro→flash: 503")
  cache_hit INTEGER DEFAULT 0,
  status TEXT,             -- ok | error | skipped_budget | skipped_duplicate
  prompt_tokens INTEGER DEFAULT 0, completion_tokens INTEGER DEFAULT 0,
  cached_tokens INTEGER DEFAULT 0, reasoning_tokens INTEGER DEFAULT 0,
  cost_actual REAL,        -- OpenRouter usage.cost when returned
  cost_estimated REAL,     -- from configured pricing (always computed, for comparison)
  cost_source TEXT,        -- actual | estimate | none
  duration_ms INTEGER, input_hash TEXT, error TEXT, created REAL,
  evidence_fp TEXT,        -- evidence fingerprint at call time (no re-escalation without new evidence)
  signal_sig TEXT          -- signature of the deterministic Pro signals this call addressed
);
CREATE INDEX IF NOT EXISTS ix_ai_calls_scan ON ai_calls(scan_id);
CREATE INDEX IF NOT EXISTS ix_ai_calls_created ON ai_calls(created);

-- identical-input response cache (same model + same prompt → reuse the answer, no new request)
CREATE TABLE IF NOT EXISTS ai_cache (
  input_hash TEXT PRIMARY KEY, model TEXT, text TEXT, reasoning TEXT, usage TEXT, created REAL
);
"""



def _add_column(table: str, col: str, decl: str) -> None:
    cols = {r[1] for r in _conn.execute(f"PRAGMA table_info({table})")}
    if col not in cols:
        _conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


with _lock:
    _conn.executescript(SCHEMA)
    # migrations for databases created before the AI testing phase existed
    _add_column("steps", "phase", "TEXT DEFAULT 'recon'")
    _add_column("steps", "action_id", "INTEGER")
    _add_column("results", "step_id", "INTEGER")
    _add_column("agent_runs", "mode", "TEXT DEFAULT 'analysis'")
    _add_column("agent_actions", "kind", "TEXT DEFAULT 'test'")
    _add_column("agent_actions", "plan", "TEXT")
    # CVE engine: AI applicability opinion (advisory only — never changes a status to confirmed)
    _add_column("cve_findings", "ai_verdict", "TEXT")
    _add_column("cve_findings", "ai_note", "TEXT")
    _add_column("cve_findings", "ai_model", "TEXT")
    # Part 1: result calibration and dedup metadata on recon/testing steps
    _add_column("steps", "result_state", "TEXT")        # positive | negative | inconclusive
    _add_column("steps", "calibration", "TEXT")         # json: soft-404 calibration / notes
    _add_column("steps", "dedup_reason", "TEXT")        # why a repeated tool run was justified


def q(sql: str, params: Iterable[Any] = ()) -> list[dict]:
    with _lock:
        return [dict(r) for r in _conn.execute(sql, tuple(params)).fetchall()]


def one(sql: str, params: Iterable[Any] = ()) -> dict | None:
    rows = q(sql, params)
    return rows[0] if rows else None


def ex(sql: str, params: Iterable[Any] = ()) -> int:
    with _lock:
        cur = _conn.execute(sql, tuple(params))
        return cur.lastrowid


def many(sql: str, rows: list[tuple]) -> int:
    """Insert many rows in one transaction; returns number of rows actually changed."""
    if not rows:
        return 0
    with _lock:
        before = _conn.total_changes
        _conn.execute("BEGIN")
        try:
            _conn.executemany(sql, rows)
            _conn.execute("COMMIT")
        except Exception:
            _conn.execute("ROLLBACK")
            raise
        return _conn.total_changes - before


def get_setting(key: str, default: Any = None) -> Any:
    row = one("SELECT value FROM settings WHERE key=?", (key,))
    if not row:
        return default
    try:
        return json.loads(row["value"])
    except (TypeError, ValueError):
        return row["value"]


def set_setting(key: str, value: Any) -> None:
    ex("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
       (key, json.dumps(value)))


def now() -> float:
    return time.time()
