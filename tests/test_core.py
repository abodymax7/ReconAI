"""Deterministic core: scope, secret classification, soft-404 calibration, evidence store / dedup. No AI involved."""
import json
from pathlib import Path

from app import db, evidence
from app.calibrate import calibrate
from app.scanner import build_scope
from app.scope import ScopeGuard, expand_instruction

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------------------------------------ scope
def test_instruction_expands_to_wildcard():
    assert expand_instruction("example.com", "URL", "All subdomains are in scope for example.com") == ["*.example.com"]
    assert expand_instruction("example.com", "URL", "Main website") == []


def test_scope_guard_states():
    g = ScopeGuard(["*.example.com"], ["partner.example.com"], ["example.com"], strict=True,
                   conflicts=["shop.example.com"])
    assert g.classify("https://api.example.com") == "in"
    assert g.classify("https://partner.example.com") == "out"        # explicit carve-out stays blocked
    assert g.classify("https://shop.example.com") == "conflict"      # uncertain → never tested
    assert g.classify("https://other.org") == "unknown"
    assert not g.allowed("https://shop.example.com")


def test_scope_entry_with_port_matches_host():
    g = ScopeGuard(["https://app.example.com:8443"], [], [], strict=True)
    assert g.classify("https://app.example.com/login") == "in"


def test_build_scope_detects_conflict():
    db.ex("INSERT INTO programs(handle,name,data,synced) VALUES(?,?,?,?)", ("p1", "P1", "{}", db.now()))
    db.many("INSERT INTO scopes(program,identifier,asset_type,in_scope,bounty,max_severity,instruction,data) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [("p1", "example.com", "URL", 1, 0, None, "All subdomains are in scope", None),
             ("p1", "secure.example.com", "DOMAIN", 1, 0, None, None, None),
             ("p1", "secure.example.com", "DOMAIN", 0, 0, None, None, None)])
    sc = build_scope({"targets": ["example.com"], "settings": {"strict_scope": True}}, "p1")
    assert "*.example.com" in sc["in_scope"]
    assert sc["conflicts"] == ["secure.example.com"]
    assert sc["guard"].classify("https://secure.example.com") == "conflict"


# ------------------------------------------------------------------------------------------------ secrets
def _classify():
    g = {"__file__": str(ROOT / "app" / "helpers" / "secretscan.py"), "__name__": "secretscan_test"}
    exec(compile((ROOT / "app" / "helpers" / "secretscan.py").read_text(), "secretscan", "exec"), g)
    return g["classify"]


def test_secret_classification():
    classify = _classify()
    assert classify("x", "D27CDB6E-AE6D-11cf-96B8-444553540000", "")[0] == "likely_false_positive"  # Flash classid
    assert classify("x", "12345678-1234-1234-1234-123456789abc", "")[0] == "likely_false_positive"  # GUID
    assert classify("x", "d41d8cd98f00b204e9800998ecf8427e", "")[0] == "likely_false_positive"      # md5
    assert classify("aws", "AKIAIOSFODNN7EXAMPLE", "")[0] == "high_confidence_secret"
    assert classify("x", "xQ9fL2pVccT7_aZ8mN3kW1", "")[0] == "possible_secret"


# ------------------------------------------------------------------------------------------------ soft-404
def test_soft404_detected(labs):
    assert calibrate(f"http://127.0.0.1:{labs['soft404']}", {}, rate=50, tries=3)["soft404"] is True


def test_hard404_is_clean(labs):
    assert calibrate(f"http://127.0.0.1:{labs['patched']}", {}, rate=50, tries=3)["soft404"] is False


# ------------------------------------------------------------------------------------------------ evidence / dedup
def test_duplicate_runs_are_refused_and_repeats_justified():
    sid = db.ex("INSERT INTO scans(program,name,status,config,created) VALUES(?,?,?,?,?)", (None, "d", "completed", "{}", db.now()))
    rid = db.ex("INSERT INTO agent_runs(scan_id,status,turn,max_turns,created,updated) VALUES(?,?,?,?,?,?)",
                (sid, "done", 1, 6, db.now(), db.now()))
    aid = db.ex("INSERT INTO agent_actions(run_id,scan_id,turn,tool,targets,options,status,kind,created) "
                "VALUES(?,?,?,?,?,?,?,?,?)", (rid, sid, 1, "katana", json.dumps(["https://a.example.com"]),
                                              json.dumps({"depth": 2}), "completed", "recon", db.now()))
    db.ex("INSERT INTO steps(scan_id,tool,position,status,phase,action_id,found) VALUES(?,?,?,?,?,?,?)",
          (sid, "katana", 1, "completed", "ai-recon", aid, 5))
    assert evidence.duplicate_justified(sid, "katana", ["https://a.example.com"], {"depth": 2})[0] is False
    assert evidence.duplicate_justified(sid, "katana", ["https://b.example.com"], {"depth": 2})[0] is True
    assert evidence.duplicate_justified(sid, "katana", ["https://a.example.com"], {"depth": 3})[0] is True
    cov = {c["capability"]: c for c in evidence.coverage(sid)}
    assert cov["crawling"]["ran"] and not cov["archive / historical URL mining"]["ran"]
