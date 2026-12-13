"""CVE Execution Engine against local labs: confirm on the vulnerable lab, reject on the patched one, respect version
ranges, policy and scope, never auto-run destructive classes."""
import asyncio
import json

from app import cve_engine, db


def _rows(sid):
    return {r["cve"]: r for r in db.q("SELECT * FROM cve_findings WHERE scan_id=?", (sid,))}


def test_version_ranges():
    struts = cve_engine.kb_cves("Apache Struts", "")[0]
    assert cve_engine.affected("1.10.2", {"below": "3.5.0"})
    assert not cve_engine.affected("3.7.1", {"below": "3.5.0"})
    assert not cve_engine.affected("2.3.1", struts)      # below the affected range
    assert cve_engine.affected("2.3.20", struts)
    assert not cve_engine.affected("2.5.12", struts)


def test_confirmed_on_vulnerable_lab(labs, make_scan):
    sid = make_scan(labs["vuln"])
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    rows = _rows(sid)
    assert rows["CVE-2024-99999"]["status"] == "confirmed"   # L2 safe check + control request
    assert rows["CVE-2024-99998"]["status"] == "confirmed"   # L3 harmless marker reflected
    assert db.one("SELECT 1 FROM results WHERE scan_id=? AND source='cve-engine'", (sid,))


def test_rejected_on_patched_lab(labs, make_scan):
    sid = make_scan(labs["patched"])
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    rows = _rows(sid)
    assert rows["CVE-2024-99999"]["status"] == "not_applicable"
    assert rows["CVE-2024-99998"]["status"] == "not_applicable"   # escaped output defeats the marker


def test_newer_version_not_applicable(labs, make_scan):
    sid = make_scan(labs["vuln"], tech="ACME CMS:2.5")
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    assert all(r["status"] == "not_applicable" for r in _rows(sid).values())


def test_policy_blocks_active_validation(labs, make_scan):
    sid = make_scan(labs["vuln"], extra_cfg={"policy_rules": {"no_automation": True}})
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    assert any(r["status"] == "blocked_by_policy" for r in _rows(sid).values())


def test_out_of_scope_target_not_tested(labs, make_scan):
    sid = make_scan(labs["vuln"], extra_cfg={"targets": ["example.org"]})
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    assert all(r["status"] == "blocked_by_policy" for k, r in _rows(sid).items() if k.startswith("CVE-2024"))


def test_destructive_class_needs_manual_approval(labs, make_scan):
    sid = make_scan(labs["vuln"], tech="Apache Struts:2.3.20")
    asyncio.run(cve_engine.run(sid, {"level": 3}))
    assert _rows(sid)["CVE-2017-5638"]["status"] == "manual_approval_required"
    ev = json.loads(_rows(sid)["CVE-2017-5638"]["evidence"] or "{}")
    assert "url" not in ev and "test_status" not in ev      # no request was sent to the target
    assert "manual approval" in ev.get("check_reason", "")
