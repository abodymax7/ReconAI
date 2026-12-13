"""Model Router with a mock OpenRouter: routing decisions, cost accounting, cache, fallback, retry and budgets."""
import asyncio
import json

from app import db, router
from tests.conftest import FLASH, PRO


def _scan():
    return db.ex("INSERT INTO scans(program,name,status,config,created) VALUES(?,?,?,?,?)",
                 (None, "r", "completed", json.dumps({"targets": ["127.0.0.1"], "settings": {}}), db.now()))


def _finding(sid, sev, title, tags="", source="nuclei"):
    db.ex("INSERT INTO results(scan_id,kind,value,host,source,title,tags,data,created) VALUES(?,?,?,?,?,?,?,?,?)",
          (sid, "finding", f"{source}:{title}", "127.0.0.1", source, title, tags,
           json.dumps({"url": "http://127.0.0.1/x", "severity": sev}), db.now()))


def _call(sid, **kw):
    kw.setdefault("use_cache", False)
    return asyncio.run(router.call(scan_id=sid, stage="analysis", operation="test", system="S",
                                   messages=[{"role": "user", "content": kw.pop("content", "q")}], **kw))


def test_routine_work_goes_to_flash():
    sid = _scan()
    _finding(sid, "info", "tech-detect")
    assert router.decide(sid, "analysis", "agent_turn", router.signals(sid))[0] == "flash"


def test_unverified_high_lead_stays_on_flash():
    sid = _scan()
    _finding(sid, "high", "Possible secret (regex)", source="secretfinder")
    sig = router.signals(sid)
    assert sig["leads"] and router.decide(sid, "analysis", "agent_turn", sig)[0] == "flash"


def test_validated_high_and_conflicts_go_to_pro_once():
    sid = _scan()
    _finding(sid, "high", "SQL injection in id", tags="via-testing", source="sqlmap")
    tier, reason, sigids = router.decide(sid, "testing", "agent_turn", router.signals(sid))
    assert tier == "pro" and "critical" in reason
    router.record(scan_id=sid, stage="testing", operation="agent_turn", model=PRO, tier="pro", status="ok",
                  cost_actual=0.01, cost_source="actual", signal_sig=sigids)
    assert router.decide(sid, "testing", "agent_turn", router.signals(sid))[0] == "flash"   # same evidence: no Pro again


def test_actual_cost_and_estimate_are_recorded(mock):
    sid = _scan()
    mock["queue"][FLASH].append({"text": "a", "usage": {"prompt_tokens": 10000, "completion_tokens": 2000,
                                                        "prompt_tokens_details": {"cached_tokens": 6000}, "cost": 0.00123}})
    mock["queue"][FLASH].append({"text": "b", "usage": {"prompt_tokens": 10000, "completion_tokens": 2000,
                                                        "prompt_tokens_details": {"cached_tokens": 6000}}})
    _call(sid, content="one")
    _call(sid, content="two")
    a, b = db.q("SELECT * FROM ai_calls WHERE scan_id=? ORDER BY id", (sid,))
    assert a["cost_actual"] == 0.00123 and a["cost_source"] == "actual"
    expected = 4000 * 0.15e-6 + 6000 * 0.003e-6 + 2000 * 0.60e-6
    assert b["cost_actual"] is None and abs(b["cost_estimated"] - expected) < 1e-9


def test_identical_request_is_served_from_cache(mock):
    sid = _scan()
    _call(sid, content="same", use_cache=True)
    n = len(mock["log"])
    res = _call(sid, content="same", use_cache=True)
    assert res.cache_hit and len(mock["log"]) == n and res.cost == 0.0


def test_pro_unavailable_falls_back_to_flash(mock):
    sid = _scan()
    mock["fail"].add(PRO)
    res = _call(sid, tier="pro", reason="needs pro")
    assert res.tier == "flash" and res.fallback.startswith("pro→flash")


def test_transient_flash_error_is_retried_not_escalated(mock):
    sid = _scan()
    mock["queue"][FLASH] += [{"http_status": 429}, {"text": "second try"}]
    res = _call(sid)
    assert res.tier == "flash" and res.text == "second try"
    assert PRO not in [x["model"] for x in mock["log"]]


def test_budget_reached_raises(mock):
    sid = _scan()
    db.set_setting("ai_scan_budget_usd", 0.001)
    try:
        router.record(scan_id=sid, stage="recon", operation="agent_turn", model=FLASH, tier="flash", status="ok",
                      cost_actual=0.002, cost_source="actual")
        n = len(mock["log"])
        try:
            _call(sid)
            raised = False
        except router.BudgetExceeded:
            raised = True
        assert raised and len(mock["log"]) == n          # no request was sent
    finally:
        db.set_setting("ai_scan_budget_usd", 1.0)


def test_pro_call_limit_downgrades(mock):
    sid = _scan()
    db.set_setting("ai_pro_max_calls", 1)
    try:
        router.record(scan_id=sid, stage="analysis", operation="x", model=PRO, tier="pro", status="ok",
                      cost_actual=0.01, cost_source="actual")
        res = _call(sid, tier="pro", reason="wanted pro")
        assert res.tier == "flash" and "Pro call limit" in res.reason
    finally:
        db.set_setting("ai_pro_max_calls", 4)
