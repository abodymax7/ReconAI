"""Test setup: an isolated data dir, a mock OpenRouter and small local HTTP labs — no network, no API keys.

The environment must be set BEFORE `app` is imported (config + database are resolved at import time)."""
import html
import http.server
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _serve(handler) -> int:
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


# ------------------------------------------------------------------------------------------------ mock OpenRouter
FLASH, PRO = "test/flash-model", "test/pro-model"
MOCK = {"log": [], "queue": {FLASH: [], PRO: []}, "fail": set()}


class MockOpenRouter(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        model = body.get("model")
        MOCK["log"].append({"model": model, "user": body["messages"][-1]["content"][:200]})
        q = MOCK["queue"].get(model) or []
        item = q.pop(0) if q else {"text": json.dumps({"stage": "analysis", "summary": "ok"})}
        status = 503 if model in MOCK["fail"] else item.get("http_status")
        if status:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": {"message": "mock failure"}}).encode())
            return
        usage = item.get("usage") or {"prompt_tokens": 1000, "completion_tokens": 200,
                                      "prompt_tokens_details": {"cached_tokens": 0}, "cost": 0.0003}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(("data: " + json.dumps({"model": model, "choices": [{"delta": {"content": item["text"]}}]}) + "\n\n").encode())
        self.wfile.write(("data: " + json.dumps({"model": model, "choices": [{"delta": {}, "finish_reason": "stop"}],
                                                 "usage": usage}) + "\n\n").encode())
        self.wfile.write(b"data: [DONE]\n\n")

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data": []}')


# ------------------------------------------------------------------------------------------------ labs
class _Lab(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class VulnLab(_Lab):    # ACME CMS 1.0 with the debug page and an unencoded search reflection
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
        if u.path == "/acme/debug":
            return self.send(200, "<html>ACME-DEBUG-INFO build=1.0</html>")
        if u.path == "/acme/search":
            return self.send(200, f"<html>Results for {q}</html>")
        return self.send(200 if u.path == "/" else 404, "<html>ACME CMS 1.0</html>")


class PatchedLab(_Lab):  # same version string, but debug removed and output encoded
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
        if u.path == "/acme/search":
            return self.send(200, f"<html>Results for {html.escape(q)}</html>")
        return self.send(200 if u.path == "/" else 404, "<html>ACME CMS 1.0</html>")


class Soft404Lab(_Lab):  # 200 with the same page for every path
    def do_GET(self):
        return self.send(200, "<html>Welcome to our site</html>")


# ------------------------------------------------------------------------------------------------ environment
_DATA = tempfile.mkdtemp(prefix="reconai-test-")
shutil.copy(ROOT / "data" / "cve-kb.json", Path(_DATA) / "cve-kb.json")
os.environ["RECONAI_DATA"] = _DATA
os.environ["RECONAI_OPENROUTER_URL"] = f"http://127.0.0.1:{_serve(MockOpenRouter)}"
LABS = {"vuln": _serve(VulnLab), "patched": _serve(PatchedLab), "soft404": _serve(Soft404Lab)}

from app import db, router  # noqa: E402  (after the environment is set)

db.set_setting("openrouter_api_key", "test-key-not-real")
db.set_setting("openrouter_model", PRO)
db.set_setting("openrouter_model_fast", FLASH)
router.set_manual_price(FLASH, 0.15, 0.60, 0.003)
router.set_manual_price(PRO, 0.90, 1.50, 0.20)
router.RETRY_DELAYS = (0, 0)


@pytest.fixture
def mock():
    MOCK["log"].clear()
    MOCK["fail"].clear()
    for q in MOCK["queue"].values():
        q.clear()
    return MOCK


@pytest.fixture
def labs():
    return LABS


@pytest.fixture
def make_scan():
    """Create a scan on 127.0.0.1 with one live service whose tech string is given."""
    def _make(port: int, tech: str = "ACME CMS:1.0", extra_cfg: dict | None = None) -> int:
        cfg = {"targets": ["127.0.0.1"], "exclusions": [], "tools": {},
               "settings": {"rate_limit": 50, "threads": 5, "step_timeout": 10, "headers": [],
                            "strict_scope": True, "filter_static": True}, **(extra_cfg or {})}
        sid = db.ex("INSERT INTO scans(program,name,status,config,created) VALUES(?,?,?,?,?)",
                    (None, "test", "completed", json.dumps(cfg), db.now()))
        db.ex("INSERT INTO results(scan_id,kind,value,host,source,status,tech,tags,created) VALUES(?,?,?,?,?,?,?,?,?)",
              (sid, "live", f"http://127.0.0.1:{port}", "127.0.0.1", "httpx", 200, tech, "", db.now()))
        return sid
    return _make
