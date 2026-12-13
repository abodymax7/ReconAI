"""Shared helpers for ReconAI's built-in Python tools (run as subprocesses, stdlib only)."""
import ssl
import sys
import time
import urllib.request
import urllib.error

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # recon targets often have broken certs; we only read responses


class Fetcher:
    def __init__(self, rate: float, headers: list[str], timeout: float = 15, max_bytes: int = 5_000_000):
        self.delay = 1.0 / max(0.1, rate)
        self.last = 0.0
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.headers = {"User-Agent": "Mozilla/5.0 (compatible; ReconAI)"}
        for h in headers:
            if ":" in h:
                k, v = h.split(":", 1)
                self.headers[k.strip()] = v.strip()

    def get(self, url: str) -> tuple[int, str, str]:
        """Returns (status, content_type, body). Never raises."""
        wait = self.last + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        req = urllib.request.Request(url, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=CTX) as r:
                body = r.read(self.max_bytes).decode(errors="replace")
                return r.status, r.headers.get("content-type", ""), body
        except urllib.error.HTTPError as e:
            try:
                body = e.read(200_000).decode(errors="replace")
            except Exception:  # noqa: BLE001
                body = ""
            return e.code, e.headers.get("content-type", "") if e.headers else "", body
        except Exception as e:  # noqa: BLE001
            print(f"[!] {url}: {e.__class__.__name__}: {e}", file=sys.stderr)
            return 0, "", ""


def read_inputs(path: str) -> list[str]:
    with open(path) as fh:
        return [l.strip() for l in fh if l.strip()]


import re as _re
from urllib.parse import urljoin as _urljoin, urlsplit as _urlsplit

SCRIPT_RE = _re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", _re.I)


def is_js(url: str) -> bool:
    return bool(_re.search(r"\.m?js$", _urlsplit(url).path))


def collect_scripts(f: "Fetcher", url: str) -> tuple[list[str], list[str]]:
    """Fetch a page and return (same_host_script_urls, other_host_script_urls)."""
    st, ct, body = f.get(url)
    print(f"[page] {st} {url}", file=sys.stderr)
    host = _urlsplit(url).hostname
    same, other = [], []
    for src in SCRIPT_RE.findall(body):
        full = _urljoin(url, src)
        (same if _urlsplit(full).hostname == host else other).append(full)
    return list(dict.fromkeys(same)), list(dict.fromkeys(other))


def emit(obj: dict) -> None:
    import json as _json
    print(_json.dumps(obj), flush=True)
