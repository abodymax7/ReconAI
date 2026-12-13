"""Soft-404 calibration for content discovery.

Some hosts answer HTTP 200 (with a generic page) for URLs that do not exist, so a content-discovery tool that only
matches on status code reports every guess as a "hit", or — worse — reports zero real hits and the result looks like
a confirmed negative. Before fuzzing a host we request a few random, certainly-nonexistent paths and fingerprint the
response (status, body size, word count, a normalised body hash). From that we decide:

  * hard 404  – random paths 404/misc: the host is clean, status-code matching is reliable.
  * soft 404  – random paths 200 with a stable size/word count: we hand ffuf `-fs`/`-fw` filters so the generic page
                is filtered out, and the tool keeps auto-calibration on as well.
  * unstable  – random paths 200 but the size varies a lot: no reliable filter exists, so a zero result from this
                host must be reported as INCONCLUSIVE, never as a confirmed negative.

Pure stdlib, rate-limited, honours the scan's custom headers. Never writes to the target.
"""
import hashlib
import re
import secrets
import ssl
import time
import urllib.request
from urllib.parse import urlsplit

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE
_WORD = re.compile(rb"\S+")


def _get(url: str, headers: dict, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            return r.status, r.read(2_000_000)
    except urllib.error.HTTPError as e:  # type: ignore[attr-defined]
        try:
            return e.code, e.read(200_000)
        except Exception:  # noqa: BLE001
            return e.code, b""
    except Exception:  # noqa: BLE001
        return 0, b""


def _norm_hash(body: bytes) -> str:
    # strip digits/hex so per-request tokens (csrf, timestamps) don't defeat the comparison
    s = re.sub(rb"[0-9a-f]{6,}", b"", body.lower())
    return hashlib.sha1(s).hexdigest()[:12]


def calibrate(base_url: str, headers: dict | None = None, rate: float = 5, tries: int = 3) -> dict:
    base = base_url.rstrip("/")
    hdrs = {"User-Agent": "Mozilla/5.0 (compatible; ReconAI)"}
    hdrs.update(headers or {})
    delay = 1.0 / max(0.1, rate)
    samples = []
    for _ in range(tries):
        rnd = "reconai-" + secrets.token_hex(6)
        st, body = _get(f"{base}/{rnd}", hdrs, 8)
        samples.append((st, len(body), len(_WORD.findall(body)), _norm_hash(body)))
        time.sleep(delay)
    statuses = {s[0] for s in samples}
    out = {"base": base, "samples": samples, "soft404": False, "unstable": False, "filters": {}}
    # a non-existent path returning a non-2xx code everywhere => reliable hard 404
    if statuses and all(s[0] and not (200 <= s[0] < 300) for s in samples):
        out["note"] = f"hard 404 (random paths → {sorted(statuses)})"
        return out
    if any(200 <= s[0] < 300 for s in samples):
        out["soft404"] = True
        sizes = {s[1] for s in samples}
        words = {s[2] for s in samples}
        hashes = {s[3] for s in samples}
        if len(hashes) == 1 or len(sizes) == 1:
            out["filters"] = {"fs": samples[0][1]} if len(sizes) == 1 else {"fw": samples[0][2]}
            out["note"] = (f"soft 404 (random paths → 200, stable body); filtering "
                           f"{'size ' + str(samples[0][1]) if 'fs' in out['filters'] else 'words ' + str(samples[0][2])}")
        elif len(words) == 1:
            out["filters"] = {"fw": samples[0][2]}
            out["note"] = f"soft 404 (random paths → 200, stable word count {samples[0][2]})"
        else:
            out["unstable"] = True
            out["note"] = (f"soft 404 with a variable body ({sorted(sizes)} bytes) — no reliable filter; a zero result "
                           "is INCONCLUSIVE")
        return out
    out["note"] = f"could not calibrate (random paths → {sorted(statuses) or 'no response'})"
    out["unstable"] = True
    return out


def host_headers(headers: list[str]) -> dict:
    d = {}
    for h in headers or []:
        if ":" in h:
            k, v = h.split(":", 1)
            d[k.strip()] = v.strip()
    return d
