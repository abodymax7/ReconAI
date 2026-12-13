"""CORS misconfiguration check. For each URL, send a few GET requests with crafted Origin headers and report
origins that are reflected in Access-Control-Allow-Origin (worse when Allow-Credentials is true)."""
import argparse
import sys
import urllib.request
from urllib.parse import urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import CTX, Fetcher, emit, read_inputs  # noqa: E402

PROBE = "reconai-cors-test.example"


def probe(f: Fetcher, url: str, origin: str):
    import time
    wait = f.last + f.delay - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    f.last = time.monotonic()
    req = urllib.request.Request(url, headers={**f.headers, "Origin": origin})
    try:
        with urllib.request.urlopen(req, timeout=f.timeout, context=CTX) as r:
            return r.status, r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers
    except Exception as e:  # noqa: BLE001
        print(f"[!] {url}: {e.__class__.__name__}", file=sys.stderr)
        return 0, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    for u in read_inputs(a.l):
        host = urlsplit(u).hostname or ""
        scheme = urlsplit(u).scheme or "https"
        tests = [("arbitrary origin reflected", f"https://{PROBE}"),
                 ("null origin allowed", "null"),
                 ("suffix match bypass", f"{scheme}://{host}.{PROBE}"),
                 ("prefix match bypass", f"{scheme}://{PROBE.split('.')[0]}{host}"),
                 ("insecure http origin trusted", f"http://{host}")]
        for name, origin in tests:
            st, h = probe(f, u, origin)
            print(f"[cors] {st} {origin} -> {h.get('access-control-allow-origin') if h else None}", file=sys.stderr)
            if not h:
                continue
            acao = (h.get("access-control-allow-origin") or "").strip()
            creds = (h.get("access-control-allow-credentials") or "").strip().lower() == "true"
            if name == "insecure http origin trusted" and not u.startswith("https"):
                continue
            if acao and acao == origin:
                sev = ("high" if creds else "medium") if name != "insecure http origin trusted" else ("medium" if creds else "low")
                emit({"url": u, "check": name, "origin": origin, "acao": acao, "credentials": creds,
                      "status": st, "severity": sev})


if __name__ == "__main__":
    main()
