"""GraphQL endpoint check: confirms GraphQL endpoints and whether introspection is enabled.
Only sends read-only queries (no mutations). Base URLs are probed at common GraphQL paths."""
import argparse
import json
import sys
import time
import urllib.request
from urllib.parse import urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import CTX, Fetcher, emit, read_inputs  # noqa: E402

COMMON = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query", "/gql"]
TYPENAME = '{"query":"query{__typename}"}'
INTROSPECT = json.dumps({"query": "query{__schema{queryType{name} mutationType{name} types{name kind}}}"})


def post(f: Fetcher, url: str, body: str):
    wait = f.last + f.delay - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    f.last = time.monotonic()
    req = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers={**f.headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=f.timeout, context=CTX) as r:
            return r.status, r.read(3_000_000).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200_000).decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        print(f"[!] {url}: {e.__class__.__name__}", file=sys.stderr)
        return 0, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--probe", type=int, default=1)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    for u in read_inputs(a.l):
        root = f"{urlsplit(u).scheme}://{urlsplit(u).netloc}"
        cands = [u] + ([root + p for p in COMMON] if a.probe and urlsplit(u).path in ("", "/") else [])
        for c in dict.fromkeys(cands):
            st, body = post(f, c, TYPENAME)
            print(f"[gql] {st} {c}", file=sys.stderr)
            if '"__typename"' not in body and '"data"' not in body and '"errors"' not in body:
                continue
            st2, body2 = post(f, c, INTROSPECT)
            try:
                j = json.loads(body2)
            except ValueError:
                j = {}
            schema = ((j.get("data") or {}).get("__schema")) if isinstance(j, dict) else None
            if schema:
                types = [t["name"] for t in schema.get("types") or [] if not t["name"].startswith("__")]
                emit({"url": c, "check": "introspection enabled", "severity": "low",
                      "types": len(types), "sample_types": types[:40],
                      "mutations": bool(schema.get("mutationType"))})
            else:
                emit({"url": c, "check": "graphql endpoint (introspection disabled)", "severity": "info",
                      "detail": body2[:300]})
            break


if __name__ == "__main__":
    main()
