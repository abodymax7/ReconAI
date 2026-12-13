"""Read Swagger / OpenAPI documents and list every documented route.
Input: spec URLs, or base URLs (common spec locations are tried). Output: JSON lines
{"url", "method", "params", "summary", "spec"}."""
import argparse
import json
import sys
from urllib.parse import urljoin, urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import Fetcher, read_inputs  # noqa: E402

COMMON = ["/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/swagger/v1/swagger.json",
          "/api-docs", "/api/swagger.json", "/api/openapi.json", "/swagger/doc.json", "/api/v1/swagger.json"]
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def try_spec(f: Fetcher, url: str):
    st, ct, body = f.get(url)
    print(f"[spec] {st} {url}", file=sys.stderr)
    if st != 200 or not body.lstrip().startswith("{"):
        return None
    try:
        j = json.loads(body)
    except ValueError:
        return None
    return j if isinstance(j, dict) and isinstance(j.get("paths"), dict) else None


def bases_of(spec: dict, spec_url: str) -> list[str]:
    root = f"{urlsplit(spec_url).scheme}://{urlsplit(spec_url).netloc}"
    if spec.get("servers"):
        out = []
        for s in spec["servers"][:3]:
            u = (s or {}).get("url") or ""
            out.append(urljoin(spec_url, u) if u else root)
        return out
    host = spec.get("host")
    base = spec.get("basePath") or ""
    scheme = (spec.get("schemes") or [urlsplit(spec_url).scheme])[0]
    return [f"{scheme}://{host}{base}" if host else root + base]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--probe", type=int, default=1)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H, max_bytes=20_000_000)
    for u in read_inputs(a.l):
        spec, spec_url = try_spec(f, u), u
        if spec is None and a.probe:
            root = f"{urlsplit(u).scheme}://{urlsplit(u).netloc}"
            for p in COMMON:
                spec_url = root + p
                spec = try_spec(f, spec_url)
                if spec:
                    break
        if not spec:
            continue
        title = (spec.get("info") or {}).get("title", "")
        for base in bases_of(spec, spec_url):
            for path, ops in spec["paths"].items():
                if not isinstance(ops, dict):
                    continue
                common = ops.get("parameters") or []
                for m, op in ops.items():
                    if m.lower() not in METHODS or not isinstance(op, dict):
                        continue
                    params = [f"{p.get('in', '?')}:{p.get('name')}" for p in (common + (op.get("parameters") or []))
                              if isinstance(p, dict) and p.get("name")]
                    if op.get("requestBody"):
                        params.append("body")
                    print(json.dumps({"url": base.rstrip("/") + path, "method": m.upper(), "params": params[:30],
                                      "summary": (op.get("summary") or op.get("operationId") or "")[:200],
                                      "spec": spec_url, "title": title}), flush=True)


if __name__ == "__main__":
    main()
