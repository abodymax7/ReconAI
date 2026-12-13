"""Extract endpoints from JavaScript. Input: JS URLs or page URLs (same-host <script src> are collected).
Output: one JSON object per line: {"url": absolute_url, "from": js_url, "raw": matched_string}."""
import argparse
import json
import re
import sys
from urllib.parse import urljoin, urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import Fetcher, read_inputs  # noqa: E402

SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
STR_RE = re.compile(r"[\"'`]((?:https?:)?//[^\"'`\s<>]{3,300}|/[A-Za-z0-9_\-~.%{}$:@!/]*[A-Za-z][A-Za-z0-9_\-~.%{}$:@!/?=&]*)[\"'`]")
REL_API_RE = re.compile(r"[\"'`]((?:api|v[0-9]+|rest|graphql|internal|admin)/[A-Za-z0-9_\-~.%{}$/?=&]{1,200})[\"'`]")
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|otf|mp4|mp3|webp|avif|map)(\?|$)", re.I)
NOISE = re.compile(r"^/(?:[*/]|$)|^//$|\s")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--max-files", type=int, default=50)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    js, seen_js = [], set()
    for u in read_inputs(a.l):
        if re.search(r"\.m?js(\?|$)", urlsplit(u).path + ("?" if urlsplit(u).query else "")):
            js.append(u)
            continue
        st, ct, body = f.get(u)  # a page: collect same-host scripts
        print(f"[page] {st} {u}", file=sys.stderr)
        host = urlsplit(u).hostname
        for src in SCRIPT_RE.findall(body):
            full = urljoin(u, src)
            if urlsplit(full).hostname == host:
                js.append(full)
    seen = set()
    for u in js:
        if u in seen_js or len(seen_js) >= a.max_files:
            continue
        seen_js.add(u)
        st, ct, body = f.get(u)
        print(f"[js] {st} {len(body)}B {u}", file=sys.stderr)
        if st != 200 or not body:
            continue
        base = f"{urlsplit(u).scheme}://{urlsplit(u).netloc}"
        found = [m for m in STR_RE.findall(body)] + [m for m in REL_API_RE.findall(body)]
        for raw in found:
            if NOISE.search(raw) or SKIP_EXT.search(raw) or len(raw) < 2:
                continue
            if raw.startswith("//"):
                full = "https:" + raw
            elif raw.startswith("http"):
                full = raw
            elif raw.startswith("/"):
                full = base + raw
            else:
                full = base + "/" + raw
            full = full.split("#")[0]
            if full in seen:
                continue
            seen.add(full)
            print(json.dumps({"url": full, "from": u, "raw": raw[:300]}), flush=True)


if __name__ == "__main__":
    main()
