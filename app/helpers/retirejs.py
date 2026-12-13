"""Find JavaScript libraries with known vulnerabilities (Retire.js).
Input: JS URLs or page URLs. Same-host scripts are downloaded (rate-limited) and scanned; scripts on other hosts
(e.g. CDNs) are NOT fetched — an empty file named like them is scanned instead, which still catches libraries whose
version is in the file name (jquery-1.8.3.min.js). Output: JSON lines, one per vulnerable component."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import Fetcher, collect_scripts, emit, is_js, read_inputs  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--max-files", type=int, default=60)
    ap.add_argument("--retire", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    jsdir = os.path.join(a.workdir, "js")
    os.makedirs(jsdir, exist_ok=True)
    fetch, names = [], []
    for u in read_inputs(a.l):
        if is_js(u):
            fetch.append(u)
        else:
            same, other = collect_scripts(f, u)
            fetch += same
            names += other
    mapping = {}
    for u in list(dict.fromkeys(fetch))[: a.max_files]:
        st, ct, body = f.get(u)
        print(f"[js] {st} {len(body)}B {u}", file=sys.stderr)
        if st != 200 or not body:
            continue
        base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(urlsplit(u).path) or "script.js")
        name = f"{hashlib.sha1(u.encode()).hexdigest()[:8]}-{base}"
        with open(os.path.join(jsdir, name), "w") as fh:
            fh.write(body)
        mapping[name] = (u, "content")
    for u in list(dict.fromkeys(names))[:200]:  # filename-only detection, no request sent
        base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(urlsplit(u).path))
        if not base.endswith(".js"):
            continue
        sub = os.path.join(jsdir, "byname-" + hashlib.sha1(u.encode()).hexdigest()[:8])
        os.makedirs(sub, exist_ok=True)
        open(os.path.join(sub, base), "w").close()
        mapping[os.path.join(os.path.basename(sub), base)] = (u, "filename")
    if not mapping:
        print("[!] no JavaScript to scan", file=sys.stderr)
        return
    out = os.path.join(a.workdir, "retire.json")
    r = subprocess.run([a.retire, "--path", jsdir, "--outputformat", "json", "--outputpath", out,
                        "--cachedir", os.path.join(a.workdir, ".retire-cache"), "--exitwith", "0"],
                       capture_output=True, text=True, timeout=900)
    if r.returncode not in (0, 13):
        print(f"[!] retire exited {r.returncode}: {r.stderr[-500:]}", file=sys.stderr)
    try:
        data = json.load(open(out))
    except (OSError, ValueError):
        print("[!] retire produced no JSON output", file=sys.stderr)
        return
    for item in data.get("data", []):
        rel = os.path.relpath(item.get("file", ""), jsdir)
        url, how = mapping.get(rel, (rel, "?"))
        for res in item.get("results", []):
            for v in res.get("vulnerabilities") or []:
                ids = v.get("identifiers") or {}
                emit({"url": url, "component": res.get("component"), "version": res.get("version"),
                      "detected_by": how, "severity": v.get("severity", "medium"),
                      "cve": ids.get("CVE") or [], "summary": ids.get("summary") or "",
                      "info": (v.get("info") or [])[:3], "below": v.get("below")})


if __name__ == "__main__":
    main()
