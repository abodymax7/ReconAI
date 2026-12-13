"""External link audit (read-only).

Fetches the given pages and classifies links that leave the site:
  - cloud storage (S3, GCS, Azure Blob, DO Spaces): checks whether the bucket/container root is publicly listable
  - code hosts / package registries (GitHub, GitLab, npm): checks whether the linked account/package still exists
    (a 404 on an official link = takeover candidate: the name can be re-registered)
  - shared documents (Google Docs/Sheets/Drive, OneDrive, SharePoint, Dropbox, Box): listed for manual review
  - social profiles: listed for manual review (their status pages are unreliable to check automatically)
One GET per distinct external target, at the scan rate. Never writes or registers anything.
"""
import argparse
import re
import sys
from urllib.parse import urljoin, urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import Fetcher, emit, read_inputs  # noqa: E402

HREF = re.compile(r"""(?:href|src|data-src|content)=["']([^"'#\s]+)["']""", re.I)
STORAGE = [
    (re.compile(r"^([\w.-]+)\.s3[.-](?:[\w-]+\.)?amazonaws\.com$"), "s3"),
    (re.compile(r"^s3[.-](?:[\w-]+\.)?amazonaws\.com$"), "s3-path"),
    (re.compile(r"^storage\.googleapis\.com$"), "gcs-path"),
    (re.compile(r"^([\w.-]+)\.storage\.googleapis\.com$"), "gcs"),
    (re.compile(r"^([\w-]+)\.blob\.core\.windows\.net$"), "azure"),
    (re.compile(r"^([\w-]+)\.[\w-]+\.digitaloceanspaces\.com$"), "spaces"),
]
DOCS = ("docs.google.com", "drive.google.com", "sharepoint.com", "onedrive.live.com", "1drv.ms", "dropbox.com",
        "box.com", "notion.site", "airtable.com")
SOCIAL = ("facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com", "youtube.com", "tiktok.com",
          "t.me", "discord.gg", "medium.com", "pinterest.com")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--max-pages", type=int, default=20)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H, max_bytes=2_000_000)
    seen, checked = set(), set()
    for page in read_inputs(a.l)[: a.max_pages]:
        st, ct, body = f.get(page)
        print(f"[page] {st} {page}", file=sys.stderr)
        own = (urlsplit(page).hostname or "").split(".")[-2:]
        for raw in HREF.findall(body or ""):
            u = urljoin(page, raw)
            s = urlsplit(u)
            host = (s.hostname or "").lower()
            if not host or s.scheme not in ("http", "https") or host.split(".")[-2:] == own or u in seen:
                continue
            seen.add(u)
            for rx, kind in STORAGE:
                m = rx.match(host)
                if not m:
                    continue
                bucket = m.group(1) if m.groups() else (s.path.strip("/").split("/") or [""])[0]
                root = (f"{s.scheme}://{host}/" if m.groups() else f"{s.scheme}://{host}/{bucket}/")
                if kind == "azure":
                    cont = (s.path.strip("/").split("/") or [""])[0]
                    root = f"https://{host}/{cont}?restype=container&comp=list"
                if root in checked or not bucket:
                    break
                checked.add(root)
                st2, _, lb = f.get(root)
                listable = "<ListBucketResult" in lb or "<EnumerationResults" in lb
                keys = len(re.findall(r"<Key>|<Name>", lb))
                emit({"url": root, "check": "listable storage bucket" if listable else "storage bucket referenced",
                      "severity": "medium" if listable else "info", "page": page, "kind": kind,
                      "evidence": f"{kind} {bucket}: HTTP {st2}" + (f", listing with ~{keys} entries" if listable else "")})
                break
            else:
                if host in ("github.com", "gitlab.com", "www.npmjs.com", "npmjs.com"):
                    parts = [p for p in s.path.split("/") if p]
                    if not parts:
                        continue
                    if host.endswith("npmjs.com"):
                        if parts[0] != "package" or len(parts) < 2:
                            continue
                        target = f"https://www.npmjs.com/package/{'/'.join(parts[1:3])}"
                    else:
                        if parts[0] in ("features", "about", "pricing", "login", "orgs", "sponsors", "topics"):
                            continue
                        target = f"https://{host}/{parts[0]}"
                    if target in checked:
                        continue
                    checked.add(target)
                    st3, _, _ = f.get(target)
                    emit({"url": target, "check": "dead code-host link" if st3 == 404 else "code-host link",
                          "severity": "medium" if st3 == 404 else "info", "page": page,
                          "evidence": f"linked from {page}; {target} → HTTP {st3}"
                                      + (" (name may be claimable — verify, do not register)" if st3 == 404 else "")})
                elif any(host == d or host.endswith("." + d) for d in DOCS):
                    emit({"url": u, "check": "shared document link", "severity": "info", "page": page,
                          "evidence": f"public document link on {page} — review access (view/edit) manually"})
                elif any(host == d or host.endswith("." + d) for d in SOCIAL):
                    emit({"url": u, "check": "social profile link", "severity": "info", "page": page,
                          "evidence": f"social link on {page} — verify the account still exists (broken = hijackable)"})


if __name__ == "__main__":
    main()
