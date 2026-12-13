"""WordPress / forum public-surface probe (read-only, ~20 requests per site).

Checks what disclosed reports used to find issues on public WordPress sites without logging in:
REST index & namespaces (plugins, bbPress/BuddyPress, batch), REST users, ?author=N archives and author
sitemaps (emails as display names), version from generator/feed, XML-RPC method list, debug.log,
application files in the media library (zip/sql archives), plugin slugs + versions from page source.
Never logs in, never writes, never submits forms.
"""
import argparse
import json
import re
import sys
import time
import urllib.request
from urllib.parse import urlsplit

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import CTX, Fetcher, emit, read_inputs  # noqa: E402

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
NOTABLE_NS = ("buddypress", "bbp", "jet-", "acf", "wc/store", "contact-form-7", "elementor", "wpforms", "ninja",
              "yoast", "rankmath", "learnpress", "tutor", "wp-statistics", "jetpack", "batch")


def post_xml(f: Fetcher, url: str, body: str) -> tuple[int, str]:
    wait = f.last + f.delay - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    f.last = time.monotonic()
    req = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers={**f.headers, "Content-Type": "text/xml"})
    try:
        with urllib.request.urlopen(req, timeout=f.timeout, context=CTX) as r:
            return r.status, r.read(500_000).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(50_000).decode(errors="replace")
    except Exception:  # noqa: BLE001
        return 0, ""


def jload(body: str):
    try:
        return json.loads(body)
    except ValueError:
        return None


def finding(url, check, severity, evidence, **kw):
    emit({"url": url, "check": check, "severity": severity, "evidence": str(evidence)[:1500], **kw})


def probe(f: Fetcher, base: str, authors: int):
    st, ct, home = f.get(base + "/")
    if not st:
        return
    is_wp = "wp-content" in home or "wp-includes" in home or "wp-json" in home
    st_idx, _, idx = f.get(base + "/wp-json/")
    j = jload(idx) if st_idx == 200 else None
    if not is_wp and not isinstance(j, dict):
        print(f"[wp] {base}: not WordPress", file=sys.stderr)
        return
    emit({"url": base + "/", "check": "wordpress", "severity": "info", "evidence": "WordPress detected"})

    # version
    ver = None
    m = re.search(r'content="WordPress ([\d.]+)', home)
    if m:
        ver = m.group(1)
    if not ver:
        s2, _, feed = f.get(base + "/feed/")
        m = re.search(r"wordpress\.org/\?v=([\d.]+)", feed or "")
        ver = m.group(1) if m else None
        if ver:
            finding(base + "/feed/", "version in feed generator", "info", f"WordPress {ver}", version=ver)
    if ver:
        emit({"url": base + "/", "check": "wordpress version", "severity": "info", "evidence": f"WordPress {ver}",
              "version": ver})

    # plugins from source
    plugins = {}
    for slug, v in re.findall(r"/wp-content/plugins/([\w.-]+)/[^\"'?]*(?:\?ver=([\w.-]+))?", home):
        plugins.setdefault(slug, v or plugins.get(slug, ""))
    if plugins:
        finding(base + "/", "plugins in page source", "info",
                ", ".join(f"{k} {v}".strip() for k, v in list(plugins.items())[:40]), plugins=plugins)
    for js in re.findall(r"""["'](\S+?-admin\.js[^"']*)["']""", home)[:5]:
        finding(base + "/", "plugin admin script on public page", "info", js)

    # REST index
    if isinstance(j, dict):
        ns = j.get("namespaces") or []
        routes = list((j.get("routes") or {}).keys())
        notable = [n for n in ns if any(n.startswith(p) or p in n for p in NOTABLE_NS)]
        finding(base + "/wp-json/", "rest index", "info",
                f"{len(ns)} namespaces, {len(routes)} routes; notable: {', '.join(notable) or '-'}",
                namespaces=ns[:80], notable=notable)
        for r in routes:
            if re.search(r"(settings|export|import|options|config|upload|plugin-settings)", r, re.I) and \
                    not r.startswith("/wp/v2"):
                emit({"url": base + "/wp-json" + re.sub(r"\(\?P<[^>]+>[^)]+\)", "1", r), "check": "plugin rest route",
                      "severity": "info", "evidence": f"route {r} — check whether it requires authentication",
                      "route": r})
        if "batch/v1" in ns:
            finding(base + "/wp-json/batch/v1", "rest batch endpoint", "info",
                    f"batch/v1 enabled (WordPress {ver or '?'})")
        for typ in ("topic", "reply", "forum"):
            if f"/wp/v2/{typ}" in routes:
                finding(base + f"/wp-json/wp/v2/{typ}", "forum post type exposed in REST", "low",
                        f"/wp/v2/{typ} route exists — compare single-item REST reads with front-end visibility")
        if any(n.startswith("buddypress") for n in ns):
            s3, _, act = f.get(base + "/wp-json/buddypress/v1/activity?per_page=5")
            if s3 == 200 and act.strip().startswith("["):
                finding(base + "/wp-json/buddypress/v1/activity", "public activity stream", "info",
                        "BuddyPress activity readable anonymously — check for content from private forums/groups")

    # users
    s4, _, ub = f.get(base + "/wp-json/wp/v2/users?per_page=20")
    users = jload(ub) if s4 == 200 else None
    if isinstance(users, list) and users:
        names = [u.get("name", "") for u in users if isinstance(u, dict)]
        emails = [n for n in names if EMAIL.search(n or "")]
        finding(base + "/wp-json/wp/v2/users", "rest users listing", "medium" if emails else "low",
                f"{len(users)} users on page 1; {len(emails)} display names look like email addresses",
                users=len(users), email_like=len(emails))
    for n in range(1, authors + 1):
        s5, _, ab = f.get(f"{base}/?author={n}")
        t = re.search(r"<title>(.*?)</title>", ab or "", re.S)
        if s5 == 200 and t:
            title = t.group(1).strip()
            sev = "medium" if EMAIL.search(title) else "info"
            finding(f"{base}/?author={n}", "author archive", sev, f"title: {title[:120]}",
                    email_in_title=bool(EMAIL.search(title)))
    for sm in ("/author-sitemap.xml", "/wp-sitemap-users-1.xml"):
        s6, _, sx = f.get(base + sm)
        if s6 == 200 and "<loc>" in sx:
            locs = re.findall(r"<loc>(.*?)</loc>", sx)
            em = sum(1 for x in locs if EMAIL.search(x))
            finding(base + sm, "author sitemap", "low", f"{len(locs)} author URLs; {em} contain email-like slugs",
                    count=len(locs))

    # xmlrpc
    s7, xb = post_xml(f, base + "/xmlrpc.php",
                      "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName></methodCall>")
    if s7 == 200 and "<methodResponse>" in xb:
        methods = re.findall(r"<string>([\w.]+)</string>", xb)
        risky = [m for m in methods if m in ("pingback.ping", "system.multicall")]
        finding(base + "/xmlrpc.php", "xmlrpc enabled", "low" if risky else "info",
                f"{len(methods)} methods; notable: {', '.join(risky) or '-'}")

    # debug.log
    s8, ct8, dl = f.get(base + "/wp-content/debug.log")
    if s8 == 200 and re.search(r"PHP (Warning|Notice|Fatal|Deprecated)", dl or ""):
        paths = sorted(set(re.findall(r"(/[\w./-]+/wp-content/[\w./-]+)", dl)))[:5]
        finding(base + "/wp-content/debug.log", "public debug.log", "medium",
                f"{len(dl)} bytes of PHP errors; paths: {', '.join(paths)}")

    # media library: application files
    s9, _, mb = f.get(base + "/wp-json/wp/v2/media?per_page=100&media_type=application")
    media = jload(mb) if s9 == 200 else None
    if isinstance(media, list) and media:
        files = [m.get("source_url", "") for m in media if isinstance(m, dict)]
        risky = [u for u in files if re.search(r"\.(zip|sql|bak|tar|gz|7z|rar|csv|xlsx?)($|\?)", u, re.I)]
        finding(base + "/wp-json/wp/v2/media?media_type=application", "media library application files",
                "medium" if risky else "info",
                f"{len(files)} application files; archives/data: {', '.join(risky[:15]) or '-'}", files=risky[:50])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--authors", type=int, default=3)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    f = Fetcher(a.rate, a.H)
    for u in read_inputs(a.l):
        s = urlsplit(u if "://" in u else "https://" + u)
        probe(f, f"{s.scheme}://{s.netloc}", max(0, min(a.authors, 10)))


if __name__ == "__main__":
    main()
