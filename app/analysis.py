"""Cheap, deterministic tagging of results. Runs on every record before it hits the DB,
so the dashboard can filter by tag and the AI gets a pre-ranked view."""
import re
from urllib.parse import parse_qsl, urlsplit

from .tools import url_ext

EXT_TAGS = {
    "js": "js", "mjs": "js", "map": "sourcemap", "json": "json", "xml": "xml",
    "env": "config", "ini": "config", "conf": "config", "config": "config", "yml": "config", "yaml": "config",
    "toml": "config", "properties": "config", "cfg": "config",
    "bak": "backup", "old": "backup", "orig": "backup", "swp": "backup", "save": "backup", "tmp": "backup",
    "zip": "archive", "tar": "archive", "gz": "archive", "tgz": "archive", "rar": "archive", "7z": "archive",
    "sql": "database", "db": "database", "sqlite": "database", "mdb": "database",
    "log": "log", "pdf": "doc", "doc": "doc", "docx": "doc", "xls": "doc", "xlsx": "doc", "csv": "doc",
    "php": "php", "asp": "asp", "aspx": "asp", "jsp": "java", "do": "java", "action": "java", "cgi": "cgi",
    "wsdl": "api", "pem": "secret", "key": "secret", "p12": "secret", "pfx": "secret",
}

PATH_TAGS = [
    (re.compile(r"/(admin|administrator|manage|management|dashboard|console|backoffice|cpanel|wp-admin)(/|$)", re.I), "admin"),
    (re.compile(r"/(api|rest|v[0-9]+|rpc|ajax|service|services)(/|$)", re.I), "api"),
    (re.compile(r"graphql|graphiql|altair|playground", re.I), "graphql"),
    (re.compile(r"swagger|openapi|api-docs|redoc", re.I), "api-docs"),
    (re.compile(r"/(login|signin|sign-in|auth|oauth|sso|saml|register|signup|reset|forgot|password|2fa|mfa|token)(/|$|\?)", re.I), "auth"),
    (re.compile(r"/(upload|uploads|file-upload|import|attachment)(/|$)", re.I), "upload"),
    (re.compile(r"debug|phpinfo|actuator|metrics|/status|healthz?|server-status|trace|heapdump|/env(/|$)", re.I), "debug"),
    (re.compile(r"\.git/|\.svn/|\.hg/|\.DS_Store|\.htaccess|\.env|web\.config|composer\.json|package\.json", re.I), "exposure"),
    (re.compile(r"/(internal|private|staging|stage|dev|test|beta|uat|qa|sandbox)(/|$)", re.I), "internal"),
    (re.compile(r"/(export|download|report|backup)(/|$)", re.I), "data-export"),
    (re.compile(r"/(webhook|callback|proxy|fetch|redirect|out|go|link)(/|$)", re.I), "ssrf-redirect-path"),
]

PARAM_TAGS = {
    "redirect": {"url", "uri", "redirect", "redirect_uri", "redirect_url", "redir", "next", "return", "returnto",
                 "return_to", "returnurl", "return_url", "continue", "dest", "destination", "goto", "target", "to",
                 "forward", "callback", "callback_url", "success_url", "back", "r", "u"},
    "ssrf": {"url", "uri", "host", "domain", "site", "feed", "webhook", "endpoint", "proxy", "server", "src", "source",
             "image", "img", "image_url", "imageurl", "link", "remote", "fetch", "load", "api", "ip", "address"},
    "lfi": {"file", "filename", "path", "page", "template", "tpl", "include", "inc", "doc", "document", "folder",
            "dir", "view", "layout", "lang", "language", "conf", "config", "module", "download", "read", "load"},
    "idor": {"id", "uid", "user", "user_id", "userid", "account", "account_id", "accountid", "order", "order_id",
             "invoice", "invoice_id", "customer", "customer_id", "profile", "profile_id", "doc_id", "number", "no",
             "pid", "item", "item_id", "org", "org_id", "team_id", "project_id", "report_id", "ticket"},
    "xss": {"q", "s", "search", "query", "keyword", "keywords", "term", "message", "msg", "comment", "name", "title",
            "text", "content", "html", "body", "desc", "description", "error", "err", "callback", "jsonp", "ref"},
    "sqli": {"id", "sort", "order", "orderby", "order_by", "sortby", "column", "col", "filter", "where", "category",
             "cat", "table", "field", "group", "limit", "offset", "select"},
    "cmd": {"cmd", "exec", "command", "execute", "run", "ping", "process", "shell", "daemon", "cli"},
    "secret-in-url": {"token", "access_token", "api_key", "apikey", "key", "secret", "password", "pass", "pwd",
                      "session", "sessionid", "sid", "auth", "jwt", "signature", "sig", "code", "client_secret"},
}

SUB_INTERNAL = re.compile(r"(^|[.-])(dev|stage|staging|stg|test|qa|uat|beta|preprod|pre-prod|internal|intranet|corp|"
                          r"admin|vpn|jenkins|gitlab|jira|confluence|grafana|kibana|sonar|nexus|vault|k8s|"
                          r"kube|sandbox|demo|old|legacy|backup)([.-]|\d|$)", re.I)


def params_of(url: str) -> list[str]:
    try:
        return [k.lower() for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    except ValueError:
        return []


def tag_url(url: str) -> list[str]:
    tags = set()
    ext = url_ext(url)
    if ext in EXT_TAGS:
        tags.add(EXT_TAGS[ext])
    try:
        path = urlsplit(url).path
    except ValueError:
        path = url
    for rx, t in PATH_TAGS:
        if rx.search(path):
            tags.add(t)
    ps = params_of(url)
    if ps:
        tags.add("params")
    for p in ps:
        for t, names in PARAM_TAGS.items():
            if p in names:
                tags.add(t)
    return sorted(tags)


def tag_record(r: dict) -> dict:
    kind = r["kind"]
    tags: set[str] = set(r.pop("extra_tags", None) or [])
    if kind == "finding":
        d = r.get("data") or {}
        tags.add("sev-" + (d.get("severity") or "info"))
        tags.update(tag_url(d.get("url") or ""))
        r["tags"] = sorted(tags)
        return r
    if kind in ("url", "fuzz", "live"):
        tags.update(tag_url(r["value"]))
    if kind in ("subdomain", "live") and SUB_INTERNAL.search(r.get("host") or ""):
        tags.add("interesting-host")
    st = r.get("status")
    if st:
        if st in (401, 407):
            tags.add("auth-required")
        elif st == 403:
            tags.add("forbidden")
        elif st >= 500:
            tags.add("server-error")
    title = (r.get("title") or "").lower()
    if "index of" in title:
        tags.add("dir-listing")
    if any(k in title for k in ("login", "sign in", "admin", "dashboard", "jenkins", "grafana", "kibana", "gitlab")):
        tags.add("interesting-title")
    if kind == "live":
        cname = " ".join((r.get("data") or {}).get("cname") or [])
        if re.search(r"(s3|cloudfront|azurewebsites|herokuapp|github\.io|netlify|fastly|shopify|zendesk|"
                     r"surge\.sh|bitbucket\.io|ghost\.io|pantheon|readme\.io|wpengine)", cname, re.I):
            tags.add("cname-3rdparty")
        if st == 404 and "cname-3rdparty" in tags:
            tags.add("takeover-candidate")
    r["tags"] = sorted(tags)
    return r
