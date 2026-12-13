"""Tool registry.

Each tool declares:
  stage     – ordering inside a scan (lower runs first)
  consumes  – which data pool feeds it: "roots" (apex/root domains), "hosts" (hostnames), "live" (live URLs),
              "js" (live pages + JavaScript URLs discovered by earlier tools)
  phase     – "recon" (information gathering) or "testing" (only usable inside the AI's testing plan)
  produces  – result kind it writes: subdomain | live | url | fuzz
  active    – whether it sends traffic to the target (active tools obey the scope guard)
  options   – rendered as a form in the dashboard
  build()   – returns the invocations (commands) to run
  parse_line()/parse_file() – turn output into result records

To add a tool: write a ToolSpec subclass and append it to REGISTRY.
"""
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .config import TOOLS_DIR, WORDLISTS_DIR
from .scope import host_of

URL_RE = re.compile(r"https?://[^\s\"'<>`\\]+", re.I)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
STATIC_EXT = {"png", "jpg", "jpeg", "gif", "svg", "ico", "css", "woff", "woff2", "ttf", "eot", "otf",
              "mp4", "mp3", "webp", "avif", "bmp", "tif", "tiff", "webm", "wav", "ogg", "flv", "swf"}


def binary(name: str) -> str:
    p = TOOLS_DIR / name
    if p.exists():
        return str(p)
    return shutil.which(name) or str(p)


@dataclass
class Invocation:
    cmd: list[str]
    stdin: str | None = None
    out_file: Path | None = None
    label: str = ""
    state: dict = field(default_factory=dict)   # scratch space for stateful line parsers


@dataclass
class Ctx:
    """Everything a tool needs to build its commands."""
    workdir: Path
    inputs: list[str]
    options: dict
    rate_limit: int
    threads: int
    headers: list[str]
    wildcard_roots: set = field(default_factory=set)


def _hdr_flags(flag: str, headers: list[str]) -> list[str]:
    out = []
    for h in headers:
        if ":" in h:
            out += [flag, h]
    return out


def _write(ctx: Ctx, name: str, lines: list[str]) -> Path:
    p = ctx.workdir / name
    p.write_text("\n".join(lines) + "\n")
    return p


def url_ext(u: str) -> str:
    try:
        path = urlsplit(u).path
    except ValueError:
        return ""
    last = path.rsplit("/", 1)[-1]
    return last.rsplit(".", 1)[-1].lower() if "." in last else ""


def is_static(u: str) -> bool:
    return url_ext(u) in STATIC_EXT


def rec(kind: str, value: str, source: str, **kw) -> dict:
    return {"kind": kind, "value": value, "host": kw.pop("host", None) or host_of(value),
            "source": source, **kw}


SEVERITIES = ["info", "low", "medium", "high", "critical"]


def finding(source: str, key: str, url: str, title: str, severity: str, evidence: str = "",
            category: str = "", **data) -> dict:
    """A security finding reported by a testing tool. `key` makes it unique per URL (template id, param, …)."""
    sev = severity.lower() if str(severity).lower() in SEVERITIES else "info"
    return rec("finding", f"{source}:{key} {url}"[:3900], source, host=host_of(url), title=title[:300],
               data={"url": url, "severity": sev, "evidence": str(evidence)[:2000], "category": category, **data},
               extra_tags=[t for t in (category,) if t])


class ToolSpec:
    id = ""
    name = ""
    category = ""
    stage = 0
    consumes = "roots"
    produces = "url"
    active = False
    phase = "recon"          # recon = information gathering (pipeline or AI-requested); testing = AI test plans only
    description = ""
    options: list[dict] = []

    def available(self) -> bool:
        return Path(binary(self.id)).exists()

    def meta(self) -> dict:
        return {"id": self.id, "name": self.name, "category": self.category, "stage": self.stage,
                "consumes": self.consumes, "produces": self.produces, "active": self.active, "phase": self.phase,
                "description": self.description, "options": self.options, "available": self.available()}

    def opt(self, ctx: Ctx, key: str):
        for o in self.options:
            if o["key"] == key:
                v = ctx.options.get(key, o.get("default"))
                if o["type"] == "number":
                    try:
                        v = int(v)
                    except (TypeError, ValueError):
                        v = o.get("default")
                    if "min" in o:
                        v = max(o["min"], v)
                    if "max" in o:
                        v = min(o["max"], v)
                elif o["type"] == "bool":
                    v = bool(v) if not isinstance(v, str) else v.lower() in ("1", "true", "yes", "on")
                return v
        return ctx.options.get(key)

    def check(self, options: dict) -> str | None:
        """Optional tool-specific validation of AI-proposed options (return an error message or None)."""
        return None

    def build(self, ctx: Ctx) -> list[Invocation]:
        raise NotImplementedError

    def parse_line(self, line: str, inv: Invocation) -> list[dict]:
        return []

    def parse_file(self, inv: Invocation) -> list[dict]:
        return []


# ---------------------------------------------------------------- subdomains
class Subfinder(ToolSpec):
    id, name, category, stage = "subfinder", "Subfinder", "Subdomain discovery", 10
    consumes, produces, active = "roots", "subdomain", False
    description = "Passive subdomain enumeration from dozens of public sources."
    options = [
        {"key": "all", "label": "Use all sources (slower, more results)", "type": "bool", "default": False},
        {"key": "recursive", "label": "Recursive-capable sources only", "type": "bool", "default": False},
        {"key": "max_time", "label": "Max enumeration time (minutes)", "type": "number", "default": 10, "min": 1, "max": 120},
    ]

    def build(self, ctx):
        f = _write(ctx, "subfinder.in", ctx.inputs)
        cmd = [binary("subfinder"), "-dL", str(f), "-silent", "-nc", "-t", str(ctx.threads),
               "-max-time", str(self.opt(ctx, "max_time"))]
        if self.opt(ctx, "all"):
            cmd.append("-all")
        if self.opt(ctx, "recursive"):
            cmd.append("-recursive")
        return [Invocation(cmd)]

    def parse_line(self, line, inv):
        h = line.strip().lower()
        return [rec("subdomain", h, self.id, host=h)] if h and " " not in h else []


class Assetfinder(ToolSpec):
    id, name, category, stage = "assetfinder", "Assetfinder", "Subdomain discovery", 11
    consumes, produces, active = "roots", "subdomain", False
    description = "Finds related domains and subdomains from certificate logs and public APIs."
    options = [{"key": "subs_only", "label": "Only subdomains of the target", "type": "bool", "default": True}]

    def build(self, ctx):
        cmd = [binary("assetfinder")]
        if self.opt(ctx, "subs_only"):
            cmd.append("-subs-only")
        return [Invocation(cmd, stdin="\n".join(ctx.inputs) + "\n")]

    def parse_line(self, line, inv):
        h = line.strip().lower().lstrip("*.")
        return [rec("subdomain", h, self.id, host=h)] if h and " " not in h else []


# ---------------------------------------------------------------- archives
SENSITIVE_PARAM = re.compile(r"(?i)(?:[?&;]|^)((?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|"
                             r"client[_-]?secret|password|passwd|pwd|session(?:id)?|sid|jwt|signature|sig|"
                             r"private[_-]?key|key|code|hash|email|e-mail))=([^&#]{6,})")
SENSITIVE_PATH = re.compile(r"(?i)/(confirm[_-]?email|verify|activate|unsubscribe|invite|magic|share|download)/[A-Za-z0-9%_=+-]{16,}")


def archive_rec(u: str, source: str) -> dict:
    """URL record from archives; flags credential-like parameters and token-bearing paths (keys, tokens, emails
    left in archived URLs are a recurring finding — e.g. an API key in an old URL found with gau)."""
    params = [m.group(1).lower() for m in SENSITIVE_PARAM.finditer(u.split("?", 1)[1] if "?" in u else "")]
    path_tok = bool(SENSITIVE_PATH.search(u.split("?", 1)[0]))
    if params or path_tok:
        return rec("url", u, source, extra_tags=["sensitive-param"],
                   data={"sensitive_params": sorted(set(params)), "token_path": path_tok})
    return rec("url", u, source)


class Waybackurls(ToolSpec):
    id, name, category, stage = "waybackurls", "Waybackurls", "Historical URLs", 20
    consumes, produces, active = "roots", "url", False
    description = "Pulls every URL the Wayback Machine has seen for the domains."
    options = [{"key": "subs", "label": "Include subdomains", "type": "bool", "default": True}]

    def build(self, ctx):
        cmd = [binary("waybackurls")]
        if not self.opt(ctx, "subs"):
            cmd.append("-no-subs")
        return [Invocation(cmd, stdin="\n".join(ctx.inputs) + "\n")]

    def parse_line(self, line, inv):
        u = line.strip()
        return [archive_rec(u, self.id)] if u.startswith("http") else []


class Gau(ToolSpec):
    id, name, category, stage = "gau", "GAU", "Historical URLs", 21
    consumes, produces, active = "roots", "url", False
    description = "GetAllUrls: Wayback, Common Crawl, AlienVault OTX and URLScan in one pass."
    options = [
        {"key": "subs", "label": "Include subdomains", "type": "bool", "default": True},
        {"key": "providers", "label": "Providers", "type": "text", "default": "wayback,commoncrawl,otx,urlscan"},
        {"key": "gau_threads", "label": "Workers", "type": "number", "default": 5, "min": 1, "max": 50},
    ]

    def build(self, ctx):
        cmd = [binary("gau"), "--threads", str(self.opt(ctx, "gau_threads")),
               "--blacklist", ",".join(sorted(STATIC_EXT))]
        prov = re.sub(r"[^a-z,]", "", str(self.opt(ctx, "providers") or "").lower())
        if prov:
            cmd += ["--providers", prov]
        if self.opt(ctx, "subs"):
            cmd.append("--subs")
        return [Invocation(cmd, stdin="\n".join(ctx.inputs) + "\n")]

    def parse_line(self, line, inv):
        u = line.strip()
        return [archive_rec(u, self.id)] if u.startswith("http") else []


# ---------------------------------------------------------------- probing
class Httpx(ToolSpec):
    id, name, category, stage = "httpx", "HTTPX", "Live host probing", 30
    consumes, produces, active = "hosts", "live", True
    description = "Probes hosts for live web services: status, title, tech stack, server, IP, CNAME."
    options = [
        {"key": "ports", "label": "Ports (blank = 80,443)", "type": "text", "default": ""},
        {"key": "follow", "label": "Follow redirects", "type": "bool", "default": True},
        {"key": "tech", "label": "Technology detection", "type": "bool", "default": True},
        {"key": "timeout", "label": "Request timeout (s)", "type": "number", "default": 10, "min": 2, "max": 60},
    ]

    def build(self, ctx):
        f = _write(ctx, "httpx.in", ctx.inputs)
        cmd = [binary("httpx"), "-l", str(f), "-silent", "-nc", "-json", "-sc", "-title", "-server",
               "-ip", "-cname", "-cl", "-location", "-cdn", "-t", str(ctx.threads * 5),
               "-rl", str(ctx.rate_limit), "-timeout", str(self.opt(ctx, "timeout"))]
        if self.opt(ctx, "tech"):
            cmd.append("-td")
        if self.opt(ctx, "follow"):
            cmd.append("-fr")
        ports = re.sub(r"[^0-9,]", "", str(self.opt(ctx, "ports") or ""))
        if ports:
            cmd += ["-p", ports]
        cmd += _hdr_flags("-H", ctx.headers)
        return [Invocation(cmd)]

    def parse_line(self, line, inv):
        line = line.strip()
        if not line.startswith("{"):
            return []
        try:
            j = json.loads(line)
        except ValueError:
            return []
        url = j.get("url")
        if not url:
            return []
        tech = j.get("tech") or []
        return [rec("live", url, self.id, host=host_of(url),
                    status=j.get("status_code"), title=(j.get("title") or "")[:300],
                    tech=", ".join(tech), length=j.get("content_length"),
                    data={"webserver": j.get("webserver"), "ip": j.get("host") or j.get("a"),
                          "a": j.get("a"), "cname": j.get("cname"), "cdn": j.get("cdn_name"),
                          "location": j.get("location"), "final_url": j.get("final_url"),
                          "input": j.get("input")})]


# ---------------------------------------------------------------- crawling
class Katana(ToolSpec):
    id, name, category, stage = "katana", "Katana", "Crawling", 40
    consumes, produces, active = "live", "url", True
    description = "Fast crawler with JavaScript endpoint parsing, robots.txt and sitemap support."
    options = [
        {"key": "depth", "label": "Crawl depth", "type": "number", "default": 3, "min": 1, "max": 10},
        {"key": "js", "label": "Parse JavaScript for endpoints", "type": "bool", "default": True},
        {"key": "known", "label": "Crawl robots.txt / sitemap.xml", "type": "bool", "default": True},
        {"key": "duration", "label": "Max crawl time per target (minutes)", "type": "number", "default": 10, "min": 1, "max": 120},
        {"key": "concurrency", "label": "Concurrency", "type": "number", "default": 10, "min": 1, "max": 50},
    ]

    def build(self, ctx):
        f = _write(ctx, "katana.in", ctx.inputs)
        depth = self.opt(ctx, "depth")
        cmd = [binary("katana"), "-list", str(f), "-silent", "-nc", "-d", str(depth),
               "-c", str(self.opt(ctx, "concurrency")), "-p", str(max(1, ctx.threads)),
               "-rl", str(ctx.rate_limit), "-ct", f"{self.opt(ctx, 'duration')}m",
               "-ef", ",".join(sorted(STATIC_EXT))]
        if self.opt(ctx, "js"):
            cmd.append("-jc")
        if self.opt(ctx, "known") and depth >= 3:
            cmd += ["-kf", "all"]
        cmd += _hdr_flags("-H", ctx.headers)
        return [Invocation(cmd)]

    def parse_line(self, line, inv):
        u = ANSI_RE.sub("", line).strip()
        return [rec("url", u, self.id)] if u.startswith("http") else []


class Gospider(ToolSpec):
    id, name, category, stage = "gospider", "GoSpider", "Crawling", 41
    consumes, produces, active = "live", "url", True
    description = "Crawler that also extracts links from JS, sitemap, robots.txt and 3rd-party sources."
    options = [
        {"key": "depth", "label": "Crawl depth", "type": "number", "default": 2, "min": 0, "max": 10},
        {"key": "concurrent", "label": "Concurrent requests per site", "type": "number", "default": 5, "min": 1, "max": 50},
        {"key": "other_source", "label": "Also query 3rd-party sources (Archive, CommonCrawl…)", "type": "bool", "default": False},
        {"key": "subs", "label": "Include subdomains", "type": "bool", "default": False},
    ]

    def build(self, ctx):
        f = _write(ctx, "gospider.in", ctx.inputs)
        cmd = [binary("gospider"), "-S", str(f), "-q", "-d", str(self.opt(ctx, "depth")),
               "-c", str(self.opt(ctx, "concurrent")), "-t", str(max(1, ctx.threads)),
               "-m", "10", "--sitemap", "--robots", "--js",
               "--blacklist", r"\.(" + "|".join(sorted(STATIC_EXT)) + r")(\?|$)"]
        if ctx.rate_limit and ctx.rate_limit < 5:
            cmd += ["-k", "1"]
        if self.opt(ctx, "other_source"):
            cmd.append("-a")
        if self.opt(ctx, "subs"):
            cmd.append("--subs")
        cmd += _hdr_flags("-H", ctx.headers)
        return [Invocation(cmd)]

    def parse_line(self, line, inv):
        found = URL_RE.findall(ANSI_RE.sub("", line))
        if not found:
            return []
        u = found[-1].rstrip(".,;)]")
        return [rec("url", u, self.id)]


# ---------------------------------------------------------------- fuzzing
def list_wordlists() -> list[dict]:
    out = []
    for p in sorted(WORDLISTS_DIR.rglob("*.txt")):
        try:
            with p.open("rb") as fh:
                n = sum(1 for _ in fh)
        except OSError:
            n = 0
        out.append({"path": str(p.relative_to(WORDLISTS_DIR)), "lines": n,
                    "group": p.parent.name if p.parent != WORDLISTS_DIR else "root"})
    return out


class Ffuf(ToolSpec):
    id, name, category, stage = "ffuf", "FFuf", "Content fuzzing", 60
    consumes, produces, active, phase = "live", "fuzz", True, "testing"
    description = "Content discovery: directories, files, API routes and hidden parameters."
    options = [
        {"key": "mode", "label": "Mode", "type": "select", "default": "dirs",
         "choices": [["dirs", "Directories / paths (URL/FUZZ)"], ["files", "Files (URL/FUZZ + extensions)"],
                     ["params", "GET parameter discovery (URL?FUZZ=1)"]]},
        {"key": "wordlist", "label": "Wordlist", "type": "wordlist", "default": "dirs/common.txt"},
        {"key": "extensions", "label": "Extensions (files mode, e.g. .php,.bak)", "type": "text", "default": ".php,.bak,.old,.zip,.json,.txt"},
        {"key": "match_codes", "label": "Match status codes", "type": "text", "default": "200,204,301,302,307,401,403,405,500"},
        {"key": "max_targets", "label": "Max URLs to fuzz", "type": "number", "default": 20, "min": 1, "max": 500},
        {"key": "max_time", "label": "Max time per URL (minutes)", "type": "number", "default": 10, "min": 1, "max": 120},
        {"key": "recursion", "label": "Recursion (dirs mode, depth 1)", "type": "bool", "default": False},
    ]

    def build(self, ctx):
        mode = self.opt(ctx, "mode")
        wl_rel = str(self.opt(ctx, "wordlist") or "dirs/common.txt")
        wl = (WORDLISTS_DIR / wl_rel).resolve()
        if not str(wl).startswith(str(WORDLISTS_DIR.resolve())) or not wl.exists():
            raise ValueError(f"Wordlist not found: {wl_rel}")
        codes = re.sub(r"[^0-9,]", "", str(self.opt(ctx, "match_codes") or "")) or "200,204,301,302,307,401,403,405"
        invs = []
        targets = ctx.inputs[: self.opt(ctx, "max_targets")]
        for i, base in enumerate(targets):
            base = base.rstrip("/")
            out = ctx.workdir / f"ffuf-{i}.json"
            # Soft-404 calibration: probe random non-existent paths first so a host that answers 200 for everything
            # is filtered out (not reported as hits), and a zero result on an uncalibratable host is reported
            # INCONCLUSIVE rather than a confirmed negative.
            calib = {}
            if mode != "params":
                from .calibrate import calibrate, host_headers
                try:
                    calib = calibrate(base, host_headers(ctx.headers), rate=ctx.rate_limit, tries=2)
                except Exception as e:  # noqa: BLE001
                    calib = {"note": f"calibration error: {e.__class__.__name__}", "unstable": True}
            if mode == "params":
                sep = "&" if "?" in base else "?"
                url = f"{base}{sep}FUZZ=reconai1"
            else:
                url = f"{base}/FUZZ"
            cmd = [binary("ffuf"), "-u", url, "-w", str(wl), "-t", str(max(1, ctx.threads * 4)),
                   "-rate", str(ctx.rate_limit), "-ac", "-s", "-noninteractive",
                   "-maxtime", str(self.opt(ctx, "max_time") * 60), "-of", "json", "-o", str(out)]
            if mode == "params":
                cmd += ["-mc", "all", "-fc", "404,429"]
            else:
                cmd += ["-mc", codes]
                if calib.get("filters", {}).get("fs") is not None:
                    cmd += ["-fs", str(calib["filters"]["fs"])]
                if calib.get("filters", {}).get("fw") is not None:
                    cmd += ["-fw", str(calib["filters"]["fw"])]
            if mode == "files":
                ext = re.sub(r"[^a-zA-Z0-9.,_-]", "", str(self.opt(ctx, "extensions") or ""))
                if ext:
                    cmd += ["-e", ext]
            if mode == "dirs" and self.opt(ctx, "recursion"):
                cmd += ["-recursion", "-recursion-depth", "1"]
            cmd += _hdr_flags("-H", ctx.headers)
            invs.append(Invocation(cmd, out_file=out, label=base, state={"calibration": calib}))
        return invs

    def parse_file(self, inv):
        if not inv.out_file or not inv.out_file.exists():
            return []
        try:
            j = json.loads(inv.out_file.read_text() or "{}")
        except ValueError:
            return []
        out = []
        for r in j.get("results") or []:
            url = r.get("url")
            if not url:
                continue
            word = (r.get("input") or {}).get("FUZZ", "")
            out.append(rec("fuzz", url, self.id, status=r.get("status"), length=r.get("length"),
                           data={"word": word, "words": r.get("words"), "lines": r.get("lines"),
                                 "redirect": r.get("redirectlocation"), "base": inv.label,
                                 "content_type": r.get("content-type"),
                                 "duration_ms": int((r.get("duration") or 0) / 1e6)}))
        return out


# ---------------------------------------------------------------- built-in Python helpers
HELPERS = Path(__file__).resolve().parent / "helpers"


class PyHelper(ToolSpec):
    """A tool implemented as a stdlib Python script in app/helpers (rate-limited, honours custom headers)."""
    script = ""

    def available(self):
        return (HELPERS / self.script).exists()

    def base_cmd(self, ctx: Ctx, infile: Path) -> list[str]:
        return [sys.executable, "-I", str(HELPERS / self.script), "-l", str(infile),
                "--rate", str(ctx.rate_limit)] + _hdr_flags("-H", ctx.headers)

    def parse_line(self, line, inv):
        line = line.strip()
        if not line.startswith("{"):
            return []
        try:
            j = json.loads(line)
        except ValueError:
            return []
        return self.to_records(j) if j.get("url") else []

    def to_records(self, j: dict) -> list[dict]:
        return []


class JsEndpoints(PyHelper):
    id, name, category, stage = "jsendpoints", "JS endpoints", "JavaScript analysis", 51
    consumes, produces, active, phase = "js", "url", True, "recon"
    script = "jsendpoints.py"
    description = ("Downloads JavaScript files (or the same-host scripts of a page) and extracts API routes, "
                   "paths and absolute URLs referenced in the code.")
    options = [{"key": "max_files", "label": "Max JS files to download", "type": "number", "default": 50, "min": 1, "max": 500}]

    def build(self, ctx):
        f = _write(ctx, "jsendpoints.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--max-files", str(self.opt(ctx, "max_files"))])]

    def to_records(self, j):
        return [rec("url", j["url"], self.id, data={"from_js": j.get("from"), "raw": j.get("raw")})]


class ApiDocs(PyHelper):
    id, name, category, stage = "apidocs", "API docs reader", "API & GraphQL", 46
    consumes, produces, active, phase = "live", "url", True, "recon"
    script = "apidocs.py"
    description = ("Reads Swagger/OpenAPI documents and lists every documented route with its method and "
                   "parameters. Give it spec URLs, or base URLs to try common spec locations.")
    options = [{"key": "probe", "label": "Try common spec paths on base URLs", "type": "bool", "default": True}]

    def build(self, ctx):
        f = _write(ctx, "apidocs.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--probe", "1" if self.opt(ctx, "probe") else "0"])]

    def to_records(self, j):
        return [rec("url", j["url"], self.id, title=f"{j.get('method', '')} {j.get('summary', '')}".strip()[:300],
                    data={"method": j.get("method"), "params": j.get("params"), "spec": j.get("spec"),
                          "api": j.get("title")})]


REGISTRY: dict[str, ToolSpec] = {t.id: t for t in
                                 [Subfinder(), Assetfinder(), Waybackurls(), Gau(), Httpx(), Katana(), Gospider(),
                                  Ffuf(), JsEndpoints(), ApiDocs()]}


def _load_extra_tools():
    """Phase 2 testing tools (app/testing_tools.py) plus any drop-in modules in app/tool_plugins/*.py that
    define TOOLS = [ToolSpec(), ...]. A plugin that fails to import is skipped, never fatal."""
    import importlib
    import logging
    from . import testing_tools
    mods = [testing_tools]
    plug = Path(__file__).resolve().parent / "tool_plugins"
    for f in sorted(plug.glob("*.py")) if plug.is_dir() else []:
        if f.name.startswith("_"):
            continue
        try:
            mods.append(importlib.import_module(f".tool_plugins.{f.stem}", __package__))
        except Exception as e:  # noqa: BLE001
            logging.getLogger("reconai").warning("tool plugin %s failed to load: %s", f.name, e)
    for m in mods:
        for t in getattr(m, "TOOLS", []):
            REGISTRY.setdefault(t.id, t)


_load_extra_tools()
