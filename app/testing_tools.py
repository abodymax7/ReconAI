"""Extended toolset.

Testing section (phase = "testing") — exactly five tools, only usable inside the AI's testing plan:
    sqlmap · dalfox · crlfuzz · nuclei  (here)  and  ffuf  (app/tools.py)
Everything else is Recon (phase = "recon"): it can run in the recon pipeline or be requested by the AI during
Analysis when it needs more information.

Every tool here is a ToolSpec (see app/tools.py): the dashboard renders its options, the AI sees its description
and option schema in its catalog, and app/agent.validate() enforces that schema before anything runs. Rate
limits, custom headers and the scope guard come from the scan, never from the AI.

To add a tool: subclass ToolSpec (or PyHelper for a Python script in app/helpers/), set phase = "testing",
write build() + a parser, and add it to TOOLS below — or drop a module defining TOOLS = [...] into
app/tool_plugins/ and it is picked up automatically on restart.
"""
import json
import re
from pathlib import Path

from .config import DATA_DIR, SRC_DIR, WORDLISTS_DIR
from .scope import host_of
from .tools import ANSI_RE, URL_RE, Ctx, Invocation, PyHelper, ToolSpec, _hdr_flags, _write, binary, finding, rec

SECRETFINDER_SRC = SRC_DIR / "SecretFinder" / "SecretFinder.py"
NUCLEI_TEMPLATES = DATA_DIR / "nuclei-templates"
SEV_WORDS = {"info", "low", "medium", "high", "critical", "unknown"}


def _words(v, allowed=r"[^a-z0-9,_-]") -> str:
    return ",".join(x for x in re.sub(allowed, "", str(v or "").lower()).split(",") if x)


def _limit(ctx: Ctx, tool: ToolSpec) -> list[str]:
    n = tool.opt(ctx, "max_targets")
    return ctx.inputs[:n] if n else ctx.inputs


def _workers_delay(ctx: Ctx, cap: int = 10) -> tuple[int, int]:
    """Workers and per-worker delay (ms) so total request rate stays at or below the scan rate limit."""
    w = max(1, min(ctx.threads, cap, ctx.rate_limit))
    return w, int(1000 * w / max(1, ctx.rate_limit))


# ---------------------------------------------------------------- Nuclei: two profiles, one installation
class NucleiBase(ToolSpec):
    """Shared Nuclei runner. Subclasses define PROFILES: option key -> (template dir, needs_narrowing).
    Only directories of the tool's own profiles can be selected, so the analysis profile can never run
    vulnerability templates and vice versa, and the full collection is never run indiscriminately."""
    PROFILES: dict[str, tuple[str, bool]] = {}
    DEFAULT_SEVERITY = "low,medium,high,critical"
    EXCLUDE = ["dos", "fuzz", "bruteforce"]

    def available(self):
        return Path(binary("nuclei")).exists() and NUCLEI_TEMPLATES.exists()

    def _selection(self, opts_get) -> tuple[list[str], list[str], str, list[str]]:
        """Returns (template paths, tags, severity, errors) for the given option getter."""
        errors, paths = [], []
        tags = _words(opts_get("tags"))
        custom = [t.strip() for t in str(opts_get("templates") or "").split(",") if t.strip()]
        allowed_dirs = [d for d, _ in self.PROFILES.values()]
        for t in custom:
            if t.startswith("/") or ".." in t or not re.fullmatch(r"[A-Za-z0-9_./-]+", t):
                errors.append(f"invalid template path: {t}")
            elif not any(t == d or t.startswith(d.rstrip("/") + "/") for d in allowed_dirs):
                errors.append(f"template path {t} is outside this profile (allowed: {', '.join(allowed_dirs)})")
            elif not (NUCLEI_TEMPLATES / t).exists():
                errors.append(f"unknown template path: {t}")
            else:
                paths.append(t)
        selected = [k for k in self.PROFILES if opts_get(k)]
        if not custom:
            if not selected:
                errors.append("select at least one template profile")
            for k in selected:
                d, narrow = self.PROFILES[k]
                if narrow and not tags:
                    errors.append(f"profile '{k}' ({d}) is large — give tags matching the detected technology "
                                  f"(e.g. tags=wordpress,cve) or specific template paths")
                paths.append(d)
        sev = ",".join(x for x in _words(opts_get("severity")).split(",") if x in SEV_WORDS) or self.DEFAULT_SEVERITY
        return paths, tags.split(",") if tags else [], sev, errors

    def check(self, options: dict) -> str | None:
        """Called by the AI validator before a proposal is accepted."""
        defaults = {o["key"]: o.get("default") for o in self.options}
        errs = self._selection(lambda k: options.get(k, defaults.get(k)))[3]
        return "; ".join(errs) or None

    def build(self, ctx):
        paths, tags, sev, errs = self._selection(lambda k: self.opt(ctx, k))
        if errs:
            raise ValueError("; ".join(errs))
        # site roots without the trailing slash, so templates' {{BaseURL}}/path don't become "//path"
        targets = [u[:-1] if u.endswith("/") and u.count("/") == 3 else u for u in _limit(ctx, self)]
        f = _write(ctx, "nuclei.in", targets)
        cmd = [binary("nuclei"), "-l", str(f), "-jsonl", "-silent", "-nc", "-duc", "-ud", str(NUCLEI_TEMPLATES.resolve()),
               "-rl", str(ctx.rate_limit), "-c", str(min(25, ctx.threads * 2)), "-bs", str(min(25, ctx.threads)),
               "-timeout", "10", "-retries", "1", "-mhe", "20", "-omit-raw",
               "-t", ",".join(str(NUCLEI_TEMPLATES.resolve() / p) for p in paths), "-severity", sev]
        if tags:
            cmd += ["-tags", ",".join(tags)]
        etags = list(self.EXCLUDE) + ([] if self.opt(ctx, "intrusive") else ["intrusive"])
        cmd += ["-etags", ",".join(etags)]
        if self.opt(ctx, "dast"):
            cmd.append("-dast")
        if not self.opt(ctx, "oob"):
            cmd.append("-ni")
        return [Invocation(cmd + _hdr_flags("-H", ctx.headers))]

    def parse_line(self, line, inv):
        line = line.strip()
        if not line.startswith("{"):
            return []
        try:
            j = json.loads(line)
        except ValueError:
            return []
        info = j.get("info") or {}
        url = j.get("matched-at") or j.get("url") or j.get("host") or ""
        if not url:
            return []
        tid = j.get("template-id", "?") + (f":{j['matcher-name']}" if j.get("matcher-name") else "")
        ev = ", ".join(map(str, (j.get("extracted-results") or [])[:5])) or j.get("matcher-name") or ""
        tpath = str(j.get("template-path") or j.get("template") or "")
        return [finding(self.id, tid, url, info.get("name") or tid, info.get("severity", "info"), ev,
                        category="nuclei", template=j.get("template-id"), tags=info.get("tags"),
                        profile=self.profile_name, template_dir=tpath.split("nuclei-templates/")[-1].rsplit("/", 1)[0],
                        description=(info.get("description") or "")[:600],
                        reference=(info.get("reference") or [])[:3] if isinstance(info.get("reference"), list) else None,
                        fuzzing_parameter=j.get("fuzzing_parameter"))]


class NucleiAnalysis(NucleiBase):
    id, name, category, stage = "nuclei-analysis", "Nuclei · analysis profile", "Fingerprinting", 36
    consumes, produces, active, phase = "live", "finding", True, "recon"
    profile_name = "analysis"
    PROFILES = {
        "tech": ("http/technologies", False), "panels": ("http/exposed-panels", False),
        "exposures": ("http/exposures", False), "misconfig": ("http/misconfiguration", False),
        "takeovers": ("http/takeovers", False), "ssl": ("ssl", False), "dns": ("dns", False),
    }
    DEFAULT_SEVERITY = "info,low,medium,high,critical"
    EXCLUDE = ["dos", "fuzz", "bruteforce", "default-login", "sqli", "xss", "rce", "lfi", "ssrf"]
    description = ("INFORMATION GATHERING with Nuclei (Analysis stage, recon request). Template profiles: tech "
                   "(technology/version detection), panels (exposed login/admin panels), exposures (config, backup, "
                   "log, token and API-doc files), misconfig (debug pages, directory listing, open services), "
                   "takeovers (dangling DNS/services), ssl (certificate details, SANs → new hostnames), dns. Never "
                   "runs CVE/vulnerability/default-login/fuzzing templates — those belong to the testing profile.")
    options = [
        {"key": "tech", "label": "Technology detection (http/technologies)", "type": "bool", "default": True},
        {"key": "panels", "label": "Exposed panels (http/exposed-panels)", "type": "bool", "default": True},
        {"key": "exposures", "label": "Exposed files/configs/tokens (http/exposures)", "type": "bool", "default": True},
        {"key": "misconfig", "label": "Misconfigurations (http/misconfiguration)", "type": "bool", "default": False},
        {"key": "takeovers", "label": "Takeover detection (http/takeovers)", "type": "bool", "default": True},
        {"key": "ssl", "label": "TLS/certificate info (ssl)", "type": "bool", "default": False},
        {"key": "dns", "label": "DNS checks (dns)", "type": "bool", "default": False},
        {"key": "tags", "label": "Narrow by tags (optional, e.g. wordpress,jira,aws)", "type": "text", "default": ""},
        {"key": "templates", "label": "Specific template paths inside the profile dirs (optional)", "type": "text", "default": ""},
        {"key": "severity", "label": "Severities", "type": "text", "default": "info,low,medium,high,critical"},
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 50, "min": 1, "max": 1000},
    ]


class Nuclei(NucleiBase):
    id, name, category, stage = "nuclei", "Nuclei · testing profile", "Vulnerability scanning", 61
    consumes, produces, active, phase = "live", "finding", True, "testing"
    profile_name = "testing"
    PROFILES = {
        "cves": ("http/cves", True), "vulnerabilities": ("http/vulnerabilities", True),
        "default_logins": ("http/default-logins", False), "dast_templates": ("dast", False),
    }
    description = ("VULNERABILITY TESTING with Nuclei (Testing stage, test plan only). Template profiles: cves and "
                   "vulnerabilities (must be narrowed with tags for the technology the analysis identified, e.g. "
                   "tags=jira or tags=wordpress,cve, or with specific template paths), default_logins (vendor "
                   "default credentials for detected products), dast_templates + dast=true (fuzz the parameters of "
                   "URLs that have them: xss, sqli, ssrf, redirect, lfi, ssti). Use the analysis profile "
                   "(nuclei-analysis) for detection and fingerprinting instead.")
    options = [
        {"key": "cves", "label": "CVE templates (http/cves) — needs tags", "type": "bool", "default": False},
        {"key": "vulnerabilities", "label": "Vulnerability templates (http/vulnerabilities) — needs tags", "type": "bool", "default": False},
        {"key": "default_logins", "label": "Default logins (http/default-logins)", "type": "bool", "default": False},
        {"key": "dast_templates", "label": "DAST fuzzing templates (dast/)", "type": "bool", "default": False},
        {"key": "dast", "label": "Enable DAST mode (required with dast_templates; URLs need parameters)", "type": "bool", "default": False},
        {"key": "tags", "label": "Tags matching the detected technology (e.g. wordpress,cve,jira)", "type": "text", "default": ""},
        {"key": "templates", "label": "Specific template paths inside the profile dirs (optional)", "type": "text", "default": ""},
        {"key": "severity", "label": "Severities", "type": "text", "default": "low,medium,high,critical"},
        {"key": "oob", "label": "Allow out-of-band checks (interactsh; contacts oast.* servers)", "type": "bool", "default": False},
        {"key": "intrusive", "label": "Allow templates tagged 'intrusive'", "type": "bool", "default": False},
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 30, "min": 1, "max": 500},
    ]

    def check(self, options):
        err = super().check(options)
        d = {o["key"]: o.get("default") for o in self.options}
        g = lambda k: options.get(k, d.get(k))  # noqa: E731
        if g("dast_templates") and not g("dast"):
            err = "; ".join(filter(None, [err, "dast_templates requires dast=true"]))
        return err


# ---------------------------------------------------------------- injection
class Dalfox(ToolSpec):
    id, name, category, stage = "dalfox", "Dalfox", "Injection testing", 62
    consumes, produces, active, phase = "live", "finding", True, "testing"
    description = ("XSS scanner: analyses reflected parameters and verifies payloads. Give it URLs WITH "
                   "parameters (reflected params, search/q/redirect/callback). Parameter mining can find extra "
                   "reflected params. Findings of type V are verified, R reflected, G grep-based.")
    options = [
        {"key": "mining", "label": "Parameter mining (dictionary + DOM)", "type": "bool", "default": True},
        {"key": "deep_dom", "label": "Deep DOM XSS payloads (slow)", "type": "bool", "default": False},
        {"key": "waf_evasion", "label": "Slow down when a WAF is detected", "type": "bool", "default": True},
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 30, "min": 1, "max": 300},
    ]

    def build(self, ctx):
        f = _write(ctx, "dalfox.in", _limit(ctx, self))
        out = ctx.workdir / "dalfox.jsonl"
        w, delay = _workers_delay(ctx)
        cmd = [binary("dalfox"), "file", str(f), "--format", "jsonl", "-o", str(out), "--no-color", "--no-spinner",
               "-S", "--skip-bav", "--skip-headless", "-w", str(w), "--delay", str(delay), "--timeout", "10"]
        if not self.opt(ctx, "mining"):
            cmd.append("--skip-mining-all")
        if self.opt(ctx, "deep_dom"):
            cmd.append("--deep-domxss")
        if self.opt(ctx, "waf_evasion"):
            cmd.append("--waf-evasion")
        return [Invocation(cmd + _hdr_flags("-H", ctx.headers), out_file=out)]

    def parse_file(self, inv):
        out = []
        if not inv.out_file or not inv.out_file.exists():
            return out
        text = inv.out_file.read_text(errors="replace").strip()
        items = []
        if text.startswith("["):
            try:
                items = json.loads(text)
            except ValueError:
                items = []
        else:
            for line in text.splitlines():
                try:
                    items.append(json.loads(line))
                except ValueError:
                    continue
        for j in items:
            if not isinstance(j, dict) or not j:
                continue
            poc = j.get("data") or j.get("poc") or j.get("url") or ""
            if not poc.startswith("http"):
                continue
            kind = j.get("type") or j.get("poc_type") or ""
            sev = {"V": "high", "R": "medium", "G": "low"}.get(str(kind)[:1].upper(), j.get("severity") or "medium")
            param = j.get("param") or "?"
            out.append(finding("dalfox", f"{kind}:{param}:{j.get('payload', '')[:40]}", poc,
                               f"XSS ({ {'V': 'verified', 'R': 'reflected', 'G': 'grep'}.get(str(kind)[:1].upper(), kind) }) in '{param}'",
                               sev, j.get("evidence") or j.get("payload") or "", category="xss",
                               param=param, payload=(j.get("payload") or "")[:500], method=j.get("method"),
                               cwe=j.get("cwe"), message=(j.get("message_str") or "")[:300]))
        return out


class Sqlmap(ToolSpec):
    id, name, category, stage = "sqlmap", "sqlmap", "Injection testing", 63
    consumes, produces, active, phase = "live", "finding", True, "testing"
    description = ("SQL injection detection on specific URLs with parameters (one URL per target; keep it to "
                   "the few most promising, e.g. id/sort/filter params or SQL errors). Detection only: it never "
                   "dumps data. risk is capped at 2; use level 2-3 only to also test cookies/headers.")
    options = [
        {"key": "level", "label": "Level (1-3; ≥2 tests cookies, 3 tests User-Agent/Referer)", "type": "number", "default": 1, "min": 1, "max": 3},
        {"key": "risk", "label": "Risk (1-2; 3 is never allowed)", "type": "number", "default": 1, "min": 1, "max": 2},
        {"key": "technique", "label": "Techniques (B,E,U,S,T,Q)", "type": "text", "default": "BEUT"},
        {"key": "params", "label": "Only test these parameters (comma-separated, blank = all)", "type": "text", "default": ""},
        {"key": "smart", "label": "Smart mode: only deep-test params with positive heuristics", "type": "bool", "default": True},
        {"key": "forms", "label": "Parse and test forms on the page", "type": "bool", "default": False},
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 5, "min": 1, "max": 20},
    ]

    def build(self, ctx):
        invs = []
        tech = re.sub(r"[^BEUSTQ]", "", str(self.opt(ctx, "technique") or "").upper()) or "BEUT"
        params = re.sub(r"[^A-Za-z0-9_.,\[\]-]", "", str(self.opt(ctx, "params") or ""))
        delay = round(1 / max(1, ctx.rate_limit), 3)
        for i, u in enumerate(_limit(ctx, self)):
            cmd = [binary("sqlmap"), "-u", u, "--batch", "--level", str(self.opt(ctx, "level")),
                   "--risk", str(self.opt(ctx, "risk")), "--technique", tech, "--threads", "1",
                   "--delay", str(delay), "--timeout", "15", "--retries", "1", "--disable-coloring", "-v", "1",
                   "--output-dir", str(ctx.workdir / "sqlmap"), "--answers", "follow=N,crack=N,dict=N"]
            if self.opt(ctx, "smart"):
                cmd.append("--smart")
            if params:
                cmd += ["-p", params]
            if self.opt(ctx, "forms"):
                cmd.append("--forms")
            if ctx.headers:
                cmd += ["--headers", "\n".join(ctx.headers)]
            invs.append(Invocation(cmd, label=u))
        return invs

    def parse_line(self, line, inv):
        line = line.strip()
        st = inv.state
        m = re.match(r"^Parameter: (.+?) \((.+?)\)$", line)
        if m:
            st["param"], st["place"] = m.group(1), m.group(2)
            return []
        if line.startswith("Type: "):
            st["type"] = line[6:]
        elif line.startswith("Title: "):
            st["title"] = line[7:]
        elif line.startswith("Payload: ") and st.get("param"):
            p = st["param"]
            return [finding("sqlmap", f"{p}:{st.get('type', '?')}", inv.label,
                            f"SQL injection in {st.get('place', '')} parameter '{p}' ({st.get('type', '')})",
                            "high", line[9:], category="sqli", param=p, technique=st.get("title"))]
        elif "back-end DBMS is" in line or line.startswith("back-end DBMS:"):
            st["dbms"] = line
        return []


class Crlfuzz(ToolSpec):
    id, name, category, stage = "crlfuzz", "CRLFuzz", "Injection testing", 64
    consumes, produces, active, phase = "live", "finding", True, "testing"
    description = ("CRLF injection / HTTP response splitting scanner. Sends ~50 payload variants per URL "
                   "(path and query). Useful on redirectors, endpoints echoing input into headers, older servers.")
    options = [{"key": "max_targets", "label": "Max URLs", "type": "number", "default": 20, "min": 1, "max": 200}]

    def build(self, ctx):
        f = _write(ctx, "crlfuzz.in", _limit(ctx, self))
        c = max(1, min(5, ctx.threads, ctx.rate_limit))
        return [Invocation([binary("crlfuzz"), "-l", str(f), "-s", "-c", str(c)] + _hdr_flags("-H", ctx.headers))]

    def parse_line(self, line, inv):
        urls = URL_RE.findall(ANSI_RE.sub("", line))
        if not urls:
            return []
        u = urls[-1]
        base = re.split(r"/?(?:%0[ad]|%23|%3f|%u|%e5|crlfuzz)", u, maxsplit=1, flags=re.I)[0]
        base = base.rstrip("/?&") or base
        seen = inv.state.setdefault("bases", {})
        seen[base] = seen.get(base, 0) + 1
        if seen[base] > 1:  # one finding per target; the payload variants are the same bug
            return []
        return [finding("crlfuzz", "crlf", base, "CRLF injection", "medium", f"payload: {u}", category="crlf", poc=u)]


# ---------------------------------------------------------------- parameters
class Arjun(ToolSpec):
    id, name, category, stage = "arjun", "Arjun", "Parameter discovery", 47
    consumes, produces, active, phase = "live", "url", True, "recon"
    description = ("Hidden HTTP parameter discovery (GET query, POST form, JSON or XML body). Best on dynamic "
                   "endpoints (.php, API routes, search/report/export pages) that show few or no parameters. "
                   "Found parameters become URLs/params that dalfox, sqlmap or nuclei dast can then test.")
    options = [
        {"key": "method", "label": "Method", "type": "select", "default": "GET",
         "choices": [["GET", "GET query"], ["POST", "POST form"], ["JSON", "JSON body"], ["XML", "XML body"]]},
        {"key": "wordlist", "label": "Wordlist", "type": "wordlist", "default": "params/burp-parameter-names.txt"},
        {"key": "chunks", "label": "Parameters per request", "type": "number", "default": 250, "min": 10, "max": 500},
        {"key": "stable", "label": "Stable mode (slower, fewer false positives)", "type": "bool", "default": False},
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 20, "min": 1, "max": 200},
    ]

    def build(self, ctx):
        f = _write(ctx, "arjun.in", _limit(ctx, self))
        out = ctx.workdir / "arjun.json"
        wl = (WORDLISTS_DIR / str(self.opt(ctx, "wordlist") or "params/burp-parameter-names.txt")).resolve()
        if not str(wl).startswith(str(WORDLISTS_DIR.resolve())) or not wl.exists():
            raise ValueError("Wordlist not found")
        cmd = [binary("arjun"), "-i", str(f), "-oJ", str(out), "-t", str(max(1, min(ctx.threads, 10))),
               "--rate-limit", str(ctx.rate_limit), "-m", self.opt(ctx, "method"), "-w", str(wl),
               "-c", str(self.opt(ctx, "chunks")), "-T", "15"]
        if self.opt(ctx, "stable"):
            cmd.append("--stable")
        if ctx.headers:
            cmd += ["--headers", "\n".join(ctx.headers)]
        return [Invocation(cmd, out_file=out)]

    def parse_file(self, inv):
        if not inv.out_file or not inv.out_file.exists():
            return []
        try:
            j = json.loads(inv.out_file.read_text() or "{}")
        except ValueError:
            return []
        out = []
        for url, d in (j.items() if isinstance(j, dict) else []):
            params = (d or {}).get("params") or []
            method = (d or {}).get("method") or "GET"
            for p in params[:200]:
                if method == "GET":
                    sep = "&" if "?" in url else "?"
                    out.append(rec("url", f"{url}{sep}{p}=reconai", self.id, data={"hidden_param": p, "method": method}))
                else:
                    out.append(rec("param", p, self.id, host=host_of(url),
                                   data={"example": url, "method": method, "hidden": True}))
        return out


# ---------------------------------------------------------------- JavaScript
class SecretFinder(PyHelper):
    id, name, category, stage = "secretfinder", "SecretFinder", "JavaScript analysis", 52
    consumes, produces, active, phase = "js", "finding", True, "recon"
    script = "secretscan.py"
    description = ("Searches JavaScript for exposed secrets (API keys, tokens, AWS/Google/Stripe/Slack keys, "
                   "private keys, auth headers) with SecretFinder's patterns. Give JS URLs, or page URLs to scan "
                   "their same-host scripts. Matches are leads: verify a key is live and sensitive before reporting.")
    options = [{"key": "max_files", "label": "Max JS files", "type": "number", "default": 60, "min": 1, "max": 500}]

    def available(self):
        return super().available() and SECRETFINDER_SRC.exists()

    def build(self, ctx):
        f = _write(ctx, "secrets.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--max-files", str(self.opt(ctx, "max_files")),
                                                    "--patterns", str(SECRETFINDER_SRC)])]

    CONF_LABEL = {"likely_false_positive": "Likely false positive", "possible_secret": "Possible secret",
                  "high_confidence_secret": "High-confidence secret", "validated_exposed_credential":
                  "Validated exposed credential"}

    def to_records(self, j):
        conf = j.get("confidence", "possible_secret")
        label = self.CONF_LABEL.get(conf, "Possible secret")
        f = finding("secretfinder", f"{j['type']}:{j['id']}", j["url"], f"{label}: {j['type']}",
                    j.get("severity", "low"), j.get("match", ""), category="secret",
                    confidence=conf, confidence_reason=j.get("confidence_reason"), context=j.get("context"))
        tags = [f"confidence-{conf.replace('_', '-')}"] + (["likely-false-positive"]
                                                           if conf == "likely_false_positive" else [])
        f["extra_tags"] = list(dict.fromkeys((f.get("extra_tags") or []) + tags))
        return [f]


class RetireJS(PyHelper):
    id, name, category, stage = "retirejs", "Retire.js", "JavaScript analysis", 53
    consumes, produces, active, phase = "js", "finding", True, "recon"
    script = "retirejs.py"
    description = ("Identifies JavaScript libraries with known vulnerabilities (jQuery, Angular, Bootstrap, "
                   "lodash…). Give page URLs (scans their scripts) or JS URLs. Same-host scripts are downloaded; "
                   "CDN scripts are judged by file name only (no request to the CDN).")
    options = [{"key": "max_files", "label": "Max JS files to download", "type": "number", "default": 60, "min": 1, "max": 500}]

    def available(self):
        return super().available() and Path(binary("retire")).exists()

    def build(self, ctx):
        f = _write(ctx, "retire.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--max-files", str(self.opt(ctx, "max_files")),
                                                    "--retire", binary("retire"), "--workdir", str(ctx.workdir)])]

    def to_records(self, j):
        cves = ", ".join(j.get("cve") or [])
        # This is VERSION DETECTION, not confirmed exploitability. Report it as a low-severity lead ("version-only")
        # and let the CVE Execution Engine decide whether the vulnerable component/functionality is actually reachable
        # and exploitable on the target before anything is treated as a real vulnerability.
        title = (f"Outdated {j.get('component')} {j.get('version')} (version-only; fixed in {j.get('below') or '?'}) "
                 f"— {j.get('summary') or cves or 'known-vulnerable version'}")
        f = finding("retirejs", f"{j.get('component')}@{j.get('version')}:{cves or j.get('summary', '')[:40]}",
                    j["url"], title, "low",
                    f"{j.get('component')} {j.get('version')} detected by {j.get('detected_by')}; "
                    f"library version flagged by Retire.js ({cves or 'no CVE id'}). Exploitability NOT confirmed — "
                    "needs the CVE engine or manual validation.", category="vulnerable-js",
                    info=j.get("info"), cve=j.get("cve"), component=j.get("component"), version=j.get("version"),
                    below=j.get("below"), detection="version-only", retire_severity=j.get("severity", "medium"))
        f["extra_tags"] = list(dict.fromkeys((f.get("extra_tags") or []) + ["cve-candidate", "version-only"]))
        return [f]


# ---------------------------------------------------------------- misconfiguration
class CorsCheck(PyHelper):
    id, name, category, stage = "corscheck", "CORS check", "Misconfiguration", 48
    consumes, produces, active, phase = "live", "finding", True, "recon"
    script = "corscheck.py"
    description = ("Tests CORS: arbitrary/null/prefix/suffix origin reflection and Allow-Credentials (5 requests "
                   "per URL). Use on authenticated API endpoints and JSON responses that return user data.")
    options = [{"key": "max_targets", "label": "Max URLs", "type": "number", "default": 30, "min": 1, "max": 300}]

    def build(self, ctx):
        return [Invocation(self.base_cmd(ctx, _write(ctx, "cors.in", _limit(ctx, self))))]

    def to_records(self, j):
        return [finding("corscheck", j["check"], j["url"], f"CORS: {j['check']}", j.get("severity", "low"),
                        f"Origin: {j.get('origin')} → Access-Control-Allow-Origin: {j.get('acao')}; "
                        f"credentials={j.get('credentials')}", category="cors")]


class GraphqlCheck(PyHelper):
    id, name, category, stage = "graphqlcheck", "GraphQL check", "API & GraphQL", 49
    consumes, produces, active, phase = "live", "finding", True, "recon"
    script = "graphqlcheck.py"
    description = ("Confirms GraphQL endpoints and whether introspection is enabled (read-only queries, never "
                   "mutations). Give the endpoint URL, or a site root to try /graphql, /api/graphql, ….")
    options = [{"key": "probe", "label": "Try common GraphQL paths on site roots", "type": "bool", "default": True}]

    def build(self, ctx):
        f = _write(ctx, "graphql.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--probe", "1" if self.opt(ctx, "probe") else "0"])]

    def to_records(self, j):
        ev = (f"{j.get('types')} types; mutations: {j.get('mutations')}; e.g. {', '.join(j.get('sample_types') or [])[:300]}"
              if j.get("types") is not None else j.get("detail", ""))
        return [finding("graphqlcheck", j["check"], j["url"], f"GraphQL {j['check']}", j.get("severity", "info"),
                        ev, category="graphql")]


class Wafw00f(ToolSpec):
    id, name, category, stage = "wafw00f", "wafw00f", "Fingerprinting", 35
    consumes, produces, active, phase = "live", "finding", True, "recon"
    description = ("Detects the WAF in front of a site (a handful of requests per URL). Run it before heavy "
                   "testing to choose slower settings or skip hosts where automated payloads will be blocked.")
    options = [{"key": "max_targets", "label": "Max URLs", "type": "number", "default": 20, "min": 1, "max": 200}]

    def build(self, ctx):
        f = _write(ctx, "waf.in", _limit(ctx, self))
        out = ctx.workdir / "wafw00f.json"
        cmd = [binary("wafw00f"), "-i", str(f), "-o", str(out), "-f", "json", "-T", "10", "--no-colors"]
        if ctx.headers:
            cmd += ["-H", str(_write(ctx, "waf.headers", ctx.headers))]
        return [Invocation(cmd, out_file=out)]

    def parse_file(self, inv):
        try:
            items = json.loads(inv.out_file.read_text()) if inv.out_file and inv.out_file.exists() else []
        except ValueError:
            return []
        return [finding("wafw00f", "waf", j["url"], f"WAF detected: {j.get('firewall')}", "info",
                        f"{j.get('firewall')} ({j.get('manufacturer')})", category="waf")
                for j in items if isinstance(j, dict) and j.get("detected") and j.get("url")]


class Subzy(ToolSpec):
    id, name, category, stage = "subzy", "Subzy", "Takeover", 32
    consumes, produces, active, phase = "hosts", "finding", True, "recon"
    description = ("Subdomain takeover check against known service fingerprints (S3, GitHub Pages, Heroku, Azure, "
                   "Shopify…). Use on hosts tagged takeover-candidate / cname-3rdparty or with dangling CNAMEs.")
    options = [{"key": "https", "label": "Use https:// for hosts", "type": "bool", "default": True}]

    def build(self, ctx):
        f = _write(ctx, "subzy.in", ctx.inputs)
        cmd = [binary("subzy"), "run", "--targets", str(f), "--hide_fails", "--vuln",
               "--concurrency", str(max(1, min(ctx.threads, 10))), "--timeout", "10"]
        if self.opt(ctx, "https"):
            cmd.append("--https")
        return [Invocation(cmd)]

    # subzy's --output JSON is unreliable (writes "null"), so parse the console lines:
    #   [ VULNERABLE ]  -  sub.example.com  [ Github ]
    VULN_RE = re.compile(r"\[\s*VULNERABLE\s*\]\s*-\s*(\S+)\s*\[\s*(.+?)\s*\]")

    def parse_line(self, line, inv):
        m = self.VULN_RE.search(ANSI_RE.sub("", line))
        if not m:
            return []
        host, eng = m.group(1), m.group(2)
        url = host if host.startswith("http") else f"https://{host}"
        return [finding("subzy", "takeover", url, f"Possible subdomain takeover ({eng})", "high",
                        f"service fingerprint matched: {eng}", category="takeover")]


TOOLS: list[ToolSpec] = [NucleiAnalysis(), Nuclei(), Dalfox(), Sqlmap(), Crlfuzz(), Arjun(), SecretFinder(), RetireJS(),
                         CorsCheck(), GraphqlCheck(), Wafw00f(), Subzy()]
