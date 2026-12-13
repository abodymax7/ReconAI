"""Turning scope entries into scan targets, and keeping out-of-scope hosts out of active tools."""
import fnmatch
import ipaddress
import re
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^[a-z0-9_.*-]+\.[a-z0-9-]{2,}$", re.I)


def host_of(value: str) -> str:
    v = value.strip()
    if "://" not in v:
        v = "http://" + v
    try:
        return (urlsplit(v).hostname or "").lower().strip(".")
    except ValueError:
        return ""


def normalize_target(identifier: str, asset_type: str | None = None) -> dict | None:
    """Return {"kind": "domain"|"wildcard"|"url"|"cidr", "value": ...} or None if not scannable."""
    ident = identifier.strip()
    if not ident:
        return None
    t = (asset_type or "").upper()
    if t and t not in ("URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS", "OTHER", "API"):
        return None  # mobile apps, source code, hardware, etc.
    if t == "CIDR" or re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", ident):
        return {"kind": "cidr", "value": ident}
    # Identifiers like "*.example.com" or "https://*.example.com"
    stripped = re.sub(r"^[a-z]+://", "", ident, flags=re.I).split("/")[0]
    if stripped.startswith("*."):
        root = stripped[2:].lower()
        return {"kind": "wildcard", "value": root} if HOST_RE.match(root) else None
    if "*" in stripped:
        # e.g. "api-*.example.com" -> use the registrable tail
        tail = stripped.split("*")[-1].lstrip(".-").lower()
        return {"kind": "wildcard", "value": tail} if HOST_RE.match(tail) else None
    if ident.lower().startswith(("http://", "https://")):
        return {"kind": "url", "value": ident}
    h = host_of(ident)
    if h and HOST_RE.match(h):
        return {"kind": "domain", "value": h}
    try:
        ipaddress.ip_address(h)
        return {"kind": "domain", "value": h}
    except ValueError:
        return None


INSCOPE_SUBS_RE = re.compile(r"(?i)\ball\s+subdomains?\b.*\bin[\s-]?scope\b|\bin[\s-]?scope\b.*\ball\s+subdomains?\b|"
                             r"\b(?:any|all)\s+subdomains?\b.*\b(?:are|is)\s+(?:in[\s-]?scope|included|eligible)\b")
OUTSCOPE_SUBS_RE = re.compile(r"(?i)\b(?:subdomains?|everything else)\b.*\b(?:out[\s-]?of[\s-]?scope|not\s+in[\s-]?scope|"
                              r"excluded|not\s+(?:included|eligible))\b")


def expand_instruction(identifier: str, asset_type: str | None, instruction: str | None) -> list[str]:
    """Derive extra in-scope patterns from an asset's free-text instruction.

    HackerOne programs often list an apex asset (example.com) with an instruction like
    "All subdomains are in scope for example.com". The asset row alone would make strict scope reject every
    subdomain; this turns that sentence into the `*.apex` wildcard it means. Returns [] when nothing is implied.
    """
    text = instruction or ""
    if not INSCOPE_SUBS_RE.search(text):
        return []
    n = normalize_target(identifier, asset_type)
    if not n:
        return []
    host = n["value"] if n["kind"] in ("domain", "wildcard") else host_of(n["value"])
    return [f"*.{host}"] if host and HOST_RE.match(host) else []


class ScopeGuard:
    """Decides whether a host may receive active traffic, and *why*.

    classify(value) returns one of:
      "in"       – explicitly in scope (safe to test)
      "out"      – explicitly excluded (never test)
      "conflict" – matches both an in-scope and an out-of-scope rule: status uncertain, so NOT tested
      "unknown"  – strict scope on and the host matches no in-scope rule (not tested, not a positive finding)
    allowed() is True only for "in". Conflicts and unknowns are held back, never silently discarded —
    the caller records them so the hunter can resolve the scope before anything is tested.
    """

    def __init__(self, in_scope: list[str], out_scope: list[str], roots: list[str], strict: bool = True,
                 conflicts: list[str] | None = None):
        self.in_pats = [self._pat(s) for s in in_scope if s]
        self.out_pats = [self._pat(s) for s in out_scope if s]
        self.conflict_pats = [self._pat(s) for s in (conflicts or []) if s]
        self.roots = [r.lower() for r in roots if r]
        self.strict = strict
        self.out_nets = []
        for s in out_scope:
            try:
                self.out_nets.append(ipaddress.ip_network(s.strip(), strict=False))
            except ValueError:
                pass

    @staticmethod
    def _pat(identifier: str) -> str:
        # scheme, path and port are not part of the host match ("https://app.example.com:8443/x" → app.example.com)
        s = re.sub(r"^[a-z]+://", "", identifier.strip(), flags=re.I).split("/")[0].lower()
        return s.rsplit(":", 1)[0] if s.count(":") == 1 else s

    @staticmethod
    def _match(host: str, pat: str) -> bool:
        if pat.startswith("*."):
            base = pat[2:]
            return host == base or host.endswith("." + base)
        if "*" in pat:
            return fnmatch.fnmatch(host, pat)
        return host == pat

    def _in_scope(self, host: str) -> bool:
        if any(self._match(host, p) for p in self.in_pats):
            return True
        return any(host == r or host.endswith("." + r) for r in self.roots)

    def classify(self, value: str) -> str:
        host = host_of(value)
        if not host:
            return "out"
        hard_out = any(self._match(host, p) for p in self.out_pats)
        if not hard_out:
            try:
                ip = ipaddress.ip_address(host)
                hard_out = any(ip in n for n in self.out_nets)
            except ValueError:
                pass
        # A genuine contradiction (the same asset listed both in and out) is a conflict and is held back. An asset
        # that is only excluded — even one sitting under an in-scope wildcard — is an intentional carve-out and stays
        # blocked ("out"), never silently tested.
        if any(self._match(host, p) for p in self.conflict_pats):
            return "conflict"
        if hard_out:
            return "out"
        if not self.strict:
            return "in"
        return "in" if self._in_scope(host) else "unknown"

    def allowed(self, value: str) -> bool:
        return self.classify(value) == "in"
