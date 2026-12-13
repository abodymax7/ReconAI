"""Look for exposed secrets in JavaScript using SecretFinder's pattern set.
SecretFinder's regexes are loaded read-only from its source (the script itself is never executed); fetching is
done here so it honours the scan's rate limit, custom headers and same-host rule (third-party CDN scripts are
not fetched). Input: JS URLs or page URLs. Output: JSON lines, one per match."""
import argparse
import ast
import hashlib
import math
import re
import sys

sys.path.append(__file__.rsplit("/", 2)[0])
from helpers.common import Fetcher, collect_scripts, emit, is_js, read_inputs  # noqa: E402

HIGH = ("private_key", "rsa", "ssh", "aws", "amazon", "stripe", "paypal", "twilio", "slack", "github", "heroku",
        "mailgun", "square", "facebook_access_token", "picatic")
MEDIUM = ("google", "firebase", "authorization", "json_web_token", "bearer", "basic")
SKIP = ("email",)  # extremely noisy and rarely a vulnerability

# A regex match is only a *candidate*. These structural signals say whether it is actually a secret, so a GUID, a
# Flash ActiveX classid, a content hash or a chunk of minified library code is not reported as a live API key.
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEXHASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")  # md5/sha1/sha256 — usually a hash
FLASH_CLASSID = "d27cdb6e-ae6d-11cf-96b8-444553540000"  # the classic Flash <object> classid
# Vendor-prefixed keys whose *shape* is specific enough to trust on sight (high confidence).
STRONG_PREFIX = re.compile(r"^(AKIA|ASIA)[0-9A-Z]{16}$|^AIza[0-9A-Za-z_\-]{35}$|^sk_live_[0-9A-Za-z]{16,}$|"
                           r"^rk_live_[0-9A-Za-z]{16,}$|^gh[pousr]_[0-9A-Za-z]{36,}$|^xox[baprs]-[0-9A-Za-z-]{10,}$|"
                           r"^SK[0-9a-f]{32}$|^-----BEGIN [A-Z ]*PRIVATE KEY-----")
MINIFIED_HINT = re.compile(r"function|return|prototype|\$\.|=\s*function|\.min\.js|jquery|validator|modernizr", re.I)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def load_patterns(path: str) -> dict:
    tree = ast.parse(open(path).read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "_regex" for t in node.targets):
            return ast.literal_eval(node.value)
    raise SystemExit("could not find SecretFinder patterns")


def severity(name: str) -> str:
    n = name.lower()
    if any(k in n for k in HIGH):
        return "high"
    if any(k in n for k in MEDIUM):
        return "medium"
    return "low"


def classify(name: str, value: str, context: str) -> tuple[str, str]:
    """Return (confidence, reason).
      likely_false_positive – GUID/hash/Flash classid/minified-library noise, or very low entropy
      possible_secret       – matches a pattern but nothing confirms it is a real, live credential
      high_confidence_secret– a vendor-prefixed key whose shape is unmistakable (AKIA…, AIza…, ghp_…, sk_live_…)
    (validated_exposed_credential is only ever assigned by active validation, never by a regex match.)"""
    v = value.strip().strip("'\"")
    low = v.lower()
    if STRONG_PREFIX.search(v):
        return "high_confidence_secret", "vendor key prefix/shape matches a real credential format"
    if low == FLASH_CLASSID:
        return "likely_false_positive", "Flash ActiveX classid, not a secret"
    if GUID_RE.match(v):
        # Heroku keys are UUIDs, so this is at best weak — most GUIDs in JS are element/Flash ids.
        return "likely_false_positive", "GUID/UUID shape — almost always an identifier, not a key"
    if HEXHASH_RE.match(v):
        return "likely_false_positive", "fixed-length hex — looks like a content hash (md5/sha), not a key"
    if MINIFIED_HINT.search(context or "") and shannon(v) < 4.0:
        return "likely_false_positive", "low-entropy token inside minified library code"
    if shannon(v) < 2.6 or len(set(v)) <= 4:
        return "likely_false_positive", "very low entropy / repetitive"
    return "possible_secret", "matches a secret pattern; entropy plausible — verify the value is live and sensitive"


SEV_BY_CONFIDENCE = {"likely_false_positive": "info", "possible_secret": "low",
                     "high_confidence_secret": "high", "validated_exposed_credential": "critical"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", required=True)
    ap.add_argument("--rate", type=float, default=5)
    ap.add_argument("--max-files", type=int, default=60)
    ap.add_argument("--patterns", required=True)
    ap.add_argument("-H", action="append", default=[])
    a = ap.parse_args()
    pats = {k: re.compile(v) for k, v in load_patterns(a.patterns).items() if not k.lower().startswith(SKIP)}
    f = Fetcher(a.rate, a.H)
    js = []
    for u in read_inputs(a.l):
        js += [u] if is_js(u) else collect_scripts(f, u)[0]
    seen = set()
    for u in list(dict.fromkeys(js))[: a.max_files]:
        st, ct, body = f.get(u)
        print(f"[js] {st} {len(body)}B {u}", file=sys.stderr)
        if st != 200 or not body:
            continue
        for name, rx in pats.items():
            for m in rx.finditer(body):
                val = m.group(0)
                key = (u, name, val)
                if key in seen or len(val) < 8:
                    continue
                seen.add(key)
                s, e = max(0, m.start() - 60), min(len(body), m.end() + 60)
                context = body[s:e].replace("\n", " ")[:400]
                confidence, reason = classify(name, val, context)
                # The confidence tier drives severity, not the pattern name — a GUID "Heroku key" is now info, not high.
                sev = SEV_BY_CONFIDENCE[confidence]
                if confidence == "high_confidence_secret":  # keep provider nuance for real keys
                    sev = severity(name) if severity(name) == "high" else "high"
                emit({"url": u, "type": name, "match": val[:300], "context": context,
                      "severity": sev, "confidence": confidence, "confidence_reason": reason,
                      "pattern_severity": severity(name), "id": hashlib.sha1(val.encode()).hexdigest()[:10]})


if __name__ == "__main__":
    main()
