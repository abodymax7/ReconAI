"""Program policy helpers for AI mode.

`rules(policy, username)` extracts the machine-enforceable parts of a HackerOne policy (conservatively):
  rate_limit   – requests per second the program allows (lowest value mentioned), or None
  headers      – identifying headers the program asks for, with the hunter's username filled in
  no_automation– True when the policy appears to forbid automated scanning/tools
  notes        – human-readable lines explaining what was detected (shown in the UI and to the AI)
The full policy text is always given to the AI as well; these rules are only what the backend can enforce.
"""
import re

PLACEHOLDER = re.compile(r"(?i)(<[^>]*user(?:name)?[^>]*>|\{[^}]*user(?:name)?[^}]*\}|\[[^\]]*user(?:name)?[^\]]*\]|"
                         r"\$\{?username\}?|your[_ -]?(?:h1|hackerone)?[_ -]?(?:user(?:name)?|handle)|YOUR_H1_USERNAME|"
                         r"@?hackerone[_-]?(?:handler?|username)|@?username)")
RATE = re.compile(r"(?i)(\d+(?:\.\d+)?)\s*(?:requests?|reqs?|req|http requests?)\s*(?:per|/|a|each)\s*"
                  r"(second|sec|s\b|minute|min\b|m\b)")
RATE2 = re.compile(r"(?i)(?:rate[- ]?limit(?:ed)?|limit (?:your )?(?:testing|scanning|requests)|no more than|"
                   r"not exceed|maximum of|max(?:imum)?)\D{0,40}(\d+(?:\.\d+)?)\s*(?:requests?|reqs?|rps)?\s*"
                   r"(?:per|/|a)\s*(second|sec|s\b|minute|min\b)")
HEADER = re.compile(r"(?im)\b(X-[A-Za-z0-9-]{2,40}|User-Agent)\s*:\s*`?\s*([^\n`|<>\"]{1,80}(?:<[^>]{1,40}>)?[^\n`|\"]{0,40})")
NO_AUTO = re.compile(r"(?i)(?:no|not (?:permitted|allowed)|prohibited|forbidden|do not (?:use|run)|don'?t (?:use|run)|"
                     r"refrain from (?:using|running))\s+(?:any\s+)?(?:automated|automatic|mass)\s+"
                     r"(?:scan(?:ning|ners?)?|tools?|testing|vulnerability scanners?)")


def _per_second(n: str, unit: str) -> float:
    v = float(n)
    return v / 60 if unit.lower().startswith("m") else v


def rules(policy: str | None, username: str = "") -> dict:
    text = policy or ""
    out = {"rate_limit": None, "headers": [], "no_automation": False, "notes": []}
    rates = [_per_second(n, u) for n, u in RATE.findall(text) + RATE2.findall(text)]
    rates = [r for r in rates if 0 < r <= 1000]
    if rates:
        r = min(rates)
        out["rate_limit"] = max(1, int(r))
        out["notes"].append(f"Policy rate limit: {r:g} req/s → scans run at {out['rate_limit']} req/s")
    seen = set()
    for name, value in HEADER.findall(text):
        value = re.split(r"[“”‘’\"]|\.\s|\s\(|,\s", value)[0].strip().strip("`' .,;:")
        if not value or len(value) > 120:
            continue
        if not PLACEHOLDER.search(value) and name.lower() == "user-agent" and "hackerone" not in value.lower():
            continue  # a plain User-Agent mention, not a required identifying value
        m = PLACEHOLDER.search(value)
        if m:
            value = value[:m.end()]  # header values end at the username placeholder ("<username> in all requests")
        else:
            value = re.split(r"\s+(?:in|to|for|on|when|with|so|and|or|while)\s+", value)[0]
        if username:
            value = PLACEHOLDER.sub(username, value)
        elif PLACEHOLDER.search(value):
            out["notes"].append(f"Policy asks for header {name} with your username — set your HackerOne username "
                                "in Settings so it can be filled in")
            continue
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        out["headers"].append(f"{name}: {value}")
    if out["headers"]:
        out["notes"].append("Required headers added: " + "; ".join(out["headers"]))
    if NO_AUTO.search(text):
        out["no_automation"] = True
        m = NO_AUTO.search(text)
        out["notes"].append(f"Policy appears to restrict automated scanning (\"{text[max(0, m.start() - 40):m.end() + 40].strip()}\")")
    return out


def policy_brief(policy: str | None, limit: int = 14_000) -> str:
    text = re.sub(r"\n{3,}", "\n\n", policy or "").strip()
    return text if len(text) <= limit else text[:limit] + "\n…(policy truncated)"
