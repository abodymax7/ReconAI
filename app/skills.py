"""AI Skills — knowledge and guidance the AI draws on. Two categories, kept in separate folders:

    data/skills/analysis/*.md   Analysis Skills: interpreting and correlating recon/tool output, prioritising the
                                attack surface, finding information gaps, deciding on more recon, turning evidence
                                into testing recommendations.
    data/skills/testing/*.md    Testing Skills: planning and evaluating tests with the five testing tools.
    data/skills/testing/reports/*.md   Reference reports (part of Testing): full, unmodified HackerOne reports the
                                real-world skills are built on. Loaded only when the AI requests one by id.

Testing skills carry a "kind": general (methodology, validation, impact — mostly always-on), tool (one testing
tool for one vulnerability class), real-world (a vulnerability class distilled from disclosed reports),
technology (stack-specific), report (reference report).

A skill is a Markdown file with an optional front-matter header:

    ---
    name: Nuclei output analysis
    description: How to read Nuclei results, separate signal from noise and decide next steps.
    triggers: nuclei, template-id           # words in the collected data that make the skill relevant
    tools: nuclei, nuclei-analysis          # tool ids whose OUTPUT this skill explains
    always: false                           # true = always loaded for its category
    source: adapted from <repo> (MIT)       # attribution, shown in the dashboard
    kind: tool                              # testing only: general | tool | real-world | technology | report
    classes: reflected-xss                  # vulnerability classes covered (testing)
    related: rw-reflected-xss, h1-...       # related skills / reference reports the AI can request
    ---
    ...markdown body...

Loading (see select_for): the AI's current stage picks the category. Within it, always-on skills come first,
then skills the AI asked for, then skills for tools whose output exists in this scan, then trigger matches —
until the size budget is used; the rest are listed by name so the AI can request them ("load_skills").
Analysis skills that explain a tool's output (tools: …) are also loaded during Testing when that tool's
results are being interpreted, regardless of which section runs the tool.

Skills never execute anything; tool requests are still validated by the backend and need approval.
"""
import re
import shutil
from pathlib import Path

from . import db
from .config import DATA_DIR

SKILLS_DIR = DATA_DIR / "skills"
CATEGORIES = ("recon", "analysis", "testing")
CATEGORY_TEXT = {"recon": "Recon Skills", "analysis": "Analysis Skills", "testing": "Testing Skills"}
for _c in ("recon", "analysis", "testing"):
    (SKILLS_DIR / _c).mkdir(parents=True, exist_ok=True)
MAX_SKILL_BYTES = 200_000
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DEFAULT_BUDGET = 60_000
BUDGETS = {"recon": 60_000, "analysis": 60_000, "testing": 80_000}
RECON_AUTO_MAX = 5   # recon: at most this many trigger-matched methodology skills auto-load; the rest are indexed
REPORTS_DIR = SKILLS_DIR / "testing" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
KINDS = ("general", "tool", "real-world", "technology", "report")


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:64] or "skill"


def parse(text: str) -> tuple[dict, str]:
    meta: dict = {}
    body = text
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?", text, re.S)
    if m:
        body = text[m.end():]
        for line in m.group(1).splitlines():
            if ":" in line and not line.lstrip().startswith("#"):
                k, v = line.split(":", 1)
                meta[k.strip().lower()] = v.split(" #", 1)[0].strip()
    return meta, body.strip()


def _csv(v: str | None) -> list[str]:
    return [t.strip().lower() for t in (v or "").split(",") if t.strip()]


def _migrate_legacy() -> None:
    """Older versions kept skills flat in data/skills/ with phase: analysis|testing|both."""
    for p in SKILLS_DIR.glob("*.md"):
        meta, _ = parse(p.read_text(errors="replace"))
        cat = "testing" if (meta.get("phase") or "").lower() == "testing" else "analysis"
        dest = SKILLS_DIR / cat / p.name
        if not dest.exists():
            shutil.move(str(p), dest)
    dis = db.get_setting("skills_disabled", []) or []
    if any("/" not in d for d in dis):
        fixed = []
        for d in dis:
            if "/" in d:
                fixed.append(d)
            else:
                fixed += [f"{c}/{d}" for c in CATEGORIES if (SKILLS_DIR / c / f"{d}.md").exists()]
        db.set_setting("skills_disabled", sorted(set(fixed)))


_migrate_legacy()


def _disabled() -> set[str]:
    return set(db.get_setting("skills_disabled", []) or [])


def _path(category: str, sid: str, kind: str | None = None) -> Path:
    """Reference reports live in testing/reports/; everything else directly in the category folder."""
    main = SKILLS_DIR / category / f"{sid}.md"
    rep = REPORTS_DIR / f"{sid}.md"
    if category == "testing" and (kind == "report" or (kind is None and rep.exists() and not main.exists())):
        return rep
    return main


def _load(path: Path, category: str) -> dict | None:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    meta, body = parse(text)
    sid = path.stem
    kind = "report" if path.parent == REPORTS_DIR else (meta.get("kind") or "").lower()
    if category in ("testing", "recon") and kind not in KINDS:
        kind = "general"
    if category == "analysis":
        kind = ""
    return {
        "id": sid,
        "key": f"{category}/{sid}",
        "category": category,
        "name": meta.get("name") or sid.replace("-", " ").title(),
        "description": meta.get("description") or (body.splitlines()[0][:200] if body else ""),
        "triggers": _csv(meta.get("triggers")),
        "tools": _csv(meta.get("tools")),
        "always": (meta.get("always") or "").lower() in ("1", "true", "yes"),
        "source": meta.get("source") or "",
        "kind": kind,
        "classes": _csv(meta.get("classes")),
        "related": _csv(meta.get("related")),
        "report": meta.get("report") or "",
        "disclosed": meta.get("disclosed") or "",
        "vuln": meta.get("vuln") or "",
        "tech": meta.get("tech") or "",
        "enabled": f"{category}/{sid}" not in _disabled(),
        "size": len(text),
        "updated": path.stat().st_mtime,
        "body": body,
        "raw": text,
    }


def list_skills(category: str | None = None, include_body: bool = False) -> list[dict]:
    out = []
    for c in ([category] if category else CATEGORIES):
        paths = sorted((SKILLS_DIR / c).glob("*.md"))
        if c == "testing":
            paths += sorted(REPORTS_DIR.glob("*.md"))
        for p in paths:
            s = _load(p, c)
            if s:
                if not include_body:
                    s.pop("body"); s.pop("raw")
                out.append(s)
    return out


def get(category: str, sid: str) -> dict | None:
    if category not in CATEGORIES or not ID_RE.match(sid or ""):
        return None
    p = _path(category, sid)
    return _load(p, category) if p.exists() else None


def save(category: str, sid: str, raw: str) -> dict:
    if category not in CATEGORIES:
        raise ValueError("category must be recon, analysis or testing")
    if not ID_RE.match(sid):
        raise ValueError("Skill id must be lowercase letters, digits and dashes")
    data = raw.encode()
    if len(data) > MAX_SKILL_BYTES:
        raise ValueError("Skill is larger than 200 KB")
    meta, _ = parse(raw)
    kind = (meta.get("kind") or "").lower() if category in ("testing", "recon") else ""
    other = REPORTS_DIR / f"{sid}.md" if kind != "report" else SKILLS_DIR / category / f"{sid}.md"
    if category == "testing" and other.exists():
        other.unlink()  # kind changed: move between folders
    _path(category, sid, kind or "general").write_bytes(data)
    return get(category, sid)


def compose(name: str, description: str, triggers: str, tools: str, always: bool, body: str, source: str = "",
            kind: str = "", classes: str = "", related: str = "") -> str:
    clean = lambda v: str(v or "").replace("\n", " ").strip()  # noqa: E731
    head = (f"---\nname: {clean(name)}\ndescription: {clean(description)}\ntriggers: {clean(triggers)}\n"
            f"tools: {clean(tools)}\nalways: {'true' if always else 'false'}\n")
    for k, v in (("kind", kind), ("classes", classes), ("related", related), ("source", source)):
        if clean(v):
            head += f"{k}: {clean(v)}\n"
    return head + f"---\n\n{body.strip()}\n"


def delete(category: str, sid: str) -> None:
    if category in CATEGORIES and ID_RE.match(sid or ""):
        _path(category, sid).unlink(missing_ok=True)
        set_enabled(category, sid, True)


def set_enabled(category: str, sid: str, enabled: bool) -> None:
    d = _disabled()
    key = f"{category}/{sid}"
    d.discard(key) if enabled else d.add(key)
    db.set_setting("skills_disabled", sorted(d))


def select_for(category: str, context: str, tools_present: set[str] | None = None,
               requested: list[str] | None = None, interpret_tools: set[str] | None = None,
               planned_tools: set[str] | None = None, budget: int | None = None) -> tuple[list[dict], list[dict]]:
    """Pick the skills to give the AI.

    category         – the AI's current stage: "analysis" or "testing"
    context          – text whose words trigger skills (testing: the AI's recent turns and test results)
    tools_present    – tool ids that produced data in this scan
    requested        – skill ids/keys the AI asked for with load_skills (either category, reports included)
    interpret_tools  – tools whose fresh results the AI is interpreting now; matching *analysis* skills are
                       added even in the testing stage, and matching *tool* skills in testing
    planned_tools    – testing tools the AI drafted, proposed or ran in this session: their tool skills load
    Ranking: always-on → requested → tool skills for planned/fresh tools (testing) or tools with data
    (analysis) → cross-category output skills → real-world skills linked from those tool skills → trigger
    matches (real-world skills need two trigger words). Reference reports load only on request.
    Returns (included, index).
    """
    budget = budget or BUDGETS.get(category, DEFAULT_BUDGET)
    ctx = context.lower()
    tools_present = tools_present or set()
    interpret_tools = interpret_tools or set()
    planned = (planned_tools or set()) | interpret_tools
    req = {r.split("/")[-1] for r in (requested or [])} | set(requested or [])
    every = [s for s in list_skills(include_body=True) if s["enabled"]]
    # real-world/technology skills linked from the tool skills of planned tools come right after those
    linked = set()
    if category == "testing":
        for s in every:
            if s["category"] == "testing" and s["kind"] == "tool" and set(s["tools"]) & planned:
                linked |= {r for r in s["related"] if not r.startswith("h1-")}
    scored = []
    for s in every:
        if not s["enabled"]:
            continue
        own = s["category"] == category
        tools = set(s["tools"])
        hits = sum(1 for t in s["triggers"] if t and t in ctx)
        if s["id"] in req or s["key"] in req:
            rank = 0 if own and s["always"] else 1
        elif s["kind"] == "report":
            rank = 9
        elif own and s["always"]:
            rank = 0
        elif own and category == "testing" and s["kind"] == "tool" and tools & planned:
            rank = 2
        elif own and category == "analysis" and tools & tools_present:
            rank = 2
        elif s["category"] == "analysis" and category != "analysis" and tools & interpret_tools:
            rank = 2
        elif own and s["id"] in linked:
            rank = 2.5
        elif own and hits >= (2 if s["kind"] == "real-world" else 1):
            rank = 3  # real-world skills need two distinct trigger words in the focus text
        elif own:
            rank = 9  # index only
        else:
            continue
        scored.append((rank, -hits, s))
    scored.sort(key=lambda x: (x[0], x[1], x[2]["id"]))
    chosen, index, used, auto = [], [], 0, 0
    for rank, _, s in scored:
        if category == "recon" and rank == 3:
            auto += 1
            if auto > RECON_AUTO_MAX:
                rank = 9
        if rank < 9 and used + len(s["body"]) <= budget:
            chosen.append(s)
            used += len(s["body"])
        elif s["category"] == category:
            index.append({"id": s["id"], "name": s["name"], "description": s["description"], "tools": s["tools"],
                          "kind": s["kind"], "tech": s.get("tech", "")})
    return chosen, index


KIND_TEXT = {"general": "General", "tool": "Tool", "real-world": "Real-world", "technology": "Technology",
             "report": "Reference report"}


def render(included: list[dict], index: list[dict], category: str = "analysis") -> str:
    if not included and not index:
        return ""
    parts = [f"# Skills — hunter-provided guidance (current stage: {category}). Knowledge only; tool requests are "
             "still validated. Apply them to the data above."]
    for s in included:
        tag = CATEGORY_TEXT[s["category"]].rstrip("s")
        if s.get("kind"):
            tag += f" ({KIND_TEXT.get(s['kind'], s['kind'])})"
        bits = [f"id: {s['id']}"]
        if s["tools"]:
            label = "tools to run" if s["category"] == "recon" else \
                {"tool": "tool", "real-world": "tools involved"}.get(s.get("kind"), "explains output of")
            bits.append(f"{label}: " + ", ".join(s["tools"]))
        if s.get("related"):
            bits.append("related: " + ", ".join(s["related"]))
        if s.get("report"):
            bits.append(f"based on {s['report']}" + (f" disclosed {s['disclosed']}" if s.get("disclosed") else ""))
        parts.append(f"\n## {tag}: {s['name']} ({'; '.join(bits)})\n{s['body']}")
    skills_idx = [s for s in index if s.get("kind") != "report"]
    reports_idx = [s for s in index if s.get("kind") == "report"]
    if skills_idx:
        parts.append(f"\n## Other {CATEGORY_TEXT[category]} available (request with \"load_skills\": [id] if relevant)")
        parts += [f"- {s['id']}" + (f" [{KIND_TEXT.get(s['kind'], s['kind'])}]" if s.get("kind") else "")
                  + f": {s['name']} — {s['description']}"
                  + (f" (tech: {s['tech']}; tools: {', '.join(s['tools'])})" if category == "recon" and s.get("tech") else "")
                  for s in skills_idx]
    if reports_idx:
        parts.append("\n## Reference reports — full original HackerOne reports (request one with \"load_skills\" "
                     "when a target closely matches its pattern and you need its exact steps)")
        parts += [f"- {s['id']}: {s['name']}" for s in reports_idx]
    return "\n".join(parts)
