# Writing skills

A skill is a Markdown file in `data/skills/<category>/` with a front-matter header. The AI's current stage picks
the category:

- `recon` is used in the AI Recon stage;
- `analysis` is used in the Analysis stage;
- `testing` is used in the Testing stage.

```markdown
---
name: Exposed debug logs on IIS/ASP.NET
description: trace.axd / elmah.axd and friends leaking requests and stack traces
triggers: asp.net, iis, x-aspnet-version
tools: ffuf-exposure, nuclei-analysis
always: false
kind: real-world
related: rs-aspnet-trace-axd
source: https://hackerone.com/reports/<public report id>
---
## Select this skill when
…
## Run the same methodology
1. …
## Look for
- …
## Hand-off
What to pass to Analysis/Testing.
```

| Key | Meaning |
|---|---|
| `triggers` | comma-separated words; if they appear in the collected data the skill becomes relevant (real-world skills need ≥ 2 hits) |
| `tools` | the tools the skill uses. In Testing, a tool skill loads whenever that tool is planned |
| `always` | `true` = always loaded for its category (keep these short) |
| `kind` | `general`, `tool`, `real-world`, `technology` |
| `related` | other skill ids that are loaded together with this one |
| `source` | where the methodology comes from. For real-world skills, **link a publicly disclosed report** |

Loading order, within a per-category size budget:
1. always-on skills;
2. skills the AI asked for (`load_skills`);
3. tool skills for the planned tools;
4. related skills;
5. trigger matches.

Everything else is listed by name, so the AI can request it. In Recon, at most 5 trigger-matched methodology
skills auto-load.

Guidelines:
- Summarize public disclosures **in your own words** and link the source. Never paste private or undisclosed reports.
- Keep instructions concrete: the tool, its options, what to look for, and what counts as a false positive.
- Stay within ReconAI's scope: public, unauthenticated content, and no destructive or state-changing steps.
- Avoid ` #` inside front-matter values: the parser treats it as a comment.

You can also create and edit skills from the dashboard (**Skills** page).
