# Contributing

Thanks for helping! Useful contributions:

- **Tools.** New `ToolSpec` plugins; see [docs/ADDING_TOOLS.md](docs/ADDING_TOOLS.md).
- **Skills** built from **publicly disclosed** reports, summarized in your own words, with the source linked; see
  [docs/SKILLS.md](docs/SKILLS.md).
- **CVE knowledge base entries** (`data/cve-kb.json`) with accurate version ranges and *read-only* safe checks.
  Never add exploit code.
- **Dashboard (`static/app.js`)** improvements: Vue 3 global build, no build step.
- **Bug fixes**, with a test in `tests/` when possible.

## Workflow

```bash
./install.sh --no-tools
./venv/bin/pip install -r requirements-dev.txt
./venv/bin/python -m pytest -q        # must pass, no network needed
```

Keep pull requests focused. Explain what changed and why, and how you tested it.

## Ground rules

- Every change must keep the safety properties:
  - scope is enforced in code before every request;
  - AI proposals are validated;
  - there are no destructive or state-changing actions by default;
  - there are no authentication-flow targets.
- Never commit secrets, real program data, scan output, or private/undisclosed reports.
- Test only against systems you are authorized to test. The bundled tests use local labs on 127.0.0.1.
