# Adding a tool

Tools are `ToolSpec` subclasses. Put a module in `app/tool_plugins/` that defines `TOOLS = [...]`, and it is
loaded at start. A plugin that fails to import is skipped and logged; it never stops the app.

```python
from app.tools import Invocation, ToolSpec, _hdr_flags, binary, finding, rec


class MyScanner(ToolSpec):
    id, name, category, stage = "myscanner", "My scanner", "Misconfiguration", 45
    consumes, produces, active, phase = "live", "finding", True, "recon"   # phase "testing" = test plans only
    description = "One paragraph the AI reads to decide when to use this tool."
    options = [
        {"key": "max_targets", "label": "Max URLs", "type": "number", "default": 20, "min": 1, "max": 200},
        {"key": "deep", "label": "Deep mode", "type": "bool", "default": False},
    ]

    def build(self, ctx):
        cmd = [binary("myscanner"), "-json", "-rate", str(ctx.rate_limit)] + _hdr_flags("-H", ctx.headers)
        if self.opt(ctx, "deep"):
            cmd.append("-deep")
        return [Invocation(cmd, stdin="\n".join(ctx.inputs[: self.opt(ctx, "max_targets")]))]

    def parse_line(self, line, inv):
        import json
        try:
            j = json.loads(line)
        except ValueError:
            return []
        return [finding(self.id, j["id"], j["url"], j["title"], j.get("severity", "info"), j.get("evidence", ""))]


TOOLS = [MyScanner()]
```

Contract:

- **`consumes`** says which pool feeds the tool: `roots`, `hosts`, `live` or `js`. The engine passes only inputs
  that are in scope (for active tools) into `ctx.inputs`.
- **Respect `ctx.rate_limit` and `ctx.headers`.** They come from the scan settings and the program policy.
- **`options`** are the only keys the AI may set. Numbers are clamped to `min`/`max`, and `select` values must be
  one of the `choices`.
- **`phase = "testing"`** makes the tool usable only in approved test plans. Add a Testing skill for it.
- For tools written in Python, subclass `PyHelper` and put a stdlib-only script in `app/helpers/` that prints JSON
  lines (see `app/helpers/corscheck.py`). Use `helpers.common.Fetcher` so the rate limit and headers apply.
- Install the binary into `tools/` (or anywhere on `PATH`). Add it to `install.sh` if it should be installed by
  default.
