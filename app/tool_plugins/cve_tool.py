"""Registers the CVE Execution Engine as a testing-phase tool the AI can propose like any other.

Unlike the subprocess tools, the engine runs in-process (app/cve_engine.py): the agent intercepts an approved
`cve-engine` action and calls cve_engine.run(). It appears in the catalog, is validated (scope, known hosts,
options) and approved exactly like a normal testing action, so the human-in-the-loop and policy enforcement are
identical.
"""
from app.tools import ToolSpec


class CveEngine(ToolSpec):
    id, name, category, stage = "cve-engine", "CVE Execution Engine", "CVE validation", 65
    consumes, produces, active, phase = "live", "finding", True, "testing"
    description = ("Correlates the technologies/versions found in recon with known CVEs, finds PoCs/technical detail, "
                   "checks version applicability, and SAFELY validates whether each CVE is actually exploitable on the "
                   "in-scope target (read-only checks with a control request; destructive classes are left for manual "
                   "approval). Give it live in-scope URLs. It only confirms a CVE when a safe check reproduces it on "
                   "the target — a vulnerable version alone is never a confirmation.")
    options = [
        {"key": "level", "label": "Max validation level", "type": "select", "default": "3",
         "choices": [["1", "Passive only (version applicability, no requests)"],
                     ["2", "Non-invasive active (safe HTTP checks)"],
                     ["3", "Safe proof (harmless unique marker where the class allows)"]]},
        {"key": "component", "label": "Only this component (optional, e.g. jquery)", "type": "text", "default": ""},
    ]

    def available(self):
        return True

    def build(self, ctx):  # never reached: the agent runs the engine in-process
        raise ValueError("cve-engine is executed in-process by the agent, not the scan subprocess runner")


TOOLS = [CveEngine()]
