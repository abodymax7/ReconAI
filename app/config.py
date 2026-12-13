"""Static configuration: paths, tool binaries, defaults."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("RECONAI_DATA", BASE_DIR / "data"))
SCANS_DIR = DATA_DIR / "scans"
DB_PATH = DATA_DIR / "reconai.db"
STATIC_DIR = BASE_DIR / "static"

# Where the external tools live. install.sh puts (or links) every binary into ./tools and clones source-only tools
# (SecretFinder) into ./tools/src. Anything not found there is looked up on PATH.
TOOLS_DIR = Path(os.environ.get("RECONAI_TOOLS", BASE_DIR / "tools"))
SRC_DIR = Path(os.environ.get("RECONAI_SRC", TOOLS_DIR / "src"))
WORDLISTS_DIR = Path(os.environ.get("RECONAI_WORDLISTS", BASE_DIR / "wordlists"))

MAX_CONCURRENT_SCANS = int(os.environ.get("RECONAI_MAX_SCANS", "2"))
SESSION_DAYS = 14

DEFAULT_AI_MODEL = "claude-opus-5-5"

for d in (DATA_DIR, SCANS_DIR, WORDLISTS_DIR / "custom"):
    d.mkdir(parents=True, exist_ok=True)
