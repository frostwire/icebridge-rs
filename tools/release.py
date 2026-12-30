#!/usr/bin/env python3
# Created by Angel Leon (@gubatron)
"""Release icebridge-rs on every channel: `make release VERSION=0.0.5` shows the plan, GO=1 does it.

The steps are those of frostwire-rlibtorrent's tools/release.py, which also says what to prepare. It must be
checked out next to this repository, or where RLIBTORRENT points. That repository tests the script.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(os.getenv("RLIBTORRENT", ROOT.parent / "frostwire-rlibtorrent")) / "tools"))
from release import Project, command_line  # noqa: E402

command_line(Project(
    root=ROOT, crates=("icebridge-rs",), card="IceBridge", docs="icebridge", module="icebridge", key="icebridge-rs",
    gates=("gates", "msrv")))
