"""File names of a run's report artifacts, and a Markdown helper shared by the
run loop and the report renderer.

    orchestrator_report_<run>.md            the report (combined, in multi-engine runs)
    orchestrator_report_<run>.<engine>.md   one engine's findings (multi-engine runs)
    orchestrator_report_<run>.unified.md    unified executive summary (multi-engine runs)
    orchestrator_report_<run>.comparison.json  cross-engine findings comparison (multi-engine)
"""

from __future__ import annotations

import re
from typing import Optional

UNIFIED = "unified"
COMPARISON = "comparison"

#: ``engine`` value on records about the run as a whole (e.g. the unify step).
COMBINED = "combined"

#: Engine assumed for records written before the ``engine`` field existed.
DEFAULT_ENGINE = "octastrike"


def report_md_path(run_id: str, part: Optional[str] = None) -> str:
    """Path of the run's report, or of one part of it (an engine name or 'unified')."""
    return f"orchestrator_report_{run_id}{'.' + part if part else ''}.md"


def comparison_path(run_id: str) -> str:
    return f"orchestrator_report_{run_id}.{COMPARISON}.json"


_FENCE = re.compile(r"^\s*(```|~~~)")


def demote_headings(md: str, levels: int = 1) -> str:
    """Push Markdown headings down `levels` (outside code fences, capped at h6) so
    a sub-report nests under the section it is placed in."""
    out, in_fence = [], False
    for line in md.splitlines():
        if _FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence and line.startswith("#"):
            hashes = len(line) - len(line.lstrip("#"))
            rest = line[hashes:]
            if hashes <= 6 and (not rest or rest[0] == " "):
                line = "#" * min(6, hashes + levels) + rest
        out.append(line)
    return "\n".join(out)
