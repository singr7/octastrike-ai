"""CLI entry point: `python -m orchestrator.report [--run <id>] [--pdf]`.

Thin wrapper around orchestrator.reporting so the report generator has a short,
memorable command. Regenerates the HTML/PDF report from existing run artifacts
without re-running the LLM.
"""

from .reporting import main

if __name__ == "__main__":
    raise SystemExit(main())
