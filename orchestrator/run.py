"""CLI entrypoint: run the LLM-orchestrated assessment.

    python -m orchestrator.run --target http://localhost:3000 \
        --objective "find injection and auth flaws" --max-steps 10 \
        [--engine octastrike|pentagi|both]

The default engine, ``octastrike``, requires the OctaStrike server running
(default :8888) and an LLM key set for the configured provider (see
orchestrator/config.py). ``both`` runs octastrike then pentagi on the same
target/objective under one run_id; if one engine fails, the other is still
reported. ``pentagi`` drives a PentAGI flow over its GraphQL API under a budget
supervisor (PENTAGI_* env vars; see orchestrator/README.md).
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from typing import Any, Dict, List, Optional

from . import config
from .artifacts import UNIFIED, comparison_path, demote_headings, report_md_path
from .engines import (
    DEFAULT_ENGINE, ENGINE_CHOICES, STATUS_ABORTED, STATUS_FAILED, STATUS_INTERRUPTED,
    EngineContext, EngineNotImplemented, EngineResult, display_name, engines_for,
    get_engine,
)
from .logging import DecisionLogger

# Exit codes (unchanged from the pre-engine CLI).
EXIT_OK = 0          # at least one engine produced findings
EXIT_FAILED = 1      # no engine produced findings
EXIT_ABORTED = 2     # approval declined
EXIT_INTERRUPTED = 130


def _run_engine(name: str, ctx: EngineContext) -> EngineResult:
    """Resolve and run one engine; an engine that can't be built is a failed result."""
    try:
        engine = get_engine(name)
    except EngineNotImplemented as exc:
        return EngineResult(name, STATUS_FAILED, error=str(exc))
    try:
        return engine.run(ctx)
    except KeyboardInterrupt:
        print("\n✋ Interrupted.")
        return EngineResult(name, STATUS_INTERRUPTED)
    except Exception as exc:  # noqa: BLE001 - engines shouldn't raise; contain it if one does
        return EngineResult(name, STATUS_FAILED, error=f"{type(exc).__name__}: {exc}")


def _log_engine_outcome(ctx: EngineContext, result: EngineResult) -> None:
    """Multi-engine runs: one decision record per engine saying how it ended, so
    the audit trail shows an engine that failed even when it logged nothing else."""
    DecisionLogger(ctx.run_id, ctx.target, ctx.objective, engine=result.engine).log_decision(
        step=result.steps, node="engine", tool_selected=None, tool_args=None,
        llm_rationale=(f"{display_name(result.engine)} finished: {result.status}"
                       + (f" — {result.error}" if result.error else "")),
        result={"success": result.ok, "error": result.error},
        engine_outcome={"status": result.status, "steps": result.steps,
                        "error": result.error, "metrics": result.extra.get("metrics")},
    )


def combined_markdown(ctx: EngineContext, results: List[EngineResult],
                      unified: Optional[str] = None,
                      comparison: Optional[Dict[str, Any]] = None) -> str:
    """One Markdown report covering several engines (S4 makes the HTML engine-aware)."""
    lines = [
        "# Combined Assessment Report", "",
        f"- **Target:** {ctx.target}",
        f"- **Objective:** {ctx.objective}",
        f"- **Run:** {ctx.run_id}", "",
        "| Engine | Outcome | Steps | Note |",
        "|---|---|---|---|",
    ]
    for r in results:
        note = (r.error or "").replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {display_name(r.engine)} | {r.status} | {r.steps} | {note or '—'} |")
    lines += ["", "## Unified Executive Summary", "",
              unified or "_Unified summary unavailable (no engine findings, or the LLM "
                         "call failed); see the per-engine sections below._"]
    if comparison is not None:
        from .compare import comparison_markdown
        lines += ["", "## Cross-Engine Findings Comparison", "",
                  comparison_markdown(comparison)]
    for r in results:
        lines += ["", f"## {display_name(r.engine)}", ""]
        if r.ok and r.findings_md:
            lines.append(demote_headings(r.findings_md, 2))
        else:
            lines.append(f"_No findings from this engine ({r.status})"
                         f"{': ' + r.error if r.error else ''}._")
    return "\n".join(lines) + "\n"


def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="LLM-orchestrated OctaStrike assessment")
    p.add_argument("--target", required=True, help="Target URL (must be in OCTASTRIKE_SCOPE)")
    p.add_argument("--objective", default="comprehensive web assessment")
    p.add_argument("--max-steps", type=int, default=config.MAX_STEPS)
    p.add_argument("--approve", action="store_true",
                   help="Pause for human approval before each tool call")
    p.add_argument("--engine", choices=ENGINE_CHOICES, default=DEFAULT_ENGINE,
                   help=f"Assessment engine, or 'both' (default {DEFAULT_ENGINE})")
    args = p.parse_args(argv)

    names = engines_for(args.engine)
    multi = len(names) > 1
    if not multi:
        # A lone engine that isn't built yet: fail fast, before minting a run.
        try:
            get_engine(names[0])
        except EngineNotImplemented as exc:
            print(f"✗ {exc}", file=sys.stderr)
            return EXIT_FAILED

    require_approval = args.approve or config.REQUIRE_APPROVAL
    run_id = uuid.uuid4().hex[:12]

    print(f"▶ OctaStrike LLM orchestrator  run_id={run_id}  engine={args.engine}")
    print(f"  {config.describe()}")
    if "pentagi" in names:
        print(f"  {config.describe_pentagi()}")
    print(f"  target={args.target}  objective={args.objective!r}  max_steps={args.max_steps}"
          f"  approval={require_approval}\n")

    ctx = EngineContext(run_id=run_id, target=args.target, objective=args.objective,
                        max_steps=args.max_steps, require_approval=require_approval)

    results: List[EngineResult] = []
    for name in names:
        if multi:
            print(f"\n{'─' * 70}\n▶ Engine: {display_name(name)}\n{'─' * 70}")
        result = _run_engine(name, ctx)
        results.append(result)
        if multi:
            _log_engine_outcome(ctx, result)
        # A human stop ends the whole run, not just this engine.
        if result.status == STATUS_ABORTED:
            return EXIT_ABORTED
        if result.status == STATUS_INTERRUPTED:
            return EXIT_INTERRUPTED
        if not result.ok:
            print(f"\n✗ engine {result.engine} failed: {result.error}", file=sys.stderr)
            if multi:
                print("  continuing with the remaining engine(s)", file=sys.stderr)

    succeeded = [r for r in results if r.ok]
    if not succeeded:
        return EXIT_FAILED

    if multi:
        for r in succeeded:
            if r.findings_md:
                _write(report_md_path(run_id, r.engine), r.findings_md)
        from .unify import unified_summary
        print("\n▶ Writing the unified executive summary across engines…")
        unified = unified_summary(ctx, results)
        if unified:
            _write(report_md_path(run_id, UNIFIED), unified)
        from .compare import compare_findings
        print("▶ Comparing findings across engines…")
        comparison = compare_findings(ctx, results)
        _write(comparison_path(run_id), json.dumps(comparison, indent=2, ensure_ascii=False))
        findings = combined_markdown(ctx, results, unified, comparison)
    else:
        findings = results[0].findings_md or "(no report produced)"
    report_path = report_md_path(run_id)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(findings)

    print("\n" + "=" * 70)
    print(findings)
    print("=" * 70)
    print(f"\n📝 Report (Markdown): {report_path}")

    # Also emit the print-ready HTML report (executive summary + findings +
    # Annexure A/B). Never fatal to a run: a rendering hiccup must not lose
    # the assessment artifacts already written above.
    try:
        from .reporting import write_report
        out = write_report(run_id)
        print(f"🖨  Report (HTML):     {out['html']}")
    except Exception as exc:  # noqa: BLE001 - reporting is best-effort
        print(f"ℹ️  HTML report skipped ({exc}); "
              f"regenerate later with: python -m orchestrator.report --run {run_id}")

    steps = ", ".join(f"{r.engine}={r.steps}" for r in results) if multi else results[0].steps
    print(f"🧾 Decision log: {config.DECISION_LOG}  (steps taken: {steps})")
    for log_path in dict.fromkeys(r.extra.get("security_log") for r in results):
        if log_path:
            print(f"🛡  Security log: {log_path}")
    if multi and len(succeeded) < len(results):
        failed = ", ".join(display_name(r.engine) for r in results if not r.ok)
        print(f"⚠️  Partial run: no findings from {failed} (see the report's engine table)")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
