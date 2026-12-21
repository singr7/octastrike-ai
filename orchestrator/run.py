"""CLI entrypoint: run the LLM-orchestrated assessment.

    python -m orchestrator.run --target http://localhost:3000 \
        --objective "find injection and auth flaws" --max-steps 10

Requires the OctaStrike server running (default :8888) and an LLM key set for the
configured provider (see orchestrator/config.py).
"""

from __future__ import annotations

import argparse
import sys
import uuid

from langchain_core.messages import AIMessage, ToolMessage

from . import config
from .graph import build_graph, initial_state, _text
from .guard import InjectionGuard
from .logging import DecisionLogger


def _print_new(messages, start: int) -> int:
    """Print messages[start:] in a readable form; return new length."""
    for m in messages[start:]:
        if isinstance(m, AIMessage):
            rationale = _text(m.content).strip()
            if rationale:
                print(f"\n🧠 LLM: {rationale}")
            for tc in (m.tool_calls or []):
                print(f"   ➤ decides: {tc['name']}({_fmt_args(tc.get('args', {}))})")
        elif isinstance(m, ToolMessage):
            preview = _text(m.content).strip().replace("\n", " ")
            print(f"   ⚙️  result: {preview[:300]}{'…' if len(preview) > 300 else ''}")
    return len(messages)


def _fmt_args(args: dict) -> str:
    return ", ".join(f"{k}={v!r}" for k, v in args.items() if v not in ("", None, False))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="LLM-orchestrated OctaStrike assessment")
    p.add_argument("--target", required=True, help="Target URL (must be in OCTASTRIKE_SCOPE)")
    p.add_argument("--objective", default="comprehensive web assessment")
    p.add_argument("--max-steps", type=int, default=config.MAX_STEPS)
    p.add_argument("--approve", action="store_true",
                   help="Pause for human approval before each tool call")
    args = p.parse_args(argv)

    require_approval = args.approve or config.REQUIRE_APPROVAL
    run_id = uuid.uuid4().hex[:12]

    print(f"▶ OctaStrike LLM orchestrator  run_id={run_id}")
    print(f"  {config.describe()}")
    print(f"  target={args.target}  objective={args.objective!r}  max_steps={args.max_steps}"
          f"  approval={require_approval}\n")

    logger = DecisionLogger(run_id, args.target, args.objective)
    guard = InjectionGuard(run_id)
    graph = build_graph(logger, guard, require_approval=require_approval)

    cfg = {"configurable": {"thread_id": run_id}}
    state = initial_state(args.target, args.objective, args.max_steps)

    printed = 0
    pending = state
    try:
        while True:
            for event in graph.stream(pending, cfg, stream_mode="values"):
                printed = _print_new(event.get("messages", []), printed)
            snap = graph.get_state(cfg)
            if not snap.next:
                break  # reached END
            # Interrupted before 'act' for approval.
            if require_approval and "act" in snap.next:
                ans = input("\n⏸  Approve this tool call? [y/N] ").strip().lower()
                if ans not in ("y", "yes"):
                    print("✋ Aborted by user before tool execution.")
                    return 2
            pending = None  # resume from checkpoint
    except KeyboardInterrupt:
        print("\n✋ Interrupted.")
        return 130

    final = graph.get_state(cfg).values
    findings = final.get("findings") or "(no report produced)"
    report_path = f"orchestrator_report_{run_id}.md"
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

    print(f"🧾 Decision log: {config.DECISION_LOG}  (steps taken: {final.get('step_count')})")
    print(f"🛡  Security log: {guard.security_log}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
