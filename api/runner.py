"""In-memory job runner wrapping the OctaStrike LangGraph orchestrator
and (optionally) PentAGI via its GraphQL API.

Security properties:
- The user's BYOK `api_key` (or Server A `relayToken`) is kept ONLY in a local
  variable on the worker thread for the lifetime of that run — never stored on
  JobRecord, never written to disk, never placed in os.environ, and never logged.
- Tool results emitted to SSE clients are already redacted by OctaStrike.
- PentAGI runs under a strict budget supervisor (cost, tokens, wall-clock,
  tasks, tool calls) and uses its own configured provider key.
"""

from __future__ import annotations

import json
import os
import queue
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from langchain_core.messages import AIMessage, ToolMessage

from orchestrator import config
from orchestrator.artifacts import UNIFIED, comparison_path, report_md_path
from orchestrator.compare import compare_findings
from orchestrator.engines import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    EngineContext,
    EngineResult,
)
from orchestrator.graph import _text, build_graph, initial_state
from orchestrator.guard import InjectionGuard
from orchestrator.logging import DecisionLogger
from orchestrator.reporting import write_report
from orchestrator.run import combined_markdown
from orchestrator.unify import unified_summary

from .models import (
    ArtifactItem,
    EngineLiteral,
    JobCreateRequest,
    JobStatusLiteral,
    JobStatusResponse,
)
from .pentagi_client import run_pentagi_with_budget

_JOB_ID_RE = re.compile(r"^[a-f0-9]{12}$")


def _artifact_specs(job_id: str) -> Dict[str, tuple[str, str, str]]:
    """Strict allowlist mapping filename -> (kind, label, content_type)."""
    return {
        f"orchestrator_report_{job_id}.html": (
            "html",
            "Full HTML Report",
            "text/html; charset=utf-8",
        ),
        f"orchestrator_report_{job_id}.md": (
            "markdown",
            "Combined Report (Markdown)",
            "text/markdown; charset=utf-8",
        ),
        f"orchestrator_report_{job_id}.unified.md": (
            "unified",
            "Unified Executive Summary",
            "text/markdown; charset=utf-8",
        ),
        f"orchestrator_report_{job_id}.comparison.json": (
            "comparison",
            "Cross-Engine Comparison (JSON)",
            "application/json; charset=utf-8",
        ),
        f"orchestrator_report_{job_id}.octastrike.md": (
            "octastrike",
            "OctaStrike Findings (Markdown)",
            "text/markdown; charset=utf-8",
        ),
        f"orchestrator_report_{job_id}.pentagi.md": (
            "pentagi",
            "PentAGI Findings (Markdown)",
            "text/markdown; charset=utf-8",
        ),
        "orchestrator_decisions.jsonl": (
            "decisions",
            "Decision Log (JSONL)",
            "application/x-ndjson; charset=utf-8",
        ),
        "orchestrator_security.jsonl": (
            "security",
            "Security Events Log (JSONL)",
            "application/x-ndjson; charset=utf-8",
        ),
    }


def _extract_jsonl_for_run(src_path: str, dst_path: str, run_id: str) -> int:
    """Copy only JSONL lines matching run_id into the job's isolated artifact folder."""
    if not src_path or not os.path.exists(src_path):
        return 0
    matched: List[str] = []
    with open(src_path, encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if rec.get("run_id") == run_id:
                matched.append(raw)
    if matched:
        with open(dst_path, "w", encoding="utf-8") as out:
            out.write("\n".join(matched) + "\n")
    return len(matched)


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _log_engine_outcome(ctx: EngineContext, result: EngineResult) -> None:
    """Write one summary decision record per engine for multi-engine HTML reports."""
    DecisionLogger(ctx.run_id, ctx.target, ctx.objective, engine=result.engine).log_decision(
        step=result.steps,
        node="engine",
        tool_selected=None,
        tool_args=None,
        llm_rationale=(
            f"{result.engine} finished: {result.status}"
            + (f" — {result.error}" if result.error else "")
        ),
        result={"success": result.ok, "error": result.error},
        engine_outcome={
            "status": result.status,
            "steps": result.steps,
            "error": result.error,
            "metrics": result.extra.get("metrics"),
        },
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_target_scope(target: str) -> None:
    host = (urlparse(target).hostname or "").strip().lower()
    if not host:
        raise ValueError("Target URL must contain a valid hostname.")
    if "*" not in config.SCOPE and host not in config.SCOPE:
        raise ValueError(
            f"Target host '{host}' is not in OCTASTRIKE_SCOPE ({sorted(config.SCOPE)})."
        )


def _validate_llm_base_url(llm_base_url: Optional[str]) -> Optional[str]:
    if not llm_base_url:
        return None
    cleaned = llm_base_url.rstrip("/")
    allowed_prefix = os.environ.get("OCTASTRIKE_ALLOWED_LLM_BASE_URL", "").strip().rstrip("/")
    if allowed_prefix and not cleaned.startswith(allowed_prefix):
        raise ValueError(
            "Requested llm_base_url is not allowed by OCTASTRIKE_ALLOWED_LLM_BASE_URL."
        )
    return cleaned


def _render_simple_html_report(title: str, markdown_body: str) -> str:
    import html as _html

    try:
        import markdown as _md

        body_html = _md.markdown(markdown_body, extensions=["fenced_code", "tables"])
    except Exception:
        body_html = f"<pre>{_html.escape(markdown_body)}</pre>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{_html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.6; max-width: 960px; margin: 2rem auto; padding: 0 1.25rem; color: #1f2937; }}
  h1, h2, h3 {{ color: #111827; }}
  pre {{ background: #f3f4f6; padding: 0.9rem; border-radius: 8px; overflow-x: auto; }}
  code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 4px; font-size: 0.92em; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.7rem; text-align: left; }}
  th {{ background: #f9fafb; }}
  hr {{ border: none; border-top: 1px solid #e5e7eb; margin: 2rem 0; }}
</style>
</head>
<body>
{body_html}
</body>
</html>"""


@dataclass
class JobRecord:
    job_id: str
    target: str
    objective: str
    provider: str
    model: Optional[str]
    max_steps: int
    require_approval: bool
    engine: EngineLiteral = "octastrike"
    llm_base_url: Optional[str] = None
    status: JobStatusLiteral = "queued"
    step_count: int = 0
    error: Optional[str] = None
    report_path: Optional[str] = None
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)
    events: List[Dict[str, Any]] = field(default_factory=list)
    subscribers: List[queue.Queue] = field(default_factory=list)
    approval_event: threading.Event = field(default_factory=threading.Event)
    approval_decision: Optional[bool] = None
    cancel_requested: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def to_response(self) -> JobStatusResponse:
        with self.lock:
            return JobStatusResponse(
                job_id=self.job_id,
                status=self.status,
                engine=self.engine,
                target=self.target,
                objective=self.objective,
                provider=self.provider,
                model=self.model,
                step_count=self.step_count,
                max_steps=self.max_steps,
                require_approval=self.require_approval,
                error=self.error,
                report_ready=bool(self.report_path and os.path.exists(self.report_path)),
                created_at=self.created_at,
                updated_at=self.updated_at,
            )

    def emit(self, event_type: str, payload: Dict[str, Any]) -> None:
        event = {
            "type": event_type,
            "timestamp": _utc_now(),
            **payload,
        }
        with self.lock:
            self.events.append(event)
            self.updated_at = event["timestamp"]
            subs = list(self.subscribers)
        for sub in subs:
            try:
                sub.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=500)
        with self.lock:
            for ev in self.events:
                try:
                    q.put_nowait(ev)
                except queue.Full:
                    break
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)


class JobManager:
    def __init__(self, reports_dir: str = "runs") -> None:
        self._jobs: Dict[str, JobRecord] = {}
        self._lock = threading.Lock()
        self._reports_dir = reports_dir

    def get(self, job_id: str) -> Optional[JobRecord]:
        with self._lock:
            return self._jobs.get(job_id)

    def _job_dir(self, job_id: str) -> Optional[str]:
        if not _JOB_ID_RE.match(job_id):
            return None
        path = os.path.join(self._reports_dir, job_id)
        if not os.path.isdir(path):
            return None
        return path

    def list_artifacts(self, job_id: str) -> Optional[List[ArtifactItem]]:
        out_dir = self._job_dir(job_id)
        if not out_dir:
            return None
        items: List[ArtifactItem] = []
        for name, (kind, label, content_type) in _artifact_specs(job_id).items():
            full_path = os.path.join(out_dir, name)
            if os.path.isfile(full_path):
                items.append(
                    ArtifactItem(
                        name=name,
                        kind=kind,
                        label=label,
                        content_type=content_type,
                        size_bytes=os.path.getsize(full_path),
                    )
                )
        return items

    def resolve_artifact(self, job_id: str, filename: str) -> Optional[tuple[str, str]]:
        """Return (absolute_path, content_type) if filename is allowlisted and exists."""
        out_dir = self._job_dir(job_id)
        if not out_dir:
            return None
        spec = _artifact_specs(job_id).get(filename)
        if not spec:
            return None
        base_real = os.path.realpath(out_dir)
        target_real = os.path.realpath(os.path.join(out_dir, filename))
        if not target_real.startswith(base_real + os.sep) or not os.path.isfile(target_real):
            return None
        return target_real, spec[2]

    def start(self, req: JobCreateRequest) -> JobRecord:
        target = str(req.target)
        _validate_target_scope(target)
        llm_base_url = _validate_llm_base_url(
            str(req.llm_base_url) if req.llm_base_url else None
        )

        if req.engine in ("octastrike", "both") and not req.api_key:
            raise ValueError("api_key (or relay token) is required for octastrike/both engines.")

        ephemeral_api_key = req.api_key.get_secret_value() if req.api_key else ""
        job_id = uuid.uuid4().hex[:12]

        record = JobRecord(
            job_id=job_id,
            target=target,
            objective=req.objective,
            provider=req.provider,
            model=req.model,
            max_steps=req.max_steps,
            require_approval=req.require_approval,
            engine=req.engine,
            llm_base_url=llm_base_url,
        )
        with self._lock:
            self._jobs[job_id] = record

        record.emit("status", {"status": "queued", "engine": req.engine, "step_count": 0})

        thread = threading.Thread(
            target=self._run_job,
            args=(record, ephemeral_api_key),
            daemon=True,
            name=f"octastrike-job-{job_id}",
        )
        thread.start()
        return record

    def approve(self, job_id: str, approved: bool) -> bool:
        job = self.get(job_id)
        if not job:
            return False
        with job.lock:
            if job.status != "awaiting_approval":
                return False
            job.approval_decision = approved
            job.approval_event.set()
        return True

    def cancel(self, job_id: str) -> bool:
        job = self.get(job_id)
        if not job:
            return False
        with job.lock:
            job.cancel_requested = True
            job.approval_decision = False
            job.approval_event.set()
        return True

    def _run_octastrike(self, job: JobRecord, api_key: str) -> tuple[str, int, Optional[str]]:
        logger = DecisionLogger(job.job_id, job.target, job.objective)
        guard = InjectionGuard(job.job_id)
        graph = build_graph(
            logger,
            guard,
            require_approval=job.require_approval,
            provider=job.provider,
            model=job.model,
            api_key=api_key,
            base_url=job.llm_base_url,
        )

        cfg = {"configurable": {"thread_id": job.job_id}}
        pending: Any = initial_state(job.target, job.objective, job.max_steps)
        seen = 0

        while True:
            if job.cancel_requested:
                return "", job.step_count, "Cancelled by user."

            for state in graph.stream(pending, cfg, stream_mode="values"):
                messages = state.get("messages", [])
                step_count = int(state.get("step_count") or 0)
                with job.lock:
                    job.step_count = step_count

                for msg in messages[seen:]:
                    if isinstance(msg, AIMessage):
                        rationale = _text(msg.content).strip()
                        tool_calls = [
                            {"name": tc.get("name"), "args": tc.get("args", {})}
                            for tc in (msg.tool_calls or [])
                        ]
                        job.emit(
                            "plan",
                            {
                                "engine": "octastrike",
                                "step_count": step_count,
                                "rationale": rationale,
                                "tool_calls": tool_calls,
                            },
                        )
                    elif isinstance(msg, ToolMessage):
                        preview = _text(msg.content).strip()
                        job.emit(
                            "tool_result",
                            {
                                "engine": "octastrike",
                                "step_count": step_count,
                                "tool": getattr(msg, "name", None),
                                "preview": preview[:1500],
                            },
                        )
                seen = len(messages)

                if job.cancel_requested:
                    return "", job.step_count, "Cancelled by user."

            snap = graph.get_state(cfg)
            if not snap.next:
                break

            if job.require_approval and "act" in snap.next:
                with job.lock:
                    job.approval_event.clear()
                    job.approval_decision = None
                    job.status = "awaiting_approval"
                job.emit(
                    "approval_required",
                    {
                        "engine": "octastrike",
                        "status": "awaiting_approval",
                        "step_count": job.step_count,
                    },
                )
                job.approval_event.wait()
                if job.cancel_requested or job.approval_decision is not True:
                    return "", job.step_count, "Aborted at approval step."
                with job.lock:
                    job.status = "running"
                job.emit(
                    "status",
                    {"engine": "octastrike", "status": "running", "step_count": job.step_count},
                )

            pending = None

        final_values = graph.get_state(cfg).values
        findings = final_values.get("findings") or "(no report produced)"
        step_count = int(final_values.get("step_count") or job.step_count)
        return findings, step_count, None

    def _run_job(self, job: JobRecord, api_key: str) -> None:
        security_log_src = os.environ.get("OCTASTRIKE_SECURITY_LOG", "orchestrator_security.jsonl")
        temp_cwd_files: List[str] = []
        try:
            with job.lock:
                job.status = "running"
            job.emit("status", {"status": "running", "engine": job.engine, "step_count": 0})

            out_dir = os.path.join(self._reports_dir, job.job_id)
            os.makedirs(out_dir, exist_ok=True)

            ctx = EngineContext(
                run_id=job.job_id,
                target=job.target,
                objective=job.objective,
                max_steps=job.max_steps,
                require_approval=job.require_approval,
            )

            results: List[EngineResult] = []
            octastrike_md = ""
            pentagi_md = ""
            step_count = 0
            multi = job.engine == "both"

            # 1) OctaStrike engine
            if job.engine in ("octastrike", "both"):
                try:
                    octastrike_md, step_count, cancel_msg = self._run_octastrike(job, api_key)
                    if cancel_msg:
                        self._finish(job, "cancelled", cancel_msg)
                        return
                    _write_text(
                        os.path.join(out_dir, f"orchestrator_report_{job.job_id}.octastrike.md"),
                        octastrike_md,
                    )
                    res = EngineResult(
                        engine="octastrike",
                        status=STATUS_COMPLETED,
                        findings_md=octastrike_md,
                        steps=step_count,
                    )
                except Exception as exc:  # noqa: BLE001 - continue to other engine on multi-engine run
                    safe_err = str(exc)
                    if api_key and api_key in safe_err:
                        safe_err = safe_err.replace(api_key, "[REDACTED_API_KEY]")
                    res = EngineResult(engine="octastrike", status=STATUS_FAILED, error=safe_err)
                    job.emit(
                        "engine_error",
                        {"engine": "octastrike", "error": safe_err, "step_count": step_count},
                    )
                    if not multi:
                        raise
                results.append(res)
                if multi:
                    _log_engine_outcome(ctx, res)

            # 2) PentAGI engine
            if job.engine in ("pentagi", "both"):
                if job.cancel_requested:
                    self._finish(job, "cancelled", "Cancelled by user.")
                    return
                try:
                    _, pentagi_md, stats = run_pentagi_with_budget(
                        target=job.target,
                        objective=job.objective,
                        preferred_provider=job.provider,
                        emit=job.emit,
                        is_cancelled=lambda: job.cancel_requested,
                    )
                    if job.cancel_requested:
                        self._finish(job, "cancelled", "Cancelled by user.")
                        return
                    _write_text(
                        os.path.join(out_dir, f"orchestrator_report_{job.job_id}.pentagi.md"),
                        pentagi_md,
                    )
                    res = EngineResult(
                        engine="pentagi",
                        status=STATUS_COMPLETED,
                        findings_md=pentagi_md,
                        steps=int(stats.get("toolcalls", 0) or 0) if isinstance(stats, dict) else 0,
                        extra={"metrics": stats} if isinstance(stats, dict) else {},
                    )
                except Exception as exc:  # noqa: BLE001 - continue if other engine succeeded
                    safe_err = str(exc)
                    if api_key and api_key in safe_err:
                        safe_err = safe_err.replace(api_key, "[REDACTED_API_KEY]")
                    res = EngineResult(engine="pentagi", status=STATUS_FAILED, error=safe_err)
                    job.emit(
                        "engine_error",
                        {"engine": "pentagi", "error": safe_err, "step_count": step_count},
                    )
                    if not multi:
                        raise
                results.append(res)
                if multi:
                    _log_engine_outcome(ctx, res)

            if job.cancel_requested:
                self._finish(job, "cancelled", "Cancelled by user.")
                return

            succeeded = [r for r in results if r.ok]
            if not succeeded:
                combined_err = "; ".join(f"{r.engine}: {r.error}" for r in results if r.error)
                self._finish(job, "failed", combined_err or "No engine produced findings.")
                return

            # 3) Write per-job Markdown / unified / comparison artifacts
            def _stage_cwd(filename: str, content: str) -> None:
                _write_text(os.path.join(out_dir, filename), content)
                if not os.path.exists(filename):
                    _write_text(filename, content)
                    temp_cwd_files.append(filename)

            if multi:
                for r in succeeded:
                    if r.findings_md:
                        _stage_cwd(report_md_path(job.job_id, r.engine), r.findings_md)

                unified_text: Optional[str] = None
                comparison_obj: Optional[Dict[str, Any]] = None
                if api_key:
                    job.emit(
                        "status",
                        {"status": "running", "engine": "combined", "step_count": step_count, "phase": "unify"},
                    )
                    unified_text = unified_summary(
                        ctx,
                        results,
                        provider=job.provider,
                        model=job.model,
                        api_key=api_key,
                        base_url=job.llm_base_url,
                    )
                    if unified_text:
                        _stage_cwd(report_md_path(job.job_id, UNIFIED), unified_text)

                    job.emit(
                        "status",
                        {"status": "running", "engine": "combined", "step_count": step_count, "phase": "compare"},
                    )
                    comparison_obj = compare_findings(
                        ctx,
                        results,
                        provider=job.provider,
                        model=job.model,
                        api_key=api_key,
                        base_url=job.llm_base_url,
                    )
                else:
                    comparison_obj = {
                        "engines": [r.engine for r in results],
                        "rows": [],
                        "narrative": "",
                        "extracted": [],
                        "skipped": "no orchestrator LLM key provided for comparison extraction",
                    }

                _stage_cwd(
                    comparison_path(job.job_id),
                    json.dumps(comparison_obj, indent=2, ensure_ascii=False),
                )
                combined_md = combined_markdown(ctx, results, unified_text, comparison_obj)
                _stage_cwd(report_md_path(job.job_id), combined_md)

                try:
                    report_out = write_report(job.job_id, output_dir=out_dir)
                    html_path = report_out["html"]
                except Exception:
                    html_path = os.path.join(out_dir, f"orchestrator_report_{job.job_id}.html")
                    html_doc = _render_simple_html_report(
                        f"Combined Report — {job.job_id}", combined_md
                    )
                    _write_text(html_path, html_doc)
            elif job.engine == "octastrike":
                _stage_cwd(report_md_path(job.job_id), octastrike_md)
                try:
                    report_out = write_report(job.job_id, output_dir=out_dir)
                    html_path = report_out["html"]
                except Exception:
                    html_path = os.path.join(out_dir, f"orchestrator_report_{job.job_id}.html")
                    html_doc = _render_simple_html_report(
                        f"OctaStrike Report — {job.job_id}", octastrike_md
                    )
                    _write_text(html_path, html_doc)
            else:
                _stage_cwd(report_md_path(job.job_id), pentagi_md)
                html_path = os.path.join(out_dir, f"orchestrator_report_{job.job_id}.html")
                html_doc = _render_simple_html_report(
                    f"PentAGI Report — {job.job_id}", pentagi_md
                )
                _write_text(html_path, html_doc)

            # 4) Snapshot per-job JSONL logs into runs/<job_id>/
            _extract_jsonl_for_run(
                config.DECISION_LOG,
                os.path.join(out_dir, "orchestrator_decisions.jsonl"),
                job.job_id,
            )
            _extract_jsonl_for_run(
                security_log_src,
                os.path.join(out_dir, "orchestrator_security.jsonl"),
                job.job_id,
            )

            with job.lock:
                job.step_count = step_count
                job.report_path = html_path
                job.status = "completed"

            job.emit(
                "completed",
                {
                    "status": "completed",
                    "engine": job.engine,
                    "step_count": step_count,
                    "report_ready": True,
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface safe error message
            message = str(exc)
            if api_key and api_key in message:
                message = message.replace(api_key, "[REDACTED_API_KEY]")
            self._finish(job, "failed", message)
        finally:
            for tmp_path in temp_cwd_files:
                try:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except OSError:
                    pass
            api_key = ""

    def _finish(self, job: JobRecord, status: JobStatusLiteral, error: Optional[str]) -> None:
        with job.lock:
            job.status = status
            job.error = error
        job.emit("status", {"status": status, "error": error, "step_count": job.step_count})


def format_sse(event: Dict[str, Any]) -> str:
    return f"data: {json.dumps(event)}\n\n"
