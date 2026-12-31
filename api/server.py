"""FastAPI Job Gateway server for OctaStrike AI.

Run alongside hexstrike_server.py (which stays bound to 127.0.0.1:8888):
    export OCTASTRIKE_SERVICE_TOKEN="replace-with-long-random-secret"
    export OCTASTRIKE_SCOPE="localhost,127.0.0.1,staging.example.com"
    uvicorn api.server:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import asyncio
import queue
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse, StreamingResponse

from .auth import verify_service_token
from .models import (
    ApproveRequest,
    ArtifactListResponse,
    JobCreateRequest,
    JobCreateResponse,
    JobStatusResponse,
)
from .pentagi_client import PentAGIClient
from .runner import JobManager, format_sse

app = FastAPI(
    title="OctaStrike AI Job Gateway",
    version="1.0.0",
    description="Authenticated async job API for the independent OctaStrike UI.",
)

jobs = JobManager()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post(
    "/api/v1/jobs",
    response_model=JobCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_service_token)],
)
def create_job(req: JobCreateRequest) -> JobCreateResponse:
    try:
        record = jobs.start(req)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return JobCreateResponse(job_id=record.job_id, status=record.status, engine=record.engine)


@app.get(
    "/api/v1/pentagi/check",
    dependencies=[Depends(verify_service_token)],
)
def pentagi_preflight() -> dict:
    """Zero-cost preflight check against PentAGI GraphQL API."""
    return PentAGIClient().preflight()


@app.get(
    "/api/v1/jobs/{job_id}",
    response_model=JobStatusResponse,
    dependencies=[Depends(verify_service_token)],
)
def get_job(job_id: str) -> JobStatusResponse:
    record = jobs.get(job_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    return record.to_response()


@app.get(
    "/api/v1/jobs/{job_id}/events",
    dependencies=[Depends(verify_service_token)],
)
async def stream_job_events(job_id: str) -> StreamingResponse:
    record = jobs.get(job_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")

    sub = record.subscribe()

    async def event_generator() -> AsyncGenerator[str, None]:
        try:
            while True:
                try:
                    event = await asyncio.to_thread(sub.get, True, 15.0)
                    yield format_sse(event)
                    if event.get("status") in ("completed", "failed", "cancelled"):
                        break
                except queue.Empty:
                    yield ": keepalive\n\n"
                    if record.to_response().status in ("completed", "failed", "cancelled"):
                        break
        finally:
            record.unsubscribe(sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post(
    "/api/v1/jobs/{job_id}/approve",
    dependencies=[Depends(verify_service_token)],
)
def approve_job(job_id: str, body: ApproveRequest) -> dict:
    if not jobs.get(job_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    if not jobs.approve(job_id, body.approved):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Job is not currently awaiting approval.",
        )
    return {"job_id": job_id, "approved": body.approved}


@app.post(
    "/api/v1/jobs/{job_id}/cancel",
    dependencies=[Depends(verify_service_token)],
)
def cancel_job(job_id: str) -> dict:
    if not jobs.cancel(job_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    return {"job_id": job_id, "status": "cancelling"}


@app.get(
    "/api/v1/jobs/{job_id}/report.html",
    dependencies=[Depends(verify_service_token)],
)
def get_job_report(job_id: str) -> FileResponse:
    record = jobs.get(job_id)
    if record and record.to_response().report_ready and record.report_path:
        return FileResponse(
            record.report_path,
            media_type="text/html; charset=utf-8",
            filename=f"octastrike_report_{job_id}.html",
        )
    resolved = jobs.resolve_artifact(job_id, f"orchestrator_report_{job_id}.html")
    if resolved:
        path, media_type = resolved
        return FileResponse(
            path,
            media_type=media_type,
            filename=f"orchestrator_report_{job_id}.html",
        )
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="HTML report is not ready yet.",
    )


@app.get(
    "/api/v1/jobs/{job_id}/artifacts",
    response_model=ArtifactListResponse,
    dependencies=[Depends(verify_service_token)],
)
def list_job_artifacts(job_id: str) -> ArtifactListResponse:
    artifacts = jobs.list_artifacts(job_id)
    if artifacts is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Job artifacts not found.",
        )
    return ArtifactListResponse(job_id=job_id, artifacts=artifacts)


@app.get(
    "/api/v1/jobs/{job_id}/artifacts/{filename}",
    dependencies=[Depends(verify_service_token)],
)
def get_job_artifact(job_id: str, filename: str) -> FileResponse:
    resolved = jobs.resolve_artifact(job_id, filename)
    if not resolved:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found or not allowed.",
        )
    path, media_type = resolved
    return FileResponse(path, media_type=media_type, filename=filename)
