"""Pydantic request/response schemas for the Job Gateway."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, HttpUrl, SecretStr


JobStatusLiteral = Literal[
    "queued",
    "running",
    "awaiting_approval",
    "completed",
    "failed",
    "cancelled",
]

EngineLiteral = Literal["octastrike", "pentagi", "both"]


class JobCreateRequest(BaseModel):
    target: HttpUrl = Field(..., description="Target URL to assess (must be in OCTASTRIKE_SCOPE).")
    objective: str = Field(
        default="comprehensive web assessment",
        min_length=3,
        max_length=2000,
    )
    engine: EngineLiteral = Field(
        default="octastrike",
        description="Execution engine: octastrike, pentagi, or both.",
    )
    max_steps: int = Field(default=12, ge=1, le=50)
    require_approval: bool = Field(default=False)
    provider: Literal["anthropic", "openai"] = Field(default="anthropic")
    model: Optional[str] = Field(default=None, max_length=120)
    # SecretStr prevents accidental exposure in logs, repr(), or tracebacks.
    # Optional when engine == "pentagi" (PentAGI uses its own configured provider key).
    api_key: Optional[SecretStr] = Field(
        default=None,
        description="Ephemeral BYOK LLM API key or short-lived relay token (never persisted).",
    )
    llm_base_url: Optional[HttpUrl] = Field(
        default=None,
        description="Optional custom LLM base URL (e.g., Server A's private AI relay).",
    )


class JobCreateResponse(BaseModel):
    job_id: str
    status: JobStatusLiteral
    engine: EngineLiteral = "octastrike"


class JobStatusResponse(BaseModel):
    job_id: str
    status: JobStatusLiteral
    engine: EngineLiteral = "octastrike"
    target: str
    objective: str
    provider: str
    model: Optional[str] = None
    step_count: int = 0
    max_steps: int
    require_approval: bool = False
    error: Optional[str] = None
    report_ready: bool = False
    created_at: str
    updated_at: str


class ApproveRequest(BaseModel):
    approved: bool = Field(..., description="True to continue tool execution, False to abort.")


class ArtifactItem(BaseModel):
    name: str
    kind: str
    label: str
    content_type: str
    size_bytes: int


class ArtifactListResponse(BaseModel):
    job_id: str
    artifacts: list[ArtifactItem]
