import os

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.ai_review import RateLimiter, run_ai_review, summarize_findings
from app.ingestion.service import bundle_from_scan
from app.schemas import Finding, FunctionInfo, ScanRequest
from app.services.pipeline import run_scan_pipeline

router = APIRouter()
_limiter = RateLimiter(limit=int(os.environ.get("AI_RATE_LIMIT_PER_HOUR", "20")), window_s=3600)


class AIFinding(Finding):
    category: str | None = None
    tools: list[str] = []
    agreement: str = "single-tool"      # corroborated = confirmed by more than one tool
    needs_review: bool = False          # true for AI-only findings
    vulnerable_code: str | None = None
    explanation: str | None = None
    exploit_scenario: str | None = None
    recommended_fix: str | None = None


class AIStatus(BaseModel):
    status: str                         # ok | disabled | error | timeout | rate_limited
    model: str
    message: str = ""
    raw_count: int = 0
    verified_count: int = 0
    dropped_unverified: int = 0
    added: int = 0
    corroborated: int = 0
    truncated: bool = False


class AIScanResponse(BaseModel):
    functions: list[FunctionInfo]
    findings: list[AIFinding]
    summary: dict[str, int]
    by_function: dict[str, dict[str, int]]
    dependency_findings_hidden: int
    ai: AIStatus


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@router.post("/scan/ai", response_model=AIScanResponse)
async def scan_with_ai(req: ScanRequest, request: Request) -> AIScanResponse:
    """Slither + Gemini review, merged. If the AI step fails, Slither results are still returned."""
    bundle = bundle_from_scan(req.files, req.entry_file, req.compiler_version)
    base = await run_scan_pipeline(bundle)
    merged, meta = await run_ai_review(
        req.files, req.entry_file,
        [f.model_dump() for f in base.functions],
        [f.model_dump() for f in base.findings],
        allowed=_limiter.allow(_client_ip(request)),
    )
    summary, by_function = summarize_findings(merged)
    return AIScanResponse(
        functions=base.functions,
        findings=[AIFinding(**f) for f in merged],
        summary=summary,
        by_function=by_function,
        dependency_findings_hidden=base.dependency_findings_hidden,
        ai=AIStatus(**meta),
    )
