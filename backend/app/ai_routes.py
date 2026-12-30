import os

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.ai_review import RateLimiter, run_ai_review, summarize_findings
from app.analysis.compiler import ensure_solc
from app.analysis.engine import run_engine
from app.analysis.findings import normalize_findings
from app.analysis.functions import to_functions
from app.analysis.workspace import workspace
from app.audit_engine import run_audit
from app.config import get_settings
from app.contract_explain import explain_contract
from app.errors import InvalidInput
from app.function_explain import explain_function
from app.ingestion.service import bundle_from_scan
from app.schemas import Finding, FunctionInfo, ScanRequest
from app.services.pipeline import run_scan_pipeline

router = APIRouter()
_limiter = RateLimiter(limit=int(os.environ.get("AI_RATE_LIMIT_PER_HOUR", "20")), window_s=3600)
_explain_limiter = RateLimiter(limit=int(os.environ.get("AI_EXPLAIN_LIMIT_PER_HOUR", "60")), window_s=3600)


class AIFinding(Finding):
    category: str | None = None
    tools: list[str] = []
    agreement: str = "single-tool"          # corroborated = more than one tool found it
    needs_review: bool = False
    classification: str | None = None       # confirmed | likely | theoretical (None for style/gas notes)
    exploitability: str | None = None       # direct | conditional | theoretical
    vulnerable_code: str | None = None
    explanation: str | None = None
    invariant: str | None = None
    preconditions: str | None = None
    exploit_scenario: str | None = None
    impact: str | None = None
    recommended_fix: str | None = None
    functions_involved: list[str] = []
    state_variables: list[str] = []
    evidence: list[str] = []
    claims_verified: int | None = None
    claims_total: int | None = None
    review_note: str | None = None


class AIStatus(BaseModel):
    status: str                             # ok | disabled | error | timeout | rate_limited
    model: str
    message: str = ""
    raw_count: int = 0
    verified_count: int = 0
    dropped_unverified: int = 0
    dropped_refuted: int = 0
    dropped_by_review: int = 0
    added: int = 0
    corroborated: int = 0
    truncated: bool = False
    facts_available: bool = False
    protocol_types: list[str] = []
    protocol_summary: str = ""
    invariants: list[str] = []
    standards: list[str] = []
    observations: int = 0
    classification_counts: dict[str, int] = {}
    overview: dict = {}                     # how functions share state (works without AI)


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
    """Static analysis + structural facts + Gemini reasoning, verified and merged.
    If the advanced engine fails for any reason, the standard AI review is used instead."""
    bundle = bundle_from_scan(req.files, req.entry_file, req.compiler_version)
    allowed = _limiter.allow(_client_ip(request))
    try:
        await ensure_solc(bundle.compiler_version)
        with workspace(bundle) as root:
            data = await run_engine(root, bundle)
        functions = to_functions(data["functions"])
        found, hidden = normalize_findings(data.get("detections", []), functions)
        merged, meta = await run_audit(
            req.files, req.entry_file, [f.model_dump() for f in functions], [f.model_dump() for f in found],
            data.get("facts"), allowed=allowed)
    except Exception:
        base = await run_scan_pipeline(bundle)  # raises the real error if the code does not compile
        functions, hidden = base.functions, base.dependency_findings_hidden
        merged, meta = await run_ai_review(
            req.files, req.entry_file, [f.model_dump() for f in functions], [f.model_dump() for f in base.findings], allowed=allowed)
        meta["message"] = (meta.get("message", "") + " Advanced cross-function analysis was unavailable, so the standard AI review was used.").strip()
    summary, by_function = summarize_findings(merged)
    return AIScanResponse(
        functions=functions, findings=[AIFinding(**f) for f in merged], summary=summary, by_function=by_function,
        dependency_findings_hidden=hidden, ai=AIStatus(**meta))


class ExplainRequest(BaseModel):
    files: dict[str, str]
    entry_file: str
    function_id: str
    file: str
    start_line: int
    end_line: int
    findings: list[dict] = []
    context: list[str] = []


class ExplainResponse(BaseModel):
    status: str                            # ok | disabled | error | timeout | rate_limited
    message: str = ""
    model: str = ""
    explanation: dict | None = None        # purpose, who_can_call, how_it_works, risks, things_to_check


@router.post("/explain/function", response_model=ExplainResponse)
async def explain_one_function(req: ExplainRequest, request: Request) -> ExplainResponse:
    """Gemini explains one function: what it is for, how it works, and how its findings could be abused."""
    if sum(len(s) for s in req.files.values()) > get_settings().max_source_bytes:
        raise InvalidInput("Source is too large.")
    result = await explain_function(req.model_dump(), allowed=_explain_limiter.allow(_client_ip(request)))
    return ExplainResponse(**result)


class ContractExplainRequest(BaseModel):
    files: dict[str, str]
    entry_file: str
    functions: list[str] = []
    hints: list[str] = []


@router.post("/explain/contract", response_model=ExplainResponse)
async def explain_whole_contract(req: ContractExplainRequest, request: Request) -> ExplainResponse:
    """Gemini explains what the whole contract does, in plain language."""
    if sum(len(s) for s in req.files.values()) > get_settings().max_source_bytes:
        raise InvalidInput("Source is too large.")
    result = await explain_contract(req.model_dump(), allowed=_explain_limiter.allow(_client_ip(request)))
    return ExplainResponse(**result)
