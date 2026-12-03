from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ai_routes import router as ai_router
from app.config import get_settings
from app.errors import AppError, app_error_handler
from app.ingestion.service import bundle_from_scan, ingest_address, ingest_paste
from app.schemas import AddressRequest, IngestResponse, PasteRequest, ScanRequest, ScanResponse
from app.services.pipeline import run_ingest_pipeline, run_scan_pipeline

app = FastAPI(title="Contract Audit Engine")
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_exception_handler(AppError, app_error_handler)
app.include_router(ai_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/contracts/address", response_model=IngestResponse)
async def from_address(req: AddressRequest) -> IngestResponse:
    return await run_ingest_pipeline(await ingest_address(req.chain, req.address))


@app.post("/contracts/paste", response_model=IngestResponse)
async def from_paste(req: PasteRequest) -> IngestResponse:
    return await run_ingest_pipeline(ingest_paste(req.code, req.compiler_version))


@app.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest) -> ScanResponse:
    bundle = bundle_from_scan(req.files, req.entry_file, req.compiler_version)
    return await run_scan_pipeline(bundle)
