from app.analysis.compiler import ensure_solc
from app.analysis.findings import normalize_findings, summarize
from app.analysis.functions import extract_functions, run_slither, to_functions
from app.analysis.workspace import workspace
from app.ingestion.models import SourceBundle
from app.schemas import IngestResponse, ScanResponse


async def run_ingest_pipeline(bundle: SourceBundle) -> IngestResponse:
    await ensure_solc(bundle.compiler_version)
    with workspace(bundle) as root:
        functions = await extract_functions(root, bundle)

    return IngestResponse(
        origin=bundle.origin,
        chain=bundle.chain,
        address=bundle.address,
        proxy_address=bundle.proxy_address,
        contract_name=bundle.contract_name,
        compiler_version=bundle.compiler_version,
        entry_file=bundle.pick_entry(),
        files=bundle.files,
        functions=functions,
    )


async def run_scan_pipeline(bundle: SourceBundle) -> ScanResponse:
    await ensure_solc(bundle.compiler_version)
    with workspace(bundle) as root:
        data = await run_slither(root, bundle, detect=True)

    functions = to_functions(data["functions"])
    findings, hidden = normalize_findings(data.get("detections", []), functions)
    summary, by_function = summarize(findings)
    return ScanResponse(
        functions=functions,
        findings=findings,
        summary=summary,
        by_function=by_function,
        dependency_findings_hidden=hidden,
    )
