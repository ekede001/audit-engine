import asyncio
import json
import os
import sys
from pathlib import Path

from app.config import get_settings
from app.errors import AnalysisTimeout, CompilationError
from app.ingestion.models import SourceBundle
from app.schemas import FunctionInfo

BACKEND_DIR = Path(__file__).resolve().parents[2]
_semaphore = asyncio.Semaphore(get_settings().max_concurrent_scans)


async def run_slither(root: Path, bundle: SourceBundle, detect: bool) -> dict:
    settings = get_settings()
    env = {
        **os.environ,
        "SOLC_VERSION": bundle.compiler_version,
        "PYTHONPATH": str(BACKEND_DIR),
    }
    cmd = [sys.executable, "-m", "app.analysis.slither_worker", bundle.pick_entry()]
    if detect:
        cmd.append("--detect")

    async with _semaphore:
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=root, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=settings.slither_timeout_s
            )
        except asyncio.TimeoutError:
            proc.kill()
            raise AnalysisTimeout("Analysis timed out.")

    text = stdout.decode(errors="replace").strip()
    try:
        data = json.loads(text.splitlines()[-1]) if text else None
    except json.JSONDecodeError:
        data = None

    if proc.returncode != 0 or not isinstance(data, dict) or "error" in data:
        detail = (data or {}).get("error") if isinstance(data, dict) else None
        detail = detail or stderr.decode(errors="replace")[-500:]
        raise CompilationError(f"Compilation failed: {detail}")
    return data


def to_functions(raw: list[dict]) -> list[FunctionInfo]:
    return [FunctionInfo(id=f"{d['contract']}.{d['signature']}", **d) for d in raw]


async def extract_functions(root: Path, bundle: SourceBundle) -> list[FunctionInfo]:
    data = await run_slither(root, bundle, detect=False)
    return to_functions(data["functions"])
