import asyncio
import json
import os
import sys
from pathlib import Path

from app.analysis.functions import BACKEND_DIR, _semaphore
from app.config import get_settings
from app.errors import AnalysisTimeout, CompilationError
from app.ingestion.models import SourceBundle


async def run_engine(root: Path, bundle: SourceBundle) -> dict:
    """One Slither run: functions + detector results + structural facts."""
    env = {**os.environ, "SOLC_VERSION": bundle.compiler_version, "PYTHONPATH": str(BACKEND_DIR)}
    cmd = [sys.executable, "-m", "app.analysis.engine_worker", bundle.pick_entry()]
    async with _semaphore:
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=root, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(get_settings().slither_timeout_s, 150))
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
        raise CompilationError(f"Analysis failed: {detail or stderr.decode(errors='replace')[-500:]}")
    return data
    
