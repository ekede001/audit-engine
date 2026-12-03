import asyncio

from app.config import get_settings
from app.errors import CompilationError, UpstreamError

_locks: dict[str, asyncio.Lock] = {}


async def ensure_solc(version: str) -> None:
    lock = _locks.setdefault(version, asyncio.Lock())
    async with lock:
        proc = await asyncio.create_subprocess_exec(
            "solc-select", "install", version,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, err = await asyncio.wait_for(
                proc.communicate(), timeout=get_settings().solc_install_timeout_s
            )
        except asyncio.TimeoutError:
            proc.kill()
            raise UpstreamError(f"Timed out installing solc {version}.")
        if proc.returncode != 0:
            raise CompilationError(
                f"Could not install solc {version}: {err.decode(errors='replace')[-300:]}"
          )
