import json
import re
from pathlib import PurePosixPath

ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_CONTRACT_RE = re.compile(r"^\s*(?:abstract\s+)?contract\s+(\w+)", re.MULTILINE)


def normalize_version(raw: str | None) -> str | None:
    m = _VERSION_RE.search(raw or "")
    return m.group(0) if m else None


def detect_compiler_version(code: str) -> str | None:
    m = _PRAGMA_RE.search(code)
    return normalize_version(m.group(1)) if m else None


def detect_contract_name(code: str) -> str | None:
    names = _CONTRACT_RE.findall(code)
    return names[-1] if names else None


def parse_etherscan_sources(raw: str) -> dict[str, str]:
    raw = raw.strip()
    if raw.startswith("{{") and raw.endswith("}}"):
        data = json.loads(raw[1:-1])
        return {p: f["content"] for p, f in data["sources"].items()}
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {"Contract.sol": raw}
        data = data.get("sources", data)
        return {p: f["content"] for p, f in data.items()}
    return {"Contract.sol": raw}


def safe_relative_path(path: str) -> PurePosixPath:
    p = PurePosixPath(path.replace("\\", "/").lstrip("/"))
    if not p.parts or ".." in p.parts:
        raise ValueError(f"Unsafe file path: {path!r}")
    return p
