from collections import Counter

from app.schemas import Finding, FunctionInfo

SEVERITY_MAP = {
    "High": "high", "Medium": "medium", "Low": "low",
    "Informational": "informational", "Optimization": "optimization",
}
SEVERITY_ORDER = ["high", "medium", "low", "informational", "optimization"]
_DEP_PREFIXES = ("@openzeppelin", "openzeppelin", "node_modules", "@chainlink", "@uniswap", "lib/")


def _is_dependency_path(path: str | None) -> bool:
    return bool(path) and path.replace("\\", "/").lstrip("/").startswith(_DEP_PREFIXES)


def _element_loc(el: dict) -> tuple[str | None, int | None, int | None, bool]:
    sm = el.get("source_mapping") or {}
    lines = sm.get("lines") or []
    path = sm.get("filename_relative") or sm.get("filename_short")
    if not path or not lines:
        return None, None, None, False
    is_dep = bool(sm.get("is_dependency")) or _is_dependency_path(path)
    return path, min(lines), max(lines), is_dep


def _enclosing(functions: list[FunctionInfo], path: str, start: int, end: int) -> FunctionInfo | None:
    best = None
    for fn in functions:
        if fn.file == path and fn.start_line <= start and end <= fn.end_line:
            if best is None or (fn.end_line - fn.start_line) < (best.end_line - best.start_line):
                best = fn
    return best


def normalize_findings(
    detections: list[dict], functions: list[FunctionInfo]
) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    hidden = 0

    for i, res in enumerate(detections):
        elements = res.get("elements") or []
        locs = [_element_loc(el) for el in elements]
        locs = [loc for loc in locs if loc[0]]

        primary = locs[0] if locs else (None, None, None, False)
        if primary[3]:
            hidden += 1
            continue

        fn = None
        for path, start, end, _ in locs:
            fn = _enclosing(functions, path, start, end)
            if fn:
                break

        check = res.get("check", "unknown")
        findings.append(
            Finding(
                id=f"slither-{check}-{i}",
                check=check,
                severity=SEVERITY_MAP.get(res.get("impact", ""), "informational"),
                confidence=str(res.get("confidence", "medium")).lower(),
                title=check.replace("-", " ").capitalize(),
                description=(res.get("description") or "").strip(),
                contract=fn.contract if fn else None,
                file=primary[0],
                start_line=primary[1],
                end_line=primary[2],
                function_id=fn.id if fn else None,
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.file or "", f.start_line or 0))
    return findings, hidden


def summarize(findings: list[Finding]) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    summary = {s: 0 for s in SEVERITY_ORDER}
    summary.update(Counter(f.severity for f in findings))
    by_function: dict[str, dict[str, int]] = {}
    for f in findings:
        if f.function_id:
            bucket = by_function.setdefault(f.function_id, {})
            bucket[f.severity] = bucket.get(f.severity, 0) + 1
    return summary, by_function
