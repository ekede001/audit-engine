"""Runs inside a subprocess (own timeout, own SOLC_VERSION, crash isolation).
Usage: python -m app.analysis.slither_worker <entry_file> [--detect]   (cwd = workspace)
Prints one JSON object: {"functions": [...], "detections": [...]} or {"error": "..."}."""
import json
import sys


SOLC_BASE_ARGS = "--allow-paths ."
# Large contracts only compile with the optimizer and the IR pipeline; solc's own error message recommends this.
STACK_RETRY_ARGS = "--optimize --via-ir"


def open_slither(entry):
    """Compile with default settings; if solc reports 'stack too deep', retry with the optimizer and via-IR."""
    from slither import Slither

    try:
        return Slither(entry, solc_args=SOLC_BASE_ARGS)
    except Exception as first:
        if "stack too deep" not in str(first).lower():
            raise
        try:
            return Slither(entry, solc_args=f"{SOLC_BASE_ARGS} {STACK_RETRY_ARGS}")
        except Exception as second:
            raise Exception(f"{second}\n(Retried with --optimize --via-ir after 'stack too deep'. "
                            "This needs solc 0.8.13 or newer.)") from second


def _mutability(fn) -> str:
    if fn.pure:
        return "pure"
    if fn.view:
        return "view"
    return "payable" if fn.payable else "nonpayable"


def _is_dependency(contract) -> bool:
    try:
        return bool(contract.is_from_dependency())
    except Exception:
        return False


def _collect_functions(sl) -> list[dict]:
    out = []
    for contract in sl.contracts:
        if contract.is_interface or _is_dependency(contract):
            continue
        for fn in contract.functions_declared:
            if not fn.is_implemented or fn.name.startswith("slither"):
                continue
            sm = fn.source_mapping
            lines = sm.lines or [0]
            out.append(
                {
                    "contract": contract.name,
                    "name": fn.name,
                    "signature": fn.full_name,
                    "visibility": fn.visibility,
                    "mutability": _mutability(fn),
                    "is_constructor": bool(fn.is_constructor),
                    "file": getattr(sm.filename, "relative", None) or sm.filename.short,
                    "start_line": min(lines),
                    "end_line": max(lines),
                }
            )
    return out


def _run_detectors(sl) -> list[dict]:
    import inspect

    from slither.detectors import all_detectors
    from slither.detectors.abstract_detector import AbstractDetector

    for _, cls in inspect.getmembers(all_detectors, inspect.isclass):
        if issubclass(cls, AbstractDetector) and cls is not AbstractDetector:
            sl.register_detector(cls)
    return [result for group in sl.run_detectors() for result in group]


def main() -> int:
    entry = sys.argv[1]
    detect = "--detect" in sys.argv[2:]
    try:
        sl = open_slither(entry)
        payload = {"functions": _collect_functions(sl)}
        if detect:
            payload["detections"] = _run_detectors(sl)
    except Exception as exc:  # compilation / analysis errors
        print(json.dumps({"error": str(exc)[-1500:]}))
        return 1
    print(json.dumps(payload, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
