import json
import sys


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
    from slither import Slither

    entry = sys.argv[1]
    detect = "--detect" in sys.argv[2:]
    try:
        sl = Slither(entry, solc_args="--allow-paths .")
        payload = {"functions": _collect_functions(sl)}
        if detect:
            payload["detections"] = _run_detectors(sl)
    except Exception as exc:
        print(json.dumps({"error": str(exc)[-1500:]}))
        return 1
    print(json.dumps(payload, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
