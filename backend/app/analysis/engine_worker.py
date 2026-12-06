"""One Slither run that returns functions, detector results and structural facts.
Usage: python -m app.analysis.engine_worker <entry_file>   (cwd = workspace)
Facts describe code structure only (state, calls, access checks). They are protocol-agnostic."""
import json
import sys

from app.analysis.slither_worker import _collect_functions, _is_dependency, _mutability, _run_detectors

# Standard token/vault interface function names (EIP-defined), used only to recognise token operations.
TOKEN_OPS = {
    "transfer", "transferFrom", "safeTransfer", "safeTransferFrom", "safeBatchTransferFrom", "approve",
    "safeApprove", "increaseAllowance", "decreaseAllowance", "safeIncreaseAllowance", "mint", "burn",
    "burnFrom", "deposit", "withdraw", "redeem", "permit", "flashLoan",
}
WATCHED_VARS = {"msg.sender", "msg.value", "tx.origin", "block.timestamp", "block.number", "block.prevrandao", "block.coinbase", "now"}
MAX_FUNCTIONS = 200
MAX_LIST = 30


def _safe(call, default=None):
    try:
        return call()
    except Exception:
        return default


def _names(items):
    return sorted({str(x.name) for x in items if getattr(x, "name", None)})[:MAX_LIST]


def _line(node):
    sm = getattr(node, "source_mapping", None)
    return sm.lines[0] if sm is not None and sm.lines else 0


def _classify_op(op, ir, line):
    try:
        if isinstance(op, ir.InternalCall):
            fn = op.function
            return {"kind": "internal", "function": str(getattr(fn, "name", "")), "target": "",
                    "declared_in": str(getattr(getattr(fn, "contract_declarer", None), "name", "")), "sends_eth": False, "line": line}
        # most specific classes first: a subclass must never be reported as its parent
        if isinstance(op, ir.LibraryCall):
            kind = "library"
        elif isinstance(op, ir.LowLevelCall):
            kind = "low_level"
        elif isinstance(op, ir.HighLevelCall):
            kind = "high_level"
        elif isinstance(op, ir.Send):
            kind = "send"
        elif isinstance(op, ir.Transfer):
            kind = "transfer"
        else:
            return None
        dest = getattr(op, "destination", None)
        target = str(getattr(dest, "type", None) or dest or "")
        fname = getattr(op, "function_name", None)
        fname = str(getattr(fname, "value", fname) or "")
        value = getattr(op, "call_value", None)
        sends = kind in ("transfer", "send") or (value is not None and str(value) not in ("0", "None"))
        return {"kind": kind, "function": fname or kind, "target": target[:60], "sends_eth": bool(sends), "line": line}
    except Exception:
        return None


def is_external_call(rec):
    return rec["kind"] in ("high_level", "low_level", "transfer", "send") or (rec["kind"] == "library" and rec["function"] in TOKEN_OPS)


def _function_fact(contract, fn, ir, node_types):
    sm = fn.source_mapping
    lines = sm.lines or [0]
    calls, seen = [], set()
    for node in fn.nodes:
        for op in node.irs:
            rec = _classify_op(op, ir, _line(node))
            if rec:
                key = (rec["kind"], rec["target"], rec["function"], rec["sends_eth"])
                if key not in seen:
                    seen.add(key)
                    calls.append(rec)
    ext_lines = [r["line"] for r in calls if is_external_call(r) and r["line"]]
    after = set()
    if ext_lines:
        first = min(ext_lines)
        for node in fn.nodes:
            if _line(node) > first:
                after |= {v.name for v in _safe(lambda: node.state_variables_written, [])}
    solidity_vars = {v.name for v in _safe(fn.all_solidity_variables_read, [])} & WATCHED_VARS
    cond_sol = {v.name for v in _safe(fn.all_conditional_solidity_variables_read, [])}
    return {
        "id": f"{contract.name}.{fn.full_name}", "contract": contract.name, "name": fn.name, "signature": fn.full_name,
        "visibility": fn.visibility, "mutability": _mutability(fn), "is_constructor": bool(fn.is_constructor),
        "file": getattr(sm.filename, "relative", None) or sm.filename.short,
        "start_line": min(lines), "end_line": max(lines),
        "modifiers": [m.name for m in _safe(lambda: fn.modifiers, [])][:8],
        "is_protected": _safe(fn.is_protected),
        "checks_msg_sender": "msg.sender" in cond_sol,
        "guard_vars": _names(_safe(fn.all_conditional_state_variables_read, [])),
        "reads": _names(_safe(fn.all_state_variables_read, [])),
        "writes": _names(_safe(fn.all_state_variables_written, [])),
        "writes_after_call": sorted(after)[:MAX_LIST],
        "solidity_vars": sorted(solidity_vars),
        "calls": calls[:25],
        "eth_out": any(r["sends_eth"] for r in calls),
        "token_ops": sorted({r["function"] for r in calls if r["kind"] in ("high_level", "library") and r["function"] in TOKEN_OPS}),
        "can_reenter": _safe(fn.can_reenter), "can_send_eth": _safe(fn.can_send_eth),
        "has_assembly": bool(_safe(lambda: fn.contains_assembly, False)),
        "has_loop": any(n.type == node_types.STARTLOOP for n in fn.nodes) if hasattr(node_types, "STARTLOOP") else False,
        "has_unchecked": any(n.type == node_types.STARTUNCHECKED for n in fn.nodes) if hasattr(node_types, "STARTUNCHECKED") else False,
    }


def _contract_fact(contract):
    abi = []
    for fn in _safe(lambda: contract.functions, []):
        if fn.visibility in ("public", "external") and not fn.is_constructor and not fn.name.startswith("slither"):
            sig = _safe(lambda: fn.solidity_signature) or fn.full_name
            abi.append({"sig": sig, "declared_in": getattr(getattr(fn, "contract_declarer", None), "name", "")})
    kind = "interface" if contract.is_interface else "library" if getattr(contract, "is_library", False) else "contract"
    return {
        "name": contract.name, "kind": kind, "abstract": bool(getattr(contract, "is_abstract", False)),
        "bases": [b.name for b in _safe(lambda: contract.inheritance, [])],
        "abi": abi[:150],
        "state_variables": [
            {"name": v.name, "type": str(v.type), "visibility": v.visibility,
             "constant": bool(v.is_constant), "immutable": bool(getattr(v, "is_immutable", False))}
            for v in _safe(lambda: contract.state_variables_declared, [])][:80],
        "has_receive": _safe(lambda: contract.receive_function is not None, False),
        "has_fallback": _safe(lambda: contract.fallback_function is not None, False),
        "upgradeable": bool(_safe(lambda: contract.is_upgradeable, False) or _safe(lambda: contract.is_upgradeable_proxy, False)),
    }


def extract_facts(sl, ir=None, node_types=None):
    if ir is None:
        from slither.slithir import operations as ir
    if node_types is None:
        from slither.core.cfg.node import NodeType as node_types
    contracts, functions, errors = [], [], 0
    for c in sl.contracts:
        if _is_dependency(c):
            continue
        contracts.append(_contract_fact(c))
        if c.is_interface:
            continue
        for fn in c.functions_declared:
            if not fn.is_implemented or fn.name.startswith("slither"):
                continue
            if len(functions) >= MAX_FUNCTIONS:
                break
            try:
                functions.append(_function_fact(c, fn, ir, node_types))
            except Exception:
                errors += 1
    return {"contracts": contracts, "functions": functions, "function_errors": errors, "truncated": len(functions) >= MAX_FUNCTIONS}


def main() -> int:
    from slither import Slither

    entry = sys.argv[1]
    try:
        sl = Slither(entry, solc_args="--allow-paths .")
        payload = {"functions": _collect_functions(sl)}
    except Exception as exc:  # compilation errors
        print(json.dumps({"error": str(exc)[-1500:]}))
        return 1
    try:
        payload["detections"] = _run_detectors(sl)
    except Exception as exc:
        payload["detections"], payload["detections_error"] = [], str(exc)[-300:]
    try:
        payload["facts"] = extract_facts(sl)
    except Exception as exc:
        payload["facts"], payload["facts_error"] = None, str(exc)[-300:]
    print(json.dumps(payload, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
    
