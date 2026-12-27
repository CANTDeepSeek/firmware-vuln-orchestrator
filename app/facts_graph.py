"""Pure helpers over IDA facts (no IDA imports, unit-testable).

Two jobs:
- reachable_eas: network-reachable functions, including function-pointer
  registrations (``tableReaders``) as indirect call edges.
- suspicious_callers: every function whose pseudo/asm really calls a dangerous
  import, instead of trusting the incomplete ``dangerous[].callers`` list.
"""
from __future__ import annotations

import re


def reachable_eas(facts: dict) -> set[str]:
    """Functions reachable from listen/accept (fallback: main).

    Normal caller edges come from ``functions[].callers``.  HTTP handlers are
    usually registered in a function pointer table instead of being called
    directly: if function R reads a table that holds function F's pointer, then
    R -> F is an indirect call edge.  Those edges are recorded in F.tableReaders.
    """
    funcs = {str(item.get("ea")): item for item in facts.get("functions") or []}
    net = {ea for ea, item in funcs.items()
           if str(item.get("name")).lstrip(".") in ("listen", "accept", "accept4")}
    # Start entry points too.  Only listening loops are not enough: handler
    # registration often happens during startup (main → register routes), and
    # some facts have incomplete listen/accept callers.  Missing this was why
    # sub_42378 (the setcfm route table registrar) stayed "unreachable".
    anchors: set[str] = {ea for ea, item in funcs.items()
                         if str(item.get("name")).lstrip(".") in
                         ("main", "_main", "_start", "start")}
    for ea in net:
        anchors |= {str(x) for x in (funcs[ea].get("callers") or [])}
    if not anchors:
        for ea, item in funcs.items():
            if str(item.get("name")).lstrip(".") in ("main", "_main"):
                anchors.add(ea)
    if not anchors:
        return set()
    callees: dict[str, list[str]] = {}
    for ea, item in funcs.items():
        for caller in item.get("callers") or []:
            callees.setdefault(str(caller), []).append(ea)
    for ea, item in funcs.items():
        for reader in item.get("tableReaders") or []:
            if not isinstance(reader, dict):
                continue
            reader_ea = str(reader.get("funcEa") or "").strip()
            if reader_ea and reader_ea in funcs:
                callees.setdefault(reader_ea, []).append(ea)
    seen = set(anchors)
    stack = list(anchors)
    while stack:
        node = stack.pop()
        for nxt in callees.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def _is_thunk_name(name: str, import_name: str) -> bool:
    return (not name or name == import_name or name.startswith("__imp_")
            or name.endswith(".plt"))


def _first_call_line(text: str, import_name: str):
    rx = re.compile(r"\b" + re.escape(import_name) + r"\s*\(")
    for line in text.splitlines():
        if rx.search(line):
            return line.strip()[:400]
    return ""


def suspicious_callers(facts: dict) -> list[dict]:
    """Every real caller of a dangerous import (function × import pairs).

    Source of truth is the recorded pseudo code / assembly of each function:
    a function is a candidate only if its own text calls the import.  The
    exporter's ``dangerous[].callers`` list is known to be wrong (it records the
    sprintf thunk itself and misses most real callers), so it is not trusted.
    """
    funcs = facts.get("functions") or []
    out: list[dict] = []
    for danger in facts.get("dangerous") or []:
        imp = str(danger.get("import") or "").strip()
        if not imp:
            continue
        rx = re.compile(r"\b" + re.escape(imp) + r"\s*\(")
        asm_rx = re.compile(r"\b(?:BL|BLX|CALL|JMP|B)\b[^\n]*\b" + re.escape(imp) + r"\b",
                            re.IGNORECASE)
        seen: set[str] = set()
        for f in funcs:
            fname = str(f.get("name") or "")
            fea = str(f.get("ea") or "")
            if not fea or _is_thunk_name(fname, imp):
                continue
            pseudo = str(f.get("pseudocode") or "")
            asm = str(f.get("asm") or "")
            line = _first_call_line(pseudo, imp)
            if not line and pseudo and rx.search(pseudo):
                line = rx.search(pseudo).group(0)
            asm_line = ""
            if not line:
                for raw in asm.splitlines():
                    if asm_rx.search(raw):
                        asm_line = raw.strip()[:400]
                        break
            if not line and not asm_line:
                continue
            key = fea.lower()
            if key in seen:
                continue
            seen.add(key)
            call_ea = fea
            if asm_line:
                m = re.match(r"\s*([0-9A-Fa-f]+)\s", asm_line)
                if m:
                    call_ea = hex(int(m.group(1), 16))
            out.append({
                "import": imp, "func": fname, "funcEa": fea, "callEa": call_ea,
                "pseudocode": pseudo,
                "snippet": line or asm_line,
                "source": "pseudo-scan" if line else "asm-scan",
            })
    # Deduplicate same (function, import) that may appear for duplicate imports.
    unique: dict[tuple[str, str], dict] = {}
    for item in out:
        unique.setdefault((item["funcEa"].lower(), item["import"]), item)
    return list(unique.values())
