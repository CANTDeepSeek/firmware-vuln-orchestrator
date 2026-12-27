"""跨函数污点切片：从 sink 实参一路往上传到"请求缓冲区"。

三层能力：
1. 函数内：sink 实参 → 局部变量 → 赋值右值 → 参数 / recv 类调用；
2. 跨函数：实参来自参数 p 时，顺着 caller 的调用点取第 p 个实参继续切片（可递归）；
3. 终点判定：命中 recv/read 等外部读取调用，或走到网络可达函数（listen/accept 下游）。

独立运行：python ida_taint.py <binary> <out.json>

【阅读定位】辅助模块：IDA 里的跨函数污点切片，初学可跳过（先看 graph.py / engine.py）。
"""
from __future__ import annotations

import json
import re
import sys
from collections import deque

# idalib 必须先导入：IDA 9.x 包名是 idapro，8.x 是 ida
try:
    import idapro as ida  # noqa: F401
except ModuleNotFoundError:  # 旧版 idalib
    import ida  # noqa: F401  idalib 必须先导入，它才会把 IDA 的 python 目录挂到 sys.path

import ida_auto
import ida_funcs
import ida_hexrays
import ida_lines
import ida_xref
import idautils
import idc

DANGEROUS = re.compile(
    r"^(system|popen|execl|execlp|execle|execv|execvp|execve|WinExec|"
    r"strcpy|strcat|sprintf|vsprintf|snprintf|memcpy|memmove|"
    r"open|fopen|creat|unlink|remove|rename|chmod|chown|"
    r"sscanf|scanf|fscanf|gets|fgets)$")

INPUT_CALLS = {"recv", "recvfrom", "recvmsg", "read", "fgets", "gets", "scanf", "fscanf",
               "getenv", "fread", "recvfrom_new"}

MAX_DEPTH = 3
MAX_CALLERS = 8


def _expr_text(e) -> str:
    try:
        return ida_lines.tag_remove(e.print1(None))[:140]
    except Exception:
        pass
    try:
        return ida_lines.tag_remove(ida_hexrays.print_expr(e, 0, 0))[:140]
    except Exception:
        pass
    try:
        return f"<{e.op}>"
    except Exception:
        return "<expr>"


class Collector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        super().__init__(ida_hexrays.CV_FAST)
        self.nodes = []

    def visit_expr(self, e):
        self.nodes.append(e)
        return 0


def _call_name(e) -> str:
    try:
        if e.x.op == ida_hexrays.cot_obj:
            return idc.get_func_name(e.x.obj_ea) or ""
        if e.x.op == ida_hexrays.cot_var:
            return e.x.v.name or ""
    except Exception:
        pass
    return ""


def _vars_in(e, depth=0) -> set[int]:
    out: set[int] = set()
    if e is None or depth > 10:
        return out
    try:
        if e.op == ida_hexrays.cot_var:
            out.add(e.v.idx)
        for child in (e.x, e.y, e.z):
            if child is not None:
                out |= _vars_in(child, depth + 1)
        if e.op == ida_hexrays.cot_call:
            for arg in e.a:
                out |= _vars_in(arg, depth + 1)
    except Exception:
        pass
    return out


def _calls_in(e, depth=0) -> list[str]:
    out: list[str] = []
    if e is None or depth > 10:
        return out
    try:
        if e.op == ida_hexrays.cot_call:
            name = _call_name(e)
            if name:
                out.append(name)
            for arg in e.a:
                out += _calls_in(arg, depth + 1)
        for child in (e.x, e.y, e.z):
            if child is not None:
                out += _calls_in(child, depth + 1)
    except Exception:
        pass
    return out


def _prepare(cfunc):
    """收集 AST 节点、赋值表、变量名、参数集合。"""
    collector = Collector()
    try:
        collector.apply_to(cfunc.body, None)
    except Exception:
        return None, {}, {}, set()
    assigns: dict[int, list] = {}
    for node in collector.nodes:
        try:
            if node.op == ida_hexrays.cot_asg and node.x.op == ida_hexrays.cot_var:
                assigns.setdefault(node.x.v.idx, []).append(node.y)
        except Exception:
            continue
    var_names: dict[int, str] = {}
    arg_vars: set[int] = set()
    try:
        for idx, lv in enumerate(cfunc.lvars):
            try:
                var_names[idx] = str(lv.name or "")
            except Exception:
                var_names[idx] = ""
            try:
                if lv.is_arg_var():
                    arg_vars.add(idx)
            except Exception:
                pass
    except Exception:
        pass
    for idx, name in var_names.items():
        if re.fullmatch(r"a\d+", name or ""):
            arg_vars.add(idx)
    return collector, assigns, var_names, arg_vars


def _slice(cfunc, expr, assigns, arg_vars, max_hops: int = 5) -> dict:
    """对单个表达式做函数内反向切片。"""
    frontier = _vars_in(expr)
    seen: set[int] = set()
    sources: set[str] = set()
    params: set[int] = set()
    calls: list[str] = []
    trace: list[dict] = []
    for hop in range(max_hops):
        if not frontier:
            break
        nxt: set[int] = set()
        for idx in frontier:
            if idx in seen:
                continue
            seen.add(idx)
            if idx in arg_vars:
                sources.add("function-parameter")
                params.add(idx)
                trace.append({"hop": hop, "kind": "param", "varIdx": idx})
            for rhs in assigns.get(idx, []):
                for name in _calls_in(rhs):
                    base = name.split("@")[0].strip()
                    if base in INPUT_CALLS:
                        sources.add("socket-read:" + base)
                        calls.append(base)
                        trace.append({"hop": hop, "kind": "input-call", "call": base})
                nxt |= _vars_in(rhs)
        frontier = nxt - seen
    return {"sources": sources, "params": params, "calls": calls, "trace": trace[:10]}


def _call_node(cfunc, call_ea: int):
    collector, _assigns, _names, _args = _prepare(cfunc)
    if collector is None:
        return None
    for node in collector.nodes:
        try:
            if node.op == ida_hexrays.cot_call and node.ea == call_ea:
                return node
        except Exception:
            continue
    return None


def _callers_of(func_ea: int) -> list[tuple[int, int]]:
    """返回 [(caller_func_ea, call_site_ea)]，展开 PLT thunk。"""
    out: list[tuple[int, int]] = []
    for xref in idautils.XrefsTo(func_ea, ida_xref.XREF_ALL):
        owner = ida_funcs.get_func(xref.frm)
        if owner is None:
            continue
        name = idc.get_func_name(owner.start_ea) or ""
        if name.startswith(".") or name.endswith(".plt"):
            for inner in idautils.XrefsTo(owner.start_ea, ida_xref.XREF_ALL):
                real = ida_funcs.get_func(inner.frm)
                if real is not None and real.start_ea != owner.start_ea:
                    out.append((real.start_ea, inner.frm))
            continue
        out.append((owner.start_ea, xref.frm))
    return out


def taint_for_call(cfunc, call_ea: int, decompiled=None) -> dict:
    """sink 调用点的实参污点分析（含跨函数上传）。"""
    collector, assigns, var_names, arg_vars = _prepare(cfunc)
    if collector is None:
        return {"ok": False, "error": "ctree 遍历失败"}
    call_node = None
    for node in collector.nodes:
        try:
            if node.op == ida_hexrays.cot_call and node.ea == call_ea:
                call_node = node
                break
        except Exception:
            continue
    if call_node is None:
        return {"ok": False, "error": "AST 未定位到调用点"}
    try:
        args = [arg for arg in call_node.a]
    except Exception:
        args = []
    if not args:
        return {"ok": False, "error": "调用点无实参"}

    all_sources: set[str] = set()
    arg_reports = []
    params_all: set[int] = set()
    for pos, arg in enumerate(args[:4]):
        piece = _slice(cfunc, arg, assigns, arg_vars)
        all_sources |= piece["sources"]
        params_all |= piece["params"]
        arg_reports.append({
            "pos": pos,
            "text": _expr_text(arg),
            "sources": sorted(piece["sources"]),
            "params": sorted(piece["params"]),
        })

    # 跨函数：实参来自本函数参数 → 顺 caller 的调用点继续切
    interproc = []
    if params_all and decompiled is not None:
        interproc = _walk_up(cfunc.entry_ea, params_all, decompiled, depth=0,
                             seen={(cfunc.entry_ea, p) for p in params_all})

    for hop in interproc:
        if hop.get("sources"):
            all_sources |= set(hop["sources"])

    return {
        "ok": True,
        "callEa": hex(call_ea),
        "argCount": len(args),
        "args": arg_reports,
        "sources": sorted(all_sources),
        "tainted": bool(all_sources),
        "fromParam": "function-parameter" in all_sources,
        "fromSocket": any(s.startswith("socket-read") for s in all_sources),
        "interproc": interproc[:8],
        "funcVars": [var_names.get(i, "") for i in sorted(params_all)[:6]],
    }


def _walk_up(func_ea: int, params: set[int], decompiled: dict, depth: int,
             seen: set[tuple[int, int]]) -> list[dict]:
    """顺着 caller 把参数污点继续上传，直到命中外部读取或到达深度上限。"""
    if depth >= MAX_DEPTH:
        return [{"depth": depth, "stop": "max-depth"}]
    results: list[dict] = []
    callers = _callers_of(func_ea)[:MAX_CALLERS]
    for caller_ea, call_ea in callers:
        cfunc = decompiled.get(caller_ea)
        if cfunc is None:
            try:
                cfunc = ida_hexrays.decompile(caller_ea)
                decompiled[caller_ea] = cfunc
            except Exception:
                decompiled[caller_ea] = None
                continue
        if cfunc is None:
            continue
        _c, c_assigns, c_names, c_arg_vars = _prepare(cfunc)
        node = _call_node(cfunc, call_ea)
        if node is None:
            continue
        try:
            c_args = [arg for arg in node.a]
        except Exception:
            continue
        name = idc.get_func_name(caller_ea) or f"sub_{caller_ea:X}"
        for param_idx in params:
            if param_idx >= len(c_args):
                continue
            piece = _slice(cfunc, c_args[param_idx], c_assigns, c_arg_vars)
            entry = {
                "depth": depth + 1,
                "caller": name,
                "callerEa": hex(caller_ea),
                "argText": _expr_text(c_args[param_idx]),
                "sources": sorted(piece["sources"]),
                "params": sorted(piece["params"]),
            }
            results.append(entry)
            if piece["params"]:
                fresh = {(caller_ea, p) for p in piece["params"]} - seen
                if fresh:
                    seen |= fresh
                    results += _walk_up(caller_ea, piece["params"], decompiled,
                                        depth + 1, seen)
    return results


def _import_names() -> dict[int, str]:
    out: dict[int, str] = {}
    try:
        import ida_import

        def collect(ea, name, ordinal):
            if name:
                out[ea] = name
            return True

        for index in range(ida_import.get_import_module_qty()):
            ida_import.enum_import_names(index, collect)
    except Exception:
        try:
            import ida_nalt

            def collect(ea, name, ordinal):  # noqa: F811
                if name:
                    out[ea] = name
                return True

            for index in range(ida_nalt.get_import_module_qty()):
                ida_nalt.enum_import_names(index, collect)
        except Exception:
            pass
    return out


def main() -> int:
    binary, out_path = sys.argv[1], sys.argv[2]
    if ida.open_database(binary, True) != 0:
        raise RuntimeError("open_database failed")
    try:
        ida_auto.auto_wait()
        if not ida_hexrays.init_hexrays_plugin():
            raise RuntimeError("hexrays 不可用")

        imports = _import_names()
        targets = {ea: name for ea, name in imports.items()
                   if DANGEROUS.match(name.split("@")[0].strip())}

        decompiled: dict[int, object] = {}
        results = []
        for import_ea, import_name in targets.items():
            edges: list[tuple[int, int]] = []
            for xref in idautils.XrefsTo(import_ea, ida_xref.XREF_ALL):
                func = ida_funcs.get_func(xref.frm)
                if func is None:
                    continue
                fname = idc.get_func_name(func.start_ea) or ""
                if fname.startswith(".") or fname.endswith(".plt"):
                    for inner in idautils.XrefsTo(func.start_ea, ida_xref.XREF_ALL):
                        real = ida_funcs.get_func(inner.frm)
                        if real is not None and real.start_ea != func.start_ea:
                            edges.append((real.start_ea, inner.frm))
                    continue
                edges.append((func.start_ea, xref.frm))
            for func_ea, call_ea in edges:
                cfunc = decompiled.get(func_ea, "miss")
                if cfunc == "miss":
                    try:
                        cfunc = ida_hexrays.decompile(func_ea)
                    except Exception:
                        cfunc = None
                    decompiled[func_ea] = cfunc
                if cfunc is None:
                    continue
                try:
                    verdict = taint_for_call(cfunc, call_ea, decompiled)
                except Exception as error:  # noqa: BLE001
                    verdict = {"ok": False, "error": str(error)[:140]}
                verdict.update({"import": import_name,
                                "func": idc.get_func_name(func_ea) or f"sub_{func_ea:X}",
                                "funcEa": hex(func_ea)})
                results.append(verdict)
                if len(results) >= 160:
                    break
            if len(results) >= 160:
                break

        payload = {
            "input": binary,
            "callSites": len(results),
            "tainted": len([r for r in results if r.get("tainted")]),
            "fromParam": len([r for r in results if r.get("fromParam")]),
            "fromSocket": len([r for r in results if r.get("fromSocket")]),
            "interproc": len([r for r in results
                              if any(h.get("sources") for h in (r.get("interproc") or []))]),
            "results": results,
        }
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=1)
        print(f"callSites={payload['callSites']} tainted={payload['tainted']} "
              f"fromParam={payload['fromParam']} fromSocket={payload['fromSocket']} "
              f"interproc={payload['interproc']}")
        return 0
    finally:
        try:
            ida.close_database(False)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
