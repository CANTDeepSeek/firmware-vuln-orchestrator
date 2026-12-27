"""在 IDA idalib 的 Python 环境中运行：把二进制变成可复核的事实包。

用法（由 app/ida.py 调用，不要用普通 Python 直接跑）：
    python ida_export.py --input target.bin --out facts.json --max-functions 400

【阅读定位】辅助模块：在 IDA 环境里跑的事实导出脚本，初学可跳过。

输出 JSON 结构：
{
  "input": "...", "arch": "metapc", "bits": 64, "imagebase": "0x140000000",
  "stats": {"functions": 0, "imports": 0, "dangerous": 0, "decompiled": 0},
  "functions": [{"name": "...", "ea": "0x...", "size": 0}],
  "imports": [{"name": "system", "ea": "0x..."}],
  "dangerous": [{"import": "system", "ea": "0x...", "callers": [
      {"func": "sub_...", "funcEa": "0x...", "callEa": "0x...", "pseudocode": "..."}
  ]}],
  "errors": []
}
"""
from __future__ import annotations

import argparse
import json
import os
import re
import traceback

# 必须是第一个 import（IDA 9.x 的 idalib 包名是 idapro，8.x 是 ida）
try:
    import idapro as ida  # noqa: F401
except ModuleNotFoundError:  # 旧版 idalib
    import ida  # noqa: F401

import ida_auto
import ida_funcs
import ida_hexrays
import ida_lines
import ida_nalt
import ida_xref
import idaapi
import idautils
import idc


DANGEROUS = re.compile(
    r"^(system|popen|_popen|execl|execlp|execle|execv|execvp|execve|WinExec|"
    r"ShellExecuteA|ShellExecuteW|CreateProcessA|CreateProcessW|"
    r"strcpy|strcat|sprintf|vsprintf|memcpy|memmove|sscanf|gets|"
    r"fopen|open|unlink|remove|rename)$",
    re.I,
)


def _read_int(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().strip(), 0)
    except (OSError, ValueError):
        return default


def collect(input_path: str, max_functions: int, decompile_limit: int,
            focus: set[str] | None = None) -> dict:
    facts = {
        "input": input_path,
        "arch": "",
        "bits": 0,
        "imagebase": "0x0",
        "entry": "",
        "stats": {"functions": 0, "imports": 0, "dangerous": 0, "decompiled": 0},
        "functions": [],
        "imports": [],
        "dangerous": [],
        "errors": [],
        "has_hexrays": False,
    }
    if ida.open_database(input_path, True) != 0:
        raise RuntimeError(f"open_database 失败：{input_path}")
    try:
        ida_auto.auto_wait()
        try:
            import ida_ida
            facts["arch"] = str(ida_ida.inf_get_procname() or "")
            facts["bits"] = 64 if ida_ida.inf_is_64bit() else 32
        except Exception as error:  # noqa: BLE001 - 老版本回退
            try:
                info = idaapi.get_inf_structure()
                facts["arch"] = str(getattr(info, "procname", "") or "")
                facts["bits"] = 64 if getattr(info, "is_64bit", lambda: False)() else 32
            except Exception:  # noqa: BLE001
                facts["errors"].append(f"inf_structure: {error}")
        try:
            facts["imagebase"] = hex(idaapi.get_imagebase())
        except Exception:
            try:
                facts["imagebase"] = hex(ida_nalt.get_imagebase())
            except Exception:
                pass
        try:
            facts["entry"] = hex(idc.get_inf_attr(idc.INF_START_EA))
        except Exception:
            pass

        for index, ea in enumerate(idautils.Functions()):
            if index >= max_functions:
                break
            try:
                size = idc.get_func_attr(ea, idc.FUNCATTR_END) - ea
            except Exception:
                size = 0
            # 调用者列表：判断"某个 URI 处理函数是否能从网络入口走到"要靠这张图。
            callers = []
            try:
                for xref in idautils.XrefsTo(ea, ida_xref.XREF_ALL):
                    owner = ida_funcs.get_func(xref.frm)
                    if owner is None or owner.start_ea == ea:
                        continue
                    callers.append(hex(owner.start_ea))
                    if len(callers) >= 24:
                        break
            except Exception:
                pass
            # 数据引用：函数地址被写进 .data/.rodata 说明它可能挂在函数指针表/vtable 上，
            # HTTP 分发往往就是这么注册的，静态 call xref 看不到。
            data_refs = []
            try:
                for xref in idautils.DataRefsTo(ea):
                    data_refs.append(hex(xref))
                    if len(data_refs) >= 12:
                        break
            except Exception:
                pass
            facts["functions"].append({
                "name": idc.get_func_name(ea) or f"sub_{ea:X}",
                "ea": hex(ea), "size": int(size),
                "callers": sorted(set(callers)),
                "dataRefs": data_refs,
            })
        facts["stats"]["functions"] = len(facts["functions"])

        # 第二遍：谁在读"装着函数指针的那块数据"——HTTP 分发就是靠读表完成的。
        try:
            for item in facts["functions"]:
                refs = item.get("dataRefs") or []
                if not refs:
                    continue
                readers = []
                for data_addr in refs[:3]:
                    try:
                        addr = int(data_addr, 16)
                    except (TypeError, ValueError):
                        continue
                    for xref in idautils.XrefsTo(addr, ida_xref.XREF_ALL):
                        owner = ida_funcs.get_func(xref.frm)
                        if owner is None:
                            continue
                        readers.append({
                            "func": idc.get_func_name(owner.start_ea) or f"sub_{owner.start_ea:X}",
                            "funcEa": hex(owner.start_ea),
                            "readEa": hex(xref.frm),
                            "tableEa": data_addr,
                        })
                        if len(readers) >= 4:
                            break
                    if len(readers) >= 4:
                        break
                if readers:
                    item["tableReaders"] = readers
        except Exception as error:  # noqa: BLE001
            facts["errors"].append(f"tableReaders: {error}")

        import_list = []

        def _collect_import(ea, name, ordinal):
            import_list.append((ea, name or f"ord_{ordinal}", ordinal))
            return True

        collected = False
        for module_name in ("ida_import", "ida_nalt"):
            try:
                module = __import__(module_name)
                if hasattr(module, "get_import_module_qty") and hasattr(module, "enum_import_names"):
                    for index in range(module.get_import_module_qty()):
                        module.enum_import_names(index, _collect_import)
                    collected = True
                    break
            except Exception:  # noqa: BLE001 - 换下一个 API
                continue
        if not collected:
            try:
                import_list = list(idautils.Imports())
            except Exception as error:  # noqa: BLE001
                facts["errors"].append(f"imports: {error}")
        dangerous_imports = []
        for ea, name, _ordinal in import_list:
            display = str(name or "")
            facts["imports"].append({"name": display, "ea": hex(ea)})
            if DANGEROUS.match(display.split("@")[0].strip()):
                dangerous_imports.append((ea, display))
        facts["stats"]["imports"] = len(facts["imports"])
        facts["stats"]["dangerous"] = len(dangerous_imports)

        try:
            facts["has_hexrays"] = bool(ida_hexrays.init_hexrays_plugin())
        except Exception as error:  # noqa: BLE001
            facts["errors"].append(f"hexrays: {error}")

        decompiled_functions = set()
        for import_ea, import_name in dangerous_imports:
            callers = []
            seen_funcs = set()
            candidates = []
            for xref in idautils.XrefsTo(import_ea, ida_xref.XREF_ALL):
                func = ida_funcs.get_func(xref.frm)
                if func is None:
                    continue
                name = idc.get_func_name(func.start_ea) or ""
                if name.startswith(".") or name.endswith(".plt"):
                    # PLT thunk：真正的调用者要到 thunk 的 xref 里找。
                    for inner in idautils.XrefsTo(func.start_ea, ida_xref.XREF_ALL):
                        real = ida_funcs.get_func(inner.frm)
                        if real is not None and real.start_ea != func.start_ea:
                            candidates.append((real, inner.frm))
                    continue
                candidates.append((func, xref.frm))
            for func, call_ea in candidates:
                if func is None or func.start_ea in seen_funcs:
                    continue
                seen_funcs.add(func.start_ea)
                caller = {
                    "func": idc.get_func_name(func.start_ea) or f"sub_{func.start_ea:X}",
                    "funcEa": hex(func.start_ea),
                    "callEa": hex(call_ea),
                    "pseudocode": "",
                }
                if (facts["has_hexrays"] and func.start_ea not in decompiled_functions
                        and facts["stats"]["decompiled"] < decompile_limit):
                    try:
                        cfunc = ida_hexrays.decompile(func.start_ea)
                        if cfunc is not None:
                            lines = [ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()]
                            caller["pseudocode"] = "\n".join(lines)[:60000]
                            decompiled_functions.add(func.start_ea)
                            facts["stats"]["decompiled"] += 1
                    except Exception as error:  # noqa: BLE001
                        facts["errors"].append(f"decompile {caller['func']}: {error}")
                asm = _asm_for(func.start_ea)
                if asm:
                    caller["asm"] = asm[:120000]
                callers.append(caller)
                if len(callers) >= 8:
                    break
            if callers:
                facts["dangerous"].append({
                    "import": import_name, "ea": hex(import_ea), "callers": callers,
                })

        # 第二遍：给"会被分析到的函数"补伪代码。
        # 只反编译 12 个危险调用点是不够的——分析师没有伪代码等于瞎看。
        try:
            focus_set = focus or set()
            alias = _resolve_focus(facts, focus_set)
            if alias:
                facts["focusAlias"] = alias
                focus_set |= set(alias.values())
            facts["decompiled"] = _decompile_pass(facts, decompile_limit, focus_set)
        except Exception as error:  # noqa: BLE001
            facts["errors"].append(f"decompile pass: {error}")
    finally:
        try:
            ida.close_database(False)
        except Exception:
            pass
    return facts


def _norm_name(name: str) -> str:
    """统一函数名：去掉前导点，sub_08051706 与 sub_8051706 视为同一个。"""
    text = str(name or "").strip().lstrip(".")
    low = text.lower()
    if low.startswith("sub_"):
        try:
            return f"sub_{int(text[4:], 16):X}"
        except ValueError:
            return text
    return text


def _resolve_focus(facts: dict, focus: set[str]) -> dict:
    """链里写的可能是函数中间的地址（xref 猜出来的），映射到真正包含它的函数。

    返回 {请求名: 真实函数名}。IDA 只能反编译函数起点，中间地址必须往上找。
    """
    if not focus:
        return {}
    by_ea = {}
    for item in facts.get("functions") or []:
        try:
            by_ea[int(str(item.get("ea")), 16)] = item
        except (TypeError, ValueError):
            continue
    starts = sorted(by_ea.items())
    alias: dict[str, str] = {}
    for name in focus:
        norm = _norm_name(name)
        direct = next((item for ea, item in starts if _norm_name(item.get("name")) == norm), None)
        if direct is not None:
            continue
        addr = None
        low = norm.lower()
        if low.startswith("sub_"):
            try:
                addr = int(norm[4:], 16)
            except ValueError:
                addr = None
        if addr is None:
            continue
        # 二分找 <= addr 的最近函数起点，再用 size 判包含
        lo, hi = 0, len(starts) - 1
        best = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid][0] <= addr:
                best = starts[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        if best is None:
            continue
        item = best[1]
        size = int(item.get("size") or 0)
        if size and best[0] <= addr < best[0] + size:
            alias[name] = str(item.get("name"))
    return alias


def _reachable_eas(facts: dict) -> set[str]:
    """从 listen/accept（没有则 main）沿 callees 可达的函数地址集合。"""
    funcs = {str(item.get("ea")): item for item in facts.get("functions") or []}
    net = {ea for ea, item in funcs.items()
           if str(item.get("name")).lstrip(".") in ("listen", "accept", "accept4")}
    anchors: set[str] = set()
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
    seen = set(anchors)
    stack = list(anchors)
    while stack:
        node = stack.pop()
        for nxt in callees.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def _asm_for(ea: int, limit_lines: int = 400) -> str:
    """函数级反汇编文本：给审计/人工复核看"机器码到底做了什么"。"""
    try:
        func = ida_funcs.get_func(ea)
        if func is None:
            return ""
        out = []
        for head in idautils.Heads(func.start_ea, func.end_ea):
            line = ida_lines.tag_remove(ida_lines.generate_disasm_line(head, 0) or "")
            if not line:
                continue
            out.append(f"{head:08X}  {line}")
            if len(out) >= limit_lines:
                out.append("... (截断)")
                break
        return "\n".join(out)
    except Exception:  # noqa: BLE001
        return ""


def _decompile_pass(facts: dict, limit: int, focus: set[str] | None = None) -> dict:
    """按优先级给函数补伪代码：危险调用点 > 网络可达 > 代码量大的。"""
    if limit <= 0:
        return {"total": 0, "withPseudo": 0, "skipped": "limit=0"}
    reachable = _reachable_eas(facts)
    focus_norm = {_norm_name(name) for name in (focus or set())}
    has_pseudo = set()
    # 第一遍只把伪代码写在 dangerous[].callers[] 里，functions[] 还是空的。
    # 回填过去，否则同一函数在 functions[] 里看着"没有伪代码"。
    by_ea: dict[str, dict] = {str(item.get("ea")): item
                              for item in facts.get("functions") or []}
    for item in facts.get("dangerous") or []:
        for caller in item.get("callers") or []:
            code = str(caller.get("pseudocode") or "").strip()
            if not code:
                continue
            has_pseudo.add(str(caller.get("funcEa", "")))
            target = by_ea.get(str(caller.get("funcEa", "")))
            if target is not None and not str(target.get("pseudocode") or "").strip():
                target["pseudocode"] = code[:60000]
                target["fromDangerous"] = item.get("import")
    branches = []
    for item in facts.get("functions") or []:
        ea = str(item.get("ea"))
        if ea in has_pseudo:
            continue
        score = 0
        if _norm_name(item.get("name")) in focus_norm:
            score += 10000  # 链里点名的函数必须优先反编译
        if ea in reachable:
            score += 100
        size = int(item.get("size") or 0)
        score += min(size // 32, 40)
        branches.append((score, ea, item))
    branches.sort(key=lambda row: (-row[0], row[1]))
    done = 0
    for _score, ea, item in branches:
        if done >= limit:
            break
        try:
            cfunc = ida_hexrays.decompile(int(ea, 16))
            if cfunc is None:
                item["decompileError"] = "decompile 返回空"
                continue
            lines = [ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()]
            text = "\n".join(lines).strip()
            if not text:
                item["decompileError"] = "伪代码为空"
                continue
            item["pseudocode"] = text[:60000]
            item["reachable"] = ea in reachable
            asm = _asm_for(int(ea, 16))
            if asm:
                item["asm"] = asm[:120000]
            done += 1
        except Exception as error:  # noqa: BLE001
            item["decompileError"] = str(error)[:160]
            continue
    facts["stats"]["decompiled"] = len(has_pseudo) + done
    return {"total": len(branches), "withPseudo": done,
            "alreadyHad": len(has_pseudo), "reachable": len(reachable)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--max-functions", type=int, default=400)
    parser.add_argument('--decompile-limit', type=int, default=12)
    parser.add_argument('--focus', default='')
    args = parser.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    try:
        focus = {x.strip() for x in (args.focus or '').split(',') if x.strip()}
        facts = collect(args.input, args.max_functions, args.decompile_limit, focus)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(facts, handle, ensure_ascii=False, indent=2)
        print("NH_IDA_OK", args.out)
        return 0
    except Exception as error:  # noqa: BLE001
        payload = {"error": str(error), "traceback": traceback.format_exc()[-4000:]}
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
        print("NH_IDA_ERROR", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())