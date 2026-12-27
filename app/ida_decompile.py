"""按需反编译：只给 ida-facts.json 里指定的函数补 Hex-Rays 伪代码（不重跑 collect）。

G6 溯源时如果切片里的上游函数（upstreamPaths 上的节点）在 facts 里只有元数据、
没有伪代码，就会判 unknown。与其让人回头手动重导全量，G6 可以按自己缺的函数名
调用这里增量补齐。

用法（由 app/ida_bridge.py 在 IDA 的 Python 环境下调用，不要用普通 Python 直接跑）：
    python ida_decompile.py --input target.bin --facts ida-facts.json --focus f1,f2

行为：
- 在 facts["functions"] 里按名字找到目标（已存在才处理，不新增函数）；
- 已有 pseudocode 的跳过；
- Hex-Rays 反编译后回填 functions[].pseudocode / asm，同时回填 dangerous[].callers[]
  里同名条目的空白伪代码（两处保持同一份原文）；
- 更新 stats.decompiled、在 facts["autoDecompiled"] 里记下本次新增的函数名；
- 原子写回同一个 facts 文件（.tmp + os.replace）。
"""
from __future__ import annotations

import argparse
import json
import os
import traceback

try:
    import idapro as ida  # noqa: F401
except ModuleNotFoundError:  # 旧版 idalib
    import ida  # noqa: F401

import ida_auto
import ida_funcs
import ida_hexrays
import ida_lines
import idautils


def _norm(name: str) -> str:
    text = str(name or "").strip().lstrip(".")
    if text.lower().startswith("sub_"):
        try:
            return f"sub_{int(text[4:], 16):X}"
        except ValueError:
            return text
    return text


def _asm_for(ea: int, limit_lines: int = 400) -> str:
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


def _find_func(facts: dict, raw: str) -> dict | None:
    funcs = facts.get("functions") or []
    target = _norm(raw)
    for item in funcs:
        if str(item.get("name") or "") == str(raw).strip() or _norm(item.get("name")) == target:
            return item
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--facts", required=True)
    parser.add_argument("--focus", default="")
    parser.add_argument("--max-chars", type=int, default=60000)
    args = parser.parse_args()

    try:
        with open(args.facts, "r", encoding="utf-8") as handle:
            facts = json.load(handle)
    except (OSError, ValueError) as error:
        print("NH_IDA_ERROR", f"读 facts 失败：{error}")
        return 2

    names = [x.strip() for x in (args.focus or "").split(",") if x.strip()]
    wanted: list[dict] = []
    skipped = 0
    for name in names:
        item = _find_func(facts, name)
        if item is None:
            skipped += 1
            continue
        if str(item.get("pseudocode") or "").strip():
            skipped += 1
            continue
        if item in wanted:
            continue
        wanted.append(item)

    added: list[str] = []
    failed: list[str] = []
    errors: list[str] = facts.setdefault("errors", [])
    if wanted:
        if ida.open_database(args.input, True) != 0:
            raise RuntimeError(f"open_database 失败：{args.input}")
        try:
            ida_auto.auto_wait()
            try:
                has_hexrays = bool(ida_hexrays.init_hexrays_plugin())
            except Exception:  # noqa: BLE001
                has_hexrays = False
            if not has_hexrays:
                raise RuntimeError("Hex-Rays 不可用，无法反编译")
            for item in wanted:
                name = str(item.get("name") or "")
                try:
                    ea = int(str(item.get("ea")), 16)
                    cfunc = ida_hexrays.decompile(ea)
                    if cfunc is None:
                        failed.append(name)
                        continue
                    lines = [ida_lines.tag_remove(line.line) for line in cfunc.get_pseudocode()]
                    text = "\n".join(lines).strip()
                    if not text:
                        failed.append(name)
                        continue
                    item["pseudocode"] = text[: args.max_chars]
                    if not str(item.get("asm") or "").strip():
                        asm = _asm_for(ea)
                        if asm:
                            item["asm"] = asm[:120000]
                    item["autoDecompiled"] = True
                    # dangerous[].callers[] 与 functions[] 存的是同一函数的两份，空白的一并补上。
                    for group in facts.get("dangerous") or []:
                        for caller in group.get("callers") or []:
                            if (str(caller.get("func") or "") == name
                                    and not str(caller.get("pseudocode") or "").strip()):
                                caller["pseudocode"] = text[: args.max_chars]
                    added.append(name)
                except Exception as error:  # noqa: BLE001
                    failed.append(name)
                    errors.append(f"auto-decompile {name}: {error}")
        finally:
            try:
                ida.close_database(False)
            except Exception:  # noqa: BLE001
                pass

    if added:
        facts["stats"]["decompiled"] = sum(
            1 for item in (facts.get("functions") or []) if str(item.get("pseudocode") or "").strip())
        prev = [str(x) for x in (facts.get("autoDecompiled") or [])]
        facts["autoDecompiled"] = prev + [x for x in added if x not in prev]
        tmp = args.facts + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(facts, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, args.facts)

    print("NH_IDA_OK", json.dumps({
        "focus": len(names), "wanted": len(wanted), "added": added,
        "failed": failed, "skipped": skipped,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001
        print("NH_IDA_ERROR", error)
        traceback.print_exc()
        raise SystemExit(1)
