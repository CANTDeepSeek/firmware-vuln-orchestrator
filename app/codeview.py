"""IDA 风格代码视图的数据层：真实反汇编 + 基本块 + 简化伪代码 + 交叉引用。

数据来源：
- 二进制本身：用 WSL 的 objdump 按函数地址反汇编（真实指令）；
- 函数/交叉引用台账：functions-*.csv、xrefs-*.csv（真实调用关系）；
- 注释/改名：code_annotations 表。

没有反汇编器时明确标注“不可用”，不编造指令。

【阅读定位】辅助模块：代码浏览页（/code、/file、反汇编）的数据层，初学可跳过。
"""
from __future__ import annotations

import os
import re
import subprocess
import time

from . import artifacts as artifacts_mod

DISASM_CACHE: dict[tuple[str, int, int], dict] = {}
CACHE_TTL = 600

CALL_RE = re.compile(r"\bcall\b\s+(?:DWORD PTR )?(?:ds:)?(0x[0-9a-fA-F]+|<[^>]+>)")
JMP_RE = re.compile(r"\b(j[a-z]+|jmp)\b\s+(0x[0-9a-fA-F]+|<[^>]+>)")


def resolve_binary(root: str, file: str) -> str:
    """把台账里的 file（rootfs 相对/制品相对）解析成磁盘上的真实 ELF。"""
    if not root:
        return ""
    rel = artifacts_mod.resolve_product_path(root, file)
    if not rel:
        return ""
    path = os.path.join(root, rel.replace("/", os.sep))
    return path if os.path.isfile(path) else ""


def _wsl_path(path: str) -> str:
    path = os.path.abspath(path)
    drive = path[0].lower()
    rest = path[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


SECTION_RE = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)")


def _elf_sections(path: str) -> list[tuple[str, int, int, int]]:
    """readelf -S：返回 [(name, addr, offset, size)]。"""
    command = ["wsl", "-e", "bash", "-lc",
               f"readelf -S -W '{_wsl_path(path)}' 2>/dev/null"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows = []
    for line in (completed.stdout or "").splitlines():
        match = SECTION_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        try:
            rows.append((name, int(match.group(3), 16), int(match.group(4), 16),
                         int(match.group(5), 16)))
        except ValueError:
            continue
    return rows


def map_string_xrefs(path: str, items: list[dict], max_refs: int = 60) -> list[dict]:
    """把「字符串（文件偏移）」映射成「引用它的指令 + 所在函数」。

    做法：readelf 把文件偏移换成虚拟地址，再用 objdump 反汇编找操作数里出现该地址的指令。
    这是确定性提取，不调模型。
    """
    if not path or not items:
        return []
    sections = _elf_sections(path)
    if not sections:
        return []
    targets: dict[int, str] = {}
    for item in items:
        try:
            offset = int(item.get("off") or 0)
        except (TypeError, ValueError):
            continue
        text = str(item.get("s") or "")
        if not text or not offset:
            continue
        for _name, addr, sec_off, size in sections:
            if sec_off <= offset < sec_off + size:
                targets[addr + (offset - sec_off)] = text
                break
    if not targets:
        return []
    command = ["wsl", "-e", "bash", "-lc",
               f"objdump -d -M intel '{_wsl_path(path)}' 2>/dev/null"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=90)
    except (OSError, subprocess.TimeoutExpired):
        return []
    func_regex = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:")
    insn_regex = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")
    results = []
    func = ""
    pending = dict(targets)
    for line in (completed.stdout or "").splitlines():
        match = func_regex.match(line)
        if match:
            func = match.group(2)
            continue
        match = insn_regex.match(line)
        if not match:
            continue
        addr = int(match.group(1), 16)
        text = match.group(3)
        for vaddr, uri in list(pending.items()):
            if re.search(rf"\b0x{vaddr:x}\b", text):
                results.append({"uri": uri, "vaddr": hex(vaddr), "insn": hex(addr),
                                "func": func, "text": text[:120]})
                pending.pop(vaddr, None)
                if len(results) >= max_refs:
                    return results
    return results


def find_compare_calls(path: str, symbols: tuple[str, ...] = ("strcmp", "strncmp", "memcmp"),
                       max_hits: int = 200) -> list[dict]:
    """找字符串比较调用点：返回 [{func, insn, callee, window}]，window 是前几条指令。"""
    if not path:
        return []
    command = ["wsl", "-e", "bash", "-lc",
               f"objdump -d -M intel '{_wsl_path(path)}' 2>/dev/null"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=90)
    except (OSError, subprocess.TimeoutExpired):
        return []
    func_regex = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:")
    insn_regex = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")
    hits: list[dict] = []
    func = ""
    window: list[str] = []
    for line in (completed.stdout or "").splitlines():
        match = func_regex.match(line)
        if match:
            func = match.group(2)
            window = []
            continue
        match = insn_regex.match(line)
        if not match:
            continue
        addr = int(match.group(1), 16)
        text = match.group(3)
        if "call" in text and any(sym in text for sym in symbols):
            hits.append({"func": func, "insn": hex(addr), "callee": text.strip()[:80],
                         "window": window[-6:]})
            if len(hits) >= max_hits:
                return hits
        window.append(text.strip())
    return hits


def symbol_addr(path: str, symbol: str) -> int:
    """在符号表里找函数地址；找不到返回 0。"""
    symbol = str(symbol or "").strip()
    if not path or not symbol:
        return 0
    command = ["wsl", "-e", "bash", "-lc",
               f"objdump -t '{_wsl_path(path)}' 2>/dev/null | grep -F ' {symbol}' | head -1"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    line = (completed.stdout or "").strip()
    if not line:
        return 0
    parts = line.split()
    for part in parts[:3]:
        try:
            return int(part, 16)
        except ValueError:
            continue
    return 0


def disassemble_symbol(path: str, symbol: str, max_bytes: int = 16384) -> dict:
    """按符号名反汇编（不依赖地址），用于地址缺失/节内偏移的情况。"""
    data = {"ok": False, "error": "", "instructions": [], "arch": "x86", "range": []}
    if not path or not symbol or str(symbol).startswith(("sub_", "loc_")):
        return data
    command = ["wsl", "-e", "bash", "-lc",
               f"objdump -d -M intel --disassemble='{symbol}' '{_wsl_path(path)}' 2>/dev/null"]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=25)
    except (OSError, subprocess.TimeoutExpired) as error:
        data["error"] = f"objdump 符号反汇编失败：{error}"
        return data
    instructions = []
    pattern = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")
    for line in (completed.stdout or "").splitlines():
        match = pattern.match(line)
        if not match:
            continue
        addr = int(match.group(1), 16)
        text = match.group(3).strip()
        if not text:
            continue
        instructions.append({
            "addr": addr, "addrHex": hex(addr), "bytes": match.group(2).strip(),
            "mnemonic": text.split()[0], "text": text,
            "call": CALL_RE.search(text).group(1) if CALL_RE.search(text) else "",
            "jump": JMP_RE.search(text).group(1) if JMP_RE.search(text) else "",
        })
        if len(instructions) * 8 >= max_bytes:
            break
    if instructions:
        data.update({"ok": True, "instructions": instructions})
    else:
        data["error"] = f"符号 {symbol} 反汇编为空"
    return data


def disassemble(path: str, start: int, size: int, max_bytes: int = 8192) -> dict:
    """调用 objdump 反汇编 [start, start+min(size,max_bytes))。"""
    end = start + max(16, min(size or 64, max_bytes))
    key = (path, start, end)
    cached = DISASM_CACHE.get(key)
    if cached and time.time() - cached["at"] < CACHE_TTL:
        return cached["data"]
    command = [
        "wsl", "-e", "bash", "-lc",
        f"objdump -d -M intel --start-address={hex(start)} --stop-address={hex(end)} '{_wsl_path(path)}'",
    ]
    data = {"ok": False, "error": "", "instructions": [], "arch": "x86", "range": [hex(start), hex(end)]}
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="ignore", timeout=25)
        lines = (completed.stdout or "").splitlines()
        instructions = []
        pattern = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")
        for line in lines:
            match = pattern.match(line)
            if not match:
                continue
            addr = int(match.group(1), 16)
            raw = match.group(2).strip()
            text = match.group(3).strip()
            if not text:
                continue
            mnemonic = text.split()[0]
            instructions.append({
                "addr": addr, "addrHex": hex(addr), "bytes": raw,
                "mnemonic": mnemonic, "text": text,
                "call": CALL_RE.search(text).group(1) if CALL_RE.search(text) else "",
                "jump": JMP_RE.search(text).group(2) if JMP_RE.search(text) else "",
            })
        if instructions:
            data.update({"ok": True, "instructions": instructions,
                         "arch": "x86-32" if ":     file format elf32" in (completed.stdout or "") else "x86-64"})
        else:
            data["error"] = (completed.stderr or "objdump 未返回指令").strip()[:300]
    except subprocess.TimeoutExpired:
        data["error"] = "objdump 超时（25s）"
    except OSError as error:
        data["error"] = f"无法调用 WSL/objdump：{error}"
    DISASM_CACHE[key] = {"at": time.time(), "data": data}
    return data


def build_blocks(instructions: list[dict], func_addr: int) -> list[dict]:
    """按跳转目标切基本块，给出真实控制流边。"""
    if not instructions:
        return []
    addrs = [item["addr"] for item in instructions]
    addr_set = set(addrs)
    leaders = {addrs[0]}
    for item in instructions:
        target = item.get("jump")
        if target.startswith("0x"):
            try:
                value = int(target, 16)
            except ValueError:
                continue
            if value in addr_set:
                leaders.add(value)
        if item["mnemonic"].startswith("j") or item["mnemonic"] in ("ret", "call"):
            index = addrs.index(item["addr"])
            if index + 1 < len(addrs):
                leaders.add(addrs[index + 1])
    leaders = sorted(leaders)
    blocks = []
    for index, start in enumerate(leaders):
        end = leaders[index + 1] if index + 1 < len(leaders) else None
        body = [item for item in instructions if item["addr"] >= start and (end is None or item["addr"] < end)]
        if not body:
            continue
        tail = body[-1]
        successors = []
        target = tail.get("jump")
        if target.startswith("0x"):
            successors.append(target)
        if tail["mnemonic"].startswith("j") and tail["mnemonic"] != "jmp" and end is not None:
            successors.append(hex(end))
        elif tail["mnemonic"] not in ("jmp", "ret") and end is not None:
            successors.append(hex(end))
        blocks.append({
            "id": f"loc_{start:x}",
            "addr": hex(start),
            "lines": [{"addr": item["addrHex"], "text": item["text"]} for item in body],
            "successors": [value for value in dict.fromkeys(successors)],
            "tail": tail["text"],
            "hasCall": any(item["mnemonic"] == "call" for item in body),
        })
    return blocks


def pseudocode(instructions: list[dict], func_name: str, xrefs: dict | None = None) -> list[str]:
    """把汇编折成可读的简化伪代码（标注“由汇编推导”，不是真反编译）。"""
    lines: list[str] = [f"// {func_name} — 由 objdump 汇编推导的简化伪代码（非 Hex-Rays）"]
    depth = 1
    for item in instructions:
        text = item["text"]
        mnemonic = item["mnemonic"]
        indent = "    " * depth
        if mnemonic == "call":
            target = item.get("call") or "?"
            name = target.strip("<>")
            lines.append(f"{indent}{name}();")
        elif mnemonic in ("ret", "retn"):
            lines.append(f"{indent}return;")
        elif mnemonic.startswith("j"):
            target = item.get("jump") or "?"
            if mnemonic == "jmp":
                lines.append(f"{indent}goto {target};")
            else:
                lines.append(f"{indent}if (/* {mnemonic} */) goto {target};")
        elif mnemonic in ("push", "pop", "mov", "lea", "add", "sub", "xor", "and", "or",
                          "cmp", "test", "inc", "dec", "shl", "shr", "imul", "movzx",
                          "movsx", "not", "neg", "nop", "leave", "enter"):
            lines.append(f"{indent}{text};")
        else:
            lines.append(f"{indent}__asm(\"{text}\");")
    lines.append("}")
    return lines[:400]


_XREF_ROWS_CACHE: dict[tuple[str, float], list[dict]] = {}


def _xref_rows(xrefs_csv: str) -> list[dict]:
    """把 xrefs 台账整表读一次并缓存：这份 CSV 有几万行，每次请求重读要 200ms+。"""
    try:
        stamp = os.path.getmtime(xrefs_csv)
    except OSError:
        return []
    key = (xrefs_csv, stamp)
    hit = _XREF_ROWS_CACHE.get(key)
    if hit is not None:
        return hit
    import csv
    rows: list[dict] = []
    try:
        with open(xrefs_csv, "r", encoding="utf-8", errors="ignore", newline="") as handle:
            for record in csv.DictReader(handle):
                rows.append({
                    "file": str(record.get("file") or "").strip(),
                    "caller": str(record.get("caller") or "").strip(),
                    "callee": str(record.get("callee") or "").strip(),
                    "caller_addr": str(record.get("caller_addr") or ""),
                    "callee_addr": str(record.get("callee_addr") or ""),
                })
    except OSError:
        return []
    _XREF_ROWS_CACHE.clear()
    _XREF_ROWS_CACHE[key] = rows
    return rows


def load_xrefs(xrefs_csv: str, file: str, name: str, limit: int = 200) -> dict:
    """从 xrefs 台账取该函数的调用者/被调用者（兼容 rootfs 相对路径）。"""
    callers: list[dict] = []
    callees: list[dict] = []
    if not xrefs_csv or not os.path.isfile(xrefs_csv):
        return {"callers": callers, "callees": callees}
    targets = {file}
    parts = file.split("/")
    for index, part in enumerate(parts[:-1]):
        if re.match(r"^root[-_]?\d", part):
            targets.add("/".join(parts[index + 1:]))
            break
    for record in _xref_rows(xrefs_csv):
        row_file = record["file"]
        caller = record["caller"]
        callee = record["callee"]
        if "<" in row_file or row_file not in targets:
            continue
        if callee == name and len(callers) < limit:
            callers.append({"caller": caller,
                            "caller_addr": record["caller_addr"],
                            "callee_addr": record["callee_addr"]})
            if caller == name and len(callees) < limit:
                callees.append({"callee": callee,
                                "callee_addr": record["callee_addr"],
                                "kind": str(record.get("callee_kind") or "")})
    return {"callers": callers, "callees": callees}
