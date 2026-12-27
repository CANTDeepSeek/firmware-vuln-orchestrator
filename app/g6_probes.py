"""G6 loop 的只读探针执行器。

LLM 只能提出白名单探针请求；这里负责校验、限制、执行，并原样返回证据原文。
绝不执行 shell，也不改数据库 / 二进制。
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

from . import ida_slices
from .ida_bridge import IdaService

ALLOWED_OPS = ("read_file", "grep", "ida_func", "ida_xrefs", "list_funcs", "elf_refs")


class ProbeError(ValueError):
    pass


def _root_of(target: dict) -> str:
    return str((target or {}).get("artifacts_dir")
               or (target or {}).get("artifactsDir") or "").strip()


def _relpath(root: str, path: str) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def _safe_file(root: str, rel: str) -> str:
    """Resolve a path inside root; reject absolute escapes and symlink escapes."""
    if not root or not os.path.isdir(root):
        raise ProbeError("没有可用的 rootfs / artifacts_dir")
    text = str(rel or "").strip().replace("\\", os.sep)
    if not text:
        raise ProbeError("path 为空")
    if os.path.isabs(text):
        raise ProbeError("只接受 rootfs 内相对路径，拒绝绝对路径")
    root_real = os.path.realpath(root)
    cand = os.path.realpath(os.path.join(root_real, text))
    try:
        common = os.path.commonpath([root_real, cand])
    except ValueError as exc:
        raise ProbeError("路径不在 rootfs 内") from exc
    if os.path.normcase(common) != os.path.normcase(root_real):
        raise ProbeError("路径不在 rootfs 内")
    if not os.path.isfile(cand):
        raise ProbeError("文件不存在: %s" % text)
    return cand


def _docroot_roots(root: str, sliced: dict) -> list[str]:
    """Infer rootfs-prefixed docroot dirs from webEntry.servers[].docroot/config."""
    out: list[str] = []
    web = sliced.get("webEntry") if isinstance(sliced.get("webEntry"), dict) else {}
    for srv in web.get("servers") or []:
        doc = str(srv.get("docroot") or "").strip()
        if not doc:
            continue
        cfg = str(srv.get("config") or "").replace("\\", "/")
        prefix = str(srv.get("rootfsPrefix") or "").strip("/")
        if not prefix:
            prefix = cfg.split("/", 1)[0] if "/" in cfg else ""
        cand = os.path.join(root, prefix, doc.lstrip("/")) if prefix else os.path.join(root, doc.lstrip("/"))
        cand = os.path.realpath(cand)
        if os.path.isdir(cand) and cand not in out:
            out.append(cand)
    return out


def _read_text(path: str, max_bytes: int = 256 * 1024) -> str:
    try:
        if os.path.getsize(path) > max_bytes:
            raise ProbeError("文件超过 %d 字节上限" % max_bytes)
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise ProbeError("读文件失败: %s" % exc) from exc
    if len(raw) > max_bytes:
        raise ProbeError("文件超过 %d 字节上限" % max_bytes)
    if b"\0" in raw:
        raise ProbeError("拒绝二进制文件")
    return raw.decode("utf-8", "replace")


def _read_file(root: str, args: dict) -> dict:
    rel = str(args.get("path") or "")
    path = _safe_file(root, rel)
    start = int(args.get("start") or 1)
    end = int(args.get("end") or (start + 79))
    if start < 1:
        start = 1
    if end < start:
        raise ProbeError("end 必须 >= start")
    if end - start + 1 > 80:
        end = start + 79
    lines = _read_text(path).splitlines()
    picked = []
    for i in range(start, min(end, len(lines)) + 1):
        picked.append({"no": i, "text": lines[i - 1]})
    text = "\n".join(x["text"] for x in picked)
    return {"file": _relpath(root, path), "start": start, "end": end,
            "lines": picked, "text": text, "totalLines": len(lines)}


def _scope_roots(root: str, sliced: dict, scope: Any) -> list[str]:
    if isinstance(scope, list):
        out: list[str] = []
        for s in scope:
            out.extend(_scope_roots(root, sliced, s))
        return out
    s = str(scope or "rootfs").strip()
    if s in ("", "rootfs", "root", "."):
        return [root]
    if s == "docroot":
        dirs = _docroot_roots(root, sliced)
        return dirs or [root]
    # 允许模型给 rootfs 内相对目录，比如 "root-2.0.3/home/www"
    if os.path.isabs(s):
        raise ProbeError("scope 只接受 rootfs 内相对路径")
    root_real = os.path.realpath(root)
    cand = os.path.realpath(os.path.join(root_real, s))
    try:
        ok = os.path.commonpath([root_real, cand]) == root_real
    except ValueError:
        ok = False
    if not ok:
        raise ProbeError("scope 不在 rootfs 内: %s" % s)
    if os.path.isdir(cand):
        return [cand]
    if os.path.isfile(cand):
        return [os.path.dirname(cand)]
    raise ProbeError("scope 不在 rootfs 内: %s" % s)


def _grep(root: str, sliced: dict, args: dict, timeout_sec: float = 5.0) -> dict:
    pattern = str(args.get("pattern") or "")
    if not pattern:
        raise ProbeError("pattern 为空")
    if len(pattern) > 500:
        raise ProbeError("pattern 太长")
    try:
        rx = re.compile(pattern)
    except re.error as exc:
        raise ProbeError("非法正则: %s" % exc) from exc
    scope = args.get("scope") or "rootfs"
    roots = _scope_roots(root, sliced, scope)
    max_hits = int(args.get("max_hits") or 20)
    max_hits = max(1, min(max_hits, 20))
    max_files = int(args.get("max_files") or 3000)
    max_files = max(1, min(max_files, 3000))
    deadline = time.monotonic() + max(0.2, float(timeout_sec))
    scanned = 0
    hits: list[dict] = []
    stop = False
    for base in roots:
        for cur, dirs, files in os.walk(base):
            dirs[:] = sorted([d for d in dirs if d not in (".git", "__pycache__", "node_modules", "proc", "sys", "dev")])
            for name in sorted(files):
                if time.monotonic() > deadline:
                    stop = True
                    break
                p = os.path.join(cur, name)
                try:
                    if os.path.getsize(p) > 1024 * 1024:
                        continue
                    with open(p, "rb") as fh:
                        raw = fh.read(1024 * 1024)
                except OSError:
                    continue
                if b"\0" in raw:
                    continue
                scanned += 1
                text = raw.decode("utf-8", "replace")
                for i, line in enumerate(text.splitlines(), 1):
                    if rx.search(line):
                        hits.append({"file": _relpath(root, p), "line": i,
                                     "text": line.strip()[:400]})
                        if len(hits) >= max_hits:
                            stop = True
                            break
                if stop or scanned >= max_files:
                    stop = True
                    break
            if stop:
                break
        if stop:
            break
    return {"hits": hits, "hitCount": len(hits), "scannedFiles": scanned,
            "truncated": stop, "text": "\n".join(h["text"] for h in hits)}


def _facts_index(runs_dir: str, eid: str) -> list[dict]:
    """Return [{slug, facts, path}] for every facts file under this engagement."""
    out: list[dict] = []
    for slug in ida_slices.facts_slugs(runs_dir, eid):
        folder = os.path.join(runs_dir, eid, "ida", slug)
        path = ""
        for name in ("ida-facts-new.json", "ida-facts.json"):
            p = os.path.join(folder, name)
            if os.path.isfile(p):
                path = p
                break
        if not path:
            continue
        facts = ida_slices.find_facts(runs_dir, eid, slug)
        if isinstance(facts, dict):
            out.append({"slug": slug, "facts": facts, "path": path})
    return out


def _resolve_facts(runs_dir: str, eid: str, sliced: dict, binary: str = "") -> dict | None:
    wanted = str(binary or "").strip()
    if not wanted:
        wanted = str(sliced.get("binary") or "").strip()
        if not wanted:
            wanted = os.path.basename(str(sliced.get("binaryPath") or "").replace("\\", "/"))
    if not wanted:
        return None
    wanted_base = os.path.basename(wanted.replace("\\", "/")).lower()
    for item in _facts_index(runs_dir, eid):
        facts = item["facts"]
        base = os.path.basename(str(facts.get("input") or "").replace("\\", "/")).lower()
        if base == wanted_base or base == wanted.lower():
            return item
    return None


def _find_fn(facts: dict, name: str = "", address: str = "") -> dict | None:
    funcs = facts.get("functions") or []
    if address:
        want = str(address).lower()
        for f in funcs:
            if str(f.get("ea") or "").lower() == want:
                return f
    if name:
        for f in funcs:
            if str(f.get("name") or "") == name:
                return f
        low = name.lower()
        for f in funcs:
            if str(f.get("name") or "").lower() == low:
                return f
    return None


def _data_symbol_refs(facts: dict, name: str) -> list[dict]:
    """Find code references to a data symbol (byte_505BC, dword_..., etc).

    ida_export currently stores per-function ``dataRefs`` = xrefs to the
    function's own address, not a global data-symbol xref table.  For a
    named global variable the usable static evidence is therefore the
    symbol's occurrences in pseudocode/assembly.  Return exact lines so the
    agent can distinguish a write (``= 0``) from a read/test.
    """
    symbol = str(name or "").strip()
    if not symbol:
        return []
    token = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(symbol) + r"(?![A-Za-z0-9_])")
    write = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(symbol)
                       + r"\s*(?:=(?!=)|\+=|-=|\|=|&=|\^=|\+\+|--)")
    hits: list[dict] = []
    for fn in facts.get("functions") or []:
        for field in ("pseudocode", "asm"):
            text = str(fn.get(field) or "")
            if not text or not token.search(text):
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if not token.search(line):
                    continue
                hits.append({
                    "fn": str(fn.get("name") or ""),
                    "ea": str(fn.get("ea") or ""),
                    "field": field,
                    "line": lineno,
                    "role": "write" if write.search(line) else "read",
                    "text": line.strip()[:500],
                })
                if len(hits) >= 60:
                    return hits
    return hits


def _is_all_binary(binary: str) -> bool:
    """Allow ``binary="*"`` for cross-binary searches."""
    return str(binary or "").strip().lower() in ("*", "all", "all-binaries", "all_binaries")


def _binary_name(item: dict) -> str:
    facts = item.get("facts") or {}
    return (os.path.basename(str(facts.get("input") or "").replace("\\", "/"))
            or str(item.get("slug") or "?"))


def _list_funcs(runs_dir: str, eid: str, sliced: dict, args: dict) -> dict:
    """Find functions by name substring, optionally across every IDA facts file.

    This is deliberately a discovery tool: an agent may not know a handler's
    name yet.  It returns enough metadata (address, pseudocode availability,
    caller/table counts) to choose the next function to decompile.
    """
    pattern = str(args.get("pattern") or "").strip().lower()
    binary = str(args.get("binary") or "")
    all_scope = bool(args.get("all")) or _is_all_binary(binary)
    items = _facts_index(runs_dir, eid) if all_scope else []
    if not all_scope:
        item = _resolve_facts(runs_dir, eid, sliced, binary)
        if item:
            items = [item]
    if not items:
        return {"status": "error", "error": "没有可用的 IDA facts%s"
                % ("（binary=*）" if all_scope else "：" + (binary or "当前二进制")),
                "text": ""}
    try:
        limit = int(args.get("limit") or 40)
    except (TypeError, ValueError):
        limit = 40
    limit = max(1, min(limit, 100))
    total = 0
    hits: list[dict] = []
    for item in items:
        facts = item.get("facts") or {}
        bname = _binary_name(item)
        for f in facts.get("functions") or []:
            total += 1
            name = str(f.get("name") or "")
            if pattern and pattern not in name.lower():
                continue
            hits.append({
                "binary": bname,
                "slug": item.get("slug"),
                "name": name,
                "ea": str(f.get("ea") or ""),
                "size": int(f.get("size") or 0),
                "hasPseudo": bool(str(f.get("pseudocode") or "").strip()),
                "reachable": bool(f.get("reachable")),
                "callers": len(f.get("callers") or []),
                "tableReaders": len(f.get("tableReaders") or []),
                "dataRefs": len(f.get("dataRefs") or []),
            })
    # Reachable/pseudocoded/large functions first; names/dedup stable.
    hits.sort(key=lambda h: (0 if h["reachable"] else 1,
                             0 if h["hasPseudo"] else 1,
                             -h["size"], h["name"], h["ea"]))
    matched = len(hits)
    picked = hits[:limit]
    lines = [
        "[%s] %s@%s size=%d pseudo=%s reachable=%s callers=%d tables=%d refs=%d"
        % (h["binary"], h["name"], h["ea"], h["size"],
           "yes" if h["hasPseudo"] else "no",
           "yes" if h["reachable"] else "no",
           h["callers"], h["tableReaders"], h["dataRefs"])
        for h in picked
    ]
    return {
        "status": "ok", "kind": "functions", "pattern": pattern,
        "functionsTotal": total, "matched": matched,
        "hitCount": len(picked), "truncated": matched > len(picked),
        "functions": picked, "text": "\n".join(lines),
    }


def _ida_func(settings, runs_dir: str, eid: str, sliced: dict, args: dict) -> dict:
    binary = str(args.get("binary") or "")
    item = _resolve_facts(runs_dir, eid, sliced, binary)
    if not item:
        return {"status": "error", "error": "没有 %s 的 IDA facts；需先把该二进制送进 G2" % (binary or "当前二进制"),
                "text": ""}
    facts = item["facts"]
    name = str(args.get("name") or "")
    address = str(args.get("address") or "")
    fn = _find_fn(facts, name, address)
    if not fn:
        # list near names for the model's next try
        cand = []
        for f in facts.get("functions") or []:
            n = str(f.get("name") or "")
            if name and name.lower() in n.lower():
                cand.append(n)
            if len(cand) >= 12:
                break
        return {"status": "error", "error": "函数不存在: %s" % (name or address),
                "candidates": cand, "text": ""}
    name = str(fn.get("name") or name)
    pseudo = str(fn.get("pseudocode") or "")
    if not pseudo:
        binary_path = str(facts.get("input") or "")
        try:
            IdaService(settings).decompile_focus(binary_path, item["path"], [name])
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": "按需反编译失败: %s" % str(exc)[:300],
                    "fn": name, "ea": str(fn.get("ea") or ""), "text": ""}
        facts = ida_slices.find_facts(runs_dir, eid, item["slug"]) or facts
        fn = _find_fn(facts, name) or fn
        pseudo = str(fn.get("pseudocode") or "")
    if not pseudo:
        return {"status": "error", "error": "IDA 没返回 %s 的伪代码" % name,
                "fn": name, "ea": str(fn.get("ea") or ""), "text": ""}
    return {"status": "ok", "binary": os.path.basename(str(facts.get("input") or "").replace("\\", "/")),
            "slug": item["slug"], "fn": name, "ea": str(fn.get("ea") or ""),
            "pseudocode": pseudo, "text": pseudo}


def _ida_xrefs(settings, runs_dir: str, eid: str, sliced: dict, args: dict) -> dict:
    binary = str(args.get("binary") or "")
    all_scope = bool(args.get("all")) or _is_all_binary(binary)
    items = _facts_index(runs_dir, eid) if all_scope else []
    if not all_scope:
        item = _resolve_facts(runs_dir, eid, sliced, binary)
        if not item:
            return {"status": "error", "error": "没有 %s 的 IDA facts" % (binary or "当前二进制"),
                    "text": ""}
        items = [item]
    if not items:
        return {"status": "error", "error": "没有任何 IDA facts", "text": ""}
    string = str(args.get("string") or "")
    # Default to all edge types: callers, callees, function-pointer table
    # readers and data references.  The old default only returned dataRefs.
    kind = str(args.get("kind") or "all").lower()
    if string:
        hits = []
        low = string.lower()
        for item in items:
            facts = item.get("facts") or {}
            bname = _binary_name(item)
            for f in facts.get("functions") or []:
                text = str(f.get("pseudocode") or "")
                if low in text.lower() or low in str(f.get("name") or "").lower():
                    line = ""
                    for raw in text.splitlines():
                        if low in raw.lower():
                            line = raw.strip()[:400]
                            break
                    hits.append({"binary": bname, "slug": item.get("slug"),
                                 "fn": str(f.get("name") or ""),
                                 "ea": str(f.get("ea") or ""), "line": line})
                    if len(hits) >= 50:
                        break
            if len(hits) >= 50:
                break
        return {"status": "ok", "kind": "strings", "string": string,
                "hits": hits, "hitCount": len(hits),
                "text": "\n".join("[%s] %s@%s: %s"
                                   % (h["binary"], h["fn"], h["ea"], h["line"])
                                   for h in hits)}
    if len(items) != 1:
        return {"status": "error",
                "error": "非 string 查询请指定单个 binary；用 list_funcs 跨二进制找函数",
                "text": ""}
    item = items[0]
    facts = item["facts"]
    funcs = facts.get("functions") or []
    by_ea = {str(f.get("ea") or "").lower(): f for f in funcs}
    name = str(args.get("name") or "")
    address = str(args.get("address") or "")
    fn = _find_fn(facts, name, address)
    if not fn:
        if kind in ("data", "datarefs", "data_refs", "all", "edges", "xrefs"):
            data_hits = _data_symbol_refs(facts, name)
            if data_hits:
                return {
                    "status": "ok", "binary": _binary_name(item),
                    "slug": item.get("slug"), "kind": "data-symbol",
                    "symbol": name, "hits": data_hits,
                    "hitCount": len(data_hits),
                    "text": "\n".join(
                        "[%s] %s@%s (%s:%d): %s"
                        % (h["role"], h["fn"], h["ea"], h["field"],
                           h["line"], h["text"])
                        for h in data_hits),
                }
            if kind in ("data", "datarefs", "data_refs"):
                return {"status": "error",
                        "error": "数据符号无代码引用: %s" % (name or address),
                        "text": ""}
        return {"status": "error", "error": "函数不存在: %s" % (name or address), "text": ""}
    callers = []
    for ea in fn.get("callers") or []:
        up = by_ea.get(str(ea).lower()) or {}
        callers.append({"ea": str(ea), "name": str(up.get("name") or "")})
    target = str(fn.get("ea") or "").lower()
    callees = []
    for f in funcs:
        if target in [str(x).lower() for x in (f.get("callers") or [])]:
            callees.append({"ea": str(f.get("ea") or ""), "name": str(f.get("name") or "")})
    table_readers = []
    for t in fn.get("tableReaders") or []:
        if not isinstance(t, dict):
            continue
        table_readers.append({
            "func": str(t.get("func") or t.get("name") or ""),
            "funcEa": str(t.get("funcEa") or t.get("ea") or ""),
            "readEa": str(t.get("readEa") or ""),
            "tableEa": str(t.get("tableEa") or ""),
        })
    data_refs = [str(x) for x in (fn.get("dataRefs") or [])]
    base = {"status": "ok", "binary": _binary_name(item),
            "slug": item.get("slug"), "fn": str(fn.get("name") or ""),
            "ea": str(fn.get("ea") or ""), "kind": kind,
            "callers": callers, "callees": callees,
            "tableReaders": table_readers, "dataRefs": data_refs}
    lines: list[str] = []
    want_all = kind in ("all", "edges", "xrefs")
    if kind in ("callers", "caller", "callers_of"):
        lines.extend("caller: %s@%s" % (c["name"] or "?", c["ea"]) for c in callers)
    elif kind in ("callees", "callee"):
        lines.extend("callee: %s@%s" % (c["name"] or "?", c["ea"]) for c in callees)
    elif kind in ("table", "tables", "tablereaders", "table_readers", "readers"):
        lines.extend("tableReader: %s@%s readEa=%s tableEa=%s"
                     % (t["func"] or "?", t["funcEa"], t["readEa"], t["tableEa"])
                     for t in table_readers)
    elif kind in ("data", "datarefs", "data_refs"):
        lines.extend("dataRef: %s" % x for x in data_refs)
    elif want_all:
        lines.extend("caller: %s@%s" % (c["name"] or "?", c["ea"]) for c in callers)
        lines.extend("callee: %s@%s" % (c["name"] or "?", c["ea"]) for c in callees)
        lines.extend("tableReader: %s@%s readEa=%s tableEa=%s"
                     % (t["func"] or "?", t["funcEa"], t["readEa"], t["tableEa"])
                     for t in table_readers)
        lines.extend("dataRef: %s" % x for x in data_refs)
    else:
        # Backwards-compatible default: dataRefs for unknown kinds.
        lines.extend(str(x) for x in data_refs)
    base["text"] = "\n".join(lines)
    return base


def execute_probe(settings, eid: str, runs_dir: str, target: dict, sliced: dict,
                  probe: dict, probe_id: str = "", timeout_sec: float = 5.0) -> dict:
    """Execute one validated probe request and return a JSON-serializable result."""
    op = str((probe or {}).get("op") or "").strip()
    args = (probe or {}).get("args") or {}
    if not isinstance(args, dict):
        args = {}
    t0 = time.monotonic()
    result: dict = {"probeId": probe_id, "op": op, "args": args,
                    "why": str((probe or {}).get("why") or ""),
                    "status": "error", "text": ""}
    try:
        if op not in ALLOWED_OPS:
            raise ProbeError("op 不在白名单: %s" % op)
        root = _root_of(target)
        if op == "read_file":
            r = _read_file(root, args)
            result.update(r)
        elif op == "grep":
            r = _grep(root, sliced, args, timeout_sec=timeout_sec)
            result.update(r)
        elif op == "elf_refs":
            name = str(args.get("name") or args.get("pattern") or "")
            if not name:
                raise ProbeError("name 为空")
            r = _grep(root, sliced, {"pattern": re.escape(name), "scope": "rootfs"},
                      timeout_sec=timeout_sec)
            r["name"] = name
            result.update(r)
        elif op == "ida_func":
            r = _ida_func(settings, runs_dir, eid, sliced, args)
            result.update(r)
        elif op == "ida_xrefs":
            r = _ida_xrefs(settings, runs_dir, eid, sliced, args)
            result.update(r)
        elif op == "list_funcs":
            r = _list_funcs(runs_dir, eid, sliced, args)
            result.update(r)
        else:
            raise ProbeError("不支持的 op")
        if r.get("status") == "error":
            result["status"] = "error"
            result["error"] = r.get("error") or result.get("error") or "probe error"
        else:
            result["status"] = "ok"
    except ProbeError as exc:
        result["status"] = "error"
        result["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        result["status"] = "error"
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    result["elapsedMs"] = int((time.monotonic() - t0) * 1000)
    return result


def probe_text(result: dict | None) -> str:
    """Text used for evidence verification / digesting."""
    if not isinstance(result, dict):
        return ""
    if result.get("text"):
        return str(result["text"])
    lines: list[str] = []
    for h in result.get("hits") or []:
        if isinstance(h, dict) and h.get("text"):
            lines.append(str(h["text"]))
    return "\n".join(lines)
