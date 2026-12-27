"""制品索引与台账导入。

解决三个反复出现的问题：
1. agent 只看到“3280 文件 / 19 固件”这种计数，误判“没有目标版本固件”；
2. functions 台账被我们自己的分析脚本（_dbg_*.py 等）污染；
3. 已经算好的 ELF/函数/xref 台账没人用，agent 又去派一堆重复的“解包”任务。

这里只做确定性的索引与导入，不调用模型。

【阅读定位】最常用四件事：
- index(root, version)：把制品目录盘成索引（固件/rootfs/台账文件在哪）；
- resolve_product_path(...)：把"链里写的文件路径"解析成制品内真实存在的路径（写库前的校验）；
- build_call_graph / deep_call_chains：从 xrefs 台账建调用图 / 提取深链候选；
- iter_functions：把函数台账导入 functions 表。
"""
from __future__ import annotations

import csv
import hashlib
import os
import re
import time

VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
FIRMWARE_EXT = {".sqfs", ".npk", ".tar", ".zip", ".xz", ".bin", ".img",
                ".gz", ".7z", ".iso", ".tgz"}
LEDGER_PATTERNS = {
    "functions": re.compile(r"^functions-.*\.csv$", re.I),
    "xrefs": re.compile(r"^xrefs-.*\.csv$", re.I),
    "imports": re.compile(r"^imports-.*\.csv$", re.I),
    "elf": re.compile(r"^elf-ledger-.*\.csv$", re.I),
    "manifest": re.compile(r"^manifest-.*\.csv$", re.I),
    "sha256": re.compile(r"^sha256-.*\.txt$", re.I),
    "tree": re.compile(r"^tree-.*\.txt$", re.I),
}
ROOTFS_DIR_RE = re.compile(r"^root[-_]?\d", re.I)
ROOTFS_MARKERS = ("bndl", "nova", "bin", "lib", "usr", "etc", "www", "sbin")
PRODUCT_EXT = {".py", ".md", ".json", ".txt", ".csv", ".log", ".yml", ".yaml",
               ".html", ".db", ".jsonl", ".patch", ".sh"}
NON_PRODUCT_DIRS = {"chains", "intel", "nvd", "kev", "fofa", "vendor", "_x",
                    "__pycache__", "runs", "tools", "tests", "data", "samples"}
SELF_ROOTS = (os.path.abspath("D:/fwlab/oracle").lower(),)


def _version_of(text: str) -> str:
    match = VERSION_RE.search(str(text or ""))
    return match.group(1) if match else ""


def _sha256(path: str, limit: int = 128 * 1024 * 1024) -> str:
    try:
        if os.path.getsize(path) > limit:
            return ""
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def _count_lines(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def rootfs_dirs(root: str) -> list[str]:
    """返回已解包的 rootfs 目录（含 root-7.25.2 / root-7.25.2-full 等）。"""
    found: list[str] = []
    if not root or not os.path.isdir(root):
        return found
    for base, dirnames, _ in os.walk(root):
        depth = os.path.relpath(base, root).count(os.sep)
        if depth > 2:
            dirnames[:] = []
            continue
        for name in list(dirnames):
            if not ROOTFS_DIR_RE.match(name):
                continue
            full = os.path.join(base, name)
            try:
                entries = {entry.name for entry in os.scandir(full)}
            except OSError:
                continue
            if entries & set(ROOTFS_MARKERS):
                found.append(full)
    return sorted(found)


# 给制品目录建索引：rootfs 子树、固件包、台账 CSV（functions/xrefs/elf…）。
def index(root: str, target_version: str = "") -> dict:
    """制品索引：固件包、已解包树、现成台账，全部带可复核字段。"""
    result = {
        "root": root, "exists": bool(root and os.path.isdir(root)),
        "targetVersion": target_version,
        "firmware": [], "rootfs": [], "ledgers": [], "notes": [],
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    if not result["exists"]:
        result["notes"].append("制品目录不存在或未填写。")
        return result
    for base, dirnames, filenames in os.walk(root):
        depth = os.path.relpath(base, root).count(os.sep)
        if depth > 4:
            dirnames[:] = []
        for name in filenames:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            ext = os.path.splitext(name)[1].lower()
            version = _version_of(name) or _version_of(rel)
            if ext in FIRMWARE_EXT:
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if size < 64 * 1024:
                    continue
                result["firmware"].append({
                    "path": rel, "size": size, "version": version,
                    "sha256": _sha256(full) if len(result["firmware"]) < 12 else "",
                    "isTarget": bool(target_version and version == target_version),
                })
            for kind, pattern in LEDGER_PATTERNS.items():
                if pattern.match(name):
                    result["ledgers"].append({
                        "kind": kind, "path": rel, "version": version,
                        "lines": _count_lines(full),
                        "isTarget": bool(target_version and version == target_version),
                    })
                    break
    for full in rootfs_dirs(root):
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        result["rootfs"].append({
            "path": rel, "version": _version_of(rel),
            "isTarget": bool(target_version and _version_of(rel) == target_version),
        })
    result["firmware"].sort(key=lambda item: (not item["isTarget"], -item["size"]))
    result["ledgers"].sort(key=lambda item: (not item["isTarget"], -item["lines"]))
    target_fw = [item["path"] for item in result["firmware"] if item["isTarget"]]
    target_trees = [item["path"] for item in result["rootfs"] if item["isTarget"]]
    target_ledgers = [f"{item['kind']}:{item['path']}({item['lines']})"
                      for item in result["ledgers"] if item["isTarget"]]
    if target_fw:
        result["notes"].append("目标版本固件存在：" + "、".join(target_fw[:6]))
    if target_trees:
        result["notes"].append("目标版本已解包树：" + "、".join(target_trees[:6]))
    if target_ledgers:
        result["notes"].append("目标版本现成台账：" + "、".join(target_ledgers[:8]))
    if not (target_fw or target_trees):
        result["notes"].append("未发现目标版本制品，需先获取固件或源码。")
    return result


def compact(idx: dict) -> dict:
    """给模型看的精简版。"""
    return {
        "targetVersion": idx.get("targetVersion"),
        "notes": idx.get("notes", [])[:6],
        "firmware": [{k: item[k] for k in ("path", "size", "version", "sha256", "isTarget")}
                     for item in idx.get("firmware", [])[:12]],
        "rootfs": idx.get("rootfs", [])[:8],
        "ledgers": [{k: item[k] for k in ("kind", "path", "lines", "isTarget")}
                    for item in idx.get("ledgers", [])[:12]],
    }


# 路径解析：链/台账里的 file 可能是相对扫描根的，统一解析成制品内真实路径；找不到返回 ""。
def resolve_product_path(root: str, file: str, trees: list[str] | None = None) -> str:
    """把模型给的路径规范成制品内相对路径；解析不到真实产品文件就返回空串。

    支持三种写法：制品相对（firmware/root-7.25.2/...）、rootfs 相对（bndl/...）、绝对路径。
    """
    if not file or "待定位" in file or "未定位" in file:
        return ""
    candidates: list[str] = []
    if os.path.isabs(file):
        candidates.append(file)
    else:
        if root:
            candidates.append(os.path.join(root, file))
        for tree in (trees if trees is not None else rootfs_dirs(root or "")):
            candidates.append(os.path.join(tree, file))
    for candidate in candidates:
        path = os.path.abspath(candidate)
        if not os.path.exists(path):
            continue
        lowered = path.lower()
        if any(lowered.startswith(prefix) for prefix in SELF_ROOTS):
            continue
        if not root:
            return path
        root_abs = os.path.abspath(root)
        if not lowered.startswith(root_abs.lower()):
            continue
        rel = os.path.relpath(path, root_abs).replace(os.sep, "/")
        parts = rel.split("/")
        if parts and parts[0].lower() in NON_PRODUCT_DIRS:
            continue
        if any(ROOTFS_DIR_RE.match(part) for part in parts[:-1]):
            return rel  # 已解包 rootfs 内的文件都算产品代码
        if os.path.splitext(parts[-1])[1].lower() in PRODUCT_EXT:
            continue
        if parts[-1].startswith("_"):
            continue
        return rel
    return ""


def is_product_path(root: str, file: str, trees: list[str] | None = None) -> bool:
    """只接受目标产品代码路径；拒绝我们自己的脚本/报告/台账。"""
    return bool(resolve_product_path(root, file, trees))


# 读函数台账 CSV：每行一个 (file, name, addr, note…)，导入 functions 表。
def iter_functions(csv_path: str, root: str, trees: list[str], limit: int = 20000) -> list[dict]:
    """从 functions-*.csv 导入真实函数（file 必须能在解包树里解析到）。"""
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    if not trees:
        trees = [root]
    if not os.path.isfile(csv_path):
        return rows
    with open(csv_path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
        for record in csv.DictReader(handle):
            rel = str(record.get("file") or record.get("rel") or "").strip()
            name = str(record.get("symbol") or record.get("name") or "").strip()
            if not rel or not name or "待定位" in name:
                continue
            resolved = ""
            for tree in trees:
                candidate = os.path.join(tree, rel.replace("/", os.sep))
                if os.path.exists(candidate):
                    resolved = candidate
                    break
            if not resolved:
                continue
            file_rel = os.path.relpath(resolved, root).replace(os.sep, "/")
            key = (file_rel, name)
            if key in seen:
                continue
            seen.add(key)
            note = " ".join(part for part in (
                f"addr={record.get('addr', '')}",
                f"kind={record.get('kind', '')}",
                f"size={record.get('size', '')}",
                f"danger={record.get('danger_calls', '')}" if record.get("danger_calls") else "",
                f"callers={record.get('callers', '')}" if record.get("callers") else "",
            ) if part)[:300]
            rows.append({"file": file_rel, "name": name[:200], "status": "pending",
                         "module": "libc" if "/lib/" in file_rel and "libc" in file_rel else "code",
                         "depth": "shallow", "note": note})
            if len(rows) >= limit:
                break
    return rows


DANGER_WEIGHT = ("strcpy", "strcat", "sprintf", "gets", "memcpy", "memmove",
                  "system", "execv", "execl", "execvp", "popen", "unserialize",
                  "open", "fopen", "unlink", "rename", "symlink", "chmod", "chown",
                  "setuid", "dlopen", "recvmsg", "sscanf")


def _danger_score(note: str) -> int:
    lowered = str(note or "").lower()
    return sum(1 for word in DANGER_WEIGHT if word in lowered)


def iter_danger_functions(csv_path: str, root: str, trees: list[str], limit: int = 60) -> list[dict]:
    """挑出带危险调用/有调用者的函数，作为建链种子（危险度高的优先）。"""
    rows = iter_functions(csv_path, root, trees, limit=200000)
    scored = []
    for row in rows:
        note = row.get("note", "")
        if "danger=" not in note or "danger=," in note:
            continue
        score = _danger_score(note)
        if score:
            scored.append((score, row))
    if not scored:
        scored = [(0, row) for row in rows if "callers=" in row.get("note", "")]
    scored.sort(key=lambda item: -item[0])
    return [row for _, row in scored[:limit]]


def iter_danger_xrefs(csv_path: str, limit: int = 80) -> list[dict]:
    """从 xrefs 台账里挑危险调用边（caller → 危险 import）。"""
    danger = ("strcpy", "sprintf", "memcpy", "system", "execv", "execl", "popen",
              "unserialize", "gets", "strcat", "open", "fopen", "unlink", "rename",
              "symlink", "chmod", "chown", "setuid", "dlopen")
    path_re = re.compile(r"^[\w./\-]+$")
    rows: list[dict] = []
    if not os.path.isfile(csv_path):
        return rows
    with open(csv_path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
        for record in csv.DictReader(handle):
            callee = str(record.get("callee") or "")
            if not any(word in callee for word in danger):
                continue
            file = str(record.get("file") or "").strip()
            if not file or "<" in file or not path_re.match(file):
                continue  # 台账里混进了 pyelftools 对象字符串，不能当路径用
            rows.append({
                "file": file,
                "caller": str(record.get("caller") or ""),
                "caller_addr": str(record.get("caller_addr") or ""),
                "callee": callee,
                "callee_addr": str(record.get("callee_addr") or ""),
            })
            if len(rows) >= limit:
                break
    return rows


# 从 xrefs CSV 建 "文件 → {被调函数 → 谁调它}" 的调用关系图（call_tree 端点用它）。
def build_call_graph(csv_path: str, limit: int = 200000) -> dict[str, dict[str, set[str]]]:
    """从 xrefs 台账建调用图：file → caller → {callee...}。"""
    graph: dict[str, dict[str, set[str]]] = {}
    path_re = re.compile(r"^[\w./\-]+$")
    if not os.path.isfile(csv_path):
        return graph
    with open(csv_path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
        for index, record in enumerate(csv.DictReader(handle)):
            if index >= limit:
                break
            file = str(record.get("file") or "").strip()
            caller = str(record.get("caller") or "").strip()
            callee = str(record.get("callee") or "").strip()
            if not file or not caller or not callee:
                continue
            if "<" in file or not path_re.match(file):
                continue
            if "待定位" in caller or "未定位" in caller:
                continue
            graph.setdefault(file, {}).setdefault(caller, set()).add(callee)
    return graph


DEEP_SINK = ("system", "execv", "execl", "execvp", "popen", "strcpy", "strcat",
             "sprintf", "memcpy", "gets", "unserialize", "dlopen")


# 从调用图里挖多层调用链（A→B→C→D），给 analysis 阶段做"深链拆分"用。
def deep_call_chains(csv_path: str, limit: int = 40, max_depth: int = 6) -> list[dict]:
    """从真实调用图里找“深度>=3 才到危险汇点”的函数链。

    深度定义：从候选入口函数出发，经过的调用边数。
    只输出真实存在的 file + 函数名，供引擎拆子 agent。
    """
    graph = build_call_graph(csv_path)
    found: list[dict] = []
    for file, callers in graph.items():
        incoming = set()
        for callees in callers.values():
            incoming |= callees
        roots = [name for name in callers if name not in incoming] or list(callers)
        for root in roots:
            stack: list[tuple[str, list[str]]] = [(root, [root])]
            seen: set[str] = set()
            while stack:
                node, path = stack.pop()
                if len(path) > max_depth:
                    continue
                callees = callers.get(node, set())
                for callee in callees:
                    if callee in seen:
                        continue
                    if any(word in callee.lower() for word in DEEP_SINK):
                        found.append({"file": file, "depth": len(path),
                                      "path": path + [callee]})
                        seen.add(callee)
                        continue
                    if callee in callers and len(path) < max_depth:
                        seen.add(callee)
                        stack.append((callee, path + [callee]))
            if len(found) >= limit * 4:
                break
        if len(found) >= limit * 4:
            break
    found.sort(key=lambda item: -item["depth"])
    return found[:limit]


def read_elf_ledger(csv_path: str, limit: int = 400) -> list[dict]:
    rows: list[dict] = []
    if not os.path.isfile(csv_path):
        return rows
    with open(csv_path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
        for record in csv.DictReader(handle):
            rows.append({key: (value or "").strip() for key, value in record.items()})
            if len(rows) >= limit:
                break
    return rows
