"""IDA 事实切片：把 runs/<eid>/ida/ida-facts*.json 里的伪代码与调用路径切成分析上下文。

背景：二进制链（IDA 交叉引用链）原来的 analysis 上下文只有链模板本身，没有伪代码、
没有调用者路径，模型只能写“输入来源未定”。实际上 ida_export.py 已经把危险导入的
直接调用者反编译成 Hex-Rays 伪代码（pseudocode）并导出了每个函数的 callers /
tableReaders。这里按链取出这些材料，让模型能判断：参数从哪里来、有没有长度检查、
入口是 HTTP 处理链还是启动/配置路径。
"""
from __future__ import annotations

import json
import os
import re

SINK_IMPORTS = {
    "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf", "vsprintf",
    "memcpy", "memmove", "sscanf", "gets", "unlink", "fopen", "execl", "execv",
    "system", "popen", "sprintf", "open", "read", "write",
}

DEFAULT_MAX_PSEUDO = 14000


def slug_from_key(dedup_key: str) -> str:
    """从链的 dedup_key 解析二进制命名空间：ida:<slug>:<funcEa>:<import>:<callEa> → <slug>。

    旧格式 ida:<funcEa>:<import>:<callEa>（单二进制、无 slug）返回空串。
    """
    parts = str(dedup_key or "").split(":")
    if len(parts) >= 5 and parts[0] == "ida":
        return parts[1]
    return ""


def find_facts(runs_dir: str, eid: str, slug: str = "") -> dict | None:
    """取某个二进制的 IDA 事实包。

    slug 非空：runs/<eid>/ida/<slug>/ida-facts*.json（多二进制轮，按 plan 命名空间隔离）；
    slug 为空：runs/<eid>/ida/ida-facts*.json（单二进制/旧布局）。
    """
    base = os.path.join(runs_dir, eid, "ida")
    if slug:
        dirs = [os.path.join(base, slug)]
    else:
        dirs = [base]
    for folder in dirs:
        for name in ("ida-facts-new.json", "ida-facts.json"):
            path = os.path.join(folder, name)
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        return json.load(handle)
                except (OSError, ValueError):
                    continue
    return None


def facts_slugs(runs_dir: str, eid: str) -> list[str]:
    """列出 runs/<eid>/ida/ 下所有带事实包的 slug 子目录（多二进制轮）。"""
    base = os.path.join(runs_dir, eid, "ida")
    out: list[str] = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for name in names:
        folder = os.path.join(base, name)
        if not os.path.isdir(folder):
            continue
        if any(os.path.isfile(os.path.join(folder, f))
               for f in ("ida-facts.json", "ida-facts-new.json")):
            out.append(name)
    return out


def _parse_title(title: str) -> tuple[str, str]:
    """从链标题解析 (sink import, caller)：如 'strcpy() ← network_server_init @ 0x4303b4'。"""
    text = str(title or "").strip()
    sink = ""
    caller = ""
    m = re.match(r"^\s*([A-Za-z_][\w]*)\s*\(\)\s*[←<-]+\s*(.+?)(?:\s*@\s*0x[0-9a-fA-F]+)?\s*$", text)
    if m:
        sink, caller = m.group(1).lower(), m.group(2).strip()
        caller = re.sub(r"\s+的调用者.*$", "", caller).strip()
    return sink, caller


def _paths_up(functions: list[dict], by_ea: dict, name: str, depth: int = 4,
              max_paths: int = 12, max_nodes: int = 5) -> list[list[str]]:
    node = None
    for item in functions:
        if item.get("name") == name:
            node = item
            break
    if not node:
        return []
    out: list[list[str]] = []
    seen_paths: set[tuple[str, ...]] = set()

    def walk(ea: str, chain: list[str], seen: set[str], level: int) -> None:
        if len(out) >= max_paths:
            return
        cur = by_ea.get((ea or "").lower())
        if not cur:
            return
        ups = [str(u).lower() for u in (cur.get("callers") or [])]
        if not ups or level >= depth:
            key = tuple(chain)
            if key not in seen_paths:
                seen_paths.add(key)
                out.append(chain)
            return
        for u in ups:
            up = by_ea.get(u)
            uname = (up or {}).get("name", u)
            if u in seen:
                continue
            nxt = chain + [uname]
            if len(nxt) >= max_nodes:
                key = tuple(nxt)
                if key not in seen_paths:
                    seen_paths.add(key)
                    out.append(nxt)
                continue
            walk(u, nxt, seen | {u}, level + 1)
        for tbl in (cur.get("tableReaders") or []):
            uname = str(tbl.get("func") or "?") + "[函数指针表]"
            nxt = chain + [uname]
            if len(nxt) <= max_nodes:
                key = tuple(nxt)
                if key not in seen_paths:
                    seen_paths.add(key)
                    out.append(nxt)

    walk(node.get("ea", ""), [name], {(node.get("ea") or "").lower()}, 0)
    return out


def _caller_pseudocode(facts: dict, caller: str) -> tuple[str, str]:
    """取函数的伪代码与调用地址。

    先看 dangerous[].callers（带准确 callEa）；G1 现在还会从伪代码/asm 扫描
    生成真实调用者（如 sub_4EC58），这些没有出现在 dangerous[].callers 里，
    必须回退到 functions[] 的 pseudocode，否则 G3 会收到空伪代码。
    """
    key = (caller or "").lower()
    best = ("", "")
    best_len = -1
    for group in facts.get("dangerous") or []:
        for item in group.get("callers") or []:
            if (item.get("func") or "").lower() != key:
                continue
            pseudo = str(item.get("pseudocode") or "")
            if len(pseudo) > best_len:
                best_len = len(pseudo)
                best = (pseudo, str(item.get("callEa") or item.get("funcEa") or ""))
    if not best[0]:
        for item in facts.get("functions") or []:
            if str(item.get("name") or "").lower() != key:
                continue
            pseudo = str(item.get("pseudocode") or "")
            if pseudo:
                best = (pseudo, str(item.get("ea") or ""))
                break
    return best


def _entry_hint(paths: list[list[str]]) -> str:
    names = {n.lower() for p in paths for n in p}
    joined = " ".join(names)
    if any(w in joined for w in ("http_request", "connection_handle", "network_write",
                                 "ssl3_read", "ssl2_accept", "http_response", "chunkqueue")):
        return "http/tls-handler"
    if any(w in joined for w in ("config",)):
        return "config-parse"
    if any(w in joined for w in ("main", "__start", "network_init")):
        return "boot/init"
    return "unknown"


def slice_chain(facts: dict, chain: dict, max_pseudo: int = DEFAULT_MAX_PSEUDO) -> dict:
    """为一条二进制链构造 LLM 上下文切片（纯读，不改链）。"""
    title = str(chain.get("title") or "")
    sink, caller = _parse_title(title)
    steps = chain.get("steps") or []
    if not caller:
        for step in steps:
            fn = str((step or {}).get("fn") or "")
            if fn and not fn.startswith("<") and fn.lower() not in SINK_IMPORTS:
                caller = fn
                break
    if not sink:
        for step in steps:
            fn = str((step or {}).get("fn") or "").lower()
            if fn in SINK_IMPORTS:
                sink = fn
                break

    functions = facts.get("functions") or []
    by_ea = {str(f.get("ea") or "").lower(): f for f in functions}
    by_name = {str(f.get("name") or ""): f for f in functions}
    node = by_name.get(caller)
    pseudo, call_ea = _caller_pseudocode(facts, caller)
    truncated = False
    if len(pseudo) > max_pseudo:
        pseudo = pseudo[:max_pseudo] + f"\n/* ... 已截断 {len(pseudo) - max_pseudo} 字符 ... */"
        truncated = True
    paths = _paths_up(functions, by_ea, caller) if node else []
    callers = []
    if node:
        for u in (node.get("callers") or [])[:8]:
            up = by_ea.get(str(u).lower())
            callers.append((up or {}).get("name", u))
    # 上游函数伪代码：先直接调用者、再路径上游节点（由近及远），最多 6 个、
    # 每个最多 4000 字符、总 14000 字符。长函数截取“调用当前函数那一段”的窗口，
    # 而不是从头截断，否则看不到调用点所在的实参。
    ordered_up: list[str] = []
    seen_up = {str(caller or "").lower(), str(sink or "").lower()}
    raw_candidates = list(callers) + [n for path in paths for n in path[1:]]
    for raw_name in raw_candidates:
        text_name = str(raw_name)
        if "[函数指针表]" in text_name:
            continue
        name_up = text_name.strip()
        if not name_up or name_up.lower() in seen_up:
            continue
        seen_up.add(name_up.lower())
        ordered_up.append(name_up)

    def _window(code_text: str, limit: int) -> str:
        if len(code_text) <= limit:
            return code_text
        idx = code_text.find(str(caller or ""))
        if idx < 0:
            return code_text[:limit]
        start = max(0, idx - limit // 2)
        return code_text[start:start + limit]

    upstream: list[dict] = []
    budget = 14000
    for name_up in ordered_up:
        if len(upstream) >= 6 or budget <= 0:
            break
        up_node = (by_ea.get(name_up.lower()) if name_up.startswith("0x")
                   else by_name.get(name_up))
        code = str((up_node or {}).get("pseudocode") or "")
        if not code:
            code, _ea = _caller_pseudocode(facts, name_up)
        code = code.strip()
        if not code:
            continue
        code = _window(code, min(4000, budget))
        budget -= len(code)
        upstream.append({"fn": name_up, "pseudocode": code})
    from_title_ea = re.search(r"@\s*(0x[0-9a-fA-F]+)", title)
    binary_name = os.path.basename(str(facts.get("input") or "").strip().replace("\\", "/"))
    return {
        "binary": binary_name or "binary",
        "binaryPath": str(facts.get("input") or "").strip(),
        "sinkImport": sink,
        "caller": caller,
        "callAddress": from_title_ea.group(1) if from_title_ea else call_ea,
        "callerEa": (node or {}).get("ea", ""),
        "directCallers": callers,
        "upstreamPaths": paths[:12],
        "entryHint": _entry_hint(paths),
        "pseudocode": pseudo,
        "upstreamPseudocode": upstream,
        "pseudocodeTruncated": truncated,
        "pseudocodeNote": ("伪代码为 IDA Hex-Rays 原文；pseudocode 是汇点所在函数，"
                           "upstreamPseudocode 是路径上由近及远的上游函数（未反编译的不会出现）；"
                           "若为空说明未被反编译，请按 upstreamPaths 与汇编自行判断，证据不足就写 unknown。"),
    }


# ---------------------------------------------------------------- 源码链切片（G6 全局溯源）

def _locate_artifact(root: str, rel: str) -> str:
    """把链里的 file 字段（rootfs 相对路径或绝对路径）定位到磁盘文件。"""
    rel_text = str(rel or "").strip().replace("\\", "/").lstrip("/")
    if not rel_text:
        return ""
    cand = os.path.normpath(os.path.join(root, rel_text)) if root else rel_text
    if os.path.isfile(cand):
        return cand
    if os.path.isabs(rel_text) and os.path.isfile(rel_text):
        return rel_text
    if root and os.path.isdir(root):
        base = os.path.basename(rel_text)
        tail = rel_text.split("root-", 1)[-1] if "root-" in rel_text else rel_text
        fallback = ""
        for dirpath, _dirnames, filenames in os.walk(root):
            if base not in filenames:
                continue
            path = os.path.join(dirpath, base)
            norm = path.replace("\\", "/")
            if norm.endswith("/" + tail) or norm.endswith(rel_text):
                return path
            if not fallback:
                fallback = path
        return fallback
    return ""


def slice_source(chain: dict, target: dict, max_snippet: int = 12000,
                 context_lines: int = 60) -> dict:
    """为源码链（PHP/JS 等文本）构造 G6 全局溯源切片（纯读，不改链）。

    只给「本文件的局部上下文」：文件头部（看入口/鉴权）+ 汇点行前后 ±context_lines。
    上层路由/其它文件/跨二进制关系不在切片里 —— 模型缺证据应写 unknown，不要猜。
    """
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
    file_rel, line = "", 0
    for step in steps:
        if str(step.get("kind") or "").lower() == "sink" and str(step.get("file") or "").strip():
            file_rel = str(step["file"]).strip()
            try:
                line = int(step.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
    if not file_rel:
        for step in reversed(steps):
            if str(step.get("file") or "").strip():
                file_rel = str(step["file"]).strip()
                try:
                    line = int(step.get("line") or 0)
                except (TypeError, ValueError):
                    line = 0
                break
    if not file_rel:
        return {}
    root = str(target.get("artifacts_dir") or target.get("artifactsDir") or "")
    path = _locate_artifact(root, file_rel)
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(2_000_000)
    except OSError:
        return {}
    lines = text.splitlines()
    total = len(lines)
    if total == 0:
        return {}
    if line <= 0:
        sink_text = str(chain.get("sink") or "").strip()
        for idx, row in enumerate(lines, 1):
            if sink_text and sink_text[:40] and sink_text[:40] in row:
                line = idx
                break
    if line > 0:
        start = max(1, line - context_lines)
        end = min(total, line + context_lines)
    else:
        start, end = 1, min(total, 160)
    snippet = "\n".join(lines[start - 1:end])
    if len(snippet) > max_snippet:
        snippet = snippet[:max_snippet] + "\n/* ... snippet truncated ... */"
    head = "\n".join(lines[:40])
    probes = ("checkSession", "session_start", "isset($_SESSION", "checkAuth",
              "isLoggedIn", "HTTP_AUTHORIZATION")
    guards = [w for w in probes if w in head or w in text[:6000]]
    norm_path = path.replace("\\", "/")
    return {
        "kind": "source",
        "file": file_rel,
        "resolvedPath": norm_path,
        "line": line,
        "lineStart": start,
        "lineEnd": end,
        "totalLines": total,
        "entryPoint": str(chain.get("entry_point") or chain.get("entryPoint") or ""),
        "source": str(chain.get("source") or ""),
        "sink": str(chain.get("sink") or ""),
        "head": head,
        "snippet": snippet,
        "fileTruncated": (end - start + 1) < total,
        "guards": guards,
        "entryHint": ("http" if ("/www/" in norm_path or "/htdocs/" in norm_path
                                  or "/cgi-bin/" in norm_path) else "unknown"),
        "note": ("源码为原文件片段：head=文件头部 40 行；snippet=汇点所在行前后若干行原文"
                 "（不含行号）；guards=头部/前部命中到的鉴权/会话关键字。"
                 "crossFile 是跨文件/跨二进制展开（有界）：其它文件的调用点、include、exec 指向的二进制、"
                 "web 路由配置；没有列出的关系就是没采到，缺证据就写 unknown，不要猜。"),
    }


# ---- 跨文件 / 跨二进制展开（G6 全局溯源的证据层，纯读、有界） ----

CROSS_TEXT_SUFFIX = (".php", ".inc", ".pl", ".cgi", ".sh", ".js", ".lua", ".py")
CROSS_WEB_MARK = ("/www/", "/htdocs/", "/cgi-bin/", "/web/")
CROSS_AUTH_PROBES = ("checkSession", "session_start", "isset($_SESSION", "checkAuth",
                     "isLoggedIn", "HTTP_AUTHORIZATION", "requireAuth", "login_check",
                     "check_login", "auth_check")
CROSS_EXEC_RE = re.compile(
    r"\b(exec|system|popen|shell_exec|passthru|proc_open|pcntl_exec)\s*\(\s*(['\"])(.*?)\2")
CROSS_INCLUDE_RE = re.compile(
    r"^\s*(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]", re.I)
CROSS_FN_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CROSS_SKIP_FN = {"function", "global", "main", "anonymous", "unknown", "missing"}
CROSS_BUILTIN_FNS = {"exec", "system", "popen", "passthru", "shell_exec", "proc_open",
                     "ereg", "preg_match", "preg_replace", "eval", "include", "require",
                     "include_once", "require_once", "echo", "print", "isset", "empty"}


def _crossfile_useful_fns(chain: dict, file_text: str) -> list[str]:
    """链上出现、且**确实定义在链文件里**的函数名（「谁调用了它」的 grep 目标）。

    内置函数（exec/ereg…）不算：grep 它们的调用点只会刷出一堆无关命中。
    `__construct` 由调用处按 `new 类名(` 去查（见 _crossfile_ctor_class）。
    """
    names: list[str] = []
    for step in chain.get("steps") or []:
        if not isinstance(step, dict):
            continue
        fn = str(step.get("fn") or "").strip()
        if not fn or not CROSS_FN_NAME_RE.match(fn) or fn.lower() in CROSS_SKIP_FN:
            continue
        if fn.lower() in CROSS_BUILTIN_FNS:
            continue
        if not re.search(r"\bfunction\s+" + re.escape(fn) + r"\s*\(", file_text, re.I):
            continue
        if fn not in names:
            names.append(fn)
    return names[:4]


def _crossfile_ctor_class(lines: list[str], line_no: int) -> str:
    """`__construct` 所在行往上找最近的 class 名（用来找 `new 类名(` 的实例化点）。"""
    for row in reversed(lines[:max(1, int(line_no or len(lines)))]):
        match = re.search(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)", row)
        if match:
            return match.group(1)
    return ""


def _crossfile_guards(lines: list[str]) -> list[str]:
    head = "\n".join(lines[:40])
    return sorted({w for w in CROSS_AUTH_PROBES if w in head})


def _crossfile_callers(root: str, chain_abs: str, names: list[str],
                       ctor_class: str = "", per_fn: int = 4,
                       total_cap: int = 16) -> tuple[list[dict], list[dict]]:
    """在 rootfs 的文本文件里找「其它文件对链上函数的调用点」+ 调用点前后原文。

    `ctor_class` 非空时额外搜 `new <类名>(`（构造函数的调用点）。
    """
    if not root or not os.path.isdir(root):
        return [], []
    pats = [(n, re.compile(r"(?<![A-Za-z0-9_$])" + re.escape(n) + r"\s*\(")) for n in names]
    if ctor_class:
        pats.append(("new " + ctor_class,
                     re.compile(r"\bnew\s+" + re.escape(ctor_class) + r"\s*\(")))
    if not pats:
        return [], []
    chain_real = os.path.abspath(chain_abs)
    counts = {label: 0 for label, _ in pats}
    hits: list[dict] = []
    snippets: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for filename in filenames:
            if not filename.lower().endswith(CROSS_TEXT_SUFFIX):
                continue
            path = os.path.join(dirpath, filename)
            if os.path.abspath(path) == chain_real:
                continue
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            in_web = any(mark in "/" + rel for mark in CROSS_WEB_MARK)
            guards = _crossfile_guards(lines)
            for name, pat in pats:
                if counts[name] >= per_fn or len(hits) >= total_cap:
                    continue
                for idx, line in enumerate(lines, 1):
                    if counts[name] >= per_fn or len(hits) >= total_cap:
                        break
                    if not pat.search(line):
                        continue
                    is_def = bool(re.search(r"\bfunction\s+" + re.escape(name) + r"\b",
                                            line, re.I))
                    counts[name] += 1
                    hits.append({"fn": name, "file": rel, "line": idx,
                                 "text": line.strip()[:200], "isDef": is_def,
                                 "inWeb": in_web, "guards": guards})
                    if not is_def and len(snippets) < 4:
                        lo = max(1, idx - 12)
                        hi = min(len(lines), idx + 12)
                        body = "\n".join(lines[lo - 1:hi])[:1600]
                        snippets.append({"fn": name, "file": rel, "line": idx,
                                         "window": [lo, hi], "text": body})
    return hits, snippets


def _crossfile_file_refs(root: str, chain_abs: str, limit: int = 4) -> list[dict]:
    """其它文件里提到当前文件名的行（被谁引用/表单提交到哪个页面）。"""
    base = os.path.basename(chain_abs)
    if not root or not os.path.isdir(root) or not base:
        return []
    chain_real = os.path.abspath(chain_abs)
    out: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for filename in filenames:
            if not filename.lower().endswith(CROSS_TEXT_SUFFIX):
                continue
            path = os.path.join(dirpath, filename)
            if os.path.abspath(path) == chain_real:
                continue
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            for idx, line in enumerate(lines, 1):
                if base in line:
                    out.append({"file": rel, "line": idx, "text": line.strip()[:200]})
                    if len(out) >= limit:
                        return out
                    break
    return out


def _crossfile_includes(root: str, chain_abs: str, lines: list[str]) -> list[dict]:
    """当前文件里的 include/require 指向哪个文件、文件在不在（限 10 条）。"""
    out: list[dict] = []
    base = os.path.dirname(chain_abs)
    for idx, line in enumerate(lines[:600], 1):
        match = CROSS_INCLUDE_RE.match(line)
        if not match:
            continue
        ref = match.group(1).strip()
        cand = os.path.normpath(os.path.join(base, ref))
        exists = os.path.isfile(cand)
        if not exists:
            cand = _locate_artifact(root, ref) if root else ""
            exists = bool(cand) and os.path.isfile(cand)
        rel = os.path.relpath(cand, root).replace("\\", "/") if exists and root else ""
        out.append({"line": idx, "ref": ref, "resolved": rel, "exists": bool(exists)})
        if len(out) >= 10:
            break
    return out


def _crossfile_exec_targets(root: str, lines: list[str]) -> list[dict]:
    """当前文件里 exec/system/popen 的常量命令 → 首 token 对应的 ELF（跨二进制那一步）。"""
    out: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for idx, line in enumerate(lines[:2000], 1):
        # 注释行里的 exec(...) 不算（例如 boardDataWW.php 里注释掉的旧命令）
        if line.lstrip().startswith(("//", "#", "*", "/*")):
            continue
        code = re.split(r"(?:^|\s)//", line, 1)[0] if re.search(r"(?:^|\s)//", line) else line
        for match in CROSS_EXEC_RE.finditer(code):
            cmd = str(match.group(3) or "").strip()
            if not cmd:
                continue
            key = (idx, cmd)
            if key in seen:
                continue
            seen.add(key)
            token = cmd.split()[0] if cmd.split() else ""
            dynamic = ("$" in token) or ("`" in token) or token.startswith(("'", '"'))
            binary = ""
            if token and not dynamic and root:
                base = os.path.basename(token)
                cands = [token, f"/usr/bin/{base}", f"/usr/sbin/{base}", f"/bin/{base}",
                         f"/sbin/{base}", f"/usr/local/bin/{base}", f"/usr/local/sbin/{base}"]
                for cand in cands:
                    located = _locate_artifact(root, cand)
                    if not located:
                        continue
                    try:
                        with open(located, "rb") as handle:
                            is_elf = handle.read(4) == b"\x7fELF"
                    except OSError:
                        is_elf = False
                    if is_elf:
                        binary = os.path.relpath(located, root).replace("\\", "/")
                        break
            out.append({"line": idx, "cmd": cmd[:140], "token": token,
                        "binary": binary, "dynamic": dynamic})
            if len(out) >= 8:
                return out
    return out


def _crossfile_routing(root: str, chain_abs: str) -> list[dict]:
    """web 路由相关配置行（docroot / 后缀→处理器 / 端口），让 G6 知道这个文件怎么被访问到。"""
    out: list[dict] = []
    if not root or not os.path.isdir(root):
        return out
    ext = os.path.splitext(chain_abs)[1].lower()
    conf_names = ("lighttpd.conf", "httpd.conf", "nginx.conf", "uhttpd.conf",
                  "boa.conf", "goahead.conf", "httpd_gconf")
    doc_re = re.compile(r"document-root|docroot|server\.port|\blisten\b", re.I)
    map_re = re.compile(r"(?:" + re.escape(ext) + r")\b.*(?:=>|=|assign|bin-path)", re.I) if ext else None
    picked: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "www", "home")]
        for filename in filenames:
            low = filename.lower()
            if not (low.endswith(".conf") or low in conf_names):
                continue
            path = os.path.join(dirpath, filename)
            try:
                if os.path.getsize(path) > 400_000:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            got_doc, got_map = False, False
            for idx, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                    continue
                if not got_doc and doc_re.search(stripped):
                    picked.append({"file": rel, "line": idx, "text": stripped[:180]})
                    got_doc = True
                elif map_re is not None and not got_map and map_re.search(stripped):
                    picked.append({"file": rel, "line": idx,
                                   "text": "（该后缀的处理器映射）" + stripped[:160]})
                    got_map = True
                if got_doc and (got_map or map_re is None):
                    break
            if len(picked) >= 4:
                return picked
    return picked


def expand_crossfile(sliced: dict, chain: dict, target: dict,
                     budget_chars: int = 9000) -> dict:
    """给源码链补上「跨文件 / 跨二进制」证据（G6 全局溯源用；纯读、有界）。

    补四类边：
    - callers / includeSnippets：其它文件里对链上函数的调用点（含调用点原文）
    - includes：当前文件 include/require 到的文件
    - execTargets：当前文件 exec/system 常量命令指向的 ELF（PHP → 二进制）
    - routing：web 配置里的 docroot / 后缀处理器 / 端口行
    任何一步失败只是少一块证据；没有列出的关系模型必须当「没采到」，不许猜。
    """
    if not isinstance(sliced, dict) or sliced.get("kind") != "source":
        return sliced
    path = str(sliced.get("resolvedPath") or "")
    root = str(target.get("artifacts_dir") or target.get("artifactsDir") or "")
    if not path or not os.path.isfile(path):
        return sliced
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(1_500_000)
    except OSError:
        return sliced
    lines = text.splitlines()
    names = _crossfile_useful_fns(chain, text)
    ctor_class = ""
    if any(str((s or {}).get("fn") or "").strip() == "__construct"
           for s in (chain.get("steps") or []) if isinstance(s, dict)):
        ctor_class = _crossfile_ctor_class(lines, int(sliced.get("line") or 0))
    callers, snippets = _crossfile_callers(root, path, names, ctor_class=ctor_class)
    cross = {
        "note": ("跨文件证据（有界，来自 rootfs 实读）：callers=其它文件中链上函数的调用点；"
                 "includeSnippets=调用点前后原文；includes=当前文件的 include/require；"
                 "execTargets=当前文件 exec/system 常量命令指向的 ELF（跨二进制）；"
                 "fileRefs=其它文件提到本文件名的行；routing=web 配置里的 docroot/后缀处理器行。"
                 "没有列出的关系就是没采到，缺证据写 unknown，不要猜。"),
        "functions": names + ([f"new {ctor_class}"] if ctor_class else []),
        "callers": callers,
        "includeSnippets": snippets,
        "includes": _crossfile_includes(root, path, lines),
        "execTargets": _crossfile_exec_targets(root, lines),
        "fileRefs": _crossfile_file_refs(root, path),
        "routing": _crossfile_routing(root, path),
    }
    # 预算裁剪：调用点原文最占地方，先清空再删条目，其次才删调用点/路由
    while len(json.dumps(cross, ensure_ascii=False)) > budget_chars:
        trimmed = False
        for item in cross["includeSnippets"]:
            if item.get("text"):
                item["text"] = ""
                trimmed = True
                break
        if trimmed:
            continue
        if cross["includeSnippets"]:
            cross["includeSnippets"].pop()
            continue
        if cross["callers"]:
            cross["callers"].pop()
            continue
        if cross["routing"]:
            cross["routing"].pop()
            continue
        if cross["fileRefs"]:
            cross["fileRefs"].pop()
            continue
        if cross["includes"]:
            cross["includes"].pop()
            continue
        break
    out = dict(sliced)
    out["crossFile"] = cross
    return out
