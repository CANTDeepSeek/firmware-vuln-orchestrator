"""G6 deterministic closure pack.

Turns an IDA/source slice + web entry + facts into a hop-by-hop evidence
package.  No model is involved here: this module only collects and normalizes
evidence that already exists in the slice / rootfs.

The G6 loop can then ask an LLM to judge the package and request whitelisted
probes for any remaining gap.
"""
from __future__ import annotations

import os
import re
from typing import Any

from . import webmap

INPUT_PATTERNS = [
    re.compile(r"getenv\s*\([^;]{0,160}(?:QUERY_STRING|REQUEST_METHOD|CONTENT_LENGTH|CONTENT_TYPE|REQUEST_URI|PATH_INFO|HTTPS|HTTP_[A-Za-z0-9_]+|REMOTE_ADDR|SERVER_NAME)", re.I),
    re.compile(r"\bgetenv\s*\("),
    re.compile(r"\bread\s*\(\s*0\b"),
    re.compile(r"\bfgets\s*\([^;]*\bstdin\b", re.I),
    re.compile(r"\bfread\s*\([^;]*\bstdin\b", re.I),
    re.compile(r"\bargv\s*\["),
    re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b", re.I),
    re.compile(r"\bQUERY_STRING\b"),
]

BOUNDS_PATTERNS = [
    re.compile(r"\bstrlen\s*\("),
    re.compile(r"\bstrnlen\s*\("),
    re.compile(r"\bsizeof\s*\("),
    re.compile(r"\bstrncpy\s*\(|\bstrncat\s*\(|\bmemcpy\s*\(|\bmemmove\s*\("),
    re.compile(r"\bif\s*\([^\n]{0,160}(?:<|>|<=|>=|==|!=)"),
    re.compile(r"\b(?:max|limit|len)\b", re.I),
]

MODULE_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*\((.+):(\d+)\)\s*$")
DANGEROUS_SCRIPT_RE = re.compile(
    r"\b(exec|system|shell_exec|passthru|popen|proc_open|mail|pcntl_exec)\s*\(",
    re.I)
PHP_SUPER_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b", re.I)


def _clean(text: Any) -> str:
    return str(text or "").strip()


def _ev_texts(items: Any) -> list[str]:
    out: list[str] = []
    for item in items or []:
        if isinstance(item, dict):
            text = _clean(item.get("text"))
        else:
            text = _clean(item)
        if text and text not in out:
            out.append(text)
    return out


def _line_evidence(text: str, patterns: list[re.Pattern], limit: int = 10) -> list[str]:
    out: list[str] = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if any(p.search(line) for p in patterns):
            if line not in out:
                out.append(line[:400])
            if len(out) >= limit:
                break
    return out


def _pseudo_text(sliced: dict) -> str:
    parts = [str(sliced.get("pseudocode") or "")]
    for item in sliced.get("upstreamPseudocode") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("pseudocode") or ""))
    return "\n".join(parts)


def _source_text(sliced: dict) -> str:
    parts = [str(sliced.get("snippet") or ""), str(sliced.get("head") or "")]
    cross = sliced.get("crossFile") or {}
    if isinstance(cross, dict):
        for key in ("callers", "includeSnippets", "fileRefs", "routing"):
            for item in cross.get(key) or []:
                if isinstance(item, dict):
                    parts.append(str(item.get("text") or ""))
    return "\n".join(parts)


def _pick_handlers(web: dict) -> list[dict]:
    role = str(web.get("role") or "")
    obj = str(web.get("target") or "").replace("\\", "/")
    ext = os.path.splitext(obj)[1].lower()
    picked: list[dict] = []
    for srv in web.get("servers") or []:
        for h in srv.get("handlers") or []:
            suffix = str(h.get("suffix") or "").lower()
            target = str(h.get("target") or "")
            if role == "web-script" and suffix == ext and h.get("exists") is not False:
                picked.append(h)
            elif role == "cgi-interpreter" and target and obj.endswith(target.lstrip("/")):
                picked.append(h)
            elif role == "cgi-program":
                picked.append(h)
    if not picked:
        for srv in web.get("servers") or []:
            for h in srv.get("handlers") or []:
                if h.get("exists") is not False:
                    picked.append(h)
    # dedupe by (file,line,suffix,target)
    out: list[dict] = []
    seen: set[tuple] = set()
    for h in picked:
        key = (h.get("file"), h.get("line"), h.get("suffix"), h.get("target"))
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out[:8]


def _handler_text(web: dict, h: dict) -> str:
    for item in web.get("evidence") or []:
        if isinstance(item, dict) and item.get("file") == h.get("file") and \
                int(item.get("line") or 0) == int(h.get("line") or 0):
            return _clean(item.get("text"))
    suffix = str(h.get("suffix") or "")
    target = str(h.get("target") or "")
    if suffix or target:
        return f"{suffix} => {target}"
    return ""


def _find_file(root: str, name: str) -> str:
    """Find a file by basename under root (bounded, deterministic)."""
    if not root or not name:
        return ""
    base = name.lower()
    hits = 0
    for cur, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules")]
        for f in files:
            hits += 1
            if f.lower() == base:
                return os.path.join(cur, f)
            if hits > 20000:
                return ""
    return ""


def _read_line(root: str, rel: str, line: int) -> str:
    if not root or not rel or line <= 0:
        return ""
    p = os.path.join(root, rel.replace("/", os.sep))
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for i, raw in enumerate(fh, 1):
                if i == line:
                    return raw.strip()
    except OSError:
        pass
    return ""


def _module_entries(web: dict, root: str) -> tuple[list[dict], list[str]]:
    """Parse lighttpd ``modules`` strings, find their .so files and config lines."""
    entries: list[dict] = []
    ev: list[str] = []
    for srv in web.get("servers") or []:
        for raw in srv.get("modules") or []:
            text = str(raw or "").strip()
            m = MODULE_RE.match(text)
            name = m.group(1) if m else text.split()[0] if text else ""
            if not name:
                continue
            rel = _find_file(root, name + ".so") if root else ""
            conf_text = ""
            if m and root:
                conf_rel, line_no = m.group(2), int(m.group(3))
                conf_text = _read_line(root, conf_rel, line_no)
            e = {"name": name, "file": os.path.relpath(rel, root).replace("\\", "/") if rel else "",
                 "config": m.group(2) if m else "", "line": int(m.group(3)) if m else 0,
                 "evidence": conf_text}
            if e not in entries:
                entries.append(e)
            if conf_text:
                ev.append(conf_text)
    return entries, ev


def _docroot_dirs(root: str, web: dict) -> list[str]:
    out: list[str] = []
    for srv in web.get("servers") or []:
        doc = str(srv.get("docroot") or "").strip()
        if not doc:
            continue
        cfg = str(srv.get("config") or "").replace("\\", "/")
        prefix = str(srv.get("rootfsPrefix") or "").strip("/")
        if not prefix:
            prefix = cfg.split("/", 1)[0] if "/" in cfg else ""
        cand = os.path.realpath(os.path.join(root, prefix, doc.lstrip("/")))
        if os.path.isdir(cand) and cand not in out:
            out.append(cand)
    return out


def find_script_bridge_candidates(target: dict, sliced: dict, facts: dict | None = None) -> list[dict]:
    """Deterministic third-layer bridge for PHP interpreters.

    Scan docroot scripts for dangerous calls and superglobal context, then map
    the PHP function name to ``zif_<name>`` in the interpreter facts.
    """
    root = str((target or {}).get("artifacts_dir")
               or (target or {}).get("artifactsDir") or "")
    web = sliced.get("webEntry") if isinstance(sliced.get("webEntry"), dict) else {}
    dirs = _docroot_dirs(root, web)
    if not dirs:
        return []
    suffixes: list[str] = []
    for srv in web.get("servers") or []:
        for h in srv.get("handlers") or []:
            s = str(h.get("suffix") or "").lower()
            if s and h.get("exists") is not False and s not in suffixes:
                suffixes.append(s)
    if not suffixes:
        suffixes = [".php"]
    names = {str(f.get("name") or ""): str(f.get("ea") or "")
             for f in (facts or {}).get("functions") or [] if isinstance(f, dict)}
    out: list[dict] = []
    scanned = 0
    for base in dirs:
        for cur, subdirs, files in os.walk(base):
            subdirs[:] = sorted(x for x in subdirs if x not in (".git", "__pycache__", "node_modules"))
            for name in sorted(files):
                if not any(name.lower().endswith(s) for s in suffixes):
                    continue
                path = os.path.join(cur, name)
                try:
                    if os.path.getsize(path) > 512 * 1024:
                        continue
                    with open(path, "rb") as fh:
                        raw = fh.read(512 * 1024)
                except OSError:
                    continue
                if b"\0" in raw:
                    continue
                scanned += 1
                text = raw.decode("utf-8", "replace")
                lines = text.splitlines()
                for i, line in enumerate(lines):
                    m = DANGEROUS_SCRIPT_RE.search(line)
                    if not m:
                        continue
                    window = "\n".join(lines[max(0, i - 4):i + 5])
                    fn = m.group(1).lower()
                    zif = "zif_" + fn
                    rel = os.path.relpath(path, root).replace("\\", "/")
                    out.append({
                        "file": rel, "line": i + 1, "text": line.strip()[:400],
                        "fn": fn, "zif": zif, "zifEa": names.get(zif, ""),
                        "hasSuperglobal": bool(PHP_SUPER_RE.search(window)),
                    })
                    if len(out) >= 40:
                        return out
    return out


def find_input_evidence(sliced: dict) -> list[str]:
    """Find request-input API lines in pseudocode/source snippets (deterministic)."""
    pseudo = _pseudo_text(sliced)
    source = _source_text(sliced)
    out = _line_evidence(pseudo, INPUT_PATTERNS, limit=10)
    for line in _line_evidence(source, INPUT_PATTERNS, limit=10):
        if line not in out:
            out.append(line)
    return out[:16]


def build_closure(target: dict, chain: dict, sliced: dict, facts: dict | None = None) -> dict:
    """Build the deterministic hop package for one chain.

    Status values:
      present        evidence is in the current slice
      missing        no evidence in the current slice -> gap (loop may probe)
      review         deterministic hint exists, LLM must still judge it
    """
    target = target or {}
    chain = chain or {}
    sliced = sliced or {}
    root = str(target.get("artifacts_dir") or target.get("artifactsDir") or "")
    web = sliced.get("webEntry") if isinstance(sliced.get("webEntry"), dict) else {}
    hops: list[dict] = []
    gaps: list[str] = []
    web_ev = _ev_texts(web.get("evidence") if web else [])

    def add(hop_id: str, status: str, evidence=None, note: str = "",
            missing: str = "", **extra):
        item = {"id": hop_id, "status": status, "evidence": list(evidence or []),
                "note": note}
        if missing:
            item["missing"] = missing
            gaps.append(f"{hop_id}: {missing}")
        item.update(extra)
        hops.append(item)
        return item

    # 1. HTTP entry / server mapping
    role = str(web.get("role") or "unknown")
    url = str(web.get("url") or "")
    if role in ("http-server", "web-script", "cgi-interpreter", "cgi-program"):
        add("http-entry", "present", web_ev[:6],
            note=str(web.get("via") or ""), role=role, url=url)
    else:
        add("http-entry", "missing",
            missing="没有找到 HTTP 入口（webEntry.role=%s）" % role, role=role)

    # 2. handler / launch mapping
    handlers = _pick_handlers(web) if web else []
    handler_ev: list[str] = []
    for h in handlers:
        t = _handler_text(web, h)
        if t and t not in handler_ev:
            handler_ev.append(t)
    launch_ok = False
    if role == "http-server":
        launch_ok = True
    elif role in ("web-script", "cgi-interpreter") and handlers:
        launch_ok = True
    elif role == "cgi-program" and url:
        launch_ok = True
    if launch_ok:
        add("launch", "present", handler_ev, note=str(web.get("via") or ""),
            handlers=[{k: h.get(k) for k in ("suffix", "target", "exists", "file", "line")} for h in handlers])
    else:
        add("launch", "missing", handler_ev,
            missing="没有找到该对象到 web 服务器的 handler / 启动映射")

    # 3. web-server modules (e.g. mod_cgi.so)
    modules, mod_ev = _module_entries(web, root) if web else ([], [])
    if modules:
        missing_mods = [m["name"] for m in modules if not m.get("file")]
        add("server-module", "review", mod_ev,
            note="已找到模块文件，仍需用 IDA 检查它怎么拼 QUERY_STRING、有没有过滤/长度限制",
            modules=modules)
        if missing_mods:
            gaps.append("server-module: 配置启用的模块没有找到 .so: " + ", ".join(missing_mods))
    elif web:
        add("server-module", "review", [],
            note="webEntry 未列出 server.modules；若存在动态模块，loop 需用 grep/elf_refs 补")

    # 3b. PHP interpreter -> docroot script bridge (zif_<name> mapping)
    if role == "cgi-interpreter":
        candidates = find_script_bridge_candidates(target, sliced, facts)
        if candidates:
            ev = [c["text"] for c in candidates[:8] if c.get("text")]
            add("script-bridge", "review", ev,
                note="docroot 下发现危险调用；zif_<name> 映射由 facts 给出，需 LLM 判断是否与当前 sink 同链",
                candidates=candidates[:20])
        else:
            add("script-bridge", "missing",
                missing="docroot 下未找到 exec/system/shell_exec/popen/mail 脚本调用")

    # 4. caller chain (IDA caller paths, or source crossFile callers)
    if str(sliced.get("kind") or "") == "source":
        cross = sliced.get("crossFile") if isinstance(sliced.get("crossFile"), dict) else {}
        caller_ev = [str(c.get("text") or "").strip() for c in (cross.get("callers") or [])
                     if isinstance(c, dict) and c.get("text")]
        if caller_ev:
            add("caller-chain", "present", caller_ev[:8],
                note="源码跨文件 caller（crossFile.callers）")
        else:
            add("caller-chain", "missing",
                missing="没有源码 caller 证据（crossFile.callers 为空）")
    else:
        paths = [list(p) for p in (sliced.get("upstreamPaths") or []) if isinstance(p, list)]
        direct = [str(x) for x in (sliced.get("directCallers") or []) if x]
        path_texts = [" ← ".join(p) for p in paths if len(p) > 1]
        if direct or path_texts:
            caller_ev: list[str] = []
            if direct:
                caller_ev.append(f"directCallers: {', '.join(direct)}")
            caller_ev.extend(f"upstreamPaths: {x}" for x in path_texts[:8])
            add("caller-chain", "present", caller_ev,
                note="同二进制内由 IDA facts 得到的 caller 链",
                paths=paths[:12], directCallers=direct)
        else:
            add("caller-chain", "missing",
                missing="没有 caller 链（当前函数没有上游路径）；需要找入口/启动者或补反编译")

    # 5. input source
    src_ev = find_input_evidence(sliced)
    if src_ev:
        add("input-source", "present", src_ev,
            note="从切片中找到的请求输入 API/超全局变量线索")
    else:
        add("input-source", "missing",
            missing="切片里没找到 getenv(QUERY_STRING)/read(0)/stdin/argv 或 $_POST/$_GET 等输入来源")

    # 6. sink
    sink_text = _clean(chain.get("sink"))
    sink_ev = []
    if sink_text:
        sink_ev = [sink_text]
    # try to find a real line from pseudocode too
    sink_fn = ""
    m = re.match(r"\s*([A-Za-z_][\w]*)\s*\(", str(chain.get("title") or ""))
    if m:
        sink_fn = m.group(1)
    if sink_fn:
        for line in _pseudo_text(sliced).splitlines():
            if sink_fn.lower() in line.lower() and line.strip():
                if line.strip() not in sink_ev:
                    sink_ev.append(line.strip()[:400])
                break
    if sink_ev:
        add("sink", "present", sink_ev, note="G4 链的汇点")
    else:
        add("sink", "missing", missing="chain.sink 为空，无法定位汇点")

    # 7. bounds / filters (hints only; LLM still judges)
    b_ev = _line_evidence(_pseudo_text(sliced), BOUNDS_PATTERNS, limit=10)
    if b_ev:
        add("bounds", "review", b_ev,
            note="切片中发现这些候选长度/条件检查，需 LLM 判断是否有效、是否可绕过")
    else:
        add("bounds", "missing",
            missing="切片里没发现长度/边界检查；需 LLM 判断是否真的没有检查")

    closure = {
        "webEntry": web or None,
        "hops": hops,
        "gaps": gaps,
        "modules": modules,
        "inputEvidence": src_ev,
        "boundsCandidates": b_ev,
    }
    return closure


def closure_corpus(closure: dict | None) -> str:
    """All closure evidence text, used for literal evidence verification."""
    if not isinstance(closure, dict):
        return ""
    parts: list[str] = []
    for h in closure.get("hops") or []:
        if not isinstance(h, dict):
            continue
        parts.append(str(h.get("note") or ""))
        for e in h.get("evidence") or []:
            if e:
                parts.append(str(e))
        if h.get("missing"):
            parts.append(str(h.get("missing")))
    for e in closure.get("inputEvidence") or []:
        parts.append(str(e))
    for e in closure.get("boundsCandidates") or []:
        parts.append(str(e))
    return "\n".join(parts)
