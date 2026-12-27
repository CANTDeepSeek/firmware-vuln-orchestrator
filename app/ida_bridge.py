"""IDA 集成：官方 idalib 无头分析 + 可选的 DSH MCP 叠加层。

为什么用 idalib 而不是 MCP：
- idalib 是 IDA 官方提供的进程内库，无需 GUI、无需插件、无需额外端口；
- 事实包（函数/导入/xref/反编译）可落盘、可哈希、可审计；
- 如果团队已有 IDA MCP，仍可通过 DSH 的 mcp-client 叠加（见 write_mcp_patch）。

【阅读定位】辅助模块（二进制分析可选）：不配 IDA 的机器不会调用它，初学可跳过。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections import Counter

from .domain import dump_json, now_iso, short_hash
from .facts_graph import suspicious_callers

PRODUCT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORT_SCRIPT = os.path.join(PRODUCT_ROOT, "app", "ida_export.py")

CANDIDATE_INSTALLS = [
    r"D:\IDA9",
    r"C:\Program Files\IDA Pro 9.0",
    r"C:\Program Files\IDA Pro 8.4",
    r"C:\Program Files\IDA Pro",
    r"D:\IDA_Pro_7.7",
    r"D:\IDA83M",
]


class IdaError(RuntimeError):
    pass


def _existing(path: str) -> bool:
    return bool(path) and os.path.isfile(path)


class IdaService:
    def __init__(self, settings, product_root: str = PRODUCT_ROOT):
        self.settings = settings
        self.root = product_root
        self._status_cache: tuple[float, dict] | None = None

    # ------------------------------------------------------------------ detect
    def install_dir(self) -> str:
        configured = str(self.settings.data.get("ida", {}).get("installDir", "") or "")
        if configured:
            return configured
        for candidate in CANDIDATE_INSTALLS:
            if _existing(os.path.join(candidate, "idalib64.dll")) or \
                    _existing(os.path.join(candidate, "idalib.dll")) or \
                    _existing(os.path.join(candidate, "ida64.exe")) or \
                    _existing(os.path.join(candidate, "ida.exe")):
                return candidate
        return ""

    def python_path(self) -> str:
        configured = str(self.settings.data.get("ida", {}).get("pythonPath", "") or "")
        if configured:
            return configured
        local = os.path.join(self.root, ".venv-ida", "Scripts", "python.exe")
        return local if _existing(local) else ""

    def status(self, force: bool = False) -> dict:
        now = time.time()
        if not force and self._status_cache and now - self._status_cache[0] < 60:
            return self._status_cache[1]
        ida_conf = self.settings.data.get("ida", {})
        install = self.install_dir()
        python = self.python_path()
        status = {
            "enabled": bool(ida_conf.get("enabled")),
            "mode": str(ida_conf.get("mode", "idalib")),
            "installDir": install,
            "pythonPath": python,
            "installed": bool(install),
            "idalib": False,
            "license": "unknown",
            "ready": False,
            "message": "",
            "checkedAt": now_iso(),
        }
        if not install:
            status["message"] = "未找到 IDA 安装目录：请设置 ida.installDir。"
        elif not python:
            status["message"] = ("未找到带 idalib 的 Python：请运行 "
                                 "python tools/setup_ida.py 创建 .venv-ida，"
                                 "或设置 ida.pythonPath。")
        else:
            probe = (
                "import os, shutil, sys, tempfile\n"
                "try:\n"
                "    import idapro as ida\n"
                "except ModuleNotFoundError:\n"
                "    import ida\n"
                "src = r'C:\\Windows\\System32\\whoami.exe'\n"
                "if not os.path.isfile(src):\n"
                "    src = sys.executable\n"
                "work = tempfile.mkdtemp(prefix='ida_probe_')\n"
                "target = os.path.join(work, os.path.basename(src))\n"
                "shutil.copy2(src, target)\n"
                "ok = ida.open_database(target, False)\n"
                "print('NH_IDA_OPEN_OK' if ok == 0 else 'NH_IDA_OPEN_FAIL %s' % ok)\n"
                "try:\n"
                "    ida.close_database(False)\n"
                "except Exception:\n"
                "    pass\n"
            )
            try:
                completed = subprocess.run(
                    [python, "-c", probe], capture_output=True, text=True,
                    encoding="utf-8", errors="ignore", timeout=90, cwd=self.root,
                )
                output = (completed.stdout or "") + (completed.stderr or "")
            except (OSError, subprocess.TimeoutExpired) as error:
                output = str(error)
                completed = None
            if "License not yet accepted" in output:
                status["idalib"] = True
                status["license"] = "not-accepted"
                status["message"] = ("IDA 许可证尚未接受：请打开一次 IDA GUI 并接受许可，"
                                     "然后重试（idalib 不能代替这一步）。")
            elif "NH_IDA_OPEN_OK" in output:
                status["idalib"] = True
                status["license"] = "ok"
                status["ready"] = True
                status["message"] = "IDA idalib 可用。"
            elif "NH_IDA_OPEN_FAIL" in output:
                status["idalib"] = True
                status["message"] = ("idalib 已加载，但无法打开探针二进制；"
                                     "请确认 IDA 安装完整、许可证有效。")
            elif "No module named 'ida'" in output or "No module named 'idapro'" in output:
                status["message"] = ("Python 环境里没有 idalib：请运行 "
                                     "python tools/setup_ida.py，或设置 ida.pythonPath。")
            else:
                tail = output.strip().splitlines()[-1] if output.strip() else "未知错误"
                status["message"] = f"IDA 探测失败：{tail[:300]}"
        self._status_cache = (now, status)
        return status

    # ------------------------------------------------------------------ export
    def export_taint(self, binary_path: str, out_dir: str, force: bool = False) -> dict:
        """对危险调用点做 sink 实参的反向切片（Hex-Rays ctree 级污点回溯）。"""
        status = self.status()
        if not status["ready"]:
            raise IdaError(status["message"] or "IDA 未就绪")
        script = os.path.join(PRODUCT_ROOT, "app", "ida_taint.py")
        if not os.path.isfile(script):
            raise IdaError("缺少 ida_taint.py")
        if not os.path.isfile(binary_path):
            raise IdaError(f"二进制不存在：{binary_path}")
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, "taint.json")
        if os.path.isfile(out_path) and not force:
            try:
                with open(out_path, "r", encoding="utf-8") as handle:
                    cached = json.load(handle)
                if cached.get("input") == binary_path:
                    return {"taint": cached, "path": out_path, "cached": True}
            except (OSError, ValueError):
                pass
        timeout = int(self.settings.data.get("ida", {}).get("timeoutSec", 900) or 900)
        try:
            completed = subprocess.run(
                [status["pythonPath"], script, binary_path, out_path],
                capture_output=True, text=True, encoding="utf-8",
                errors="ignore", timeout=timeout, cwd=self.root,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )
        except subprocess.TimeoutExpired as error:
            raise IdaError(f"污点切片超时（{timeout}s）：{error}") from error
        except OSError as error:
            raise IdaError(f"无法启动 IDA Python：{error}") from error
        if not os.path.isfile(out_path):
            tail = ((completed.stderr or "") + (completed.stdout or "")).strip().splitlines()
            raise IdaError("污点切片没有产出：" + (tail[-1] if tail else "未知错误"))
        with open(out_path, "r", encoding="utf-8") as handle:
            return {"taint": json.load(handle), "path": out_path, "cached": False}

    def export_facts(self, binary_path: str, out_dir: str, force: bool = False,
                   focus: list[str] | None = None) -> dict:
        status = self.status()
        if not status["ready"]:
            raise IdaError(status["message"] or "IDA 未就绪")
        binary_path = os.path.abspath(binary_path)
        if not os.path.isfile(binary_path):
            raise IdaError(f"二进制不存在：{binary_path}")
        os.makedirs(out_dir, exist_ok=True)
        facts_path = os.path.join(out_dir, "ida-facts.json")
        if os.path.isfile(facts_path) and not force:
            try:
                with open(facts_path, "r", encoding="utf-8") as handle:
                    cached = json.load(handle)
                if cached.get("input") == binary_path and not cached.get("error"):
                    return {"facts": cached, "path": facts_path, "cached": True}
            except (OSError, ValueError):
                pass
        ida_conf = self.settings.data.get("ida", {})
        command = [
            status["pythonPath"], EXPORT_SCRIPT,
            "--input", binary_path, "--out", facts_path,
            "--max-functions", str(int(ida_conf.get("maxFunctions", 400) or 400)),
            "--decompile-limit", str(int(ida_conf.get("decompileLimit", 12) or 12)),
            "--focus", ",".join(str(x) for x in (focus or [])[:80]),
        ]
        timeout = int(ida_conf.get("timeoutSec", 900) or 900)
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, encoding="utf-8",
                errors="ignore", timeout=timeout, cwd=self.root,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )
        except subprocess.TimeoutExpired as error:
            raise IdaError(f"IDA 导出超时（{timeout}s）：{error}") from error
        except OSError as error:
            raise IdaError(f"无法启动 IDA Python：{error}") from error
        if not os.path.isfile(facts_path):
            tail = ((completed.stderr or "") + (completed.stdout or "")).strip().splitlines()
            raise IdaError("IDA 没有生成事实包：" + (tail[-1] if tail else "未知错误"))
        with open(facts_path, "r", encoding="utf-8") as handle:
            facts = json.load(handle)
        if facts.get("error"):
            raise IdaError(f"IDA 导出失败：{facts['error']}")
        if completed.returncode != 0 and not facts.get("stats"):
            tail = ((completed.stderr or "") + (completed.stdout or "")).strip().splitlines()
            raise IdaError("IDA 导出失败：" + (tail[-1] if tail else f"exit={completed.returncode}"))
        return {"facts": facts, "path": facts_path, "cached": False}

    def decompile_focus(self, binary_path: str, facts_path: str,
                        focus: list[str], timeout_sec: int = 300) -> dict:
        """按需反编译：只给 facts 里指定（缺伪代码的）函数补 Hex-Rays 伪代码。

        不重跑 collect，只打开 binary → 对 focus 反编译 → 回填 facts 文件。
        G6 溯源发现上游函数没有伪代码时调用（见 app/ida_decompile.py）。
        """
        status = self.status()
        if not status["ready"]:
            raise IdaError(status["message"] or "IDA 未就绪")
        binary_path = os.path.abspath(binary_path)
        if not os.path.isfile(binary_path):
            raise IdaError(f"二进制不存在：{binary_path}")
        if not os.path.isfile(facts_path):
            raise IdaError(f"事实包不存在：{facts_path}")
        names = [str(x).strip() for x in (focus or []) if str(x).strip()][:80]
        if not names:
            return {"facts": None, "added": [], "tried": []}
        script = os.path.join(self.root, "app", "ida_decompile.py")
        command = [
            status["pythonPath"], script,
            "--input", binary_path, "--facts", facts_path,
            "--focus", ",".join(names),
        ]
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, encoding="utf-8",
                errors="ignore", timeout=timeout_sec, cwd=self.root,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            )
        except subprocess.TimeoutExpired as error:
            raise IdaError(f"按需反编译超时（{timeout_sec}s）：{error}") from error
        except OSError as error:
            raise IdaError(f"无法启动 IDA Python：{error}") from error
        output = (completed.stdout or "") + "\n" + (completed.stderr or "")
        added: list[str] = []
        for line in output.splitlines():
            if "NH_IDA_OK" in line:
                try:
                    payload = json.loads(line.split("NH_IDA_OK", 1)[1].strip())
                    added = [str(x) for x in (payload.get("added") or [])]
                except ValueError:
                    added = []
        if completed.returncode != 0 or "NH_IDA_ERROR" in output:
            tail = [x for x in output.strip().splitlines() if x.strip()]
            raise IdaError("按需反编译失败：" + (tail[-1] if tail else f"exit={completed.returncode}"))
        with open(facts_path, "r", encoding="utf-8") as handle:
            facts = json.load(handle)
        return {"facts": facts, "added": added, "tried": names}


def binary_overview(facts: dict) -> dict:
    stats = facts.get("stats", {}) or {}
    imports = facts.get("imports", []) or []
    danger = facts.get("dangerous", []) or []
    return {
        "input": facts.get("input", ""),
        "arch": facts.get("arch", ""),
        "bits": facts.get("bits", 0),
        "imagebase": facts.get("imagebase", ""),
        "hasHexrays": facts.get("has_hexrays", False),
        "functions": int(stats.get("functions", 0) or 0),
        "imports": int(stats.get("imports", 0) or 0),
        "dangerousImports": int(stats.get("dangerous", 0) or 0),
        "decompiled": int(stats.get("decompiled", 0) or 0),
        "dangerNames": sorted({item.get("import", "") for item in danger
                               if item.get("import")})[:12],
        "topFunctions": [f.get("name", "") for f in (facts.get("functions") or [])[:8]],
        "errors": (facts.get("errors") or [])[:5],
    }


def chains_from_facts(facts: dict, created_by: str = "recon-ida",
                      slug: str = "", max_chains: int = 500) -> dict:
    """把事实包里的危险导入调用点变成候选链。

    slug 非空时 dedup_key 带二进制命名空间：ida:<slug>:<funcEa>:<import>:<callEa>
    （不同 ELF 的地址空间会撞，必须靠 slug 区分）；slug 为空保留旧格式（单二进制）。
    """
    binary = os.path.basename(facts.get("input", "") or "binary")
    key_prefix = f"ida:{slug}" if slug else "ida"
    overview = binary_overview(facts)
    findings = [{
        "kind": "recon_fact",
        "title": f"IDA 事实包：{binary}（{overview['arch'] or '未知架构'} / {overview['bits']} 位）",
        "detail": (f"函数 {overview['functions']}，导入 {overview['imports']}，"
                   f"危险导入 {overview['dangerousImports']}，已反编译 {overview['decompiled']} 个函数。"
                   f"镜像基址 {overview['imagebase']}。"),
        "severity": "info", "provenance": "artifact",
        "refs": [f"ida:{binary}"],
    }]
    if overview["dangerNames"]:
        findings.append({
            "kind": "chain_gap",
            "title": "危险导入：" + "、".join(overview["dangerNames"]),
            "detail": ("这些导入被调用不等于漏洞；需要回溯参数是否可控、入口是否可达。"
                       "当前只建立“调用点候选链”，不宣称可利用。"),
            "severity": "medium", "provenance": "artifact",
            "refs": [f"ida:{binary}"],
        })
    if not overview["hasHexrays"]:
        findings.append({
            "kind": "coverage_note",
            "title": "Hex-Rays 不可用：只有交叉引用，没有反编译",
            "detail": "安装/启用 Hex-Rays 插件后重跑，才能给出伪代码级证据。",
            "severity": "medium", "provenance": "artifact", "refs": [],
        })

    chains = []
    functions = []
    seen_functions = set()
    # dangerous[].callers is incomplete (often only the sprintf thunk itself).
    # Build candidates from every function whose own pseudo/asm calls a
    # dangerous import; keep source in notes for auditability.
    scanned = suspicious_callers(facts)
    by_import: dict[str, list[dict]] = {}
    for caller in scanned:
        by_import.setdefault(str(caller.get("import") or ""), []).append(caller)
    danger_entries = [{"import": imp, "callers": items}
                      for imp, items in by_import.items() if imp and items]
    for danger in danger_entries:
        import_name = str(danger.get("import", ""))
        if ("libc", import_name) not in seen_functions:
            seen_functions.add(("libc", import_name))
            functions.append({"file": "libc", "name": import_name, "status": "pending",
                              "module": "libc", "note": "IDA 危险导入（未逐函数分析）"})
        for caller in danger.get("callers", []) or []:
            func = str(caller.get("func", ""))
            func_ea = str(caller.get("funcEa", ""))
            call_ea = str(caller.get("callEa", ""))
            caller_file = f"{binary}+{func_ea}"
            if (caller_file, func) not in seen_functions:
                seen_functions.add((caller_file, func))
                functions.append({"file": caller_file, "name": func, "status": "pending",
                                  "module": "code", "note": "IDA 调用者函数"})
            pseudo = str(caller.get("pseudocode", "") or "")
            snippet = str(caller.get("snippet") or "").strip()
            if not snippet:
                snippet = (pseudo.strip().splitlines()[0] if pseudo.strip()
                           else f"call {import_name}")
            title = f"{import_name}() ← {func} @ {call_ea}"
            ref = f"{func}@{func_ea}"
            evidence = [{
                "kind": "ida",
                "ref": ref,
                "quote": (snippet or pseudo[:400])[:400],
                "hash": "sha256:" + short_hash(f"{ref}:{call_ea}:{import_name}:{snippet}", 16),
            }]
            steps = [
                {"seq": 1, "kind": "input", "fn": "<binary entry>", "file": binary,
                 "line": 0, "transform": "外部输入（入口待回溯）", "filter": "",
                 "note": "IDA 交叉引用起点；参数可控性未证明"},
                {"seq": 2, "kind": "propagate", "fn": func, "file": f"{binary}+{func_ea}",
                 "line": 0, "transform": "函数内调用路径", "filter": "",
                 "note": "调用者函数"},
                {"seq": 3, "kind": "sink", "fn": import_name,
                 "file": f"{binary}+{call_ea}", "line": 0,
                 "transform": snippet[:240], "filter": "", "note": "危险导入调用点"},
            ]
            sink_l = import_name.lower()
            if sink_l in ("exec", "system", "popen", "execl", "execlp", "execv", "execvp"):
                goal_tag = "\u76ee\u6807#7"
            elif sink_l in ("strcpy", "strcat", "sprintf", "snprintf", "vsprintf",
                            "memcpy", "memmove", "sscanf", "gets"):
                goal_tag = "\u76ee\u6807#6"
            elif sink_l in ("fopen", "unlink", "rename", "open", "read", "write"):
                goal_tag = "\u76ee\u6807#5"
            else:
                goal_tag = ""
            chains.append({
                "goals": [goal_tag] if goal_tag else [],
                "title": title,
                "entryPoint": f"二进制 {binary} → {func}",
                "source": "IDA 交叉引用（导入调用点）",
                "sink": f"{import_name}() @ {call_ea}",
                "steps": steps, "evidence": evidence,
                "status": "candidate", "confidence": "low",
                "cveOverlap": [], "dedupKey": f"{key_prefix}:{func_ea}:{import_name}:{call_ea}",
                "createdBy": created_by,
                "notes": ("仅证明该函数调用了危险导入；参数来源、过滤、鉴权均未确认。"
                          "需要 analysis 回溯或仿真。"
                          "候选来源：" + str(caller.get("source") or "dangerous")),
            })
            if len(chains) >= max_chains:
                break
        if len(chains) >= max_chains:
            break
    summary = (f"IDA 解析 {binary}：函数 {overview['functions']}、导入 {overview['imports']}、"
               f"危险导入 {overview['dangerousImports']}，生成 {len(chains)} 条调用点候选链。")
    return {
        "summary": summary, "findings": findings, "chains": chains,
        "functions": functions,
        "payload": {"overview": overview, "factsPath": facts.get("_path", ""),
                    "chronology": "static-ida"},
        "confidence": "medium" if chains else "low",
    }


# ---------------------------------------------------------------- MCP 叠加层

def write_mcp_patch(settings, path: str) -> str | None:
    """为 DSH runtime 生成一个临时 patch，把 IDA MCP 挂到 session 里。

    适用：用户已有 IDA MCP server（如 ida-pro-mcp），且运行时选择 dsh。
    """
    ida_conf = settings.data.get("ida", {}) or {}
    mcp = ida_conf.get("mcp", {}) or {}
    if not (ida_conf.get("enabled") and mcp.get("enabled")):
        return None
    server_name = re.sub(r"[^A-Za-z0-9_-]", "_", str(mcp.get("serverName") or "ida"))[:32] or "ida"
    transport = str(mcp.get("transport") or "stdio")
    config = {"serverName": server_name, "failOnStartupError": False}
    if transport == "streamable-http":
        url = str(mcp.get("url") or "").strip()
        if not url:
            return None
        config["transport"] = "streamable-http"
        config["url"] = url
    else:
        command = str(mcp.get("command") or "").strip()
        if not command:
            return None
        config["transport"] = "stdio"
        config["command"] = command
        args = mcp.get("args") or []
        if isinstance(args, str):
            args = [part for part in args.split(" ") if part]
        config["args"] = [str(part) for part in args]
    patch = [{
        "insert": [{
            "id": f"mcp-{server_name}",
            "name": "@deepseek-ai/dsh-mcp-client",
            "config": config,
        }],
    }]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(patch, ensure_ascii=False, indent=2))
    return path


def mcp_prompt_note(settings) -> str:
    ida_conf = settings.data.get("ida", {}) or {}
    mcp = ida_conf.get("mcp", {}) or {}
    if not (ida_conf.get("enabled") and mcp.get("enabled")):
        return ""
    server = re.sub(r"[^A-Za-z0-9_-]", "_", str(mcp.get("serverName") or "ida"))
    return (f"\n\n## IDA MCP 工具\n本次会话挂载了 IDA MCP，工具名为 "
            f"`mcp__{server}__*`。在分析二进制时优先调用反编译/交叉引用工具，"
            f"并把结果中的函数名与地址写进证据；不要编造地址。")
