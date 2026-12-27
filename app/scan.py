"""离线优先的制品取证层。

不依赖任何外部服务，把用户丢进来的目录变成可复核的事实：
- NVD / KEV：公开漏洞与在野利用
- FOFA 导出（JSONL）：指纹家族、暴露面、抽样素材
- 源码/固件：危险汇点、过滤点、可疑传播链候选

所有结论都带 file:line 或 CVE/记录引用；本模块**从不编造**主机、函数或行号。

【阅读定位】唯一总入口是下面的 survey(root, brand, model, version)：一次把目录扫成
summary / nvd / kev / fofa / source（危险汇点、过滤点、入口、候选）/ cves / intelChains，
之后各 handler 都拿这份 survey 去调 heuristics。其余函数是它的内部步骤，用到再查。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter, defaultdict

MAX_JSON_BYTES = 40 * 1024 * 1024
MAX_JSONL_LINES = 400_000
MAX_SOURCE_BYTES = 2 * 1024 * 1024
SOURCE_EXTS = {".c", ".cc", ".cpp", ".h", ".hpp", ".php", ".js", ".mjs", ".ts",
               ".java", ".py", ".lua", ".sh", ".pl", ".rb", ".go", ".asp", ".aspx", ".jsp"}
FIRMWARE_EXTS = {".bin", ".img", ".trx", ".chk", ".fw", ".rom", ".ubi", ".squashfs",
                 ".cramfs", ".jffs2", ".tar", ".gz", ".tgz", ".zip", ".7z", ".rar"}
SKIP_DIRS = {".git", ".svn", "node_modules", "__pycache__", ".idea", ".vscode",
             "site-packages", "dist", "build", ".cache"}

BRAND_ALIASES = {
    "asustor": ["asustor", "adm", "as-", "lhs-server"],
    "qnap": ["qnap", "qts", "qufst", "qtscloud"],
    "synology": ["synology", "dsm", "diskstation", "rackstation"],
    "wd": ["western digital", "wd", "my cloud", "mycloud"],
    "netgear": ["netgear", "readynas", "readycloud"],
    "buffalo": ["buffalo", "terastation", "webaccess"],
    "minio": ["minio", "minio-console"],
    "truenas": ["truenas", "freenas", "ixsystems"],
    "unraid": ["unraid", "lime-technology"],
    "openmediavault": ["openmediavault", "omv"],
    "dahua": ["dahua", "nvr"],
    "ugreen": ["ugreen", "greencloud"],
    "netapp": ["netapp", "isilon", "powerscale"],
    "drobo": ["drobo"],
    "terramaster": ["terramaster", "tos"],
}

SINK_PATTERNS = [
    (re.compile(r"\b(system|popen|execl|execlp|execle|execv|execvp|execvpe|execve)\s*\("), "command_exec", 4),
    # PHP 命令执行家族：exec/shell_exec/passthru/proc_open/pcntl_exec。
    # 排除 xx.exec( / a->exec( / A::exec( 这类方法调用，避免把 JS RegExp.exec、PDO->exec 当汇点。
    (re.compile(r"(?<![\w.>:])(exec|shell_exec|passthru|proc_open|pcntl_exec)\s*\("), "command_exec", 4),
    (re.compile(r"\b(eval|assert|create_function|call_user_func(_array)?|include|require|require_once|include_once)\s*\("), "code_exec", 4),
    (re.compile(r"\b(unserialize|pickle\.loads|yaml\.load|Marshal\.load)\s*\("), "deserialization", 4),
    (re.compile(r"\b(os\.system|subprocess\.(run|call|Popen|check_output)|Runtime\.getRuntime|ProcessBuilder|child_process\.(exec|spawn))\b"), "command_exec", 4),
    (re.compile(r"\b(sprintf|snprintf|vsprintf|strcpy|strcat|memcpy|memmove|sscanf|gets)\s*\("), "memory_corruption", 3),
    (re.compile(r"\b(mysql_query|mysqli_query|sqlite3_exec|pg_query|->query|->exec)\s*\("), "sql", 2),
    (re.compile(r"\b(fopen|open|unlink|rename|readfile|file_put_contents|fwrite)\s*\("), "file_io", 1),
]

FILTER_PATTERNS = [
    (re.compile(r"\b(strstr|strchr|strcasestr|strpbrk|strpos|stripos)\s*\("), "substring_check", 1),
    (re.compile(r"\b(preg_match|preg_replace|ereg|eregi|fnmatch|grep)\s*\("), "regex_check", 1),
    (re.compile(r"\b(escapeshellarg|escapeshellcmd|shlex\.quote|shellescape)\s*\("), "shell_escape", 2),
    (re.compile(r"\b(realpath|basename|filepath\.Clean|os\.path\.basename|normalizePath|canonicalize)\s*\("), "path_canon", 2),
    (re.compile(r"\b(in_array|array_search|allowlist\w*|whitelist\w*|is_allowed\w*|validate_\w+)\s*\("), "allowlist", 2),
    (re.compile(r"\b(htmlspecialchars|htmlentities|mysqli_real_escape_string|addslashes|strip_tags)\s*\("), "sanitize", 1),
]

PARAM_HINTS = {
    "cmd": 4, "command": 4, "exec": 4, "system": 4, "shell": 4, "payload": 4,
    "path": 3, "file": 3, "filename": 3, "dir": 3, "folder": 3, "template": 3,
    "url": 3, "uri": 3, "host": 3, "target": 3, "backup": 3, "upload": 3,
    "name": 2, "user": 2, "username": 2, "data": 2, "content": 2, "query": 2,
    "q": 2, "action": 2, "type": 2, "id": 1, "op": 1, "mode": 1,
}

REQUEST_HINTS = re.compile(
    r"(getenv\s*\(\s*\"(QUERY_STRING|REQUEST_URI|PATH_INFO|CONTENT_LENGTH)\"|"
    r"\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|request\.(args|form|values|json|GET|POST)|"
    r"getParameter\s*\(|req\.(query|body|params)|socket\.recv|recv\s*\(|read\s*\(\s*0\s*,)",
    re.IGNORECASE,
)

FUNC_DEF = re.compile(
    r"^[ \t]*(?:static[ \t]+|inline[ \t]+|extern[ \t]+|public[ \t]+|private[ \t]+|protected[ \t]+)*"
    r"[A-Za-z_][\w:<>,\*&\s]{0,80}?[ \t\*]+([A-Za-z_]\w*)[ \t]*\(([^;{}]{0,400})\)[ \t]*\{?[ \t]*$"
)

CVE_KEYWORDS = {
    "command_exec": ["command injection", "os command", "shell command", "arbitrary command",
                     "remote code execution", "rce", "code execution", "execute arbitrary"],
    "auth_bypass": ["authentication bypass", "auth bypass", "improper authentication",
                    "missing authentication", "未授权", "bypass authentication"],
    "path_traversal": ["path traversal", "directory traversal", "arbitrary file read",
                       "arbitrary file write", "file disclosure", "zip slip"],
    "deserialization": ["deserialization", "deserialize", "unserialize", "pickle"],
    "memory_corruption": ["buffer overflow", "stack-based", "heap-based", "use-after-free",
                          "out-of-bounds", "integer overflow", "memory corruption"],
    "sql": ["sql injection", "sqli"],
    "credential": ["hard-coded", "hardcoded", "default password", "default credential",
                   "weak password", "backdoor"],
    "xss": ["cross-site scripting", "xss"],
    "ssrf": ["server-side request forgery", "ssrf"],
    "info_leak": ["information disclosure", "sensitive information", "exposure of"],
}

CWE_TAGS = {
    "CWE-77": "command_exec", "CWE-78": "command_exec", "CWE-88": "command_exec",
    "CWE-306": "auth_bypass", "CWE-287": "auth_bypass", "CWE-288": "auth_bypass",
    "CWE-290": "auth_bypass", "CWE-347": "auth_bypass", "CWE-345": "auth_bypass",
    "CWE-841": "auth_bypass", "CWE-863": "auth_bypass",
    "CWE-22": "path_traversal", "CWE-23": "path_traversal",
    "CWE-502": "deserialization",
    "CWE-120": "memory_corruption", "CWE-125": "memory_corruption",
    "CWE-416": "memory_corruption", "CWE-787": "memory_corruption",
    "CWE-824": "memory_corruption",
    "CWE-89": "sql", "CWE-798": "credential", "CWE-200": "info_leak",
}


def version_tuple(value: str) -> tuple:
    text = str(value or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return ()  # 日期型“版本”无法与产品版本比较
    numbers = re.findall(r"\d+", text)
    return tuple(int(part) for part in numbers[:4])


def _range_valid(item: dict) -> bool:
    for field in ("versionStartIncluding", "versionStartExcluding",
                  "versionEndIncluding", "versionEndExcluding"):
        if item.get(field) and version_tuple(item[field]):
            return True
    return False


def in_version_range(target: str, item: dict) -> bool:
    current = version_tuple(target)
    if not current:
        return False
    start_inc = version_tuple(item.get("versionStartIncluding", ""))
    start_exc = version_tuple(item.get("versionStartExcluding", ""))
    end_inc = version_tuple(item.get("versionEndIncluding", ""))
    end_exc = version_tuple(item.get("versionEndExcluding", ""))
    if start_inc and current < start_inc:
        return False
    if start_exc and current <= start_exc:
        return False
    if end_inc and current > end_inc:
        return False
    if end_exc and current >= end_exc:
        return False
    return True


def version_verdict(target: str, ranges: list[dict]) -> str:
    if not target or not ranges:
        return "unknown"
    valid = [item for item in ranges if _range_valid(item)]
    if not valid:
        return "unknown"
    if any(in_version_range(target, item) for item in valid):
        return "affected"
    return "not_affected"


def version_boundary(ranges: list[dict]) -> str:
    ends = [item.get("versionEndExcluding") or item.get("versionEndIncluding")
            for item in ranges or []]
    ends = [end for end in ends if end]
    return max(ends, key=version_tuple) if ends else ""


# ---------------------------------------------------------------- 工具

def _read_text(path: str, limit: int = MAX_SOURCE_BYTES) -> str:
    try:
        with open(path, "rb") as handle:
            blob = handle.read(limit)
        return blob.decode("utf-8", "ignore")
    except OSError:
        return ""


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


def brand_tokens(brand: str, model: str = "") -> list[str]:
    key = (brand or "").strip().lower()
    tokens = {brand.lower()} if brand else set()
    for alias_key, aliases in BRAND_ALIASES.items():
        if alias_key in key or any(a in key for a in aliases):
            tokens.update(aliases)
            tokens.add(alias_key)
    for word in re.split(r"[^a-z0-9]+", (model or "").lower()):
        if len(word) >= 3:
            tokens.add(word)
    tokens.discard("")
    return sorted(tokens, key=len, reverse=True)


def token_match(haystack: str, token: str) -> bool:
    """短词（<=4）必须按词边界匹配，避免 adm 命中 administrator。"""
    haystack = haystack or ""
    token = (token or "").strip().lower()
    if not token:
        return False
    if len(token) <= 4 and re.fullmatch(r"[a-z0-9]+", token):
        return re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", haystack) is not None
    return token in haystack


def any_token_match(haystack: str, tokens: list[str]) -> bool:
    return any(token_match(haystack, token) for token in tokens)


def classify_file(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    name = os.path.basename(path).lower()
    if ext in SOURCE_EXTS or name.endswith((".cgi", ".inc")):
        return "source"
    if ext == ".jsonl":
        return "jsonl"
    if ext == ".json":
        return "json"
    if ext in FIRMWARE_EXTS:
        return "archive"
    return "other"


# ---------------------------------------------------------------- 制品盘点

def summarize_artifacts(root: str) -> dict:
    root = (root or "").strip()
    summary = {
        "root": root, "exists": False, "files": 0, "sourceFiles": 0,
        "json": 0, "jsonl": 0, "nvd": 0, "fofa": 0, "firmware": 0, "sourceDirs": 0,
        "sample": [], "notes": [], "computedAt": time.time(),
    }
    if not root or not os.path.isdir(root):
        summary["notes"].append("制品目录不存在或未填写：侦察将只能依据公开情报与查询式。")
        return summary
    source_by_dir: Counter = Counter()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            kind = classify_file(full)
            summary["files"] += 1
            if kind == "source":
                summary["sourceFiles"] += 1
                source_by_dir[dirpath] += 1
            elif kind == "json":
                summary["json"] += 1
                if "nvd" in os.path.relpath(full, root).lower():
                    summary["nvd"] += 1
            elif kind == "jsonl":
                summary["jsonl"] += 1
                if "fofa" in os.path.relpath(full, root).lower():
                    summary["fofa"] += 1
            elif kind == "archive":
                try:
                    size = os.path.getsize(full)
                except OSError:
                    size = 0
                if size > 512 * 1024:
                    summary["firmware"] += 1
            if len(summary["sample"]) < 12:
                summary["sample"].append(os.path.relpath(full, root))
    summary["sourceDirs"] = sum(1 for _, count in source_by_dir.items() if count >= 3)
    summary["exists"] = True
    if summary["files"] == 0:
        summary["notes"].append("目录为空。")
    return summary


# ---------------------------------------------------------------- KEV

def load_kev(root: str) -> dict:
    """读取 CISA KEV（支持 kev.json 原始结构与精简结构）。"""
    root = (root or "").strip()
    if not root or not os.path.isdir(root):
        return {}
    candidates = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename.lower() == "kev.json":
                candidates.append(os.path.join(dirpath, filename))
        if len(candidates) > 4:
            break
    kev: dict[str, dict] = {}
    for path in candidates[:4]:
        try:
            if os.path.getsize(path) > 64 * 1024 * 1024:
                continue
            with open(path, "r", encoding="utf-8-sig", errors="ignore") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        items = data.get("vulnerabilities") if isinstance(data, dict) else data
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            cve_id = item.get("cveID") or item.get("cveId") or item.get("id")
            if not cve_id or not str(cve_id).upper().startswith("CVE-"):
                continue
            kev[str(cve_id).upper()] = {
                "name": item.get("vulnerabilityName") or item.get("name", ""),
                "description": (item.get("shortDescription") or item.get("description") or "")[:400],
                "ransomware": item.get("knownRansomwareCampaignUse", ""),
                "dueDate": item.get("dueDate", ""),
                "requiredAction": (item.get("requiredAction") or "")[:300],
            }
    return kev


# ---------------------------------------------------------------- NVD

def _nvd_records(data) -> list[dict]:
    records: list[dict] = []
    if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
        for wrapper in data["vulnerabilities"]:
            cve = wrapper.get("cve") if isinstance(wrapper, dict) else None
            if not isinstance(cve, dict):
                continue
            cve_id = cve.get("id", "")
            desc = ""
            for item in cve.get("descriptions", []) or []:
                if item.get("lang") == "en":
                    desc = item.get("value", "")
                    break
            if not desc and cve.get("descriptions"):
                desc = cve["descriptions"][0].get("value", "")
            score, severity = 0.0, ""
            metrics = cve.get("metrics", {}) or {}
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for metric in metrics.get(key, []) or []:
                    cvss = metric.get("cvssData", {}) or {}
                    try:
                        score = float(cvss.get("baseScore", score) or score)
                    except (TypeError, ValueError):
                        pass
                    severity = cvss.get("baseSeverity") or metric.get("baseSeverity") or severity
                    if score:
                        break
                if score:
                    break
            cpes, versions = [], []
            ranges = []
            for config in cve.get("configurations", []) or []:
                for node in config.get("nodes", []) or []:
                    for match in node.get("cpeMatch", []) or []:
                        criteria = match.get("criteria", "")
                        if criteria:
                            cpes.append(criteria)
                        range_item = {}
                        for field in ("versionStartIncluding", "versionStartExcluding",
                                      "versionEndIncluding", "versionEndExcluding"):
                            if match.get(field):
                                versions.append(f"{field}={match[field]}")
                                range_item[field] = str(match[field])
                        if range_item:
                            ranges.append(range_item)
                if len(cpes) > 40:
                    break
            refs = [r.get("url", "") for r in (cve.get("references", []) or [])][:4]
            cwes = []
            for weakness in cve.get("weaknesses", []) or []:
                for desc_item in weakness.get("description", []) or []:
                    if desc_item.get("value", "").startswith("CWE-"):
                        cwes.append(desc_item["value"])
            records.append({
                "id": cve_id, "description": desc, "score": score,
                "severity": (severity or "").lower(), "published": cve.get("published", ""),
                "cpes": cpes[:12], "versions": versions[:12], "refs": refs,
                "cwes": sorted(set(cwes))[:4], "ranges": ranges[:12],
            })
    elif isinstance(data, dict) and isinstance(data.get("CVE_Items"), list):  # NVD 1.0
        for item in data["CVE_Items"]:
            try:
                cve = item["cve"]
                cve_id = cve["CVE_data_meta"]["ID"]
                desc = ""
                for d in cve.get("description", {}).get("description_data", []) or []:
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                score, severity = 0.0, ""
                impact = item.get("impact", {}) or {}
                base = impact.get("baseMetricV3", {}) or {}
                cvss = base.get("cvssV3", {}) or {}
                if cvss:
                    score = float(cvss.get("baseScore", 0) or 0)
                    severity = str(cvss.get("baseSeverity", "")).lower()
                records.append({
                    "id": cve_id, "description": desc, "score": score, "severity": severity,
                    "published": item.get("publishedDate", ""), "cpes": [], "versions": [],
                    "refs": [], "cwes": [], "ranges": [],
                })
            except (KeyError, TypeError, ValueError):
                continue
    return records


def parse_nvd(root: str, tokens: list[str]) -> tuple[list[dict], dict]:
    """扫描目录中的 NVD 导出，按品牌词过滤。返回 (records, stats)。"""
    root = (root or "").strip()
    stats = {"files": 0, "parsed": 0, "matched": 0, "skipped": [], "records": 0}
    if not root or not os.path.isdir(root):
        return [], stats
    matched: list[dict] = []
    seen: set[str] = set()
    token_set = [t for t in tokens if len(t) >= 3]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if not filename.lower().endswith(".json"):
                continue
            path = os.path.join(dirpath, filename)
            if filename.lower() == "kev.json":
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size > MAX_JSON_BYTES:
                stats["skipped"].append(f"{filename}（{size // 1048576}MB，超出解析上限）")
                continue
            try:
                with open(path, "r", encoding="utf-8-sig", errors="ignore") as handle:
                    data = json.load(handle)
            except (OSError, ValueError):
                continue
            records = _nvd_records(data)
            if not records:
                continue
            stats["files"] += 1
            stats["parsed"] += len(records)
            if stats["files"] > 60:
                break
            for record in records:
                stats["records"] += 1
                haystack = " ".join([
                    record["id"], record["description"], " ".join(record["cpes"]),
                ]).lower()
                if token_set and not any_token_match(haystack, token_set):
                    continue
                if record["id"] in seen:
                    continue
                seen.add(record["id"])
                matched.append(record)
    stats["matched"] = len(matched)
    return matched, stats


def classify_cve(description: str, cwes: list[str] | None = None) -> list[str]:
    text = (description or "").lower()
    tags = []
    for tag, keywords in CVE_KEYWORDS.items():
        if any(keyword in text for keyword in keywords):
            tags.append(tag)
    for cwe in cwes or []:
        mapped = CWE_TAGS.get(str(cwe).upper())
        if mapped and mapped not in tags:
            tags.append(mapped)
    # 客户端 JavaScript 注入不是命令执行：避免把 WebFig XSS 误标成 RCE。
    if ("javascript" in text or "browser" in text) and "command_exec" in tags:
        tags = [tag for tag in tags if tag != "command_exec"]
        if "xss" not in tags:
            tags.append("xss")
    return tags


GOAL_TAG_BY_KIND = {
    "auth_bypass": 2, "auth_bruteforce": 2, "session": 2, "鉴权": 2, "绕过": 2,
    "backdoor": 4, "default_creds": 4, "后门": 4, "默认密码": 4,
    "path_traversal": 5, "file_read": 5, "file_write": 5, "arbitrary_file": 5, "file_io": 5,
    "任意文件": 5, "文件读取": 5, "文件读": 5, "路径穿越": 5, "越权文件": 5,
    "memory_corruption": 6, "stack_overflow": 6, "heap_overflow": 6,
    "内存": 6, "下溢": 6, "溢出": 6, "解析器": 6,
    "command_exec": 7, "code_exec": 7, "file_upload": 7, "rce": 7,
    "命令执行": 7, "代码执行": 7, "上传": 7, "落盘": 7, "文件写入": 7, "写入磁盘": 7,
    "script_tamper": 8, "脚本": 8,
    "ssrf": 9, "xml_injection": 9, "xxe": 9, "deserialization": 9,
    "反序列化": 9, "eval": 9,
    "info_leak": 3, "unauth_access": 3, "exposure": 3, "未授权": 3, "未认证": 3,
    "reverse-proxy": 3, "doh": 3, "http": 3, "接口": 1,
}


def goal_tag(kind_text: str) -> str:
    """把危险类型文本映射到九类漏洞目标编号（prompts/01-goals.md）。"""
    text = str(kind_text or "").lower().strip()
    explicit = re.search(r"目标\s*#?\s*([1-9])", text)
    if explicit:
        return f"目标#{explicit.group(1)}"
    explicit = re.search(r"goal\s*#?\s*([1-9])", text)
    if explicit:
        return f"目标#{explicit.group(1)}"
    for key, goal in GOAL_TAG_BY_KIND.items():
        if key in text:
            return f"目标#{goal}"
    return "目标#1"


# ---------------------------------------------------------------- FOFA

def parse_fofa(root: str, tokens: list[str]) -> dict:
    """解析 FOFA/空间测绘 JSONL 导出，按指纹 token 集合聚成家族。"""
    root = (root or "").strip()
    result = {
        "files": 0, "records": 0, "matched": 0, "families": [],
        "samples": [], "ports": [], "protocols": [], "brandTokens": tokens, "notes": [],
    }
    if not root or not os.path.isdir(root):
        result["notes"].append("没有可用的 FOFA 导出文件。")
        return result

    families: dict[tuple, dict] = {}
    port_counter: Counter = Counter()
    brand_hits = 0
    protocol_counter: Counter = Counter()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if not filename.lower().endswith((".jsonl", ".ndjson")):
                continue
            path = os.path.join(dirpath, filename)
            if "canonical" in filename.lower() or "dedup" in filename.lower():
                pass  # 仍然解析：它是规范化后的指纹全集
            try:
                if os.path.getsize(path) > 200 * 1024 * 1024:
                    continue
            except OSError:
                continue
            file_records = 0
            with open(path, "r", encoding="utf-8-sig", errors="ignore") as handle:
                for line_no, line in enumerate(handle):
                    if line_no > MAX_JSONL_LINES:
                        break
                    line = line.strip()
                    if not line or line[0] != "{":
                        continue
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(record, dict):
                        continue
                    lower = {str(k).lower(): v for k, v in record.items()}
                    product = lower.get("product") or lower.get("app") or ""
                    ip = lower.get("ip") or lower.get("host") or ""
                    port = lower.get("port") or ""
                    if not product or not ip:
                        continue
                    file_records += 1
                    result["records"] += 1
                    brand_hit = any_token_match(str(product).lower() + " " + str(ip).lower(),
                                                tokens) if tokens else False
                    if brand_hit:
                        brand_hits += 1
                    key = tuple(sorted({t.strip() for t in str(product).split(",") if t.strip()}))
                    family = families.get(key)
                    if family is None:
                        family = {"key": key, "label": ", ".join(key), "records": 0,
                                  "ips": set(), "ports": Counter(), "protocols": Counter(),
                                  "brandHit": False, "sample": []}
                        families[key] = family
                    family["records"] += 1
                    family["ips"].add(str(ip))
                    family["ports"][str(port)] += 1
                    family["protocols"][str(lower.get("protocol", ""))] += 1
                    family["brandHit"] = family["brandHit"] or brand_hit
                    if len(family["sample"]) < 5:
                        family["sample"].append({
                            "ip": str(ip), "port": str(port),
                            "host": str(lower.get("host") or ip),
                            "protocol": str(lower.get("protocol") or ""),
                            "product": str(product),
                            "file": os.path.relpath(path, root),
                        })
                    port_counter[str(port)] += 1
                    protocol_counter[str(lower.get("protocol", ""))] += 1
            if file_records:
                result["files"] += 1

    result["matched"] = brand_hits
    ordered = sorted(families.values(),
                     key=lambda f: (not f["brandHit"], -f["records"], -len(f["ips"])))
    for family in ordered[:12]:
        result["families"].append({
            "label": family["label"],
            "records": family["records"],
            "ips": len(family["ips"]),
            "ports": [p for p, _ in family["ports"].most_common(4)],
            "protocols": [p for p, _ in family["protocols"].most_common(3)],
            "brandHit": family["brandHit"],
            "sample": family["sample"],
        })
    result["ports"] = [{"port": p, "records": c} for p, c in port_counter.most_common(8)]
    result["protocols"] = [{"protocol": p, "records": c} for p, c in protocol_counter.most_common(5)]
    if result["records"] and not brand_hits:
        result["notes"].append(
            "本地导出中没有任何记录命中品牌词：优先怀疑该品牌在测绘库里用的是产品私有指纹，"
            "不要再用 title/body 品牌词硬查。"
        )
    if result["records"] == 0:
        result["notes"].append("目录中没有可解析的 FOFA JSONL（需要 ip + product 字段）。")
    return result


# ---------------------------------------------------------------- 源码扫描

def _nearest_function(lines: list[str], index: int) -> tuple[str, int, str]:
    """向上找最近的函数定义，返回 (name, start_index, params_text)。"""
    for offset in range(0, 120):
        pos = index - offset
        if pos < 0:
            break
        match = FUNC_DEF.match(lines[pos].rstrip("\n"))
        if match:
            return match.group(1), pos, match.group(2)
    return "", max(0, index - 1), ""


def _params(params_text: str) -> list[str]:
    names = []
    for chunk in re.split(r",(?![^()]*\))", params_text or ""):
        chunk = chunk.strip()
        if not chunk or chunk in ("void",):
            continue
        token = re.findall(r"[A-Za-z_]\w*", chunk)
        if token:
            names.append(token[-1])
    return names


REQUEST_PATTERNS = [
    (re.compile(r"getenv\s*\(\s*\"([A-Z_]{3,})\"\s*\)"), lambda m: f"{m.group(1)} 环境变量"),
    (re.compile(r"\$_GET\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"), lambda m: f"$_GET[{m.group(1)}]"),
    (re.compile(r"\$_POST\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"), lambda m: f"$_POST[{m.group(1)}]"),
    (re.compile(r"\$_REQUEST\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"), lambda m: f"$_REQUEST[{m.group(1)}]"),
    (re.compile(r"\$_COOKIE\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"), lambda m: f"$_COOKIE[{m.group(1)}]"),
    (re.compile(r"getParameter\s*\(\s*\"([^\"]+)\"\s*\)"), lambda m: f"getParameter({m.group(1)})"),
    (re.compile(r"request\.(?:args|form|values)\.get\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"),
     lambda m: f"request.{m.group(0).split('.')[1]}[{m.group(1)}]"),
    (re.compile(r"req\.(?:query|body|params)\[?\s*['\"]?([A-Za-z_]\w*)"), lambda m: f"req[{m.group(1)}]"),
]


def _request_expr(line: str) -> str:
    for pattern, render in REQUEST_PATTERNS:
        match = pattern.search(line or "")
        if match:
            return render(match)
    return ""


def _function_range(lines: list[str], start: int) -> tuple[int, int]:
    depth = 0
    opened = False
    limit = min(len(lines), start + 400)
    for index in range(start, limit):
        for char in lines[index]:
            if char == "{":
                depth += 1
                opened = True
            elif char == "}":
                depth -= 1
                if opened and depth <= 0:
                    return start, index
    return start, min(len(lines) - 1, start + 120) if lines else start


# 源码扫描：找危险汇点(system/popen/strcpy…)、过滤点、入口，产出候选链原料。
def scan_source(root: str) -> dict:
    """正则级源码分诊：危险汇点、过滤点、请求入口、同文件调用方传播、候选链。"""
    root = (root or "").strip()
    result = {"root": root, "files": 0, "sinks": [], "filters": 0,
              "entryFiles": [], "candidates": [], "notes": []}
    if not root or not os.path.isdir(root):
        result["notes"].append("没有提供源码目录，无法做行级传播链分析。")
        return result

    sinks: list[dict] = []
    filter_count = 0
    entry_files = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in filenames:
            path = os.path.join(dirpath, filename)
            if classify_file(path) != "source":
                continue
            try:
                if os.path.getsize(path) > MAX_SOURCE_BYTES:
                    continue
            except OSError:
                continue
            text = _read_text(path)
            if not text:
                continue
            result["files"] += 1
            lines = text.splitlines()
            rel = os.path.relpath(path, root).replace("\\", "/")
            if REQUEST_HINTS.search(text) or re.search(r"(cgi|api|handler|http|portal|web)", rel, re.I):
                entry_files.add(rel)
            funcs = _file_functions(lines)
            for index, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith(("//", "*", "/*", "#")) and len(stripped) > 2:
                    continue
                for pattern, sink_kind, severity in SINK_PATTERNS:
                    if not pattern.search(line):
                        continue
                    enclosing = _enclosing_function(funcs, index)
                    if enclosing:
                        func_name = enclosing["name"]
                        func_start = enclosing["start"]
                        func_end = enclosing["end"]
                        params = enclosing["params"]
                    else:
                        func_name = os.path.splitext(filename)[0]
                        func_start, func_end = 0, len(lines) - 1
                        params = []
                    request_expr, request_line = _first_request(lines, func_start, index)
                    own_filters = _filters_between(lines, func_start, index)
                    filter_count += len(own_filters)
                    caller = None
                    caller_filters: list[dict] = []
                    if not request_expr:
                        caller = _find_caller(lines, funcs, func_name, func_start, index)
                        if caller:
                            request_expr = caller["request"]
                            request_line = caller["requestLine"]
                            caller_filters = caller["filters"]
                            filter_count += len(caller_filters)
                    deduped = []
                    seen = set()
                    for item in caller_filters + own_filters:
                        key = (item["kind"], item["line"])
                        if key in seen:
                            continue
                        seen.add(key)
                        deduped.append(item)
                    sinks.append({
                        "file": rel, "line": index + 1, "kind": sink_kind,
                        "severity": severity, "code": stripped[:240],
                        "function": func_name,
                        "funcLine": func_start + 1,
                        "funcEnd": func_end + 1,
                        "params": params[:8],
                        "filters": deduped[:5],
                        "callerFilters": caller_filters[:3],
                        "requestExpr": request_expr,
                        "requestLine": request_line,
                        "requestHint": bool(request_expr),
                        "caller": caller,
                    })
                    break
    result["filters"] = filter_count
    result["entryFiles"] = sorted(entry_files)[:30]
    result["sinks"] = sinks
    result["candidates"] = _candidates_from_sinks(sinks)
    result["notes"].append(
        "正则分诊只覆盖常见危险调用；结论需 analysis 逐条人工/模型复核，不能直接当漏洞。"
    )
    return result


def _file_functions(lines: list[str]) -> list[dict]:
    funcs: list[dict] = []
    for index, line in enumerate(lines):
        match = FUNC_DEF.match(line.rstrip())
        if not match:
            continue
        name = match.group(1)
        if name in ("if", "for", "while", "switch", "catch", "return"):
            continue
        start = index
        end = _function_range(lines, start)[1]
        funcs.append({"name": name, "params": _params(match.group(2)),
                      "start": start, "end": end})
    return funcs


def _enclosing_function(funcs: list[dict], line_index: int) -> dict | None:
    best = None
    for func in funcs:
        if func["start"] <= line_index <= func["end"]:
            if best is None or func["start"] >= best["start"]:
                best = func
    return best


def _first_request(lines: list[str], start: int, before: int) -> tuple[str, int]:
    """优先取汇点上方最近的一次外部输入读取，找不到再向后找。"""
    for index in range(min(before, len(lines) - 1), start - 1, -1):
        expr = _request_expr(lines[index])
        if expr:
            return expr, index + 1
    for index in range(start, min(before + 3, len(lines))):
        expr = _request_expr(lines[index])
        if expr:
            return expr, index + 1
    return "", 0


def _filters_between(lines: list[str], start: int, before: int) -> list[dict]:
    found: list[dict] = []
    for index in range(start, min(before + 1, len(lines))):
        for pattern, kind, strength in FILTER_PATTERNS:
            if pattern.search(lines[index]):
                found.append({"kind": kind, "line": index + 1,
                              "code": lines[index].strip()[:200], "strength": strength})
                break
    return found


def _find_caller(lines: list[str], funcs: list[dict], target: str,
                 own_start: int, own_end: int) -> dict | None:
    """同文件内一层调用方：入口在调用方，危险调用在被调用方。"""
    for func in funcs:
        if func["start"] == own_start and func["end"] == own_end:
            continue
        call_line = 0
        for index in range(func["start"], min(func["end"], len(lines) - 1) + 1):
            if index == func["start"]:
                continue
            if re.search(rf"\b{re.escape(target)}\s*\(", lines[index]):
                call_line = index + 1
                break
        if not call_line:
            continue
        request, request_line = _first_request(lines, func["start"], call_line - 1)
        if not request:
            continue
        return {
            "name": func["name"], "request": request, "requestLine": request_line,
            "callLine": call_line,
            "filters": _filters_between(lines, func["start"], call_line - 1),
        }
    return None


def _taint_score(param: str) -> int:
    return PARAM_HINTS.get(param.lower(), 0)


def _candidates_from_sinks(sinks: list[dict]) -> list[dict]:
    ranked = sorted(sinks, key=lambda s: (-s["severity"], -max((_taint_score(p) for p in s["params"]), default=0)))
    candidates: list[dict] = []
    for sink in ranked[:40]:
        params = sorted(sink["params"], key=_taint_score, reverse=True)
        param = params[0] if params else ""
        request_expr = sink.get("requestExpr", "")
        score = _taint_score(param)
        if request_expr and score < 3:
            score = 3
        if score == 0 and not sink["requestHint"]:
            continue
        source_label = (f"{param}（来自 {request_expr}）" if param and request_expr
                        else param or request_expr or "<未知入口>")
        caller = sink.get("caller") or {}
        steps: list[dict] = []
        if caller:
            steps.append({
                "seq": 1, "kind": "input", "fn": caller["name"],
                "file": sink["file"], "line": caller["requestLine"],
                "transform": caller["request"], "filter": "",
                "note": "调用方读取的外部输入",
            })
            for item in sink.get("callerFilters") or []:
                steps.append({
                    "seq": len(steps) + 1, "kind": "filter", "fn": item["kind"],
                    "file": sink["file"], "line": item["line"],
                    "transform": item["code"], "filter": item["kind"],
                    "note": "调用方过滤，需验证是否可绕过",
                })
            steps.append({
                "seq": len(steps) + 1, "kind": "propagate", "fn": caller["name"],
                "file": sink["file"], "line": caller["callLine"],
                "transform": f"调用 {sink['function']}()", "filter": "", "note": "跨函数传播",
            })
        else:
            steps.append({
                "seq": 1, "kind": "input", "fn": sink["function"],
                "file": sink["file"], "line": sink.get("requestLine") or sink["funcLine"],
                "transform": request_expr or f"参数 {param or '<未知>'}（入口待确认）",
                "filter": "", "note": "函数内读取的外部输入" if request_expr else "函数签名中的攻击面参数",
            })
        if sink["funcLine"] != sink["line"]:
            steps.append({
                "seq": len(steps) + 1, "kind": "propagate", "fn": sink["function"],
                "file": sink["file"], "line": sink["line"],
                "transform": "同函数内传递", "filter": "", "note": "",
            })
        for item in sink["filters"]:
            if any(step.get("kind") == "filter" and step.get("line") == item["line"]
                   for step in steps):
                continue
            steps.append({
                "seq": len(steps) + 1, "kind": "filter",
                "fn": item["kind"], "file": sink["file"], "line": item["line"],
                "transform": item["code"], "filter": item["kind"],
                "note": "过滤点，需验证是否可绕过",
            })
        steps.append({
            "seq": len(steps) + 1, "kind": "sink", "fn": sink["function"],
            "file": sink["file"], "line": sink["line"],
            "transform": sink["code"], "filter": "", "note": sink["kind"],
        })
        evidence = [{
            "kind": "file", "ref": f"{sink['file']}:{sink['line']}",
            "quote": sink["code"], "hash": _sha(f"{sink['file']}:{sink['line']}:{sink['code']}"),
        }]
        for item in sink["filters"]:
            evidence.append({
                "kind": "file", "ref": f"{sink['file']}:{item['line']}",
                "quote": item["code"],
                "hash": _sha(f"{sink['file']}:{item['line']}:{item['code']}"),
            })
        if sink.get("requestLine"):
            evidence.append({
                "kind": "file", "ref": f"{sink['file']}:{sink['requestLine']}",
                "quote": f"外部输入：{request_expr}",
                "hash": _sha(f"{sink['file']}:{sink['requestLine']}:{request_expr}"),
            })
        confidence = "medium" if (sink["filters"] or score < 3) else "high"
        if sink["requestHint"] and score >= 3 and not sink["filters"]:
            confidence = "high"
        candidates.append({
            "goals": sorted({goal_tag(sink["kind"])}),
            "title": f"{sink['kind']} @ {sink['file']}:{sink['line']} ← {source_label}",
            "entryPoint": f"{sink['file']} :: {sink['function']}() 的 {source_label}",
            "source": source_label,
            "sink": f"{sink['code'][:120]} @ {sink['file']}:{sink['line']}",
            "steps": steps, "evidence": evidence,
            "status": "candidate", "confidence": confidence,
            "cveOverlap": [],
            "dedupKey": f"src:{sink['file']}:{sink['line']}:{param or request_expr or 'entry'}",
            "createdBy": "static-scan",
            "notes": "正则分诊候选，等待 analysis 复核与过滤绕过论证。",
        })
    return candidates


# 汇点函数名 → 九类目标（兜底：链入库时若没带 goals，按 sink 函数反推）。
SINK_GOAL_BY_FN = {
    "exec": 7, "shell_exec": 7, "system": 7, "passthru": 7, "popen": 7,
    "proc_open": 7, "pcntl_exec": 7, "eval": 7, "assert": 7, "create_function": 7,
    "include": 7, "require": 7, "require_once": 7, "include_once": 7,
    "unserialize": 9, "yaml.load": 9, "pickle.loads": 9,
    "strcpy": 6, "strcat": 6, "sprintf": 6, "snprintf": 6, "vsprintf": 6,
    "memcpy": 6, "memmove": 6, "sscanf": 6, "gets": 6,
    "readfile": 5, "fopen": 5, "file_put_contents": 5, "fwrite": 5,
    "unlink": 5, "rename": 5, "open": 5,
}


def chain_goals(chain: dict) -> list[str]:
    """由链内容反推它覆盖九类目标的哪几类（只读，不改链）。"""
    existing = [str(g) for g in (chain.get("goals") or []) if g]
    if existing:
        return existing
    out: set[str] = set()
    title = str(chain.get("title") or "")
    for kind in ("command_exec", "code_exec", "deserialization", "file_io",
                 "memory_corruption", "sql", "auth", "script_tamper"):
        if title.startswith(kind + " @") or ("\u00b7 " + kind + " ") in title:
            out.add(goal_tag(kind))
    for step in chain.get("steps") or []:
        if not isinstance(step, dict):
            continue
        fn = re.sub(r"\(\)\s*$", "", str(step.get("fn") or "").strip().lower())
        if fn in SINK_GOAL_BY_FN:
            out.add("\u76ee\u6807#" + str(SINK_GOAL_BY_FN[fn]))
        note = str(step.get("note") or "").lower()
        for kind, goal in GOAL_TAG_BY_KIND.items():
            if kind in note and kind not in ("http", "\u63a5\u53e3", "\u5199\u5165\u78c1\u76d8", "\u843d\u76d8"):
                out.add("\u76ee\u6807#" + str(goal))
    return sorted(out)


# ---------------------------------------------------------------- 汇总

# 【总入口】扫整个制品目录，返回一个大的 survey dict；engine 会缓存（self._survey_cache）。
def survey(root: str, brand: str, model: str = "", version: str = "") -> dict:
    tokens = brand_tokens(brand, model)
    summary = summarize_artifacts(root)
    kev = load_kev(root)
    nvd, nvd_stats = parse_nvd(root, tokens)
    fofa = parse_fofa(root, tokens)
    intel_chains = load_intel_chains(root)
    overrides = load_version_overrides(root)
    source = {"files": 0, "sinks": [], "candidates": [], "entryFiles": [], "filters": 0, "notes": []}
    if summary.get("sourceFiles"):
        source_root = root
        # 若存在明显的源码子目录，优先只扫它，避免把整棵数据目录当源码。
        # 选择口径：先看「直接含请求入口（$_GET/$_POST/...）的源码文件数」，再看源码
        # 文件总数。只按总数会误选模板/静态资源目录（例如固件的 tmpl 目录文件更多、
        # 却没有任何外部输入读取），把真正处理请求的代码晾在一边。
        best_dir, best_key = None, (0, 0)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            files = [os.path.join(dirpath, f) for f in filenames
                     if classify_file(os.path.join(dirpath, f)) == "source"]
            if not files:
                continue
            hits = 0
            for path in files:
                try:
                    if os.path.getsize(path) > MAX_SOURCE_BYTES:
                        continue
                    if REQUEST_HINTS.search(_read_text(path) or ""):
                        hits += 1
                except OSError:
                    continue
            if hits and (hits, len(files)) > best_key:
                best_key = (hits, len(files))
                best_dir = dirpath
        if not best_dir:
            # 没有带入口的目录时退回旧口径：源码文件最多的目录
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
                count = sum(1 for f in filenames
                            if classify_file(os.path.join(dirpath, f)) == "source")
                if count > best_key[1]:
                    best_key = (0, count)
                    best_dir = dirpath
        if best_dir and best_key[1] >= 3:
            source_root = best_dir
        source = scan_source(source_root)
        source["rootUsed"] = source_root
    return {
        "root": root, "tokens": tokens, "summary": summary, "kev": kev,
        "nvd": nvd, "nvdStats": nvd_stats, "fofa": fofa, "source": source,
        "cves": _apply_version_overrides(annotate_cves(nvd, kev, version), overrides, version),
        "intelChains": intel_chains,
    }


def load_version_overrides(root: str) -> dict:
    """厂商/第三方 advisory 的版本区间，补 NVD 缺失的 configurations。

    intel/versions.json:
      {"CVE-2026-84411": {"ranges": [{"versionEndExcluding": "7.24"}],
                          "source": "CISA ICSA-26-272-06", "fixed": "7.24"}}
    """
    path = os.path.join((root or "").strip(), "intel", "versions.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(key).upper(): value for key, value in data.items()
            if isinstance(value, dict) and isinstance(value.get("ranges"), list)}


def _apply_version_overrides(cves: list[dict], overrides: dict, target_version: str) -> list[dict]:
    if not overrides:
        return cves
    for cve in cves:
        override = overrides.get(str(cve["id"]).upper())
        if not override:
            continue
        ranges = override.get("ranges") or []
        cve["ranges"] = ranges
        cve["versionVerdict"] = version_verdict(target_version, ranges)
        cve["versionBoundary"] = version_boundary(ranges)
        cve["versionSource"] = override.get("source", "intel")
        cve["versionFixed"] = override.get("fixed", "")
    return cves


def load_intel_chains(root: str) -> list[dict]:
    """人工/团队情报链：放在 intel/chains.json，作为“分析假设”而不是代码证据。"""
    root = (root or "").strip()
    if not root:
        return []
    candidates = [os.path.join(root, "intel", "chains.json")]
    intel_dir = os.path.join(root, "intel")
    if os.path.isdir(intel_dir):
        for name in os.listdir(intel_dir):
            if name.endswith(".chains.json"):
                candidates.append(os.path.join(intel_dir, name))
    chains: list[dict] = []
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        items = data.get("chains") if isinstance(data, dict) else data
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict) or not item.get("title"):
                continue
            chain = dict(item)
            chain.setdefault("status", "candidate")
            chain.setdefault("confidence", "low")
            chain.setdefault("createdBy", "intel")
            chain.setdefault("evidence", [])
            chain.setdefault("steps", [])
            chain["dedupKey"] = chain.get("dedupKey") or "intel:" + _sha(chain["title"]).replace("sha256:", "")[:10]
            chains.append(chain)
    return chains[:10]


def annotate_cves(nvd_records: list[dict], kev: dict, target_version: str = "") -> list[dict]:
    annotated = []
    for record in nvd_records:
        tags = classify_cve(record["description"], record.get("cwes"))
        kev_info = kev.get(record["id"].upper())
        annotated.append({
            **record,
            "tags": tags,
            "kev": bool(kev_info),
            "kevInfo": kev_info or {},
            "versionVerdict": version_verdict(target_version, record.get("ranges") or []),
            "versionBoundary": version_boundary(record.get("ranges") or []),
        })
    annotated.sort(key=lambda r: (not r["kev"], -float(r.get("score") or 0),
                                  r.get("published", "")))
    return annotated


def severity_from_cvss(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def cve_to_chain(cve: dict) -> dict | None:
    """把有明确危险语义的 CVE 变成待核验的候选链（不编造代码位置）。"""
    tags = cve.get("tags") or []
    if not tags:
        return None
    mapping = {
        "command_exec": ("system()/popen()（待定位）", "command_exec"),
        "deserialization": ("unserialize()（待定位）", "deserialization"),
        "memory_corruption": ("内存拷贝汇点（待定位）", "memory_corruption"),
        "path_traversal": ("文件路径拼接点（待定位）", "file_io"),
        "sql": ("SQL 查询拼接点（待定位）", "sql"),
        "auth_bypass": ("鉴权判定点（待定位）", "auth"),
    }
    primary = next((t for t in tags if t in mapping), None)
    if not primary:
        return None
    sink_hint, _sink_kind = mapping[primary]
    return {
        "title": f"{cve['id']} · {primary} 假设链",
        "goal": goal_tag(primary),
        "goals": sorted({goal_tag(tag) for tag in tags}),
        "entryPoint": "管理面 HTTP 接口（版本/路径待确认）",
        "source": f"{cve['id']} 公开描述中的可控输入",
        "sink": f"{sink_hint} @ 厂商固件",
        "steps": [
            {"seq": 1, "kind": "input", "fn": "<待确认>", "file": "",
             "line": 0, "transform": "HTTP 参数", "filter": "", "note": "需固件/源码定位"},
            {"seq": 2, "kind": "propagate", "fn": "<待确认>", "file": "",
             "line": 0, "transform": "厂商处理逻辑", "filter": "", "note": ""},
            {"seq": 3, "kind": "sink", "fn": sink_hint, "file": "",
             "line": 0, "transform": "危险调用", "filter": "", "note": primary},
        ],
        "evidence": [{
            "kind": "nvd", "ref": cve["id"],
            "quote": (cve.get("description") or "")[:400],
            "hash": _sha(cve["id"] + cve.get("description", "")),
        }],
        "status": "candidate", "confidence": "low",
        "cveOverlap": [cve["id"]],
        "bypassOf": cve["id"] if cve.get("kev") else None,
        "dedupKey": f"cve:{cve['id']}:{primary}",
        "createdBy": "recon-vuln",
        "notes": "仅凭公开情报构造的假设链；没有固件/源码证据前，评审应触发 no_code 封顶。",
    }


# ---------------------------------------------------------------- 二进制选型普查（G1）

ELF_MAGIC = b"\x7fELF"
CENSUS_TEXT_EXTS = {".conf", ".cfg", ".ini", ".sh", ".php", ".js", ".py", ".lua", ".c",
                    ".h", ".cgi", ".inc", ".jsp", ".html", ".htm", ".xml"}
CENSUS_MAX_FILES = 40000
CENSUS_MAX_TEXT = 256 * 1024
CENSUS_MAX_BINARIES = 120
CENSUS_MAX_REFS = 3
CENSUS_MAX_HINTS = 20
CENSUS_MAX_EXEC = 40
EXEC_CALL_RE = re.compile(
    r"""(?:exec|system|popen|shell_exec|passthru|proc_open|pcntl_exec|execl|execlp|execv|execvp|execve)\s*\(\s*["']([^"']{1,120})["']""",
    re.I)
LISTEN_HINT_RE = re.compile(r"\b(listen[-\w]*|port|bind\s+address|server\.address|server\.port)\b", re.I)

# 已知开源组件（按 basename 小写）：G1 不做静态分析，进 skipped（靠版本/CVE 比对，不靠静态扫）
CENSUS_OSS_NAMES = {
    "busybox", "lighttpd", "php", "php-cgi", "thttpd", "dropbear", "dropbearkey",
    "dnsmasq", "hostapd", "wpa_supplicant", "snmpd", "nmbd", "smbd", "wifidog",
    "ntpclient", "ntpd", "iptables", "iptables-restore", "iptables-save", "iptables-xml",
    "ip6tables", "iwconfig", "iwlist", "iwpriv", "iwevent", "ifrename", "iw",
    "brctl", "mii-tool", "vconfig", "flashcp", "flash_erase", "ethtool",
    "udhcpd", "udhcpc", "telnetd", "ftpd", "vsftpd", "miniupnpd", "upnpd", "pppd",
    "openssl", "curl", "wget", "mtd_debug",
}
# 许可证串（对开源组件是常见措辞）；命中即判 oss
CENSUS_OSS_PHRASES = (
    b"GNU General Public", b"Free Software Foundation", b"GPL", b"GNU Lesser",
    b"under the terms of", b"Redistribution", b"redistribution", b"BSD license",
)
# 厂商标记：命中即判 vendor（在许可证串之后判，避免 Atheros 补丁版开源被误归）
CENSUS_VENDOR_MARKERS = (
    b"Netgear", b"NETGEAR", b"Qualcomm", b"Atheros", b"Broadcom",
    b"D-Link", b"TP-LINK", b"Tenda", b"Huawei", b"ZTE", b"/opt/Build", b"arada", b"ARADA",
)


def _elf_owner(path: str, base: str) -> tuple[str, str]:
    """判这个 ELF 是厂商自研、开源组件还是判不出来。返回 (owner, why)。

    owner ∈ vendor | oss | unknown；why 是一句短证据（写进 census，供选型引用）。
    只看 basename 名单、许可证串、厂商标记三类确定性信号，不做语义猜测。
    """
    lname = (base or "").lower()
    if lname in CENSUS_OSS_NAMES:
        return "oss", f"已知开源组件：{base}"
    try:
        with open(path, "rb") as handle:
            data = handle.read(2 * 1024 * 1024)
    except OSError:
        return "unknown", ""
    for phrase in CENSUS_OSS_PHRASES:
        if phrase in data:
            return "oss", f"许可证串：{phrase.decode('latin1')}"
    for marker in CENSUS_VENDOR_MARKERS:
        if marker in data:
            return "vendor", f"厂商标记：{marker.decode('latin1')}"
    return "unknown", ""


# HTTP 面（默认扫描范围：httpd + CGI）：web 服务器本体 + CGI 处理器/程序
CENSUS_HTTP_NAMES = {
    "lighttpd", "httpd", "thttpd", "mini_httpd", "boa", "goahead", "uhttpd",
    "nginx", "php", "php-cgi", "php5", "php7", "php8", "cgid", "cgi",
}
CENSUS_HTTP_NAME_RX = re.compile(
    r"(?:lighttpd|https?d|thttpd|mini[_-]?httpd|goahead|uhttpd|nginx|php(?:-?cgi)?\d*(?:\.\d+)*)$",
    re.I)
CENSUS_HTTP_CONF_RE = re.compile(
    r"(?:lighttpd|https?d|nginx|uhttpd|goahead|boa|mini_httpd)[\w.-]*\.conf$", re.I)
CENSUS_WEBROOT_RE = re.compile(r"(?:^|/)(?:www|htdocs|htroot|cgi-bin|web)/", re.I)
CENSUS_CGI_TEXT_RE = re.compile(r"\bcgi\b|\.php\b|php-cgi", re.I)


def http_surface(item: dict) -> tuple[bool, str]:
    """这个 ELF 是否属于 HTTP 面（默认扫描范围：httpd 与 CGI）。返回 (是否, 依据)。

    只看确定性信号：
    1. basename 是已知 web 服务器 / CGI 处理器（lighttpd、httpd、php、php-cgi、*.cgi…）；
    2. 位于 web 根目录（www / htdocs / cgi-bin / web）下；
    3. 被 HTTP 服务器配置文件引用（lighttpd.conf/httpd.conf/…，如 `.php => /usr/local/bin/php`）；
    4. 被启动/调用脚本以 CGI/PHP 语义引用（该引用行含 cgi / .php / php-cgi）。
    """
    path = str((item or {}).get("path") or "").replace("\\", "/")
    base = os.path.basename(path).lower()
    if not base:
        return False, ""
    if base in CENSUS_HTTP_NAMES or base.endswith(".cgi") or CENSUS_HTTP_NAME_RX.search(base):
        return True, f"文件名命中 HTTP 面：{base}"
    if CENSUS_WEBROOT_RE.search(path):
        return True, f"位于 web 根目录：{path}"
    for ref in (item.get("refs") or []):
        if not isinstance(ref, dict):
            continue
        rtype = str(ref.get("type") or "")
        rfile = str(ref.get("file") or "").replace("\\", "/")
        text = str(ref.get("text") or "")
        loc = f"{rfile}:{ref.get('line', '')}"
        if rtype == "config" and (CENSUS_HTTP_CONF_RE.search(rfile)
                                  or "lighttpd" in rfile.lower() or "httpd" in rfile.lower()):
            return True, f"被 HTTP 服务器配置引用（{loc}）"
        if rtype in ("init", "inetd", "script", "exec") and CENSUS_CGI_TEXT_RE.search(text):
            return True, f"启动/调用脚本含 CGI/PHP 引用（{loc}）"
    return False, ""


def binary_slug(path: str) -> str:
    """把二进制相对路径净化为命名空间 slug（用 facts 目录与 dedup_key 前缀）。"""
    rel = str(path or "").strip().replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p and p not in (".", "..")]
    if len(parts) > 3:
        parts = parts[-3:]
    slug = re.sub(r"[^A-Za-z0-9]+", "_", "_".join(parts)).strip("_").lower()
    return slug[-60:] or "bin"


def _elf_head(path: str) -> dict | None:
    try:
        with open(path, "rb") as handle:
            head = handle.read(24)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != ELF_MAGIC:
        return None
    bits = 32 if head[4] == 1 else (64 if head[4] == 2 else 0)
    endian = "little" if head[5] == 1 else ("big" if head[5] == 2 else "little")
    e_type = int.from_bytes(head[16:18], endian)
    kind = {2: "exec", 3: "shared", 1: "rel", 4: "core"}.get(e_type, "other")
    return {"bits": bits, "endian": endian, "type": kind}


def binary_census(root: str) -> dict:
    """G1 的确定性二进制普查：扫出全部 ELF 与「谁拉起/谁调用/听哪」的 file:line 证据。

    不反编译、不判断有没有漏洞，只产出一份带出处的候选清单，交给选型角色/模型。
    """
    root = (root or "").strip()
    detail: dict = {"files": 0, "elf": 0, "texts": 0, "listed": 0, "truncated": 0, "modules": 0}
    out: dict = {"root": root, "counts": detail, "binaries": [],
                 "serviceHints": [], "execRefs": [], "notes": []}
    if not root or not os.path.isdir(root):
        out["notes"].append("制品目录不存在或未指定，无法做二进制普查。")
        return out
    elf_map: dict[str, dict] = {}
    texts: list[tuple[str, str]] = []
    stop = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in filenames:
            if detail["files"] >= CENSUS_MAX_FILES:
                out["counts"]["truncated"] += 1
                stop = True
                break
            path = os.path.join(dirpath, filename)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            detail["files"] += 1
            rel = os.path.relpath(path, root).replace("\\", "/")
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            head = _elf_head(path)
            if head and (filename.endswith(".ko") or "/lib/modules/" in rel.replace("\\", "/")):
                detail["modules"] = detail.get("modules", 0) + 1
                continue
            if head:
                owner, owner_why = _elf_owner(path, filename)
                info = {"owner": owner}
                if owner_why:
                    info["ownerWhy"] = owner_why
                elf_map[rel] = {"path": rel, "size": size, **head, **info, "refs": []}
                detail["elf"] += 1
                continue
            ext = os.path.splitext(filename)[1].lower()
            if ext in CENSUS_TEXT_EXTS and size <= CENSUS_MAX_TEXT:
                text = _read_text(path, CENSUS_MAX_TEXT)
                if text:
                    texts.append((rel, text))
                    detail["texts"] += 1
        if stop:
            break
    if not elf_map:
        out["notes"].append("没有找到 ELF 二进制（可能未解包或制品目录不是 rootfs）。")
        return out

    by_base: dict[str, list[str]] = {}
    for rel in elf_map:
        by_base.setdefault(os.path.basename(rel), []).append(rel)
    base_rx = {base: re.compile(r"(?<![A-Za-z0-9_.])" + re.escape(base) + r"(?![A-Za-z0-9_.])")
               for base in by_base if len(base) >= 3}

    def add_ref(rel_bin: str, ref: dict) -> None:
        refs = elf_map[rel_bin]["refs"]
        if len(refs) < CENSUS_MAX_REFS:
            refs.append(ref)

    exec_refs: list[dict] = []
    hints: list[dict] = []
    seen_exec: set[tuple] = set()
    for rel, text in texts:
        low_rel = rel.lower()
        base_low = os.path.basename(low_rel)
        is_init = ("/init.d/" in low_rel or low_rel.startswith("etc/init.d/")
                   or base_low in ("inittab", "rcs", "rc.local", "rc.sysinit"))
        is_inetd = base_low == "inetd.conf"
        ext = os.path.splitext(base_low)[1]
        is_conf = ext in (".conf", ".cfg", ".ini") or is_init or is_inetd
        is_script = ext == ".sh" and not is_conf
        is_code = ext in (".php", ".js", ".py", ".lua", ".c", ".h", ".cgi", ".inc", ".sh")
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "/*")):
                continue
            if is_code:
                for match in EXEC_CALL_RE.finditer(stripped):
                    cmd = match.group(1).strip()
                    token = (cmd.split()[0] if cmd.split() else "").strip("\"'")
                    if not token:
                        continue
                    token_base = os.path.basename(token.replace("\\", "/"))
                    bins = by_base.get(token_base) or []
                    hit = bins[0] if bins else ""
                    key = (rel, idx, token)
                    if key not in seen_exec:
                        seen_exec.add(key)
                        if len(exec_refs) < CENSUS_MAX_EXEC:
                            exec_refs.append({"file": rel, "line": idx, "cmd": token,
                                              "bin": hit, "text": stripped[:100]})
                    if hit:
                        add_ref(hit, {"type": "exec", "file": rel, "line": idx,
                                      "text": stripped[:100]})
            if is_conf or is_script:
                if len(hints) < CENSUS_MAX_HINTS and LISTEN_HINT_RE.search(stripped):
                    hints.append({"file": rel, "line": idx, "text": stripped[:100]})
                any_base = False
                for base in base_rx:
                    if base in stripped:
                        any_base = True
                        break
                if not any_base:
                    continue
                for base, rx in base_rx.items():
                    if base not in stripped or not rx.search(stripped):
                        continue
                    kind = "inetd" if is_inetd else ("init" if is_init else ("script" if is_script else "config"))
                    for rel_bin in by_base.get(base, [])[:4]:
                        add_ref(rel_bin, {"type": kind, "file": rel, "line": idx,
                                          "text": stripped[:100]})

    items = list(elf_map.values())
    items.sort(key=lambda it: (-len(it.get("refs") or []), -int(it.get("size") or 0)))
    listed = items[:CENSUS_MAX_BINARIES]
    detail["listed"] = len(listed)
    detail["truncated"] = len(items) - len(listed)
    out["binaries"] = listed
    out["serviceHints"] = hints
    out["execRefs"] = exec_refs
    out["notes"].append(
        "只列有出处的引用（init/inetd/config/exec）；refs 为空不代表没有攻击面，只说明本次没扫到引用证据。")
    return out
