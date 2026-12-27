"""自然语言建档：把一句话变成可确认的目标草稿。

离线优先：先规则抽取（品牌/型号/版本/路径），拿不准的字段留空并标记 missing，
由用户在确认框里补；不调用模型也能工作。

【阅读定位】入口 extract(text, settings)：把"给个 XX 固件 D:\\path"这种一句话先规则解析成
目标草稿（brand/model/version/artifactsDir/binaryPath，缺的标 missing），配了模型再让模型补；
表单确认后才是 targets 表里的正式目标。
"""
from __future__ import annotations

import os
import re
import time

from . import prompts
from .runtime import RuntimeErrorInfo, make_runtime

BRANDS: dict[str, list[str]] = {
    "ASUSTOR": ["asustor", "adm"],
    "QNAP": ["qnap", "qts", "quts"],
    "Synology": ["synology", "dsm", "diskstation", "rackstation"],
    "Western Digital": ["western digital", "wd", "my cloud", "mycloud"],
    "NETGEAR": ["netgear", "readynas", "readycloud"],
    "Buffalo": ["buffalo", "terastation", "webaccess"],
    "TrueNAS": ["truenas", "freenas", "ixsystems"],
    "OpenMediaVault": ["openmediavault", "omv"],
    "Unraid": ["unraid", "lime-technology"],
    "TerraMaster": ["terramaster", "tos"],
    "UGREEN": ["ugreen", "greencloud", "ugos"],
    "Dahua": ["dahua", "nvr"],
    "Hikvision": ["hikvision", "hiksemi"],
    "TP-Link": ["tp-link", "tplink"],
    "D-Link": ["d-link", "dlink"],
    "Tenda": ["tenda"],
    "Zyxel": ["zyxel"],
    "MikroTik": ["mikrotik", "routeros"],
    "Cisco": ["cisco"],
    "Huawei": ["huawei", "hilink"],
    "H3C": ["h3c", "new h3c"],
    "Ruijie": ["ruijie", "reyee"],
    "Xiaomi": ["xiaomi", "redmi"],
    "Netcore": ["netcore"],
    "Mercury": ["mercury"],
    "Seagate": ["seagate"],
    "Drobo": ["drobo"],
    "NetApp": ["netapp", "isilon", "powerscale"],
    "MinIO": ["minio", "minio-console"],
    "Dell": ["dell", "equallogic"],
    "Lenovo": ["lenovo", "thinksystem"],
}

BINARY_EXTS = {".bin", ".img", ".elf", ".exe", ".dll", ".so", ".i64", ".idb",
               ".hex", ".fw", ".trx", ".chk", ".rom", ".o", ".ko", ".sys"}
ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".bz2"}

QUOTED_PATH = re.compile(r'"([A-Za-z]:\\[^"]+)"|\'([A-Za-z]:\\[^\']+)\'')
UNQUOTED_PATH = re.compile(r'(?<![\w])([A-Za-z]:\\[^\s，。；;、,)"\']+)')

VERSION_CORE = r"[0-9]+(?:[.\-][0-9A-Za-z]+){1,4}"

VERSION_PATTERNS = [
    re.compile(r"(?:版本|version|ver\.?)\s*[:：]?\s*(" + VERSION_CORE + r")", re.I),
    re.compile(r"(?:ADM|DSM|QTS|QuTS(?:\s*hero)?|TOS|TrueNAS|OMV|UGOS|FnOS|RouterOS)"
               r"\s*[:：]?\s*(" + VERSION_CORE + r")", re.I),
    re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})\b"),
]

MODEL_PATTERNS = [
    re.compile(r"型号\s*[:：]?\s*([^\s，。；,;]+)"),
    re.compile(r"\bmodel\s*[:：]?\s*([A-Za-z0-9][\w+.-]{2,24})", re.I),
    re.compile(r"\b([A-Z]{1,5}[- ]?[0-9]{1,5}[A-Z0-9xX+_-]{0,12})\b"),
]

BRAND_EXPLICIT = re.compile(r"(?:品牌|brand)\s*[:：]?\s*([A-Za-z][\w .-]{1,24})", re.I)


def _dedupe(items: list[str]) -> list[str]:
    seen = set()
    result = []
    for item in items:
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _find_paths(text: str) -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []
    for match in QUOTED_PATH.finditer(text):
        value = match.group(1) or match.group(2)
        found.append((value, match.start(), match.end()))
    for match in UNQUOTED_PATH.finditer(text):
        value = match.group(1)
        if any(start <= match.start() < end for _v, start, end in found):
            continue
        found.append((value, match.start(), match.end()))
    return _dedupe_paths(found)


def _dedupe_paths(items: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
    seen = set()
    result = []
    for item in items:
        key = item[0].lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _strip_paths(text: str, paths: list[tuple[str, int, int]]) -> str:
    chars = list(text)
    for _value, start, end in paths:
        for index in range(start, min(end, len(chars))):
            chars[index] = " "
    return "".join(chars)


def find_brand(text: str) -> str:
    lowered = text.lower()
    explicit = BRAND_EXPLICIT.search(text)
    if explicit:
        return explicit.group(1).strip().title()
    best = ""
    best_len = 0
    for canonical, aliases in BRANDS.items():
        for alias in aliases:
            if len(alias) > len(lowered):
                continue
            if re.search(rf"(?<![\w]){re.escape(alias)}(?![\w])", lowered):
                if len(alias) > best_len:
                    best, best_len = canonical, len(alias)
    return best


def find_version(text: str) -> str:
    for pattern in VERSION_PATTERNS:
        match = pattern.search(text)
        if match:
            value = match.group(1).strip(" .-")
            if value and any(ch.isdigit() for ch in value):
                return value
    return ""


def find_model(text: str, brand: str, version: str) -> str:
    if brand:
        for match in re.finditer(re.escape(brand), text, re.I):
            tail = text[match.end():match.end() + 40]
            candidate = re.match(r"[\s:：-]*([A-Za-z0-9][\w+.-]{2,24})", tail)
            if candidate:
                value = candidate.group(1)
                if value.lower() not in brand.lower() and not value.startswith("."):
                    if not re.fullmatch(r"\d+(?:\.\d+)+", value):
                        return value
    for pattern in MODEL_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1).strip(" ,;，。")
            upper = value.upper()
            if upper.startswith("CVE-") or upper in {"ADM", "DSM", "QTS"}:
                continue
            if re.fullmatch(r"\d+(?:\.\d+)+", value):
                continue
            if version and value == version:
                continue
            if len(value) < 2:
                continue
            return value
    return ""


def _path_kind(path: str, context: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if os.path.isdir(path):
        return "artifacts"
    lowered = context.lower()
    if any(word in lowered for word in ("源码", "代码", "仓库", "source", "src", "repo")):
        return "artifacts"
    if any(word in lowered for word in ("固件", "镜像", "二进制", "执行文件", "binary",
                                        "firmware", "image")):
        return "binary"
    if ext in BINARY_EXTS:
        return "binary"
    if ext in ARCHIVE_EXTS:
        return "archive"
    return "artifacts"


GENERIC_WORDS = {"nas", "firmware", "source", "target", "model", "version",
                 "固件", "源码", "目标", "型号", "版本", "设备", "产品"}


def fallback_brand(text: str, model: str) -> str:
    explicit = re.search(r"(?:分析|评估|看看|目标|品牌)\s*[:：]?\s*([A-Za-z][\w.-]{1,24})",
                         text, re.I)
    if explicit and explicit.group(1).lower() not in GENERIC_WORDS:
        return explicit.group(1)
    if model:
        near = re.search(r"([A-Za-z][A-Za-z0-9_.-]{1,24})\s+" + re.escape(model), text)
        if near and near.group(1).lower() not in GENERIC_WORDS:
            return near.group(1)
    return ""


def _extract_rules(text: str) -> dict:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("请描述分析目标")
    paths = _find_paths(raw)
    scrubbed = _strip_paths(raw, paths)
    brand = find_brand(scrubbed)
    version = find_version(scrubbed)
    model = find_model(scrubbed, brand, version)
    if model and model.lower() in brand.lower():
        model = ""
    if not brand:
        brand = fallback_brand(scrubbed, model)

    artifacts = ""
    binary = ""
    warnings: list[str] = []
    extras: list[str] = []
    for value, start, _end in paths:
        context = raw[max(0, start - 24):start]
        kind = _path_kind(value, context)
        exists = os.path.exists(value)
        if not exists:
            warnings.append(f"路径不存在：{value}")
        if kind == "archive":
            warnings.append(f"这是压缩包，先解包：{value}")
            parent = os.path.dirname(value)
            if parent and not artifacts:
                artifacts = parent
            continue
        if kind == "binary":
            if not binary:
                binary = value
                parent = os.path.dirname(value)
                if parent and not artifacts and not os.path.isdir(value):
                    artifacts = parent
            else:
                extras.append(value)
            continue
        if not artifacts and os.path.isdir(value):
            artifacts = value
        elif not artifacts:
            artifacts = value
        else:
            extras.append(value)

    missing = []
    if not brand:
        missing.append("brand")
    if not model:
        missing.append("model")
    if not version:
        missing.append("version")
    if not artifacts and not binary:
        warnings.append("没有识别到制品/二进制路径：侦察只能依据公开情报与查询式")
    if extras:
        warnings.append("忽略多余路径：" + "；".join(extras[:3]))

    confidence = 0.0
    confidence += 0.35 if brand else 0
    confidence += 0.2 if model else 0
    confidence += 0.15 if version else 0
    confidence += 0.2 if artifacts else 0
    confidence += 0.1 if binary else 0

    notes = "自然语言建档：" + raw[:600]
    return {
        "draft": {
            "brand": brand,
            "model": model,
            "version": version,
            "notes": notes,
            "artifactsDir": artifacts,
            "binaryPath": binary,
        },
        "missing": missing,
        "warnings": warnings,
        "confidence": round(min(1.0, confidence), 2),
        "source": "heuristic",
        "raw": raw,
    }


INTAKE_SYSTEM_FALLBACK = (
    "你是漏洞分析平台的目标建档解析器。只输出 JSON：brand/model/version/"
    "artifactsDir/binaryPath/notes/confidence/rationale。不要编造原文没有的信息，"
    "路径必须是原文出现的 Windows 绝对路径。"
)


def _llm_extract(raw: str, settings, timeout: int = 45) -> dict:
    runtime = make_runtime(settings)
    if runtime.kind == "mock" or not runtime.ready():
        return {"configured": False, "label": runtime.label}
    system = prompts.load("05-intake.md") or INTAKE_SYSTEM_FALLBACK
    user = (f"目标描述：{raw}\n\n"
            "只输出一个 JSON 对象，字段见系统提示；没有的字段给空字符串。")
    started = time.time()
    try:
        from . import promptlog as _promptlog
        try:
            _model = str((settings.data or {}).get("runtime", {}).get("model", "") or "")
        except Exception:  # noqa: BLE001
            _model = ""
        _promptlog.record(source="intake", kind="target.intake", role="intake",
                          system=system, user=user, model=_model)
    except Exception:  # noqa: BLE001 - 记录失败不影响抽取
        pass
    try:
        data = runtime.complete(system, user, timeout=timeout)
    except RuntimeErrorInfo as error:
        return {"configured": True, "error": str(error), "label": runtime.label,
                "kind": runtime.kind}
    # 记一次真实用量（这个调用发生在建单之前，没有 engagement_id，只计入全局/今日）
    try:
        from . import usage as _usage
        lu = runtime.last_usage() if hasattr(runtime, "last_usage") else {}
        _usage.record(kind="target.intake", role="intake", source="intake",
                      model=str((settings.data or {}).get("runtime", {}).get("model", "") or ""),
                      tokens_in=int((lu or {}).get("tokensIn") or 0),
                      tokens_out=int((lu or {}).get("tokensOut") or 0),
                      elapsed_ms=int((time.time() - started) * 1000),
                      estimated=bool((lu or {}).get("estimated")))
    except Exception:  # noqa: BLE001 - 统计失败不影响抽取
        pass
    if not isinstance(data, dict):
        return {"configured": True, "error": "模型返回无法解析为 JSON",
                "label": runtime.label, "kind": runtime.kind}
    model_name = ""
    try:
        model_name = str(settings.data.get("runtime", {}).get("model", "") or "")
    except AttributeError:
        model_name = ""
    label = f"{runtime.label} / {model_name}" if model_name else runtime.label
    return {"configured": True, "data": data, "label": label,
            "kind": runtime.kind, "latencyMs": int((time.time() - started) * 1000)}


def _accept_path(candidate: str, raw: str, allowed: set[str]) -> str:
    value = str(candidate or "").strip()
    if not value:
        return ""
    normalized = os.path.normcase(os.path.normpath(value))
    if value in raw:
        return value
    if any(normalized == os.path.normcase(os.path.normpath(item)) for item in allowed):
        return value
    return ""


def extract(text: str, settings=None, use_llm: bool = True) -> dict:
    """规则解析 + 可选的一次 LLM 解析。

    - 未配置模型：规则解析，source=heuristic；
    - 配置了模型：调用一次，成功时 source=llm:<kind>，失败回退规则；
    - LLM 只能补字段，不能发明原文没有的路径。
    """
    raw = (text or "").strip()
    base = _extract_rules(raw)
    if not settings or not use_llm:
        return base
    llm = _llm_extract(raw, settings)
    if not llm.get("configured"):
        base["source"] = "heuristic"
        base["model"] = llm.get("label", "")
        base["warnings"].append("未配置模型：已用规则解析；设置页可启用 OpenAI/DSH 后重试")
        return base
    if llm.get("error") or not llm.get("data"):
        base["source"] = "heuristic-fallback"
        base["model"] = llm.get("label", "")
        base["warnings"].append(f"模型解析失败，已回退规则：{llm.get('error', '')}")
        return base

    data = llm["data"]
    draft = dict(base["draft"])
    for field in ("brand", "model", "version"):
        value = str(data.get(field, "") or "").strip()
        if value:
            draft[field] = value
    allowed = {item[0] for item in _find_paths(raw)}
    for field in ("artifactsDir", "binaryPath"):
        value = _accept_path(data.get(field, ""), raw, allowed)
        if value:
            draft[field] = value
    draft["notes"] = "自然语言建档（模型解析）：" + raw[:600]

    missing = []
    if not draft.get("brand"):
        missing.append("brand")
    if not draft.get("model"):
        missing.append("model")
    if not draft.get("version"):
        missing.append("version")
    confidence = data.get("confidence")
    try:
        confidence = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        confidence = base["confidence"]
    warnings = list(base["warnings"])
    rationale = str(data.get("rationale", "") or "").strip()
    if rationale:
        warnings.append("模型解析：" + rationale[:240])
    return {
        "draft": draft,
        "missing": missing,
        "warnings": warnings,
        "confidence": round(confidence, 2),
        "source": f"llm:{llm.get('kind', 'model')}",
        "model": llm.get("label", ""),
        "latencyMs": llm.get("latencyMs", 0),
        "rationale": rationale,
        "raw": raw,
    }
