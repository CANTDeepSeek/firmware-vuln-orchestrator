"""默认制品根目录解析。

约定：``D:\\VulnResearch\\`` 是默认研究根目录；目标描述里没给路径时，
优先找 ``<root>\\<品牌>\\<型号>``、``<root>\\<品牌>``、``<root>\\<型号>``，最后退回根目录。
目录不存在就返回空，让上层显示“未找到默认目录”，而不是假装有数据。

【阅读定位】辅助模块：目标没写路径时猜默认目录用的，初学可跳过。
"""
from __future__ import annotations

import os
import re

DEFAULT_ROOT = r"D:\VulnResearch"
BINARY_EXTS = {".bin", ".img", ".elf", ".exe", ".dll", ".so", ".i64", ".idb",
               ".hex", ".fw", ".trx", ".chk", ".rom", ".o", ".ko", ".sys"}


def configured_root(settings) -> str:
    try:
        value = str(settings.data.get("paths", {}).get("defaultRoot", "") or "").strip()
    except AttributeError:
        value = ""
    return value or DEFAULT_ROOT


def _safe_name(value: str) -> str:
    value = (value or "").strip()
    return re.sub(r'[<>:"/\\|?*]+', "_", value)[:80]


def resolve_root(settings, brand: str = "", model: str = "", require_exists: bool = True) -> str:
    root = configured_root(settings)
    if not root:
        return ""
    if require_exists and not os.path.isdir(root):
        return ""
    candidates = []
    brand = _safe_name(brand)
    model = _safe_name(model)
    if brand and model:
        candidates += [os.path.join(root, brand, model),
                       os.path.join(root, f"{brand}-{model}"),
                       os.path.join(root, f"{brand}_{model}")]
    if brand:
        candidates.append(os.path.join(root, brand))
    if model:
        candidates.append(os.path.join(root, model))
    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return root if os.path.isdir(root) else ""


def discover_binaries(root: str, limit: int = 6, max_depth: int = 3) -> list[dict]:
    """列出默认根目录下可送进 IDA 的候选文件（只建议，不自动选）。"""
    if not root or not os.path.isdir(root):
        return []
    found: list[dict] = []
    base_depth = root.rstrip("\\/").count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip("\\/").count(os.sep) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [name for name in dirnames
                       if not name.startswith(".") and name.lower() not in
                       {"node_modules", "__pycache__", "system volume information"}]
        for filename in filenames:
            ext = os.path.splitext(filename)[1].lower()
            if ext not in BINARY_EXTS:
                continue
            path = os.path.join(dirpath, filename)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size < 16 * 1024:
                continue
            found.append({"path": path, "size": size})
            if len(found) >= limit:
                return found
    return found
