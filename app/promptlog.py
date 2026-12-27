"""提示词发送记录（环形日志，只保留最近 N 条，超出自动删掉最旧的）。

【为什么要有它】
  项目里模型只在少数几处被真正调用（分析工单 / 指挥官对话 / 录入抽取）。
  每次调用前拼出来的 system + user 提示词原文在这里落一份，便于在控制台
  「提示词」页签回看"模型当时到底收到了什么"——排查答非所问、契约不符时最直接。

【存哪儿、怎么截断】
  - 文件：runs/prompts.jsonl（每行一条 JSON；与业务库 data/oracle.db 分开，删了不影响流程）
  - 上限：settings.limits.promptLogMax（默认 100 条）。每追加一条后若条数超过上限，
    直接重写文件保留最近 N 条，最旧的被删掉。
  - 进程重启后从文件读回，记录不丢。
  - 多 worker 线程并发写：模块级锁串行化；每条记录含 system/user 全文 + 元信息。
  - 任何写盘失败都吞掉（记录日志用途，绝不能把主流程搞挂）。
"""
from __future__ import annotations

import json
import os
import threading

from .domain import now_iso

PRODUCT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.path.join(PRODUCT_ROOT, "runs", "prompts.jsonl")
DEFAULT_LIMIT = 100

_LOCK = threading.RLock()
_PATH = DEFAULT_PATH
_LIMIT = DEFAULT_LIMIT
_CACHE: list[dict] | None = None   # 懒加载自文件；None 表示还没读
_NEXT_ID = 1


def configure(path: str | None = None, limit: int | None = None) -> None:
    """设置落盘路径 / 条数上限（Engine 启动时调用；测试可指向临时目录）。"""
    global _PATH, _LIMIT, _CACHE, _NEXT_ID
    with _LOCK:
        if path:
            _PATH = path
            _CACHE = None
            _NEXT_ID = 1
        if limit is not None:
            try:
                new_limit = max(1, int(limit))
            except (TypeError, ValueError):
                new_limit = DEFAULT_LIMIT
            if new_limit != _LIMIT:
                _LIMIT = new_limit
                if _CACHE is not None and len(_CACHE) > _LIMIT:
                    _CACHE = _CACHE[-_LIMIT:]
                    _rewrite_locked()


def _load_locked() -> list[dict]:
    global _CACHE, _NEXT_ID
    if _CACHE is not None:
        return _CACHE
    items: list[dict] = []
    try:
        if os.path.isfile(_PATH):
            with open(_PATH, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:  # noqa: BLE001 - 坏行跳过
                        continue
                    if isinstance(obj, dict):
                        items.append(obj)
    except OSError:
        items = []
    items = items[-_LIMIT:]
    _CACHE = items
    _NEXT_ID = (max((int(x.get("id") or 0) for x in items), default=0)) + 1
    return _CACHE


def _rewrite_locked() -> None:
    """整文件重写（原子替换），只在超出上限截断时调用。"""
    try:
        os.makedirs(os.path.dirname(_PATH), exist_ok=True)
        tmp = _PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for item in (_CACHE or []):
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
        os.replace(tmp, _PATH)
    except OSError:
        pass


def _append_locked(item: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_PATH), exist_ok=True)
        with open(_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    except OSError:
        pass


def record(*, source: str, kind: str, role: str, system: str, user: str,
           model: str = "", eid: str = "", taskId: str = "", attempt: int = 1,
           note: str = "") -> dict | None:
    """记一条"发出去的提示词"。source: task / chat / intake。绝不抛异常。"""
    global _NEXT_ID
    try:
        system = str(system or "")
        user = str(user or "")
        with _LOCK:
            items = _load_locked()
            item = {
                "id": _NEXT_ID,
                "ts": now_iso(),
                "source": str(source or ""),
                "kind": str(kind or ""),
                "role": str(role or ""),
                "model": str(model or ""),
                "eid": str(eid or ""),
                "taskId": str(taskId or ""),
                "attempt": int(attempt or 1),
                "systemChars": len(system),
                "userChars": len(user),
                "system": system,
                "user": user,
            }
            if note:
                item["note"] = str(note)[:200]
            _NEXT_ID += 1
            items.append(item)
            _append_locked(item)
            if len(items) > _LIMIT:
                del items[: len(items) - _LIMIT]
                _rewrite_locked()
            return item
    except Exception:  # noqa: BLE001 - 日志绝不能影响主流程
        return None


def _summary(item: dict) -> dict:
    return {k: v for k, v in item.items() if k not in ("system", "user")}


def summaries() -> dict:
    """列表（不含全文）：最新的在前。"""
    with _LOCK:
        items = _load_locked()
        return {
            "limit": _LIMIT,
            "total": len(items),
            "items": [_summary(x) for x in reversed(items)],
        }


def get(pid: int) -> dict | None:
    """按 id 取一条全文。"""
    with _LOCK:
        for item in _load_locked():
            if int(item.get("id") or 0) == int(pid):
                return dict(item)
    return None


def clear() -> None:
    """清空全部记录。"""
    global _CACHE, _NEXT_ID
    with _LOCK:
        _CACHE = []
        _NEXT_ID = 1
        _rewrite_locked()
