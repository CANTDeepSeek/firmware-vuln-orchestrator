"""模型 token 用量流水与汇总（成本控制）。

【阅读定位】
- 写入：只有一处——llm.py 里的 `_UsageHandler`（LangChain 回调 on_llm_end）+ intake._llm_extract。
  每次真正打到模型接口的请求成功返回后，调 `usage.record(...)` 记一行到 SQLite 的 usage_log。
  mock / 离线规则模式不发请求、tokens 为 0 → 不记，不污染统计。
- 读取：`usage.summary(eid=...)` 给 API `/api/usage`，`usage.engagement_totals(eid)` 给 view.metrics。
- 表在哪：app/db.py 的 usage_log（engagement_id, task_id, kind, role, model, source,
  tokens_in, tokens_out, elapsed_ms, created_at）。
- 口径：tokens = tokens_in + tokens_out；tokens_in 是提示词（system+user）被计费的部分，
  每次重试都算一次真实消耗，所以重试多时 tokens_in 会明显偏高——这正是要监控的。
"""
from __future__ import annotations

import threading
import time
from datetime import datetime

from .domain import now_iso

_lock = threading.RLock()
_db = None
_pending: list[dict] = []


def configure(db) -> None:
    """Engine 启动时把 Database 交给本模块；之前缓存的记录立刻补写。"""
    global _db
    with _lock:
        _db = db
        if _pending and db is not None:
            rows = list(_pending)
            _pending.clear()
            for row in rows:
                try:
                    db.insert("usage_log", row)
                except Exception:  # noqa: BLE001
                    pass


def reset() -> None:
    """测试用：清掉绑定的库与缓存。"""
    global _db
    with _lock:
        _db = None
        _pending.clear()


def record(*, eid: str = "", task_id: str = "", kind: str = "", role: str = "",
           model: str = "", source: str = "task", tokens_in: int = 0, tokens_out: int = 0,
           elapsed_ms: int = 0, estimated: bool = False, agent_id: str = "") -> bool:
    """记一条真实模型调用用量。返回是否真的写入了（0/0 的调用不记）。"""
    tin = max(0, int(tokens_in or 0))
    tout = max(0, int(tokens_out or 0))
    if tin == 0 and tout == 0:
        return False
    row = {
        "engagement_id": str(eid or ""), "agent_id": str(agent_id or ""),
        "task_id": str(task_id or ""), "kind": str(kind or ""), "role": str(role or ""),
        "model": str(model or ""), "source": str(source or ""),
        "estimated": 1 if estimated else 0,
        "tokens_in": tin, "tokens_out": tout,
        "elapsed_ms": max(0, int(elapsed_ms or 0)),
        "created_at": now_iso(),
    }
    with _lock:
        db = _db
        if db is None:
            _pending.append(row)
            return False
        try:
            db.insert("usage_log", row)
            return True
        except Exception:  # noqa: BLE001 - 统计失败绝不能影响主流程
            return False


# ------------------------------------------------------------------ 从 LangChain 结果里抠用量
def _from_usage_dict(usage: dict | None) -> tuple[int, int]:
    if not isinstance(usage, dict):
        return 0, 0
    tin = (usage.get("prompt_tokens") or usage.get("input_tokens")
           or usage.get("tokens_in") or 0)
    tout = (usage.get("completion_tokens") or usage.get("output_tokens")
            or usage.get("tokens_out") or 0)
    try:
        return int(tin or 0), int(tout or 0)
    except (TypeError, ValueError):
        return 0, 0


def tokens_from_result(response) -> tuple[int, int]:
    """从 LangChain LLMResult 取 (tokens_in, tokens_out)。

    兼容两种来源：
      1. OpenAI 兼容接口：llm_output.token_usage / usage_metadata；
      2. 自建 ChatModel（DshChatModel）：AIMessage.usage_metadata。
    """
    tin = tout = 0
    llm_output = getattr(response, "llm_output", None) or {}
    for key in ("token_usage", "usage", "usage_metadata"):
        a, b = _from_usage_dict(llm_output.get(key) if isinstance(llm_output, dict) else None)
        if a or b:
            tin, tout = a, b
            break
    if tin or tout:
        return tin, tout
    for gens in (getattr(response, "generations", None) or []):
        for gen in gens or []:
            msg = getattr(gen, "message", None)
            if msg is None:
                continue
            a, b = _from_usage_dict(getattr(msg, "usage_metadata", None))
            if not (a or b):
                meta = getattr(msg, "response_metadata", None) or {}
                a, b = _from_usage_dict(meta.get("token_usage") or meta.get("usage"))
            tin += a
            tout += b
    return tin, tout


def make_handler(meta: dict | None = None):
    """造一个 LangChain 回调：每次 on_llm_end（= 一次真实的模型响应）记一条用量。

    meta: {eid, taskId, kind, role, model, source}
    """
    try:
        from langchain_core.callbacks import BaseCallbackHandler
    except Exception:  # noqa: BLE001
        return None
    info = dict(meta or {})
    started = [time.monotonic()]

    class _UsageHandler(BaseCallbackHandler):
        def on_llm_start(self, serialized, prompts, **kwargs):  # noqa: D401
            started[0] = time.monotonic()

        def on_llm_end(self, response, **kwargs):  # noqa: D401
            try:
                tin, tout = tokens_from_result(response)
                if not (tin or tout):
                    return
                meta_est = 0
                llm_output = getattr(response, "llm_output", None) or {}
                if isinstance(llm_output, dict) and llm_output.get("estimated"):
                    meta_est = 1
                if not meta_est:
                    for gens in (getattr(response, "generations", None) or []):
                        for gen in gens or []:
                            msg = getattr(gen, "message", None)
                            meta = getattr(msg, "response_metadata", None) or {}
                            if isinstance(meta, dict) and meta.get("estimated"):
                                meta_est = 1
                                break
                record(
                    eid=info.get("eid", ""), task_id=info.get("taskId", ""),
                    kind=info.get("kind", ""), role=info.get("role", ""),
                    model=info.get("model", ""), source=info.get("source", "task"),
                    tokens_in=tin, tokens_out=tout,
                    elapsed_ms=int((time.monotonic() - started[0]) * 1000),
                    estimated=bool(meta_est))
            except Exception:  # noqa: BLE001
                pass

    return _UsageHandler()


# ------------------------------------------------------------------ 汇总查询
def _bucket(row: dict | None) -> dict:
    row = row or {}
    tin = int(row.get("tin") or 0)
    tout = int(row.get("tout") or 0)
    return {"calls": int(row.get("calls") or 0), "tokensIn": tin,
            "tokensOut": tout, "tokens": tin + tout}


def _where(db, clause: str = "", args: tuple = ()) -> dict:
    sql = ("SELECT COUNT(*) AS calls, COALESCE(SUM(tokens_in),0) AS tin, "
           "COALESCE(SUM(tokens_out),0) AS tout FROM usage_log "
           + ("WHERE " + clause if clause else ""))
    return _bucket(db.one(sql, args))


def _local_midnight() -> str:
    return (datetime.now().astimezone()
            .replace(hour=0, minute=0, second=0, microsecond=0)
            .isoformat(timespec="seconds"))


def _hour_ago() -> str:
    return datetime.fromtimestamp(time.time() - 3600).astimezone().isoformat(timespec="seconds")


def summary(eid: str = "") -> dict:
    """给前端/接口用的一份 token 消耗汇总。db 未配置时返回全 0 骨架。"""
    with _lock:
        db = _db
    empty = {"calls": 0, "tokensIn": 0, "tokensOut": 0, "tokens": 0}
    out = {
        "total": dict(empty), "today": dict(empty), "lastHour": dict(empty),
        "engagement": dict(empty), "engagementId": str(eid or ""),
        "byModel": [], "byKind": [], "byEngagement": [], "recent": [],
        "updatedAt": now_iso(),
    }
    if db is None:
        return out
    try:
        out["total"] = _where(db)
        out["today"] = _where(db, "created_at >= ?", (_local_midnight(),))
        out["lastHour"] = _where(db, "created_at >= ?", (_hour_ago(),))
        if eid:
            out["engagement"] = _where(db, "engagement_id = ?", (eid,))
        out["byModel"] = [
            {"model": r.get("model") or "(未记录)", **_bucket(r)}
            for r in db.query(
                "SELECT model, COUNT(*) AS calls, COALESCE(SUM(tokens_in),0) AS tin, "
                "COALESCE(SUM(tokens_out),0) AS tout FROM usage_log "
                "GROUP BY model ORDER BY (SUM(tokens_in)+SUM(tokens_out)) DESC LIMIT 12")]
        out["byKind"] = [
            {"kind": r.get("kind") or "(未记录)", "role": r.get("role") or "", **_bucket(r)}
            for r in db.query(
                "SELECT kind, role, COUNT(*) AS calls, COALESCE(SUM(tokens_in),0) AS tin, "
                "COALESCE(SUM(tokens_out),0) AS tout FROM usage_log "
                "GROUP BY kind, role ORDER BY (SUM(tokens_in)+SUM(tokens_out)) DESC LIMIT 20")]
        out["byEngagement"] = [
            {"engagementId": r.get("engagement_id") or "", **_bucket(r)}
            for r in db.query(
                "SELECT engagement_id, COUNT(*) AS calls, COALESCE(SUM(tokens_in),0) AS tin, "
                "COALESCE(SUM(tokens_out),0) AS tout FROM usage_log "
                "GROUP BY engagement_id ORDER BY (SUM(tokens_in)+SUM(tokens_out)) DESC LIMIT 20")]
        out["recent"] = [
            {"id": r.get("id"), "at": r.get("created_at") or "",
             "engagementId": r.get("engagement_id") or "", "kind": r.get("kind") or "",
             "role": r.get("role") or "", "model": r.get("model") or "",
             "source": r.get("source") or "", "taskId": r.get("task_id") or "",
             "tokensIn": int(r.get("tokens_in") or 0),
             "tokensOut": int(r.get("tokens_out") or 0),
             "elapsedMs": int(r.get("elapsed_ms") or 0)}
            for r in db.query(
                "SELECT * FROM usage_log ORDER BY id DESC LIMIT 20")]
    except Exception:  # noqa: BLE001 - 表结构异常不该拖垮接口
        return out
    return out


def engagement_totals(eid: str) -> dict:
    """单条运行的累计（给 view.metrics 用）：calls / tokensIn / tokensOut / tokens。"""
    with _lock:
        db = _db
    if db is None or not eid:
        return {"calls": 0, "tokensIn": 0, "tokensOut": 0, "tokens": 0}
    try:
        return _where(db, "engagement_id = ?", (eid,))
    except Exception:  # noqa: BLE001
        return {"calls": 0, "tokensIn": 0, "tokensOut": 0, "tokens": 0}
