"""Token 用量统计：真实模型调用记一行 usage_log；汇总/单 run 累计口径正确。

【阅读定位】想确认"控制台顶栏的 token 数字从哪来"：
  usage.record() ← llm._invoke_once 的用量回调 on_llm_end → usage_log 表
  usage.summary() → GET /api/usage；usage.engagement_totals() → view.metrics.tokens
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Checker, cleanup, make_engine  # noqa: E402

from langchain_core.language_models.chat_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402

from app import llm, usage  # noqa: E402


class UsageFakeModel(BaseChatModel):
    reply: str = json.dumps({"summary": "ok", "chains": [], "findings": [], "confidence": "low"})
    calls: int = 0
    tin: int = 120
    tout: int = 30

    @property
    def _llm_type(self) -> str:
        return "oracle-test-usage"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        self.calls += 1
        msg = AIMessage(content=self.reply, usage_metadata={
            "input_tokens": self.tin, "output_tokens": self.tout,
            "total_tokens": self.tin + self.tout})
        return ChatResult(generations=[ChatGeneration(message=msg)])


def case_store_and_summary(chk: Checker) -> None:
    print("== 用量落库 + 汇总 ==")
    work = tempfile.mkdtemp(prefix="oracle-usage-")
    env = make_engine(work=work)
    try:
        db = env["db"]
        # Engine.__init__ 已经把 db 交给 usage；再显式确认一次
        usage.configure(db)
        ok1 = usage.record(eid="eng_a", kind="analysis.trace", role="analysis-01",
                           model="m1", source="task", tokens_in=1000, tokens_out=200,
                           elapsed_ms=800)
        ok2 = usage.record(eid="eng_a", kind="mark.plan", role="marker-planner",
                           model="m1", source="task", tokens_in=400, tokens_out=100)
        ok3 = usage.record(eid="eng_b", kind="chat", role="commander", model="m2",
                           source="chat", tokens_in=50, tokens_out=20)
        zero = usage.record(eid="eng_a", kind="analysis.trace", role="analysis-01",
                            tokens_in=0, tokens_out=0)
        chk.ok(ok1 and ok2 and ok3, "三条有效记录写入成功")
        chk.ok(zero is False, "tokens 全 0（mock/无用量）不落库")

        sum_a = usage.summary("eng_a")
        chk.ok(sum_a["engagement"]["tokens"] == 1700 and sum_a["engagement"]["calls"] == 2,
               f"单 run 累计 1700 tok / 2 次：{sum_a['engagement']}")
        chk.ok(sum_a["engagement"]["tokensIn"] == 1400 and sum_a["engagement"]["tokensOut"] == 300,
               "入/出拆分正确")
        chk.ok(sum_a["total"]["tokens"] == 1770 and sum_a["total"]["calls"] == 3,
               f"全局累计 1770 tok：{sum_a['total']}")
        chk.ok(sum_a["today"]["tokens"] == 1770, "今日口径包含刚写入的记录")
        chk.ok(len(sum_a["byModel"]) >= 2, f"按模型聚合 {len(sum_a['byModel'])} 行")
        chk.ok(len(sum_a["byKind"]) >= 3, f"按类型聚合 {len(sum_a['byKind'])} 行")
        chk.ok(sum_a["recent"] and sum_a["recent"][0]["tokensIn"] in (50, 400, 1000),
               "最近调用列表有数据")
        chk.ok(usage.engagement_totals("eng_b")["tokens"] == 70, "engagement_totals 单 run")
        chk.ok(usage.engagement_totals("不存在")["tokens"] == 0, "未知 run 返回 0")
    finally:
        usage.reset()
        cleanup(work)


def case_llm_callback(chk: Checker) -> None:
    print("== run_task 通过 LangChain 回调记用量 ==")
    work = tempfile.mkdtemp(prefix="oracle-usage-llm-")
    env = make_engine(work=work)
    original = llm.get_chat_model
    try:
        runtime = env["settings"].data.setdefault("runtime", {})
        runtime.update({"kind": "openai", "apiKey": "sk-test", "model": "fake-model",
                        "baseUrl": "http://127.0.0.1:9/v1"})
        runtime["retryPolicy"] = {"maxRetries": 0, "budgetMs": 500, "breakerThreshold": 99,
                                  "contentRetries": 0, "retryableCodes": ["UNKNOWN"],
                                  "backoff": {"initialDelayMs": 1, "maxDelayMs": 2}}
        fake = UsageFakeModel()
        llm.get_chat_model = lambda s, _f=fake: _f
        llm.reset_breaker()
        out = llm.run_task(env["settings"], "analysis.trace", "analysis-01",
                           {"kind": "analysis.trace", "chain": {"title": "t"}},
                           lambda: {"summary": "fallback"},
                           schema=llm.AnalysisOut, meta={"eid": "eng_x", "taskId": "task_1"})
        chk.ok(out.get("summary") == "ok", "run_task 正常返回")
        totals = usage.engagement_totals("eng_x")
        chk.ok(totals["tokens"] == 150 and totals["calls"] == 1,
               f"回调记下 150 tok（入 120 出 30）：{totals}")
        recent = usage.summary("eng_x")["recent"]
        chk.ok(recent and recent[0]["kind"] == "analysis.trace"
               and recent[0]["role"] == "analysis-01" and recent[0]["model"] == "fake-model",
               f"记录带 kind/role/model：{recent[0] if recent else None}")

        # 离线 mock 模式：不发请求 → 不产生用量
        env_mock = make_engine()
        try:
            llm.run_task(env_mock["settings"], "analysis.trace", "analysis-01",
                         {"kind": "analysis.trace"},
                         lambda: {"summary": "mock", "chains": [], "findings": []},
                         schema=llm.AnalysisOut, meta={"eid": "eng_mock"})
            chk.ok(usage.engagement_totals("eng_mock")["calls"] == 0, "mock 模式不记用量")
        finally:
            cleanup(env_mock["work"])
    finally:
        llm.get_chat_model = original
        usage.reset()
        cleanup(work)


def main() -> int:
    chk = Checker("usage")
    case_store_and_summary(chk)
    case_llm_callback(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
