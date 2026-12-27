"""A9 模型层契约：真实模型断了不静默回退规则；重试/熔断/暂停/断点恢复。

【阅读定位】配合 app/llm.py::run_task 与 app/engine.py::_pause_for_llm 看：
  - 离线 mock 模式仍用规则（测试/无模型时可用）；
  - 真实模型：瞬时错误按预算重试 → 仍失败 / 鉴权错误 / 内容不合格 → 抛 LLMUnavailable；
  - execute_task 接住 LLMUnavailable：工单退回队列、整单暂停保留断点；
  - 修复后 resume() 清熔断，从断点接着跑完。
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Checker, cleanup, make_engine, run_auto, wait_idle  # noqa: E402

from langchain_core.language_models.chat_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402

from app import llm  # noqa: E402


class FakeChatModel(BaseChatModel):
    """测试替身：直接返回固定文本，绝不外呼。"""

    reply: str = "{}"
    mode: str = "ok"       # ok | bad | auth | transport | flaky | explode
    failures: int = 0      # flaky 模式下前 N 次调用抛连接错误
    calls: int = 0

    @property
    def _llm_type(self) -> str:
        return "oracle-test-fake"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        self.calls += 1
        if self.mode == "auth":
            class AuthError(Exception):
                status_code = 401
            raise AuthError("Unauthorized")
        if self.mode == "transport":
            raise ConnectionError("connection reset by peer")
        if self.mode == "flaky" and self.calls <= self.failures:
            raise ConnectionError("connection reset by peer")
        if self.mode == "explode":
            raise RuntimeError("模拟模型异常")
        text = "not-json" if self.mode == "bad" else self.reply
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=text))])


GOOD_ANALYSIS = json.dumps({
    "summary": "模型分析完成", "chains": [], "findings": [], "confidence": "medium",
}, ensure_ascii=False)


def _live_settings(env: dict, **retry) -> None:
    runtime = env["settings"].data.setdefault("runtime", {})
    runtime.update({
        "kind": "openai", "apiKey": "sk-test-offline", "model": "fake-model",
        "baseUrl": "http://127.0.0.1:9/v1",
    })
    policy = {
        "maxRetries": 2, "budgetMs": 60, "breakerThreshold": 99, "contentRetries": 1,
        "retryableCodes": ["RATE_LIMIT", "SERVER", "TIMEOUT", "TRANSPORT", "UNKNOWN"],
        "backoff": {"initialDelayMs": 1, "maxDelayMs": 2},
    }
    policy.update(retry)
    runtime["retryPolicy"] = policy


def _expect_unavailable(callable_, code: str | None = None):
    try:
        callable_()
    except llm.LLMUnavailable as error:
        if code and error.code != code:
            raise AssertionError(f"期望 {code}，实际 {error.code}: {error}")
        return error
    raise AssertionError("期望抛 LLMUnavailable，但没有抛")


def case_run_task_contract(chk: Checker) -> None:
    print("== A9 run_task 契约：不静默回退、重试、致命错误与熔断 ==")
    env = make_engine()
    work, settings = env["work"], env["settings"]
    original = llm.get_chat_model
    try:
        _live_settings(env)
        chk.ok(llm.llm_live(settings), "openai+apiKey 视为可用模型")
        env_mock = make_engine()
        chk.ok(not llm.llm_live(env_mock["settings"]), "mock 视为离线")
        cleanup(env_mock["work"])

        calls = {"n": 0}

        def fallback():
            calls["n"] += 1
            return {"summary": "规则回退", "chains": [], "findings": []}

        # 0) 显式 mock 模式 → 允许用规则（离线测试开关）
        env_mock = make_engine()
        out = llm.run_task(env_mock["settings"], "analysis.trace", "analysis",
                           {"kind": "analysis.trace"}, fallback, schema=llm.AnalysisOut)
        chk.ok(out.get("summary") == "规则回退" and calls["n"] == 1,
               "mock 模式仍走规则 fallback（离线开关）")
        cleanup(env_mock["work"])

        # 1) 真实模型返回非 JSON → 重问内容次数后抛 BAD_OUTPUT，不调用 fallback
        llm.reset_breaker()
        fake = FakeChatModel(mode="bad")
        llm.get_chat_model = lambda s, _f=fake: _f
        errors = []
        err = _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut, on_error=errors.append), "BAD_OUTPUT")
        chk.ok(err.attempts == 2 and fake.calls == 2, f"非法输出重问 1 次后失败（调用 {fake.calls} 次）")
        chk.ok(calls["n"] == 1, "真实模型失败没有偷偷调用规则 fallback")
        chk.ok(len(errors) == 1, f"on_error 最终回调 1 次（{len(errors)}）")

        # 2) 401 鉴权失败 → 不重试，立即 AUTH
        llm.reset_breaker()
        fake = FakeChatModel(mode="auth")
        llm.get_chat_model = lambda s, _f=fake: _f
        err = _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut), "AUTH")
        chk.ok(err.attempts == 1 and fake.calls == 1, f"401 立即失败不白等（调用 {fake.calls} 次）")
        chk.ok(calls["n"] == 1, "401 也没有回退规则")

        # 3) 瞬时连接错误重试后成功 → 采纳模型结果
        llm.reset_breaker()
        fake = FakeChatModel(mode="flaky", failures=2, reply=GOOD_ANALYSIS)
        llm.get_chat_model = lambda s, _f=fake: _f
        errors = []
        out = llm.run_task(settings, "analysis.trace", "analysis-01",
                           {"kind": "analysis.trace"}, fallback, schema=llm.AnalysisOut,
                           on_error=errors.append)
        chk.ok(out.get("summary") == "模型分析完成" and fake.calls == 3 and not errors,
               f"瞬时错误重试 2 次后成功采纳（调用 {fake.calls} 次）")
        chk.ok(calls["n"] == 1, "重试成功也不调用 fallback")

        # 4) 瞬时错误一直不好 → 用完重试预算后抛 TRANSPORT
        llm.reset_breaker()
        fake = FakeChatModel(mode="transport")
        llm.get_chat_model = lambda s, _f=fake: _f
        err = _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut), "TRANSPORT")
        chk.ok(err.attempts == 3 and fake.calls == 3, f"重试上限 2+1 次耗尽（调用 {fake.calls} 次）")
        chk.ok(calls["n"] == 1, "耗尽后也没有回退规则")

        # 5) 连续失败达到阈值 → 熔断；后续调用不再发请求直接 CIRCUIT_OPEN
        _live_settings(env, breakerThreshold=2)
        llm.reset_breaker()
        fake = FakeChatModel(mode="transport")
        llm.get_chat_model = lambda s, _f=fake: _f
        _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut), "TRANSPORT")
        calls_after_first = fake.calls
        err = _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut), "CIRCUIT_OPEN")
        chk.ok(err.attempts == 0 and fake.calls == calls_after_first,
               f"熔断后不再请求模型（仍停在第 {calls_after_first} 次调用）")
        llm.reset_breaker()
        _live_settings(env)

        # 6) 配置成 openai 却没 key → NO_KEY，不静默用规则
        llm.reset_breaker()
        settings.data["runtime"]["apiKey"] = ""
        err = _expect_unavailable(lambda: llm.run_task(
            settings, "analysis.trace", "analysis-01", {"kind": "analysis.trace"}, fallback,
            schema=llm.AnalysisOut), "NO_KEY")
        chk.ok(err.code == "NO_KEY" and calls["n"] == 1, "缺 API Key 提示 NO_KEY，不偷偷回退")
    finally:
        llm.get_chat_model = original
        cleanup(work)


def case_offline_heuristics(chk: Checker) -> None:
    print("== A9 离线启发式模型 ==")
    llm.reset_breaker()
    model = llm.HeuristicChatModel()
    cases = {
        "帮我暂停一下": "pause",
        "继续跑吧": "resume",
        "来个补漏": "gap.round",
        "做个交叉核对": "recon.crosscheck",
        "推进下一阶段": "phase.advance",
        "生成报告": "report.build",
        "开始吧": "start",
    }
    for text, action in cases.items():
        got = [a.get("action") for a in model._decide(text)["actions"]]
        chk.ok(action in got, f"「{text}」→ {action}（实际 {got}）")
    status = model._decide("现在进度如何")
    chk.ok(not status["actions"] and bool(status["reply"]), "「进度」只回文本不派动作")
    generated = model.invoke("暂停")
    chk.ok("pause" in str(generated.content), "HeuristicChatModel 可被 LangChain 链调用")


def case_pipeline_pauses_and_resumes(chk: Checker) -> None:
    print("== A9 模型不可用：暂停保留断点，修复后 resume 继续跑完 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    original = llm.get_chat_model
    try:
        _live_settings(env, maxRetries=1, budgetMs=500, breakerThreshold=3,
                       contentRetries=1, backoff={"initialDelayMs": 1, "maxDelayMs": 2})
        llm.reset_breaker()
        llm.get_chat_model = lambda s: FakeChatModel(mode="bad")
        res = run_auto(engine, db, sample="lab-artifacts", timeout=90)
        eid, eng, view = res["eid"], res["eng"], res["view"]
        cfg = engine._config(eid)
        chk.ok(eng.get("status") == "paused", f"模型不可用后暂停（status={eng.get('status')}）")
        chk.ok(str(eng.get("phase")) != "done", f"没有把流程假跑完（phase={eng.get('phase')}）")
        chk.ok("模型" in (cfg.get("blockedReason") or ""), f"blockedReason 写明模型不可用：{str(cfg.get('blockedReason'))[:70]}")
        chk.ok(cfg.get("blockedKind") == "llm", f"blockedKind=llm（{cfg.get('blockedKind')}）")
        chk.ok(view["engagement"].get("blockedKind") == "llm", "视图暴露 blockedKind 给界面")
        chains = view.get("chains") or []
        chk.ok(not any(str(c.get("analysisBy") or "") for c in chains),
               "失败时没有把规则结果冒充模型分析写进链（analysisBy 为空）")
        tasks = view.get("tasks") or []
        running = [t for t in tasks if str(t.get("status")) == "running"]
        queued = [t for t in tasks if str(t.get("status")) == "queued"]
        chk.ok(not running and len(queued) > 0,
               f"在途工单全部退回队列（running={len(running)} queued={len(queued)}）")
        chk.ok(len(engine.llm_errors) > 0, f"模型失败有记录（{len(engine.llm_errors)} 次）")

        # 对话入口：模型不可用时直接说不可用，不用关键词规则假装执行指令
        reply = llm.chat(engine.settings, "暂停")
        chk.ok(reply.get("degraded") and not (reply.get("actions") or []),
               f"chat 降级为不可用提示且不派指令：{str(reply.get('reply'))[:60]}")

        # 修复模型接口（换成正常返回的模型）→ 用户点「继续」
        llm.get_chat_model = lambda s: FakeChatModel(mode="ok", reply=GOOD_ANALYSIS)
        engine.resume(eid)
        eng2 = wait_idle(engine, eid, timeout=180)
        view2 = engine.view(eid)
        chk.ok(eng2.get("status") == "done" and eng2.get("phase") == "done",
               f"修复后 resume 从断点续跑完成：{eng2.get('status')}/{eng2.get('phase')} blocked={str(engine._config(eid).get('blockedReason'))[:60]}")
        chains2 = view2.get("chains") or []
        chk.ok(len(chains2) > 0 and all(str(c.get("analysisBy") or "") for c in chains2),
               "续跑后链的分析结论由模型补齐（analysisBy 全部有值）")
        chk.ok(bool((view2.get("report") or {}).get("available")), "报告照常生成")
        chk.ok(not engine._config(eid).get("blockedKind"), "完成后 blockedKind 被清理")
    finally:
        llm.get_chat_model = original
        cleanup(work)


def main() -> int:
    chk = Checker("llm")
    case_run_task_contract(chk)
    case_offline_heuristics(chk)
    case_pipeline_pauses_and_resumes(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
