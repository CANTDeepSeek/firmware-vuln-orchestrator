"""LangChain 模型层：所有 LLM 调用统一走这里。

【这个文件在项目里的位置】
- 它是"模型层"：把「用哪个模型、怎么问、回答长什么样、答坏了怎么办」统一封装。
  项目其他地方（engine.py 里干脏活的 handler）不直接碰 OpenAI/DSH，只调这里的
  run_task() / chat()。
- Agent 开发里 LangChain 最常用的几样东西都在这：
    * ChatModel（BaseChatModel 子类 / ChatOpenAI）——大模型本身
    * Messages（SystemMessage / HumanMessage / AIMessage）——对话消息
    * Prompt（system + user 两段提示词，由 prompts.build 拼出来）
    * OutputParser（JsonOutputParser）——把模型文本解析成 JSON 对象
    * Structured Output（with_structured_output + Pydantic）——强制模型按字段结构输出
    * Chain（`prompt | model | parser`，用 `|` 串联）——一次"提示词→模型→解析"的管道
    * Fallback —— 模型不可用或答坏了就退回确定性规则，保证流程绝不中断

【三种后端】
- 离线（runtime.kind=mock / 没有可用密钥）：HeuristicChatModel，零外呼、确定性输出；
- OpenAI 兼容：ChatOpenAI（baseUrl / apiKey / model / temperature 取自 settings.runtime）；
- DSH：DshChatModel（把原 runtime.DshRuntime 包成 LangChain BaseChatModel）。

【业务调用统一说辞】
  优先 with_structured_output(Pydantic)，失败退回 JsonOutputParser，再失败回退规则实现。
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.output_parsers import JsonOutputParser
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.prompts import ChatPromptTemplate
from pydantic import BaseModel, ConfigDict, Field

from . import promptlog, usage


def _model_name(settings) -> str:
    """当前运行时配置里的模型名（只用于提示词记录的元信息）。"""
    try:
        return str((getattr(settings, "data", {}) or {}).get("runtime", {}).get("model") or "")
    except Exception:  # noqa: BLE001
        return ""


# ------------------------------------------------------------------ Pydantic 输出契约
# 【Pydantic 模型 = 输出的"合同"】
# 让大模型按固定字段结构回答问题，再用这些类校验它的回答。
# 好处有两个：
#   1) 质问时把字段说明写清楚，模型更不容易答飞；
#   2) 验回时 schema.model_validate() 过不了 = 模型答坏了 → 触发回退规则。
# ConfigDict(extra="allow") 表示"契约里没写的额外字段也收下别报错"，
# 因为模型经常自作主张多给几个字段；我们用不着的字段忽略就行。
class FindingOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    kind: str = "audit"
    title: str = ""
    detail: str = ""
    severity: str = "info"
    refs: list[Any] = Field(default_factory=list)


class StepOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    seq: int | None = None
    kind: str = ""
    fn: str = ""
    file: str = ""
    line: int | None = None
    note: str = ""


class EvidenceOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    kind: str = ""
    ref: str = ""
    quote: str = ""


class ChainOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    dedupKey: str = ""
    id: str = ""
    title: str = ""
    entryPoint: str = ""
    source: str = ""
    sink: str = ""
    status: str = ""
    steps: list[StepOut] = Field(default_factory=list)
    evidence: list[EvidenceOut] = Field(default_factory=list)
    notes: str = ""
    localAnalysis: dict[str, Any] = Field(default_factory=dict)
    analysisBy: str = ""
    confidence: str = "low"


class AnalysisOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    summary: str = ""
    findings: list[FindingOut] = Field(default_factory=list)
    chains: list[ChainOut] = Field(default_factory=list)
    confidence: str = ""


class LocalChainOut(BaseModel):
    """G3 精简 chain 输出：structured output 的 schema 也必须小，才真的省输出 token。"""
    model_config = ConfigDict(extra="allow")
    dedupKey: str = ""
    status: str = ""
    localAnalysis: dict[str, Any] = Field(default_factory=dict)
    steps: list[StepOut] = Field(default_factory=list)
    evidence: list[Any] = Field(default_factory=list)
    notes: str = ""


class LocalAnalysisOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    summary: str = ""
    chains: list[LocalChainOut] = Field(default_factory=list)


class BinaryPlanItem(BaseModel):
    model_config = ConfigDict(extra="allow")
    path: str = ""
    slug: str = ""
    tier: int | str = 2
    reason: str = ""
    launcher: str = ""
    ports: list[Any] = Field(default_factory=list)
    entry: str = ""
    auth: str = "unknown"
    priority: int | str = 0


class BinaryPlanSkip(BaseModel):
    model_config = ConfigDict(extra="allow")
    path: str = ""
    why: str = ""


class BinaryPlanOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    summary: str = ""
    binaries: list[BinaryPlanItem] = Field(default_factory=list)
    skipped: list[BinaryPlanSkip] = Field(default_factory=list)
    unresolved: list[Any] = Field(default_factory=list)
    confidence: str = ""


class ChatAction(BaseModel):
    action: str = ""
    params: dict[str, Any] = Field(default_factory=dict)


class ChatOut(BaseModel):
    reply: str = ""
    actions: list[ChatAction] = Field(default_factory=list)


# ------------------------------------------------------------------ 模型不可用 / 熔断
# 和旧版最大的区别：真实模型接口断了不再悄悄退回规则，而是抛 LLMUnavailable。
# 调用方（engine.execute_task）收到后把工单退回队列、暂停编排并保留断点，
# 等人工修复后从断点继续；离线规则只在显式 mock 模式下使用。
class LLMUnavailable(RuntimeError):
    """真实模型不可用（鉴权/余额/网络/限流/输出不合契约/熔断）。"""

    def __init__(self, message: str, *, code: str = "UNAVAILABLE", retryable: bool = False,
                 attempts: int = 0, last_error: str = ""):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.attempts = attempts
        self.last_error = last_error or message


class _OutputError(Exception):
    """模型有响应但内容不合格（非 JSON / 字段不合契约）。"""


_BREAKER_LOCK = threading.RLock()
_BREAKER: dict[str, Any] = {
    "key": "", "failures": 0, "open": False,
    "lastCode": "", "lastError": "", "openedAt": 0.0,
}


def _breaker_key(settings) -> str:
    runtime = (settings.data.get("runtime") or {}) if settings is not None else {}
    return "|".join(str(runtime.get(k) or "") for k in ("kind", "baseUrl", "model"))


def _ensure_breaker_key(key: str) -> None:
    with _BREAKER_LOCK:
        if _BREAKER["key"] != key:
            _BREAKER.update({"key": key, "failures": 0, "open": False,
                             "lastCode": "", "lastError": "", "openedAt": 0.0})


def reset_breaker() -> None:
    """人工点「继续」/重连前调用：清掉熔断状态，给模型接口一次新的重试机会。"""
    with _BREAKER_LOCK:
        _BREAKER.update({"failures": 0, "open": False, "lastCode": "",
                         "lastError": "", "openedAt": 0.0})


def breaker_state() -> dict:
    with _BREAKER_LOCK:
        return dict(_BREAKER)


def _breaker_open(key: str) -> bool:
    _ensure_breaker_key(key)
    with _BREAKER_LOCK:
        return bool(_BREAKER["open"])


def _breaker_success(key: str) -> None:
    _ensure_breaker_key(key)
    with _BREAKER_LOCK:
        _BREAKER.update({"failures": 0, "open": False, "lastCode": "", "lastError": ""})


def _breaker_failure(key: str, code: str, error: str, threshold: int) -> None:
    _ensure_breaker_key(key)
    with _BREAKER_LOCK:
        _BREAKER["failures"] = int(_BREAKER.get("failures") or 0) + 1
        _BREAKER["lastCode"] = code
        _BREAKER["lastError"] = str(error)[:400]
        if threshold > 0 and _BREAKER["failures"] >= threshold:
            _BREAKER["open"] = True
            _BREAKER["openedAt"] = time.time()


def _breaker_message() -> str:
    st = breaker_state()
    return (f"模型接口连续失败 {st.get('failures', 0)} 次，已熔断"
            f"（最近错误：{st.get('lastCode') or '?'} {st.get('lastError') or ''}）")


def _int_value(value: Any, default: int) -> int:
    try:
        return int(value) if value is not None and str(value).strip() != "" else int(default)
    except (TypeError, ValueError):
        return int(default)


def _retry_policy(settings) -> dict:
    runtime = (settings.data.get("runtime") or {}) if settings is not None else {}
    raw = runtime.get("retryPolicy") or {}
    backoff = raw.get("backoff") or {}
    retryable = raw.get("retryableCodes")
    if not isinstance(retryable, (list, tuple, set)) or not retryable:
        retryable = ("RATE_LIMIT", "SERVER", "TIMEOUT", "TRANSPORT", "STREAM_CLOSED", "UNKNOWN")
    return {
        "maxRetries": max(0, _int_value(raw.get("maxRetries"), 6)),
        "budgetMs": max(0, _int_value(raw.get("budgetMs"), 60000)),
        "breakerThreshold": max(0, _int_value(raw.get("breakerThreshold"), 5)),
        "contentRetries": max(0, _int_value(raw.get("contentRetries"), 1)),
        "initialDelayMs": max(0, _int_value(backoff.get("initialDelayMs"), 2000)),
        "maxDelayMs": max(0, _int_value(backoff.get("maxDelayMs"), 60000)),
        "retryableCodes": {str(c).upper() for c in retryable} | {"UNKNOWN", "STREAM_CLOSED"},
    }


def _exc_chain(error: BaseException):
    items, seen = [], set()
    cur: BaseException | None = error
    for _ in range(6):
        if cur is None or id(cur) in seen:
            break
        seen.add(id(cur))
        items.append(cur)
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    return items


def classify_error(error: BaseException) -> tuple[str, bool]:
    """把模型调用异常归成 (代码, 是否值得重试)。

    可重试：限流(429)、服务端(5xx)、超时、连接类故障；
    不可重试：鉴权(401/403)、余额/配额、模型不存在、请求本身非法(4xx)。
    内容问题（非 JSON / 字段不合契约）统一归 OUTPUT，由 contentRetries 单独处理。
    """
    parts, names, status = [], [], None
    for item in _exc_chain(error):
        names.append(type(item).__name__)
        parts.append(str(item))
        if status is None:
            for attr in ("status_code", "status", "http_status"):
                val = getattr(item, attr, None)
                if isinstance(val, int) and 100 <= val <= 599:
                    status = val
                    break
            if status is None:
                val = getattr(getattr(item, "response", None), "status_code", None)
                if isinstance(val, int):
                    status = val
    text = (" | ".join(parts) + " | " + " ".join(names)).lower()
    if status in (401, 403):
        return "AUTH", False
    if status == 402:
        return "BALANCE", False
    if status == 404:
        return "MODEL_NOT_FOUND", False
    if status == 429:
        if any(w in text for w in ("insufficient_quota", "quota", "balance", "余额", "欠费")):
            return "BALANCE", False
        return "RATE_LIMIT", True
    if status in (408, 504):
        return "TIMEOUT", True
    if isinstance(status, int) and status >= 500:
        return "SERVER", True
    if isinstance(status, int) and 400 <= status < 500:
        return "BAD_REQUEST", False
    if any(w in text for w in ("insufficient_quota", "insufficient balance", "余额不足", "欠费")):
        return "BALANCE", False
    if any(w in text for w in ("invalid_api_key", "invalid api key", "incorrect api key",
                                "unauthorized", "authenticationerror")):
        return "AUTH", False
    if any(w in text for w in ("model_not_found", "model not found", "unknown model",
                               "no such model")):
        return "MODEL_NOT_FOUND", False
    if any(w in text for w in ("timeout", "timed out", "apitimeouterror")):
        return "TIMEOUT", True
    if any(w in text for w in ("connection", "connecterror", "transport", "network", "unreachable",
                                "remotedisconnected", "connectionreset", "reset by peer",
                                "getaddrinfo", "name or service not known", "refused", "ssl")):
        return "TRANSPORT", True
    if any(w in text for w in ("outputparser", "parserexception", "jsondecode", "invalid json",
                                "not json", "parse", "schema", "validation")):
        return "OUTPUT", False
    return "UNKNOWN", True


_CODE_LABEL = {
    "AUTH": "鉴权失败（API Key 无效或无权限）",
    "BALANCE": "余额/配额不足",
    "MODEL_NOT_FOUND": "模型不存在或不可用",
    "BAD_REQUEST": "请求被拒绝（参数或上下文不合法）",
    "BAD_OUTPUT": "模型返回内容不符合契约",
    "CIRCUIT_OPEN": "接口熔断中",
    "NO_KEY": "未配置可用的模型接口",
}


def _unavailable_message(code: str, error_text: str, attempts: int) -> str:
    label = _CODE_LABEL.get(code, "连接模型接口失败")
    return f"{label}（{code}，已尝试 {attempts} 次）：{error_text}"


def _notify_error(on_error, error: BaseException) -> None:
    if on_error is None:
        return
    try:
        on_error(error)
    except Exception:  # noqa: BLE001
        pass


def _is_structured_unsupported(error: BaseException) -> bool:
    """自定义 ChatModel 可能没实现 with_structured_output，当作"换 JSON 解析路径"处理。"""
    return type(error).__name__ in ("NotImplementedError", "AttributeError", "TypeError")


def _invoke_once(model, system: str, user: str, messages, schema, config=None):
    """对模型发一次请求：结构化输出优先，失败再走 JsonOutputParser 链。

    config 里挂着用量回调（usage.make_handler），模型每次真正返回都会被记下 token。
    """
    out = None
    if schema is not None:
        try:
            structured = model.with_structured_output(schema)
            out = structured.invoke(messages, config=config) if config else structured.invoke(messages)
            if isinstance(out, BaseModel):
                out = out.model_dump()
        except Exception as error:  # noqa: BLE001
            if not (_is_structured_unsupported(error)
                    or classify_error(error)[0] in ("OUTPUT", "BAD_REQUEST", "UNKNOWN")):
                raise
            out = None
    if out is None:
        prompt = ChatPromptTemplate.from_messages([
            ("system", "{system}"), ("human", "{user}")])
        try:
            chain = prompt | model | JsonOutputParser()
            out = chain.invoke({"system": system, "user": user}, config=config) if config \
                else chain.invoke({"system": system, "user": user})
        except Exception as error:  # noqa: BLE001
            if _is_structured_unsupported(error) or classify_error(error)[0] == "OUTPUT":
                raise _OutputError(str(error)) from error
            raise
    if schema is not None:
        if not isinstance(out, dict):
            raise _OutputError(f"模型返回不是 JSON 对象：{type(out).__name__}")
        try:
            out = schema.model_validate(out).model_dump(exclude_none=True)
        except Exception as error:  # noqa: BLE001
            raise _OutputError(f"输出不符合契约：{error}") from error
    elif not isinstance(out, dict):
        raise _OutputError(f"模型返回不是 JSON 对象：{type(out).__name__}")
    return out


# ------------------------------------------------------------------ 离线假模型
# 【自定义 ChatModel 最小实现】
# 在 LangChain 里想接一个新模型后端，继承 BaseChatModel 并实现两个东西即可：
#   - _generate(messages, ...) → 返回 ChatResult（里面包一条 AIMessage）
#   - _llm_type 属性（起个名字而已）
# 剩下的 invoke() / batch() / with_structured_output() 都是基类帮我们做的。
# 这里的"模型"不碰网络，只按关键词匹配把用户意图翻译成结构化 JSON（用于离线跑通和单测）。
class HeuristicChatModel(BaseChatModel):
    """离线假模型（等价原 mock runtime），不访问网络。"""

    offline: bool = True

    @property
    def _llm_type(self) -> str:
        return "oracle-heuristic-mock"

    # _decide：把一句中文/英文自然语言指令映射成 {"reply": 给用户的回复, "actions": [指令]}。
    # 优先级从上到下，先匹配到的先用。这不是"智能"，只是离线兜底规则。
    def _decide(self, text: str) -> dict:
        lowered = str(text or "").lower()
        actions: list[dict] = []
        reply = "离线规则模式：已记录指令。"
        if any(word in lowered for word in ("暂停", "pause", "停一下")):
            actions.append({"action": "pause"})
            reply = "已暂停当前任务。"
        elif any(word in lowered for word in ("继续", "恢复", "resume")):
            actions.append({"action": "resume"})
            reply = "继续推进流水线。"
        elif any(word in lowered for word in ("补漏", "gap")):
            actions.append({"action": "gap.round"})
            reply = "已触发补漏轮。"
        elif any(word in lowered for word in ("交叉核对", "crosscheck")):
            actions.append({"action": "recon.crosscheck"})
            reply = "已安排交叉核对。"
        elif any(word in lowered for word in ("推进", "advance")):
            actions.append({"action": "phase.advance"})
            reply = "尝试推进到下一阶段。"
        elif any(word in lowered for word in ("报告", "report")):
            actions.append({"action": "report.build"})
            reply = "已触发报告生成。"
        elif any(word in lowered for word in ("开始", "start", "继续跑")):
            actions.append({"action": "start"})
            reply = "开始推进流水线。"
        elif any(word in lowered for word in ("状态", "进度")):
            reply = "当前阶段状态见 view.phase / gates；缺料会给出 blockedReason。"
        return {"reply": reply, "actions": actions}

    # 基类在调 invoke() 时会把 messages 传进来，我们只看最后一条 human 消息，丢给 _decide。
    # 返回的必须是 AIMessage，且正文是 JSON 字符串 —— 这样两种结构化解析路径都能吃。
    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        text = ""
        for message in reversed(messages or []):
            if getattr(message, "type", "") in ("human", "user"):
                text = str(getattr(message, "content", "") or "")
                break
        payload = self._decide(text)
        return ChatResult(generations=[ChatGeneration(
            message=AIMessage(content=json.dumps(payload, ensure_ascii=False)))])


# ------------------------------------------------------------------ DSH 适配器
# 同一个套路：把已有的 DSH 子进程运行时（runtime.DshRuntime）包成 BaseChatModel，
# 这样上层就不关心底层是 OpenAI、DSH 还是离线假模型——上层只认 LangChain 接口。
# 做法：取出 system/user 两段消息 → 调 DSH → 把返回的 dict 转成 JSON 字符串塞回 AIMessage。
class DshChatModel(BaseChatModel):
    """把原 runtime.DshRuntime 包成 LangChain ChatModel。"""

    settings: Any = None
    timeout: int = 600
    offline: bool = False

    @property
    def _llm_type(self) -> str:
        return "oracle-dsh"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        from .runtime import DshRuntime
        system = "\n\n".join(str(m.content) for m in messages
                             if getattr(m, "type", "") == "system")
        user = "\n\n".join(str(m.content) for m in messages
                           if getattr(m, "type", "") in ("human", "user"))
        runtime = DshRuntime(self.settings)
        if not runtime.ready():
            raise RuntimeError("DSH 运行时未就绪：缺少 nodePath / dshBin")
        data = runtime.complete(system, user, timeout=self.timeout)
        text = json.dumps(data, ensure_ascii=False) if isinstance(data, (dict, list)) else \
            str(runtime.last_raw or data or "")
        try:
            lu = runtime.last_usage() or {}
        except Exception:  # noqa: BLE001
            lu = {}
        tin = int(lu.get("tokensIn") or 0)
        tout = int(lu.get("tokensOut") or 0)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(
            content=text,
            usage_metadata={"input_tokens": tin, "output_tokens": tout,
                            "total_tokens": tin + tout},
            response_metadata={"estimated": bool(lu.get("estimated"))}))])


# ------------------------------------------------------------------ 模型工厂
# 【工厂函数】根据 settings 决定捧出哪个 ChatModel 实例：
#   - kind=dsh 且运行时就绪 → DshChatModel
#   - kind 非 mock 且有 apiKey → ChatOpenAI（baseUrl 可选，兼容 DeepSeek/通义等任何 OpenAI 兼容接口）
#   - 其它任何情况（含出错）→ HeuristicChatModel（离线假模型）
# 这样"没配模型也能整个流程跑通"，本地开发/考试/测试都不会被 API Key 卡住。
def runtime_kind(settings) -> str:
    return str((settings.data.get("runtime") or {}).get("kind") or "mock")


def _api_key(settings) -> str:
    runtime = settings.data.get("runtime") or {}
    key = str(runtime.get("apiKey") or "").strip()
    if key:
        return key
    env_name = str(runtime.get("apiKeyEnv") or "").strip()
    return os.environ.get(env_name, "").strip() if env_name else ""


def llm_live(settings) -> bool:
    """是否配置了可用的真实模型。"""
    kind = runtime_kind(settings)
    if kind in ("mock", "heuristic", "offline", ""):
        return False
    if kind == "dsh":
        try:
            from .runtime import DshRuntime
            return DshRuntime(settings).ready()
        except Exception:  # noqa: BLE001
            return False
    return bool(_api_key(settings))


def get_chat_model(settings) -> BaseChatModel:
    """按设置返回 LangChain ChatModel；不可用就返回离线假模型。"""
    kind = runtime_kind(settings)
    if kind == "dsh" and llm_live(settings):
        dsh = settings.data.get("dsh") or {}
        return DshChatModel(settings=settings, timeout=int(dsh.get("timeoutSec", 600) or 600))
    if kind not in ("mock", "heuristic", "offline", "") and _api_key(settings):
        try:
            from langchain_openai import ChatOpenAI
            runtime = settings.data.get("runtime") or {}
            kwargs: dict[str, Any] = {
                "model": str(runtime.get("model") or "gpt-4.1"),
                "api_key": _api_key(settings),
                "temperature": float(runtime.get("temperature", 0.2) or 0),
                "timeout": float(runtime.get("timeoutSec", 120) or 120),
                # 关掉 OpenAI SDK 自带重试：重试/退避/熔断统一由 run_task 的预算逻辑管
                "max_retries": 0,
            }
            if runtime.get("baseUrl"):
                kwargs["base_url"] = str(runtime["baseUrl"])
            return ChatOpenAI(**kwargs)
        except Exception:  # noqa: BLE001 - 缺包/参数不合法都退回离线
            pass
    return HeuristicChatModel()


# ------------------------------------------------------------------ 统一调用入口
def _messages(system: str, user: str):
    """LangChain 的消息列表：一条 SystemMessage（给模型的角色/规矩）+ 一条 HumanMessage（本次材料）。"""
    return [SystemMessage(content=system), HumanMessage(content=user)]


# 【所有"让模型干某项任务"的唯一入口】
# 调用方（engine.py 的各 handler）只提供两样东西：
#   - context：要喂给模型的材料（漏洞链、代码、发现…）
#   - fallback：一个"规则函数"，仅在显式离线（runtime.kind=mock）时使用
# 线上真实模型的流程：
#   ① 熔断检查：如果接口已判定不可用，立即抛 LLMUnavailable（不请求、不花 token）
#   ② prompts.build 拼 system+user 提示词
#      a) model.with_structured_output(schema).invoke(messages) 结构化输出
#      b) 不支持/解析失败 → ChatPromptTemplate | model | JsonOutputParser() 链
#      c) 返回内容非 JSON / 字段不合契约 → 重问 contentRetries 次，仍不行抛 LLMUnavailable
#   ③ 传输/接口错误分类：
#        瞬时错误（超时/限流/5xx/连接）按退避重试，总预算 budgetMs（默认 60 秒）；
#        致命错误（401/403/余额/模型名错/400）立即抛 LLMUnavailable，不白等；
#        连续失败达 breakerThreshold → 进程内熔断，后续调用直接失败。
# 抛出的 LLMUnavailable 由 engine.execute_task 接住：工单退回队列、整单暂停、
# 保留 SQLite 事实和 checkpoint，等人工修复后点「继续」从断点接着跑。
# 离线 mock 模式直接 fallback（测试/无模型时可用），不会静默把规则结果冒充模型结果。
def run_task(settings, kind: str, role: str, context: dict, fallback,
             schema: type[BaseModel] | None = AnalysisOut, limit: int | None = None,
             on_error=None, meta: dict | None = None):
    """真实模型走 LangChain（提示词 → 模型 → 结构化校验）；不可用抛 LLMUnavailable。

    meta（可选）：{"eid": ..., "taskId": ...}，只用于把这次发送记进提示词记录。
    """
    kind_runtime = runtime_kind(settings)
    if kind_runtime in ("mock", "heuristic", "offline", ""):
        return fallback()
    if not llm_live(settings):
        error = LLMUnavailable("未配置可用的模型接口（缺少 API Key 或 DSH 未就绪）",
                               code="NO_KEY", retryable=False)
        _notify_error(on_error, error)
        raise error

    from . import prompts
    if limit is None:
        limit = int(getattr(settings, "data", {}).get("limits", {}).get("contextLimit", 16000)
                    or 16000)
    system, user = prompts.build(kind, role, context or {}, limit=limit)
    messages = _messages(system, user)

    key = _breaker_key(settings)
    policy = _retry_policy(settings)
    max_attempts = policy["maxRetries"] + 1
    deadline = time.monotonic() + (policy["budgetMs"] / 1000.0)
    attempt, content_fails = 0, 0
    last_code, last_error = "UNKNOWN", ""

    while True:
        # 熔断器可能被同一轮里其它并发 worker 打开：直接失败，不再发请求。
        if _breaker_open(key):
            error = LLMUnavailable(_breaker_message(), code="CIRCUIT_OPEN",
                                   retryable=False, attempts=attempt,
                                   last_error=str(breaker_state().get("lastError") or ""))
            _notify_error(on_error, error)
            raise error
        attempt += 1
        try:
            model = get_chat_model(settings)
            # 每次真正发出去之前记一条（含 system/user 原文）；record 内部吞异常，不影响主流程
            promptlog.record(
                source="task", kind=kind, role=role, system=system, user=user,
                model=_model_name(settings), attempt=attempt,
                eid=str((meta or {}).get("eid") or ""),
                taskId=str((meta or {}).get("taskId") or ""))
            # 用量回调：一次真实的模型响应 → 一行 usage_log（成本控制用）
            handler = usage.make_handler({
                "eid": str((meta or {}).get("eid") or ""),
                "taskId": str((meta or {}).get("taskId") or ""),
                "kind": kind, "role": role, "model": _model_name(settings),
                "source": "task"})
            config = {"callbacks": [handler]} if handler is not None else None
            out = _invoke_once(model, system, user, messages, schema, config=config)
            _breaker_success(key)
            return out
        except _OutputError as error:
            content_fails += 1
            last_code, last_error = "BAD_OUTPUT", str(error)[:400]
            _breaker_failure(key, last_code, last_error, policy["breakerThreshold"])
            if (content_fails > policy["contentRetries"] or _breaker_open(key)
                    or attempt >= max_attempts or time.monotonic() >= deadline):
                final = LLMUnavailable(
                    _unavailable_message("BAD_OUTPUT", last_error, attempt),
                    code="BAD_OUTPUT", retryable=True, attempts=attempt,
                    last_error=last_error)
                _notify_error(on_error, error)
                raise final from error
            # 让模型重新输出一次；内容类重试不需要长退避。
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.2, remaining))
        except Exception as error:  # noqa: BLE001
            code, retryable = classify_error(error)
            if code == "OUTPUT":
                code = "BAD_OUTPUT"
            last_code, last_error = code, f"{type(error).__name__}: {error}"[:400]
            _breaker_failure(key, code, last_error, policy["breakerThreshold"])
            remaining = deadline - time.monotonic()
            can_retry = (retryable and code in policy["retryableCodes"]
                         and not _breaker_open(key) and attempt < max_attempts
                         and remaining > 0)
            if not can_retry:
                final = LLMUnavailable(
                    _unavailable_message(code, last_error, attempt),
                    code=code, retryable=bool(retryable), attempts=attempt,
                    last_error=last_error)
                _notify_error(on_error, error)
                raise final from error
            delay_ms = min(policy["initialDelayMs"] * (2 ** (attempt - 1)),
                           policy["maxDelayMs"])
            time.sleep(max(0.0, min(delay_ms / 1000.0, remaining)))


# 【指挥官对话入口】
# 把用户的一句话自然语言变成"回复 + 要执行的指令列表"。
# 和 run_task 一个套路：with_structured_output(ChatOut) → 退 JsonOutputParser 链。
# 模型接口不可用时直接回一句"暂不可用"，不再用关键词规则假装回复。
def chat(settings, text: str, meta: dict | None = None) -> dict:
    """对话入口：统一经 LangChain 链调用 ChatModel；接口不可用时返回明确提示。"""
    kind_runtime = runtime_kind(settings)
    if kind_runtime in ("mock", "heuristic", "offline", ""):
        return HeuristicChatModel()._decide(text)
    if not llm_live(settings):
        return {"reply": "模型接口不可用：未配置可用的模型（缺少 API Key 或 DSH 未就绪）。请检查设置。",
                "actions": [], "degraded": True}
    key = _breaker_key(settings)
    if _breaker_open(key):
        return {"reply": f"模型接口暂不可用：{_breaker_message()}。修复后请点「继续」或稍后重试。",
                "actions": [], "degraded": True}
    policy = _retry_policy(settings)
    try:
        system = prompts_system_for_commander()
        promptlog.record(source="chat", kind="chat", role="commander", system=system,
                         user=str(text)[:4000], model=_model_name(settings),
                         eid=str((meta or {}).get("eid") or ""))
        model = get_chat_model(settings)
        handler = usage.make_handler({
            "eid": str((meta or {}).get("eid") or ""), "kind": "chat", "role": "commander",
            "model": _model_name(settings), "source": "chat"})
        config = {"callbacks": [handler]} if handler is not None else None
        out = None
        try:
            structured = model.with_structured_output(ChatOut)
            messages = [SystemMessage(content=system), HumanMessage(content=str(text)[:4000])]
            out = structured.invoke(messages, config=config) if config \
                else structured.invoke(messages)
            if isinstance(out, BaseModel):
                out = out.model_dump()
        except Exception as error:  # noqa: BLE001
            if not (_is_structured_unsupported(error)
                    or classify_error(error)[0] in ("OUTPUT", "BAD_REQUEST", "UNKNOWN")):
                raise
            out = None
        if out is None:
            prompt = ChatPromptTemplate.from_messages([
                ("system", "{system}"), ("human", "{text}")])
            chain = prompt | model | JsonOutputParser()
            out = chain.invoke({"system": system, "text": str(text)[:4000]}, config=config) \
                if config else chain.invoke({"system": system, "text": str(text)[:4000]})
        if isinstance(out, dict):
            _breaker_success(key)
            return {"reply": str(out.get("reply") or ""),
                    "actions": [a for a in (out.get("actions") or []) if isinstance(a, dict)]}
        _breaker_failure(key, "BAD_OUTPUT", "输出不是 JSON 对象", policy["breakerThreshold"])
        return {"reply": "模型接口暂不可用（BAD_OUTPUT）：模型返回内容无法解析，请稍后重试。",
                "actions": [], "degraded": True}
    except Exception as error:  # noqa: BLE001
        code, _ = classify_error(error)
        if code == "OUTPUT":
            code = "BAD_OUTPUT"
        _breaker_failure(key, code, str(error), policy["breakerThreshold"])
        if code in ("AUTH", "BALANCE", "MODEL_NOT_FOUND", "BAD_REQUEST"):
            hint = "请检查 API Key / 余额 / 模型名。"
        elif code == "BAD_OUTPUT":
            hint = "模型返回内容无法解析，请稍后重试。"
        else:
            hint = "请检查网络/代理或稍后重试。"
        return {"reply": f"模型接口暂不可用（{code}）：{error}。{hint}",
                "actions": [], "degraded": True, "error": str(error)[:300]}


def prompts_system_for_commander() -> str:
    from . import prompts
    base = prompts.system_for("commander")
    extra = ('请只输出 JSON：{"reply": "给用户的中文回复", "actions": '
             '[{"action": "start|pause|resume|report.build|phase.advance|gap.round|'
             'recon.crosscheck|mark.plan|gate.force|analysis.scale", "params": {}}]}。'
             "actions 最多 3 个，没有动作时给空数组。")
    return (base + "\n\n" + extra).strip()
