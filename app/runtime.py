"""运行时与设置：mock（离线启发式）/ OpenAI 兼容 / DSH headless。

密钥只落在本机 settings.json，接口只回传掩码。

【阅读定位】这个文件管两件事，和"编排/模型调用"无关，初学可只看类名：
- Settings：读写 settings.json（模型 kind、recon 开关、limits 限额）；多个开关在 DEFAULT_SETTINGS；
- DshRuntime / OpenAIRuntime / MockRuntime：老版"自己调的模型客户端"，现在模型调用
  走 app/llm.py 的 LangChain；这里保留给 /api/models 后端探测与兼容。
"""
from __future__ import annotations

import base64
import copy
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .domain import dump_json

SETTINGS_LOCK = threading.RLock()


def _mask(value: str) -> str:
    value = value or ""
    if not value:
        return ""
    if len(value) < 12:
        return "****"
    return f"{value[:4]}…{value[-4:]}"


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default) or default


RETRYABLE_CODES = ("EMPTY_RESPONSE", "RATE_LIMIT", "SERVER", "TIMEOUT",
                   "TRANSPORT", "STREAM_CLOSED")


def _default_retry_policy() -> dict:
    """OpenAI 兼容中转站的默认重试策略。

    budgetMs：单次调用失败后的总重连预算（默认 60 秒，超过就停下等人工修复）；
    breakerThreshold：进程内连续失败多少次判定接口不可用（熔断，后续调用立即失败）；
    contentRetries：模型返回内容不合格（非 JSON / 字段不合契约）额外重问几次。
    """
    return {
        "mode": "normal",
        "maxRetries": 6,
        "retryableCodes": list(RETRYABLE_CODES),
        "budgetMs": 60000,
        "breakerThreshold": 5,
        "contentRetries": 1,
        "backoff": {"initialDelayMs": 2000, "maxDelayMs": 60000},
    }


DEFAULT_SETTINGS = {
    "runtime": {
        "kind": "openai",
        "baseUrl": "",
        "model": "",
        "apiKey": "",
        "provider": "",
        "apiKeyEnv": "",
        "api": "openai-completions",
        "temperature": 0.2,
        "maxTokens": 8192,
        "contextWindow": 0,
        "reasoningEffort": "",
        # 中转站行为：流式 + 空闲超时 + 重试
        "stream": True,
        "streamIdleTimeoutMs": 900000,
        "timeoutSec": 600,
        "retryPolicy": _default_retry_policy(),
    },
    "dsh": {
        "nodePath": _env("DSH_NODE_EXECUTABLE", ""),
        "dshBin": "",
        "profile": "headless",
        "permissionMode": "danger-full-access",
        "timeoutSec": 900,
    },
    "fofa": {
        "key": "",
        "baseUrl": "https://fofa.info",
        "liveEnabled": False,
        "pageProbe": False,
    },
    "ida": {
        "enabled": False,
        "mode": "idalib",
        "installDir": "",
        "pythonPath": "",
        "timeoutSec": 900,
        "maxFunctions": 400,
        "decompileLimit": 12,
        "mcp": {
            "enabled": False,
            "transport": "stdio",
            "serverName": "ida",
            "command": "",
            "args": [],
            "url": "",
        },
    },
    "recon": {
        "fofaEnabled": False,
        "cveEnabled": False,
        "maxBinaries": 40,
        # G1 二进制扫描范围：http=默认只扫 HTTP 面（httpd + CGI）；enhanced=再纳入全部厂商自研 ELF
        "scanScope": "http",
    },
    "g6": {
        "minScore": 40,
        "scope": "all",
        "maxChains": 0,
        "autoDecompile": True,
        "maxAutoFocus": 20,
        "loop": {
            "enabled": True,
            "maxRounds": 24,
            "maxProbes": 120,
            "wallSec": 1200,
            "maxProbesPerRound": 6,
            "maxConsecutiveNoNew": 3,
            "maxIdaFunc": 120,
            "contextChars": 120000,
        },
    },
    "limits": {
        "maxAnalysisAgents": 120,
        "maxConcurrent": 64,
        "maxTasks": 400,
        "maxChains": 24,
        "maxSuspiciousChains": 500,
        "maxReconFollowups": 50,
        "maxJudgers": 40,
        "sampleMin": 3,
        "sampleMax": 5,
        "maxRounds": 6,
    },
    "ui": {
        "activeTargetId": "",
    },
    "paths": {
        "defaultRoot": r"D:\VulnResearch",
    },
}


def _deep_defaults(current: dict, defaults: dict) -> dict:
    # 深拷贝默认值：否则多个 Settings 实例会共享 DEFAULT_SETTINGS 的嵌套字典，
    # 一个实例改 runtime.kind 会把别的实例一起改掉。
    merged = copy.deepcopy(defaults)
    for key, value in (current or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_defaults(value, merged[key])
        else:
            merged[key] = value
    return merged


# 【配置】settings.json 的读写封装：settings.data 就是那个大 dict；save() 原子写回。
class Settings:
    def __init__(self, path: str):
        self.path = path
        self._data = self._load()
        self._autodetect()

    def _load(self) -> dict:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            data = {}
        return _deep_defaults(data, DEFAULT_SETTINGS)

    def _autodetect(self) -> None:
        dsh = self._data.setdefault("dsh", {})
        if not dsh.get("nodePath"):
            candidate = _env("DSH_NODE_EXECUTABLE")
            if not candidate or not os.path.isfile(candidate):
                candidate = shutil.which("node") or ""
            dsh["nodePath"] = candidate
        if not dsh.get("dshBin"):
            candidate = shutil.which("dsh") or ""
            if not candidate:
                guess = os.path.join(_env("DSH_INSTALL_DIR", ""), "..", "..", ".bin", "dsh.cmd")
                guess = os.path.abspath(guess)
                if os.path.isfile(guess):
                    candidate = guess
            dsh["dshBin"] = candidate
        ida = self._data.setdefault("ida", {})
        if not ida.get("installDir"):
            for candidate in ("D:\\IDA9", "C:\\Program Files\\IDA Pro 9.0",
                              "C:\\Program Files\\IDA Pro", "D:\\IDA_Pro_7.7"):
                if os.path.isfile(os.path.join(candidate, "idalib64.dll")) or \
                        os.path.isfile(os.path.join(candidate, "ida64.exe")):
                    ida["installDir"] = candidate
                    break
        if not ida.get("pythonPath"):
            local = os.path.join(os.path.dirname(os.path.abspath(self.path)),
                                 ".venv-ida", "Scripts", "python.exe")
            if os.path.isfile(local):
                ida["pythonPath"] = local

    # -- persistence -----------------------------------------------------
    def save(self) -> None:
        with SETTINGS_LOCK:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)

    def update(self, patch: dict) -> dict:
        with SETTINGS_LOCK:
            for section, values in (patch or {}).items():
                if section not in self._data or not isinstance(values, dict):
                    continue
                for key, value in values.items():
                    if key not in self._data[section]:
                        continue
                    if key in ("apiKey", "key") and value == "":
                        self._data[section][key] = ""
                        continue
                    if key in ("apiKey", "key") and value is None:
                        continue
                    self._data[section][key] = value
            self.save()
        return self._data

    # -- accessors -------------------------------------------------------
    @property
    def data(self) -> dict:
        return self._data

    @property
    def limits(self) -> dict:
        return self._data["limits"]

    def public(self) -> dict:
        runtime = dict(self._data["runtime"])
        runtime["apiKeyMasked"] = _mask(runtime.pop("apiKey", ""))
        dsh = dict(self._data["dsh"])
        fofa = dict(self._data["fofa"])
        fofa["keyMasked"] = _mask(fofa.pop("key", ""))
        return {
            "runtime": runtime,
            "dsh": dsh,
            "fofa": fofa,
            "recon": dict(self._data.get("recon", {})),
            "ida": dict(self._data.get("ida", {})),
            "limits": dict(self._data["limits"]),
            "ui": dict(self._data.get("ui", {})),
            "paths": dict(self._data.get("paths", {})),
            "runtimes": runtime_catalog(self._data),
        }

    def secret(self, section: str, key: str) -> str:
        return str(self._data.get(section, {}).get(key, "") or "")


def runtime_catalog(data: dict) -> list[dict]:
    runtime = data.get("runtime", {})
    dsh = data.get("dsh", {})
    openai_ready = bool(runtime.get("baseUrl") and runtime.get("model") and runtime.get("apiKey"))
    dsh_ready = bool(dsh.get("nodePath") and dsh.get("dshBin")
                     and os.path.isfile(dsh.get("nodePath", "")) and os.path.isfile(dsh.get("dshBin", "")))
    return [
        {"kind": "openai", "label": "OpenAI 兼容接口", "ready": openai_ready},
        {"kind": "dsh", "label": "DeepSeek Harness headless", "ready": dsh_ready},
    ]


# ---------------------------------------------------------------- 运行时

class RuntimeErrorInfo(Exception):
    pass


def extract_json(text: str) -> dict | None:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    depth = 0
    start = -1
    for index, char in enumerate(text):
        if char == "{":
            if depth == 0:
                start = index
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0 and start >= 0:
                chunk = text[start:index + 1]
                try:
                    data = json.loads(chunk)
                    if isinstance(data, dict):
                        return data
                except ValueError:
                    continue
    return None


class BaseRuntime:
    kind = "base"
    label = "base"
    # 最近一次原始输出（截断），仅在解析失败时用于诊断，不落库全文
    last_raw = ""

    def ready(self) -> bool:
        return False

    def complete(self, system: str, user: str, timeout: int = 180,
                 effort: str | None = None, route_hint: str = "") -> dict | None:
        raise NotImplementedError

    def last_usage(self) -> dict:
        """最近一次调用的用量统计（token/步数）；不支持统计的运行时返回空。"""
        return {}


class MockRuntime(BaseRuntime):
    kind = "mock"
    label = "内置启发式"

    def __init__(self) -> None:
        self._usage: dict = {}

    def ready(self) -> bool:
        return True

    def complete(self, system: str, user: str, timeout: int = 180,
                 effort: str | None = None, route_hint: str = "") -> dict | None:
        # 启发式没有模型调用，但仍有“轮/步”概念：按字符估算 token，标注为估算值。
        text = f"{system}\n{user}"
        self._usage = {"turns": 1, "steps": 1,
                       "tokensIn": max(1, len(text) // 3),
                       "tokensOut": 0, "estimated": True}
        return None

    def last_usage(self) -> dict:
        return dict(self._usage)


class _Transient(Exception):
    """可重试的中转站调用失败，code 对应 DSH retryableCodes。"""

    def __init__(self, code: str, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


def _retry_policy(runtime: dict) -> dict:
    raw = runtime.get("retryPolicy") if isinstance(runtime.get("retryPolicy"), dict) else {}
    backoff = raw.get("backoff") if isinstance(raw.get("backoff"), dict) else {}
    try:
        initial = float(backoff.get("initialDelayMs", 2000) or 2000)
    except (TypeError, ValueError):
        initial = 2000.0
    try:
        cap = float(backoff.get("maxDelayMs", 60000) or 60000)
    except (TypeError, ValueError):
        cap = 60000.0
    codes = raw.get("retryableCodes") or RETRYABLE_CODES
    return {
        "maxRetries": max(0, int(raw.get("maxRetries", 6) or 0)),
        "codes": {str(code) for code in codes},
        "initialMs": max(200.0, initial),
        "capMs": max(initial, cap),
    }


def _retry_delay(policy: dict, attempt: int, retry_after: float | None = None) -> float:
    if retry_after and retry_after > 0:
        seconds = float(retry_after)
    else:
        seconds = policy["initialMs"] / 1000.0 * (2 ** min(attempt, 6))
    return max(0.5, min(seconds, policy["capMs"] / 1000.0))


def _http_transient(error: urllib.error.HTTPError) -> _Transient:
    detail = ""
    try:
        detail = (error.read() or b"").decode("utf-8", "ignore").strip()[:400]
    except Exception:  # noqa: BLE001 - 错误体读不到就退回状态码
        detail = ""
    detail = detail or str(error)
    retry_after = None
    try:
        raw = error.headers.get("Retry-After") if error.headers else None
        if raw and str(raw).strip().replace(".", "", 1).isdigit():
            retry_after = float(raw)
    except (TypeError, ValueError):
        retry_after = None
    lowered = detail.lower()
    # 中转站没有可用渠道 / 模型名不对：重试没用，直接报配置问题。
    if "no available channel" in lowered or "model_not_found" in lowered:
        return _Transient("CONFIG", detail)
    if error.code == 429:
        return _Transient("RATE_LIMIT", detail, retry_after)
    if 500 <= error.code < 600:
        return _Transient("SERVER", f"HTTP {error.code} {detail}")
    if error.code in (408, 504):
        return _Transient("TIMEOUT", f"HTTP {error.code} {detail}")
    return _Transient("HTTP", f"HTTP {error.code} {detail}")


class _RequestLimiter:
    """每分钟请求数限流（滑动窗口）。

    中转站是 40–50 次/分钟硬限，超了直接 429/RATE_LIMIT。与其让几十个 agent
    撞上去再退避重试（抖动很大），不如在本地排队，把速率压在阈值以下。
    """

    def __init__(self, per_minute: int):
        self.per_minute = max(1, int(per_minute or 0)) if per_minute else 0
        self._lock = threading.Lock()
        self._stamps: list[float] = []
        self._penalty_until = 0.0
        self._penalty_rate = 0

    # 降速地板：再糟也要留这么多，否则线程全在 sleep，吞吐塌成 0
    PENALTY_FLOOR = 12

    def note_penalty(self, factor: float = 0.7, seconds: float = 45.0) -> None:
        """收到 429 后降速，但**有地板、有冷却、到期自动回升**。

        踩过的坑：原来 28→14→7→4 一路砍到底，几十个任务各阻塞 300 秒等配额，
        实测吞吐掉到 0.9 次/分钟，看起来像"卡死"。
        """
        with self._lock:
            base = self._penalty_rate or self.per_minute
            self._penalty_rate = max(self.PENALTY_FLOOR, int(base * factor))
            self._penalty_until = time.time() + seconds

    def effective_rate(self) -> int:
        """当前生效速率：冷却期内用降速值，冷却结束自动回到配置值。"""
        with self._lock:
            if self._penalty_until and time.time() < self._penalty_until:
                return self._penalty_rate or self.per_minute
            self._penalty_rate = 0
            return self.per_minute

    def acquire(self, timeout: float = 60.0) -> None:
        if not self.per_minute:
            return
        timeout = min(float(timeout or 60.0), 60.0)  # 绝不长时间占着线程干等
        deadline = time.time() + timeout
        while True:
            with self._lock:
                now = time.time()
                limit = self._penalty_rate if (self._penalty_until and now < self._penalty_until) \
                    else self.per_minute
                cut = now - 60
                self._stamps = [stamp for stamp in self._stamps if stamp > cut]
                if len(self._stamps) < limit:
                    self._stamps.append(now)
                    return
                wait = 60.0 - (now - self._stamps[0]) + 0.05
            if time.time() + wait > deadline:
                return  # 宁可放行也别饿死任务，最坏情况由重试策略兜底
            time.sleep(min(2.0, max(0.05, wait)))


class OpenAIRuntime(BaseRuntime):
    kind = "openai"
    label = "OpenAI 兼容"

    def __init__(self, settings: Settings):
        self.settings = settings
        self._usage: dict = {}
        self._limiter: _RequestLimiter | None = None
        self._limiter_rate = -1

    def _acquire_slot(self) -> None:
        """每次真正发请求前调用（重试也算一次请求）。"""
        try:
            rate = int(self.settings.limits.get("maxRequestsPerMinute", 40) or 0)
        except (TypeError, ValueError):
            rate = 40
        if rate != self._limiter_rate:
            self._limiter = _RequestLimiter(rate)
            self._limiter_rate = rate
        if self._limiter:
            self._limiter.acquire()

    def last_usage(self) -> dict:
        return dict(self._usage)

    def ready(self) -> bool:
        runtime = self.settings.data["runtime"]
        return bool(runtime.get("baseUrl") and runtime.get("model") and runtime.get("apiKey"))

    # -- 请求构造 -------------------------------------------------------
    @staticmethod
    def _payload(runtime: dict, system: str, user: str, effort: str | None = None,
                 drop_thinking: bool = False) -> dict:
        payload = {
            "model": runtime["model"],
            "temperature": float(runtime.get("temperature", 0.2)),
            "max_tokens": max(256, min(int(runtime.get("maxTokens") or 8192), 32768)),
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "response_format": {"type": "json_object"},
        }
        # effort 取值：None=服务端默认（思考开、强度 high）；"off"=关思考；
        # "low"/"high"/"max"=开思考并指定强度。关掉后 temperature 才生效。
        # drop_thinking：某些模型（如 MiniMax-M4）强制自适应思考、拒绝 disabled，
        # 撞到 400 后引擎会去掉 thinking/reasoning_effort 再试。
        if drop_thinking:
            return payload
        if effort == "off":
            payload["thinking"] = {"type": "disabled"}
        elif effort:
            payload["thinking"] = {"type": "enabled"}
            payload["reasoning_effort"] = effort
        else:
            configured = str(runtime.get("reasoningEffort") or "").strip()
            if configured:
                payload["reasoning_effort"] = configured
        return payload

    @staticmethod
    def _headers(runtime: dict) -> dict:
        return {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "Authorization": f"Bearer {runtime['apiKey']}",
        }

    @staticmethod
    def _open(url: str, payload: dict, headers: dict, idle_timeout: float):
        request = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            method="POST", headers=headers)
        try:
            return urllib.request.urlopen(request, timeout=idle_timeout)
        except urllib.error.HTTPError as error:
            raise _http_transient(error) from error
        except TimeoutError as error:
            raise _Transient("TIMEOUT", f"连接中转站超时：{error}") from error
        except urllib.error.URLError as error:
            raise _Transient("TRANSPORT", f"中转站连接失败：{error.reason}") from error

    def _stream(self, url: str, payload: dict, headers: dict,
                idle_timeout: float, deadline: float,
                include_usage: bool = True) -> tuple[str, dict]:
        """SSE 流式调用：逐块收 delta，空闲超时限长来自 streamIdleTimeoutMs。"""
        body = {**payload, "stream": True}
        if include_usage:
            body["stream_options"] = {"include_usage": True}
        response = self._open(url, body, headers, idle_timeout)
        parts: list[str] = []
        usage: dict = {}
        with response:
            try:
                for raw in response:
                    if time.time() > deadline:
                        raise _Transient("TIMEOUT", "模型响应超过墙钟上限")
                    line = raw.decode("utf-8", "ignore").strip()
                    if not line or line.startswith(":") or not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data:
                        continue
                    if data == "[DONE]":
                        return "".join(parts), usage
                    try:
                        chunk = json.loads(data)
                    except ValueError:
                        continue
                    if isinstance(chunk.get("usage"), dict):
                        usage = chunk["usage"]
                    for choice in chunk.get("choices") or []:
                        delta = (choice or {}).get("delta") or {}
                        piece = delta.get("content")
                        if piece:
                            parts.append(str(piece))
            except TimeoutError as error:
                raise _Transient("TIMEOUT", f"流式响应空闲超时：{error}") from error
            except (http.client.IncompleteRead, ConnectionError) as error:
                raise _Transient("STREAM_CLOSED", f"流式连接中断：{error}") from error
        if not parts:
            raise _Transient("STREAM_CLOSED", "流式连接在收到内容前关闭")
        return "".join(parts), usage

    def _call_once(self, url: str, payload: dict, headers: dict,
                   idle_timeout: float, deadline: float) -> tuple[str, dict]:
        """一次性（非流式）调用，作为中转站不支持 stream 时的退路。"""
        request = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=min(idle_timeout, 300)) as response:
                chunks: list[bytes] = []
                while True:
                    if time.time() > deadline:
                        raise _Transient("TIMEOUT", "模型响应超过墙钟上限")
                    chunk = response.read1(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
        except urllib.error.HTTPError as error:
            raise _http_transient(error) from error
        except TimeoutError as error:
            raise _Transient("TIMEOUT", f"模型响应超时：{error}") from error
        except urllib.error.URLError as error:
            raise _Transient("TRANSPORT", f"中转站连接失败：{error.reason}") from error
        except (http.client.IncompleteRead, ConnectionError) as error:
            raise _Transient("STREAM_CLOSED", f"响应读取中断：{error}") from error
        try:
            body = json.loads(b"".join(chunks).decode("utf-8", "ignore"))
        except ValueError as error:
            raise _Transient("EMPTY_RESPONSE", f"响应不是合法 JSON：{error}") from error
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as error:
            raise _Transient("EMPTY_RESPONSE", "接口响应缺少 choices[0].message.content") from error
        return (content or ""), usage

    # -- 多中转站：哪个快用哪个 ------------------------------------------
    def _candidates(self, runtime: dict) -> list[dict]:
        """设置里可配多个中转站（runtime.candidates），按实测延迟排序后使用。"""
        raw = runtime.get("candidates") or []
        out = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            base = str(item.get("baseUrl") or "").rstrip("/")
            model = str(item.get("model") or runtime.get("model") or "")
            if not base or not model:
                continue
            # 并发上限：默认 30；也可以在每个 candidate 里显式写 "maxConcurrency" 覆盖。
            default_conc = 30
            try:
                conc = int(item.get("maxConcurrency") or default_conc)
            except (TypeError, ValueError):
                conc = default_conc
            roles = item.get("roles")
            try:
                tier = int(item.get("tier") or 1)
            except (TypeError, ValueError):
                tier = 1
            out.append({"name": str(item.get("name") or base), "baseUrl": base,
                        "model": model,
                        "apiKey": str(item.get("apiKey") or runtime.get("apiKey") or ""),
                        "maxConcurrency": max(1, conc), "tier": tier,
                        "roles": [str(x) for x in roles] if isinstance(roles, list) else [],
                        "maxRequestsPerMinute": int(item.get("maxRequestsPerMinute") or 0) or None})
        return out

    def _probe(self, candidate: dict, timeout: float = 8.0, attempts: int = 2) -> float:
        """1 个 token 的探活请求，返回最快一次的毫秒延迟；全失败返回 inf。

        中转站延迟抖动很大（同一模型两次能差 1 倍），所以取两次的最小值再比较。
        """
        best = float("inf")
        for _ in range(max(1, attempts)):
            body = json.dumps({
                "model": candidate["model"],
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1, "temperature": 0, "stream": False,
            }).encode("utf-8")
            request = urllib.request.Request(
                candidate["baseUrl"] + "/chat/completions", data=body,
                headers={"Authorization": f"Bearer {candidate['apiKey']}",
                         "Content-Type": "application/json"})
            start = time.time()
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    response.read()
                best = min(best, (time.time() - start) * 1000)
            except Exception:  # noqa: BLE001
                continue
        return best

    def _ranked_candidates(self, runtime: dict) -> list[dict]:
        candidates = self._candidates(runtime)
        if not candidates:
            return []
        now = time.time()
        # 缓存的是"探测出的延迟"，不是候选对象本身。
        # 之前缓存整份对象列表，改配置（tier/并发）后最多 10 分钟不生效，
        # 表现为"改了 tier 但流量还是压在官方通道"。
        cached = getattr(self, "_cand_latency_cache", None)
        if cached and now - cached[0] < 600 \
                and set(cached[1]) == {c["name"] for c in candidates}:
            latency_map = dict(cached[1])
        else:
            latency_map = {}
            for candidate in candidates:
                latency_map[candidate["name"]] = self._probe(candidate)
            self._cand_latency_cache = (now, dict(latency_map))
        self._cand_latency = dict(latency_map)
        # 每次都用**最新的** candidates 对象（tier/并发都是现读配置），只按缓存延迟排序
        live = [dict(item, latency=latency_map.get(item["name"], float("inf")))
                for item in candidates]
        live.sort(key=lambda item: (item["latency"] == float("inf"), item["latency"]))
        return live

    def _route_name(self, candidate: dict) -> str:
        return f"{candidate.get('name')}|{candidate.get('model')}"

    def _route_sem(self, candidate: dict):
        """每个候选一个并发信号量：默认 30。"""
        import threading
        if not hasattr(self, "_route_sems"):
            self._route_sems: dict = {}
        name = self._route_name(candidate)
        sem = self._route_sems.get(name)
        if sem is None:
            sem = threading.BoundedSemaphore(int(candidate.get("maxConcurrency") or 30))
            self._route_sems[name] = sem
        return sem

    def _route_free(self, candidate: dict) -> int:
        """该通道还剩几个并发槽位（自己记账，信号量不暴露占用数）。"""
        if not hasattr(self, "_route_inflight"):
            self._route_inflight: dict = {}
        name = self._route_name(candidate)
        limit = int(candidate.get("maxConcurrency") or 30)
        return max(0, limit - int(self._route_inflight.get(name) or 0))

    def _route_enter(self, candidate: dict) -> None:
        if not hasattr(self, "_route_inflight"):
            self._route_inflight: dict = {}
        name = self._route_name(candidate)
        self._route_inflight[name] = int(self._route_inflight.get(name) or 0) + 1

    def _route_leave(self, candidate: dict) -> None:
        if not hasattr(self, "_route_inflight"):
            self._route_inflight: dict = {}
        name = self._route_name(candidate)
        self._route_inflight[name] = max(0, int(self._route_inflight.get(name) or 0) - 1)

    def _route_cool(self, candidate: dict, seconds: float = 60.0) -> None:
        """撞 429 的通道先冷却一会儿，让其它通道接住流量。"""
        if not hasattr(self, "_route_cooled"):
            self._route_cooled: dict = {}
        self._route_cooled[self._route_name(candidate)] = time.time() + seconds

    def _route_util(self, candidate: dict) -> float:
        """占用率 = 在用槽位 / 并发上限。用它分摊比用"剩余槽位"公平得多：
        30 槽的通道剩余永远多于 10 槽的，否则小通道永远轮不到。"""
        limit = max(1, int(candidate.get("maxConcurrency") or 30))
        inflight = int((getattr(self, "_route_inflight", {}) or {}).get(
            self._route_name(candidate)) or 0)
        return inflight / limit

    def _pick_candidate(self, ranked: list[dict], fallback: dict,
                        route_hint: str = "") -> dict:
        """按占用率分摊；带 route_hint 的任务优先走声明了该角色的专属通道。

        - route_hint 命中某些通道的 roles（如 commander/judge），且它们还活着 → 只在这些里挑；
        - 否则全局按占用率挑（占用率低的优先，同率取延迟低的）；
        - 撞过 429 的通道先冷却，不参与挑选。
        """
        if not ranked:
            return fallback
        cooled = getattr(self, "_route_cooled", {}) or {}
        now = time.time()

        def cool_left(item: dict) -> float:
            return max(0.0, float(cooled.get(self._route_name(item)) or 0) - now)

        usable = [item for item in ranked if cool_left(item) <= 0]
        pool = usable or ranked
        # 分层（严格版）：tier1（中转站）只要**没被冷却**就只用 tier1，
        # 槽位满了就排队等（sem.acquire 会阻塞），不许溢出到 tier2。
        # 只有 tier1 全部冷却（429/失败被冷却）时，才降级用 tier2（自有官方，最多 5 并发）。
        by_tier: dict[int, list[dict]] = {}
        for item in pool:
            by_tier.setdefault(int(item.get("tier") or 1), []).append(item)
        lowest_tier = min(by_tier) if by_tier else 1
        pool = by_tier.get(lowest_tier) or pool
        if route_hint:
            # 命中的专属通道优先；专属通道全挂时回落到通用通道
            dedicated = [item for item in pool
                         if route_hint in (item.get("roles") or [])]
            if dedicated:
                pool = dedicated
        else:
            # 通用任务优先用非专属通道；专属通道空闲时也允许用（别让 10 个槽位白空着）
            general = [item for item in pool if not (item.get("roles") or [])]
            if general and all(self._route_free(item) > 0 for item in general):
                pool = general
        latency = getattr(self, "_cand_latency", {}) or {}
        # 冷却中的通道在同一 tier 内降权：先挑没冷却的，全冷却时挑最快恢复的
        min_cool = min(cool_left(item) for item in pool)
        pool = [item for item in pool if cool_left(item) <= min_cool]
        lowest = min(round(self._route_util(item), 3) for item in pool)
        tied = [item for item in pool if round(self._route_util(item), 3) == lowest]
        if len(tied) > 1:
            # 利用率打平：轮转，避免永远压在延迟最低的那条上
            if not hasattr(self, "_route_rr"):
                self._route_rr: dict = {}
            key = ",".join(sorted(self._route_name(item) for item in tied))
            index = int(self._route_rr.get(key) or 0) % len(tied)
            self._route_rr[key] = index + 1
            return tied[index]
        return min(pool, key=lambda item: (round(self._route_util(item), 3),
                                           float(latency.get(item["name"], 1000.0) or 1000.0)))

    def _view_for(self, runtime: dict, candidate: dict) -> dict:
        merged = dict(runtime)
        merged["baseUrl"] = candidate["baseUrl"]
        merged["model"] = candidate["model"]
        if candidate.get("apiKey"):
            merged["apiKey"] = candidate["apiKey"]
        return merged

    def _limiter_for(self, candidate: dict):
        """限流按"同一个中转账号"共享：baseUrl+key 相同就是同一个池。

        每个候选可以用 maxRequestsPerMinute 覆盖全局值（中转站常有限速，如 30/分钟，
        自有通道与订阅通道各有各的额度）。
        """
        if not hasattr(self, "_limiters"):
            self._limiters: dict = {}
        key = f"{candidate.get('baseUrl')}|{candidate.get('apiKey')}"
        limiter = self._limiters.get(key)
        if limiter is None:
            try:
                rate = int(candidate.get("maxRequestsPerMinute")
                           or self.settings.limits.get("maxRequestsPerMinute", 28) or 0)
            except (TypeError, ValueError):
                rate = 28
            limiter = _RequestLimiter(rate)
            self._limiters[key] = limiter
        return limiter

    def _candidate_for(self, runtime: dict) -> dict:
        ranked = self._ranked_candidates(self.settings.data["runtime"])
        index = int(getattr(self, "_cand_index", 0) or 0)
        if not ranked:
            return {"name": "default", "baseUrl": runtime["baseUrl"],
                    "model": runtime["model"], "apiKey": runtime.get("apiKey", ""),
                    "maxConcurrency": 30}
        return ranked[min(index, len(ranked) - 1)]

    def _rotate_route(self) -> None:
        """撞限流/超时后切到下一个通道，让其它通道把请求接过去。"""
        ranked = self._ranked_candidates(self.settings.data["runtime"])
        if len(ranked) > 1:
            self._cand_index = (int(getattr(self, "_cand_index", 0) or 0) + 1) % len(ranked)

    def _runtime_view(self, runtime: dict) -> dict:
        """当前该用的 baseUrl/model：多站时取最快且存活的；失败后自动换下一个。"""
        ranked = self._ranked_candidates(runtime)
        if not ranked:
            return runtime
        index = int(getattr(self, "_cand_index", 0) or 0)
        chosen = ranked[min(index, len(ranked) - 1)]
        merged = dict(runtime)
        merged["baseUrl"] = chosen["baseUrl"]
        merged["model"] = chosen["model"]
        if chosen.get("apiKey"):
            merged["apiKey"] = chosen["apiKey"]
        return merged

    def complete(self, system: str, user: str, timeout: int = 180,
                 effort: str | None = None, route_hint: str = "") -> dict | None:
        runtime = self._runtime_view(self.settings.data["runtime"])
        policy = _retry_policy(runtime)
        timeout = max(30, int(timeout or runtime.get("timeoutSec") or 600))
        deadline = time.time() + timeout
        try:
            idle_timeout = max(30.0, float(runtime.get("streamIdleTimeoutMs") or 900000) / 1000.0)
        except (TypeError, ValueError):
            idle_timeout = 900.0
        url = runtime["baseUrl"].rstrip("/") + "/chat/completions"
        headers = self._headers(runtime)
        payload = self._payload(runtime, system, user, effort)
        use_stream = bool(runtime.get("stream", True))
        include_usage = True
        drop_thinking = False
        last: _Transient | None = None
        for attempt in range(policy["maxRetries"] + 1):
            # 每次尝试重新选路：按空闲槽位摊到各通道（429 的通道会被冷却）
            base_runtime = self.settings.data["runtime"]
            ranked = self._ranked_candidates(base_runtime)
            candidate = self._pick_candidate(ranked, self._candidate_for(base_runtime),
                                             route_hint)
            runtime = self._view_for(base_runtime, candidate)
            # 记录本次实际使用的通道，provenance/观测都用它（不是全局配置里那个）
            self.last_route = {"name": candidate.get("name"), "model": candidate.get("model"),
                               "baseUrl": candidate.get("baseUrl"),
                               "routeHint": route_hint}
            # 路由诊断：把每次选路的决策因素写进日志，出问题直接看，不用猜
            try:
                info = {
                    "pick": candidate.get("name"), "tier": candidate.get("tier"),
                    "free": {item.get("name"): self._route_free(item) for item in ranked},
                    "cooled": {item.get("name"): round(float(
                        (getattr(self, "_route_cooled", {}) or {}).get(
                            self._route_name(item)) or 0) - time.time())
                        for item in ranked},
                    "inflight": dict(getattr(self, "_route_inflight", {}) or {}),
                    "hint": route_hint,
                }
                with open(os.path.join(os.path.dirname(os.path.dirname(
                        os.path.abspath(__file__))), "route.log"), "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(info, ensure_ascii=False) + "\n")
            except Exception:  # noqa: BLE001
                pass
            url = runtime["baseUrl"].rstrip("/") + "/chat/completions"
            headers = self._headers(runtime)
            payload = self._payload(runtime, system, user, effort, drop_thinking)
            sem = self._route_sem(candidate)
            acquired = sem.acquire(timeout=max(5, min(120, timeout)))
            self._route_enter(candidate)
            try:
                # 限流按中转账号共享；并发按候选通道隔离
                limiter = self._limiter_for(candidate)
                if limiter:
                    limiter.acquire()
                if use_stream:
                    content, usage = self._stream(url, payload, headers, idle_timeout,
                                                  deadline, include_usage)
                else:
                    content, usage = self._call_once(url, payload, headers, idle_timeout, deadline)
                if not (content or "").strip():
                    raise _Transient("EMPTY_RESPONSE", "中转站返回空内容")
                self._record_usage(usage, system, user, content)
                self.last_raw = (content or "")[:4000]
                return extract_json(content)
            except _Transient as error:
                last = error
                text = str(error).lower()
                if error.code == "RATE_LIMIT":
                    # 撞到 429：该账号降速 + 这个通道冷却，下一次尝试自动换别的通道
                    limiter = self._limiter_for(candidate)
                    if limiter:
                        limiter.note_penalty()
                    self._route_cool(candidate, 20.0)
                if error.code == "HTTP" and "thinking" in text and not drop_thinking:
                    # 有些模型强制自适应思考、拒绝 thinking 参数（如 MiniMax-M4）：
                    # 去掉 thinking/reasoning_effort 再试，不消耗重试次数。
                    drop_thinking = True
                    continue
                if error.code == "HTTP" and use_stream and "stream_options" in text:
                    # 中转站不认 stream_options：去掉用量统计参数再试。
                    include_usage = False
                    continue
                if error.code == "HTTP" and use_stream and "stream" in text and "response_format" not in text:
                    # 中转站拒绝流式参数：退回一次性响应，不消耗重试次数。
                    use_stream = False
                    continue
                if error.code not in policy["codes"] or attempt >= policy["maxRetries"]:
                    raise RuntimeErrorInfo(f"OpenAI 兼容接口调用失败：{error}") from error
                delay = _retry_delay(policy, attempt, error.retry_after)
                if time.time() + delay >= deadline:
                    raise RuntimeErrorInfo(f"OpenAI 兼容接口调用失败：{error}") from error
                time.sleep(delay)
            finally:
                self._route_leave(candidate)
                if acquired:
                    sem.release()
        raise RuntimeErrorInfo(f"OpenAI 兼容接口调用失败：{last}")

    def _record_usage(self, usage: dict | None, system: str, user: str, content: str) -> None:
        usage = usage or {}
        self._usage = {
            "turns": 1, "steps": 1,
            "tokensIn": int(usage.get("prompt_tokens") or 0),
            "tokensOut": int(usage.get("completion_tokens") or 0),
            "estimated": not bool(usage),
        }
        if not usage:
            self._usage["tokensIn"] = max(1, (len(system) + len(user)) // 3)
            self._usage["tokensOut"] = max(1, len(content or "") // 3)


def _dsh_model_patch(settings: Settings, path: str) -> str | None:
    """让 DSH headless 子 agent 用 Oracle 当前选择的模型。

    headless profile 默认只有 deepseek 路由；要跑 minimax-cn 必须 insert
    llm-pi-ai 的 provider 条目，并把 agent-default-model 指过去。
    """
    runtime = settings.data.get("runtime", {}) or {}
    provider = str(runtime.get("provider") or "")
    model = str(runtime.get("model") or "")
    if provider != "minimax-cn" or not model:
        return None
    try:
        from .models import _all_providers
        data = _all_providers()[0].get(provider) or {}
    except Exception:
        data = {}
    models_cfg = []
    for item in data.get("models") or []:
        model_id = str(item.get("id") or "")
        if not model_id:
            continue
        entry = {"id": model_id, "name": str(item.get("name") or model_id)}
        if item.get("contextWindow"):
            entry["contextWindow"] = int(item["contextWindow"])
        if item.get("maxTokens"):
            entry["maxTokens"] = int(item["maxTokens"])
        models_cfg.append(entry)
    if not any(entry["id"] == model for entry in models_cfg):
        models_cfg.insert(0, {"id": model, "name": model})
    provider_cfg = {
        "displayName": "MiniMax",
        "apiKeyEnv": str(data.get("apiKeyEnv") or "MINIMAX_API_KEY"),
        "streamIdleTimeoutMs": int(data.get("streamIdleTimeoutMs") or 900000),
        "retryPolicy": {
            "mode": "normal",
            "maxRetries": 5,
            "retryableCodes": ["EMPTY_RESPONSE", "RATE_LIMIT", "SERVER",
                               "TIMEOUT", "TRANSPORT", "STREAM_CLOSED"],
            "backoff": {"initialDelayMs": 2000, "maxDelayMs": 60000},
        },
        "models": models_cfg,
    }
    patch = [
        {"insert": [{"id": "llm-pi-ai", "name": "@deepseek-ai/dsh-llm-pi-ai",
                     "config": {"providers": {provider: provider_cfg}}}]},
        {"id": "agent-default-model", "config": {"provider": provider, "model": model}},
    ]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(patch, ensure_ascii=False, indent=2))
    return path


# 【兼容】原 DSH 子进程调用（llm.py 的 DshChatModel 内部会用它），初学可跳过。
class DshRuntime(BaseRuntime):
    kind = "dsh"
    label = "DSH headless"

    def __init__(self, settings: Settings):
        self.settings = settings
        self._usage: dict = {}

    def last_usage(self) -> dict:
        return dict(self._usage)

    def ready(self) -> bool:
        dsh = self.settings.data["dsh"]
        return bool(dsh.get("nodePath") and dsh.get("dshBin")
                    and os.path.isfile(dsh["nodePath"]) and os.path.isfile(dsh["dshBin"]))

    def complete(self, system: str, user: str, timeout: int = 600,
                 effort: str | None = None) -> dict | None:
        dsh = self.settings.data["dsh"]
        prompt = (
            "你是被编排台调用的子 agent。严格按用户消息中的 JSON 契约输出，只输出 JSON。\n\n"
            f"## 系统角色\n{system}\n\n## 任务\n{user}"
        )
        env = dict(os.environ)
        try:
            from .models import credentials
            for name, value in credentials().items():
                if value and not env.get(name):
                    env[name] = value
        except Exception:
            pass
        node_dir = os.path.dirname(dsh["nodePath"])
        env["PATH"] = node_dir + os.pathsep + env.get("PATH", "")
        runs_dir = os.path.join(os.path.dirname(os.path.abspath(self.settings.path)), "runs")
        patches: list[str] = []
        try:
            from .ida_bridge import mcp_prompt_note, write_mcp_patch
            overlay = write_mcp_patch(
                self.settings, os.path.join(runs_dir, "ida-mcp.patch.yml"))
            if overlay:
                patches.append(overlay)
            prompt += mcp_prompt_note(self.settings)
        except Exception:
            pass
        model_overlay = _dsh_model_patch(self.settings, os.path.join(runs_dir, "dsh-model.patch.json"))
        if model_overlay:
            patches.append(model_overlay)
        command = [dsh["nodePath"], dsh["dshBin"], "--profile", dsh.get("profile", "headless")]
        if str(dsh["dshBin"]).lower().endswith((".cmd", ".bat")):
            command = [dsh["dshBin"], "--profile", dsh.get("profile", "headless")]
        for patch in patches:
            command += ["--patch", patch]
        command += ["--json", "--permission-mode",
                    dsh.get("permissionMode", "danger-full-access"), "-"]
        try:
            completed = subprocess.run(
                command, input=prompt, capture_output=True, text=True, encoding="utf-8",
                errors="ignore", timeout=timeout, env=env, cwd=os.getcwd(),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeErrorInfo(f"DSH headless 调用失败：{error}") from error
        final_text = ""
        steps = 0
        for line in (completed.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("type") == "tool_call":
                steps += 1
            if event.get("type") == "final":
                final_text = event.get("text") or ""
        if not final_text:
            detail = (completed.stderr or "").strip().splitlines()
            reason = detail[-1] if detail else f"exit={completed.returncode}"
            raise RuntimeErrorInfo(f"DSH headless 没有返回最终文本：{reason}")
        self._usage = {
            "turns": 1, "steps": max(1, steps),
            "tokensIn": max(1, len(prompt) // 3),
            "tokensOut": max(1, len(final_text) // 3),
            "estimated": True,
        }
        self.last_raw = (final_text or "")[:4000]
        return extract_json(final_text)


def make_runtime(settings: Settings) -> BaseRuntime:
    kind = settings.data["runtime"].get("kind", "mock")
    if kind == "openai":
        return OpenAIRuntime(settings)
    if kind == "dsh":
        return DshRuntime(settings)
    return MockRuntime()


# ---------------------------------------------------------------- FOFA 在线（可选）

class FofaClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    def ready(self) -> bool:
        fofa = self.settings.data["fofa"]
        return bool(fofa.get("liveEnabled") and fofa.get("key"))

    def search(self, query: str, size: int = 20) -> dict:
        fofa = self.settings.data["fofa"]
        qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
        params = urllib.parse.urlencode({
            "key": fofa["key"], "qbase64": qbase64, "size": size,
            "fields": "host,ip,port,protocol,title",
        })
        url = f"{fofa.get('baseUrl', 'https://fofa.info').rstrip('/')}/api/v1/search/all?{params}"
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                data = json.loads(response.read().decode("utf-8", "ignore"))
        except (urllib.error.URLError, ValueError, TimeoutError) as error:
            return {"ok": False, "error": str(error), "records": []}
        if data.get("error"):
            return {"ok": False, "error": data.get("errmsg", "FOFA 返回错误"), "records": []}
        records = []
        for row in data.get("results", []) or []:
            if not isinstance(row, list) or len(row) < 5:
                continue
            records.append({"host": row[0], "ip": row[1], "port": row[2],
                            "protocol": row[3], "title": row[4]})
        return {"ok": True, "records": records, "size": data.get("size", len(records))}

    def probe_page(self, host: str, timeout: int = 6) -> dict:
        """只做一次 GET 取状态/标题；仅在用户显式开启 pageProbe 时调用。"""
        host = str(host or "").strip()
        if not host:
            return {"ok": False, "error": "empty host"}
        if not host.startswith(("http://", "https://")):
            host = "http://" + host
        request = urllib.request.Request(host, headers={"User-Agent": "Oracle/1.0 (authorized audit)"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(32768).decode("utf-8", "ignore")
                title = ""
                match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                if match:
                    title = match.group(1).strip()[:120]
                return {"ok": True, "status": response.status, "title": title,
                        "server": response.headers.get("Server", ""),
                        "ref": host}
        except Exception as error:  # noqa: BLE001 - 抽检失败跳到下一条
            return {"ok": False, "error": str(error)[:160], "ref": host}
