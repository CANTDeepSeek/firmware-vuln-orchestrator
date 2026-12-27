"""从 DSH profile 导入模型目录，供 Oracle 选择。

DSH 把 provider/model 写在 <DSH_HOME>/profiles/<profile>/cordis.patch.yml，把密钥写在
<DSH_HOME>/.credentials.yaml（key 名是 apiKeyEnv）。这里只读取结构，
不把密钥返回给前端。

【阅读定位】和编排无关：给前端"模型下拉框"（/api/models）读 DSH 的 profile/凭证名，返回可选模型目录。
"""
from __future__ import annotations

import os
import re

DSH_HOME = os.environ.get("DSH_HOME") or os.path.join(os.path.expanduser("~"), ".dsh-data")
PROFILE = os.environ.get("DSH_PROFILE") or "web"
PATCH_PATH = os.path.join(DSH_HOME, "profiles", PROFILE, "cordis.patch.yml")
CREDS_PATH = os.path.join(DSH_HOME, ".credentials.yaml")

BUILTIN = {
    "deepseek-official": {
        "displayName": "DeepSeek 官方",
        "apiKeyEnv": "DEEPSEEK_API_KEY",
        "api": "openai-completions",
        "baseURL": "https://api.deepseek.com/v1",
        "models": [
            {"id": "deepseek-flash", "name": "deepseek-flash",
             "contextWindow": 1048576, "maxTokens": 8192},
        ],
    },
    # DSH 的 minimax-cn 条目不写 baseURL（插件内置），这里补齐 OpenAI 兼容地址。
    "minimax-cn": {
        "displayName": "MiniMax（订阅）",
        "apiKeyEnv": "MINIMAX_API_KEY",
        "api": "openai-completions",
        "baseURL": "https://api.minimaxi.com/v1",
        "models": [
            {"id": "MiniMax-M4", "name": "MiniMax-M4",
             "contextWindow": 1000000, "maxTokens": 262144},
            {"id": "MiniMax-M3.1-Flash", "name": "MiniMax-M3.1-Flash",
             "contextWindow": 1000000, "maxTokens": 131072},
            {"id": "MiniMax-M3", "name": "MiniMax-M3",
             "contextWindow": 1000000, "maxTokens": 131072},
        ],
    },
}

DEFAULT_BASE_URL = {
    "minimax-cn": "https://api.minimaxi.com/v1",
    "deepseek-official": "https://api.deepseek.com/v1",
}


def _read(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def credentials() -> dict[str, str]:
    found: dict[str, str] = {}
    for line in _read(CREDS_PATH):
        match = re.match(r"^\s*([A-Z0-9_]+):\s*(.+?)\s*$", line)
        if match:
            found[match.group(1)] = _scalar(match.group(2))
    return found


def _parse_default(lines: list[str]) -> dict:
    default = {"provider": "", "model": "", "reasoningEffort": ""}
    active = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("- id: agent-default-model"):
            active = True
            continue
        if active and stripped.startswith("- id:"):
            break
        if active:
            match = re.match(r"^\s*(provider|model|reasoningEffort):\s*(.+?)\s*$", line)
            if match:
                default[match.group(1)] = _scalar(match.group(2))
    return default


def _parse_providers(lines: list[str]) -> dict:
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "- id: llm-pi-ai":
            start = index
            break
    if start is None:
        return {}
    providers: dict[str, dict] = {}
    provider_indent = None
    current = None
    in_models = False
    in_retry = False
    in_codes = False
    in_backoff = False
    model = None
    for line in lines[start + 1:]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _indent(line)
        if provider_indent is None:
            if stripped == "providers:":
                provider_indent = indent + 2
            continue
        if indent < provider_indent:
            break
        if indent <= provider_indent + 2:
            in_retry = in_codes = in_backoff = False
        if indent == provider_indent:
            match = re.match(r"^([\w.-]+):\s*$", stripped)
            if match:
                current = {"id": match.group(1), "models": []}
                providers[current["id"]] = current
                in_models = False
                model = None
            continue
        if current is None:
            continue
        if in_retry and indent > provider_indent + 2:
            # DSH 的 retryPolicy 块：mode / maxRetries / retryableCodes / backoff
            policy = current.setdefault("retryPolicy", {})
            if indent <= provider_indent + 4:
                if stripped == "retryableCodes:":
                    in_codes, in_backoff = True, False
                elif stripped == "backoff:":
                    in_codes, in_backoff = False, True
                else:
                    match = re.match(r"^(mode|maxRetries):\s*(.+?)\s*$", stripped)
                    if match:
                        policy[match.group(1)] = _scalar(match.group(2))
                continue
            if in_codes and stripped.startswith("-"):
                policy.setdefault("retryableCodes", []).append(_scalar(stripped.lstrip("- ")))
                continue
            if in_backoff:
                match = re.match(r"^(initialDelayMs|maxDelayMs):\s*(.+?)\s*$", stripped)
                if match:
                    policy.setdefault("backoff", {})[match.group(1)] = _scalar(match.group(2))
            continue
        if indent == provider_indent + 2:
            if stripped == "models:":
                in_models = True
                continue
            if stripped == "retryPolicy:":
                current["retryPolicy"] = {}
                in_retry = True
                continue
            match = re.match(
                r"^(displayName|apiKeyEnv|api|baseURL|streamIdleTimeoutMs):\s*(.+?)\s*$",
                stripped)
            if match:
                key, value = match.group(1), _scalar(match.group(2))
                current[key] = int(value) if value.isdigit() else value
            continue
        if in_models:
            if indent == provider_indent + 4 and stripped.startswith("- id:"):
                model = {"id": _scalar(stripped.split(":", 1)[1])}
                current["models"].append(model)
                continue
            if model is not None and indent == provider_indent + 6:
                match = re.match(r"^(name|contextWindow|maxTokens):\s*(.+?)\s*$", stripped)
                if match:
                    key, value = match.group(1), _scalar(match.group(2))
                    model[key] = int(value) if value.isdigit() else value
    return providers


def _all_providers() -> tuple[dict, dict]:
    lines = _read(PATCH_PATH)
    providers = _parse_providers(lines)
    for provider_id, data in BUILTIN.items():
        providers.setdefault(provider_id, dict(data))
    for provider_id, data in providers.items():
        if not str(data.get("baseURL") or "").strip():
            fallback = DEFAULT_BASE_URL.get(provider_id) or \
                BUILTIN.get(provider_id, {}).get("baseURL", "")
            if fallback:
                data["baseURL"] = fallback
        if not data.get("models"):
            builtin_models = BUILTIN.get(provider_id, {}).get("models")
            if builtin_models:
                data["models"] = list(builtin_models)
    return providers, _parse_default(lines)


def catalog(settings=None) -> dict:
    providers, default = _all_providers()
    keys = credentials()
    models_out = []
    provider_out = []
    for provider_id, data in providers.items():
        api_key = keys.get(str(data.get("apiKeyEnv", "")), "")
        provider_out.append({
            "id": provider_id,
            "label": data.get("displayName") or provider_id,
            "api": data.get("api", "openai-completions"),
            "baseURL": data.get("baseURL", ""),
            "apiKeyEnv": data.get("apiKeyEnv", ""),
            "ready": bool(api_key),
            "keyMasked": (api_key[:4] + "…" + api_key[-4:]) if len(api_key) >= 12 else ("已配置" if api_key else ""),
        })
        for model in data.get("models", []):
            model_id = str(model.get("id", ""))
            if not model_id:
                continue
            models_out.append({
                "provider": provider_id,
                "providerLabel": data.get("displayName") or provider_id,
                "id": model_id,
                "name": model.get("name") or model_id,
                "contextWindow": int(model.get("contextWindow") or 0),
                "maxTokens": int(model.get("maxTokens") or 0),
                "ready": bool(api_key),
                "api": data.get("api", "openai-completions"),
            })
    runtime = (settings.data.get("runtime") if settings else {}) or {}
    selected = {
        "provider": str(runtime.get("provider") or default.get("provider") or ""),
        "model": str(runtime.get("model") or default.get("model") or ""),
        "reasoningEffort": str(runtime.get("reasoningEffort") or default.get("reasoningEffort") or ""),
    }
    if not any(item["provider"] == selected["provider"] and item["id"] == selected["model"]
               for item in models_out):
        ready = next((item for item in models_out if item["ready"]), None)
        if ready:
            selected = {"provider": ready["provider"], "model": ready["id"],
                        "reasoningEffort": selected["reasoningEffort"]}
    return {
        "source": PATCH_PATH if os.path.isfile(PATCH_PATH) else "builtin",
        "dshHome": DSH_HOME,
        "profile": PROFILE,
        "providers": provider_out,
        "models": models_out,
        "selected": selected,
    }


RETRYABLE_CODES = ("EMPTY_RESPONSE", "RATE_LIMIT", "SERVER", "TIMEOUT",
                   "TRANSPORT", "STREAM_CLOSED")


def _as_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_policy(raw: dict | None) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    backoff = raw.get("backoff") if isinstance(raw.get("backoff"), dict) else {}
    return {
        "mode": str(raw.get("mode") or "normal"),
        "maxRetries": _as_int(raw.get("maxRetries"), 6),
        "retryableCodes": [str(code) for code in (raw.get("retryableCodes") or RETRYABLE_CODES)],
        "backoff": {
            "initialDelayMs": _as_int(backoff.get("initialDelayMs"), 2000),
            "maxDelayMs": _as_int(backoff.get("maxDelayMs"), 60000),
        },
    }


def resolve_selection(provider: str, model: str) -> dict:
    providers, _ = _all_providers()
    data = providers.get(provider)
    if not data:
        raise ValueError(f"未知 provider：{provider}")
    if data.get("api", "openai-completions") != "openai-completions":
        raise ValueError(f"暂不支持 {data.get('api')} 协议")
    model_meta = next((item for item in data.get("models", [])
                       if str(item.get("id")) == model), None)
    if not model_meta:
        raise ValueError(f"provider {provider} 下没有模型 {model}")
    key = credentials().get(str(data.get("apiKeyEnv", "")), "")
    if not key:
        raise ValueError(f"缺少密钥环境变量 {data.get('apiKeyEnv')}")
    return {
        "provider": provider,
        "baseURL": data.get("baseURL", ""),
        "model": model,
        "apiKey": key,
        "apiKeyEnv": data.get("apiKeyEnv", ""),
        "maxTokens": int(model_meta.get("maxTokens") or 4096),
        "contextWindow": int(model_meta.get("contextWindow") or 0),
        "reasoningEffort": "",
        # 中转站行为配置：跟 DSH profile 里的 provider 条目保持一致
        "stream": True,
        "streamIdleTimeoutMs": _as_int(data.get("streamIdleTimeoutMs"), 900000),
        "retryPolicy": _normalize_policy(data.get("retryPolicy")),
    }


def apply_selection(settings, provider: str, model: str) -> dict:
    chosen = resolve_selection(provider, model)
    runtime = settings.data.setdefault("runtime", {})
    runtime.update({
        "kind": "openai",
        "baseUrl": chosen["baseURL"],
        "model": chosen["model"],
        "apiKey": chosen["apiKey"],
        "provider": chosen["provider"],
        "apiKeyEnv": chosen["apiKeyEnv"],
        "maxTokens": chosen["maxTokens"],
        "contextWindow": chosen["contextWindow"],
        "stream": chosen["stream"],
        "streamIdleTimeoutMs": chosen["streamIdleTimeoutMs"],
        "retryPolicy": chosen["retryPolicy"],
    })
    settings.save()
    return chosen
