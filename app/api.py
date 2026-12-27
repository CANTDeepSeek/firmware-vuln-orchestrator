"""本地 HTTP API + 静态前端 + SSE。只用标准库，双击即可跑。

【这一层是"传声筒"，不做业务】
- Handler（继承 BaseHTTPRequestHandler）接 HTTP 请求：GET 读数据、POST 写数据；
- 每个路径倒给 Api 类的方法（或直接调 engine.xxx）；
- Api 再把活交给 engine / db / settings，把结果序列化成 JSON 返回；
- 前端（web/app.js）轮询 /view 拿全量视图、SSE 拿事件流、POST 命令。
看这个文件主要看两件事：① 路由表（哪个 URL 对应哪个 engine 方法，见 Handler.do_GET /
do_POST 里的一串 re.fullmatch）② 错误怎么转成 HTTP 状态码（ValueError→400/409…）。
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import sys
import time
import traceback
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import scan
from .domain import APP_NAME, APP_VERSION, PHASE_LABEL, new_id, now_iso, parse_json
from .runtime import make_runtime

MAX_BODY = 2 * 1024 * 1024
STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}


class Api:
    def __init__(self, db, engine, settings, web_dir: str):
        self.db = db
        self.engine = engine
        self.settings = settings
        self.web_dir = web_dir
        self.started = time.time()

    # ------------------------------------------------------------------ targets
    def list_targets(self) -> dict:
        rows = self.db.query("SELECT * FROM targets ORDER BY created_at DESC")
        active = self.settings.data.get("ui", {}).get("activeTargetId", "")
        targets = [self.engine._target_view(row) for row in rows]
        if targets and active not in {t["id"] for t in targets}:
            active = targets[0]["id"]
        return {"targets": targets, "activeTargetId": active or ""}

    def create_target(self, payload: dict) -> dict:
        brand = str(payload.get("brand", "")).strip()
        if not brand:
            raise ValueError("品牌必填")
        artifacts_dir = str(payload.get("artifactsDir", "") or "").strip()
        binary_path = str(payload.get("binaryPath", "") or "").strip()
        if not artifacts_dir and not binary_path:
            from .paths import resolve_root
            artifacts_dir = resolve_root(self.settings, brand,
                                         str(payload.get("model", "") or "")) or ""
        summary = scan.summarize_artifacts(artifacts_dir) if artifacts_dir else {
            "root": "", "exists": False, "files": 0, "sourceFiles": 0, "json": 0,
            "jsonl": 0, "firmware": 0, "sourceDirs": 0, "sample": [],
            "notes": ["未填制品目录：侦察只能依据公开情报。"],
        }
        target = {
            "id": new_id("tgt"), "brand": brand,
            "model": str(payload.get("model", "") or "").strip(),
            "version": str(payload.get("version", "") or "").strip(),
            "notes": str(payload.get("notes", "") or "").strip()[:2000],
            "artifacts_dir": artifacts_dir,
            "binary_path": binary_path,
            "artifact_summary": summary,
            "created_at": now_iso(),
        }
        self.db.insert("targets", target, json_fields=("artifact_summary",))
        self.settings.update({"ui": {"activeTargetId": target["id"]}})
        data = self.list_targets()
        data["target"] = self.engine._target_view(
            self.db.one("SELECT * FROM targets WHERE id = ?", (target["id"],)))
        return data

    # ------------------------------------------------------------------ settings
    def update_settings(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("设置必须是对象")
        self.settings.update(payload)
        # 提示词记录上限改动后立刻生效（不用重启）
        try:
            limits = (self.settings.data.get("limits") or {})
            if "promptLogMax" in limits:
                from . import promptlog
                promptlog.configure(limit=int(limits.get("promptLogMax") or 100))
        except Exception:  # noqa: BLE001
            pass
        return self.settings.public()

    # ---- 模型接口的「探测 / 测试」：给设置弹窗用，不写盘 ----
    def _runtime_merged(self, payload: dict | None) -> dict:
        """把表单里临时填的值合并到已保存的 runtime 上；空值不覆盖已保存的。"""
        rt = dict(self.settings.data.get("runtime") or {})
        for key in ("kind", "baseUrl", "model", "apiKey", "api"):
            value = (payload or {}).get(key)
            if value is not None and str(value).strip() != "":
                rt[key] = str(value).strip()
        return rt

    def probe_models(self, payload: dict) -> dict:
        """GET {baseUrl}/models 拉上游模型列表（只探测，不改配置）。"""
        rt = self._runtime_merged(payload)
        base = str(rt.get("baseUrl") or "").strip().rstrip("/")
        key = str(rt.get("apiKey") or "").strip()
        if not base:
            raise ValueError("缺少 API 地址（baseUrl）")
        started = time.time()
        req = urllib.request.Request(
            base + "/models",
            headers={"Authorization": "Bearer " + key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", "ignore")[:300]
            except Exception:  # noqa: BLE001
                pass
            return {"ok": False, "error": f"HTTP {exc.code} {exc.reason} {body}".strip(),
                    "latencyMs": int((time.time() - started) * 1000)}
        except Exception as exc:  # noqa: BLE001 - 网络类异常原样告知前端
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "latencyMs": int((time.time() - started) * 1000)}
        items = data.get("data") if isinstance(data, dict) else data
        models = sorted({str(item.get("id")) for item in (items or [])
                         if isinstance(item, dict) and item.get("id")})
        return {"ok": True, "models": models, "count": len(models),
                "latencyMs": int((time.time() - started) * 1000)}

    def test_runtime(self, payload: dict) -> dict:
        """按表单/已存配置发一条最小 chat 请求，验证 baseUrl + key + model 是否真能通。"""
        rt = self._runtime_merged(payload)
        kind = str(rt.get("kind") or "openai")
        started = time.time()
        if kind in ("mock", "heuristic", "offline", ""):
            return {"ok": True, "kind": "mock", "note": "离线 mock 运行时，无需连接",
                    "latencyMs": 0}
        if kind == "dsh":
            return {"ok": False, "error": "dsh 运行时不走 OpenAI 兼容接口，请用「test」验证或切到 openai",
                    "latencyMs": 0}
        base = str(rt.get("baseUrl") or "").strip().rstrip("/")
        key = str(rt.get("apiKey") or "").strip()
        model = str(rt.get("model") or "").strip()
        if not base:
            raise ValueError("缺少 API 地址（baseUrl）")
        if not model:
            raise ValueError("缺少模型名（model）")
        body = {
            "model": model,
            "messages": [{"role": "user", "content": "只回复两个字：收到"}],
            "max_tokens": 16,
            "stream": False,
            "temperature": 0,
        }
        req = urllib.request.Request(
            base + "/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={"Authorization": "Bearer " + key,
                     "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                data = json.loads(resp.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as exc:
            err = ""
            try:
                err = exc.read().decode("utf-8", "ignore")[:400]
            except Exception:  # noqa: BLE001
                pass
            return {"ok": False, "model": model, "error": f"HTTP {exc.code} {exc.reason} {err}".strip(),
                    "latencyMs": int((time.time() - started) * 1000)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "model": model, "error": f"{type(exc).__name__}: {exc}",
                    "latencyMs": int((time.time() - started) * 1000)}
        reply = ""
        try:
            reply = str(data["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError):
            return {"ok": False, "model": model,
                    "error": "返回结构不符合 OpenAI chat completions：" + json.dumps(data, ensure_ascii=False)[:200],
                    "latencyMs": int((time.time() - started) * 1000)}
        return {"ok": True, "model": model, "reply": reply[:80],
                "latencyMs": int((time.time() - started) * 1000)}

    # ------------------------------------------------------------------ reports
    def report(self, eid: str) -> dict:
        from .domain import now_iso as _now
        config = self.engine._config(eid)
        if not config.get("reportPath") or not os.path.isfile(config["reportPath"]):
            from . import report as report_mod
            built = report_mod.build(self.engine, eid)
            config = self.engine._config(eid)
            return {"markdown": built["markdown"], "html": built["html"],
                    "generatedAt": _now(), "path": config.get("reportPath", "")}
        with open(config["reportPath"], "r", encoding="utf-8") as handle:
            markdown = handle.read()
        html_path = config.get("reportHtml", "")
        html_text = ""
        if html_path and os.path.isfile(html_path):
            with open(html_path, "r", encoding="utf-8") as handle:
                html_text = handle.read()
        return {"markdown": markdown, "html": html_text,
                "generatedAt": config.get("reportAt", ""), "path": config["reportPath"]}

    def report_file(self, eid: str, kind: str) -> tuple[str, str, str]:
        config = self.engine._config(eid)
        key = "reportPath" if kind == "md" else "reportHtml"
        path = config.get(key, "")
        if not path or not os.path.isfile(path):
            from . import report as report_mod
            report_mod.build(self.engine, eid)
            config = self.engine._config(eid)
            path = config.get(key, "")
        content_type = ("text/markdown; charset=utf-8" if kind == "md"
                        else "text/html; charset=utf-8")
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(), content_type, os.path.basename(path)


class Handler(BaseHTTPRequestHandler):
    server_version = f"Oracle/{APP_VERSION}"
    protocol_version = "HTTP/1.1"
    api: Api

    # ------------------------------------------------------------------ plumbing
    def log_message(self, fmt, *args):  # noqa: A003 - quiet by default
        if args and str(args[0]).startswith("4"):
            super().log_message(fmt, *args)

    def _send(self, status: int, body: bytes, content_type: str,
              extra: dict | None = None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # 前端轮询/刷新/关标签页时会主动断连，不是服务端故障。
            self.close_connection = True

    def _json(self, data, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, code: str, message: str) -> None:
        self._json({"error": {"code": code, "message": message}}, status)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError as error:
            raise ValueError(f"JSON 解析失败：{error}") from error
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    # ------------------------------------------------------------------ routing
    # 【路由入口】GET 请求先进 do_GET → 有 /api/ 前缀的去 _api_get 查表；
    # 其余当静态文件发出去（web/ 目录）。POST 同理走 do_POST → _api_post。
    def do_GET(self):  # noqa: N802
        path, _, query = self.path.partition("?")
        try:
            if path.startswith("/api/"):
                return self._api_get(path, query)
            return self._static(path)
        except Exception as error:  # noqa: BLE001
            self._handle_error(error)

    def do_HEAD(self):  # noqa: N802
        return self.do_GET()

    def do_POST(self):  # noqa: N802
        path, _, _query = self.path.partition("?")
        try:
            payload = self._body()
            return self._api_post(path, payload)
        except Exception as error:  # noqa: BLE001
            self._handle_error(error)

    def _handle_error(self, error: Exception) -> None:
        if isinstance(error, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                              ConnectionError)):
            self.close_connection = True
            return
        if isinstance(error, ValueError):
            self._error(400, "BAD_REQUEST", str(error))
        elif isinstance(error, KeyError):
            self._error(404, "NOT_FOUND", str(error).strip("'"))
        elif isinstance(error, PermissionError):
            self._error(403, "FORBIDDEN", str(error))
        else:
            traceback.print_exc()
            self._error(500, "INTERNAL", f"{type(error).__name__}: {error}")

    # ------------------------------------------------------------------ API GET
    # 【GET 路由表】读接口：view（前端轮询的主接口）、report、events/stream（SSE）、
    # tree、functions、code、files、kb… 每个分支只做参数校验 → 调 api.engine.xxx。
    def _api_get(self, path: str, query: str) -> None:
        api = self.api
        if path == "/api/health":
            runtime = make_runtime(api.settings)
            return self._json({
                "ok": True, "version": APP_VERSION, "name": APP_NAME,
                "uptimeSec": int(time.time() - api.started),
                "runtime": {"kind": runtime.kind, "ready": runtime.ready()},
            })
        if path == "/api/settings":
            return self._json(api.settings.public())
        if path == "/api/models":
            from .models import catalog
            return self._json(catalog(api.settings))
        if path == "/api/targets":
            return self._json(api.list_targets())
        if path == "/api/prompts":
            # 提示词发送记录：列表（不含 system/user 全文，只给字数与元信息）
            from . import promptlog
            return self._json(promptlog.summaries())
        if path == "/api/usage":
            # token 用量汇总（成本控制）：?eid=xxx 时附带该运行的累计
            from . import usage as usage_mod
            params = parse_qs(query or "")
            eid = str((params.get("eid") or [""])[0] or "").strip()
            return self._json(usage_mod.summary(eid))
        match = re.fullmatch(r"/api/prompts/(\d+)", path)
        if match:
            from . import promptlog
            item = promptlog.get(int(match.group(1)))
            if not item:
                raise KeyError("prompt not found")
            return self._json(item)
        if path == "/api/ida/status":
            from .ida_bridge import IdaService
            refresh = "refresh=1" in (query or "")
            return self._json(IdaService(api.settings).status(force=refresh))

        match = re.fullmatch(r"/api/engagements/([^/]+)/view", path)
        if match:
            params = parse_qs(query or "")
            compact = (params.get("compact") or ["0"])[0] in ("1", "true", "yes")
            return self._json(api.engine.view(match.group(1), compact=compact))
        match = re.fullmatch(r"/api/engagements/([^/]+)/tree", path)
        if match:
            params = parse_qs(query)
            return self._json(api.engine.call_tree(
                match.group(1),
                (params.get("file") or [""])[0],
                (params.get("name") or [""])[0],
                int((params.get("depth") or ["3"])[0] or 3)))
        match = re.fullmatch(r"/api/engagements/([^/]+)/code/search", path)
        if match:
            params = parse_qs(query)
            q = (params.get("q") or [""])[0]
            return self._json({"ok": True, "results": api.engine.code_search(match.group(1), q)})
        match = re.fullmatch(r"/api/engagements/([^/]+)/functions", path)
        if match:
            params = parse_qs(query or "")
            data = api.engine.file_functions(
                match.group(1),
                file=(params.get("file") or [""])[0],
                query=(params.get("q") or [""])[0],
                limit=max(1, min(6000, int((params.get("limit") or ["300"])[0] or 300))))
            return self._json({"ok": True, "total": data["total"],
                               "shown": data["shown"], "functions": data["functions"]})
        match = re.fullmatch(r"/api/engagements/([^/]+)/code", path)
        if match:
            params = parse_qs(query)
            file = (params.get("file") or [""])[0]
            name = (params.get("name") or [""])[0]
            return self._json(api.engine.code_function(match.group(1), file, name))
        match = re.fullmatch(r"/api/engagements/([^/]+)/files", path)
        if match:
            params = parse_qs(query)
            return self._json(api.engine.file_inventory(
                match.group(1),
                kind=(params.get("kind") or [""])[0],
                query=(params.get("q") or [""])[0],
                refresh=(params.get("refresh") or [""])[0] == "1",
                limit=max(1, min(3000, int((params.get("limit") or ["400"])[0] or 400)))))
        match = re.fullmatch(r"/api/engagements/([^/]+)/file", path)
        if match:
            params = parse_qs(query)
            return self._json(api.engine.read_project_file(
                match.group(1), (params.get("path") or [""])[0]))
        match = re.fullmatch(r"/api/engagements/([^/]+)/materialize", path)
        if match:
            # 把链里引用到的函数全部算好入库，之后点开纯读库
            return self._json(api.engine.materialize_code(match.group(1), only_missing=True))
        match = re.fullmatch(r"/api/engagements/([^/]+)/kb", path)
        if match:
            # 按需重建人可读知识库（入口表/链路/缺口），返回文件路径。
            file_path = api.engine._write_kb(match.group(1))
            return self._json({"ok": True, "path": file_path})
        match = re.fullmatch(r"/api/engagements/([^/]+)/events", path)
        if match:
            params = parse_qs(query)
            after = int((params.get("after") or ["0"])[0])
            events = api.db.events_after(match.group(1), after)
            last = events[-1]["id"] if events else after
            return self._json({"events": events, "lastId": last})
        match = re.fullmatch(r"/api/engagements/([^/]+)/stream", path)
        if match:
            return self._stream(match.group(1))
        match = re.fullmatch(r"/api/engagements/([^/]+)/report(?:\.(md|html))?", path)
        if match:
            eid, kind = match.group(1), match.group(2)
            if kind:
                text, content_type, filename = api.report_file(eid, kind)
                return self._send(200, text.encode("utf-8"), content_type, {
                    "Content-Disposition": f'inline; filename="{filename}"'})
            return self._json(api.report(eid))
        return self._error(404, "NOT_FOUND", f"未知接口：{path}")

    # ------------------------------------------------------------------ API POST
    # 【POST 路由表】写接口：targets、engagements、start/pause/resume、message、command…
    # 真正的业务都在 engine 里，这里只是把 URL 翻成 engine 方法调用。
    def _api_post(self, path: str, payload: dict) -> None:
        api = self.api
        if path == "/api/settings":
            return self._json(api.update_settings(payload))
        if path == "/api/prompts/clear":
            from . import promptlog
            promptlog.clear()
            return self._json({"ok": True})
        if path == "/api/models/probe":
            return self._json(api.probe_models(payload))
        if path == "/api/runtime/test":
            return self._json(api.test_runtime(payload))
        if path == "/api/models/select":
            from .models import apply_selection
            provider = str(payload.get("provider", "") or "").strip()
            model = str(payload.get("model", "") or "").strip()
            apply_selection(api.settings, provider, model)
            public = api.settings.public()
            return self._json({"ok": True, "selected": {"provider": provider, "model": model},
                               "runtime": public.get("runtime", {})})
        if path == "/api/targets":
            return self._json(api.create_target(payload))
        if path == "/api/targets/intake":
            from .intake import extract
            from .paths import resolve_root
            text = str(payload.get("text", "") or "").strip()
            result = extract(text, settings=api.settings,
                             use_llm=bool(payload.get("useLLM", True)))
            draft = result["draft"]
            if not draft.get("artifactsDir") and not draft.get("binaryPath"):
                root = resolve_root(api.settings, draft.get("brand", ""), draft.get("model", ""))
                if root:
                    draft["artifactsDir"] = root
                    result["warnings"].append(f"未指定路径，使用默认研究目录：{root}")
                    result["confidence"] = min(1.0, round(result["confidence"] + 0.1, 2))
                else:
                    configured = api.settings.data.get("paths", {}).get("defaultRoot", "")
                    default_hint = configured or r"D:\VulnResearch"
                    result["warnings"].append(f"未指定路径，且默认目录不存在：{default_hint}")
            if payload.get("create"):
                created = api.create_target(draft)
                created["draft"] = result
                return self._json(created)
            return self._json(result)
        if path == "/api/engagements":
            target_id = payload.get("targetId") or api.list_targets()["activeTargetId"]
            if not target_id:
                raise ValueError("没有目标：请先创建分析目标")
            mode = payload.get("mode", "auto")
            view = api.engine.create_engagement(target_id, mode)
            return self._json(view)

        match = re.fullmatch(r"/api/engagements/([^/]+)/tree/mark", path)
        if match:
            items = payload.get("items") or []
            return self._json({"ok": True, **api.engine.call_tree_mark(match.group(1), items)})
        match = re.fullmatch(r"/api/engagements/([^/]+)/code/annotate", path)
        if match:
            return self._json({"ok": True, **api.engine.code_annotate(
                match.group(1), str(payload.get("file", "")), str(payload.get("name", "")),
                str(payload.get("alias", "")), str(payload.get("comment", "")))})
        match = re.fullmatch(r"/api/engagements/([^/]+)/chains/([^/]+)/controllability", path)
        if match:
            try:
                return self._json(api.engine.trace_chain(match.group(1), match.group(2)))
            except ValueError as error:
                return self._error(404, "CHAIN_NOT_FOUND", str(error))
        match = re.fullmatch(r"/api/engagements/([^/]+)/(start|pause|resume)", path)
        if match:
            eid, action = match.groups()
            view = getattr(api.engine, action)(eid)
            return self._json(view)
        match = re.fullmatch(r"/api/engagements/([^/]+)/message", path)
        if match:
            result = api.engine.handle_message(match.group(1), str(payload.get("text", "")))
            view = result["view"]
            last = view["messages"][-1] if view.get("messages") else None
            return self._json({"reply": result["reply"], "message": last, "view": view,
                               "actions": result.get("actions") or [],
                               "effects": result.get("effects") or {}})
        match = re.fullmatch(r"/api/engagements/([^/]+)/command", path)
        if match:
            action = str(payload.get("action", ""))
            if not action:
                raise ValueError("缺少 action")
            try:
                result = api.engine.command(match.group(1), action, payload.get("params") or {})
            except ValueError as error:
                return self._error(409, "COMMAND_REJECTED", str(error))
            return self._json(result)
        return self._error(404, "NOT_FOUND", f"未知接口：{path}")

    # ------------------------------------------------------------------ SSE
    def _stream(self, eid: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True
        try:
            self._sse_write({"type": "snapshot",
                             "payload": self.api.engine.view(eid, compact=True)})
            last = 0
            last_beat = time.time()
            while True:
                events = self.api.db.events_after(eid, last, 200)
                for event in events:
                    self._sse_write(event)
                    last = event["id"]
                if time.time() - last_beat > 15:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    last_beat = time.time()
                time.sleep(0.8)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _sse_write(self, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False)
        self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
        self.wfile.flush()

    # ------------------------------------------------------------------ static
    def _static(self, path: str) -> None:
        if path in ("/", ""):
            path = "/index.html"
        relative = path.lstrip("/")
        base = os.path.abspath(self.api.web_dir)
        candidate = os.path.abspath(os.path.join(base, relative))
        if not candidate.startswith(base + os.sep) and candidate != base:
            return self._error(403, "FORBIDDEN", "路径越界")
        if not os.path.isfile(candidate):
            return self._error(404, "NOT_FOUND", f"文件不存在：{relative}")
        extension = os.path.splitext(candidate)[1].lower()
        content_type = STATIC_TYPES.get(extension) or mimetypes.guess_type(candidate)[0] or \
            "application/octet-stream"
        with open(candidate, "rb") as handle:
            body = handle.read()
        self._send(200, body, content_type,
                   {"Cache-Control": "no-cache"} if extension in (".html", ".js", ".css") else {})


def parse_qs(query: str) -> dict:
    from urllib.parse import unquote_plus
    result: dict[str, list[str]] = {}
    for part in (query or "").split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        result.setdefault(unquote_plus(key), []).append(unquote_plus(value))
    return result


def serve(host: str, port: int, db, engine, settings, web_dir: str) -> ThreadingHTTPServer:
    handler = type("NasHunterHandler", (Handler,), {"api": Api(db, engine, settings, web_dir)})
    server = QuietServer((host, port), handler)
    server.daemon_threads = True
    return server


class QuietServer(ThreadingHTTPServer):
    """浏览器关闭标签页会重置 SSE/keep-alive 连接，这是正常现象，不要刷 traceback。"""

    daemon_threads = True

    def handle_error(self, request, client_address):  # noqa: D401
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)
