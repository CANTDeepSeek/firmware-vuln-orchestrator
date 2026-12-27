"""HTTP API 冒烟：启动 server.py，走一遍建档→创建任务→启动→轮询→报告→指令→对话。

【阅读定位】想看"前端/curl 怎么调后端"就看这里的请求序列。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8796
BASE = f"http://127.0.0.1:{PORT}"
FAILURES: list[str] = []


def check(cond: bool, msg: str) -> None:
    if cond:
        print(f"  [ok] {msg}")
    else:
        print(f"  [FAIL] {msg}")
        FAILURES.append(msg)


def call(method: str, path: str, payload: dict | None = None, timeout: float = 30):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
        ctype = resp.headers.get("Content-Type", "")
        if "json" in ctype:
            return json.loads(body)
        return body


def call_error(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    try:
        call(method, path, payload)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read().decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return error.code, {}
    return 0, {}


def main() -> int:
    work = tempfile.mkdtemp(prefix="oracle-lg-api-")
    data_dir = os.path.join(work, "data")
    runs_dir = os.path.join(work, "runs")
    settings_path = os.path.join(work, "settings.json")
    # 冒烟测试显式用离线 mock 运行时（新规则下真实模型失败会暂停并提示，不再静默回退规则）
    with open(settings_path, "w", encoding="utf-8") as handle:
        json.dump({"runtime": {"kind": "mock"}}, handle)
    python = os.path.join(ROOT, ".venv", "Scripts", "python.exe")
    if not os.path.isfile(python):
        python = sys.executable
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.Popen(
        [python, os.path.join(ROOT, "server.py"), "--port", str(PORT),
         "--data-dir", data_dir, "--runs-dir", runs_dir, "--settings", settings_path],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    try:
        health = None
        for _ in range(80):
            time.sleep(0.5)
            try:
                health = call("GET", "/api/health", timeout=2)
                break
            except Exception:  # noqa: BLE001
                continue
        if not health or not health.get("ok"):
            print("health failed", health)
            try:
                print(proc.stdout.read(2000).decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                pass
            return 1
        print("health:", health)
        index = call("GET", "/")
        check("html" in index.lower(), "静态首页返回 HTML")
        sample = os.path.join(ROOT, "samples", "lab-artifacts")
        created = call("POST", "/api/targets", {
            "brand": "DemoNAS", "model": "LAB-1000", "version": "1.0.0",
            "notes": "api smoke", "artifactsDir": sample})
        tid = created["target"]["id"]
        check(bool(tid), f"建档成功：{tid}")
        view = call("POST", "/api/engagements", {"targetId": tid, "mode": "auto"})
        eid = view["engagement"]["id"]
        check(view["engagement"]["status"] == "idle" and view["engagement"]["phase"] == "intake",
              f"新建任务 idle/intake：{eid}")
        call("POST", f"/api/engagements/{eid}/start")
        deadline = time.time() + 90
        v = view
        while time.time() < deadline:
            time.sleep(0.4)
            v = call("GET", f"/api/engagements/{eid}/view")
            if v["engagement"]["status"] in ("done", "paused"):
                break
        print("final:", v["engagement"]["status"], v["engagement"]["phase"],
              "chains:", len(v["chains"]), "gates:", [(g["id"], g["status"]) for g in v["gates"]])
        check(v["engagement"]["status"] == "done",
              "流水线完成：" + str(v["engagement"].get("blockedReason")))
        check(all(g["status"] in ("pass", "forced") for g in v["gates"]), "G0–G5 全过")
        check(v["report"]["available"] is True, "view.report.available = true")
        check(os.path.isfile(v["report"]["path"] or ""), "报告文件存在")
        report = call("GET", f"/api/engagements/{eid}/report")
        check("## 0. 执行摘要" in report.get("markdown", ""), "报告 markdown 含摘要")
        html = call("GET", f"/api/engagements/{eid}/report.html")
        check("<html" in html.lower() or "<!doctype" in html.lower(), "报告 HTML 可读")
        events = call("GET", f"/api/engagements/{eid}/events?after=0")
        check(len(events.get("events", [])) > 0, f"事件流 {len(events.get('events', []))} 条")
        usage_info = call("GET", f"/api/usage?eid={eid}")
        check(all(k in usage_info for k in ("total", "today", "lastHour", "engagement",
                                             "byModel", "byKind", "recent")),
              f"usage 接口结构完整：total={usage_info.get('total')}")
        funcs = call("GET", f"/api/engagements/{eid}/functions?limit=50")
        check(funcs.get("total", 0) > 0, f"functions 接口 total={funcs.get('total')}")
        files = call("GET", f"/api/engagements/{eid}/files?limit=20")
        check(files.get("total", 0) > 0, f"files 接口 total={files.get('total')}")
        code = call("GET", f"/api/engagements/{eid}/code?file=source/portal/session.c&name=restore_session")
        check(bool(code.get("code")), "code 接口返回函数体")
        tree = call("GET", f"/api/engagements/{eid}/tree?file=source/portal/session.c&name=restore_session")
        check(isinstance(tree.get("nodes"), list), "tree 接口可调用")
        kb = call("GET", f"/api/engagements/{eid}/kb")
        check(bool(kb.get("ok")) and os.path.isfile(kb.get("path", "")), "kb 导出成功")
        msg = call("POST", f"/api/engagements/{eid}/message", {"text": "看一下进度"})
        check(bool(msg.get("reply")), f"对话接口回复：{str(msg.get('reply'))[:30]}")
        check(msg["view"]["engagement"]["status"] == "done", "对话后状态仍为 done")
        # 指令：人工放行 + 未知指令
        forced = call("POST", f"/api/engagements/{eid}/command", {
            "action": "gate.force", "params": {"gate": "G2", "reason": "api 放行测试"}})
        check("G2" in (forced["engagement"].get("forcedGates") or []), "gate.force 写入 forcedGates")
        status, body = call_error("POST", f"/api/engagements/{eid}/command",
                                  {"action": "no.such.action"})
        check(status == 409 and body.get("error", {}).get("code") == "COMMAND_REJECTED",
              f"未知指令被拒绝：{status} {body.get('error', {}).get('code')}")
        # manual 模式：等待人工推进
        mv = call("POST", "/api/engagements", {"targetId": tid, "mode": "manual"})
        meid = mv["engagement"]["id"]
        call("POST", f"/api/engagements/{meid}/start")
        deadline = time.time() + 60
        mv = {}
        while time.time() < deadline:
            time.sleep(0.4)
            mv = call("GET", f"/api/engagements/{meid}/view")
            eng = mv["engagement"]
            if eng["status"] == "paused" and eng.get("awaitingManual"):
                break
        eng = mv["engagement"]
        check(eng["status"] == "paused" and (eng.get("awaitingManual") or {}).get("gate") == "G1",
              f"manual 模式停在 G1 等待推进：{eng.get('awaitingManual')}")
        check(any(i.get("action") == "phase.advance" for i in mv.get("intents") or []),
              f"intents 给出推进建议：{[i.get('action') for i in mv.get('intents') or []]}")
        call("POST", f"/api/engagements/{meid}/command", {"action": "phase.advance"})
        deadline = time.time() + 60
        mv2 = {}
        while time.time() < deadline:
            time.sleep(0.4)
            mv2 = call("GET", f"/api/engagements/{meid}/view")
            if mv2["engagement"]["phase"] == "marking" and mv2["engagement"].get("awaitingManual"):
                break
        check(mv2["engagement"]["phase"] == "marking"
              and (mv2["engagement"].get("awaitingManual") or {}).get("gate") == "G2",
              f"推进后进入 marking 等 G2：{mv2['engagement'].get('awaitingManual')}")
        call("POST", f"/api/engagements/{meid}/pause")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            proc.kill()
        shutil.rmtree(work, ignore_errors=True)
    if FAILURES:
        print("FAIL api:", FAILURES)
        return 1
    print("PASS api")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
