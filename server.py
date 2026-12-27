#!/usr/bin/env python3
"""Oracle 启动器。

【整个项目是怎么跑起来的 —— 读代码建议从这里开始，再跟着流程走】
  1) 本文件：解析命令行 → 建 Settings(配置) + Database(数据) + Engine(引擎)
  2) 起 HTTP 服务（app/api.py 的 serve）：提供 /api/* 接口 + 静态前端 web/
  3) 浏览器打开页面 → 界面调 API → 调 engine.create_engagement / start / command…
  4) engine.start() 会起一条后台线程跑 LangGraph 图（app/engine.py::_run_job）：
        app/graph.py 的 driver 节点循环调度 → Send 扇出 worker → worker 调
        engine.execute_task 干活 → 回到 driver → …→ 关卡全过 → 出报告 → done
  5) 前端靠轮询 engine.view() 看到进度。

用法：
    python server.py                 # http://127.0.0.1:8791
    python server.py --port 9000 --open
    python server.py --host 0.0.0.0  # 局域网共享（谨慎）
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.api import serve  # noqa: E402
from app.db import Database  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.runtime import Settings  # noqa: E402


def main() -> int:
    # 统一 UTF-8：Windows 默认 cp936，中文日志/路径会乱码甚至写坏文件。
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    parser = argparse.ArgumentParser(description="Oracle 编排台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    parser.add_argument("--runs-dir", default=os.path.join(ROOT, "runs"))
    parser.add_argument("--settings", default=os.path.join(ROOT, "settings.json"))
    parser.add_argument("--open", action="store_true", help="启动后打开浏览器")
    args = parser.parse_args()

    os.makedirs(args.data_dir, exist_ok=True)
    runs_dir = args.runs_dir
    os.makedirs(runs_dir, exist_ok=True)

    # Windows 上 SO_REUSEADDR 允许多个进程同时监听同一端口，会出现「两个 server 抢
    # 8791、settings 时而新时而旧」的怪象。先探测一次，占用时直接退出，别静默双开。
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.6)
    probe_host = "127.0.0.1" if args.host in ("0.0.0.0", "", "::") else args.host
    try:
        if probe.connect_ex((probe_host, args.port)) == 0:
            print(f"！ {args.host}:{args.port} 已被占用：先停掉旧进程再启动。", file=sys.stderr)
            return 2
    finally:
        probe.close()

    # 三件套：Settings=配置（含模型/开关/限额），Database=SQLite 封装，
    # Engine=确定性内核总控（数据库 + 设置 + 运行目录）。
    # app/engine.py 不自己做 HTTP，它只是被 api.py 调用的"方法库"。
    settings = Settings(args.settings)
    db = Database(os.path.join(args.data_dir, "oracle.db"))
    engine = Engine(db, settings, runs_dir)

    # 先把在跑任务的轻量视图构建好再开始派活：28 个任务一起跑起来后，
    # 冷构建会被 GIL/磁盘抢到几十秒，用户第一眼看到的就是"页面像挂了"。
    try:
        for row in db.query("SELECT id FROM engagements WHERE status = 'running'"):
            for compact in (True, False):
                try:
                    engine.view(row["id"], compact=compact)
                except Exception:  # noqa: BLE001
                    pass
    except Exception:  # noqa: BLE001
        pass

    # recover()：上次启动时可能有单子正在跑（status=running），服务一重启得把
    # 「running 的工单退回 queued、running 的单子置 paused」——状态留在库里，
    # 用户在界面点"继续"就能接着跑（LangGraph 的 checkpoint 也没丢）。
    engine.recover()

    def _warm_views() -> None:
        """之后每 30 秒把轻量视图刷新一次，保证缓存始终是热的。"""
        while True:
            time.sleep(30)
            try:
                rows = db.query("SELECT id FROM engagements WHERE status = 'running'")
            except Exception:  # noqa: BLE001
                continue
            for row in rows:
                try:
                    engine.view(row["id"], compact=True)
                except Exception:  # noqa: BLE001
                    pass

    threading.Thread(target=_warm_views, daemon=True, name="oracle-warm-view").start()

    web_dir = os.path.join(ROOT, "web")
    if not os.path.isfile(os.path.join(web_dir, "index.html")):
        print("！ web/index.html 不存在：API 可用，但页面会 404。", file=sys.stderr)

    server = serve(args.host, args.port, db, engine, settings, web_dir)
    url = f"http://{args.host}:{args.port}"
    print(f"{'=' * 58}")
    print(f"  Oracle 已启动：{url}")
    print(f"  数据目录：{args.data_dir}")
    print(f"  运行模式：{settings.data['runtime'].get('kind')}  "
          f"（设置里可切 openai / dsh）")
    print(f"{'=' * 58}")
    if args.open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        server.shutdown()
        server.server_close()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
