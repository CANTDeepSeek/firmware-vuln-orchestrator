"""测试公共工具：临时工作区 + mock 运行时 + 轮询等待。

【阅读定位】读测试先看这里，知道"怎么用 Engine"：
- make_engine() 造临时目录 + 配置 + Database + Engine（默认 runtime.kind=mock，不联网）；
- add_target(db, ...) 往 targets 表塞一条目标；
- create_engagement + start 是启动一次流水线；wait_idle 等它跑完/暂停；
- run_auto(...) = 上面几步的封装，返回 {eid, eng, view}；
- Checker 是极简断言收集器（不依赖 pytest）。
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.db import Database  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.runtime import Settings  # noqa: E402


# 【造环境】临时目录 + Settings + Database + Engine 四件套；参数可改 runtime 种类/recon 开关/limits。
def make_engine(work: str | None = None, *, runtime_kind: str = "mock",
                recon: dict | None = None, limits: dict | None = None,
                settings_patch: dict | None = None) -> dict:
    work = work or tempfile.mkdtemp(prefix="oracle-lg-")
    settings = Settings(os.path.join(work, "settings.json"))
    settings.data.setdefault("runtime", {})["kind"] = runtime_kind
    if recon:
        settings.data.setdefault("recon", {}).update(recon)
    if limits:
        settings.data.setdefault("limits", {}).update(limits)
    if settings_patch:
        for key, value in settings_patch.items():
            if isinstance(value, dict):
                settings.data.setdefault(key, {}).update(value)
            else:
                settings.data[key] = value
    settings.save()
    db = Database(os.path.join(work, "oracle.db"))
    engine = Engine(db, settings, os.path.join(work, "runs"))
    return {"work": work, "settings": settings, "db": db, "engine": engine}


# 【造目标】插一条 targets 记录（artifacts_dir 指向 samples/xxx 才能真跑出链）。
def add_target(db, *, tid: str = "tgt_case", brand: str = "DemoNAS",
               model: str = "LAB-1000", version: str = "1.0.0",
               artifacts_dir: str = "", binary_path: str = "",
               notes: str = "回归样例") -> str:
    db.insert("targets", {
        "id": tid, "brand": brand, "model": model, "version": version,
        "notes": notes, "artifacts_dir": artifacts_dir, "binary_path": binary_path,
        "artifact_summary": {}, "created_at": "2026-12-03T00:00:00+08:00",
    }, json_fields=("artifact_summary",))
    return tid


def sample_dir(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


# 轮询到该单的编排线程退出且状态稳定（done / paused / idle）——测试里最常用。
def wait_idle(engine, eid: str, timeout: float = 120.0, settled: float = 0.8) -> dict:
    """等到该 engagement 的编排线程退出且状态稳定（done/paused 且无活跃 job）。"""
    deadline = time.time() + timeout
    last = None
    stable_since = None
    while time.time() < deadline:
        eng = engine._eng(eid) or {}
        thread = engine._threads.get(eid)
        alive = bool(thread and thread.is_alive())
        key = (eng.get("status"), eng.get("phase"), bool(eng.get("config")))
        if not alive and eng.get("status") in ("done", "paused", "idle"):
            if last == key:
                if stable_since is None:
                    stable_since = time.time()
                elif time.time() - stable_since >= settled:
                    return eng
            else:
                last = key
                stable_since = time.time()
        else:
            last = None
            stable_since = None
        time.sleep(0.15)
    return engine._eng(eid) or {}


# 轮询到 predicate(engine) 为 True（比如等某类任务出现）。
def wait_for(engine, eid: str, predicate, timeout: float = 60.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate(engine):
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.15)
    return False


def cleanup(work: str) -> None:
    try:
        shutil.rmtree(work, ignore_errors=True)
    except Exception:  # noqa: BLE001
        pass


class Checker:
    """极简断言收集器：不依赖 pytest，失败也继续跑完以便一次看全。"""

    def __init__(self, name: str):
        self.name = name
        self.failures: list[str] = []

    def ok(self, cond: bool, msg: str) -> bool:
        if cond:
            print(f"  [ok] {msg}")
        else:
            print(f"  [FAIL] {msg}")
            self.failures.append(f"{self.name}: {msg}")
        return bool(cond)

    def finish(self) -> int:
        if self.failures:
            print(f"FAIL {self.name}:")
            for item in self.failures:
                print("  -", item)
            return 1
        print(f"PASS {self.name}")
        return 0


# 【一键】建目标 → create_engagement → start → wait_idle → 返回 {eid, eng, view}。
def run_auto(engine, db, *, sample: str, brand: str = "DemoNAS",
             model: str = "LAB-1000", version: str = "1.0.0", mode: str = "auto",
             artifacts_dir: str | None = None, timeout: float = 180.0,
             tid: str = "tgt_case") -> dict:
    tid = add_target(db, tid=tid, artifacts_dir=artifacts_dir if artifacts_dir is not None
                     else sample_dir(sample), brand=brand, model=model, version=version)
    view = engine.create_engagement(tid, mode)
    eid = view["engagement"]["id"]
    engine.start(eid)
    eng = wait_idle(engine, eid, timeout=timeout)
    return {"eid": eid, "eng": eng, "view": engine.view(eid)}

