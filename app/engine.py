"""LangGraph 重构版引擎。

职责边界：
- 确定性内核（domain / scan / heuristics / artifacts / report / guards）原样复用，不改规则；
- 编排：app/graph.py 的 LangGraph 状态机（driver 节点 + Send 动态扇出 worker + interrupt）；
- 模型：app/llm.py 的 LangChain 模型层（离线假模型 / OpenAI 兼容 / DSH）；
- 本文件只做：阶段任务补齐、关卡判定、任务执行器（按 kind 派发）、补救/返工/深链、
  生命周期与指令、视图/API 适配。

所有"能不能过、能不能推进、分数封顶、去重、派单"都是确定性代码，模型碰不到。

【怎么读这个 3000 行的文件】不要从头读。先看下方 Engine 类上面的「阅读地图」（约 90 行处），
按区块用 Ctrl+F 搜标题；配合 docs/学习指南.md 第 6 节第 4 站的 6 个方法看。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import traceback

from . import artifacts as artifacts_mod
from . import g3_prefilter, guards, heuristics, ida_slices, ida_verify, llm, report as report_mod, scan
from .domain import (
    APP_NAME, APP_VERSION, CAP_RULES, CHAIN_STATUS_LABEL, GATES, GATE_BY_ID,
    PHASE_LABEL, PHASES, TASK_KIND_LABEL, dump_json, new_id, now_iso, parse_json,
)

NEXT_PHASE = {
    "intake": "recon", "recon": "marking", "marking": "analysis",
    "analysis": "judging", "judging": "audit", "audit": "tracing",
    "tracing": "reporting", "reporting": "done", "done": "done",
}
GATE_OF_PHASE = {"intake": "G0", "recon": "G1", "marking": "G2",
                 "analysis": "G3", "judging": "G4", "audit": "G5",
                 "tracing": "G6"}

GOALS = [
    (1, "授权/未授权接口梳理", "所有监听面、接口清单、认证要求"),
    (2, "授权接口绕过", "会话/令牌/越权/权限掩码"),
    (3, "未授权接口能力", "无需登录可触达的能力与安全削弱"),
    (4, "后门与硬编码凭据", "默认密码、隐藏账户、魔术参数"),
    (5, "任意文件读写", "路径穿越、符号链接、归档解包"),
    (6, "栈/堆内存损坏", "溢出、下溢、UAF、边界算术"),
    (7, "任意代码执行/后门上传", "命令执行、上传可执行、升级包绕过"),
    (8, "被执行脚本篡改", "启动脚本、cron、hotplug、模板"),
    (9, "SSRF/XML/反序列化", "出站可控、XXE、对象还原"),
]

# 每个阶段允许被 worker 派发的工单类型（对应原版 PHASE_KINDS 的收敛版）。
PHASE_KINDS = {
    "recon": {
        "recon.survey", "recon.artifacts", "recon.surface", "recon.fofa", "recon.cve",
        "recon.binaryplan", "recon.binary", "recon.crosscheck", "recon.resolve", "recon.followup",
        "recon.authmap", "recon.entrymap", "recon.strings", "env.prepare", "env.qemu",
        "commander.review", "oversight.scan",
    },
    "marking": {
        "mark.plan", "mark.audit", "mark.supply", "mark.entry", "recon.followup",
        "recon.resolve", "recon.authmap", "recon.entrymap", "recon.strings",
        "env.prepare", "env.qemu", "commander.review", "oversight.scan",
    },
    "analysis": {
        "analysis.trace", "analysis.verify", "analysis.binary", "analysis.fix",
        "analysis.sweep", "mark.plan", "mark.supply", "mark.entry", "recon.followup",
        "recon.entrymap", "recon.strings", "env.prepare", "env.qemu", "gap.round",
        "commander.review", "oversight.scan",
    },
    "judging": {
        "judge.score", "judge.audit.qemu", "analysis.fix", "analysis.trace",
        "analysis.verify", "analysis.binary", "mark.supply", "mark.plan",
        "mark.audit", "gap.round", "env.qemu", "commander.review", "oversight.scan",
    },
    "audit": {
        "judge.audit.recon", "judge.audit.marker", "judge.audit.analysis",
        "judge.audit.qemu", "judge.score", "analysis.fix", "gap.round",
        "env.qemu", "commander.review", "oversight.scan",
    },
    "tracing": {
        "analysis.controllability", "judge.score", "analysis.fix", "gap.round",
        "env.qemu", "commander.review", "oversight.scan",
    },
    "reporting": {"report.build", "commander.review"},
}

ROLE_OF_KIND = {
    "recon.fofa": ("recon", "recon-fofa"), "recon.crosscheck": ("recon", "recon-fofa"),
    "recon.resolve": ("recon", "recon-vuln"),
    "env.prepare": ("env", "env-prep-01"),
    "mark.plan": ("marker", "marker-planner"), "mark.audit": ("marker", "marker-auditor"),
    "mark.supply": ("marker", "marker-planner"), "mark.entry": ("marker", "marker-planner"),
    "gap.round": ("marker", "marker-auditor"),
}
for _kind in ("recon.survey", "recon.artifacts", "recon.surface", "recon.cve",
              "recon.binary", "recon.followup", "recon.authmap", "recon.entrymap",
              "recon.strings"):
    ROLE_OF_KIND[_kind] = ("recon", "recon-vuln")


# ===========================================================================
# Engine：整个项目的"确定性内核总控"。graph.py 是骨架，engine 是肌肉。
#
# 【阅读地图】这个文件 2800 行，按下面的区块找就行（VS Code 里 Ctrl+F 搜标题）：
#   · 基础读取 / 状态与暂停（set_phase、pause_with_reason、recover）
#   · 工单/发现/链/函数（_enqueue、_insert_chain、_upsert_function…防重幂等都在这）
#   · 关卡判定 gate_status（G0~G5 能不能过：纯 Python 规则，模型说不上话）
#   · 阶段补单 ensure_phase_tasks（每个阶段该有哪些工单，幂等补齐）
#   · 深链拆分 _deep_seed_tasks（把一条深调用链拆成"子任务→汇总→复核"）
#   · 关卡补救 remediate_gate（没过时自动补派工单）
#   · 任务执行 execute_task + 各 handler（按 kind 路由到具体干什么的活）
#   · 生命周期 create/start/pause/resume + 启动编排线程 _run_job
#   · 指令集 command / handle_message（界面或聊天发的命令都走这）
#   · 视图 view（把数据库状态组装成前端要的一大坨 JSON）
#   · 只读端点（给代码浏览用的函数、文件、搜索、调用树、打标…）
# ===========================================================================
_LOCAL_VERDICT_ALIASES = {
    "local_triggerable": "local_triggerable",
    "locally_triggerable": "local_triggerable",
    "triggerable": "local_triggerable",
    "needs_external_input": "needs_external_input",
    "needs-external-input": "needs_external_input",
    "need_external_input": "needs_external_input",
    "pending_external_input": "needs_external_input",
    "local_safe": "local_safe",
    "safe": "local_safe",
    "not_triggerable": "local_safe",
    "infeasible": "local_safe",
    "unknown": "unknown",
}


def normalize_local_analysis(entry: dict) -> dict:
    """G3 局部分析结论的兼容归一化（只留在 chain.local_analysis）。

    Prompt 约定返回 ``chains[].localAnalysis``；旧模型/旧记录没有这个字段时
    返回空 dict，让 G6 走旧链路（不强制新契约，不丢旧数据）。
    """
    if not isinstance(entry, dict):
        return {}
    raw = entry.get("localAnalysis")
    if not isinstance(raw, dict):
        raw = {}
    # 兼容模型把字段写在 chain 顶层的旧式输出。
    for key in ("localVerdict", "localSummary", "buffer", "lengthCheck",
                "pendingExternalInputs"):
        if key in entry and key not in raw:
            raw[key] = entry[key]
    if not isinstance(raw, dict) or not raw:
        return {}
    verdict = str(raw.get("verdict") or raw.get("localVerdict") or "").strip().lower()
    verdict = _LOCAL_VERDICT_ALIASES.get(verdict, "unknown")
    pending = raw.get("pendingExternalInputs")
    if pending is None:
        pending = []
    if isinstance(pending, (str, dict)):
        pending = [pending]
    if not isinstance(pending, list):
        pending = []
    evidence = raw.get("evidence")
    if isinstance(evidence, str):
        evidence = [evidence]
    if not isinstance(evidence, list):
        evidence = []
    call_chain = raw.get("localCallChain") or raw.get("localChain") or []
    if isinstance(call_chain, (str, dict)):
        call_chain = [call_chain]
    if not isinstance(call_chain, list):
        call_chain = []
    return {
        "verdict": verdict,
        "summary": str(raw.get("summary") or "")[:800],
        "buffer": str(raw.get("buffer") or "")[:800],
        "lengthCheck": str(raw.get("lengthCheck") or "")[:800],
        "pendingExternalInputs": pending[:20],
        "evidence": evidence[:20],
        "localCallChain": call_chain[:30],
    }


class Engine:
    def __init__(self, db, settings, runs_dir: str):
        # db: app/db.py 的封装（SQLite）；settings: 全局配置（模型/限额/开关）；
        # runs_dir: 运行目录（报告、快照、graph 的 checkpoint 都在这）。
        self.db = db
        self.settings = settings
        self.runs_dir = runs_dir
        os.makedirs(self.runs_dir, exist_ok=True)
        # LangGraph 的检查点数据库（thread_id=engagement_id 的图状态存这）
        self.graph_db = os.path.join(self.runs_dir, "graph.sqlite")
        self._survey_cache: dict[str, dict] = {}
        self._index_cache: dict[str, dict] = {}
        self._graph = None        # build_graph 编译后的 app（懒加载）
        self._graph_conn = None   # checkpoint 用的 sqlite 连接
        # 可重入锁：多个 worker 线程会并发读写 DB/缓存，坑位小但必须防
        self._lock = threading.RLock()
        # 每个 engagement 一条编排线程（_run_job），防同一单重复启动
        self._threads: dict[str, threading.Thread] = {}
        # 供测试断言：模型层外呼时记录降级/异常（不落业务库）
        self.llm_errors: list[str] = []
        # 提示词发送记录（环形日志）：落在 runs/prompts.jsonl，条数上限取 limits.promptLogMax
        from . import promptlog
        try:
            limit_n = int((self.settings.data.get("limits") or {}).get("promptLogMax", 100) or 100)
        except Exception:  # noqa: BLE001
            limit_n = 100
        promptlog.configure(os.path.join(self.runs_dir, "prompts.jsonl"), limit_n)
        # token 用量流水：llm.py 的用量回调写 usage_log 表，接口/视图从这算
        from . import usage as usage_mod
        usage_mod.configure(self.db)

    # ================================================================== 基础读取
    def _eng(self, eid: str) -> dict | None:
        return self.db.one("SELECT * FROM engagements WHERE id = ?", (eid,))

    def _target_row(self, eid: str) -> dict | None:
        return self.db.one(
            "SELECT t.* FROM targets t JOIN engagements e ON e.target_id = t.id WHERE e.id = ?",
            (eid,))

    def _target(self, eid: str) -> dict:
        return self._target_row(eid) or {}

    def _config(self, eid: str) -> dict:
        row = self._eng(eid)
        return parse_json((row or {}).get("config"), {}) if row else {}

    def _set_config(self, eid: str, patch: dict) -> dict:
        with self._lock:
            config = self._config(eid)
            config.update(patch or {})
            self.db.update("engagements", eid, {"config": config, "updated_at": now_iso()},
                           json_fields=("config",))
            return config

    def _emit(self, eid: str, event_type: str, payload: dict) -> None:
        try:
            self.db.append_event(eid, event_type, payload)
        except Exception:  # noqa: BLE001
            pass

    def _log(self, eid: str, text: str, level: str = "info", source: str = "engine") -> None:
        self._emit(eid, "log", {"level": level, "text": text, "source": source,
                                "at": now_iso()})

    def _say(self, eid: str, role: str, agent_name: str, text: str, meta: dict | None = None):
        self.db.insert("messages", {
            "id": new_id("msg"), "engagement_id": eid, "role": role,
            "agent_name": agent_name, "text": str(text)[:4000],
            "meta": meta or {}, "at": now_iso()}, json_fields=("meta",))

    def _target_view(self, target: dict) -> dict:
        summary = parse_json(target.get("artifact_summary"), {}) or {}
        summary.setdefault("nvd", summary.get("json", 0))
        summary.setdefault("fofa", summary.get("jsonl", 0))
        return {
            "id": target.get("id", ""), "brand": target.get("brand", ""),
            "model": target.get("model", ""), "version": target.get("version", ""),
            "notes": target.get("notes", ""),
            "artifactsDir": target.get("artifacts_dir", ""),
            "binaryPath": target.get("binary_path", ""),
            "artifactSummary": summary, "createdAt": target.get("created_at", ""),
            "engagements": self.db.query(
                "SELECT id, status, phase, created_at AS createdAt FROM engagements "
                "WHERE target_id = ? ORDER BY created_at DESC", (target.get("id", ""),)),
        }

    # ================================================================== 制品与普查
    def _product_root(self, eid: str) -> str:
        target = self._target(eid)
        root = str(target.get("artifacts_dir") or "")
        return root if root and os.path.isdir(root) else ""

    def _artifact_index(self, eid: str) -> dict:
        if eid in self._index_cache:
            return self._index_cache[eid]
        target = self._target(eid)
        root = str(target.get("artifacts_dir") or "")
        idx = artifacts_mod.index(root, str(target.get("version") or ""))
        self._index_cache[eid] = idx
        return idx

    def _rootfs_trees(self, eid: str) -> list[str]:
        root = self._product_root(eid)
        if not root:
            return []
        idx = self._artifact_index(eid)
        trees = [os.path.join(root, str(item.get("path", "")).replace("/", os.sep))
                 for item in idx.get("rootfs", [])]
        trees = [tree for tree in trees if os.path.isdir(tree)]
        # 源码型制品（如 source/portal/）没有 rootfs：把 scan 的扫描根也作为解析基准，
        # 这样链步骤的 file 与台账函数的 file 都规范成同一套"制品相对路径"。
        try:
            sv = self._survey(eid) or {}
        except Exception:  # noqa: BLE001
            sv = {}
        src_root = str(((sv.get("source") or {}).get("rootUsed") or "").strip())
        if src_root and os.path.isdir(src_root):
            src_abs = os.path.abspath(src_root)
            if src_abs not in [os.path.abspath(t) for t in trees]:
                trees.append(src_abs)
        return trees

    def _survey(self, eid: str) -> dict:
        if eid in self._survey_cache:
            return self._survey_cache[eid]
        target = self._target(eid)
        root = str(target.get("artifacts_dir") or "")
        brand = str(target.get("brand") or "")
        model = str(target.get("model") or "")
        version = str(target.get("version") or "")
        if root and os.path.isdir(root):
            sv = scan.survey(root, brand, model, version)
        else:
            empty_root = os.path.join(self.runs_dir, eid, "empty-root")
            os.makedirs(empty_root, exist_ok=True)
            sv = scan.survey(empty_root, brand, model, version)
            sv["root"] = root
            sv["summary"]["root"] = root
            sv["summary"]["exists"] = False
            sv["summary"]["notes"] = ["制品目录为空或不存在：侦察只能依据公开情报。"]
        self._survey_cache[eid] = sv
        try:
            os.makedirs(os.path.join(self.runs_dir, eid), exist_ok=True)
            with open(os.path.join(self.runs_dir, eid, "survey.json"), "w",
                      encoding="utf-8") as handle:
                json.dump(sv, handle, ensure_ascii=False)
        except OSError:
            pass
        return sv

    def _import_ledger_functions(self, eid: str) -> int:
        """把制品目录里的 functions 台账导入 functions 表（上限 20000）。"""
        config = self._config(eid)
        if config.get("ledgersImported"):
            return 0
        root = self._product_root(eid)
        if not root:
            return 0
        idx = self._artifact_index(eid)
        trees = self._rootfs_trees(eid) or [root]
        ledgers = [item for item in idx.get("ledgers", [])
                   if item.get("kind") == "functions" and ".bak" not in item.get("path", "").lower()]
        target_ledgers = [item for item in ledgers if item.get("isTarget")]
        ledger = (target_ledgers or ledgers or [None])[0]
        if not ledger:
            self._set_config(eid, {"ledgersImported": False})
            return 0
        path = os.path.join(root, str(ledger.get("path", "")).replace("/", os.sep))
        try:
            rows = artifacts_mod.iter_functions(path, root, trees, limit=20000)
        except Exception as error:  # noqa: BLE001
            self._log(eid, f"台账导入失败：{error}", "warn", "engine")
            return 0
        now = now_iso()
        payload = [
            (new_id("fn"), eid, row["file"], row["name"], row.get("status", "pending"),
             row.get("depth", "shallow"), row.get("module", "code"), row.get("note", "")[:400], now)
            for row in rows if row.get("file") and row.get("name")
        ]
        if payload:
            self.db.executemany(
                "INSERT OR IGNORE INTO functions (id, engagement_id, file, name, status, "
                "depth, module, note, updated_at) VALUES (?,?,?,?,?,?,?,?,?)", payload)
        self._set_config(eid, {"ledgersImported": True})
        self._log(eid, f"台账导入：{len(payload)} 个函数（{ledger.get('path')}）", "info", "engine")
        return len(payload)

    # ================================================================== 状态与暂停
    def set_phase(self, eid: str, phase: str) -> None:
        self.db.update("engagements", eid, {"phase": phase, "updated_at": now_iso()})
        self._emit(eid, "phase.changed", {"phase": phase, "label": PHASE_LABEL.get(phase, phase)})

    def _set_status(self, eid: str, status: str) -> None:
        self.db.update("engagements", eid, {"status": status, "updated_at": now_iso()})

    def pause_with_reason(self, eid: str, reason: str) -> None:
        self._set_status(eid, "paused")
        self._set_config(eid, {"blockedReason": reason, "awaitingManual": None})
        self._log(eid, f"暂停：{reason}", "warn", "langgraph")
        self._emit(eid, "engagement.paused", {"reason": reason})

    def _pause_for_llm(self, eid: str, error: Exception) -> None:
        """模型接口不可用：保留事实与检查点，把在途工单退回队列并暂停整单。

        不退回规则、不标任务失败；人工修好网络/Key 后点「继续」，
        会清熔断并从断点接着跑（已 done 的工单不会重做）。
        """
        reason = (f"模型接口不可用：{error}。已保留全部结果与断点；"
                  "请修复网络 / API Key / 余额后点「继续」，将从断点恢复。")
        self.db.execute(
            "UPDATE tasks SET status = 'queued', started_at = NULL "
            "WHERE engagement_id = ? AND status = 'running'", (eid,))
        self._set_status(eid, "paused")
        self._set_config(eid, {
            "blockedReason": reason[:800], "blockedKind": "llm",
            "llmPausedAt": now_iso(), "awaitingManual": None,
        })
        self._log(eid, f"模型接口不可用，已暂停并保留断点：{error}", "error", "llm")
        self._emit(eid, "engagement.paused", {"reason": reason[:800], "kind": "llm"})

    def _enter_manual_wait(self, eid: str, gate_id: str, phase: str) -> None:
        self._set_status(eid, "paused")
        self._set_config(eid, {
            "blockedReason": f"{gate_id} 已通过（手动模式），等待人工推进",
            "awaitingManual": {"gate": gate_id, "phase": phase},
        })
        self._log(eid, f"{gate_id} 已通过（手动模式），等待推进", "info", "manual")
        self._emit(eid, "gate.manual_wait", {"gate": gate_id, "phase": phase})

    def recover(self) -> None:
        """服务重启：running 任务回队，running 任务改 paused（保留检查点与状态）。"""
        self.db.execute(
            "UPDATE tasks SET status = 'queued', started_at = NULL WHERE status = 'running'")
        for row in self.db.query("SELECT id FROM engagements WHERE status = 'running'"):
            eid = row["id"]
            self._set_status(eid, "paused")
            cfg = self._config(eid)
            if not cfg.get("awaitingManual"):
                self._set_config(eid, {"blockedReason": "服务重启，已保留检查点，点继续恢复"})
                self._log(eid, "服务重启，已保留检查点，点继续恢复", "warn", "langgraph")

    # ================================================================== 工单/发现/链/函数
    def _enqueue(self, eid: str, spec: dict) -> str | None:
        kind = str(spec.get("kind") or "").strip()
        if not kind:
            return None
        dedup = spec.get("dedupKey") or spec.get("dedup_key")
        dedup = str(dedup) if dedup else None
        with self._lock:
            if dedup:
                row = self.db.one(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                    (eid, dedup))
                if row:
                    return None
            tid = new_id("tsk")
            now = now_iso()
            self.db.insert("tasks", {
                "id": tid, "engagement_id": eid, "agent_id": None, "kind": kind,
                "title": str(spec.get("title") or kind)[:240],
                "brief": str(spec.get("brief") or "")[:800],
                "status": "queued", "priority": int(spec.get("priority") or 50),
                "parent_id": spec.get("parentId"),
                "dedup_key": dedup,
                "deps": spec.get("deps") or [],
                "payload": spec.get("payload") or {},
                "result": {},
                "created_at": now, "started_at": None, "ended_at": None,
            }, json_fields=("deps", "payload", "result"))
            self._emit(eid, "task.updated", {"taskId": tid, "kind": kind, "status": "queued"})
            return tid

    def _record_task(self, eid: str, kind: str, title: str, brief: str = "", result=None,
                     status: str = "done", priority: int = 50, dedup_key: str | None = None) -> str:
        now = now_iso()
        if dedup_key:
            row = self.db.one("SELECT id, status FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                              (eid, dedup_key))
            if row:
                if status == "done" and row["status"] != "done":
                    self.db.update("tasks", row["id"], {
                        "status": "done", "ended_at": now, "result": result or {}},
                        json_fields=("result",))
                return row["id"]
        tid = new_id("tsk")
        self.db.insert("tasks", {
            "id": tid, "engagement_id": eid, "agent_id": None, "kind": kind,
            "title": title[:240], "brief": brief[:800], "status": status,
            "priority": int(priority), "parent_id": None, "dedup_key": dedup_key,
            "deps": [], "payload": {}, "result": result or {},
            "created_at": now, "started_at": now,
            "ended_at": now if status in ("done", "failed") else None,
        }, json_fields=("deps", "payload", "result"))
        self._emit(eid, "task.updated", {"taskId": tid, "kind": kind, "status": status})
        return tid

    def _append_finding(self, eid: str, finding: dict) -> str | None:
        if not isinstance(finding, dict) or not finding.get("title"):
            return None
        kind = str(finding.get("kind", "audit"))[:40]
        title = str(finding.get("title", ""))[:300]
        detail = str(finding.get("detail", ""))[:4000]
        dup = self.db.one(
            "SELECT id FROM findings WHERE engagement_id = ? AND kind = ? AND title = ? AND detail = ?",
            (eid, kind, title, detail))
        if dup:
            return dup["id"]
        severity = str(finding.get("severity", "info")).lower()
        if severity not in ("info", "low", "medium", "high", "critical"):
            severity = "info"
        fid = new_id("fnd")
        refs = finding.get("refs") or []
        self.db.insert("findings", {
            "id": fid, "engagement_id": eid, "kind": kind, "title": title,
            "detail": detail, "severity": severity,
            "provenance": str(finding.get("provenance", "heuristic"))[:30],
            "refs": refs, "created_at": now_iso(),
        }, json_fields=("refs",))
        self._emit(eid, "finding.created", {"findingId": fid, "kind": kind, "title": title,
                                             "severity": severity})
        return fid

    def _upsert_function(self, eid: str, payload: dict) -> None:
        file = str(payload.get("file", ""))[:400]
        name = str(payload.get("name", ""))[:200]
        if not name or not file:
            return
        module = str(payload.get("module") or ("libc" if name.startswith("libc") else "code"))
        root = self._product_root(eid)
        if root and module != "libc":
            resolved = artifacts_mod.resolve_product_path(root, file, self._rootfs_trees(eid))
            if not resolved:
                return  # 拒收自有脚本/报告/不可解析路径
            file = resolved
        existing = self.db.one(
            "SELECT * FROM functions WHERE engagement_id = ? AND file = ? AND name = ?",
            (eid, file, name))
        status = str(payload.get("status", "pending"))
        note = str(payload.get("note", ""))[:400]
        if existing:
            self.db.update("functions", existing["id"], {
                "status": status or existing.get("status", "pending"),
                "note": note or existing.get("note", ""), "updated_at": now_iso()})
        else:
            self.db.insert_or_ignore("functions", {
                "id": new_id("fn"), "engagement_id": eid, "file": file, "name": name,
                "status": status, "depth": payload.get("depth", "shallow"),
                "module": module, "note": note, "updated_at": now_iso(),
            })

    def _resolve_step_file(self, eid: str, file: str) -> str:
        root = self._product_root(eid)
        if not root:
            return file
        return artifacts_mod.resolve_product_path(root, file, self._rootfs_trees(eid))

    @staticmethod
    def _is_intel_chain(data: dict, dedup_key: str) -> bool:
        if dedup_key.startswith(("cve:", "intel:", "combo:")):
            return True
        kinds = {str(e.get("kind") or "") for e in (data.get("evidence") or [])
                 if isinstance(e, dict)}
        return bool(kinds & {"nvd", "intel", "kev", "fofa"}) and not (kinds & {"file", "ida"})

    @staticmethod
    def _is_ida_chain(data: dict, dedup_key: str) -> bool:
        if dedup_key.startswith("ida:"):
            return True
        kinds = {str(e.get("kind") or "") for e in (data.get("evidence") or [])
                 if isinstance(e, dict)}
        return "ida" in kinds

    def _insert_chain(self, eid: str, data: dict) -> str | None:
        if not isinstance(data, dict):
            return None
        dedup_key = str(data.get("dedupKey") or data.get("dedup_key") or "")
        if dedup_key:
            row = self.db.one(
                "SELECT id FROM chains WHERE engagement_id = ? AND dedup_key = ?",
                (eid, dedup_key))
            if row:
                return row["id"]
        steps = data.get("steps") or []
        if not steps or not isinstance(steps, list):
            return None
        root = self._product_root(eid)
        intel = self._is_intel_chain(data, dedup_key)
        ida = self._is_ida_chain(data, dedup_key)
        cleaned_steps = []
        for step in steps:
            if not isinstance(step, dict):
                continue
            item = dict(step)
            file = str(item.get("file") or "")
            if file and root and not intel and not ida:
                resolved = artifacts_mod.resolve_product_path(root, file, self._rootfs_trees(eid))
                if not resolved:
                    return None  # 假路径链拒收
                item["file"] = resolved
            cleaned_steps.append(item)
        if not cleaned_steps:
            return None
        if root and not intel and not ida and not any(str(s.get("file") or "") for s in cleaned_steps):
            return None
        status = str(data.get("status") or "candidate")
        cid = new_id("chn")
        now = now_iso()
        self.db.insert("chains", {
            "id": cid, "engagement_id": eid,
            "title": str(data.get("title") or "")[:300],
            "entry_point": str(data.get("entryPoint") or "")[:500],
            "source": str(data.get("source") or "")[:500],
            "sink": str(data.get("sink") or "")[:800],
            "steps": cleaned_steps,
            "status": status if status in CHAIN_STATUS_LABEL else "candidate",
            "evidence": data.get("evidence") or [],
            "cve_overlap": data.get("cveOverlap") or [],
            "goals": data.get("goals") or [],
            "bypass_of": data.get("bypassOf"),
            "emulation": data.get("emulation") or {},
            "score": None, "audits": [],
            "created_by": str(data.get("createdBy") or "marker-planner")[:80],
            "analysis_by": str(data.get("analysisBy") or ""),
            "confidence": str(data.get("confidence") or "low")[:20],
            "notes": str(data.get("notes") or "")[:2000],
            "created_at": now, "updated_at": now,
            "dedup_key": dedup_key or None,
        }, json_fields=("steps", "evidence", "cve_overlap", "goals", "emulation", "audits"))
        self._emit(eid, "chain.created", {"chainId": cid, "title": data.get("title", "")})
        return cid

    def _apply_result(self, eid: str, res: dict) -> None:
        if not isinstance(res, dict):
            return
        for finding in res.get("findings") or []:
            self._append_finding(eid, finding)
        for chain in res.get("chains") or []:
            if isinstance(chain, dict) and chain.get("title"):
                self._insert_chain(eid, chain)

    def _upsert_audit(self, eid: str, audit: dict, auditor: str = "judger") -> str:
        scope = str(audit.get("scope", "analysis"))[:20]
        values = {
            "subject": str(audit.get("subject", ""))[:300],
            "auditor": str(audit.get("auditor") or auditor)[:80],
            "verdict": str(audit.get("verdict", "needs-fix"))[:20],
            "score": int(audit.get("score", 0) or 0),
            "rubric": audit.get("rubric", {}) or {},
            "samples": audit.get("samples", []) or [],
            "notes": str(audit.get("notes", ""))[:3000],
        }
        row = self.db.one("SELECT id FROM audits WHERE engagement_id = ? AND scope = ?",
                          (eid, scope))
        if row:
            self.db.update("audits", row["id"], values, json_fields=("rubric", "samples"))
            return row["id"]
        aid = new_id("aud")
        self.db.insert("audits", {
            "id": aid, "engagement_id": eid, "scope": scope,
            "created_at": now_iso(), **values}, json_fields=("rubric", "samples"))
        self._emit(eid, "audit.created", {"auditId": aid, "scope": scope,
                                           "verdict": values["verdict"], "score": values["score"]})
        return aid

    # ================================================================== 关卡判定
    def _task_done(self, eid: str, kind: str) -> bool:
        return bool(self.db.one(
            "SELECT id FROM tasks WHERE engagement_id = ? AND kind = ? AND status = 'done' LIMIT 1",
            (eid, kind)))

    def _task_result(self, eid: str, kind: str, dedup_like: str | None = None) -> dict:
        sql = ("SELECT result FROM tasks WHERE engagement_id = ? AND kind = ? AND status = 'done' ")
        args: list = [eid, kind]
        if dedup_like:
            sql += "AND dedup_key LIKE ? "
            args.append(dedup_like)
        sql += "ORDER BY COALESCE(ended_at, created_at) DESC LIMIT 1"
        row = self.db.one(sql, tuple(args))
        return parse_json((row or {}).get("result"), {}) or {}

    def _forced(self, eid: str, gate_id: str) -> bool:
        return gate_id in (self._config(eid).get("forcedGates") or [])

    def gate_status(self, eid: str, gate_id: str) -> tuple[str, str]:
        """返回 (pass|pending|fail, detail)，条件对齐原版。

        【关卡是什么】流水线一共七个阶段：intake→recon→marking→analysis→judging→
        audit→reporting→done。每个阶段结束、进入下一阶段前有一道"关卡"：
            G1 recon 结束   —— 侦察做完了吗？(盘点/接口面/二进制/交叉核对…)
            G2 marking 结束 —— 有漏洞候选链了吗？(或给了没链的合理说明)
            G3 analysis 结束—— 每条链都分析了？代码走了多少？(0链0函数直接不过)
            G4 judging 结束 —— 每条链都打分了？≥60分的有双人复核/审计吗？
            G5 audit 结束   —— 三个 scope 的审计都做了吗？fail 过的补审了吗？
        返回三种状态：
            pass    → 可以去下一阶段（或者人工放行 forced）
            pending → 还差东西但工单还在跑/还能补 → 继续等或补派
            fail    → 硬性不过 → 补救不了就暂停给用户看原因
        这些判断全是确定性的 if/else，LLM 看不到也改不了。
        """
        target = self._target_row(eid) or {}
        if gate_id == "G0":
            ok = bool(str(target.get("brand") or "").strip())
            return ("pass", "目标已建档") if ok else ("fail", "缺少品牌")
        if self._forced(eid, gate_id):
            return "pass", "人工放行"
        tasks = self.db.query("SELECT * FROM tasks WHERE engagement_id = ?", (eid,))
        by_kind: dict[str, list[dict]] = {}
        for task in tasks:
            by_kind.setdefault(task["kind"], []).append(task)
        findings = self.db.query("SELECT * FROM findings WHERE engagement_id = ?", (eid,))
        audits = self.db.query("SELECT * FROM audits WHERE engagement_id = ?", (eid,))
        chains = self.db.query("SELECT * FROM chains WHERE engagement_id = ?", (eid,))

        def done(kind: str) -> list[dict]:
            return [t for t in by_kind.get(kind, []) if t["status"] == "done"]

        def failed(kind: str) -> list[dict]:
            return [t for t in by_kind.get(kind, []) if t["status"] == "failed"]

        if gate_id == "G1":
            recon_cfg = self.settings.data.get("recon") or {}
            required = ["recon.artifacts", "recon.surface"]
            if recon_cfg.get("fofaEnabled"):
                required.append("recon.fofa")
            if recon_cfg.get("cveEnabled"):
                required.append("recon.cve")
            failed_kinds = sorted({kind for kind in required + ["recon.binary", "recon.binaryplan"]
                                   if failed(kind)})
            if failed_kinds:
                return "fail", "侦察任务失败：" + ", ".join(failed_kinds)
            if str(target.get("binary_path") or "").strip():
                if not done("recon.binary"):
                    return "pending", "等待 IDA 二进制事实"
            elif not done("recon.binaryplan"):
                return "pending", "等待二进制选型（分析范围）"
            elif not done("recon.binary"):
                return "pending", "等待 IDA 二进制事实"
            base = all(done(kind) for kind in required)
            if not base:
                missing = [kind for kind in required if not done(kind)]
                return "pending", "缺少：" + ", ".join(missing)
            cross = len(done("recon.crosscheck"))
            if cross < 2:
                return "pending", f"交叉核对 {cross}/2"
            conflicts = [f for f in findings if f["kind"] == "recon_conflict"]
            resolve_tasks = by_kind.get("recon.resolve", [])
            pending_resolve = [t for t in resolve_tasks
                               if t["status"] in ("queued", "running", "blocked")]
            if pending_resolve:
                return "pending", f"冲突裁决未完成：{len(pending_resolve)} 个任务"
            if conflicts and not resolve_tasks:
                return "pending", f"发现 {len(conflicts)} 个冲突，待裁决"
            if not recon_cfg.get("fofaEnabled"):
                return "pass", "FOFA 未启用（按配置跳过暴露面侦察）"
            fofa_records = int(self._config(eid).get("fofaRecords", 0) or 0)
            if fofa_records == 0:
                return "pass", "本地无 FOFA 记录，抽样不适用（已生成查询式）"
            samples = 0
            for task in done("recon.fofa"):
                result = parse_json(task.get("result"), {})
                payload = result.get("payload") or {}
                stats = payload.get("stats") or {}
                samples += int(stats.get("samples", 0) or 0)
                samples = max(samples, len(result.get("samples") or []))
            sampling_skipped = any(f["kind"] == "sampling_skipped" for f in findings)
            if samples < 3 and not sampling_skipped:
                return "pending", f"FOFA 抽样 {samples}/3"
            return "pass", f"抽样 {samples} 条；冲突 {len(conflicts)} 项已处理"

        if gate_id == "G2":
            if failed("mark.plan") or failed("mark.audit"):
                return "fail", "标记任务失败"
            if not done("mark.plan"):
                return "pending", "等待覆盖台账与任务分解"
            if not done("mark.audit"):
                return "pending", "等待标记漏检审计"
            active_chains = [c for c in chains if c["status"] != "duplicate"]
            coverage_note = any(f["kind"] == "coverage_note" for f in findings)
            if not chains:
                if coverage_note:
                    return "pass", "无候选链（缺料），已记录缺口与获取路径"
                attempts = int(self._config(eid).get("replanAttempts") or 0)
                if attempts >= 3:
                    return "fail", "marker 连续 3 次未能建链：需要人工确认目标制品或调整建链口径"
                return "fail", "没有任何候选链"
            has_functions = bool(self.db.one(
                "SELECT id FROM functions WHERE engagement_id = ? LIMIT 1", (eid,)))
            if not has_functions and not coverage_note:
                return "pending", "覆盖台账为空且没有缺口说明"
            if has_functions:
                count = int((self.db.one(
                    "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?",
                    (eid,)) or {}).get("n") or 0)
                return "pass", f"候选链 {len(active_chains)} 条；覆盖台账 {count} 个函数"
            return "pass", f"候选链 {len(active_chains)} 条；无源码，覆盖台账为空"

        if gate_id == "G3":
            active_chains = [c for c in chains if c["status"] != "duplicate"]
            code_functions = int((self.db.one(
                "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ? "
                "AND file IS NOT NULL AND file != ''", (eid,)) or {}).get("n") or 0)
            if not active_chains and not code_functions:
                return "fail", "缺料：0 条链且 0 个真实函数，不能当作分析完成；先导入/解包制品台账"
            if not active_chains:
                coverage_note = any(f["kind"] == "coverage_note" for f in findings)
                if coverage_note:
                    return "pending", (f"有 {code_functions} 个真实函数但 0 条候选链；"
                                       "需先由 marker 依据危险汇点/监听面建立候选链")
                return "pending", "没有链路也没有缺口说明"
            analysis_tasks = [t for t in tasks if str(t["kind"]).startswith("analysis.")]
            if not analysis_tasks:
                return "pending", "没有分析任务"
            open_tasks = [t for t in analysis_tasks
                          if t["status"] in ("queued", "running", "blocked")]
            if open_tasks:
                return "pending", f"分析任务未收敛：{len(open_tasks)} 个在办"
            unanalyzed = [c for c in active_chains if not str(c.get("analysis_by") or "").strip()]
            if unanalyzed:
                return "pending", f"{len(unanalyzed)} 条候选链尚无分析结论"
            return "pass", "所有候选链已有结论"

        if gate_id == "G4":
            active_chains = [c for c in chains if c["status"] != "duplicate"]
            if not active_chains:
                coverage_note = any(f["kind"] == "coverage_note" for f in findings)
                if coverage_note:
                    return "pass", "没有链路可评分（缺料路径）"
                return "pending", "没有可评分的链路"
            scored = 0
            missing_dual = []
            for chain in active_chains:
                score = parse_json(chain.get("score"), {}) or {}
                if isinstance(score, dict) and "total" in score:
                    scored += 1
                    total = int(score.get("total") or 0)
                    dual = score.get("dualReview") or parse_json(chain.get("audits"), [])
                    if total >= 60 and not dual:
                        missing_dual.append(chain.get("title", ""))
            if scored < len(active_chains):
                return "pending", f"评分 {scored}/{len(active_chains)}"
            if missing_dual:
                return "pending", f"{len(missing_dual)} 条高分链缺少第二评审"
            return "pass", f"{scored} 条链已完成评分"

        if gate_id == "G5":
            scopes = {a["scope"] for a in audits}
            missing = {"recon", "marker", "analysis"} - scopes
            if missing:
                return "pending", "缺少审计：" + "、".join(sorted(missing))
            attempts = {
                scope: len([t for t in done(f"judge.audit.{scope}")])
                for scope in ("recon", "marker", "analysis")
            }
            failing = [a for a in audits if a["verdict"] == "fail"]
            hard_fail = [a for a in failing if attempts.get(a["scope"], 0) < 2]
            caveat = [a["scope"] for a in failing if attempts.get(a["scope"], 0) >= 2]
            if hard_fail:
                return "fail", f"{len(hard_fail)} 项审计未通过"
            needs_fix = [a for a in audits if a["verdict"] == "needs-fix"]
            if caveat:
                note = ("三类审计完成；" + "、".join(sorted(set(caveat))) +
                        " 经两轮补审仍 fail，按保留意见放行")
                return "pass", note
            note = (f"三类审计完成；{len(needs_fix)} 项需修补（不阻断）" if needs_fix
                    else "三类审计通过")
            return "pass", note

        if gate_id == "G6":
            eligible = self._g6_eligible_chains(eid)
            if not eligible:
                return "pass", f"无待溯源的候选链（scope={self._g6_cfg()['scope']}）"
            traces = self._llm_traces(eid)
            missing, unverified, pending_promote = [], [], []
            triggerable = 0
            for row in eligible:
                tr = traces.get(row.get("id")) or {}
                title = str(row.get("title") or row.get("id"))[:40]
                if not self._trace_final(tr):
                    missing.append(title)
                    continue
                verdict = tr.get("verdict")
                if verdict == "triggerable":
                    if (not tr.get("evidenceVerified")
                            or str(tr.get("confidence") or "").lower() == "low"):
                        unverified.append(title)
                        continue
                    triggerable += 1
                    key = self._chain_key(row)
                    rs = self.db.query(
                        "SELECT status FROM tasks WHERE engagement_id = ? AND kind = 'judge.score' "
                        "AND dedup_key LIKE ? ORDER BY created_at DESC",
                        (eid, f"g6.rescore:{key}%"))
                    if (str(row.get("status") or "") not in ("verified-static", "verified")
                            or not any(str(t.get("status") or "") == "done" for t in rs)):
                        pending_promote.append(title)
            if unverified:
                return "fail", (f"{len(unverified)} 条 triggerable 证据未核对通过/置信不足："
                                + "、".join(unverified[:3]))
            if missing:
                return "pending", (f"待溯源 {len(missing)}/{len(eligible)}："
                                   + "、".join(missing[:3]))
            if pending_promote:
                return "pending", (f"{len(pending_promote)} 条可触发链待提为静态已验证并重评："
                                   + "、".join(pending_promote[:3]))
            return "pass", (f"溯源完成 {len(eligible)} 条；可触发 {triggerable} 条"
                            "（已提为静态已验证并完成重评）")
        return "pending", "未知关卡"

    def gates_for_view(self, eid: str) -> list[dict]:
        """关卡视图状态（给控制台画灯用）。

        fail 只表示"这个关卡真的硬性不过"：
          - 还没跑到的后续阶段 ⇒ pending（未开始，不许画红）
          - 手动模式等待人工推进 / 模型不可用暂停 ⇒ pending（闸门本身没判死）
          - 别的暂停（卡关、用户手动暂停）且关卡就是当前/已过的阶段 ⇒ fail
        """
        eng = self._eng(eid) or {}
        cfg = self._config(eid)
        awaiting = bool(cfg.get("awaitingManual"))
        soft_pause = awaiting or str(cfg.get("blockedKind") or "") == "llm"
        phase = eng.get("phase") or ""
        phase_pos = PHASES.index(phase) if phase in PHASES else len(PHASES)
        out = []
        phase_label = PHASE_LABEL.get(phase) or phase
        for gate in GATES:
            status, detail = self.gate_status(eid, gate["id"])
            forced = gate["id"] in (cfg.get("forcedGates") or [])
            after = gate.get("after", "")
            after_pos = PHASES.index(after) if after in PHASES else -1
            if after_pos > phase_pos and not forced:
                # 还没走到这一关：一律 pending（0 链/0 达标链触发的空“通过”不算数，
                # 别让 G4/G6 在 recon 阶段就提前亮绿）
                out.append({
                    "id": gate["id"], "name": gate["name"], "after": after,
                    "detail": gate["detail"], "status": "pending",
                    "note": f"尚未到达（当前阶段：{phase_label}）",
                })
                continue
            if status == "pass":
                view_status = "forced" if forced else "pass"
            elif after_pos < phase_pos:
                # 这道关之前已经过了，后面的阶段（审计/补证）又把工作打回来 ⇒ 重开
                view_status = "reopened"
            elif eng.get("status") in ("idle", "running"):
                view_status = "pending"
            elif soft_pause or after_pos > phase_pos:
                view_status = "pending"
            else:
                view_status = "fail"
            out.append({
                "id": gate["id"], "name": gate["name"], "after": after,
                "detail": gate["detail"], "status": view_status,
                "note": detail if status != "pass" else "",
            })
        return out

    # ================================================================== 阶段任务补齐
    def _chain_key(self, row: dict) -> str:
        return str(row.get("dedup_key") or row.get("id") or "")

    def _g3_prefilter_pending(self, eid: str, rows: list[dict]) -> list[dict]:
        """廉价规则预筛：明显安全（常量长度等）的候选不送 LLM。

        只把“局部能证明写不坏”的候选标记为 local_safe，写入 local_analysis，
        其余原样返回给批处理。规则保守：靠不住的都留给 LLM（见 g3_prefilter.py）。
        """
        out: list[dict] = []
        facts_cache: dict[str, dict] = {}
        for row in rows:
            dk = str(row.get("dedup_key") or "")
            slug = ida_slices.slug_from_key(dk) if dk.startswith("ida:") else ""
            if not slug:
                out.append(row)
                continue
            if slug not in facts_cache:
                facts_cache[slug] = ida_slices.find_facts(self.runs_dir, eid, slug) or {}
            verdict = g3_prefilter.obvious_safe(facts_cache[slug], row)
            if not verdict:
                out.append(row)
                continue
            local = {
                "verdict": "local_safe",
                "summary": str(verdict.get("reason") or "")[:800],
                "buffer": "",
                "lengthCheck": str(verdict.get("reason") or "")[:400],
                "pendingExternalInputs": [],
                "evidence": list(verdict.get("evidence") or [])[:5],
                "localCallChain": [],
            }
            self.db.update("chains", row["id"], {
                "analysis_by": "rule-prefilter",
                "local_analysis": local,
                "notes": ("规则预筛（未调 LLM）：" + str(verdict.get("reason") or ""))[:2000],
                "updated_at": now_iso(),
            }, json_fields=("local_analysis",))
        return out

    def _plan_g3_batches(self, eid: str, rows: list[dict], max_batch: int = 6,
                         min_batch: int = 4) -> list[list[dict]]:
        """G3 打包：按 (slug, funcEa) 分桶，不足 min_batch 时合并调用关系相邻的函数。

        分桶依据来自 dedup_key: ida:<slug>:<funcEa>:<import>:<callEa>。
        相邻 = callers/callees 或 tableReaders 的间接边（同一二进制内）。
        每批最多 max_batch 条（默认 6），避免上下文过长/模型漏项。
        """
        from collections import defaultdict
        buckets: dict[tuple[str, str], list[dict]] = {}
        for row in rows:
            dk = str(row.get("dedup_key") or "")
            parts = dk.split(":")
            if len(parts) >= 5 and parts[0] == "ida":
                key = (parts[1], parts[2].lower())
            else:
                key = ("_", str(row.get("id") or ""))
            buckets.setdefault(key, []).append(row)
        if not buckets:
            return []
        # 同二进制候选函数之间的无向邻接（callers ↔ callee、表读者 ↔ 登记函数）
        adj: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
        by_slug: dict[str, set[str]] = defaultdict(set)
        for slug, ea in buckets:
            if slug != "_":
                by_slug[slug].add(ea)
        for slug, eas in by_slug.items():
            facts = ida_slices.find_facts(self.runs_dir, eid, slug) or {}
            for fn in facts.get("functions") or []:
                fea = str(fn.get("ea") or "").lower()
                fkey = (slug, fea)
                for caller in fn.get("callers") or []:
                    ckey = (slug, str(caller).lower())
                    if ckey in buckets:
                        adj[fkey].add(ckey)
                        adj[ckey].add(fkey)
                for reader in fn.get("tableReaders") or []:
                    if not isinstance(reader, dict):
                        continue
                    rkey = (slug, str(reader.get("funcEa") or "").lower())
                    if rkey in buckets:
                        adj[fkey].add(rkey)
                        adj[rkey].add(fkey)
        remaining = {k: list(v) for k, v in buckets.items()}
        batches: list[list[dict]] = []
        order = sorted(buckets, key=lambda k: (-len(buckets[k]), str(k)))
        for key in order:
            if key not in remaining:
                continue
            batch = list(remaining.pop(key))
            if len(batch) > max_batch:
                batches.extend(batch[i:i + max_batch]
                               for i in range(0, len(batch), max_batch))
                continue
            batch_keys = [key]
            while len(batch) < min_batch:
                cands: set[tuple[str, str]] = set()
                for bk in batch_keys:
                    for nk in adj.get(bk, ()):
                        if nk in remaining and len(batch) + len(remaining[nk]) <= max_batch:
                            cands.add(nk)
                if not cands:
                    break
                pick = max(cands, key=lambda nk: (len(remaining[nk]), str(nk)))
                batch.extend(remaining.pop(pick))
                batch_keys.append(pick)
            if len(batch) > max_batch:
                batches.extend(batch[i:i + max_batch]
                               for i in range(0, len(batch), max_batch))
            else:
                batches.append(batch)
        return batches

    def ensure_phase_tasks(self, eid: str, phase: str) -> int:
        """按阶段补齐应存在的任务（幂等）。返回本次新建数量。

        【思路】不用提前把整条流水线的工单都排好 —— driver 每转一圈就调一次这个，
        现算"当前阶段还欠什么活"，缺的就 _enqueue 一条（dedupKey 保证只建一次）。
        所以中途重启、补派、返工、重复进同一个阶段都不会重复派单。
        例：
          recon 阶段会补：survey / artifacts / surface /(开关)cve fofa /
                          (有二进制)binary / 2 条交叉核对 /(冲突)resolve /
                          (没源码)followup /(没函数)env.prepare
          marking 阶段：mark.plan → mark.audit（后者依赖前者）→ 0 链且有函数时 replan
          analysis 阶段：每条未分析的链派一条分析单（trace/verify/binary）+
                         sweep 扫尾 +（首轮）深链拆分
          judging 阶段：每条没评分的链派一条 judge.score
          audit 阶段：recon/marker/analysis 三个 scope 的审计各一条，fail 再补审
        """
        created = 0
        limit_budget = lambda key, default: int((self.settings.limits or {}).get(key, default) or default)

        def add(spec: dict) -> str | None:
            nonlocal created
            tid = self._enqueue(eid, spec)
            if tid:
                created += 1
            return tid

        def task_row(dedup: str) -> dict | None:
            return self.db.one(
                "SELECT * FROM tasks WHERE engagement_id = ? AND dedup_key = ?", (eid, dedup))

        def once_per_phase() -> None:
            if phase in ("recon", "marking", "analysis", "judging", "audit"):
                add({"kind": "commander.review", "priority": 60,
                     "dedupKey": f"commander.review:{phase}",
                     "title": f"指挥官值守（{PHASE_LABEL.get(phase, phase)}）",
                     "brief": "看当前关卡/队列/链，给出下一步动作。"})
                add({"kind": "oversight.scan", "priority": 55,
                     "dedupKey": f"oversight:{phase}",
                     "title": f"监督循环（{PHASE_LABEL.get(phase, phase)}）",
                     "brief": "检查怠工、卡死任务与信息断层。"})

        if phase == "recon":
            self._import_ledger_functions(eid)
            target = self._target(eid)
            add({"kind": "recon.survey", "priority": 95, "dedupKey": "recon.survey:auto",
                 "title": "项目全景图", "brief": "制品盘点 + 源码危险汇点扫描 + 本地情报解析"})
            report_ids: list[str] = []
            for kind, title, priority in (
                ("recon.artifacts", "固件/源码盘点", 88),
                ("recon.surface", "接口面与授权矩阵", 86),
            ):
                tid = add({"kind": kind, "priority": priority, "dedupKey": f"{kind}:auto",
                           "title": title, "brief": "侦察报告（可复核，带缺口说明）"})
                row = task_row(f"{kind}:auto")
                if tid or row:
                    report_ids.append((tid or row["id"]))
            recon_cfg = self.settings.data.get("recon") or {}
            for enabled, kind, title, priority in (
                (bool(recon_cfg.get("fofaEnabled")), "recon.fofa", "指纹与暴露面（离线）", 84),
                (bool(recon_cfg.get("cveEnabled")), "recon.cve", "漏洞与在野利用（本地情报）", 84),
            ):
                if not enabled:
                    continue
                tid = add({"kind": kind, "priority": priority, "dedupKey": f"{kind}:auto",
                           "title": title, "brief": "侦察报告（本地导出，不主动连接目标）"})
                row = task_row(f"{kind}:auto")
                if tid or row:
                    report_ids.append((tid or row["id"]))
            if not str(target.get("binary_path") or "").strip():
                add({"kind": "recon.binaryplan", "priority": 90,
                     "dedupKey": "recon.binaryplan:1",
                     "title": "二进制选型（分析范围）",
                     "brief": "脚本普查 ELF 与引用 → 模型选出本轮进 IDA 的二进制与分级"})
            has_plan = (bool(self._config(eid).get("binaryPlan"))
                        or self._task_done(eid, "recon.binaryplan"))
            if str(target.get("binary_path") or "").strip() or has_plan:
                tid = add({"kind": "recon.binary", "priority": 86,
                           "dedupKey": "recon.binary:auto", "title": "二进制与 IDA 事实",
                           "brief": "调用 idalib 导出函数/危险导入交叉引用/反编译调用者"})
                row = task_row("recon.binary:auto")
                if tid or row:
                    report_ids.append((tid or row["id"]))
            for index in (1, 2):
                add({"kind": "recon.crosscheck", "priority": 80,
                     "dedupKey": f"recon.crosscheck:{index}", "deps": report_ids,
                     "title": f"交叉核对（视角 {index}/2）",
                     "brief": "两条侦察线互相核对：版本口径、指纹抽样、缺口与冲突"})
            findings = self.db.query(
                "SELECT * FROM findings WHERE engagement_id = ? AND kind = 'recon_conflict'",
                (eid,))
            existing_resolve = self.db.one(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'recon.resolve' LIMIT 1",
                (eid,))
            if findings and not existing_resolve:
                add({"kind": "recon.resolve", "priority": 82,
                     "dedupKey": "recon.resolve:1", "title": "冲突裁决",
                     "brief": "对侦察冲突逐项给出裁决与依据"})
            max_follow = limit_budget("maxReconFollowups", 50)
            idx = self._artifact_index(eid)
            no_source = not idx.get("rootfs") and not (self._survey(eid).get("summary") or {}).get("sourceFiles")
            if no_source and max_follow > 0:
                for n in range(1, max_follow + 1):
                    dedup = f"recon.followup:{n}"
                    row = task_row(dedup)
                    if row:
                        continue
                    if int((self._config(eid).get("followupCount") or 0)) >= max_follow:
                        break
                    add({"kind": "recon.followup", "priority": 60, "dedupKey": dedup,
                         "title": "补充侦察：制品缺口确认",
                         "brief": "确认缺固件/源码/台账的获取路径，不主动下载未授权固件"})
                    self._set_config(eid, {
                        "followupCount": int((self._config(eid).get("followupCount") or 0)) + 1})
                    break
            function_count = int((self.db.one(
                "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            if function_count == 0 and not task_row("env:prepare"):
                add({"kind": "env.prepare", "priority": 70, "dedupKey": "env:prepare",
                     "title": "准备分析环境：制品/解包/台账",
                     "brief": "检查固件、解包树与现成台账；缺失时写清阻塞原因"})
            once_per_phase()

        elif phase == "marking":
            self._import_ledger_functions(eid)
            plan_id = add({"kind": "mark.plan", "priority": 92, "dedupKey": "mark.plan:auto",
                           "title": "覆盖台账与任务分解",
                           "brief": "建立覆盖台账；把危险汇点/监听面/情报拆成不重复的候选链"})
            plan_row = task_row("mark.plan:auto")
            audit_dedup = "mark.audit:auto"
            add({"kind": "mark.audit", "priority": 85, "dedupKey": audit_dedup,
                 "deps": [plan_row["id"]] if plan_row else [plan_id] if plan_id else [],
                 "title": "漏检与矛盾审计", "brief": "核对函数覆盖、重复链与相互矛盾"})
            audit_row = task_row(audit_dedup)
            if audit_row and audit_row.get("status") == "done":
                result = parse_json(audit_row.get("result"), {}) or {}
                gaps = [f for f in (result.get("findings") or [])
                        if f.get("kind") in ("chain_gap", "coverage")]
                if gaps and not task_row("mark.supply:auto"):
                    add({"kind": "mark.supply", "priority": 70,
                         "dedupKey": "mark.supply:auto", "title": "补料：依据调用图补建候选链",
                         "brief": "按调用图台账补建深链候选；无台账则记录缺口"})
            chains_n = int((self.db.one(
                "SELECT COUNT(*) AS n FROM chains WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            functions_n = int((self.db.one(
                "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            active_plan = self.db.one(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'mark.plan' "
                "AND status IN ('queued','running')", (eid,))
            plan_done = bool(self._task_done(eid, "mark.plan"))
            if chains_n == 0 and functions_n > 0 and plan_done and not active_plan:
                attempts = int(self._config(eid).get("replanAttempts") or 0)
                if attempts < 3:
                    self._set_config(eid, {"replanAttempts": attempts + 1})
                    add({"kind": "mark.plan", "priority": 93,
                         "dedupKey": f"mark:replan:{attempts + 1}",
                         "title": "重建候选链（依据代码事实）",
                         "brief": "依据危险函数/调用边/监听面重建候选链"})
            once_per_phase()

        elif phase == "analysis":
            self._import_ledger_functions(eid)
            chains = self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))
            ida_pending: list[dict] = []
            for row in chains:
                if str(row.get("status") or "") == "duplicate":
                    continue
                if str(row.get("analysis_by") or "").strip():
                    continue
                chain = self._chain_view(row)
                key = self._chain_key(row)
                dedup = chain.get("dedupKey") or ""
                evidence = chain.get("evidence") or []
                if row.get("kind") == "analysis.binary" or any(
                        isinstance(e, dict) and e.get("kind") == "ida" for e in evidence):
                    kind = "analysis.binary"
                elif dedup.startswith(("cve:", "intel:", "combo:")):
                    kind = "analysis.verify"
                else:
                    kind = "analysis.trace"
                if kind == "analysis.binary":
                    ida_pending.append(row)
                    continue
                add({"kind": kind, "priority": 78, "dedupKey": f"analysis:{key}",
                     "payload": {"chainId": row["id"]},
                     "title": f"追踪：{str(row.get('title') or '')[:80]}",
                     "brief": "逐跳复核入口可达性、参数可控性、过滤绕过与汇点执行"})
            # G3: cheap rule prefilter + batch 2..6 candidates per model call.
            if ida_pending:
                remaining = self._g3_prefilter_pending(eid, ida_pending)
                for batch in self._plan_g3_batches(eid, remaining):
                    if len(batch) == 1:
                        row0 = batch[0]
                        add({"kind": "analysis.binary", "priority": 78,
                             "dedupKey": f"analysis:{self._chain_key(row0)}",
                             "payload": {"chainId": row0["id"]},
                             "title": f"追踪：{str(row0.get('title') or '')[:80]}",
                             "brief": "单条候选：按 40-analysis 做本文件局部判定"})
                        continue
                    ids = [str(r["id"]) for r in batch]
                    sig = hashlib.sha1("|".join(sorted(ids)).encode("utf-8")).hexdigest()[:16]
                    add({"kind": "analysis.binary", "priority": 78,
                         "dedupKey": f"analysis:batch:{sig}",
                         "payload": {"chainIds": ids},
                         "title": f"批量分析 {len(batch)} 条：{str(batch[0].get('title') or '')[:64]}",
                         "brief": "同函数 / 相邻函数合并的一批候选；逐条独立做本文件局部判定，输出每条的 dedupKey + localAnalysis"})
            # 深链拆分（有调用图 xrefs 台账时，一次性）
            if not self._config(eid).get("deepSeeded"):
                self._deep_seed_tasks(eid)
            chains_n = len([c for c in chains if c["status"] != "duplicate"])
            if chains_n > 0 and not task_row("analysis.sweep:auto"):
                # sweep 依赖已有链分析任务，保证先分析再扫尾
                chain_task_ids = [t["id"] for t in self.db.query(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND kind LIKE 'analysis.%' "
                    "AND dedup_key LIKE 'analysis:%' AND status IN ('queued','running','failed')",
                    (eid,))]
                add({"kind": "analysis.sweep", "priority": 50,
                     "dedupKey": "analysis.sweep:auto", "deps": chain_task_ids,
                     "title": "覆盖率扫尾", "brief": "把链步骤函数标记 analyzed，统计覆盖率"})
            idx = self._artifact_index(eid)
            if (idx.get("rootfs") or idx.get("firmware")) and not task_row("env:qemu"):
                add({"kind": "env.qemu", "priority": 45, "dedupKey": "env:qemu",
                     "title": "仿真环境可行性评估",
                     "brief": "基于解包树/固件给出 QEMU 仿真可行性与缺口（不自动启动）"})
            functions_n = int((self.db.one(
                "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            if chains_n == 0 and functions_n > 0:
                attempts = int(self._config(eid).get("replanAttempts") or 0)
                active_plan = self.db.one(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'mark.plan' "
                    "AND status IN ('queued','running')", (eid,))
                if attempts < 3 and not active_plan:
                    self._set_config(eid, {"replanAttempts": attempts + 1})
                    add({"kind": "mark.plan", "priority": 93,
                         "dedupKey": f"mark:replan:{attempts + 1}",
                         "title": "重建候选链（依据代码事实）",
                         "brief": "依据危险函数/调用边/监听面重建候选链"})
            once_per_phase()

        elif phase == "judging":
            chains = self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))
            for row in chains:
                if str(row.get("status") or "") == "duplicate":
                    continue
                score = parse_json(row.get("score"), None)
                if isinstance(score, dict) and "total" in score:
                    continue
                key = self._chain_key(row)
                add({"kind": "judge.score", "priority": 72,
                     "dedupKey": f"judge.score:{key}", "payload": {"chainId": row["id"]},
                     "title": f"评分：{str(row.get('title') or '')[:60]}",
                     "brief": "按六维标尺打分；≥60 分强制第二评审"})
            once_per_phase()

        elif phase == "audit":
            for scope, kind in (("recon", "judge.audit.recon"),
                                ("marker", "judge.audit.marker"),
                                ("analysis", "judge.audit.analysis")):
                audit_row = self.db.one(
                    "SELECT * FROM audits WHERE engagement_id = ? AND scope = ?", (eid, scope))
                done_count = len([t for t in self.db.query(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND kind = ? AND status = 'done'",
                    (eid, kind))])
                active = self.db.one(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND kind = ? "
                    "AND status IN ('queued','running')", (eid, kind))
                if audit_row is None:
                    if done_count == 0 and not active:
                        add({"kind": kind, "priority": 76, "dedupKey": f"audit:{scope}:0",
                             "payload": {"scope": scope}, "title": f"审计：{scope}",
                             "brief": "独立审计并给出 pass/needs-fix/fail 与抽样依据"})
                elif str(audit_row.get("verdict") or "") == "fail" and done_count < 2 and not active:
                    add({"kind": kind, "priority": 80,
                         "dedupKey": f"audit:{scope}:{done_count}",
                         "payload": {"scope": scope, "attempt": done_count + 1},
                         "title": f"补审（第 {done_count + 1} 次）：{scope}",
                         "brief": "补跑审计，给出 pass/needs-fix/fail 与依据"})
                elif str(audit_row.get("verdict") or "") == "needs-fix" and scope == "analysis":
                    if not task_row("audit.fix.analysis"):
                        add({"kind": "analysis.fix", "priority": 82,
                             "dedupKey": "audit.fix.analysis",
                             "title": "补证与复审（分析审计 needs-fix）",
                             "brief": "对缺 file/fn/line 的链补证重做"})
            idx = self._artifact_index(eid)
            if (idx.get("rootfs") or idx.get("firmware")) and not task_row("judge.audit.qemu:auto"):
                add({"kind": "judge.audit.qemu", "priority": 48,
                     "dedupKey": "judge.audit.qemu:auto",
                     "title": "QEMU 复现校验可行性",
                     "brief": "判断现有制品能否在 QEMU 复现；只给结论与缺口"})
            once_per_phase()

        elif phase == "tracing":
            self._import_ledger_functions(eid)
            traces = self._llm_traces(eid)
            for row in self._g6_eligible_chains(eid):
                self._g6_dispatch(eid, row, traces)
            once_per_phase()

        elif phase == "reporting":
            pass
        return created

    # ================================================================== 深链拆分
    def _deep_seed_tasks(self, eid: str) -> int:
        """【多 Agent 的层次化任务拆分，只在 analysis 阶段跑一次】

        数据来源：制品的 xrefs 调用图台账（函数 A 调 B 调 C… 的深层调用链）。
        做法：
          - 浅链（depth<3）：直接一条 analysis.verify 工单，不折腾；
          - 深链（depth≥3）：拆成一棵树 ——
                chain.deepcall:step:{digest}:{i}  每一层一步（analysis.trace），
                deepcall:root:{digest}           汇总（deps=全部 step，等它们完才跑），
                deepcall:verify:{digest}         独立复核（deps=root，防自己检查自己）。
          子任务用 payload.depthPath 告诉 handler"你负责这条路径的哪一层"，
          parent_id 串起父子关系，deps 保证先后顺序。
        这就是 Agent 开发里的"subagent / 分治"：一个总任务拆给多个小任务并行跑，
        再汇总；同时用 maxDeepChains / subagentDepth 限额防失控爆炸。
        （数字按 settings.limits 来，默认最多 3 条深链、深度 5；按 digest 去重。）
        """
        root = self._product_root(eid)
        if not root:
            self._set_config(eid, {"deepSeeded": True})
            return 0
        idx = self._artifact_index(eid)
        xrefs = [item for item in idx.get("ledgers", [])
                 if item.get("kind") == "xrefs" and ".bak" not in item.get("path", "").lower()]
        if not xrefs:
            self._set_config(eid, {"deepSeeded": True})
            return 0
        xrefs.sort(key=lambda item: "elf" not in item.get("path", "").lower())
        deeps: list[dict] = []
        for ledger in xrefs:
            csv_path = os.path.join(root, str(ledger.get("path", "")).replace("/", os.sep))
            try:
                deeps = artifacts_mod.deep_call_chains(csv_path, limit=40)
            except Exception:  # noqa: BLE001
                deeps = []
            if deeps:
                break
        created = 0
        trees = self._rootfs_trees(eid)
        max_chains = int((self.settings.limits or {}).get("maxDeepChains", 3) or 3)
        max_depth = int((self.settings.limits or {}).get("subagentDepth", 5) or 5)
        api = self._resolve_agents(eid)
        for item in deeps:
            if created >= max_chains:
                break
            file = str(item.get("file") or "")
            path = [str(name) for name in item.get("path") or []]
            if not file or len(path) < 3:
                continue
            canon = artifacts_mod.resolve_product_path(root, file, trees)
            if not canon:
                continue
            digest = hashlib.sha1(f"{canon}::{'->'.join(path)}".encode("utf-8")).hexdigest()[:12]
            root_key = f"deepcall:root:{digest}"
            if self.db.one("SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                           (eid, root_key)):
                continue
            depth = len(path) - 1
            if depth < max_depth and depth < 3:
                add = self._enqueue(eid, {
                    "kind": "analysis.verify", "priority": 76,
                    "dedupKey": f"deepcall:single:{digest}", "agent_id": None,
                    "title": f"深链（{depth} 层，单 agent）[{digest[:6]}]：{path[0][:40]}",
                    "brief": "一次走完整条链：每步是否存在、参数是否可控、汇点是否可控",
                    "payload": {"file": canon, "depthPath": path}})
                created += 1 if add else 0
                continue
            child_ids: list[str] = []
            for index, name in enumerate(path, 1):
                key = f"deepcall:step:{digest}:{index}"
                tid = self._enqueue(eid, {
                    "kind": "analysis.trace", "priority": 80, "dedupKey": key,
                    "title": f"深链第{index}步[{digest[:6]}]：{name[:52]}",
                    "brief": f"{canon} 中的 {name}：是否存在、参数是否来自外部输入、往下调用了什么",
                    "payload": {"file": canon, "fn": name, "depthIndex": index,
                                "depthTotal": len(path), "depthPath": path}})
                row = self.db.one("SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                                  (eid, key))
                if tid or row:
                    child_ids.append(tid or row["id"])
                    if tid:
                        created += 1
            if not child_ids:
                continue
            parent_id = self._enqueue(eid, {
                "kind": "analysis.verify", "priority": 79, "dedupKey": root_key,
                "deps": child_ids,
                "title": f"深链汇总（{len(path)} 层）[{digest[:6]}]：{path[0][:32]}",
                "brief": "等所有子任务完成后汇总每步是否存在/参数是否可控/缺什么证据",
                "payload": {"file": canon, "depthPath": path, "orchestrate": True}})
            if parent_id or self.db.one("SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                                          (eid, root_key)):
                parent_row = self.db.one("SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key = ?",
                                         (eid, root_key))
                if parent_row:
                    for cid in child_ids:
                        self.db.update("tasks", cid, {"parent_id": parent_row["id"]})
                    self._enqueue(eid, {
                        "kind": "analysis.verify", "priority": 78,
                        "dedupKey": f"deepcall:verify:{digest}",
                        "deps": [parent_row["id"]],
                        "title": f"深链复核（{len(path)} 层）[{digest[:6]}]：{path[0][:28]}",
                        "brief": "独立复核汇总：逐层核对 file/函数名真实性与参数可控性论证",
                        "payload": {"file": canon, "depthPath": path, "dual": True}})
                    if parent_id:
                        created += 1
        self._set_config(eid, {"deepSeeded": True})
        if created:
            self._log(eid, f"按真实调用图派出深链任务 {created} 个", "info", "analysis")
        return created

    # ================================================================== 关卡补救
    def remediate_gate(self, eid: str, gate_id: str) -> bool:
        """关卡未过但缺的是任务/可补料时补派；返回是否新建了任务。

        【为什么需要它】driver 发现"关卡没过 + 没活干"时，不是马上暂停，而是
        先问一句"能不能再补个工单救一下？"。比如：
          G1：有侦察冲突却没派裁决 → 补 recon.resolve；交叉核对不足 2 条 → 补
          G2/G3：有函数没链 → 还有 replan 次数就补重新规划
          G4：链没评分 → 补 judge.score 等
          G5：某 scope 审计 fail 且补审还没满 2 次 → 补一轮审计
        返回 False 才走 pause_with_reason（把卡点暴露给用户）。
        """
        created = 0
        if gate_id == "G1":
            conflicts = self.db.query(
                "SELECT id FROM findings WHERE engagement_id = ? AND kind = 'recon_conflict'",
                (eid,))
            has_resolve = self.db.one(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'recon.resolve' LIMIT 1",
                (eid,))
            if conflicts and not has_resolve:
                created += 1 if self._enqueue(eid, {
                    "kind": "recon.resolve", "priority": 82, "dedupKey": "recon.resolve:1",
                    "title": "冲突裁决", "brief": "对侦察冲突逐项给出裁决与依据"}) else 0
            # 缺的交叉核对任务（比如被删）补一个
            cross = len([t for t in self.db.query(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'recon.crosscheck' "
                "AND status = 'done'", (eid,))])
            if cross < 2:
                created += 1 if self._enqueue(eid, {
                    "kind": "recon.crosscheck", "priority": 80,
                    "dedupKey": f"recon.crosscheck:retry:{cross}",
                    "title": f"补交叉核对（{cross + 1}/2）",
                    "brief": "两条侦察线互相核对：版本口径、指纹抽样、缺口与冲突"}) else 0
        elif gate_id in ("G2", "G3"):
            chains_n = int((self.db.one(
                "SELECT COUNT(*) AS n FROM chains WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            functions_n = int((self.db.one(
                "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
            if chains_n == 0 and functions_n > 0:
                attempts = int(self._config(eid).get("replanAttempts") or 0)
                if attempts < 3:
                    active = self.db.one(
                        "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'mark.plan' "
                        "AND status IN ('queued','running')", (eid,))
                    if not active:
                        self._set_config(eid, {"replanAttempts": attempts + 1})
                        created += 1 if self._enqueue(eid, {
                            "kind": "mark.plan", "priority": 93,
                            "dedupKey": f"mark:replan:{attempts + 1}",
                            "title": "重建候选链（依据代码事实）",
                            "brief": "依据危险函数/调用边/监听面重建候选链"}) else 0
        elif gate_id == "G4":
            chains = self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? AND status != 'duplicate'", (eid,))
            for row in chains:
                score = parse_json(row.get("score"), None)
                if isinstance(score, dict) and "total" in score:
                    continue
                key = self._chain_key(row)
                created += 1 if self._enqueue(eid, {
                    "kind": "judge.score", "priority": 85,
                    "dedupKey": f"judge:fix:{key}", "payload": {"chainId": row["id"]},
                    "title": f"补评分：{str(row.get('title') or '')[:40]}",
                    "brief": "按六维标尺补打分；证据不足写阻塞并给出封顶理由"}) else 0
        elif gate_id == "G5":
            for scope, kind in (("recon", "judge.audit.recon"),
                                ("marker", "judge.audit.marker"),
                                ("analysis", "judge.audit.analysis")):
                audit_row = self.db.one(
                    "SELECT * FROM audits WHERE engagement_id = ? AND scope = ?", (eid, scope))
                if audit_row and str(audit_row.get("verdict")) == "fail":
                    done_count = len([t for t in self.db.query(
                        "SELECT id FROM tasks WHERE engagement_id = ? AND kind = ? "
                        "AND status = 'done'", (eid, kind))])
                    if done_count < 2:
                        created += 1 if self._enqueue(eid, {
                            "kind": kind, "priority": 80,
                            "dedupKey": f"audit:{scope}:{done_count}",
                            "payload": {"scope": scope, "attempt": done_count + 1},
                            "title": f"补审（第 {done_count + 1} 次）：{scope}",
                            "brief": "补跑审计，给出 pass/needs-fix/fail 与依据"}) else 0
        elif gate_id == "G6":
            traces = self._llm_traces(eid)
            for row in self._g6_eligible_chains(eid):
                created += 1 if self._g6_dispatch(eid, row, traces) else 0
        return created > 0

    # ================================================================== 任务执行
    def _resolve_agents(self, eid: str) -> dict:
        agents = self.db.query("SELECT * FROM agents WHERE engagement_id = ?", (eid,))
        return {str(a.get("name") or ""): a for a in agents}

    def _ensure_agent(self, eid: str, role: str, name: str) -> dict:
        row = self.db.one("SELECT * FROM agents WHERE engagement_id = ? AND name = ?", (eid, name))
        if row:
            return row
        aid = new_id("agt")
        self.db.insert("agents", {
            "id": aid, "engagement_id": eid, "role": role, "name": name,
            "slot": 1, "status": "idle", "model": "langgraph", "created_at": now_iso(),
        })
        self._emit(eid, "agent.created", {"agentId": aid, "role": role, "name": name})
        return self.db.one("SELECT * FROM agents WHERE id = ?", (aid,)) or {"id": aid, "name": name}

    def _agent_for_task(self, eid: str, kind: str) -> dict | None:
        override = ROLE_OF_KIND.get(kind)
        if override:
            role, name = override
        elif kind.startswith("analysis."):
            role, name = "analysis", "analysis-01"
        elif kind.startswith("judge.audit"):
            role, name = "judger", "judger-01"
        elif kind == "judge.score":
            role, name = "judger", "judger-01"
        elif kind.startswith("env."):
            role, name = "env", "env-prep-01"
        elif kind == "report.build":
            role, name = "commander", "commander"
        else:
            role, name = "analysis", "analysis-01"
        return self._ensure_agent(eid, role, name)

    def _runnable_tasks(self, eid: str, phase: str) -> list[dict]:
        allowed = PHASE_KINDS.get(phase, set())
        rows = self.db.query(
            "SELECT * FROM tasks WHERE engagement_id = ? AND status = 'queued' "
            "ORDER BY priority DESC, created_at ASC", (eid,))
        ready = []
        for row in rows:
            kind = str(row.get("kind") or "")
            if kind not in allowed and not kind.startswith("analysis.deep"):
                continue
            deps = parse_json(row.get("deps"), [])
            if deps:
                placeholders = ",".join("?" for _ in deps)
                n = int((self.db.one(
                    f"SELECT COUNT(*) AS n FROM tasks WHERE id IN ({placeholders}) "
                    "AND status IN ('done','cancelled','failed')", tuple(deps)) or {}).get("n") or 0)
                if n != len(deps):
                    continue
            ready.append(row)
        return ready

    def _claim_task(self, eid: str, row: dict) -> None:
        agent = self._agent_for_task(eid, str(row.get("kind") or ""))
        now = now_iso()
        self.db.update("tasks", row["id"], {
            "status": "running", "started_at": now,
            "agent_id": agent["id"] if agent else row.get("agent_id")})
        if agent:
            self.db.update("agents", agent["id"], {"status": "working"})
        self._emit(eid, "task.updated", {"taskId": row["id"], "kind": row.get("kind"),
                                          "status": "running"})

    def execute_task(self, eid: str, task_id: str) -> dict:
        """【worker 节点唯一调用的方法：一条工单从头跑到尾】

        流程：取工单 → (queued 则) 认领为 running、对应 Agent 置 working →
              按 kind 找 handler 执行 → 成功写 done+result 并给 Agent 记一笔 →
              任何异常都捕住：写 failed + 一条 task_failed finding + Agent 置回 idle。
        「失败也落库、也可见」是硬要求：不允许任务静默消失或让整张图崩掉。
        payload 里的参数（chainId、depthPath、entry…）就是这条工单的"指令"。
        """
        row = self.db.one("SELECT * FROM tasks WHERE id = ?", (task_id,))
        if not row or str(row.get("status")) not in ("queued", "running"):
            return {}
        if str(row.get("status")) == "queued":
            self._claim_task(eid, row)
        now = now_iso()
        agent = self.db.one("SELECT * FROM agents WHERE id = ?", (row.get("agent_id"),)) if row.get("agent_id") else None
        try:
            handler = self._handler_for(str(row.get("kind") or ""))
            res = handler(eid, row) or {}
            if not isinstance(res, dict):
                res = {"summary": str(res)}
        except llm.LLMUnavailable as error:
            # 真实模型接口不可用：这不是"工单做失败"，而是基础设施断了。
            # 工单退回 queued（不写 task_failed、不退回规则），异常继续上抛，
            # 由 _run_job 统一把整单暂停并保留断点，等人工修复后从断点继续。
            self._log(eid, f"模型不可用，工单退回队列 {row.get('kind')}：{error}", "warn", "llm")
            self.db.update("tasks", task_id, {
                "status": "queued", "started_at": None, "ended_at": None,
                "result": {"summary": f"模型接口不可用，待恢复后重跑（{error.code}）"[:300],
                           "error": str(error)[:400], "code": error.code},
            }, json_fields=("result",))
            if agent:
                self.db.update("agents", agent["id"], {"status": "idle"})
            self._emit(eid, "task.updated", {"taskId": task_id, "kind": row.get("kind"),
                                              "status": "queued", "note": "llm_unavailable"})
            raise
        except Exception as error:  # noqa: BLE001
            tb = traceback.format_exc()
            self._log(eid, f"任务失败 {row.get('kind')}：{error}", "error", str(row.get("kind")))
            self.db.update("tasks", task_id, {
                "status": "failed", "ended_at": now_iso(),
                "result": {"summary": f"执行失败：{error}", "error": str(error),
                           "trace": tb[-800:]}}, json_fields=("result",))
            self._append_finding(eid, {
                "kind": "task_failed", "title": f"任务失败：{str(row.get('title'))[:80]}",
                "detail": f"{row.get('kind')} 执行失败：{error}\n{tb[-400:]}",
                "severity": "medium", "provenance": "engine", "refs": [task_id]})
            if agent:
                self.db.update("agents", agent["id"], {"status": "idle"})
            self._emit(eid, "task.updated", {"taskId": task_id, "kind": row.get("kind"),
                                              "status": "failed"})
            return {}
        self.db.update("tasks", task_id, {
            "status": "done", "ended_at": now_iso(), "result": res}, json_fields=("result",))
        if agent:
            self.db.update("agents", agent["id"], {
                "status": "idle",
                "task_done": int(agent.get("task_done") or 0) + 1,
                "last_text": str(res.get("summary", ""))[:400]})
        self._emit(eid, "task.updated", {
            "taskId": task_id, "kind": row.get("kind"), "status": "done",
            "summary": str(res.get("summary", ""))[:160]})
        return res

    def _handler_for(self, kind: str):
        mapping = {
            "recon.survey": self._h_recon_survey,
            "recon.artifacts": self._h_recon_artifacts,
            "recon.surface": self._h_recon_surface,
            "recon.fofa": self._h_recon_fofa,
            "recon.cve": self._h_recon_cve,
            "recon.binaryplan": self._h_recon_binaryplan,
            "recon.binary": self._h_recon_binary,
            "recon.crosscheck": self._h_recon_crosscheck,
            "recon.resolve": self._h_recon_resolve,
            "recon.followup": self._h_recon_followup,
            "recon.authmap": self._h_recon_authmap,
            "recon.entrymap": self._h_recon_entrymap,
            "recon.strings": self._h_recon_strings,
            "env.prepare": self._h_env_prepare,
            "env.qemu": self._h_env_qemu,
            "mark.plan": self._h_mark_plan,
            "mark.audit": self._h_mark_audit,
            "mark.supply": self._h_mark_supply,
            "mark.entry": self._h_mark_entry,
            "analysis.trace": self._h_analysis,
            "analysis.verify": self._h_analysis,
            "analysis.binary": self._h_analysis,
            "analysis.fix": self._h_analysis,
            "analysis.controllability": self._h_analysis_controllability,
            "analysis.sweep": self._h_analysis_sweep,
            "judge.score": self._h_judge_score,
            "judge.audit.recon": self._h_judge_audit,
            "judge.audit.marker": self._h_judge_audit,
            "judge.audit.analysis": self._h_judge_audit,
            "judge.audit.qemu": self._h_judge_audit_qemu,
            "gap.round": self._h_gap_round,
            "commander.review": self._h_commander_review,
            "oversight.scan": self._h_oversight_scan,
            "report.build": self._h_report_build,
        }
        handler = mapping.get(kind)
        if handler is None:
            raise ValueError(f"未实现的工单类型：{kind}")
        return handler

    # ------------------------------------------------------------------ 侦察 handlers
    def _h_recon_survey(self, eid: str, row: dict) -> dict:
        sv = self._survey(eid)
        summary = sv.get("summary") or {}
        cves = sv.get("cves") or []
        kev_count = sum(1 for c in cves if c.get("kev"))
        fofa = sv.get("fofa") or {}
        self._set_config(eid, {
            "cveCount": len(cves), "kevCount": kev_count,
            "fofaRecords": int(fofa.get("records", 0) or 0)})
        self._import_ledger_functions(eid)
        source = sv.get("source") or {}
        text = (f"制品 {summary.get('files', 0)} 文件 / 源码 {summary.get('sourceFiles', 0)} / "
                f"危险汇点 {len(source.get('sinks') or [])} / 候选链 "
                f"{len(source.get('candidates') or [])}；CVE {len(cves)}（KEV {kev_count}）")
        return {"summary": text, "payload": {
            "summary": summary, "sinks": len(source.get("sinks") or []),
            "candidates": len(source.get("candidates") or []), "cves": len(cves)}}

    def _h_recon_artifacts(self, eid: str, row: dict) -> dict:
        res = heuristics.recon_artifacts(self._survey(eid), self._target(eid))
        self._apply_result(eid, res)
        return res

    def _h_recon_surface(self, eid: str, row: dict) -> dict:
        res = heuristics.recon_surface(self._survey(eid), self._target(eid))
        self._apply_result(eid, res)
        return res

    def _h_recon_fofa(self, eid: str, row: dict) -> dict:
        res = heuristics.recon_fofa(self._survey(eid), self._target(eid), self.settings.limits)
        self._apply_result(eid, res)
        return res

    def _h_recon_cve(self, eid: str, row: dict) -> dict:
        res = heuristics.recon_cve(self._survey(eid), self._target(eid))
        self._apply_result(eid, res)
        return res

    def _normalize_binary_plan(self, res: dict, census: dict, max_binaries: int,
                               scope: str = "http") -> dict:
        """校验选型结果：path 必须在 census 里、tier 只留 1/2/3、slug 重算、数量裁剪。

        按扫描范围强制把关（模型选错也拦）：
        - scope=http（默认）：只留 HTTP 面（web 服务器 / CGI 处理器 / CGI 程序 / 被 HTTP 配置引用的）；
          开源组件只要是 HTTP 面也保留（lighttpd、php 就是攻击入口）。
        - scope=enhanced（加强）：HTTP 面 + 厂商自研（owner≠oss）；非 HTTP 面的开源组件剔除。
        """
        scope = str(scope or "http").strip().lower()
        if scope not in ("http", "enhanced"):
            scope = "http"
        census_bins = {str(b.get("path") or ""): b for b in (census.get("binaries") or [])
                       if isinstance(b, dict)}
        by_base: dict[str, list[str]] = {}
        for bin_path in census_bins:
            by_base.setdefault(os.path.basename(bin_path), []).append(bin_path)

        def resolve(path) -> str:
            raw = str(path or "").strip().replace("\\", "/").lstrip("/")
            if raw in census_bins:
                return raw
            hits = by_base.get(os.path.basename(raw)) or []
            return hits[0] if len(hits) == 1 else ""

        picked: list[dict] = []
        skipped: list[dict] = []
        dropped: list[str] = []
        used_paths: set[str] = set()
        used_slugs: set[str] = set()
        raw_items = res.get("binaries") if isinstance(res, dict) else []
        for item in raw_items or []:
            if not isinstance(item, dict):
                continue
            path = resolve(item.get("path"))
            if not path:
                dropped.append(str(item.get("path") or ""))
                continue
            if path in used_paths:
                continue
            census_bin = census_bins.get(path) or {}
            is_http, _http_why = scan.http_surface(census_bin)
            owner = str(census_bin.get("owner") or "").strip().lower()
            if scope == "http":
                if not is_http:
                    skipped.append({"path": path,
                                    "why": "不在 HTTP 面（默认只扫 httpd/CGI；加强扫描才纳入）"})
                    continue
            elif (not is_http) and owner == "oss":
                skipped.append({"path": path,
                                "why": "开源组件（非 HTTP 面，不做静态分析）"})
                continue
            try:
                tier = int(str(item.get("tier", 2)).strip())
            except (TypeError, ValueError):
                tier = 2
            if tier not in (1, 2, 3):
                tier = 2
            try:
                priority = int(str(item.get("priority") or 0).strip())
            except (TypeError, ValueError):
                priority = 0
            slug = scan.binary_slug(path)
            base_slug, seq = slug, 2
            while slug in used_slugs:
                slug = f"{base_slug}_{seq}"
                seq += 1
            used_slugs.add(slug)
            used_paths.add(path)
            ports = item.get("ports") if isinstance(item.get("ports"), list) else []
            picked.append({
                "path": path, "slug": slug, "tier": tier,
                "reason": str(item.get("reason") or "")[:400],
                "launcher": str(item.get("launcher") or "")[:200],
                "ports": [str(p)[:40] for p in ports][:8],
                "entry": str(item.get("entry") or "")[:200],
                "auth": str(item.get("auth") or "unknown")[:20],
                "priority": priority,
            })
        picked.sort(key=lambda it: (it["tier"], -it["priority"], it["path"]))
        if len(picked) > max_binaries:
            for extra in picked[max_binaries:]:
                skipped.append({"path": extra["path"], "why": "超出 maxBinaries 上限"})
            picked = picked[:max_binaries]
        for item in (res.get("skipped") or []) if isinstance(res, dict) else []:
            if isinstance(item, dict) and item.get("path"):
                skipped.append({"path": str(item.get("path"))[:400],
                                "why": str(item.get("why") or "")[:200]})
        unresolved = [str(x)[:300] for x in ((res.get("unresolved") or []) if isinstance(res, dict) else [])][:30]
        if dropped:
            unresolved.append("模型给出但不在 census 的路径已丢弃：" + ", ".join(dropped[:5]))
        return {
            "summary": str((res or {}).get("summary") or "").strip()[:300] if isinstance(res, dict) else "",
            "binaries": picked, "skipped": skipped, "unresolved": unresolved,
            "scope": scope,
            "confidence": str((res or {}).get("confidence") or "low") if isinstance(res, dict) else "low",
            "source": str((res or {}).get("source") or "llm") if isinstance(res, dict) else "heuristic",
        }

    def _augment_web_modules(self, plan: dict, census: dict, max_binaries: int,
                             root: str) -> dict:
        """把 web 配置启用、但模型因『共享库』漏选的模块补进 binaryPlan。

        典型：lighttpd.conf 的 server.modules 启用 mod_cgi → usr/local/lib/mod_cgi.so。
        mod_cgi.so 里有 QUERY_STRING / cgi_create_env，不送进 IDA 就无法验证过滤。
        """
        try:
            from . import webmap
            data = webmap.discover(root) if root and os.path.isdir(root) else {"servers": []}
        except Exception:  # noqa: BLE001
            return plan
        census_bins = {str(b.get("path") or ""): b for b in (census.get("binaries") or [])
                       if isinstance(b, dict)}
        by_base: dict[str, str] = {}
        for path in census_bins:
            by_base.setdefault(os.path.basename(path).lower(), path)
        bins = list(plan.get("binaries") or [])
        used_paths = {str(x.get("path") or "") for x in bins if isinstance(x, dict)}
        used_slugs = {str(x.get("slug") or "") for x in bins if isinstance(x, dict)}
        mods: list[str] = []
        for srv in data.get("servers") or []:
            for raw in srv.get("modules") or []:
                m = re.match(r"^\s*([A-Za-z0-9_]+)", str(raw or ""))
                name = m.group(1) if m else ""
                if not name:
                    continue
                want = (name + ".so").lower()
                path = by_base.get(want)
                if not path or path in used_paths:
                    continue
                if len(bins) >= max_binaries:
                    break
                slug = scan.binary_slug(path)
                base_slug, seq = slug, 2
                while slug in used_slugs:
                    slug = f"{base_slug}_{seq}"
                    seq += 1
                used_slugs.add(slug)
                used_paths.add(path)
                bins.append({
                    "path": path, "slug": slug, "tier": 2,
                    "reason": f"lighttpd 配置启用模块 {name}（{str(raw)[:160]}）；"
                              "该 .so 可能处理 QUERY_STRING / CGI 环境，不能跳过",
                    "launcher": "", "ports": [], "entry": "lighttpd module",
                    "auth": "unknown", "priority": 90,
                })
                mods.append(path)
        if mods:
            out = dict(plan)
            out["binaries"] = bins
            out["webModules"] = mods
            out["summary"] = (str(plan.get("summary") or "")
                              + "；补入 web 配置启用的模块：" + ", ".join(os.path.basename(x) for x in mods))
            return out
        return plan

    def _h_recon_binaryplan(self, eid: str, row: dict) -> dict:
        """G1 二进制选型：脚本先扫 census，模型在 census 内选 + 分级，引擎归一化后落盘。"""
        target = self._target(eid)
        root = self._product_root(eid)
        census = scan.binary_census(root) if root else {
            "binaries": [], "counts": {}, "notes": ["制品目录缺失，无法普查二进制"]}
        recon_cfg = self.settings.data.get("recon") or {}
        try:
            max_binaries = int(recon_cfg.get("maxBinaries", 40) or 40)
        except (TypeError, ValueError):
            max_binaries = 40
        scope = str(recon_cfg.get("scanScope") or "http").strip().lower()
        if scope not in ("http", "enhanced"):
            scope = "http"
        common = ("只能从 binaryCensus.binaries 里选 path；tier 只允许 1/2/3；库/内核模块/busybox 不选；"
                  "每条入选必须写 reason 并引用 census 证据（file:line / 端口 / execRefs / ownerWhy）；"
                  f"入选数量不超过 {max_binaries}。")
        if scope == "http":
            rule = ("当前扫描范围 = http（默认，基础模式）：只选 HTTP 面 —— web 服务器本体"
                    "（lighttpd/httpd/boa/goahead/uhttpd/nginx…）、CGI 处理器与 CGI 程序"
                    "（php/php-cgi/*.cgi、被 lighttpd.conf/httpd.conf 等 HTTP 配置引用的可执行文件、"
                    "位于 web 根目录下的可执行文件）。这一档即使是开源组件（owner=oss）也入选。"
                    "其余组件（dropbear/dnsmasq/hostapd/snmpd 以及厂商自研 daemon/translator/工具）"
                    "一律放 skipped，理由写「不在 HTTP 面」。自研 PHP/CGI 页面源码不是 ELF，不归这里。"
                    + common)
        else:
            rule = ("当前扫描范围 = enhanced（加强）：HTTP 面（同 http 模式，含开源的 web 服务器/CGI 处理器）"
                    " + 全部厂商自研 ELF（owner=vendor/unknown 的非库 ELF 全部入选，含无入口证据的 tier2；"
                    "调度/控制面/配置链路/translator 给 tier1）。"
                    "非 HTTP 面的开源组件（dropbear/dnsmasq/hostapd/snmpd/busybox 等，owner=oss）不选，"
                    "放 skipped。" + common)
        ctx = {
            "kind": "recon.binaryplan",
            "phase": "recon",
            "target": {k: target.get(k) for k in ("brand", "model", "version", "notes")},
            "binaryCensus": census,
            "surveySummary": (self._survey(eid).get("summary") or {}),
            "limits": {"maxBinaries": max_binaries, "scope": scope},
            "rule": rule,
        }
        fallback = lambda: heuristics.binary_plan(
            census, target, {"maxBinaries": max_binaries, "scope": scope})
        res = llm.run_task(
            self.settings, "recon.binaryplan", "binaryplan", ctx, fallback,
            schema=llm.BinaryPlanOut, limit=48000,
            on_error=lambda error: self._llm_degraded(eid, str(error)),
            meta={"eid": eid, "taskId": str(row.get("id") or "")})
        if not isinstance(res, dict):
            res = fallback()
        plan = self._normalize_binary_plan(res, census, max_binaries, scope)
        try:
            plan = self._augment_web_modules(plan, census, max_binaries, root)
        except Exception:  # noqa: BLE001 - 模块补齐失败不阻断 G1
            pass
        try:
            out_path = os.path.join(self.runs_dir, eid, "binary-plan.json")
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            tmp = out_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump({"plan": plan, "scope": scope, "censusCounts": census.get("counts"),
                           "at": now_iso()}, handle, ensure_ascii=False, indent=1)
            os.replace(tmp, out_path)
        except OSError:
            pass
        self._set_config(eid, {"binaryPlan": plan.get("binaries") or [], "scanScope": scope})
        bins = plan.get("binaries") or []
        tier1 = [b for b in bins if b.get("tier") == 1]
        detail = "；".join(f"tier{b.get('tier')} {b.get('path')}（{b.get('reason', '')[:60]}）"
                           for b in bins[:10])
        self._append_finding(eid, {
            "kind": "recon_fact",
            "title": (f"二进制选型（{'HTTP 面' if scope == 'http' else '加强'}）："
                      f"入选 {len(bins)} 个"),
            "detail": (f"一级 {len(tier1)} / 其余 {len(bins) - len(tier1)}；{detail}")[:800],
            "severity": "info", "provenance": "engine",
            "refs": [str(b.get("path")) for b in bins[:6]],
        })
        return {
            "summary": (str(plan.get("summary") or "").strip()
                        or f"二进制选型：入选 {len(bins)} 个（tier1 {len(tier1)}）"),
            "payload": {"binaries": bins, "skipped": plan.get("skipped") or [],
                        "unresolved": plan.get("unresolved") or [],
                        "scope": scope, "source": plan.get("source")},
        }

    def _h_recon_binary(self, eid: str, row: dict) -> dict:
        """IDA 事实导出：按 G1 的 binaryPlan 逐个二进制导出（tier1/2），
        无 plan 时退回旧的 target.binary_path 单二进制路径。

        每个二进制独立目录 runs/<eid>/ida/<slug>/，链 dedup_key 带 slug 前缀，
        G6 溯源再按 slug 找回对应的事实包。
        """
        target = self._target(eid)
        root = self._product_root(eid)
        plan = [b for b in (self._config(eid).get("binaryPlan") or [])
                if isinstance(b, dict) and b.get("path")]
        items: list[dict] = []
        failures: list[dict] = []
        if plan:
            for item in plan:
                try:
                    tier = int(item.get("tier") or 2)
                except (TypeError, ValueError):
                    tier = 2
                if tier >= 3:
                    continue  # tier3 是库/内核模块/基础组件，不进 IDA
                rel = str(item.get("path") or "").strip()
                slug = str(item.get("slug") or "").strip() or scan.binary_slug(rel)
                abs_path = ida_slices._locate_artifact(root, rel) if root else ""
                if not abs_path and os.path.isfile(rel):
                    abs_path = rel
                if not abs_path or not os.path.isfile(abs_path):
                    failures.append({"path": rel, "slug": slug,
                                     "error": "二进制不存在或无法定位"})
                    continue
                items.append({"path": abs_path, "rel": rel, "slug": slug})
        else:
            binary = str(target.get("binary_path") or "").strip()
            if not binary:
                return {"summary": "未配置二进制路径，跳过 IDA 事实导出"}
            if not os.path.isfile(binary) and root:
                binary = ida_slices._locate_artifact(root, binary) or binary
            if not os.path.isfile(binary):
                raise RuntimeError(f"二进制不存在：{binary}")
            items.append({"path": binary, "rel": binary, "slug": ""})
        if not items:
            detail = "选型结果为空或全部无法定位，未导出 IDA 事实"
            if failures:
                detail += "；失败：" + "；".join(
                    f"{f['path']}（{f['error']}）" for f in failures[:5])
            return {"summary": detail, "payload": {"binaries": [], "failures": failures}}

        from . import ida_bridge
        svc = ida_bridge.IdaService(self.settings, ida_bridge.PRODUCT_ROOT)
        status = svc.status()
        if not status.get("ready"):
            raise RuntimeError("IDA 未就绪：" + str(status.get("message") or "idalib/IDA 未配置"))

        done_bins: list[dict] = []
        for item in items:
            out_dir = (os.path.join(self.runs_dir, eid, "ida", item["slug"])
                       if item["slug"] else os.path.join(self.runs_dir, eid, "ida"))
            try:
                exported = svc.export_facts(item["path"], out_dir, force=False)
            except Exception as error:  # noqa: BLE001 - 单个二进制失败不影响其余
                failures.append({"path": item["rel"], "slug": item["slug"],
                                 "error": str(error)[:300]})
                continue
            facts = exported.get("facts") or {}
            max_chains = int((self.settings.limits or {}).get(
                "maxSuspiciousChains", 500) or 500)
            res = ida_bridge.chains_from_facts(facts, created_by="recon-ida",
                                               slug=item["slug"], max_chains=max_chains)
            now = now_iso()
            rows = []
            for fn in res.get("functions") or []:
                if not fn.get("file") or not fn.get("name"):
                    continue
                rows.append((new_id("fn"), eid, str(fn["file"])[:400], str(fn["name"])[:200],
                             "pending", "shallow", fn.get("module", "code"),
                             str(fn.get("note", ""))[:400], now))
            if rows:
                self.db.executemany(
                    "INSERT OR IGNORE INTO functions (id, engagement_id, file, name, status, "
                    "depth, module, note, updated_at) VALUES (?,?,?,?,?,?,?,?,?)", rows)
            self._apply_result(eid, res)
            done_bins.append({
                "slug": item["slug"], "path": item["rel"],
                "factsPath": exported.get("path", ""),
                "chains": len(res.get("chains") or []),
                "functions": len(res.get("functions") or []),
            })
        if failures:
            finding = {
                "kind": "coverage_note",
                "title": f"IDA 事实导出：{len(failures)} 个二进制失败",
                "detail": "；".join(f"{f.get('path')}（{f.get('error')}）" for f in failures[:8]),
                "severity": "medium", "provenance": "engine",
                "refs": [str(f.get("path") or "") for f in failures[:5]],
            }
            self._append_finding(eid, finding)
        if not done_bins and failures:
            # 全部二进制都没导出成功：不能让 recon.binary 变成“done”后凭一份
            # 空 facts 继续走完流程。抛出让 execute_task 标 failed，G1 会暂停。
            tail = "；".join(f"{f.get('path')}: {f.get('error')}" for f in failures[:3])
            raise RuntimeError(
                f"IDA 事实导出全部失败（{len(failures)}/{len(items)} 个）：{tail}")
        total_chains = sum(int(b.get("chains") or 0) for b in done_bins)
        detail = "；".join(f"{os.path.basename(str(b['path']))}: {b['chains']} 条"
                          for b in done_bins[:10])
        summary = (f"IDA 事实导出：{len(done_bins)}/{len(items)} 个二进制，"
                   f"候选链 {total_chains} 条" + (f"（{detail}）" if detail else ""))
        if failures:
            summary += f"；失败 {len(failures)} 个"
        return {
            "summary": summary,
            "payload": {"binaries": done_bins, "failures": failures,
                        "factsPath": done_bins[0]["factsPath"] if done_bins else ""},
        }

    def _h_recon_crosscheck(self, eid: str, row: dict) -> dict:
        reports = {}
        for kind in ("recon.fofa", "recon.cve", "recon.artifacts", "recon.surface"):
            reports[kind] = self._task_result(eid, kind)
        res = heuristics.recon_crosscheck(self._survey(eid), self._target(eid), reports)
        self._apply_result(eid, res)
        return res

    def _h_recon_resolve(self, eid: str, row: dict) -> dict:
        findings = self.db.query(
            "SELECT * FROM findings WHERE engagement_id = ? AND kind = 'recon_conflict'", (eid,))
        conflicts = [{"topic": f.get("title", ""), "resolution": f.get("detail", "")}
                     for f in findings]
        res = heuristics.recon_resolve(self._survey(eid), conflicts, "recon-vuln")
        self._apply_result(eid, res)
        return res

    def _h_recon_followup(self, eid: str, row: dict) -> dict:
        idx = self._artifact_index(eid)
        notes = list(idx.get("notes") or [])
        firmware = len(idx.get("firmware") or [])
        rootfs = len(idx.get("rootfs") or [])
        ledgers = len(idx.get("ledgers") or [])
        detail = (f"制品目录：固件 {firmware} 个 / 解包树 {rootfs} 棵 / 台账 {ledgers} 份。"
                  + ("；".join(notes[:5]) if notes else "无可用制品索引。")
                  + " 处理建议：确认型号版本后补齐授权固件或对应源码包；未授权不要主动下载。")
        finding = {
            "kind": "recon_fact", "title": "补充侦察：制品缺口确认",
            "detail": detail, "severity": "low" if (firmware or rootfs) else "medium",
            "provenance": "artifact", "refs": ["artifacts"]}
        self._append_finding(eid, finding)
        return {"summary": f"补充侦察：固件 {firmware} / 解包树 {rootfs} / 台账 {ledgers}",
                "findings": [finding]}

    def _h_recon_authmap(self, eid: str, row: dict) -> dict:
        sv = self._survey(eid)
        source = sv.get("source") or {}
        entry_files = source.get("entryFiles") or []
        detail = ("源码入口文件：" + ", ".join(entry_files[:10])) if entry_files else \
            "无源码/解包树：无法做鉴权机制测绘（需先补制品）。"
        finding = {"kind": "recon_fact", "title": "鉴权机制测绘（离线）",
                   "detail": detail, "severity": "info", "provenance": "heuristic",
                   "refs": entry_files[:5]}
        self._append_finding(eid, finding)
        return {"summary": "鉴权机制测绘完成", "findings": [finding]}

    def _h_recon_entrymap(self, eid: str, row: dict) -> dict:
        sv = self._survey(eid)
        source = sv.get("source") or {}
        candidates = source.get("candidates") or []
        findings = []
        for cand in candidates[:8]:
            steps = cand.get("steps") or []
            ref = ""
            if steps:
                first = steps[0]
                ref = f"{first.get('file', '')}:{first.get('line', 0)}"
            findings.append({
                "kind": "entry_point", "title": str(cand.get("entryPoint") or cand.get("title"))[:200],
                "detail": f"入口 → 汇点：{cand.get('source', '')} → {cand.get('sink', '')}（{ref}）",
                "severity": "info", "provenance": "heuristic", "refs": [ref] if ref else []})
        for finding in findings:
            self._append_finding(eid, finding)
        return {"summary": f"入口映射 {len(findings)} 条", "findings": findings}

    def _h_recon_strings(self, eid: str, row: dict) -> dict:
        idx = self._artifact_index(eid)
        bins = [item.get("path") for item in idx.get("firmware") or []][:10]
        finding = {"kind": "recon_fact", "title": "制品字符串/固件清单",
                   "detail": f"固件/镜像 {len(idx.get('firmware') or [])} 个："
                             + (", ".join(bins) if bins else "无"),
                   "severity": "info", "provenance": "artifact", "refs": bins[:5]}
        self._append_finding(eid, finding)
        return {"summary": "制品清单已记录", "findings": [finding]}

    def _h_env_prepare(self, eid: str, row: dict) -> dict:
        idx = self._artifact_index(eid)
        imported = self._import_ledger_functions(eid)
        functions_n = int((self.db.one(
            "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
        findings = []
        if functions_n == 0:
            trees = idx.get("rootfs") or []
            if trees:
                detail = ("已有解包树（" + "、".join(str(t.get("path")) for t in trees[:4])
                          + f"），源码扫描可正常进行；但 functions 台账（functions-*.csv）为 0 个函数，"
                          "所以“二进制函数覆盖台账”为空（不是缺料，也不是没解包）。"
                          " 制品目录备注：" + "；".join((idx.get("notes") or [])[:3]))
            else:
                detail = ("制品目录中没有可导入的 functions 台账，也没有可解包源码树。"
                          "需要先提供固件/源码并解包，否则后续分析只能依据公开情报。"
                          f" 制品目录备注：{'；'.join((idx.get('notes') or [])[:3])}")
            finding = {
                "kind": "artifact_gap",
                "title": "环境准备：缺少可用函数台账" if not trees else "环境准备：无 functions 台账（已有解包树）",
                "detail": detail,
                "severity": "low" if trees else "medium", "provenance": "engine", "refs": ["artifacts"]}
            self._append_finding(eid, finding)
            findings.append(finding)
        return {"summary": f"环境准备：导入台账 {imported} 个函数，当前函数 {functions_n} 个",
                "findings": findings}

    def _h_env_qemu(self, eid: str, row: dict) -> dict:
        idx = self._artifact_index(eid)
        rootfs = idx.get("rootfs") or []
        firmware = idx.get("firmware") or []
        if rootfs:
            text = (f"存在 {len(rootfs)} 棵解包树，可在配置 QEMU/内核后尝试仿真；"
                    "本工具不自动启动仿真环境，仅给出可行性。")
            feasible = True
        elif firmware:
            text = "存在固件包但无解包树：先解包并确认架构/内核，再评估 QEMU 仿真。"
            feasible = False
        else:
            text = "缺少固件/解包树：无法评估 QEMU 复现，需先补制品。"
            feasible = False
        return {"summary": "QEMU 可行性：" + ("可准备" if feasible else "缺料"),
                "payload": {"feasible": feasible, "notes": text}}

    # ------------------------------------------------------------------ 标记 handlers
    def _h_mark_plan(self, eid: str, row: dict) -> dict:
        sv = self._survey(eid)
        target = self._target(eid)
        existing = [self._chain_view(r) for r in self.db.query(
            "SELECT * FROM chains WHERE engagement_id = ?", (eid,))]
        plan = heuristics.mark_plan(sv, target, existing, self.settings.limits)
        for fn in plan.get("functions") or []:
            self._upsert_function(eid, fn)
        for chain in plan.get("chains") or []:
            self._insert_chain(eid, chain)
        for finding in plan.get("findings") or []:
            self._append_finding(eid, finding)
        self._set_config(eid, {"markerPlanned": True})
        return {"summary": plan.get("summary", ""),
                "findings": plan.get("findings") or [],
                "payload": plan.get("payload") or {},
                "tasks": (plan.get("tasks") or [])[:20],
                "chains": len(plan.get("chains") or [])}

    def _h_mark_audit(self, eid: str, row: dict) -> dict:
        sv = self._survey(eid)
        chains = [self._chain_view(r) for r in self.db.query(
            "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))]
        functions = [self._function_view(r) for r in self.db.query(
            "SELECT * FROM functions WHERE engagement_id = ?", (eid,))]
        plan_result = self._task_result(eid, "mark.plan")
        res = heuristics.mark_audit(sv, chains, functions, plan_result)
        self._apply_result(eid, res)
        return res

    def _h_mark_supply(self, eid: str, row: dict) -> dict:
        root = self._product_root(eid)
        if not root:
            finding = {"kind": "chain_gap", "title": "补料：缺少制品目录，无法补建链",
                       "detail": "没有固件/源码/调用图台账，无法依据代码事实补建候选链。",
                       "severity": "medium", "provenance": "engine", "refs": []}
            self._append_finding(eid, finding)
            return {"summary": "缺少制品，未补链", "findings": [finding]}
        idx = self._artifact_index(eid)
        xrefs = [item for item in idx.get("ledgers", [])
                 if item.get("kind") == "xrefs" and ".bak" not in item.get("path", "").lower()]
        if not xrefs:
            finding = {"kind": "chain_gap", "title": "补料：缺少调用图 xrefs 台账",
                       "detail": "没有 xrefs-*.csv 调用图台账，无法按真实调用图补建深链。",
                       "severity": "medium", "provenance": "engine", "refs": []}
            self._append_finding(eid, finding)
            return {"summary": "缺少调用图台账，未补链", "findings": [finding]}
        csv_path = os.path.join(root, str(xrefs[0].get("path", "")).replace("/", os.sep))
        deeps = artifacts_mod.deep_call_chains(csv_path, limit=5)
        created = 0
        for item in deeps:
            file = str(item.get("file") or "")
            path = [str(n) for n in item.get("path") or []]
            if len(path) < 2:
                continue
            canon = artifacts_mod.resolve_product_path(root, file, self._rootfs_trees(eid))
            if not canon:
                continue
            digest = hashlib.sha1((canon + "::" + "->".join(path)).encode("utf-8")).hexdigest()[:12]
            steps = []
            for index, name in enumerate(path):
                kind = "input" if index == 0 else ("sink" if index == len(path) - 1 else "propagate")
                steps.append({"seq": index + 1, "kind": kind, "fn": name, "file": canon,
                              "line": 0, "note": "调用图深度链（line 待分析确认）"})
            chain = {
                "title": f"调用图深链[{digest[:6]}]：{path[0]} → {path[-1]}",
                "entryPoint": f"{canon}:{path[0]}", "source": "调用图 xrefs 台账",
                "sink": f"{canon}:{path[-1]}", "steps": steps,
                "evidence": [{"kind": "file", "ref": f"{canon}:{path[0]}", "quote": "xrefs 调用图"}],
                "status": "candidate", "confidence": "low",
                "dedupKey": f"deepchain:{digest}", "createdBy": "marker-planner",
                "notes": "依据 xrefs 调用图补建的深链候选；每步行号与参数可控性待分析确认。"}
            if self._insert_chain(eid, chain):
                created += 1
        return {"summary": f"依据调用图补建候选链 {created} 条"}

    def _h_mark_entry(self, eid: str, row: dict) -> dict:
        payload = parse_json(row.get("payload"), {}) or {}
        entry = str(payload.get("entry") or "").strip()
        why = str(payload.get("why") or "").strip()
        if not entry:
            return {"summary": "未提供入口"}
        finding = {"kind": "entry_point", "title": f"关注入口：{entry[:180]}",
                   "detail": why or "用户指定优先排查入口。", "severity": "info",
                   "provenance": "user", "refs": [entry]}
        self._append_finding(eid, finding)
        return {"summary": f"已登记入口：{entry[:100]}", "findings": [finding]}

    # ------------------------------------------------------------------ 分析 handlers
    def _h_analysis_batch(self, eid: str, row: dict, payload: dict) -> dict:
        """G3 批量分析：2~6 条候选同函数/相邻函数合并，一次模型调用。

        每条候选仍独立判定（独立 localAnalysis / dedupKey），只是共享系统提示
        与同一函数的 idaSlice，减少重复的输入开销。
        """
        ids = [str(x) for x in (payload.get("chainIds") or []) if x]
        chain_rows: list[dict] = []
        for cid in ids:
            cr = self.db.one(
                "SELECT * FROM chains WHERE id = ? AND engagement_id = ?", (cid, eid))
            if cr:
                chain_rows.append(cr)
        if not chain_rows:
            return {"summary": "批量分析：链不存在或已删除", "chains": []}

        sv = self._survey(eid)
        target = self._target(eid)
        items: list[dict] = []
        slices: dict[str, dict] = {}
        for cr in chain_rows:
            chain = self._chain_view(cr)
            dk = str(chain.get("dedupKey") or "")
            parts = dk.split(":")
            slug = ida_slices.slug_from_key(dk) if dk.startswith("ida:") else ""
            func_ea = parts[2].lower() if len(parts) >= 5 and parts[0] == "ida" else str(cr["id"])
            skey = f"{slug}:{func_ea}" if slug else f"single:{cr['id']}"
            if skey not in slices:
                try:
                    facts = ida_slices.find_facts(self.runs_dir, eid, slug) if slug else {}
                    slices[skey] = (ida_slices.slice_chain(facts, chain)
                                    if facts else {})
                except Exception:  # noqa: BLE001 - 缺切片也要把候选送进模型
                    slices[skey] = {}
            items.append({
                "chainId": chain.get("id"), "dedupKey": dk,
                "title": chain.get("title"), "sink": chain.get("sink"),
                "entryPoint": chain.get("entryPoint"), "source": chain.get("source"),
                "steps": chain.get("steps"), "evidence": chain.get("evidence"),
                "notes": chain.get("notes"), "confidence": chain.get("confidence"),
                "sliceKey": skey,
            })
        context = {
            "kind": "analysis.binary", "phase": "analysis",
            "target": {k: target.get(k) for k in ("brand", "model", "version", "notes")},
            "batch": items, "batchSlices": slices,
        }

        def runner() -> dict:
            out_chains: list[dict] = []
            for cr in chain_rows:
                one = heuristics.analysis_binary(
                    sv, target, self._chain_view(cr), "analysis-01")
                for ent in one.get("chains") or []:
                    ent["analysisBy"] = "analysis-01"
                    out_chains.append(ent)
            return {"summary": f"批量分析 {len(chain_rows)} 条（规则兜底）",
                    "chains": out_chains}

        # 批量上下文大小按实际内容给足，避免 fit_context 把 batchSlices 截成 preview。
        limit = int(len(json.dumps(context, ensure_ascii=False, indent=2)) * 1.2) + 4000
        res = llm.run_task(
            self.settings, "analysis.binary", "analysis", context, runner,
            schema=llm.LocalAnalysisOut, limit=limit,
            on_error=lambda error: self._llm_degraded(eid, str(error)),
            meta={"eid": eid, "taskId": str(row.get("id") or "")})
        if not isinstance(res, dict) or not isinstance(res.get("chains"), list):
            res = runner()
        entries = [e for e in (res.get("chains") or []) if isinstance(e, dict)]
        by_dedup: dict[str, dict] = {}
        by_id: dict[str, dict] = {}
        for ent in entries:
            if ent.get("dedupKey"):
                by_dedup[str(ent["dedupKey"])] = ent
            if ent.get("id"):
                by_id[str(ent["id"])] = ent
        for cr in chain_rows:
            chain = self._chain_view(cr)
            ent = by_dedup.get(str(chain.get("dedupKey") or "")) or by_id.get(cr["id"])
            if not isinstance(ent, dict):
                # 模型漏了这条：只给它本人规则兜底，不拖累同批其它结果。
                fb = heuristics.analysis_binary(sv, target, chain, "analysis-01")
                ent = dict((fb.get("chains") or [{}])[0] or {})
                ent["analysisBy"] = "analysis-01"
                ent["notes"] = (str(ent.get("notes") or "") +
                                "（批量输出缺这条，规则兜底）")[:2000]
            upd: dict = {"updated_at": now_iso()}
            local = normalize_local_analysis(ent)
            if local:
                upd["local_analysis"] = local
            if ent.get("steps"):
                upd["steps"] = ent["steps"]
            if ent.get("evidence") is not None:
                upd["evidence"] = ent["evidence"]
            if ent.get("emulation"):
                upd["emulation"] = ent["emulation"]
            status = ent.get("status")
            if status in ("candidate", "verified", "verified-static", "rejected",
                          "infeasible", "patched"):
                upd["status"] = status
            if ent.get("notes") is not None:
                upd["notes"] = str(ent.get("notes") or "")[:2000]
            upd["analysis_by"] = str(ent.get("analysisBy") or "analysis-01")
            self.db.update("chains", cr["id"], upd,
                           json_fields=("steps", "evidence", "emulation", "local_analysis"))
            final_steps = upd.get("steps") or chain.get("steps") or []
            for step in final_steps:
                if isinstance(step, dict) and step.get("fn") and step.get("file"):
                    self.db.execute(
                        "UPDATE functions SET status = 'analyzed', updated_at = ? "
                        "WHERE engagement_id = ? AND name = ?",
                        (now_iso(), eid, str(step["fn"])))
        return res

    def _h_analysis(self, eid: str, row: dict) -> dict:
        """【分析单 handler —— 本项目"模型真正干活"最典型的一处】

        一条候选链（比如"upload.cgi 的 filename 参数 → system()"）派到一条分析
        handler 单，这里做的事：
          1) 按链的特征选一种分析方式（纯规则挑）：
               evidence 带 ida → analysis.binary（二进制）
               cve/intel/combo 情报链 → analysis.verify（取证核实）
               否则 → analysis.trace（源码追踪）
          2) 把材料（目标信息 + 这条链 + 侦察摘要）打成 context，
             交给 llm.run_task 去"问模型要一份分析结论"（AnalysisOut 契约）；
             —— 同时传进去一个 runner（heuristics 里的规则函数）当 fallback：
                没配模型、模型超时、模型答的非 JSON、字段不符，全都自动退回 runner。
             这就是"LLM 可选增强 + 确定性兜底"的设计：离线和线上走同一套流程。
          3) 把结果 _apply_result 落库（写回链的 steps/evidence/结论/分析人），
             把链里涉及的函数标成 analyzed。
        """
        payload = parse_json(row.get("payload"), {}) or {}
        if payload.get("chainIds"):
            return self._h_analysis_batch(eid, row, payload)
        if payload.get("depthPath"):
            return self._h_deep_task(eid, row, payload)
        chain_id = str(payload.get("chainId") or "").strip()
        chain_row = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,)) if chain_id else None
        if not chain_row:
            return {"summary": "链不存在或已删除", "findings": []}
        sv = self._survey(eid)
        target = self._target(eid)
        chain = self._chain_view(chain_row)
        dedup = str(chain.get("dedupKey") or "")
        has_ida = any(isinstance(e, dict) and e.get("kind") == "ida"
                      for e in (chain.get("evidence") or []))
        if has_ida:
            kind_prompt, runner = "analysis.binary", lambda: heuristics.analysis_binary(sv, target, chain, "analysis-01")
        elif dedup.startswith(("cve:", "intel:", "combo:")):
            kind_prompt, runner = "analysis.verify", lambda: heuristics.analysis_verify(sv, target, chain, "analysis-01")
        else:
            kind_prompt, runner = "analysis.trace", lambda: heuristics.analysis_trace(sv, target, chain, "analysis-01")
        context = {
            "kind": kind_prompt,
            "target": {k: target.get(k) for k in ("brand", "model", "version", "notes")},
            "chain": chain, "surveySummary": sv.get("summary", {}),
            "phase": "analysis",
        }
        if has_ida:
            # 二进制链：把调用者伪代码与向上调用路径切进上下文，模型才有可能判断
            # 参数来源 / 长度检查 / 入口类型（否则只能写“输入来源未定”）。
            try:
                facts = ida_slices.find_facts(
                    self.runs_dir, eid, ida_slices.slug_from_key(dedup))
                if facts:
                    sliced = ida_slices.slice_chain(facts, chain)
                    if sliced.get("pseudocode") or sliced.get("upstreamPaths"):
                        context["idaSlices"] = sliced
            except Exception:
                pass
        g3_schema = (llm.LocalAnalysisOut
                     if kind_prompt in ("analysis.binary", "analysis.trace")
                     else llm.AnalysisOut)
        res = llm.run_task(
            self.settings, kind_prompt, "analysis", context, runner, schema=g3_schema,
            on_error=lambda error: self._llm_degraded(eid, str(error)),
            meta={"eid": eid, "taskId": str(row.get("id") or "")})
        if not isinstance(res, dict) or not isinstance(res.get("chains"), list):
            res = runner()
        self._apply_result(eid, res)
        chains_out = res.get("chains") or []
        entry = None
        for item in chains_out:
            if isinstance(item, dict) and (item.get("dedupKey") == chain.get("dedupKey")
                                           or item.get("id") == chain_id):
                entry = item
                break
        if entry is None and chains_out and isinstance(chains_out[0], dict):
            entry = chains_out[0]
        upd: dict = {"updated_at": now_iso()}
        if entry:
            local = normalize_local_analysis(entry)
            if local:
                upd["local_analysis"] = local
            if entry.get("steps"):
                upd["steps"] = entry["steps"]
            if entry.get("evidence") is not None:
                upd["evidence"] = entry["evidence"]
            if entry.get("emulation"):
                upd["emulation"] = entry["emulation"]
            status = entry.get("status")
            if status in ("candidate", "verified", "verified-static", "rejected",
                          "infeasible", "patched"):
                upd["status"] = status
            if entry.get("notes") is not None:
                upd["notes"] = str(entry.get("notes") or "")[:2000]
            upd["analysis_by"] = str(entry.get("analysisBy") or "analysis-01")
        else:
            upd["analysis_by"] = "analysis-01"
        self.db.update("chains", chain_id, upd,
                       json_fields=("steps", "evidence", "emulation", "local_analysis"))
        final_steps = upd.get("steps") or chain.get("steps") or []
        for step in final_steps:
            if isinstance(step, dict) and step.get("fn") and step.get("file"):
                self.db.execute(
                    "UPDATE functions SET status = 'analyzed', updated_at = ? "
                    "WHERE engagement_id = ? AND name = ?", (now_iso(), eid, str(step["fn"])))
        return res

    def _h_deep_task(self, eid: str, row: dict, payload: dict) -> dict:
        if payload.get("orchestrate") or payload.get("dual"):
            children = self.db.query(
                "SELECT * FROM tasks WHERE parent_id = ? ORDER BY created_at", (row["id"],))
            if not children and payload.get("dual"):
                # 复核任务依赖父任务：通过 deps 找父任务
                deps = parse_json(row.get("deps"), [])
                if deps:
                    children = self.db.query(
                        "SELECT * FROM tasks WHERE id IN (%s) ORDER BY created_at"
                        % ",".join("?" for _ in deps), tuple(deps))
            done = [c for c in children if c["status"] == "done"]
            failed = [c for c in children if c["status"] == "failed"]
            summary = (f"深链{'复核' if payload.get('dual') else '汇总'}："
                       f"子任务 {len(done)}/{len(children)} 完成，失败 {len(failed)}。")
            return {"summary": summary, "payload": {
                "children": len(children), "done": len(done), "failed": len(failed)}}
        fn = str(payload.get("fn") or "")
        file = str(payload.get("file") or "")
        row_fn = self.db.one(
            "SELECT * FROM functions WHERE engagement_id = ? AND name = ? AND file = ?",
            (eid, fn, file))
        if row_fn:
            return {"summary": f"深链步骤：{fn} 存在于 {file}（{row_fn.get('note') or '台账记录'}）",
                    "payload": {"exists": True, "file": file, "fn": fn}}
        finding = {"kind": "chain_gap", "title": f"深链步骤未在台账找到：{fn[:60]}",
                   "detail": f"调用图指向 {file}:{fn}，但函数台账无此记录；需确认制品版本或补台账。",
                   "severity": "low", "provenance": "engine", "refs": [file]}
        self._append_finding(eid, finding)
        return {"summary": f"深链步骤 {fn} 未在台账找到", "findings": [finding]}

    def _h_analysis_controllability(self, eid: str, row: dict) -> dict:
        """G6：对单条链做 LLM 可控性溯源，结果写 trace-llm.json；可触发则提为静态已验证。"""
        payload = parse_json(row.get("payload"), {}) or {}
        chain_id = str(payload.get("chainId") or "").strip()
        chain_row = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,))
        if not chain_row:
            return {"summary": "链不存在，无法溯源"}
        target = self._target(eid)
        res = ida_verify.verify_and_store(
            self.settings, eid, target, chain_row, self.runs_dir)
        self.__dict__.pop("_trace_cache", None)
        if res.get("verdict") in ("triggerable", "not_triggerable"):
            fresh = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,)) or chain_row
            self._g6_promote(eid, fresh, res)
        return {
            "summary": str(res.get("summary") or "")[:300],
            "payload": {
                "chainId": chain_id, "verdict": res.get("verdict"),
                "confidence": res.get("confidence"),
                "evidenceVerified": bool(res.get("evidenceVerified")),
                "handoffReady": bool(res.get("handoffReady")),
                "handoffWhy": str(res.get("handoffWhy") or ""),
                "evidence": res.get("evidence") or [],
                "inputSource": res.get("inputSource") or "",
                "lengthCheck": res.get("lengthCheck") or "",
                "newLeads": res.get("newLeads") or [],
            },
        }

    def _h_analysis_sweep(self, eid: str, row: dict) -> dict:
        rows = self.db.query("SELECT * FROM chains WHERE engagement_id = ?", (eid,))
        marked = 0
        for chain_row in rows:
            for step in parse_json(chain_row.get("steps"), []) or []:
                if isinstance(step, dict) and step.get("fn"):
                    cur = self.db.execute(
                        "UPDATE functions SET status = 'analyzed', updated_at = ? "
                        "WHERE engagement_id = ? AND name = ? AND status != 'analyzed'",
                        (now_iso(), eid, str(step["fn"])))
                    marked += cur.rowcount or 0
        total = int((self.db.one(
            "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ? AND module = 'code'",
            (eid,)) or {}).get("n") or 0)
        analyzed = int((self.db.one(
            "SELECT COUNT(*) AS n FROM functions WHERE engagement_id = ? AND module = 'code' "
            "AND status = 'analyzed'", (eid,)) or {}).get("n") or 0)
        return {"summary": f"扫尾：本次标记 {marked} 个函数；代码覆盖 {analyzed}/{total}",
                "payload": {"marked": marked, "analyzed": analyzed, "total": total}}

    # ------------------------------------------------------------------ 评审 handlers
    def _h_judge_score(self, eid: str, row: dict) -> dict:
        payload = parse_json(row.get("payload"), {}) or {}
        chain_id = str(payload.get("chainId") or "").strip()
        chain_row = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,))
        if not chain_row:
            return {"summary": "链不存在，无法评分"}
        sv = self._survey(eid)
        target = self._target(eid)
        chain = self._chain_view(chain_row)
        trace = self._llm_traces(eid).get(chain_id) or None
        score = heuristics.judge_score(sv, target, chain, "judger-01", trace=trace)
        if not isinstance(score, dict):
            score = {"model": "reach-impact-verify", "total": 0, "grade": "E",
                     "reachable": False, "notes": "评分无输出，按 0 分阻塞处理",
                     "judge": "judger-01", "at": now_iso()}
        total = int(score.get("total") or 0)
        dual = False
        if total >= 60:
            second = heuristics.judge_score(sv, target, chain, "judger-02", trace=trace)
            score["dualReview"] = {
                "judge": "judger-02", "total": int((second or {}).get("total") or 0),
                "at": now_iso()}
            score["dualReviewed"] = True
            dual = True
        else:
            score["dualReviewed"] = False
        upd = {"score": score, "updated_at": now_iso()}
        if score.get("status") in ("candidate", "verified", "verified-static", "infeasible"):
            upd["status"] = score["status"]
        self.db.update("chains", chain_row["id"], upd, json_fields=("score",))
        if dual:
            key = self._chain_key(chain_row)
            self._record_task(
                eid, "judge.score", f"双评审：{str(chain_row.get('title') or '')[:60]}",
                "≥60 分链强制第二评审", {"summary": str((second or {}).get("notes", "")),
                                          "score": second, "dualReview": True},
                priority=65, dedup_key=f"judge.dual:{key}")
        return {"summary": str(score.get("notes", ""))[:300], "score": score,
                "dualReviewed": dual,
                "payload": {"chainId": chain_id, "total": total}}

    def _h_judge_audit(self, eid: str, row: dict) -> dict:
        kind = str(row.get("kind") or "")
        scope = kind.rsplit(".", 1)[-1]
        sv = self._survey(eid)
        target = self._target(eid)
        if scope == "recon":
            reports = {k: self._task_result(eid, k)
                       for k in ("recon.fofa", "recon.cve", "recon.artifacts")}
            res = heuristics.judge_audit_recon(
                sv, target, reports.get("recon.fofa") or {}, reports.get("recon.cve") or {})
        elif scope == "marker":
            chains = [self._chain_view(r) for r in self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))]
            functions = [self._function_view(r) for r in self.db.query(
                "SELECT * FROM functions WHERE engagement_id = ?", (eid,))]
            res = heuristics.judge_audit_marker(
                sv, chains, functions, self._task_result(eid, "mark.plan"))
        else:
            chains = [self._chain_view(r) for r in self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))]
            functions = [self._function_view(r) for r in self.db.query(
                "SELECT * FROM functions WHERE engagement_id = ?", (eid,))]
            res = heuristics.judge_audit_analysis(sv, chains, functions)
        if not isinstance(res, dict):
            res = {"audit": {"scope": scope, "verdict": "fail", "score": 0,
                             "notes": "审计无输出"}}
        audit = res.get("audit") or {}
        if isinstance(audit, dict) and audit:
            audit.setdefault("scope", scope)
            self._upsert_audit(eid, audit, "judger")
        self._apply_result(eid, res)
        # 审计发现证据不足时派生补证工单（每条链最多 2 次）
        if scope == "analysis" and str(audit.get("verdict")) in ("fail", "needs-fix"):
            chains_rows = self.db.query(
                "SELECT * FROM chains WHERE engagement_id = ? AND status != 'duplicate' "
                "AND status != 'rejected'", (eid,))
            for chain_row in chains_rows[:3]:
                steps = parse_json(chain_row.get("steps"), []) or []
                incomplete = (not heuristics.chain_located({
                    "steps": steps,
                    "evidence": parse_json(chain_row.get("evidence"), []) or [],
                    "title": chain_row.get("title")})) or len(steps) < 2
                if not incomplete:
                    continue
                key = self._chain_key(chain_row)
                attempts = len([t for t in self.db.query(
                    "SELECT id FROM tasks WHERE engagement_id = ? AND dedup_key LIKE ?",
                    (eid, f"analysis.fix:{key}:%"))])
                if attempts >= 2:
                    continue
                self._enqueue(eid, {
                    "kind": "analysis.fix", "priority": 84,
                    "dedupKey": f"analysis.fix:{key}:{attempts + 1}",
                    "payload": {"chainId": chain_row["id"], "attempt": attempts + 1},
                    "title": f"补证重做：{str(chain_row.get('title') or '')[:50]}",
                    "brief": "补全步骤 file/fn/line 证据或写明阻塞原因，禁止编造"})
        return {"summary": res.get("summary") or str(audit.get("notes", ""))[:300],
                "audit": audit, "findings": res.get("findings") or []}

    def _h_judge_audit_qemu(self, eid: str, row: dict) -> dict:
        idx = self._artifact_index(eid)
        rootfs = idx.get("rootfs") or []
        summary = ("QEMU 复现校验：现有制品含解包树，可进一步配置 QEMU；"
                   "本流程不自动启动仿真，静态结论仍受「未仿真」封顶 ≤85。"
                   if rootfs else
                   "QEMU 复现校验：缺少解包树/固件，无法复现；所有结论受「未仿真」封顶 ≤85。")
        return {"summary": summary, "payload": {"rootfs": len(rootfs), "emulated": False}}

    # ------------------------------------------------------------------ 交互/巡检 handlers
    def _h_gap_round(self, eid: str, row: dict) -> dict:
        eng = self._eng(eid) or {}
        round_no = int(eng.get("round") or 1)
        limit_rounds = int((self.settings.limits or {}).get("maxRounds", 6) or 6)
        survey = self._survey(eid)
        chains = [self._chain_view(r) for r in self.db.query(
            "SELECT * FROM chains WHERE engagement_id = ?", (eid,))]
        functions = [self._function_view(r) for r in self.db.query(
            "SELECT * FROM functions WHERE engagement_id = ?", (eid,))]
        result = heuristics.mark_audit(survey, chains, functions, {})
        added = 0
        for spec in result.get("tasks") or []:
            if not isinstance(spec, dict):
                continue
            spec = dict(spec)
            dedup = str(spec.get("dedupKey") or spec.get("dedup_key") or "")
            if not dedup:
                continue
            spec["dedupKey"] = f"gap{round_no}:{dedup}"
            if self._enqueue(eid, spec):
                added += 1
        self._apply_result(eid, result)
        self._say(eid, "assistant", "commander",
                  f"第 {round_no} 轮补漏：{result.get('summary', '')}")
        return {"summary": f"补漏轮 {round_no}：新增 {added} 个任务；{result.get('summary', '')}",
                "payload": {"round": round_no, "created": added, "maxRounds": limit_rounds}}

    def _h_commander_review(self, eid: str, row: dict) -> dict:
        eng = self._eng(eid) or {}
        phase = str(eng.get("phase") or "")
        gate_id = GATE_OF_PHASE.get(phase)
        gate_line = ""
        if gate_id:
            status, detail = self.gate_status(eid, gate_id)
            gate_line = f"{gate_id} {status}：{detail}"
        chains_n = int((self.db.one(
            "SELECT COUNT(*) AS n FROM chains WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
        open_tasks = int((self.db.one(
            "SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ? "
            "AND status IN ('queued','running')", (eid,)) or {}).get("n") or 0)
        text = (f"阶段 {PHASE_LABEL.get(phase, phase)}：候选链 {chains_n} 条，在办任务 {open_tasks} 个；"
                + (gate_line or "等待报告生成"))
        self._say(eid, "assistant", "commander", text)
        return {"summary": text[:300]}

    def _h_oversight_scan(self, eid: str, row: dict) -> dict:
        failed = self.db.query(
            "SELECT id, kind, title FROM tasks WHERE engagement_id = ? AND status = 'failed'", (eid,))
        blocked = self.db.query(
            "SELECT id, kind, title FROM tasks WHERE engagement_id = ? AND status = 'blocked'", (eid,))
        report = {
            "at": now_iso(), "phase": (self._eng(eid) or {}).get("phase", ""),
            "failedTasks": len(failed), "blockedTasks": len(blocked),
            "verdict": "attention" if (failed or blocked) else "ok",
            "notes": ("存在失败任务：" + "、".join(f"{f['kind']}" for f in failed[:5]))
            if failed else "无失败/阻塞任务",
        }
        if failed or blocked:
            self._append_finding(eid, {
                "kind": "audit", "title": "监督：存在失败/阻塞任务",
                "detail": report["notes"], "severity": "medium", "provenance": "engine",
                "refs": [f["id"] for f in (failed + blocked)[:5]]})
        self._emit(eid, "inspector.report", report)
        return {"summary": f"监督：失败 {len(failed)} / 阻塞 {len(blocked)}",
                "payload": report}

    def _h_report_build(self, eid: str, row: dict) -> dict:
        built = report_mod.build(self, eid)
        return {"summary": f"报告已生成：{built.get('path', '')}",
                "path": built.get("path", ""), "htmlPath": built.get("htmlPath", "")}

    def _llm_degraded(self, eid: str, error: str) -> None:
        self.llm_errors.append(error[:400])
        self._log(eid, f"模型调用失败：{error}", "warn", "llm")

    # ================================================================== 指挥官 / 指令
    def _should_resume_from_interrupt(self, eid: str) -> bool:
        cfg = self._config(eid)
        return bool(cfg.get("awaitingManual"))

    def _spawn_job(self, eid: str, resume_value: dict | None = None) -> None:
        with self._lock:
            alive = self._threads.get(eid)
            if alive is not None and alive.is_alive():
                return
            thread = threading.Thread(target=self._run_job, args=(eid, resume_value),
                                      daemon=True, name=f"oracle-lg-{eid[-6:]}")
            self._threads[eid] = thread
            thread.start()

    def _ensure_graph(self):
        if self._graph is None:
            from .graph import build_graph
            self._graph = build_graph(self)
        return self._graph

    def _run_job(self, eid: str, resume_value: dict | None = None) -> None:
        """【一次编排的入口：在独立线程里调 LangGraph】

        - 第一次/正常启动：app.invoke({"eid": eid}, config) → 从 START→driver 开始跑；
          config 的 thread_id=eid 让同一单的 checkpoint 都能接上；
          recursion_limit 调到 2000 防"图转太多圈被 LangGraph 当死循环掐掉"；
          max_concurrency 限制最多同时跑几个 worker。
        - 从 manual 的 interrupt 恢复：app.invoke(Command(resume=resume_value), config)，
          LangGraph 会从挂起的那个节点继续，interrupt() 的返回值 = resume_value。
        - 出任何未预料异常 → 写 blockedReason 并暂停（绝不让单子卡在 running 假死）。
        """
        try:
            app = self._ensure_graph()
            limits = self.settings.limits or {}
            config = {
                "configurable": {"thread_id": eid},
                "recursion_limit": 2000,
                "max_concurrency": max(1, int(limits.get("maxConcurrent", 16) or 16)),
            }
            if resume_value is not None:
                from langgraph.types import Command
                try:
                    app.invoke(Command(resume=resume_value), config)
                except llm.LLMUnavailable:
                    raise
                except Exception as error:  # noqa: BLE001
                    self._log(eid, f"恢复检查点失败，改为按阶段恢复：{error}", "warn", "langgraph")
                    app.invoke({"eid": eid}, config)
            else:
                app.invoke({"eid": eid}, config)
        except llm.LLMUnavailable as error:
            # 模型接口不可用 → 不是编排异常，专门暂停并提示人工修复（保留断点）
            self._pause_for_llm(eid, error)
        except Exception as error:  # noqa: BLE001
            self._log(eid, f"LangGraph 执行异常：{error}", "error", "langgraph")
            self.pause_with_reason(eid, f"编排异常：{error}")
        finally:
            with self._lock:
                self._threads.pop(eid, None)

    def create_engagement(self, target_id: str, mode: str = "auto") -> dict:
        """【建单：一次分析任务 = 一条 engagement】

        校验目标（要有品牌才过 G0）→ 生成 eid → 插入 engagements(idle, intake) →
        预建角色 Agent（commander 指挥、marker 打标、analysis 分析、judger 打分）→
        发 engagement.created 事件 → 返回视图。
        mode: auto=关卡过了自动推进；manual=每关 pass 后 interrupt 等人工推进。
        """
        target = self.db.one("SELECT * FROM targets WHERE id = ?", (target_id,))
        if not target:
            raise ValueError("目标不存在")
        if not str(target.get("brand") or "").strip():
            raise ValueError("目标缺少品牌")
        eid = new_id("eng")
        now = now_iso()
        self.db.insert("engagements", {
            "id": eid, "target_id": target_id, "status": "idle", "phase": "intake",
            "mode": mode if mode in ("auto", "manual") else "auto", "round": 1,
            "created_at": now, "updated_at": now, "config": {},
        }, json_fields=("config",))
        for role, name in (("commander", "commander"), ("marker", "marker-planner"),
                           ("analysis", "analysis-01"), ("judger", "judger-01")):
            self.db.insert_or_ignore("agents", {
                "id": new_id("agt"), "engagement_id": eid, "role": role, "name": name,
                "slot": 1, "status": "idle", "model": "langgraph", "created_at": now,
            })
        self._emit(eid, "engagement.created", {"targetId": target_id})
        return self.view(eid)

    def start(self, eid: str) -> dict:
        """【开始/启动编排】幂等：已在跑就直接返回视图；done 不动。

        两种情况：
          - 之前停在 manual 的 interrupt 等人工 → 转去 resume() 用 Command(resume=) 恢复；
          - 普通暂停/idle：把 status 置 running、清 blockedReason、起编排线程（_spawn_job）。
        阶段仍在 intake 的话直接切 recon（intake 只是登记）。
        """
        eng = self._eng(eid)
        if not eng:
            raise ValueError("engagement 不存在")
        target = self._target_row(eid) or {}
        if not str(target.get("brand") or "").strip():
            raise ValueError("G0 未通过：目标缺少品牌")
        if eng.get("status") == "done":
            return self.view(eid)
        if eng.get("status") == "running":
            return self.view(eid)
        if self._should_resume_from_interrupt(eid):
            return self.resume(eid)
        phase = eng.get("phase") or "intake"
        if phase in ("intake", "done"):
            phase = "recon"
        cfg = self._config(eid)
        cfg.pop("blockedReason", None)
        cfg.pop("blockedKind", None)
        cfg.pop("llmPausedAt", None)
        # 用户主动开始/继续 = 给模型接口一次新的机会：清掉上一次的熔断状态
        llm.reset_breaker()
        self.db.update("engagements", eid, {
            "status": "running", "phase": phase, "updated_at": now_iso(),
            "config": cfg}, json_fields=("config",))
        self._emit(eid, "engagement.started", {"phase": phase})
        self._spawn_job(eid)
        return self.view(eid)

    def pause(self, eid: str) -> dict:
        eng = self._eng(eid)
        if not eng:
            raise ValueError("engagement 不存在")
        if eng.get("status") == "done":
            return self.view(eid)
        if eng.get("status") != "paused":
            self.pause_with_reason(eid, "用户暂停")
        return self.view(eid)

    def resume(self, eid: str) -> dict:
        """【继续】和 start 的区别只在一点：

        如果 config 里有 awaitingManual（= manual 模式被 interrupt 挂起了），
        就用 Command(resume={"advance": True}) 让 LangGraph 从挂起节点恢复；
        否则当普通暂停处理，直接重进图（checkpoint 还在，会接着跑）。
        """
        eng = self._eng(eid)
        if not eng:
            raise ValueError("engagement 不存在")
        if eng.get("status") == "done":
            return self.view(eid)
        cfg = self._config(eid)
        awaiting = cfg.get("awaitingManual")
        cfg.pop("blockedReason", None)
        cfg.pop("blockedKind", None)
        cfg.pop("llmPausedAt", None)
        if awaiting:
            # interrupt 恢复：节点重新执行，interrupt() 返回 resume 值
            cfg.pop("awaitingManual", None)
            resume_value = {"advance": True}
        else:
            resume_value = None
        # 模型不可用暂停后用户点「继续」：清熔断，重新给接口一次重连（约 1 分钟）机会；
        # 若接口仍不可用会再次暂停并保留断点，不会丢已完成的结果。
        llm.reset_breaker()
        self.db.update("engagements", eid, {
            "status": "running", "updated_at": now_iso(), "config": cfg},
            json_fields=("config",))
        self._emit(eid, "engagement.resumed", {})
        self._spawn_job(eid, resume_value=resume_value)
        return self.view(eid)

    def command(self, eid: str, action: str, params: dict | None = None) -> dict:
        """【指令集：前端按钮 / 聊天回复里的动作 最后都折成这里的 action】

        支持 15 个动作（原版对齐）：
          pause / resume / start(=recon.start) / gate.force（人工放行某关）/
          phase.advance（manual 推进）/ recon.crosscheck（补交叉核对）/
          mark.plan（直接进入标记阶段）/ mark.entry（人工指定入口）/
          analysis.dispatch(=start) / analysis.scale（调并发规模）/ judge.run /
          audit.run / audit.rerun（重跑某 scope 审计）/ gap.round（补漏轮）/
          report.build（出报告）。
        每个动作只做"改数据库状态 + 必要时起/恢复编排线程"，不做重活；
        未知动作抛 ValueError（API 层转成 409）。
        """
        params = params or {}
        eng = self._eng(eid)
        if not eng:
            raise ValueError("engagement 不存在")
        action = str(action or "").strip()
        if action == "pause":
            return self.pause(eid)
        if action == "resume":
            return self.resume(eid)
        if action == "start" or action == "recon.start":
            return self.start(eid)
        if action == "gate.force":
            gate = str(params.get("gate") or params.get("gateId") or "").strip().upper()
            if not gate:
                raise ValueError("缺少 gate")
            reason = str(params.get("reason") or params.get("why") or "人工放行").strip()
            if gate not in GATE_BY_ID:
                raise ValueError("未知关卡")
            cfg = self._config(eid)
            forced = list(dict.fromkeys(list(cfg.get("forcedGates") or []) + [gate]))
            self._set_config(eid, {"forcedGates": forced, "forceReason": reason})
            self._append_finding(eid, {
                "kind": "audit", "title": f"人工放行 {gate}",
                "detail": f"放行理由：{reason}\n放行者：用户。该记录会进入报告附录。",
                "severity": "medium", "provenance": "user", "refs": [gate]})
            self._emit(eid, "gate.updated", {"gate": gate, "status": "forced"})
            return self.view(eid)
        if action == "phase.advance":
            cfg = self._config(eid)
            if cfg.get("awaitingManual"):
                return self.resume(eid)
            # 非"等待人工推进"状态下的手动推进：必须先过当前阶段关卡。
            # （旧实现不校验就直接跳到下一阶段，任务还在跑 / 关卡还是 pending 也能跳过去）
            if str(eng.get("status") or "") == "done":
                raise ValueError("该作战已结束，不能再推进阶段")
            if str(eng.get("status") or "") != "paused":
                raise ValueError(f"当前状态为 {str(eng.get('status') or '')}，只有暂停/等待人工推进时才能手动推进阶段")
            phase = str(eng.get("phase") or "recon")
            gate_id = GATE_OF_PHASE.get(phase, "")
            if gate_id:
                g_status, g_detail = self.gate_status(eid, gate_id)
                if g_status != "pass":
                    raise ValueError(f"{gate_id} 未通过，不能推进：{g_detail}")
            open_row = self.db.one(
                "SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ? "
                "AND status IN ('queued','running')", (eid,)) or {}
            if int(open_row.get("n") or 0) > 0:
                raise ValueError(f"还有 {int(open_row.get('n') or 0)} 个工单在办，不能跳阶段")
            nxt = NEXT_PHASE.get(phase, "done")
            self.set_phase(eid, nxt)
            cfg.pop("blockedReason", None)
            cfg.pop("blockedKind", None)
            cfg.pop("llmPausedAt", None)
            self.db.update("engagements", eid, {
                "status": "running", "updated_at": now_iso(), "config": cfg},
                json_fields=("config",))
            self._emit(eid, "phase.advance", {"from": phase, "to": nxt})
            self._spawn_job(eid)
            return self.view(eid)
        if action == "recon.crosscheck":
            report_ids = [t["id"] for t in self.db.query(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind IN "
                "('recon.artifacts','recon.surface','recon.fofa','recon.cve')", (eid,))]
            for i in (10, 11):
                self._enqueue(eid, {
                    "kind": "recon.crosscheck", "priority": 80, "deps": report_ids,
                    "dedupKey": f"recon.crosscheck:{i}",
                    "title": f"人工触发交叉核对（视角 {i}/2）",
                    "brief": "两条侦察线互相核对：版本口径、指纹抽样、缺口与冲突"})
            return self.start(eid)
        if action == "mark.plan":
            if str(eng.get("phase") or "") in ("intake", "recon"):
                forced = list(self._config(eid).get("forcedGates") or [])
                if "G1" not in forced:
                    forced.append("G1")
                self._set_config(eid, {"forcedGates": forced, "forceReason": "人工提前推进标记"})
                self.set_phase(eid, "marking")
            self._enqueue(eid, {
                "kind": "mark.plan", "priority": 95, "dedupKey": "mark.plan:manual",
                "title": "覆盖台账与任务分解（人工触发）",
                "brief": "建立覆盖台账；把危险汇点/监听面/情报拆成候选链"})
            return self.start(eid)
        if action == "mark.entry":
            entry = str(params.get("entry") or "").strip()
            if not entry:
                raise ValueError("缺少 entry")
            self._enqueue(eid, {
                "kind": "mark.entry", "priority": 90,
                "dedupKey": f"mark.entry:{hashlib.sha1(entry.encode('utf-8')).hexdigest()[:10]}",
                "payload": {"entry": entry, "why": str(params.get("why") or "")},
                "title": f"关注入口：{entry[:80]}", "brief": str(params.get("why") or "")})
            return self.start(eid)
        if action == "analysis.dispatch":
            return self.start(eid)
        if action == "analysis.scale":
            count = int(params.get("count", self.settings.limits.get("maxAnalysisAgents", 15)) or 15)
            count = max(1, min(int(self.settings.limits.get("maxAnalysisAgents", 15) or 15), count))
            self._set_config(eid, {"analysisScale": count})
            self._log(eid, f"分析并发规模调整为 {count}", "info", "commander")
            return self.view(eid)
        if action == "judge.run":
            if str(eng.get("phase")) not in ("judging", "audit", "reporting", "done"):
                self.set_phase(eid, "judging")
            return self.start(eid)
        if action == "audit.run":
            if str(eng.get("phase")) not in ("audit", "reporting", "done"):
                self.set_phase(eid, "audit")
            return self.start(eid)
        if action == "audit.rerun":
            scope = str(params.get("scope", "analysis") or "analysis")
            if scope not in ("recon", "marker", "analysis"):
                raise ValueError("scope 必须是 recon/marker/analysis")
            self.db.execute("DELETE FROM tasks WHERE engagement_id = ? AND kind = ?",
                            (eid, f"judge.audit.{scope}"))
            self.db.execute("DELETE FROM audits WHERE engagement_id = ? AND scope = ?", (eid, scope))
            if str(eng.get("phase")) not in ("audit", "reporting"):
                self.set_phase(eid, "audit")
            return self.start(eid)
        if action == "gap.round":
            current_round = int(eng.get("round") or 1)
            max_rounds = int(self.settings.limits.get("maxRounds", 6) or 6)
            if current_round >= max_rounds:
                self._log(eid, "已达补漏轮次上限，未追加任务", "warn", "commander")
                return self.view(eid)
            new_round = current_round + 1
            self.db.update("engagements", eid, {"round": new_round, "updated_at": now_iso()})
            self._enqueue(eid, {
                "kind": "gap.round", "priority": 88, "dedupKey": f"gap.round:{new_round}",
                "title": f"补漏轮（第 {new_round} 轮）",
                "brief": "按覆盖缺口运行 mark_audit 并补派任务"})
            if str(eng.get("phase")) in ("judging", "audit", "reporting"):
                self.set_phase(eid, "analysis")
            return self.start(eid)
        if action == "report.build":
            if str(eng.get("phase")) == "done":
                built = report_mod.build(self, eid)
                self._say(eid, "assistant", "commander", f"报告已重新生成：{built.get('path', '')}")
                return self.view(eid)
            self.set_phase(eid, "reporting")
            return self.start(eid)
        raise ValueError(f"未知指令：{action}")

    def handle_message(self, eid: str, text: str) -> dict:
        """【对话式控制：用户说一句话 → 模型翻译成指令 → 引擎执行】

        流程：
          1) 把用户消息写进 messages 表（前端聊天区显示）
          2) llm.chat()：模型返回 {"reply": 回复文字, "actions": [{action, params}]}
             （模型不可用 → 离线关键词规则，比如"暂停"→pause、"推进"→phase.advance）
          3) 逐个把 action 交给 self.command() 执行，记录成败到 effects
          4) 把指挥官的回复也写进 messages，返回 {reply, actions, effects, view}
        注意：模型只负责"把话翻译成哪个指令"，真正执行还是走引擎的确定性指令集，
        所以它最多选错指令，不可能绕过关卡或直接改数据。
        """
        self.db.insert("messages", {
            "id": new_id("msg"), "engagement_id": eid, "role": "user",
            "agent_name": "", "text": str(text)[:4000], "meta": {}, "at": now_iso()},
            json_fields=("meta",))
        reply_obj = llm.chat(self.settings, str(text or ""), meta={"eid": eid})
        actions = reply_obj.get("actions") if isinstance(reply_obj, dict) else []
        actions = [a for a in (actions or []) if isinstance(a, dict) and a.get("action")]
        effects = {}
        for item in actions:
            action = str(item.get("action"))
            try:
                self.command(eid, action, item.get("params") or {})
                effects[action] = "ok"
            except Exception as error:  # noqa: BLE001
                effects[action] = f"failed: {error}"
        reply = str((reply_obj or {}).get("reply") or "")[:2000]
        self.db.insert("messages", {
            "id": new_id("msg"), "engagement_id": eid, "role": "assistant",
            "agent_name": "commander", "text": reply,
            "meta": {"actions": actions}, "at": now_iso()}, json_fields=("meta",))
        return {"reply": reply, "view": self.view(eid), "actions": actions, "effects": effects}

    def phase_reporting(self, eid: str) -> None:
        """【收尾：reporting 阶段调用一次】

        0 条链 → 不允许交付，暂停并写原因；
        否则建/更新 report.build 工单为 running → 调 report.build 生成 md+html →
        工单置 done → engagement 置 done 并广播 engagement.done 事件。
        注意它不经过 worker（因为 driver 在 reporting 分支直接调它），
        所以工单状态在这里手动维护。
        """
        eng = self._eng(eid)
        if not eng or eng.get("status") == "done":
            return
        n_chains = int((self.db.one(
            "SELECT COUNT(*) AS n FROM chains WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
        if n_chains == 0:
            self.pause_with_reason(eid, "交付门槛未过：候选链为 0（缺源码/固件或标记阶段未产出）")
            return
        tid = self._enqueue(eid, {
            "kind": "report.build", "priority": 99, "dedupKey": "report.build:auto",
            "title": "生成交付报告", "brief": "汇总证据、评分与审计"})
        if tid:
            self.db.update("tasks", tid, {"status": "running", "started_at": now_iso(),
                                           "ended_at": None})
        try:
            built = report_mod.build(self, eid)
        except Exception as error:  # noqa: BLE001
            if tid:
                self.db.update("tasks", tid, {
                    "status": "failed", "ended_at": now_iso(),
                    "result": {"summary": f"报告生成失败：{error}"}}, json_fields=("result",))
            self.pause_with_reason(eid, f"报告生成失败：{error}")
            return
        if tid:
            self.db.update("tasks", tid, {
                "status": "done", "ended_at": now_iso(),
                "result": {"summary": f"报告已生成：{built.get('path', '')}",
                           "path": built.get("path", ""),
                           "htmlPath": built.get("htmlPath", "")}}, json_fields=("result",))
        self.db.update("engagements", eid, {
            "status": "done", "phase": "done", "updated_at": now_iso()})
        self._emit(eid, "engagement.done", {"reportPath": built.get("path", "")})
        self._log(eid, "交付完成", "info", "report")

    # ================================================================== 视图
    def _llm_traces(self, eid: str) -> dict:
        """读取 runs/<eid>/ida/trace-llm.json：LLM 对二进制链的可控性判定（按链 id）。"""
        path = os.path.join(self.runs_dir, eid, "ida", "trace-llm.json")
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return {}
        cache = self.__dict__.get("_trace_cache")
        if cache is None:
            cache = {}
            self.__dict__["_trace_cache"] = cache
        hit = cache.get(eid)
        if hit and hit[0] == mtime:
            return hit[1]
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return {}
        cache[eid] = (mtime, data)
        return data

    @staticmethod
    def _trace_final(trace: dict) -> bool:
        """A G6 result is final only if it is done (not running / not done=false)."""
        if not isinstance(trace, dict):
            return False
        state = str(trace.get("state") or "")
        if state in ("running", "error"):
            return False
        if trace.get("done") is False:
            return False
        return trace.get("verdict") in ("triggerable", "not_triggerable", "unknown")

    def _trace_loop_stale(self, trace: dict) -> bool:
        loop = trace.get("loop") if isinstance(trace.get("loop"), dict) else {}
        updated = loop.get("updatedEpoch")
        if not isinstance(updated, (int, float)):
            return False
        return (time.time() - float(updated)) > (ida_verify.loop_cfg(self.settings)["wallSec"] + 60)

    # ------------------------------------------------------------------ G6 可控性溯源
    def _g6_cfg(self) -> dict:
        cfg = self.settings.data.get("g6") or {}
        return {
            "minScore": float(cfg.get("minScore", 50) or 0),
            "maxChains": int(cfg.get("maxChains", 0) or 0),
            "scope": str(cfg.get("scope", "all") or "all"),
        }

    def _g6_eligible_chains(self, eid: str) -> list[dict]:
        """G6 全局溯源范围：待溯源的候选链（scope=ida 仅 ida:；scope=all 含 src: 源码链）。

        门槛 = G4 局部危害分 impact ≥ g6.minScore（默认 40 → 命令执行 40 / 认证前高危 50；
        没评分的链 impact=0 不入选）。过门槛的按 impact 排序，`maxChains`>0 时取前 N 条。
        情报链（cve:/intel:/combo:）不参与。
        """
        cfg = self._g6_cfg()
        min_score = float(cfg.get("minScore", 50) or 0)
        if cfg["scope"] not in ("ida", "all"):
            return []
        rows = self.db.query(
            "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))
        picked = []
        for row in rows:
            if str(row.get("status") or "") not in ("candidate", "verified", "verified-static"):
                continue
            dedup = str(row.get("dedup_key") or "")
            if cfg["scope"] == "ida" and not dedup.startswith("ida:"):
                continue
            if dedup.startswith(("cve:", "intel:", "combo:")):
                continue
            score = parse_json(row.get("score"), {}) or {}
            impact = 0.0
            total = 0.0
            if isinstance(score, dict):
                impact_obj = score.get("impact")
                if isinstance(impact_obj, dict):
                    try:
                        impact = float(impact_obj.get("score") or 0)
                    except (TypeError, ValueError):
                        impact = 0.0
                try:
                    total = float(score.get("total") or 0)
                except (TypeError, ValueError):
                    total = 0.0
            # G3 已经判定“本地写坏成立、只差外部输入”的链，不能因为 G4 的
            # 关键词化 impact 分不够就被挡在 G6 外；localAnalysis 是 G6 的
            # 直接入口条件之一。local_safe 的链不需要再去跨边界验证。
            local = parse_json(row.get("local_analysis"), {}) or {}
            local_verdict = str((local or {}).get("verdict") or "")
            if local_verdict == "local_safe":
                continue
            if impact < min_score and local_verdict not in (
                    "needs_external_input", "local_triggerable"):
                continue
            picked.append((impact, total, row))
        picked.sort(key=lambda item: (-item[0], -item[1],
                                      str(item[2].get("created_at") or "")))
        rows_out = [row for _, _, row in picked]
        if cfg["maxChains"] > 0:
            rows_out = rows_out[:cfg["maxChains"]]
        return rows_out

    def _g6_promote(self, eid: str, row: dict, trace: dict) -> bool:
        """G6 终评落库：可触发→verified-static+重评；不可触发→infeasible+重评；unknown 不动。"""
        if not isinstance(trace, dict):
            return False
        usable = heuristics.trace_usable(trace)
        rejected = heuristics.trace_rejected(trace)
        if not (usable or rejected):
            return False
        status = str(row.get("status") or "")
        if usable and status == "candidate":
            self.db.update("chains", row["id"], {
                "status": "verified-static", "updated_at": now_iso()})
        elif rejected and status in ("candidate", "verified-static"):
            self.db.update("chains", row["id"], {
                "status": "infeasible", "updated_at": now_iso()})
        key = self._chain_key(row)
        base = f"g6.rescore:{key}"
        existing = self.db.query(
            "SELECT id, status, dedup_key FROM tasks WHERE engagement_id = ? AND kind = 'judge.score' "
            "AND dedup_key LIKE ? ORDER BY created_at DESC", (eid, base + "%"))
        if any(str(t.get("status") or "") == "done" for t in existing):
            return False
        if any(str(t.get("status") or "") in ("queued", "running") for t in existing):
            return False
        if len(existing) >= 3:
            return False
        dedup = base if not existing else f"{base}:retry:{len(existing)}"
        return bool(self._enqueue(eid, {
            "kind": "judge.score", "priority": 84, "dedupKey": dedup,
            "payload": {"chainId": row["id"], "g6": True},
            "title": (f"溯源{'提分' if usable else '终评'}重评："
                      f"{str(row.get('title') or '')[:46]}"),
            "brief": ("依据全局溯源判定（可触发+证据已核对）复核评分；未仿真封顶 85" if usable
                      else "全局溯源判定不可触发（证据已核对）：终评 0 分 / infeasible")}))

    def _g6_dispatch(self, eid: str, row: dict, traces: dict) -> bool:
        cid = str(row.get("id") or "")
        tr = traces.get(cid) or {}
        if tr.get("state") == "running":
            if not self._trace_loop_stale(tr):
                return False
            active = self.db.one(
                "SELECT id FROM tasks WHERE engagement_id = ? "
                "AND kind = 'analysis.controllability' AND status IN ('queued','running')",
                (eid,))
            if active:
                return False
            return bool(self._enqueue(eid, {
                "kind": "analysis.controllability", "priority": 82,
                "dedupKey": f"g6.trace:{cid}:resume:{int(time.time())}",
                "payload": {"chainId": cid, "g6": True, "resume": True},
                "title": f"可控性溯源续跑：{str(row.get('title') or '')[:50]}",
                "brief": "从 loop 状态续跑 G6 证据链"}))
        if self._trace_final(tr):
            return self._g6_promote(eid, row, tr)
        attempts = len(self.db.query(
            "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'analysis.controllability' "
            "AND dedup_key LIKE ?", (eid, f"g6.trace:{cid}%")))
        if attempts >= 3:
            return False
        dedup = f"g6.trace:{cid}" if attempts == 0 else f"g6.trace:{cid}:retry:{attempts}"
        return bool(self._enqueue(eid, {
            "kind": "analysis.controllability", "priority": 82, "dedupKey": dedup,
            "payload": {"chainId": cid, "g6": True},
            "title": f"可控性溯源：{str(row.get('title') or '')[:60]}",
            "brief": "按 45-controllability 自主取证：可跨函数/二进制查引用、字符串与配置；证据逐字核对"}))

    def trace_chain(self, eid: str, chain_id: str) -> dict:
        """人工对单条链触发可控性溯源（后台线程，不阻塞 HTTP，不占编排锁）。"""
        row = self.db.one(
            "SELECT * FROM chains WHERE id = ? AND engagement_id = ?", (chain_id, eid))
        if not row:
            raise ValueError("链不存在")
        traces = self._llm_traces(eid)
        tr = traces.get(chain_id) or {}
        if tr.get("state") == "running":
            return {"ok": True, "state": "running", "chainId": chain_id}
        running = self.__dict__.setdefault("_trace_running", set())
        with self._lock:
            if chain_id in running:
                return {"ok": True, "state": "running", "chainId": chain_id}
            running.add(chain_id)
        ida_verify.record_state(self.runs_dir, eid, chain_id, "running")
        self.__dict__.pop("_trace_cache", None)
        thread = threading.Thread(target=self._trace_chain_worker,
                                  args=(eid, chain_id), daemon=True,
                                  name=f"trace-{chain_id[-6:]}")
        thread.start()
        return {"ok": True, "state": "running", "chainId": chain_id}

    def _trace_chain_worker(self, eid: str, chain_id: str) -> None:
        running = self.__dict__.setdefault("_trace_running", set())
        try:
            row = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,))
            if not row:
                raise ValueError("链不存在")
            target = self._target(eid)
            res = ida_verify.verify_and_store(
                self.settings, eid, target, row, self.runs_dir)
            self.__dict__.pop("_trace_cache", None)
            if res.get("verdict") in ("triggerable", "not_triggerable"):
                fresh = self.db.one("SELECT * FROM chains WHERE id = ?", (chain_id,)) or row
                self._g6_promote(eid, fresh, res)
            self._emit(eid, "chain.trace", {
                "chainId": chain_id, "state": "done", "verdict": res.get("verdict")})
        except Exception as error:  # noqa: BLE001
            ida_verify.record_state(self.runs_dir, eid, chain_id, "error", str(error))
            self.__dict__.pop("_trace_cache", None)
            self._emit(eid, "chain.trace", {
                "chainId": chain_id, "state": "error", "error": str(error)[:200]})
        finally:
            with self._lock:
                running.discard(chain_id)

    def _chain_view(self, row: dict, compact: bool = False) -> dict:
        score = parse_json(row.get("score"), None)
        return {
            "id": row.get("id", ""), "title": row.get("title", ""),
            "entryPoint": row.get("entry_point", ""), "source": row.get("source", ""),
            "sink": row.get("sink", ""), "steps": parse_json(row.get("steps"), []),
            "status": row.get("status", "candidate"),
            "statusLabel": CHAIN_STATUS_LABEL.get(row.get("status", "candidate"),
                                                   row.get("status", "candidate")),
            "evidence": parse_json(row.get("evidence"), []),
            "cveOverlap": parse_json(row.get("cve_overlap"), []),
            "goals": parse_json(row.get("goals"), []) if row.get("goals") is not None else [],
            "bypassOf": row.get("bypass_of"),
            "emulation": parse_json(row.get("emulation"), {}) or {},
            "score": score, "audits": parse_json(row.get("audits"), []),
            "createdBy": row.get("created_by", ""), "analysisBy": row.get("analysis_by", "") or "",
            "confidence": row.get("confidence", "low"), "notes": row.get("notes", ""),
            "dedupKey": row.get("dedup_key", ""),
            "inputSource": row.get("source", "") or "",
            "localAnalysis": parse_json(row.get("local_analysis"), {}) or {},
            "createdAt": row.get("created_at", ""), "updatedAt": row.get("updated_at", ""),
        }

    def _function_view(self, row: dict) -> dict:
        return {
            "id": row.get("id", ""), "file": row.get("file", ""), "name": row.get("name", ""),
            "status": row.get("status", "pending"), "depth": row.get("depth", "shallow"),
            "module": row.get("module", "code"), "note": row.get("note", ""),
            "updatedAt": row.get("updated_at", ""),
        }

    def _task_view(self, row: dict) -> dict:
        result = parse_json(row.get("result"), {})
        summary = result.get("summary", "") if isinstance(result, dict) else ""
        return {
            "id": row.get("id", ""), "agentId": row.get("agent_id"),
            "kind": row.get("kind", ""),
            "kindLabel": TASK_KIND_LABEL.get(row.get("kind", ""), row.get("kind", "")),
            "title": row.get("title", ""), "brief": row.get("brief", ""),
            "status": row.get("status", ""), "priority": row.get("priority", 0),
            "parentId": row.get("parent_id"), "dedupKey": row.get("dedup_key"),
            "deps": parse_json(row.get("deps"), []),
            "createdAt": row.get("created_at", ""), "startedAt": row.get("started_at"),
            "endedAt": row.get("ended_at"), "summary": summary,
            "result": result if isinstance(result, dict) else {},
        }

    def _agent_view(self, row: dict) -> dict:
        return {
            "id": row.get("id", ""), "role": row.get("role", ""), "name": row.get("name", ""),
            "slot": row.get("slot", 1), "status": row.get("status", "idle"),
            "model": row.get("model", ""), "turns": row.get("turns", 0) or 0,
            "steps": row.get("steps", 0) or 0, "tokensIn": row.get("tokens_in", 0) or 0,
            "tokensOut": row.get("tokens_out", 0) or 0,
            "elapsedMs": row.get("elapsed_ms", 0) or 0, "lastText": row.get("last_text", ""),
            "taskDone": row.get("task_done", 0) or 0, "taskOpen": 0,
        }

    def _goal_coverage(self, chains: list[dict]) -> list[dict]:
        out = []
        for gid, title, covers in GOALS:
            tag = f"目标#{gid}"
            related = []
            for chain in chains:
                if chain.get("status") == "duplicate":
                    continue
                tags = list(chain.get("goals") or [])
                if tag in tags or str(chain.get("goal") or "") == tag:
                    related.append(chain)
            verified = sum(1 for c in related if c.get("status") in ("verified", "verified-static"))
            patched_only = related and all(c.get("status") == "patched" for c in related)
            if verified:
                status = "covered"
            elif related:
                status = "historical" if patched_only else "candidate"
            else:
                status = "missing"
            out.append({"id": gid, "title": title, "covers": covers,
                        "status": status, "chains": len(related), "verified": verified})
        return out

    def _chain_coverage(self, eid: str) -> dict:
        """台账函数的「链覆盖」拆分统计。

        analyzed 的唯一含义是「被某条候选链的传播步骤引用过」，不是逐函数通读。
        台账含三类：源码汇点函数（PHP/JS 等）、IDA 二进制调用者、libc 危险导入。
        """
        row = self.db.one(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN status = 'analyzed' THEN 1 ELSE 0 END) AS analyzed, "
            "SUM(CASE WHEN module = 'libc' THEN 1 ELSE 0 END) AS libc_total, "
            "SUM(CASE WHEN module = 'libc' AND status = 'analyzed' THEN 1 ELSE 0 END) AS libc_analyzed, "
            "SUM(CASE WHEN COALESCE(module,'code') != 'libc' AND ("
            "  COALESCE(note,'') LIKE 'IDA%' OR file LIKE '%+0x%') THEN 1 ELSE 0 END) AS bin_total, "
            "SUM(CASE WHEN COALESCE(module,'code') != 'libc' AND ("
            "  COALESCE(note,'') LIKE 'IDA%' OR file LIKE '%+0x%') AND status = 'analyzed' "
            "  THEN 1 ELSE 0 END) AS bin_analyzed, "
            "SUM(CASE WHEN COALESCE(module,'code') != 'libc' AND NOT ("
            "  COALESCE(note,'') LIKE 'IDA%' OR file LIKE '%+0x%') THEN 1 ELSE 0 END) AS src_total, "
            "SUM(CASE WHEN COALESCE(module,'code') != 'libc' AND NOT ("
            "  COALESCE(note,'') LIKE 'IDA%' OR file LIKE '%+0x%') AND status = 'analyzed' "
            "  THEN 1 ELSE 0 END) AS src_analyzed "
            "FROM functions WHERE engagement_id = ?", (eid,)) or {}
        total = int(row.get("total") or 0)
        analyzed = int(row.get("analyzed") or 0)

        def _part(a, t):
            a, t = int(a or 0), int(t or 0)
            return {"analyzed": a, "total": t,
                    "ratio": round(a / t, 4) if t else None}

        return {
            "analyzed": analyzed, "total": total,
            "ratio": round(analyzed / total, 4) if total else None,
            "source": _part(row.get("src_analyzed"), row.get("src_total")),
            "binary": _part(row.get("bin_analyzed"), row.get("bin_total")),
            "libc": _part(row.get("libc_analyzed"), row.get("libc_total")),
            "note": "函数被某条候选链的传播步骤引用过即算覆盖（链覆盖），不是逐函数通读",
        }

    def _coverage_supervisor(self, chains: list[dict], code_analyzed: int,
                             code_total: int) -> dict:
        taint_total = len(chains)
        taint_complete = 0
        for chain in chains:
            steps = chain.get("steps") or []
            if heuristics.chain_located(chain):
                taint_complete += 1
        uncovered_rows = self.db.query(
            "SELECT DISTINCT name FROM functions WHERE module = 'code' "
            "AND status != 'analyzed' LIMIT 15")
        uncovered = [row["name"] for row in uncovered_rows]
        ratio = (code_analyzed / code_total) if code_total else None
        taint_ratio = (taint_complete / taint_total) if taint_total else None
        ok = (ratio is None or ratio >= 0.6) and (taint_ratio is None or taint_ratio >= 0.5)
        return {
            "codeAnalyzed": code_analyzed, "codeTotal": code_total,
            "codeRatio": round(ratio, 4) if ratio is not None else None,
            "taintComplete": taint_complete, "taintTotal": taint_total,
            "taintRatio": round(taint_ratio, 4) if taint_ratio is not None else None,
            "verdict": "ok" if ok else "attention",
            "note": ("覆盖率口径达标" if ok else
                     "链覆盖需 ≥60%、传播链完整需 ≥50%；未覆盖函数见列表"),
            "uncovered": uncovered,
        }

    def per_file_coverage(self, eid: str, limit: int = 40) -> list[dict]:
        rows = self.db.query(
            "SELECT file, COUNT(*) AS total, "
            "SUM(CASE WHEN status = 'analyzed' THEN 1 ELSE 0 END) AS analyzed "
            "FROM functions WHERE engagement_id = ? AND module = 'code' "
            "GROUP BY file ORDER BY total DESC LIMIT ?", (eid, int(limit)))
        out = []
        for row in rows:
            total = int(row.get("total") or 0)
            analyzed = int(row.get("analyzed") or 0)
            out.append({"file": row.get("file", ""), "total": total, "analyzed": analyzed,
                        "ratio": round(analyzed / total, 4) if total else None})
        return out

    def _intents(self, eid: str, eng: dict, gates: list[dict]) -> list[dict]:
        intents: list[dict] = []
        cfg = self._config(eid)
        status = str(eng.get("status") or "")
        phase = str(eng.get("phase") or "")
        if cfg.get("awaitingManual"):
            intents.append({"label": "推进到下一阶段", "action": "phase.advance"})
        if status == "paused" and not cfg.get("awaitingManual"):
            intents.append({"label": "继续", "action": "resume"})
        if status in ("idle", "error") and phase in ("intake", "recon"):
            intents.append({"label": "开始侦察", "action": "start"})
        if phase == "analysis" and not self._task_done(eid, "mark.plan"):
            intents.append({"label": "执行任务分解", "action": "mark.plan"})
        if status == "paused" and phase == "done":
            intents.append({"label": "重新生成报告", "action": "report.build"})
        return intents[:6]

    def _panorama_summary(self, eid: str) -> dict:
        try:
            idx = self._artifact_index(eid)
            return {
                "root": idx.get("root", ""), "exists": idx.get("exists", False),
                "firmware": len(idx.get("firmware") or []),
                "rootfs": len(idx.get("rootfs") or []),
                "ledgers": len(idx.get("ledgers") or []),
                "notes": (idx.get("notes") or [])[:6],
            }
        except Exception:  # noqa: BLE001
            return {}

    def _workflow_audit(self, eid: str) -> dict:
        try:
            return guards.audit_workflow(self, eid)
        except Exception as error:  # noqa: BLE001
            return {"ok": True, "violations": [], "error": str(error)}

    def view(self, eid: str, _force: bool = False, compact: bool = False) -> dict:
        """【把数据库里的这一单组装成前端要的完整 JSON】

        前端（web/app.js）每次刷新/轮询就靠这个接口画页面，所以字段很多：
          engagement（进度、阶段、指标、blockedReason、reportPath…）、
          gates（G0~G5 每道关状态）、agents（Agent 列表）、tasks（工单）、
          chains（漏洞候选链+步骤+评分）、goals（九类目标的覆盖情况）、
          functions、findings、audits、messages、report（available/generatedAt/path）、
          coverageSupervisor（代码/污点覆盖验收）、intents（下一步可点的动作）、
          oversight / panorama / workflowAudit、logs 等。
        compact=True 时少拼一些重字段（给后台预热缓存用）。
        """
        eng = self._eng(eid)
        if not eng:
            raise KeyError("engagement not found")
        target_row = self._target_row(eid) or {}
        config = parse_json(eng.get("config"), {})
        task_rows = self.db.query(
            "SELECT * FROM tasks WHERE engagement_id = ? "
            "ORDER BY COALESCE(ended_at, created_at) DESC LIMIT 400", (eid,))
        total_tasks = int((self.db.one(
            "SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
        chain_rows = self.db.query(
            "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))
        finding_rows = self.db.query(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 400",
            (eid,))
        findings_total = int((self.db.one(
            "SELECT COUNT(*) AS n FROM findings WHERE engagement_id = ?", (eid,)) or {}).get("n") or 0)
        audit_rows = self.db.query(
            "SELECT * FROM audits WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 20", (eid,))
        func_counts = self.db.one(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN module = 'code' THEN 1 ELSE 0 END) AS code_total, "
            "SUM(CASE WHEN module = 'libc' THEN 1 ELSE 0 END) AS libc_total, "
            "SUM(CASE WHEN module = 'code' AND status = 'analyzed' THEN 1 ELSE 0 END) AS code_analyzed, "
            "SUM(CASE WHEN module = 'libc' AND status = 'analyzed' THEN 1 ELSE 0 END) AS libc_analyzed, "
            "SUM(CASE WHEN status = 'skipped' THEN 1 ELSE 0 END) AS skipped "
            "FROM functions WHERE engagement_id = ?", (eid,)) or {}
        function_rows = self.db.query(
            "SELECT * FROM functions WHERE engagement_id = ? AND status = 'analyzed' "
            "ORDER BY file, name LIMIT 200", (eid,))
        if not function_rows:
            function_rows = self.db.query(
                "SELECT * FROM functions WHERE engagement_id = ? ORDER BY file, name LIMIT 200",
                (eid,))
        agent_rows = self.db.query(
            "SELECT * FROM agents WHERE engagement_id = ? ORDER BY created_at", (eid,))
        message_rows = self.db.query(
            "SELECT * FROM messages WHERE engagement_id = ? ORDER BY at, id", (eid,))
        log_rows = self.db.query(
            "SELECT payload, created_at FROM events WHERE engagement_id = ? AND type = 'log' "
            "ORDER BY id DESC LIMIT 120", (eid,))

        chains = [self._chain_view(row, compact=compact) for row in chain_rows]
        traces = self._llm_traces(eid)
        if traces:
            for chain in chains:
                item = traces.get(chain.get("id"))
                if isinstance(item, dict):
                    trace = {k: item.get(k) for k in (
                        "verdict", "entryKind", "confidence", "summary", "inputSource",
                        "lengthCheck", "buffer", "reasoning", "evidence",
                        "evidenceVerified", "state", "at", "error", "misses",
                        "downgraded", "rawVerdict", "done", "chain", "gaps", "stopReason")}
                    loop = item.get("loop")
                    if isinstance(loop, dict):
                        trace["loop"] = {k: loop.get(k) for k in (
                            "active", "round", "maxRounds", "probesUsed", "maxProbes",
                            "lastRound", "stopReason", "elapsedMs", "noNewRounds")}
                        trace["loop"]["probes"] = loop.get("probes") or []
                    chain["trace"] = trace
        functions = [self._function_view(row) for row in function_rows]
        findings = [{
            "id": row["id"], "kind": row.get("kind", ""), "title": row.get("title", ""),
            "detail": row.get("detail", ""), "severity": row.get("severity", "info"),
            "provenance": row.get("provenance", "heuristic"),
            "refs": parse_json(row.get("refs"), []), "createdAt": row.get("created_at", ""),
        } for row in finding_rows]
        audits = [{
            "id": row["id"], "scope": row.get("scope", ""), "subject": row.get("subject", ""),
            "auditor": row.get("auditor", ""), "verdict": row.get("verdict", ""),
            "score": row.get("score", 0), "rubric": parse_json(row.get("rubric"), {}),
            "samples": parse_json(row.get("samples"), []), "notes": row.get("notes", ""),
            "createdAt": row.get("created_at", ""),
        } for row in audit_rows]
        tasks = [self._task_view(row) for row in task_rows]
        agents = []
        for row in agent_rows:
            av = self._agent_view(row)
            if eng.get("status") == "done" and av["status"] == "idle":
                av["status"] = "done"
            agents.append(av)
        messages = [{
            "id": row["id"], "role": row.get("role", "assistant"),
            "agentName": row.get("agent_name", ""), "text": row.get("text", ""),
            "meta": parse_json(row.get("meta"), {}), "at": row.get("at", ""),
        } for row in message_rows]
        logs = []
        for row in reversed(log_rows):
            payload = parse_json(row.get("payload"), {})
            logs.append({"level": payload.get("level", "info"),
                         "source": payload.get("source", "engine"),
                         "text": payload.get("text", ""), "at": row.get("created_at", "")})

        gates = self.gates_for_view(eid)
        totals = [int(((c.get("score") or {}).get("total")) or 0)
                  for c in chains if isinstance(c.get("score"), dict)]
        average = round(sum(totals) / len(totals), 1) if totals else 0
        verified_totals = [int(((c.get("score") or {}).get("total")) or 0) for c in chains
                           if c.get("status") in ("verified", "verified-static")
                           and isinstance(c.get("score"), dict)]
        verified_average = (round(sum(verified_totals) / len(verified_totals), 1)
                            if verified_totals else None)
        distribution: dict[str, int] = {}
        for c in chains:
            score = c.get("score") if isinstance(c.get("score"), dict) else None
            grade = str((score or {}).get("grade") or "").strip()
            if not grade and score and score.get("total") is not None:
                total_val = int(score.get("total") or 0)
                grade = ("A" if total_val >= 85 else "B" if total_val >= 70
                         else "C" if total_val >= 55 else "D" if total_val >= 40 else "E")
            if not grade:
                grade = "unscored"
            distribution[grade] = distribution.get(grade, 0) + 1
        scores = {"average": average, "verifiedAverage": verified_average,
                  "count": len(totals), "distribution": distribution}

        code_total = int(func_counts.get("code_total") or 0)
        libc_total = int(func_counts.get("libc_total") or 0)
        code_analyzed = int(func_counts.get("code_analyzed") or 0)
        libc_analyzed = int(func_counts.get("libc_analyzed") or 0)
        skipped = int(func_counts.get("skipped") or 0)
        coverage_detail = {
            "code": {"analyzed": code_analyzed, "total": code_total, "skipped": skipped,
                     "ratio": round(code_analyzed / code_total, 4) if code_total else None,
                     "coveredRatio": round((code_analyzed + skipped) / code_total, 4)
                     if code_total else None},
            "libc": {"analyzed": libc_analyzed, "total": libc_total,
                     "ratio": round(libc_analyzed / libc_total, 4) if libc_total else None},
        }
        coverage_supervisor = self._coverage_supervisor(
            [c for c in chains if c.get("status") != "duplicate"], code_analyzed, code_total)
        chain_cover = self._chain_coverage(eid)
        done_count = sum(1 for t in task_rows if t.get("status") == "done")
        from . import usage as usage_mod
        tok = usage_mod.engagement_totals(eid)
        metrics = {
            "tasksTotal": total_tasks, "tasksDone": done_count,
            "tasksOpen": sum(1 for t in task_rows if t.get("status") in ("queued", "running", "blocked")),
            "tasksFailed": sum(1 for t in task_rows if t.get("status") == "failed"),
            "chains": sum(1 for c in chains if c.get("status") != "duplicate"),
            "chainsVerified": sum(1 for c in chains if c.get("status") == "verified"),
            "chainsRejected": sum(1 for c in chains
                                  if c.get("status") in ("rejected", "patched", "infeasible")),
            "cves": int(config.get("cveCount", 0) or 0),
            "kev": int(config.get("kevCount", 0) or 0),
            "functionsAnalyzed": code_analyzed + libc_analyzed,
            "chainCoverage": chain_cover,
            "coverage": (round((code_analyzed + libc_analyzed) / max(1, code_total + libc_total), 4)
                         if (code_total + libc_total) else None),
            "coverageDetail": coverage_detail,
            "coverageSupervisor": coverage_supervisor,
            "agentsActive": sum(1 for a in agents if a.get("status") == "working"),
            "agentsTotal": len(agents),
            "turns": int(tok.get("calls") or 0), "steps": 0,
            "tokens": int(tok.get("tokens") or 0),
            "tokensIn": int(tok.get("tokensIn") or 0),
            "tokensOut": int(tok.get("tokensOut") or 0),
            "costCny": 0.0, "costCnyLastHour": 0.0, "tokensLastMin": 0,
            "tokensLastHour": 0, "tokensPerSec": 0.0, "elapsedMs": 0,
        }
        passed = sum(1 for g in gates if g["status"] in ("pass", "forced"))
        phase_index = PHASES.index(eng["phase"]) if eng.get("phase") in PHASES else 0
        progress = min(1.0, passed / max(1, len(GATES)))
        if eng.get("phase") == "done":
            progress = 1.0
        report_path = str(config.get("reportPath") or "")
        report = {
            "available": bool(report_path and os.path.isfile(report_path)),
            "generatedAt": config.get("reportAt", ""),
            "path": report_path,
            "htmlPath": config.get("reportHtml", ""),
            "at": config.get("reportAt", ""),
        }
        engagement = {
            "id": eid, "targetId": eng.get("target_id", ""), "status": eng.get("status", ""),
            "phase": eng.get("phase", ""),
            "phaseLabel": PHASE_LABEL.get(eng.get("phase", ""), eng.get("phase", "")),
            "mode": eng.get("mode", "auto"), "round": eng.get("round", 1),
            "createdAt": eng.get("created_at", ""), "updatedAt": eng.get("updated_at", ""),
            "progress": progress, "metrics": metrics, "phaseIndex": phase_index,
            "phaseTotal": len(PHASES), "blockedReason": config.get("blockedReason", ""),
            "blockedKind": str(config.get("blockedKind") or ""),
            "llmPausedAt": str(config.get("llmPausedAt") or ""),
            "reportPath": report_path, "reportHtml": config.get("reportHtml", ""),
            "forcedGates": list(config.get("forcedGates") or []),
            "forceReason": str(config.get("forceReason") or ""),
            "awaitingManual": config.get("awaitingManual") or None,
        }
        oversight_reports = [
            {"at": e["at"], **(e["payload"] or {})}
            for e in self.db.events_tail(eid, 40, "inspector.report")
        ][-20:]
        return {
            "engagement": engagement, "target": self._target_view(target_row),
            "gates": gates, "coverageSupervisor": coverage_supervisor,
            "chainCoverage": chain_cover,
            "intents": self._intents(eid, eng, gates), "agents": agents,
            "agentsTotal": len(agents), "tasks": tasks, "tasksTotal": total_tasks,
            "chains": chains, "goals": self._goal_coverage(chains),
            "functions": sorted(functions, key=lambda f: (
                f.get("status") != "analyzed", f.get("file") or "", f.get("name") or ""))[:200],
            "functionsTotal": int(func_counts.get("total") or 0),
            "findings": findings[:80], "findingsTotal": findings_total,
            "entries": [f for f in findings if f.get("kind") == "entry_point"][:20],
            "audits": audits, "messages": messages[-60:], "scores": scores,
            "report": report, "logs": logs[-60:], "oversight": oversight_reports,
            "coverage": self.per_file_coverage(eid),
            "panorama": self._panorama_summary(eid),
            "workflowAudit": self._workflow_audit(eid),
        }

    # ================================================================== 只读代码/文件端点
    def _root(self, eid: str) -> str:
        return self._product_root(eid)

    def _safe_path(self, root: str, rel: str) -> str | None:
        if not root:
            return None
        candidate = os.path.abspath(os.path.join(root, rel))
        root_abs = os.path.abspath(root)
        if candidate != root_abs and not candidate.startswith(root_abs + os.sep):
            return None
        return candidate

    def file_inventory(self, eid: str, kind: str = "", query: str = "", refresh: bool = False,
                       limit: int = 400) -> dict:
        root = self._root(eid)
        files = []
        total = 0
        if root:
            skip = {".git", "node_modules", "__pycache__", ".venv", ".idea"}
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in skip]
                for name in filenames:
                    path = os.path.join(dirpath, name)
                    rel = os.path.relpath(path, root).replace("\\", "/")
                    file_kind = scan.classify_file(path)
                    if kind and file_kind != kind:
                        continue
                    if query and query.lower() not in rel.lower():
                        continue
                    total += 1
                    if len(files) < limit:
                        try:
                            size = os.path.getsize(path)
                        except OSError:
                            size = 0
                        files.append({"path": rel, "kind": file_kind, "size": size})
        return {"ok": True, "total": total, "shown": len(files), "files": files}

    def file_functions(self, eid: str, file: str = "", query: str = "", limit: int = 300) -> dict:
        rows = self.db.query(
            "SELECT * FROM functions WHERE engagement_id = ? ORDER BY file, name", (eid,))
        items = []
        for row in rows:
            if file:
                basename = os.path.basename(file)
                if not (row.get("file") == file or os.path.basename(row.get("file", "")) == basename
                        or file in (row.get("file") or "")):
                    continue
            if query and query.lower() not in (row.get("name", "") + " " +
                                               row.get("note", "")).lower():
                continue
            items.append(row)
        total = len(items)
        return {"total": total, "shown": min(total, limit),
                "functions": [self._function_view(row) for row in items[:limit]]}

    def code_search(self, eid: str, query: str) -> list[dict]:
        root = self._root(eid)
        q = str(query or "").strip()
        if not root or not q:
            return []
        results = []
        try:
            pattern = re.compile(re.escape(q), re.I)
        except re.error:
            return []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv")]
            for name in filenames:
                path = os.path.join(dirpath, name)
                try:
                    if os.path.getsize(path) > 2 * 1024 * 1024:
                        continue
                    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                        for index, line in enumerate(handle, 1):
                            if pattern.search(line):
                                results.append({
                                    "file": os.path.relpath(path, root).replace("\\", "/"),
                                    "line": index, "text": line.strip()[:200]})
                                if len(results) >= 120:
                                    return results
                except OSError:
                    continue
        return results

    def code_function(self, eid: str, file: str, name: str) -> dict:
        root = self._root(eid)
        path = self._safe_path(root, file) if root and file else None
        snippet = ""
        start_line, end_line = 1, 0
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                    lines = handle.read(400000).splitlines()
                # 按函数名做轻量定位：C 函数 "type name(...) {" / shell "name() {" / Python "def name"
                idx = None
                if name:
                    if str(path).lower().endswith(".py"):
                        pat = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(name)}\s*\(")
                    elif str(path).lower().endswith((".sh", ".bash")):
                        pat = re.compile(rf"^\s*(?:function\s+)?{re.escape(name)}\s*\(\s*\)")
                    else:
                        pat = re.compile(rf"\b{re.escape(name)}\s*\([^;]*\)\s*\{{")
                    for i, line in enumerate(lines):
                        if pat.search(line):
                            idx = i
                            break
                if idx is not None:
                    depth = 0
                    started = False
                    end_idx = min(len(lines), idx + 220)
                    for j in range(idx, min(len(lines), idx + 500)):
                        text = lines[j]
                        if "{" in text:
                            depth += text.count("{")
                            started = True
                        if "}" in text:
                            depth -= text.count("}")
                        if started and depth <= 0:
                            end_idx = j + 1
                            break
                    start_line, end_line = idx + 1, end_idx
                    snippet = "\n".join(lines[idx:end_idx])
                else:
                    # 未定位到函数定义：返回文件前 200 行并明确告知
                    snippet = "\n".join(lines[:200])
                    end_line = min(len(lines), 200)
            except OSError:
                snippet = ""
        return {"ok": bool(snippet), "file": file, "name": name, "source": snippet,
                "code": snippet, "lines": snippet.splitlines(), "startLine": start_line,
                "endLine": end_line}

    def read_project_file(self, eid: str, path: str) -> dict:
        root = self._root(eid)
        target_path = self._safe_path(root, path) if root else None
        if not target_path or not os.path.isfile(target_path):
            return {"ok": False, "error": f"文件不存在或越界：{path}", "content": ""}
        try:
            with open(target_path, "r", encoding="utf-8", errors="ignore") as handle:
                text = handle.read(400000)
        except OSError as error:
            return {"ok": False, "error": str(error), "content": ""}
        return {"ok": True, "path": path, "content": text, "size": len(text)}

    def materialize_code(self, eid: str, only_missing: bool = True) -> dict:
        """为 functions 表中尚无代码快照的函数物化代码片段（限制批量，避免大制品卡死）。"""
        root = self._root(eid)
        if not root:
            return {"ok": True, "materialized": 0, "count": 0}
        rows = self.db.query(
            "SELECT * FROM functions WHERE engagement_id = ? AND module = 'code' "
            "ORDER BY updated_at DESC LIMIT 50", (eid,))
        materialized = 0
        now = now_iso()
        for row in rows:
            file, name = str(row.get("file") or ""), str(row.get("name") or "")
            if not file or not name or "+" in file:
                continue
            if only_missing and self.db.one(
                    "SELECT id FROM code_snapshots WHERE engagement_id = ? AND file = ? AND name = ?",
                    (eid, file, name)):
                continue
            path = self._safe_path(root, file)
            if not path or not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                    lines = handle.read(200000).splitlines()
            except OSError:
                continue
            snippet = next((line for line in lines if name in line), "")
            if not snippet:
                continue
            payload = {"file": file, "name": name, "preview": snippet[:500]}
            try:
                self.db.insert_or_ignore("code_snapshots", {
                    "id": new_id("snap"), "engagement_id": eid, "file": file, "name": name,
                    "payload": payload, "bytes": len(snippet),
                    "computed_at": now}, json_fields=("payload",))
                materialized += 1
            except Exception:  # noqa: BLE001
                continue
        return {"ok": True, "materialized": materialized, "count": materialized}

    def call_tree(self, eid: str, file: str = "", name: str = "", depth: int = 3) -> dict:
        """基于 xrefs 调用图台账返回调用树（没有台账则返回空结果）。"""
        root = self._root(eid)
        if not root:
            return {"ok": True, "file": file, "name": name, "depth": depth, "nodes": [], "edges": []}
        if file:
            file = artifacts_mod.resolve_product_path(
                root, file, self._rootfs_trees(eid)) or file
        idx = self._artifact_index(eid)
        xrefs = [item for item in idx.get("ledgers", []) if item.get("kind") == "xrefs"]
        if not xrefs:
            return {"ok": True, "file": file, "name": name, "depth": depth, "nodes": [], "edges": []}
        try:
            graph = artifacts_mod.build_call_graph(
                os.path.join(root, str(xrefs[0].get("path", "")).replace("/", os.sep)))
        except Exception:  # noqa: BLE001
            graph = {}
        nodes = []
        edges = []
        seen = {}
        max_depth = max(1, min(int(depth or 3), 6))

        def node_id(fpath: str, fn: str, level: int) -> str:
            nid = f"{fpath}::{fn}"
            if nid not in seen:
                seen[nid] = {"id": nid, "name": fn, "file": fpath, "depth": level}
                nodes.append(seen[nid])
            else:
                seen[nid]["depth"] = min(seen[nid]["depth"], level)
            return nid

        def walk(fpath: str, fn: str, level: int, trail: set):
            callers_map = graph.get(fpath, {})
            cur = node_id(fpath, fn, level)
            if level >= max_depth or len(nodes) >= 300:
                return
            for callee in sorted(callers_map.get(fn, set())):
                cid = node_id(fpath, callee, level + 1)
                edge = {"from": cur, "to": cid}
                if edge not in edges:
                    edges.append(edge)
                if callee in callers_map and callee not in trail:
                    walk(fpath, callee, level + 1, trail | {callee})

        if file:
            callers = graph.get(file, {})
            if name:
                walk(file, name, 0, {name})
            else:
                for caller in list(callers)[:20]:
                    walk(file, caller, 0, {caller})
        else:
            for fpath, callers in list(graph.items())[:20]:
                for caller in list(callers)[:20]:
                    walk(fpath, caller, 0, {caller})
                    if len(nodes) >= 300:
                        break
                if len(nodes) >= 300:
                    break
        return {"ok": True, "file": file, "name": name, "depth": depth,
                "nodes": nodes[:300], "edges": edges[:600]}

    def call_tree_mark(self, eid: str, items: list) -> dict:
        marked = 0
        for item in items or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if not name:
                continue
            note = str(item.get("note") or item.get("comment") or "已标记关注")[:300]
            cur = self.db.execute(
                "UPDATE functions SET note = ?, updated_at = ? WHERE engagement_id = ? AND name = ?",
                (note, now_iso(), eid, name))
            marked += cur.rowcount or 0
        return {"ok": True, "marked": marked}

    def code_annotate(self, eid: str, file: str, name: str, alias: str, comment: str) -> dict:
        file = str(file or "")[:400]
        name = str(name or "")[:200]
        if not file or not name:
            return {"ok": False, "error": "缺少 file 或 name"}
        row = self.db.one(
            "SELECT id FROM code_annotations WHERE engagement_id = ? AND file = ? AND name = ?",
            (eid, file, name))
        values = {"alias": str(alias or "")[:200], "comment": str(comment or "")[:2000],
                  "updated_at": now_iso()}
        if row:
            self.db.update("code_annotations", row["id"], values)
        else:
            self.db.insert_or_ignore("code_annotations", {
                "id": new_id("ann"), "engagement_id": eid, "file": file, "name": name, **values})
        return {"ok": True}

    def _write_kb(self, eid: str) -> str:
        view = self.view(eid)
        eng = view["engagement"]
        target = view["target"]
        lines = [f"# {target.get('brand', '')} {target.get('model', '')} 知识库", "",
                 f"- 任务：`{eng['id']}` · 阶段：{eng['phaseLabel']} · 状态：{eng['status']}",
                 f"- 链路：{len(view['chains'])} 条 · 函数：{view.get('functionsTotal', 0)} 个", "",
                 "## 链路", ""]
        for chain in view["chains"]:
            score = (chain.get("score") or {}).get("total", "—")
            lines.append(f"- **{chain['title']}**（{chain['status']} / {score}）"
                         f" {chain.get('entryPoint', '')}")
        lines.append("")
        lines.append("## 关卡")
        lines.append("")
        for gate in view["gates"]:
            lines.append(f"- {gate['id']} {gate['name']}：{gate['status']}")
        path = os.path.join(self.runs_dir, eid, "kb.md")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        return path
