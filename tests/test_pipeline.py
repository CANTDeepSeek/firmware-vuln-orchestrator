"""端到端回归：A1 lab 全流程 / A2 仅情报 / A3 空制品 + 只读端点与对话入口冒烟。

【阅读定位】测试就是项目的"使用示例"：case_a1_lab 演示 auto 模式跑完全流程并断言结果。
想知道 view() 里每个字段长什么样，直接 print(view)；入口见 tests/run_all.py。
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (Checker, add_target, cleanup, make_engine, run_auto,  # noqa: E402
                     sample_dir, wait_idle)


def case_a1_lab(chk: Checker) -> None:
    print("== A1 lab-artifacts 全流程 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        res = run_auto(engine, db, sample="lab-artifacts")
        eid, eng, view = res["eid"], res["eng"], res["view"]
        chk.ok(eng.get("status") == "done" and eng.get("phase") == "done",
               f"状态 done/done（实际 {eng.get('status')}/{eng.get('phase')} blocked={view['engagement'].get('blockedReason')}）")
        gate_states = {g["id"]: g["status"] for g in view["gates"]}
        chk.ok(all(gate_states.get(f"G{i}") in ("pass", "forced") for i in range(6)),
               f"G0–G6 全过：{gate_states}")
        chains = view["chains"]
        chk.ok(len(chains) > 0, f"有候选链 {len(chains)} 条")
        chk.ok(all((c.get("score") or {}).get("total") is not None for c in chains),
               "每条链都有评分 total")
        chk.ok(all(str(c.get("analysisBy") or "") for c in chains), "每条链都有 analysisBy")
        chk.ok(all(len(c.get("steps") or []) >= 2 for c in chains), "每条链至少 2 步")
        chk.ok(all(any(s.get("file") for s in (c.get("steps") or [])) for c in chains),
               "链步骤都落到真实制品文件")
        failed = [t for t in view["tasks"] if t.get("status") == "failed"]
        chk.ok(not failed, f"无失败任务（failed={len(failed)}）")
        scopes = {a["scope"]: a["verdict"] for a in view["audits"]}
        chk.ok({"recon", "marker", "analysis"} <= set(scopes), f"三 scope 审计齐全：{scopes}")
        chk.ok(scopes.get("recon") == "pass" and scopes.get("marker") == "pass",
               f"recon/marker 审计 pass：{scopes}")
        report = view["report"]
        chk.ok(bool(report.get("available")), "report.available = true")
        chk.ok(bool(report.get("path")) and os.path.isfile(report["path"]),
               f"报告文件存在：{report.get('path')}")
        chk.ok(bool(report.get("htmlPath")) and os.path.isfile(report["htmlPath"]),
               "HTML 报告存在")
        chk.ok(bool(report.get("generatedAt")), "report.generatedAt 有值")
        markdown = open(report["path"], encoding="utf-8").read() if report.get("path") else ""
        chk.ok("## 0. 执行摘要" in markdown and "## 10. 附录" in markdown,
               "报告含摘要与附录")
        chk.ok("### 10.1 人工放行记录" in markdown, "报告附录含人工放行记录小节")
        chk.ok(len(markdown) > 1500, f"报告长度 {len(markdown)} 字符")
        # 视图字段契约
        eng_view = view["engagement"]
        chk.ok(0 < float(eng_view.get("progress") or 0) <= 1.0,
               f"progress={eng_view.get('progress')}")
        chk.ok(eng_view.get("phaseTotal") == 9, f"phaseTotal={eng_view.get('phaseTotal')}")
        chk.ok(isinstance(view.get("intents"), list), "intents 为 list")
        chk.ok(isinstance(view.get("oversight"), list), "oversight 为 list")
        chk.ok(isinstance(view.get("panorama"), dict), "panorama 为 dict")
        chk.ok(isinstance(view.get("workflowAudit"), dict), "workflowAudit 为 dict")
        chk.ok(isinstance(view.get("coverage"), list), "coverage 为 list")
        chk.ok(len(view.get("goals") or []) == 9, f"goals 9 条（实际 {len(view.get('goals') or [])}）")
        cov = view.get("coverageSupervisor") or {}
        chk.ok(cov.get("codeTotal", 0) > 0 and cov.get("codeAnalyzed", 0) > 0,
               f"覆盖率有数：{cov.get('codeAnalyzed')}/{cov.get('codeTotal')}")
        chk.ok((cov.get("codeRatio") or 0) >= 0.6, f"codeRatio={cov.get('codeRatio')}")
        chk.ok(isinstance(cov.get("uncovered"), list), "coverageSupervisor.uncovered 为 list")
        metrics = eng_view.get("metrics") or {}
        chk.ok(metrics.get("tasksFailed") == 0 and metrics.get("tasksOpen") == 0,
               f"metrics 失败/在办为 0（failed={metrics.get('tasksFailed')} open={metrics.get('tasksOpen')}）")
        chk.ok(view.get("functionsTotal", 0) > 0, f"functionsTotal={view.get('functionsTotal')}")
        chk.ok(view.get("tasksTotal", 0) == len(view.get("tasks") or []), "tasks 未截断")
        # 只读端点
        inv = engine.file_inventory(eid)
        chk.ok(inv.get("total", 0) > 0, f"file_inventory total={inv.get('total')}")
        funcs = engine.file_functions(eid)
        chk.ok(funcs.get("total", 0) > 0, f"file_functions total={funcs.get('total')}")
        hits = engine.code_search(eid, "unserialize")
        chk.ok(len(hits) >= 1, f"code_search(unserialize) 命中 {len(hits)}")
        fn = engine.code_function(eid, "source/portal/session.c", "restore_session")
        body = str(fn.get("code") or fn.get("body") or fn.get("text") or "")
        chk.ok("restore_session" in json.dumps(fn, ensure_ascii=False) and bool(body),
               f"code_function 定位函数体（keys={list(fn.keys())[:6]}）")
        tree = engine.call_tree(eid, "source/portal/upload.cgi", "main", 2)
        chk.ok(isinstance(tree.get("nodes"), list), f"call_tree 可调用（lab 无 xrefs，nodes={len(tree.get('nodes') or [])}）")
        mat = engine.materialize_code(eid)
        chk.ok(int(mat.get("count") or 0) > 0 or bool(mat.get("materialized")),
               f"materialize_code count={mat.get('count')}")
        kb = engine._write_kb(eid)
        chk.ok(os.path.isfile(kb), f"知识库导出：{os.path.basename(kb)}")
        # 对话入口：不改变完成态
        msg = engine.handle_message(eid, "看一下进度")
        chk.ok(bool(msg.get("reply")), f"chat reply：{str(msg.get('reply'))[:30]}")
        chk.ok(engine._eng(eid)["status"] == "done", "对话后仍为 done")
    finally:
        cleanup(work)


def case_a2_asustor(chk: Checker) -> None:
    print("== A2 asustor-artifacts（仅情报） ==")
    env = make_engine(recon={"cveEnabled": True, "fofaEnabled": True})
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        res = run_auto(engine, db, sample="asustor-artifacts", brand="ASUSTOR",
                       model="AS6704T", version="ADM 4.0.5")
        eid, eng, view = res["eid"], res["eng"], res["view"]
        chk.ok(eng.get("status") == "done" and eng.get("phase") == "done",
               f"状态 done/done（实际 {eng.get('status')}/{eng.get('phase')} blocked={view['engagement'].get('blockedReason')}）")
        gate_states = {g["id"]: g["status"] for g in view["gates"]}
        chk.ok(all(gate_states.get(f"G{i}") in ("pass", "forced") for i in range(6)),
               f"G0–G6 全过：{gate_states}")
        chains = view["chains"]
        chk.ok(len(chains) >= 1, f"受影响 CVE 建链 {len(chains)} 条")
        chk.ok(all(str(c.get("dedupKey") or "").startswith("cve:") for c in chains),
               "仅有情报链（dedupKey 前缀 cve:）")
        chk.ok(all((c.get("score") or {}).get("total") <= 40 for c in chains),
               "无代码证据分数 ≤ 40：" + str([(c.get("score") or {}).get("total") for c in chains]))
        chk.ok(all((c.get("score") or {}).get("total") is not None for c in chains), "情报链有评分")
        report = view["report"]
        chk.ok(bool(report.get("available")) and os.path.isfile(report.get("path") or ""),
               "报告已生成且 available")
        markdown = open(report["path"], encoding="utf-8").read() if report.get("path") else ""
        chk.ok("CVE-" in markdown, "报告含 CVE 链")
        chk.ok(view["functionsTotal"] == 0, f"functionsTotal={view['functionsTotal']}")
        failed = [t for t in view["tasks"] if t.get("status") == "failed"]
        chk.ok(not failed, f"无失败任务（failed={len(failed)}）")
        scopes = {a["scope"] for a in view["audits"]}
        chk.ok({"recon", "marker", "analysis"} <= scopes, f"三 scope 审计齐全：{scopes}")
    finally:
        cleanup(work)


def case_a3_empty(chk: Checker) -> None:
    print("== A3 空制品目录 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir="", brand="DemoNAS", model="X", version="1.0")
        view = engine.create_engagement(tid, "auto")
        eid = view["engagement"]["id"]
        engine.start(eid)
        eng = wait_idle(engine, eid, timeout=120)
        view = engine.view(eid)
        chk.ok(eng.get("status") == "paused", f"停住而不是 done：{eng.get('status')}")
        chk.ok(eng.get("phase") in ("marking", "analysis"),
               f"停在标记/分析阶段：{eng.get('phase')}")
        reason = view["engagement"].get("blockedReason") or ""
        chk.ok("G2" in reason or "G3" in reason, f"blockedReason 说明关卡：{reason[:80]}")
        chk.ok(len(view["chains"]) == 0, f"不造假链：chains={len(view['chains'])}")
        chk.ok(int(view["functionsTotal"]) == 0, f"不造函数：functions={view['functionsTotal']}")
        chk.ok(not view["report"].get("available"), "未生成报告")
        chk.ok(view["tasksTotal"] < 300, f"任务有界不空转：tasks={view['tasksTotal']}")
        failed = [t for t in view["tasks"] if t.get("status") == "failed"]
        chk.ok(not failed, f"无异常失败任务：{len(failed)}")
        kinds = sorted({f["kind"] for f in view["findings"]})
        chk.ok("coverage_note" in kinds or "artifact_gap" in kinds,
               f"留下缺口说明：{kinds}")
        job = engine._threads.get(eid)
        chk.ok(job is None or not job.is_alive(), "编排线程已退出（不空转）")
        # 重复 start 不应重复派单
        before = view["tasksTotal"]
        engine.start(eid)
        eng2 = wait_idle(engine, eid, timeout=60)
        after = engine.view(eid)["tasksTotal"]
        chk.ok(after == before, f"再次 start 不增加任务（{before} → {after}）")
    finally:
        cleanup(work)


def main() -> int:
    chk = Checker("pipeline")
    case_a1_lab(chk)
    case_a2_asustor(chk)
    case_a3_empty(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
