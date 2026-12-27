"""工作流契约回归：A4 断点恢复 / A5 manual interrupt / A6 审计 fail 保留意见 /
A7 返工上限 / A8 gate.force / A10 幂等去重。

【阅读定位】想学"怎么测这些机制"（pause/recover、awaitingManual、强制放行）就看这个文件。
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (Checker, Database, Engine, Settings, add_target, cleanup,  # noqa: E402
                     make_engine, run_auto, sample_dir, wait_for, wait_idle)


def _alive(engine, eid: str) -> bool:
    job = engine._threads.get(eid)
    return bool(job is not None and job.is_alive())


def case_a4_resume(chk: Checker) -> None:
    print("== A4 断点恢复 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir=sample_dir("lab-artifacts"))
        eid = engine.create_engagement(tid, "auto")["engagement"]["id"]
        # 放慢工单执行，保证能在中途 pause 到 running 态
        orig_execute = engine.execute_task

        def slow_execute(eid_, task_id):
            time.sleep(0.05)
            return orig_execute(eid_, task_id)

        engine.execute_task = slow_execute
        engine.start(eid)
        got = wait_for(engine, eid, lambda e: len(e.db.query(
            "SELECT id FROM tasks WHERE engagement_id = ? AND status = 'done'",
            (eid,))) >= 4, timeout=30)
        chk.ok(got, "运行中已产生完成工单")
        chk.ok(engine._eng(eid)["status"] == "running",
               f"暂停前仍在跑：{engine._eng(eid)['status']}")
        engine.pause(eid)
        eng = wait_idle(engine, eid, timeout=30)
        chk.ok(eng["status"] == "paused", f"暂停后状态 paused（{eng['status']}）")
        done_before = {r["id"]: r["ended_at"] for r in db.query(
            "SELECT id, ended_at FROM tasks WHERE engagement_id = ? AND status = 'done'",
            (eid,))}
        tasks_before = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ?",
                              (eid,))["n"]
        chk.ok(len(done_before) >= 4, f"已完成工单 {len(done_before)} 个")

        # 模拟进程重启：全新 Engine 实例（共享同一库/运行目录），先 recover 再继续
        db2 = Database(os.path.join(work, "oracle.db"))
        settings2 = Settings(os.path.join(work, "settings.json"))
        engine2 = Engine(db2, settings2, os.path.join(work, "runs"))
        engine2.recover()
        chk.ok(engine2._eng(eid)["status"] == "paused", "recover 后 running→paused")
        engine2.start(eid)
        eng = wait_idle(engine2, eid, timeout=120)
        view = engine2.view(eid)
        chk.ok(eng["status"] == "done" and eng["phase"] == "done",
               f"继续后完成：{eng['status']}/{eng['phase']} blocked={view['engagement'].get('blockedReason')}")
        chk.ok(bool(view["report"].get("available")), "重启后仍生成报告（检查点可用）")
        rows = db2.query(
            "SELECT id, ended_at FROM tasks WHERE engagement_id = ? AND status = 'done'",
            (eid,))
        rerun = [r["id"] for r in rows if r["id"] in done_before and r["ended_at"] != done_before[r["id"]]]
        chk.ok(not rerun, f"已完成任务未重复执行（rerun={len(rerun)}）")
        dups = db2.query(
            "SELECT dedup_key, COUNT(*) AS n FROM tasks WHERE engagement_id = ? "
            "AND dedup_key IS NOT NULL GROUP BY dedup_key HAVING n > 1", (eid,))
        chk.ok(not dups, f"无重复 dedup_key 任务（dups={len(dups)}）")
        tasks_after = db2.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ?",
                              (eid,))["n"]
        chk.ok(tasks_after >= tasks_before, f"任务数 {tasks_before} → {tasks_after}")
    finally:
        cleanup(work)


def case_a5_manual(chk: Checker) -> None:
    print("== A5 manual 模式（interrupt 等待推进） ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir=sample_dir("lab-artifacts"))
        eid = engine.create_engagement(tid, "manual")["engagement"]["id"]
        engine.start(eid)
        expected = [("recon", "G1"), ("marking", "G2"), ("analysis", "G3"),
                    ("judging", "G4"), ("audit", "G5"), ("tracing", "G6")]
        for phase, gate in expected:
            ok = wait_for(engine, eid, lambda e: bool(e._config(eid).get("awaitingManual"))
                          and not _alive(e, eid), timeout=40)
            eng = engine._eng(eid)
            cfg = engine._config(eid)
            awaiting = cfg.get("awaitingManual") or {}
            view = engine.view(eid)
            gates = {g["id"]: g["status"] for g in view["gates"]}
            chk.ok(ok and eng["phase"] == phase and eng["status"] == "paused",
                   f"{gate} 在 {phase} 阶段暂停等待（phase={eng['phase']} status={eng['status']}）")
            chk.ok(awaiting.get("gate") == gate and awaiting.get("phase") == phase,
                   f"awaitingManual={awaiting}")
            chk.ok(gates.get(gate) == "pass", f"{gate} 已通过（{gates.get(gate)}）")
            chk.ok("手动模式" in (cfg.get("blockedReason") or ""),
                   f"blockedReason 标注手动等待：{str(cfg.get('blockedReason'))[:24]}")
            if gate in ("G2", "G4"):
                engine.command(eid, "phase.advance")
            else:
                engine.resume(eid)
        eng = wait_idle(engine, eid, timeout=120)
        view = engine.view(eid)
        chk.ok(eng["status"] == "done" and eng["phase"] == "done",
               f"最后推进后完成：{eng['status']}/{eng['phase']} blocked={view['engagement'].get('blockedReason')}")
        chk.ok(bool(view["report"].get("available")), "manual 模式最终生成报告")
        chk.ok(not (view["engagement"].get("awaitingManual") or {}), "完成后 awaitingManual 清空")
        chk.ok(view["tasksTotal"] > 0, f"manual 模式同样执行工单：{view['tasksTotal']}")
    finally:
        cleanup(work)


def case_a6_audit_fail(chk: Checker) -> None:
    print("== A6 审计 fail → 补审两轮 → 保留意见放行 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        res = run_auto(engine, db, sample="lab-artifacts")
        eid, eng, view = res["eid"], res["eng"], res["view"]
        chk.ok(eng["status"] == "done", f"审计 fail 不阻断交付：{eng['status']}")
        audits = {a["scope"]: a["verdict"] for a in view["audits"]}
        chk.ok(audits.get("analysis") == "fail", f"analysis 审计 fail 保留在册：{audits}")
        done_audits = [t for t in view["tasks"]
                       if t.get("kind") == "judge.audit.analysis" and t.get("status") == "done"]
        chk.ok(len(done_audits) == 2, f"补审共执行 2 轮：{len(done_audits)}")
        gates = {g["id"]: g["status"] for g in view["gates"]}
        chk.ok(gates.get("G5") == "pass", f"G5 按保留意见放行：{gates.get('G5')}")
        report = view["report"]
        markdown = open(report["path"], encoding="utf-8").read() if report.get("path") else ""
        chk.ok("### 10.2 审计保留意见" in markdown, "报告含审计保留意见小节")
        chk.ok("保留意见" in markdown and "analysis" in markdown, "保留意见写明 scope=analysis")
        chk.ok("经 2 轮补审仍为 fail" in markdown, "报告写明补审轮次")
    finally:
        cleanup(work)


def case_a7_rework_cap(chk: Checker) -> None:
    print("== A7 返工上限 ==")
    env = make_engine(limits={"maxRounds": 2})
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        # 1) 重建链（replan）上限 3 次：每建一个任务就把它标 done，逼下一次再补
        tid = add_target(db, artifacts_dir="", brand="DemoNAS", model="X", version="1.0")
        eid = engine.create_engagement(tid, "auto")["engagement"]["id"]
        engine._set_config(eid, {"replanAttempts": 0})
        db.insert("functions", {
            "id": "fn_x", "engagement_id": eid, "file": "a.c", "name": "f",
            "status": "pending", "depth": "shallow", "module": "code", "note": "",
            "updated_at": "2026-12-03T00:00:00+08:00"})
        created = 0
        for _ in range(5):
            added = engine.remediate_gate(eid, "G2")
            created += 1 if added else 0
            rows = db.query(
                "SELECT id FROM tasks WHERE engagement_id = ? AND kind = 'mark.plan' "
                "AND status = 'queued'", (eid,))
            if rows:
                db.update("tasks", rows[0]["id"], {"status": "done"})
            else:
                break
        attempts = int(engine._config(eid).get("replanAttempts") or 0)
        chk.ok(attempts == 3, f"replanAttempts 封顶 3（实际 {attempts}）")
        plans = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ? AND kind = 'mark.plan'",
                       (eid,))["n"]
        chk.ok(plans == 3, f"重建链工单最多 3 个（实际 {plans}）")
        chk.ok(engine.remediate_gate(eid, "G2") is False, "达上限后不再补派")

        # 2) gap.round 受 maxRounds 约束（当前 maxRounds=2）
        engine.command(eid, "gap.round")
        chk.ok(engine._eng(eid)["round"] == 2, f"gap.round 到第 2 轮：{engine._eng(eid)['round']}")
        n_gap = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ? AND kind = 'gap.round'",
                       (eid,))["n"]
        engine.command(eid, "gap.round")
        n_gap2 = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ? AND kind = 'gap.round'",
                        (eid,))["n"]
        chk.ok(engine._eng(eid)["round"] == 2 and n_gap2 == n_gap,
               f"达到 maxRounds 后不再加补漏轮（{n_gap} → {n_gap2}）")
    finally:
        cleanup(work)

    # 3) 分析审计触发的 analysis.fix：每条链最多 2 次（直接造一条不完整链）
    env2 = make_engine()
    work2, db2, engine2 = env2["work"], env2["db"], env2["engine"]
    try:
        tid2 = add_target(db2, tid="tgt_a7fix", artifacts_dir=sample_dir("lab-artifacts"))
        eid2 = engine2.create_engagement(tid2, "auto")["engagement"]["id"]
        chain_id = engine2._insert_chain(eid2, {
            "title": "不完整链（缺行号）", "dedupKey": "a7:incomplete",
            "steps": [{"seq": 1, "kind": "input", "fn": "restore_session",
                       "file": "source/portal/session.c", "line": 0},
                      {"seq": 2, "kind": "sink", "fn": "restore_session",
                       "file": "source/portal/session.c", "line": 0}],
            "evidence": [], "status": "candidate"})
        chk.ok(bool(chain_id), "造出不完整链用于审计补证")
        fake_row = {"id": "tsk_fake_audit", "kind": "judge.audit.analysis"}
        for _ in range(4):
            engine2._h_judge_audit(eid2, fake_row)
        fixes = db2.query(
            "SELECT dedup_key FROM tasks WHERE engagement_id = ? AND kind = 'analysis.fix'",
            (eid2,))
        chk.ok(len(fixes) == 2, f"补证工单封顶 2 次（实际 {len(fixes)}）")
        audit = db2.one("SELECT verdict FROM audits WHERE engagement_id = ? AND scope = 'analysis'",
                        (eid2,))
        chk.ok(bool(audit) and audit["verdict"] in ("fail", "needs-fix"),
               f"审计给出非 pass 结论：{audit['verdict'] if audit else None}")
    finally:
        cleanup(work2)


def case_a8_gate_force(chk: Checker) -> None:
    print("== A8 gate.force ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir=sample_dir("lab-artifacts"))
        eid = engine.create_engagement(tid, "auto")["engagement"]["id"]
        engine.command(eid, "gate.force", {"gate": "G2", "reason": "演示人工放行"})
        view = engine.view(eid)
        cfg_view = view["engagement"]
        chk.ok("G2" in (cfg_view.get("forcedGates") or []),
               f"forcedGates 记录 G2：{cfg_view.get('forcedGates')}")
        chk.ok(cfg_view.get("forceReason") == "演示人工放行",
               f"forceReason 记录：{cfg_view.get('forceReason')}")
        gates = {g["id"]: g["status"] for g in view["gates"]}
        chk.ok(gates.get("G2") == "forced", f"G2 视图状态 forced：{gates.get('G2')}")
        finding = db.one(
            "SELECT * FROM findings WHERE engagement_id = ? AND kind = 'audit' "
            "AND title = '人工放行 G2'", (eid,))
        chk.ok(bool(finding) and finding.get("provenance") == "user",
               "生成 provenance=user 的审计 finding")
        chk.ok(bool(finding) and "演示人工放行" in (finding.get("detail") or ""),
               "finding 含放行理由")
        engine.start(eid)
        eng = wait_idle(engine, eid, timeout=120)
        view = engine.view(eid)
        chk.ok(eng["status"] == "done", f"放行后流程走完：{eng['status']}")
        markdown = open(view["report"]["path"], encoding="utf-8").read() \
            if view["report"].get("path") else ""
        chk.ok("### 10.1 人工放行记录" in markdown, "报告附录含人工放行记录")
        chk.ok("演示人工放行" in markdown and "G2" in markdown, "报告写明放行关卡与理由")
        chk.ok("G2" in (view["engagement"].get("forcedGates") or []), "done 后放行记录不丢")
        try:
            engine.command(eid, "gate.force", {"gate": "G9", "reason": "x"})
            chk.ok(False, "未知关卡应抛错")
        except ValueError:
            chk.ok(True, "未知关卡被拒绝")
    finally:
        cleanup(work)


def case_a10_dedup(chk: Checker) -> None:
    print("== A10 重复派单幂等 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir=sample_dir("lab-artifacts"))
        eid = engine.create_engagement(tid, "auto")["engagement"]["id"]
        first = engine.ensure_phase_tasks(eid, "recon")
        second = engine.ensure_phase_tasks(eid, "recon")
        third = engine.ensure_phase_tasks(eid, "recon")
        chk.ok(first > 0, f"首次补齐任务 {first} 个")
        chk.ok(second == 0 and third == 0, f"重复补齐不新增：{second}/{third}")
        before = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ?", (eid,))["n"]
        got = engine._enqueue(eid, {"kind": "recon.survey", "dedupKey": "recon.survey:auto",
                                    "title": "重复"})
        chk.ok(got is None, "同 dedupKey 的 _enqueue 返回 None")
        after = db.one("SELECT COUNT(*) AS n FROM tasks WHERE engagement_id = ?", (eid,))["n"]
        chk.ok(after == before, f"任务数不变 {before} → {after}")
        chain = {
            "title": "重复链", "steps": [{"seq": 1, "kind": "input", "fn": "restore_session",
                                          "file": "source/portal/session.c", "line": 10},
                                         {"seq": 2, "kind": "sink", "fn": "restore_session",
                                          "file": "source/portal/session.c", "line": 15}],
            "dedupKey": "dup:test:1", "status": "candidate"}
        cid1 = engine._insert_chain(eid, chain)
        cid2 = engine._insert_chain(eid, chain)
        cnt = db.one("SELECT COUNT(*) AS n FROM chains WHERE engagement_id = ? "
                     "AND dedup_key = 'dup:test:1'", (eid,))["n"]
        chk.ok(bool(cid1) and cid1 == cid2 and cnt == 1,
               f"同 dedupKey 链只入库一次（{cid1} / {cid2} / {cnt}）")

        # 全流程跑完后再次 start 不新增任务、不改状态
        res = run_auto(engine, db, sample="lab-artifacts",
                       artifacts_dir=sample_dir("lab-artifacts"), tid="tgt_a10")
        eid2 = res["eid"]
        n1 = res["view"]["tasksTotal"]
        engine.start(eid2)
        eng = wait_idle(engine, eid2, timeout=30)
        n2 = engine.view(eid2)["tasksTotal"]
        chk.ok(eng["status"] == "done" and n1 == n2, f"done 后重复 start 无副作用（{n1} → {n2}）")
        dups = db.query(
            "SELECT dedup_key, COUNT(*) AS n FROM tasks WHERE engagement_id = ? "
            "AND dedup_key IS NOT NULL GROUP BY dedup_key HAVING n > 1", (eid2,))
        chk.ok(not dups, f"全流程 dedup_key 无重复（{len(dups)}）")
    finally:
        cleanup(work)


def case_advance_guard(chk: Checker) -> None:
    """phase.advance 守卫：没挂起等待时，必须当前关 pass 且无在办工单；被审计打回的关标 reopened。"""
    print("== phase.advance 守卫 + 关卡 reopened 视图 ==")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        tid = add_target(db, artifacts_dir=sample_dir("lab-artifacts"))
        eid = engine.create_engagement(tid, "manual")["engagement"]["id"]
        # 1) 未开始（idle）不能直接跳阶段
        err = ""
        try:
            engine.command(eid, "phase.advance")
        except ValueError as e:  # noqa: BLE001
            err = str(e)
        chk.ok("只有暂停" in err, f"idle 状态推进被拒：{err[:50]}")
        # 2) 已暂停但当前关（G3）没过 → 拒绝
        engine.set_phase(eid, "analysis")
        db.update("engagements", eid, {"status": "paused",
                                        "updated_at": "2026-12-25T00:00:00+08:00"})
        err = ""
        try:
            engine.command(eid, "phase.advance")
        except ValueError as e:  # noqa: BLE001
            err = str(e)
        chk.ok("G3" in err, f"G3 未通过时推进被拒：{err[:50]}")
        # 3) 走过 G3 之后（phase=audit）G3 被补证打回 → 视图标 reopened 而不是 pending/fail
        engine._insert_chain(eid, {
            "title": "exec() ← handler@0x1000", "entryPoint": "POST /x",
            "steps": [{"seq": 1, "kind": "sink", "fn": "handler", "file": "a.c", "line": 9}],
            "dedupKey": "reopen:test:1", "status": "candidate"})
        engine._enqueue(eid, {"kind": "analysis.trace", "priority": 80,
                              "dedupKey": "reopen:fix:1", "title": "补证重做",
                              "brief": "补 file/fn/line"})
        engine.set_phase(eid, "audit")
        gates = {g["id"]: g["status"] for g in engine.view(eid)["gates"]}
        chk.ok(gates.get("G3") == "reopened", f"G3 被补证打回标 reopened：{gates.get('G3')}")
    finally:
        cleanup(work)


def main() -> int:
    chk = Checker("workflow")
    case_a4_resume(chk)
    case_a5_manual(chk)
    case_a6_audit_fail(chk)
    case_a7_rework_cap(chk)
    case_a8_gate_force(chk)
    case_a10_dedup(chk)
    case_advance_guard(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
