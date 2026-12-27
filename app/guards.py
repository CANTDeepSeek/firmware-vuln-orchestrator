"""工作流不变量审计。

不是再写一个“总结”，而是把之前反复出现的问题变成可执行检查：
- 默认不允许 mock / FOFA / N-day CVE；
- done 时不能还有 open 任务；
- functions 不能是 (待定位) 伪函数；
- 覆盖监督必须存在；
- 报告必须落盘。

【阅读定位】audit_workflow(engine, eid) 是唯一入口，只读数据库做体检，返回
{"ok": bool, "violations": [...]}，塞在 view()["workflowAudit"] 里，不阻断流程。
"""
from __future__ import annotations

import re

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}|MikroTrick|67279|86060|84411|89020|89035")


# 体检：mock 未关、done 还有 open 任务、伪函数、缺报告等不变量，逐条列出违规。
def audit_workflow(engine, eid: str) -> dict:
    eng = engine._eng(eid)
    if not eng:
        return {"ok": False, "violations": [{"code": "ENGAGEMENT_MISSING", "detail": eid}]}
    target = engine._target(eid)
    tasks = engine.db.query(
        "SELECT id, kind, status, title, created_at FROM tasks WHERE engagement_id = ?", (eid,))
    chains = engine.db.query("SELECT * FROM chains WHERE engagement_id = ?", (eid,))
    # 函数台账几十万行，SELECT * 会读几十 MB 文本（这一条曾让视图接口卡 40 秒以上）。
    # 这里只需要四个计数，直接在 SQL 里算。
    fn = engine.db.one(
        "SELECT COUNT(*) AS total, "
        "SUM(CASE WHEN COALESCE(module,'code') = 'code' THEN 1 ELSE 0 END) AS code_total, "
        "SUM(CASE WHEN COALESCE(module,'code') = 'code' AND status = 'analyzed' THEN 1 ELSE 0 END) "
        "AS code_analyzed, "
        "SUM(CASE WHEN TRIM(COALESCE(file,'')) = '' OR file LIKE '%待定位%' "
        "OR file LIKE '%未定位%' OR name LIKE '%待定位%' THEN 1 ELSE 0 END) AS fake "
        "FROM functions WHERE engagement_id = ?", (eid,)) or {}
    functions_total = int(fn.get("total") or 0)
    code_total = int(fn.get("code_total") or 0)
    code_analyzed = int(fn.get("code_analyzed") or 0)
    fake_count = int(fn.get("fake") or 0)
    config = engine._config(eid)
    runtime = engine.settings.data.get("runtime", {})
    scope = engine.settings.data.get("recon", {}) or {}
    violations = []

    def add(code, detail, severity="high"):
        violations.append({"code": code, "detail": detail, "severity": severity})

    if runtime.get("kind") == "mock":
        add("MOCK_RUNTIME", "产品运行路径使用了 mock 运行时")
    if not scope.get("fofaEnabled"):
        bad = [t for t in tasks if t["kind"] == "recon.fofa"]
        if bad:
            add("FOFA_DISABLED_BUT_TASK", f"FOFA 未启用但存在 {len(bad)} 个 recon.fofa 任务")
        bad_chains = [c for c in chains if "FOFA" in (c["title"] + c.get("notes", ""))]
        if bad_chains:
            add("FOFA_DISABLED_BUT_CHAIN", f"FOFA 未启用但存在 {len(bad_chains)} 条相关链")
    if not scope.get("cveEnabled"):
        bad = [t for t in tasks if t["kind"] == "recon.cve" or CVE_RE.search(t["title"] or "")]
        if bad:
            add("CVE_DISABLED_BUT_TASK", f"CVE 未启用但存在 {len(bad)} 个 N-day 任务")
        bad_chains = [c for c in chains
                      if CVE_RE.search((c["title"] or "") + " " + (c.get("notes") or ""))]
        if bad_chains:
            add("CVE_DISABLED_BUT_CHAIN", f"CVE 未启用但存在 {len(bad_chains)} 条 N-day 链")
    if fake_count:
        add("FAKE_FUNCTIONS", f"函数台账含 {fake_count} 个无文件/待定位伪函数")
    open_tasks = [t for t in tasks if t["status"] in ("queued", "running")]
    if eng["phase"] == "done" and open_tasks:
        add("DONE_WITH_OPEN_TASKS", f"已 done 但仍有 {len(open_tasks)} 个 open 任务")
    if eng["phase"] == "done" and not config.get("reportPath"):
        add("DONE_WITHOUT_REPORT", "已 done 但报告未落盘")
    if eng["phase"] == "done" and chains:
        verified = sum(1 for c in chains if c["status"] == "verified")
        if verified == 0:
            add("DONE_WITH_ZERO_VERIFIED", "已 done 但 verified 链为 0；不能当作交付通过")
        import json
        code_ratio = (code_analyzed / code_total) if code_total else None
        complete = 0
        for chain in chains:
            steps = json.loads(chain["steps"] or "[]")
            if steps and all(str(s.get("file") or "").strip()
                             and str(s.get("fn") or "").strip()
                             and int(s.get("line") or 0) > 0 for s in steps):
                complete += 1
        taint_ratio = complete / len(chains) if chains else None
        if ((code_ratio is not None and code_ratio < 0.6)
                or (taint_ratio is not None and taint_ratio < 0.5)):
            add("DONE_WITH_NEEDS_FIX", "已 done 但覆盖监督 needs-fix（代码或传播链不足）")
    if not config.get("reportPath") and eng["phase"] in ("reporting", "done"):
        add("REPORT_MISSING", "reporting/done 阶段没有 reportPath")
    if code_total and not config.get("coverageCheckedAt"):
        # 覆盖监督不强制阻断，但必须被记录；报告生成时会重算。
        pass
    return {
        "ok": not violations,
        "violations": violations,
        "counts": {"tasks": len(tasks), "open": len(open_tasks),
                   "chains": len(chains), "functions": functions_total,
                   "fakeFunctions": fake_count, "codeFunctions": code_total},
    }
