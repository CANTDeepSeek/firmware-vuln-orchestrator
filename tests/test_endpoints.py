"""只读端点的真实数据回归：xrefs 调用图 → call_tree / 深链拆分 / 标注落库。

【阅读定位】配合 app/graph.py 之后的"深链"一节；构造了一个合成 xrefs 样本。
"""
from __future__ import annotations

import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Checker, add_target, cleanup, make_engine, sample_dir, wait_idle  # noqa: E402


def make_xrefs_sample(work: str) -> str:
    src = sample_dir("lab-artifacts")
    dst = os.path.join(work, "lab-with-xrefs")
    shutil.copytree(src, dst)
    xrefs = os.path.join(dst, "ledger", "xrefs-1.0.0.csv")
    with open(xrefs, "w", encoding="utf-8", newline="") as handle:
        handle.write("file,caller,callee\n")
        handle.write("source/portal/session.c,main,dispatch\n")
        handle.write("source/portal/session.c,dispatch,restore_session\n")
        handle.write("source/portal/session.c,restore_session,unserialize\n")
        handle.write("source/portal/upload.cgi,main,run_tar\n")
    return dst


def main() -> int:
    chk = Checker("endpoints")
    env = make_engine()
    work, db, engine = env["work"], env["db"], env["engine"]
    try:
        artifacts = make_xrefs_sample(work)
        tid = add_target(db, artifacts_dir=artifacts)
        eid = engine.create_engagement(tid, "auto")["engagement"]["id"]
        engine.start(eid)
        eng = wait_idle(engine, eid, timeout=180)
        view = engine.view(eid)
        chk.ok(eng.get("status") == "done", f"带 xrefs 样本跑完：{eng.get('status')}/{eng.get('phase')} "
               f"blocked={view['engagement'].get('blockedReason')}")
        failed = [t for t in view["tasks"] if t.get("status") == "failed"]
        chk.ok(not failed, f"无失败任务（{len(failed)}）")

        # 1) 深链拆分真的派了任务，且有父/子/复核结构
        tasks = db.query("SELECT * FROM tasks WHERE engagement_id = ?", (eid,))
        steps = [t for t in tasks if str(t.get("dedup_key") or "").startswith("deepcall:step:")]
        roots = [t for t in tasks if str(t.get("dedup_key") or "").startswith("deepcall:root:")]
        verifies = [t for t in tasks if str(t.get("dedup_key") or "").startswith("deepcall:verify:")]
        chk.ok(len(steps) >= 3, f"深链步骤任务 {len(steps)} 个")
        chk.ok(len(roots) >= 1 and len(verifies) >= 1,
               f"深链汇总/复核任务 {len(roots)}/{len(verifies)} 个")
        chk.ok(all(t.get("status") == "done" for t in steps + roots + verifies),
               "深链子任务/汇总/复核全部完成")
        chk.ok(any(t.get("parent_id") for t in steps), "深链子任务挂到父任务")
        chk.ok(bool(engine._config(eid).get("deepSeeded")), "deepSeeded 标记已置")
        # 深链复核结果里能看到子任务 done 统计
        verify_result = {}
        for t in verifies:
            parsed = t.get("result")
            if isinstance(parsed, str):
                import json
                parsed = json.loads(parsed or "{}")
            if parsed:
                verify_result = parsed
        chk.ok("子任务" in str((verify_result or {}).get("summary", "")),
               f"复核结果带子任务统计：{str((verify_result or {}).get('summary'))[:40]}")

        # 2) call_tree：按函数名/调用者展开
        tree = engine.call_tree(eid, "session.c", "restore_session", 2)
        names = {n.get("name") for n in tree.get("nodes") or []}
        chk.ok("restore_session" in names and "unserialize" in names,
               f"call_tree 从 session.c 短路径定位并展开：{sorted(str(n) for n in names)}")
        chk.ok(len(tree.get("edges") or []) >= 1, f"call_tree 边 {len(tree.get('edges') or [])} 条")
        tree2 = engine.call_tree(eid, "", "", 2)
        chk.ok(len(tree2.get("nodes") or []) >= 1, "call_tree 不传函数名时按前 20 个调用者展开")

        # 3) call_tree_mark 更新函数备注
        mark = engine.call_tree_mark(eid, [{"name": "restore_session", "note": "关注反序列化入口"}])
        chk.ok(int(mark.get("marked") or 0) >= 1, f"call_tree_mark 标记 {mark.get('marked')} 个")
        fn_row = db.one("SELECT note FROM functions WHERE engagement_id = ? AND name = ?",
                        (eid, "restore_session"))
        chk.ok(fn_row and "关注反序列化入口" in (fn_row["note"] or ""),
               "标记写入 functions.note")

        # 4) code_annotate 写注释表
        ann = engine.code_annotate(eid, "source/portal/session.c", "restore_session",
                                   "会话恢复", "检查 cookie 反序列化")
        chk.ok(ann.get("ok") is not False, f"code_annotate 返回：{str(ann)[:60]}")
        row = db.one("SELECT * FROM code_annotations WHERE engagement_id = ? AND name = ?",
                     (eid, "restore_session"))
        chk.ok(bool(row) and row.get("alias") == "会话恢复", "注释落库 code_annotations")

        # 5) 报告仍可用
        chk.ok(bool(view["report"].get("available")), "报告生成")
    finally:
        cleanup(work)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
