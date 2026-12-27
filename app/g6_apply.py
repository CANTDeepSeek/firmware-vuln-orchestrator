"""把已有的 G6 溯源结论（runs/<eid>/ida/trace-llm.json）回写数据库。

背景：G6 终判在正常流水线里由 analysis.controllability 任务完成后 _g6_promote 写回；
而人工 / CLI（app.ida_verify）跑出来的 trace-llm.json 不会自动落库，导致链的 status
仍是 candidate、score 还停留在旧模型。本模块按当前两层评分模型重算：

    verdict=triggerable     + 证据核对通过 + 置信 medium/high → verified-static（impact+40，封顶 85）
    verdict=not_triggerable + 证据核对通过 + 置信 medium/high → infeasible（0 分）
    unknown / 证据未过 / 置信 low → 不动（仍 candidate / pending）

用法：
    python -m app.g6_apply --eid <eid> [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from app import heuristics, ida_verify  # type: ignore
    from app.db import Database  # type: ignore
    from app.domain import parse_json  # type: ignore
else:
    from . import heuristics, ida_verify
    from .db import Database
    from .domain import parse_json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _chain_view(row: dict) -> dict:
    """与 Engine._chain_view 同构的最小视图（judge_score 需要的字段）。"""
    return {
        "title": row.get("title", ""),
        "entryPoint": row.get("entry_point", ""),
        "sink": row.get("sink", ""),
        "steps": parse_json(row.get("steps"), []),
        "evidence": parse_json(row.get("evidence"), []),
        "status": row.get("status", "candidate"),
        "notes": row.get("notes", "") or "",
        "emulation": parse_json(row.get("emulation"), {}),
        "confidence": row.get("confidence", "low"),
    }


def _load_survey(runs_dir: str, eid: str) -> dict:
    path = os.path.join(runs_dir, eid, "survey.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def apply_eid(eid: str, runs_dir: str, data_dir: str, dry_run: bool = False) -> dict:
    db = Database(os.path.join(data_dir, "oracle.db"))
    target = db.one(
        "SELECT t.* FROM targets t JOIN engagements e ON e.target_id = t.id WHERE e.id = ?",
        (eid,)) or {}
    survey = _load_survey(runs_dir, eid)
    traces = ida_verify.load_store(runs_dir, eid)
    rows = db.query(
        "SELECT * FROM chains WHERE engagement_id = ? ORDER BY created_at", (eid,))
    stats = {"total": len(rows), "traced": 0, "promoted": 0, "rejected": 0,
             "skipped": 0, "rescore": 0, "dryRun": bool(dry_run)}
    changes: list[dict] = []
    for row in rows:
        rec = traces.get(str(row.get("id") or ""))
        if not isinstance(rec, dict):
            rec = None
        if rec is not None:
            stats["traced"] += 1
        usable = heuristics.trace_usable(rec)
        rejected = heuristics.trace_rejected(rec)
        chain = _chain_view(row)
        status = str(row.get("status") or "")
        new_status = status
        if usable and status in ("candidate", "verified-static"):
            new_status = "verified-static"
            stats["promoted"] += 1
        elif rejected and status in ("candidate", "verified-static"):
            new_status = "infeasible"
            stats["rejected"] += 1
        chain["status"] = new_status
        score = heuristics.judge_score(survey, target, chain, "judger-01", trace=rec)
        if new_status in ("candidate", "verified", "verified-static", "infeasible"):
            score["status"] = new_status
        changes.append({
            "id": row.get("id"), "title": str(row.get("title") or "")[:80],
            "from": status, "to": new_status, "changed": new_status != status,
            "total": int(score.get("total") or 0),
            "grade": score.get("grade", ""),
            "verdict": (rec or {}).get("verdict", ""),
        })
        if not dry_run:
            upd: dict = {"score": score, "updated_at": ida_verify._now()}
            if new_status != status:
                upd["status"] = new_status
            db.update("chains", row["id"], upd, json_fields=("score",))
            stats["rescore"] += 1
    stats["changes"] = changes
    return stats


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--eid", required=True)
    ap.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    ap.add_argument("--runs-dir", default=os.path.join(ROOT, "runs"))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    stats = apply_eid(args.eid, args.runs_dir, args.data_dir, dry_run=args.dry_run)
    print(f"链 {stats['total']} 条；有溯源记录 {stats['traced']}；"
          f"提为 verified-static {stats['promoted']}；判 infeasible {stats['rejected']}；"
          f"重算评分 {stats['rescore']}"
          + ("（dry-run 未写库）" if stats["dryRun"] else ""))
    for item in stats["changes"]:
        mark = "*" if item.get("changed") else " "
        print(f" {mark} {item['verdict'] or '-':<16} {item['from']:>14} -> {item['to']:<14} "
              f"total={item['total']:<3} {item['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
