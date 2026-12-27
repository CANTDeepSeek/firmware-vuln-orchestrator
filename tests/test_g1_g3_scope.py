"""G1–G6 职责分层: suspect-call coverage + G3 localAnalysis + G6 cross-boundary context."""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Checker, cleanup  # noqa: E402

from app import facts_graph, ida_bridge, ida_verify, prompts  # noqa: E402
from app.db import Database  # noqa: E402
from app.engine import Engine, normalize_local_analysis  # noqa: E402
from app.llm import ChainOut  # noqa: E402
from app.runtime import Settings  # noqa: E402


def _facts():
    return {
        "input": "httpd",
        "dangerous": [{
            "import": "sprintf", "ea": "0x1116f8",
            "callers": [{"func": "sprintf", "funcEa": "0xf608",
                         "callEa": "0xf610", "pseudocode": "int sprintf(int a)"}],
        }],
        "functions": [
            {"name": "_start", "ea": "0x1000", "size": 16, "callers": []},
            {"name": "register_routes", "ea": "0x2000", "size": 200,
             "callers": ["0x1000"], "pseudocode": "sub_171EC(\"setcfm\", formSetCfm);"},
            {"name": "formSetCfm", "ea": "0x44a0c", "size": 1332, "callers": [],
             "tableReaders": [{"func": "register_routes", "funcEa": "0x2000",
                               "readEa": "0x43b18", "tableEa": "0x43b1c"}],
             "pseudocode": "v12 = sub_2BA8C(a1, \"funcpara1\");\nsub_4EC58(a1: v12, a2: v11, a3: 126);"},
            {"name": "sub_4EC58", "ea": "0x4ec58", "size": 972, "callers": ["0x44a0c"],
             "pseudocode": "char s[64];\nsprintf(s, format: \"%s.list%d\", a1, v11);"},
            {"name": "asm_only", "ea": "0x5555", "size": 100, "callers": [],
             "asm": "00055554  BL              sprintf"},
            {"name": "unrelated", "ea": "0x6666", "size": 100,
             "pseudocode": "int x = sprintf_like(1);"},
            {"name": "sprintf", "ea": "0xf608", "size": 8,
             "pseudocode": "int sprintf(...) { return __imp_sprintf(...); }"},
            {"name": "__imp_sprintf", "ea": "0x1116f8", "size": 4, "pseudocode": ""},
        ],
    }


def case_g1_candidate_coverage(chk: Checker) -> None:
    facts = _facts()
    reach = facts_graph.reachable_eas(facts)
    chk.ok("0x44a0c" in reach,
           "G1 reachable: tableReaders 的间接边（register → formSetCfm）生效")
    chk.ok("0x4ec58" in reach, "G1 reachable: register 可达 → formSetCfm → sub_4EC58")
    chk.ok("0x6666" not in reach, "G1 reachable: 孤立函数不误报")

    scanned = facts_graph.suspicious_callers(facts)
    names = {x["func"] for x in scanned}
    chk.ok("sub_4EC58" in names and "asm_only" in names,
           "G1 suspicious_callers: 伪代码/汇编里的真实 sprintf 调用者都入池")
    chk.ok("sprintf" not in names and "__imp_sprintf" not in names,
           "G1 suspicious_callers: 排除 sprintf thunk 自身 / __imp_ 包装")
    chk.ok("unrelated" not in names,
           "G1 suspicious_callers: sprintf_like( 不算 sprintf 调用")
    one = next(x for x in scanned if x["func"] == "asm_only")
    chk.ok(one.get("source") == "asm-scan" and one.get("callEa") == "0x55554",
           "G1 suspicious_callers: asm-scan 记录调用指令地址")

    # dangerous[].callers 只有 thunk，但 chains_from_facts 仍能生成真实调用者候选。
    res = ida_bridge.chains_from_facts(facts, slug="bin_httpd", max_chains=500)
    titles = [c["title"] for c in res.get("chains") or []]
    chk.ok(any("sub_4EC58" in t for t in titles),
           "G1 chains: sprintf() ← sub_4EC58 候选被生成")
    chk.ok(not any(t.endswith("@ 0xf610") for t in titles),
           "G1 chains: 不再生成 sprintf() ← sprintf(thunk) 的假候选")
    chk.ok(all("pseudo-scan" in (c.get("notes") or "") or "asm-scan" in (c.get("notes") or "")
               for c in res.get("chains") or []),
           "G1 chains: notes 记录候选来源（可追溯）")
    res1 = ida_bridge.chains_from_facts(facts, slug="bin_httpd", max_chains=1)
    chk.ok(len(res1.get("chains") or []) == 1, "G1 chains: max_chains 可配置并生效")


def case_g3_local_contract(chk: Checker) -> None:
    raw = {
        "verdict": "needs_external_input",
        "summary": "s 是 64 字节栈缓冲，sprintf 的 %s 来自形参 a1，无长度检查",
        "buffer": "char s[64]",
        "lengthCheck": "missing",
        "localCallChain": [
            {"fn": "formSetCfm", "file": "bin/httpd", "line": 0,
             "note": "funcpara1 -> sub_4EC58(a1)"},
            {"fn": "sub_4EC58", "file": "bin/httpd", "line": 0,
             "note": "sprintf(s, \"%s.list%d\", a1, v11)"},
        ],
        "pendingExternalInputs": [{"name": "funcpara1", "origin": "a1 → sub_4EC58 → sprintf"}],
        "evidence": ["sprintf(s, format: \"%s.list%d\", a1, v11);"],
    }
    norm = normalize_local_analysis({"localAnalysis": raw})
    chk.ok(norm.get("verdict") == "needs_external_input"
           and norm.get("pendingExternalInputs")[0]["name"] == "funcpara1",
           "G3 normalize_local_analysis: 读取 localAnalysis 契约")
    chk.ok([x.get("fn") for x in norm.get("localCallChain") or []]
           == ["formSetCfm", "sub_4EC58"],
           "G3 normalize_local_analysis: 同文件调用链 localCallChain 保留")
    chk.ok(normalize_local_analysis({"localAnalysis": {"verdict": "local_safe"}})["verdict"]
           == "local_safe", "G3 normalize_local_analysis: local_safe 保留")
    chk.ok(normalize_local_analysis({"localVerdict": "needs_external_input",
                                      "pendingExternalInputs": ["x"]})["verdict"]
           == "needs_external_input", "G3 normalize: 兼容顶层旧式字段")
    chk.ok(normalize_local_analysis({}) == {}, "G3 normalize: 旧记录无字段 → 空 dict（兼容）")

    parsed = ChainOut.model_validate({"dedupKey": "ida:x", "title": "t",
                                      "localAnalysis": raw}).model_dump()
    chk.ok(parsed.get("localAnalysis", {}).get("verdict") == "needs_external_input",
           "G3 ChainOut: localAnalysis 字段可被 Pydantic 接受")


def case_g3_g6_scope(chk: Checker) -> None:
    work = tempfile.mkdtemp(prefix="g13-scope-")
    try:
        db = Database(os.path.join(work, "oracle.db"))
        cols = {r[1] for r in db._conn.execute("PRAGMA table_info(chains)")}
        chk.ok("local_analysis" in cols, "DB: chains.local_analysis 列存在（含老库迁移）")

        local = {
            "verdict": "needs_external_input", "summary": "local buf 64 / missing check",
            "buffer": "s[64]", "lengthCheck": "missing",
            "pendingExternalInputs": [{"name": "funcpara1", "origin": "a1 → sprintf"}],
            "evidence": ["char s[64];", "sprintf(s, format: \"%s.list%d\", a1, v11);"],
        }
        db.insert("chains", {
            "id": "chn_test", "engagement_id": "e", "title": "sprintf ← sub_4EC58",
            "steps": [], "evidence": [], "local_analysis": local,
            "created_at": "2026-12-27T00:00:00", "updated_at": "2026-12-27T00:00:00",
        }, json_fields=("steps", "evidence", "local_analysis"))
        row = db.one("SELECT * FROM chains WHERE id = 'chn_test'")
        view = Engine._chain_view(None, row)
        chk.ok((view.get("localAnalysis") or {}).get("verdict") == "needs_external_input",
               "G3→API: _chain_view 暴露 localAnalysis")
        db.update("chains", "chn_test",
                  {"score": {"impact": {"score": 10}, "total": 10}}, json_fields=("score",))
        eng = Engine(db, Settings(os.path.join(work, "settings.json")),
                     os.path.join(work, "runs"))
        eligible = eng._g6_eligible_chains("e")
        chk.ok(any(c["id"] == "chn_test" for c in eligible),
               "G6 入选: G3 needs_external_input 可越过 G4 低 impact 分进入 G6")

        chain = dict(row)
        sliced = {"kind": "ida", "pseudocode": "char s[64];\nint x=1;", "binary": "httpd"}
        ctx = ida_verify._make_context("e", {}, chain, sliced)
        chk.ok((ctx["chain"].get("localAnalysis") or {}).get("lengthCheck") == "missing",
               "G6: context.chain.localAnalysis 透传 G3 局部结论")
        chk.ok("跨" in str(ctx.get("goal") or ""), "G6: goal 明确跨边界职责")

        final = ida_verify._finalize(
            {"verdict": "triggerable", "confidence": "high",
             "evidence": ["char s[64];"],
             "chain": [{"hop": "boundary", "evidence": ["char s[64];"]}]},
            {**sliced, "localAnalysis": local}, require_chain=True)
        chk.ok(final.get("verdict") == "triggerable",
               "G6: localAnalysis.evidence 可被证据核对使用（不算编造）")

        p40 = prompts.load("40-analysis.md")
        p45 = prompts.load("45-controllability.md")
        chk.ok("localAnalysis" in p40 and "pendingExternalInputs" in p40
               and "不是" in p40 and "G6" in p40,
               "G3 prompt: 写入局部契约 + G6 分工")
        chk.ok("同文件" in p40 and "upstreamPseudocode" in p40
               and "localCallChain" in p40,
               "G3 prompt: 允许同一文件/同二进制内跨函数追调用链并写 localCallChain")
        chk.ok("localAnalysis" in p45 and "pendingExternalInputs" in p45
               and "不要重做" in p45,
               "G6 prompt: 只做跨边界 + 引用 localAnalysis")
        chk.ok("边界侧的过滤和限制也必须查" in p45 and "截断" in p45
               and "字符/格式过滤" in p45,
               "G6 prompt: 必须分析边界请求侧的过滤/长度限制")
        schema = prompts.schema_for("analysis.trace")
        chk.ok("localAnalysis" in schema, "G3 schema: output contract 含 localAnalysis")
    finally:
        cleanup(work)


def main() -> int:
    chk = Checker("g1_g3_scope")
    case_g1_candidate_coverage(chk)
    case_g3_local_contract(chk)
    case_g3_g6_scope(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
