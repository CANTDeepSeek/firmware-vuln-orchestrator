"""G6 loop 回归：closure 包、探针沙箱、loop 状态机、gate 的 done 契约。"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import Checker, cleanup  # noqa: E402

from app import g6_closure, g6_probes, heuristics, ida_verify, webmap  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.runtime import Settings  # noqa: E402


def _webentry(conf_rel="root-2.0.3/etc/lighttpd.conf"):
    return {
        "role": "web-script",
        "target": "root-2.0.3/www/cgi-bin/foo.cgi",
        "url": "/cgi-bin/foo.cgi",
        "docroot": "/www/",
        "servers": [{
            "binary": "lighttpd", "config": conf_rel, "docroot": "/www/",
            "rootfsPrefix": "root-2.0.3", "ports": ["80"],
            "handlers": [{"suffix": ".cgi", "target": "", "exists": True,
                          "file": conf_rel, "line": 184}],
            "modules": ["mod_cgi (root-2.0.3/etc/lighttpd.conf:23)"],
            "auth": [],
        }],
        "evidence": [
            {"file": conf_rel, "line": 33,
             "text": 'server.document-root = "/www/"'},
            {"file": conf_rel, "line": 184,
             "text": 'cgi.assign = ( ".cgi" => "" )'},
        ],
    }


def _fixture_root():
    work = tempfile.mkdtemp(prefix="g6-loop-")
    conf = os.path.join(work, "root-2.0.3", "etc", "lighttpd.conf")
    os.makedirs(os.path.dirname(conf), exist_ok=True)
    lines = ["# filler"] * 200
    lines[22] = 'server.modules += ( "mod_cgi" )'
    lines[32] = 'server.document-root = "/www/"'
    lines[183] = 'cgi.assign = ( ".cgi" => "" )'
    with open(conf, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    mod = os.path.join(work, "root-2.0.3", "usr", "local", "lib", "mod_cgi.so")
    os.makedirs(os.path.dirname(mod), exist_ok=True)
    with open(mod, "wb") as fh:
        fh.write(b"not really an elf but present for closure file lookup")
    www = os.path.join(work, "root-2.0.3", "www")
    os.makedirs(www, exist_ok=True)
    with open(os.path.join(www, "x.php"), "w", encoding="utf-8") as fh:
        fh.write("<?php\nshell_exec($_POST['x']);\nQUERY_STRING\n")
    return work


def _write_fake_ida_facts(work):
    """Small facts fixture: handler registered indirectly via a pointer table."""
    folder = os.path.join(work, "runs", "e", "ida", "bin_httpd")
    os.makedirs(folder, exist_ok=True)
    facts = {
        "input": os.path.join(work, "root-2.0.3", "bin", "httpd"),
        "functions": [
            {"name": "sub_42378", "ea": "0x42378", "size": 6824,
             "callers": [], "dataRefs": [], "tableReaders": [],
             "pseudocode": 'sub_171EC(a1: "setcfm", a2: formSetCfm);'},
            {"name": "formSetCfm", "ea": "0x44a0c", "size": 1332,
             "callers": ["0x42378"], "dataRefs": ["0x9f14"],
             "tableReaders": [{"func": "sub_42378", "funcEa": "0x42378",
                               "readEa": "0x43b18", "tableEa": "0x43b1c"}],
             "pseudocode": ('v12 = sub_2BA8C(a1, a2: "funcpara1", a3: &unk_DFA30);\n'
                            'sub_4EC58(a1: v12, a2: v11, a3: 126);')},
            {"name": "sub_4EC58", "ea": "0x4ec58", "size": 972,
             "callers": ["0x44a0c"], "dataRefs": [], "tableReaders": [],
             "pseudocode": ('char s[64];\n'
                            'sprintf(s, format: "%s.list%d", a1, v11);')},
        ],
    }
    with open(os.path.join(folder, "ida-facts.json"), "w", encoding="utf-8") as fh:
        json.dump(facts, fh, ensure_ascii=False)


def case_closure_and_evidence(chk: Checker) -> None:
    work = _fixture_root()
    try:
        sliced = {
            "kind": "ida", "binary": "foo.cgi",
            "binaryPath": os.path.join(work, "root-2.0.3", "www", "cgi-bin", "foo.cgi"),
            "caller": "handle_request", "callAddress": "0x401234",
            "directCallers": ["cgi_main"],
            "upstreamPaths": [["handle_request", "cgi_main", "main"]],
            "pseudocode": ('char *q = getenv("QUERY_STRING");\n'
                           'char buf[64];\nstrcpy(buf, q);\n'
                           'if (strlen(q) > 64) return;'),
            "upstreamPseudocode": [], "webEntry": _webentry(),
        }
        chain = {"title": "strcpy() ← handle_request @ 0x401234",
                 "sink": "strcpy(buf, q) @ 0x401234"}
        cl = g6_closure.build_closure({"artifacts_dir": work}, chain, sliced)
        ids = {h["id"]: h for h in cl["hops"]}
        chk.ok(ids.get("http-entry", {}).get("status") == "present",
               "closure: webEntry 存在时 http-entry=present")
        chk.ok(ids.get("launch", {}).get("status") == "present",
               "closure: handler 映射存在时 launch=present")
        chk.ok(ids.get("server-module", {}).get("status") == "review"
               and any(m.get("name") == "mod_cgi" for m in cl.get("modules") or []),
               "closure: 找到 lighttpd mod_cgi.so 模块线索")
        chk.ok(ids.get("input-source", {}).get("status") == "present",
               "closure: 识别 getenv(QUERY_STRING) 输入源")
        chk.ok(ids.get("caller-chain", {}).get("status") == "present",
               "closure: 识别同二进制 caller 链")
        chk.ok(ids.get("bounds", {}).get("status") == "review",
               "closure: 把候选长度检查交给 LLM 判断")
        web = webmap.discover(work)
        h = ((web.get("servers") or [{}])[0].get("handlers") or [])
        chk.ok(any(x.get("suffix") == ".cgi" and x.get("target") == ""
                   and x.get("exists") is True for x in h),
               "webmap: 能解析 cgi.assign 的空 target 直接执行写法")
        plan = Engine._augment_web_modules(None, {"binaries": []}, {
            "binaries": [{"path": "root-2.0.3/usr/local/lib/mod_cgi.so"}]
        }, 10, work)
        chk.ok(any(b.get("path") == "root-2.0.3/usr/local/lib/mod_cgi.so"
                   for b in plan.get("binaries") or []),
               "G1 选型补齐: server.modules 启用的 mod_cgi.so 会被补入 binaryPlan")
        web2 = _webentry()
        web2["role"] = "cgi-interpreter"
        web2["target"] = "root-2.0.3/usr/local/bin/php"
        web2["servers"][0]["handlers"] = [{
            "suffix": ".php", "target": "/usr/local/bin/php", "exists": True,
            "file": "root-2.0.3/etc/lighttpd.conf", "line": 184}]
        cands = g6_closure.find_script_bridge_candidates(
            {"artifacts_dir": work}, {"webEntry": web2},
            {"functions": [{"name": "zif_shell_exec", "ea": "0x500c98"}]})
        chk.ok(any(c.get("zif") == "zif_shell_exec"
                   and c.get("zifEa") == "0x500c98"
                   and c.get("hasSuperglobal") for c in cands),
               "closure: PHP docroot 脚本桥能映射 shell_exec -> zif_shell_exec")

        # 证据核对：真原文可以过；编造 quote 降 unknown
        good = {"verdict": "triggerable", "confidence": "high",
                "evidence": ['char *q = getenv("QUERY_STRING");'],
                "chain": [{"hop": "sink", "evidence": ["strcpy(buf, q);"]}]}
        good = ida_verify._finalize(good, sliced, require_chain=True)
        chk.ok(good["verdict"] == "triggerable" and good.get("chainVerified"),
               "finalize: 逐字证据 + 逐跳 chain 可通过")
        bad = {"verdict": "triggerable", "confidence": "high",
               "evidence": ["this is fabricated"],
               "chain": [{"hop": "sink", "evidence": ["this is fabricated"]}]}
        bad = ida_verify._finalize(bad, sliced, require_chain=True)
        chk.ok(bad["verdict"] == "unknown", "finalize: 编造证据降 unknown")
        no_chain = {"verdict": "triggerable", "confidence": "high",
                    "evidence": ['char *q = getenv("QUERY_STRING");'], "chain": []}
        no_chain = ida_verify._finalize(no_chain, sliced, require_chain=True)
        chk.ok(no_chain["verdict"] == "unknown", "finalize: 无逐跳 chain 不能 triggerable")
    finally:
        cleanup(work)


def case_probes(chk: Checker) -> None:
    work = _fixture_root()
    try:
        settings = Settings(os.path.join(work, "settings.json"))
        target = {"artifacts_dir": work}
        sliced = {"webEntry": _webentry(), "pseudocode": ""}
        r = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                    target, sliced,
                                    {"op": "read_file", "args": {
                                        "path": "root-2.0.3/www/x.php", "start": 1, "end": 2}})
        chk.ok(r.get("status") == "ok" and len(r.get("lines") or []) == 2,
               "probe read_file: 读取 rootfs 内文件行")
        r2 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "read_file", "args": {"path": "../outside.txt"}})
        chk.ok(r2.get("status") == "error", "probe read_file: 拒绝 ../ 路径逃逸")
        r3 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "grep", "args": {
                                         "pattern": "shell_exec|QUERY_STRING",
                                         "scope": "docroot"}})
        chk.ok(r3.get("status") == "ok" and r3.get("hitCount", 0) >= 2,
               "probe grep: 在 docroot 内命中请求来源")
        r4 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "grep", "args": {
                                         "pattern": "x", "scope": "/etc"}})
        chk.ok(r4.get("status") == "error", "probe grep: 拒绝 rootfs 外 scope")

        _write_fake_ida_facts(work)
        r5 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "list_funcs", "args": {
                                         "binary": "*", "pattern": "cfm"}})
        chk.ok(r5.get("status") == "ok"
               and any(f.get("name") == "formSetCfm"
                       and f.get("tableReaders") == 1
                       for f in r5.get("functions") or []),
               "probe list_funcs: 跨二进制按名字发现 handler")
        r6 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "ida_xrefs", "args": {
                                         "binary": "httpd", "name": "formSetCfm",
                                         "kind": "all"}})
        chk.ok(r6.get("status") == "ok"
               and any(c.get("name") == "sub_42378" for c in r6.get("callers") or [])
               and any(t.get("func") == "sub_42378"
                       for t in r6.get("tableReaders") or []),
               "probe ida_xrefs all: 返回 callers 与函数指针表读取者")
        r7 = g6_probes.execute_probe(settings, "e", os.path.join(work, "runs"),
                                     target, sliced,
                                     {"op": "ida_xrefs", "args": {
                                         "binary": "*", "string": "setcfm",
                                         "kind": "strings"}})
        chk.ok(r7.get("status") == "ok"
               and any(h.get("fn") == "sub_42378" for h in r7.get("hits") or []),
               "probe ida_xrefs string: 跨二进制找字符串注册点")
        # 数据符号（全局变量）不是函数：kind=data 必须返回伪代码/汇编里的读写行。
        facts_path = os.path.join(work, "runs", "e", "ida", "bin_httpd", "ida-facts.json")
        with open(facts_path, encoding="utf-8") as fh:
            facts = json.load(fh)
        facts["functions"].append({
            "name": "main", "ea": "0x10000", "size": 64,
            "callers": [], "dataRefs": [],
            "pseudocode": ("byte_505BC = 0;\n"
                           "if ( buf[1] == 240 && byte_505BC == 1 )\n"
                           "    return sub_24D70();"),
        })
        with open(facts_path, "w", encoding="utf-8") as fh:
            json.dump(facts, fh, ensure_ascii=False)
        r8 = g6_probes.execute_probe(
            settings, "e", os.path.join(work, "runs"), target, sliced,
            {"op": "ida_xrefs", "args": {
                "binary": "httpd", "name": "byte_505BC", "kind": "data"}})
        chk.ok(r8.get("status") == "ok"
               and any(h.get("fn") == "main" and h.get("role") == "write"
                       and "byte_505BC = 0" in h.get("text", "")
                       for h in r8.get("hits") or []),
               "probe ida_xrefs data: 按数据符号名返回 main 里的写行")
        probe_ev = ida_verify._finalize(
            {"verdict": "triggerable", "confidence": "high",
             "evidence": ["formSetCfm@0x44a0c"],
             "chain": [{"hop": "launch", "evidence": ["formSetCfm@0x44a0c"]}]},
            sliced, extra_text=r5.get("text", ""), require_chain=True)
        chk.ok(probe_ev.get("verdict") == "triggerable",
               "finalize: 探针返回结果里的地址也可作为证据")
    finally:
        cleanup(work)


def case_loop_state_machine(chk: Checker) -> None:
    work = _fixture_root()
    try:
        settings = Settings(os.path.join(work, "settings.json"))
        settings.data.setdefault("g6", {}).setdefault("loop", {}).update({
            "enabled": True, "maxRounds": 3, "maxProbes": 10,
            "maxProbesPerRound": 3, "wallSec": 120,
            "maxConsecutiveNoNew": 2, "maxIdaFunc": 2,
        })
        target = {"artifacts_dir": work}
        chain = {"id": "chn_test_loop", "title": "strcpy() ← handle_request",
                 "sink": "strcpy(buf,q) @0x401234"}
        sliced = {"kind": "ida", "binary": "foo.cgi",
                  "pseudocode": 'char *q = getenv("QUERY_STRING");\nstrcpy(buf, q);',
                  "webEntry": _webentry()}
        cl = g6_closure.build_closure(target, chain, sliced)
        cfg = ida_verify.loop_cfg(settings)
        runs = os.path.join(work, "runs")
        seq = {"rounds": []}
        orig = ida_verify.verify_chain

        def fake_verify(settings, eid, target, chain, sliced, **kw):
            rnd = kw.get("loop", {}).get("round")
            seq["rounds"].append(rnd)
            if rnd == 1:
                return {"done": False, "verdict": "unknown", "confidence": "low",
                        "probes": [{"op": "grep", "args": {
                            "pattern": "QUERY_STRING", "scope": "docroot"},
                            "why": "缺输入来源", "gap": "input-source"}],
                        "newLeads": [{"title": "setcfm 间接登记",
                                      "fn": "formSetCfm", "ea": "0x44a0c"}],
                        "gaps": ["input-source: 缺输入来源"], "chain": [],
                        "evidence": [], "reasoning": ""}
            return {"done": True, "verdict": "unknown", "confidence": "low",
                    "summary": "仍缺输入来源", "evidence": [],
                    "chain": [], "gaps": ["input-source: 缺输入来源"],
                    "reasoning": ""}

        ida_verify.verify_chain = fake_verify
        try:
            res = ida_verify._run_loop(settings, "e", target, chain, sliced, cl, cfg, runs)
            ida_verify.store_record(runs, "e", chain["id"], res)
        finally:
            ida_verify.verify_chain = orig
        rec = ida_verify.load_store(runs, "e").get(chain["id"]) or {}
        lp = rec.get("loop") or {}
        chk.ok(seq["rounds"] == [1, 2], f"loop: 两轮问 LLM，round={seq['rounds']}")
        chk.ok(lp.get("round") == 2 and lp.get("probesUsed") == 1,
               "loop: round/probesUsed 落盘正确")
        chk.ok(lp.get("active") is False and rec.get("state") == "done"
               and rec.get("done") is True, "loop: 最终 state=done/done=true/active=false")
        chk.ok(any((r.get("hits") or []) for r in (lp.get("results") or [])),
               "loop: 探针返回原文进入 results")
        chk.ok(any(lead.get("fn") == "formSetCfm"
                   for lead in (rec.get("newLeads") or [])),
               "loop: 中途发现的 newLeads 在最终记录中保留")
        chk.ok(lp.get("maxProbesPerRound") == 3 and lp.get("maxIdaFunc") == 2,
               "loop: 当前轮次预算透传给模型")

        # maxRounds=1：最后一轮 done=false 后必须强制 unknown
        settings.data["g6"]["loop"]["maxRounds"] = 1
        cfg2 = ida_verify.loop_cfg(settings)
        calls = {"n": 0}

        def fake_always(settings, eid, target, chain, sliced, **kw):
            calls["n"] += 1
            return {"done": False, "verdict": "unknown", "confidence": "low",
                    "probes": [{"op": "grep", "args": {"pattern": "x", "scope": "rootfs"},
                                "why": "x"}], "gaps": ["x"], "chain": [], "evidence": []}

        ida_verify.verify_chain = fake_always
        try:
            res2 = ida_verify._run_loop(settings, "e2", target, chain, sliced, cl, cfg2, runs)
        finally:
            ida_verify.verify_chain = orig
        chk.ok(calls["n"] == 1 and res2.get("verdict") == "unknown"
               and res2.get("stopReason") == "maxRounds"
               and (res2.get("loop") or {}).get("active") is False,
               "loop: 最后一轮 done=false → 强制 unknown/maxRounds")

        # handoffReady：链路连贯即停，不再为未定指标继续耗轮次。
        settings.data["g6"]["loop"]["maxRounds"] = 3
        cfg3 = ida_verify.loop_cfg(settings)
        calls3 = {"n": 0}

        def fake_handoff(settings, eid, target, chain, sliced, **kw):
            calls3["n"] += 1
            return {"done": False, "verdict": "unknown", "confidence": "low",
                    "metrics": {"externalReachable": {"value": "unknown"},
                                "controllable": {"value": "yes"},
                                "authStage": {"value": "pre-auth"}},
                    "callChain": [{"id": "H1", "status": "proven", "evidence": []},
                                  {"id": "H2", "status": "open", "evidence": []}],
                    "handoffReady": True, "handoffWhy": "链已连起来，假设交 G7"}

        ida_verify.verify_chain = fake_handoff
        try:
            res3 = ida_verify._run_loop(settings, "e3", target, chain, sliced, cl, cfg3, runs)
        finally:
            ida_verify.verify_chain = orig
        chk.ok(calls3["n"] == 1 and res3.get("stopReason") == "handoff"
               and res3.get("handoffReady") is True
               and (res3.get("loop") or {}).get("active") is False,
               "loop: handoffReady → 提前停止交 G7")
    finally:
        cleanup(work)


def case_gate_done_contract(chk: Checker) -> None:
    final = Engine._trace_final
    chk.ok(not final({"state": "running", "verdict": "triggerable"}),
           "gate: running 不算最终")
    chk.ok(not final({"state": "done", "done": False, "verdict": "unknown"}),
           "gate: done=false 不算最终")
    chk.ok(final({"state": "done", "done": True, "verdict": "unknown"}),
           "gate: 最终 unknown 算完成")
    chk.ok(final({"state": "done", "verdict": "triggerable"}),
           "gate: 旧记录没有 done 字段仍兼容")
    chk.ok(not heuristics.trace_usable({
        "state": "running", "verdict": "triggerable", "confidence": "high",
        "evidenceVerified": True}), "heuristics: running 的旧 verdict 不能提分")
    defaults = ida_verify.loop_cfg(Settings(os.path.join(tempfile.gettempdir(), "g6-missing-settings.json")))
    chk.ok(defaults["enabled"] is True and defaults["maxRounds"] >= 8
           and defaults["maxProbes"] >= 40 and defaults["maxIdaFunc"] >= 24
           and defaults["contextChars"] >= 100000,
           "loop: 默认启用并给 agent 足够调查预算")


def case_verify_and_store_uses_loop(chk: Checker) -> None:
    work = _fixture_root()
    try:
        settings = Settings(os.path.join(work, "settings.json"))
        settings.data.setdefault("g6", {}).setdefault("loop", {})["enabled"] = True
        target = {"artifacts_dir": work}
        chain_row = {
            "id": "chn_integration", "dedup_key": "src:common.php:1773:fileName",
            "title": "command_exec @ common.php:1773", "sink": "exec(...) @ 1773",
            "steps": "[]", "entry_point": "common.php", "evidence": "[]",
            "confidence": "low", "notes": "",
        }
        fake_sliced = {
            "kind": "source", "file": "root-2.0.3/www/x.php", "line": 2,
            "snippet": 'getenv("QUERY_STRING");', "head": "",
            "webEntry": _webentry(), "crossFile": {"callers": []},
        }
        calls = {"n": 0}
        orig_slice = ida_verify.ida_slices.slice_source
        orig_expand = ida_verify.ida_slices.expand_crossfile
        orig_attach = ida_verify.webmap.attach
        orig_verify = ida_verify.verify_chain
        try:
            ida_verify.ida_slices.slice_source = lambda *a, **k: dict(fake_sliced)
            ida_verify.ida_slices.expand_crossfile = lambda s, *a, **k: s
            ida_verify.webmap.attach = lambda s, *a, **k: s

            def fake_verify(*a, **k):
                calls["n"] += 1
                return {"done": True, "verdict": "unknown", "confidence": "low",
                        "summary": "x", "evidence": [], "chain": [], "gaps": ["x"]}

            ida_verify.verify_chain = fake_verify
            res = ida_verify.verify_and_store(
                settings, "eint", target, chain_row, os.path.join(work, "runs"))
        finally:
            ida_verify.ida_slices.slice_source = orig_slice
            ida_verify.ida_slices.expand_crossfile = orig_expand
            ida_verify.webmap.attach = orig_attach
            ida_verify.verify_chain = orig_verify
        rec = ida_verify.load_store(os.path.join(work, "runs"), "eint").get("chn_integration") or {}
        chk.ok(calls["n"] == 1 and rec.get("state") == "done"
               and rec.get("done") is True and isinstance(rec.get("loop"), dict)
               and rec["loop"].get("round") == 1,
               "verify_and_store: 开启 g6.loop 时走 loop 路径并写回 loop 状态")
        chk.ok(isinstance(rec.get("loop"), dict)
               and rec["loop"].get("stopReason") == "done"
               and rec["loop"].get("active") is False,
               "verify_and_store: loop 最终状态落盘")
    finally:
        cleanup(work)


def case_g6_state_contract(chk: Checker) -> None:
    sliced = {"pseudocode": 'char s[64];\nsprintf(s, "%s.list%d", a1, v11);\n'}
    proof = ['sprintf(s, "%s.list%d", a1, v11);']
    metrics_yes = {
        "externalReachable": {"value": "yes", "why": "route", "evidence": proof},
        "controllable": {"value": "yes", "why": "no limit", "evidence": proof},
        "authStage": {"value": "pre-auth", "why": "no login check", "evidence": proof},
    }
    good = {
        "summary": "ok",
        "confidence": "high",
        "metrics": metrics_yes,
        "callChain": [{"id": "H1", "from": "http", "to": "sink",
                       "status": "proven", "evidence": proof}],
    }
    out = ida_verify._finalize(dict(good), sliced, require_chain=True)
    chk.ok(out["verdict"] == "triggerable" and out.get("chainVerified"),
           "G6 state: metrics 三值 yes/yes/pre-auth → verdict triggerable 且逐跳通过")
    bad = dict(good, metrics=dict(metrics_yes, controllable={"value": "no"}))
    out_bad = ida_verify._finalize(bad, sliced, require_chain=True)
    chk.ok(out_bad["verdict"] == "not_triggerable",
           "G6 state: controllable=no → not_triggerable")
    unk = dict(good, metrics=dict(metrics_yes, authStage={"value": "unknown"}))
    out_unk = ida_verify._finalize(unk, sliced, require_chain=True)
    chk.ok(out_unk["verdict"] == "unknown", "G6 state: 任一指标 unknown → unknown")
    open_chain = dict(good, callChain=[{"id": "H1", "status": "open", "evidence": []}])
    out_open = ida_verify._finalize(open_chain, sliced, require_chain=True)
    chk.ok(out_open["verdict"] == "unknown",
           "G6 state: callChain 有 open 边 → 不能声称 triggerable")

    loop = {"round": 2, "maxRounds": 16, "probesUsed": 1, "maxProbes": 80,
            "metrics": metrics_yes, "callChain": good["callChain"],
            "openQuestions": [{"id": "Q1", "text": "auth?", "status": "open"}],
            "results": [{"probeId": "p1", "text": "old"}, {"probeId": "p2", "text": "new"}],
            "lastProbeIds": ["p2"], "tried": []}
    pub = ida_verify._loop_public(loop)
    chk.ok(pub["state"]["metrics"]["externalReachable"]["value"] == "yes"
           and pub["state"]["openQuestions"][0]["id"] == "Q1"
           and "openGaps" not in pub,
           "G6 state: _loop_public 只带结构化 metrics/callChain/openQuestions")
    chk.ok([x["probeId"] for x in pub.get("evidenceIndex") or []] == ["p1", "p2"]
           and (pub["evidenceIndex"][0].get("excerpt") or "") == "old",
           "G6 state: evidenceIndex 带所有旧 probeId/摘录（不再只剩上轮）")
    rec = ida_verify._recent_results(loop)
    chk.ok([x["probeId"] for x in rec] == ["p2"],
           "G6 state: 下一轮只带 lastProbeIds 的原文（旧轮结果不重发）")
    chk.ok(ida_verify._metrics_resolved(metrics_yes)
           and not ida_verify._metrics_resolved(unk["metrics"]),
           "G6 state: metrics resolved 判定正确")
    focus_loop = dict(loop, metrics=unk["metrics"])
    chk.ok((ida_verify._loop_public(focus_loop).get("focus") or {}).get("mode") == "auth_only",
           "G6 state: reachable=yes + controllable=yes + auth unknown → auth_only focus")
    chk.ok(not ida_verify._loop_public(loop).get("focus"),
           "G6 state: 指标都确定后不再强制 auth_only")
    open_loop = dict(loop, callChain=[{"id": "H1", "status": "open", "evidence": []}])
    proven_loop = dict(loop, callChain=[{"id": "H1", "status": "proven",
                                          "evidence": ["strcpy(...)"]}])
    chk.ok(ida_verify._state_progress_sig(open_loop) !=
           ida_verify._state_progress_sig(proven_loop),
           "G6 state: callChain open→proven 算实质进展（不被 noNewEvidence 误杀）")
    handoff = dict(unk, callChain=[
        {"id": "H1", "status": "proven", "evidence": proof},
        {"id": "H2", "status": "open", "evidence": [], "why": "交给 G7 模拟确认"}],
        handoffReady=True, handoffWhy="入口到 sink 连贯，仅剩运行时假设")
    out_handoff = ida_verify._finalize(handoff, sliced, require_chain=True)
    chk.ok(out_handoff.get("verdict") == "unknown"
           and out_handoff.get("handoffReady") is True,
           "G6 handoff: verdict 仍 unknown，但链路连贯可交 G7")
    handoff_no = dict(bad, handoffReady=True, handoffWhy="不应交接")
    out_handoff_no = ida_verify._finalize(handoff_no, sliced, require_chain=True)
    chk.ok(out_handoff_no.get("handoffReady") is False,
           "G6 handoff: controllable=no 不允许交 G7")


def main() -> int:
    chk = Checker("g6_loop")
    case_closure_and_evidence(chk)
    case_probes(chk)
    case_loop_state_machine(chk)
    case_gate_done_contract(chk)
    case_verify_and_store_uses_loop(chk)
    case_g6_state_contract(chk)
    return chk.finish()


if __name__ == "__main__":
    raise SystemExit(main())
