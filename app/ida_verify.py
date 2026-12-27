"""用模型判断二进制链（IDA 调用点）到底能不能被外部输入触发。

静态交叉引用只证明“某函数调用了 strcpy/memmove/sscanf…”。是否真的能走到溢出，
要回答：参数从哪来（HTTP 字段？配置？记录头？）、有没有长度/边界检查、
调用链在 HTTP 处理路径上还是启动/配置解析路径上。这些判断需要读伪代码的语义，
规则做不了，所以这里把 ida-facts 的伪代码 + 调用路径切给模型，让模型给出带证据引用的结论。

用法：
    python -m app.ida_verify --eid <eid> [--titles strcpy,memmove] [--limit 5] [--dry-run]
输出写 runs/<eid>/ida/trace-llm.json，并打印每条链的判定。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from app import g6_closure, g6_probes, ida_slices, llm, usage, webmap  # type: ignore
    from app.db import Database  # type: ignore
    from app.domain import parse_json  # type: ignore
    from app.runtime import Settings  # type: ignore
else:
    from . import g6_closure, g6_probes, ida_slices, llm, usage, webmap
    from .db import Database
    from .domain import parse_json
    from .runtime import Settings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRACE_FILE = "trace-llm.json"
_STORE_LOCK = threading.Lock()


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def trace_path(runs_dir: str, eid: str) -> str:
    return os.path.join(runs_dir, eid, "ida", TRACE_FILE)


def load_store(runs_dir: str, eid: str) -> dict:
    path = trace_path(runs_dir, eid)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def store_record(runs_dir: str, eid: str, chain_id: str, rec: dict,
                 merge: bool = False) -> dict:
    """原子写回 trace-llm.json 的单条记录（按路径锁 + tmp replace）。"""
    path = trace_path(runs_dir, eid)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _STORE_LOCK:
        store = load_store(runs_dir, eid)
        if merge and isinstance(store.get(chain_id), dict):
            merged = dict(store[chain_id])
            merged.update(rec)
            rec = merged
        store[chain_id] = rec
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(store, handle, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    return rec


class TraceOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    summary: str = ""
    verdict: str = "unknown"
    entryKind: str = "unknown"
    inputSource: str = ""
    lengthCheck: str = ""
    buffer: str = ""
    evidence: list[str] = Field(default_factory=list)
    reasoning: str = ""
    confidence: str = "low"
    # G6 loop contract (old single-round outputs omit done -> treated as done=true)
    done: bool = True
    probes: list[dict] = Field(default_factory=list)
    chain: list[dict] = Field(default_factory=list)
    roundGoal: str = ""
    metrics: dict = Field(default_factory=dict)
    callChain: list[dict] = Field(default_factory=list)
    openQuestions: list[dict] = Field(default_factory=list)
    newLeads: list[dict] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    stopReason: str = ""
    # G7 handoff: 静态链路已经连贯、可以交给模拟验证；不等于 verdict=triggerable。
    handoffReady: bool = False
    handoffWhy: str = ""


def _norm_verdict(value: str) -> str:
    v = str(value or "").strip().lower()
    if v in ("triggerable", "controllable", "yes", "true", "reachable", "可达", "可控"):
        return "triggerable"
    if v in ("not_triggerable", "not-triggerable", "uncontrollable", "no", "false",
             "infeasible", "不可控", "不可达", "not_controllable"):
        return "not_triggerable"
    return "unknown"


def _crossfile_corpus(cross: dict) -> str:
    """跨文件展开里可被证据引用的原文：调用点行 / 调用点原文窗口 / include 行 / 命令 / 配置行。"""
    parts: list[str] = []
    for item in cross.get("callers") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    for item in cross.get("includeSnippets") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    for item in cross.get("includes") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("ref") or ""))
    for item in cross.get("execTargets") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("cmd") or ""))
            parts.append(str(item.get("token") or ""))
            parts.append(str(item.get("binary") or ""))
    for item in cross.get("fileRefs") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    for item in cross.get("routing") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    return "\n".join(p for p in parts if p)


def _evidence_ok(evidence: list[str], sliced: dict, extra_text: str = "") -> list[str]:
    """检查模型引用的证据是否真的来自伪代码/调用路径/地址，返回未命中的项。

    可命中的来源：
    - 伪代码原文（去空白后做子串比对）
    - 切片的元数据：caller / callAddress / callerEa / directCallers / upstreamPaths
    - 任何 0x 地址，只要它出现在切片元数据或伪代码里
    """
    pseudo = str(sliced.get("pseudocode") or "")
    up_pseudo = "\n".join(
        str(item.get("pseudocode") or "")
        for item in (sliced.get("upstreamPseudocode") or [])
        if isinstance(item, dict))
    # 源码链（G6 全局溯源，sourceSlices）：可引用的原文 = head + snippet + 跨文件展开的原文
    src_text = (str(sliced.get("snippet") or "") + "\n" + str(sliced.get("head") or ""))
    cross = sliced.get("crossFile")
    if isinstance(cross, dict):
        src_text += "\n" + _crossfile_corpus(cross)
    web = sliced.get("webEntry")
    if isinstance(web, dict):
        src_text += "\n" + webmap.web_entry_corpus(web)
    corpus = pseudo + "\n" + src_text + "\n" + str(extra_text or "")
    flat = re.sub(r"\s+", "", corpus)
    meta = {k: v for k, v in sliced.items() if k not in ("pseudocode", "pseudocodeNote")}
    ref = re.sub(r"\s+", "", json.dumps(meta, ensure_ascii=False))
    # Evidence may quote a function returned by a probe, not only the initial
    # slice.  Probe outputs live in extra_text; their addresses must be valid
    # evidence too.
    addresses = {a.lower() for a in re.findall(r"0x[0-9a-fA-F]{3,}",
                                              corpus + " " + ref)}
    flat_loose = re.sub(r"[^0-9a-zA-Z_]", "", corpus).lower()
    up_loose = re.sub(r"[^0-9a-zA-Z_]", "", up_pseudo).lower()
    ref_loose = re.sub(r"[^0-9a-zA-Z_]", "", ref).lower()
    misses = []
    for item in evidence or []:
        e = str(item or "").strip()
        if not e:
            continue
        key = re.sub(r"\s+", "", e)
        if key and (key in flat or key in ref):
            continue
        # 允许模型加前缀（directCallers: / upstreamPaths: / callers:）或补 & 等上下文；
        # 去空白、去标点后再做子串比对。
        bare = re.sub(r"^(?:directCallers|callers|upstreamPaths|path)\s*[:：]\s*", "", e)
        loose = re.sub(r"[^0-9a-zA-Z_]", "", bare).lower()
        if len(loose) >= 12 and (loose in flat_loose or loose in up_loose):
            continue
        # 模型有时把元数据写成 "directCallers: a, b" / "upstreamPaths: a → b"：
        # 拆成词元后要求每个词元都真实出现在伪代码或切片元数据里。
        tokens = [t.lower() for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", bare)]
        if tokens and all(t in (flat_loose + ref_loose) for t in tokens):
            continue
        addrs = re.findall(r"0x[0-9a-fA-F]{3,}", e)
        if addrs and all(a.lower() in addresses for a in addrs):
            # func@0xaddr / func @0xaddr 形式：地址真实存在于事实包即可
            continue
        misses.append(e)
    return misses


def _make_context(eid: str, target: dict, chain: dict, sliced: dict,
                  closure: dict | None = None, loop: dict | None = None,
                  probe_results: list[dict] | None = None) -> dict:
    ctx = {
        "kind": "analysis.controllability",
        "phase": "tracing",
        "target": {k: target.get(k) for k in ("brand", "model", "version")},
        "chain": {
            "dedupKey": chain.get("dedup_key") or chain.get("dedupKey") or "",
            "title": chain.get("title", ""),
            "entryPoint": chain.get("entry_point") or chain.get("entryPoint", ""),
            "sink": chain.get("sink", ""),
            "steps": parse_json(chain.get("steps"), []),
            "evidence": parse_json(chain.get("evidence"), []),
            "confidence": chain.get("confidence", "low"),
            "notes": chain.get("notes", ""),
            "localAnalysis": _chain_local_analysis(chain),
        },
    }
    if str(sliced.get("kind") or "") == "source":
        ctx["sourceSlices"] = sliced
    else:
        ctx["idaSlices"] = sliced
    ctx["goal"] = ("G3 已判本地是否会写坏；这里只判断外部输入能否跨文件/跨边界"
                   "到达 chain.localAnalysis.pendingExternalInputs 或汇点；"
                   "逐跳给出跨边界证据，缺证据就 unknown 并写清 gaps。")
    if closure is not None:
        ctx["closure"] = closure
    if loop is not None:
        ctx["loop"] = loop
    if probe_results:
        ctx["probeResults"] = probe_results
    notes = str(chain.get("notes") or "").strip()
    if notes:
        ctx["rule"] = f"该链原始备注：{notes[:300]}"
    return ctx


def _chain_local_analysis(chain: dict) -> dict:
    """G3 留下的局部结论（raw row 的 local_analysis 是 JSON 文本）。"""
    if not isinstance(chain, dict):
        return {}
    raw = chain.get("localAnalysis")
    if not isinstance(raw, dict) or not raw:
        raw = parse_json(chain.get("local_analysis"), {}) or {}
    return raw if isinstance(raw, dict) else {}


def _ev_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        value = [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:8]:
        if isinstance(item, str):
            out.append(item[:500])
        elif isinstance(item, dict):
            quote = item.get("quote") or item.get("text") or item.get("evidence")
            if isinstance(quote, str):
                out.append(quote[:500])
    return out


def _truth_value(value) -> str:
    if isinstance(value, dict):
        value = value.get("value")
    s = str(value or "").strip().lower()
    if s in ("yes", "true", "1", "reachable", "controllable", "可达", "可控"):
        return "yes"
    if s in ("no", "false", "0", "unreachable", "uncontrollable", "不可达", "不可控"):
        return "no"
    return "unknown"


def _auth_stage(value) -> str:
    if isinstance(value, dict):
        value = value.get("value")
    s = str(value or "").strip().lower()
    if s in ("pre-auth", "preauth", "pre_auth", "none", "no-auth", "unauth",
             "认证前", "未授权", "无需认证"):
        return "pre-auth"
    if s in ("post-auth", "postauth", "post_auth", "auth", "认证后", "已认证"):
        return "post-auth"
    return "unknown"


def _normalize_metrics(raw) -> dict:
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict = {}
    for key in ("externalReachable", "controllable", "authStage"):
        item = raw.get(key)
        if isinstance(item, dict):
            value = item.get("value")
            why = item.get("why") or item.get("reason") or ""
            ev = _ev_list(item.get("evidence"))
        else:
            value, why, ev = item, "", []
        out[key] = {
            "value": _auth_stage(value) if key == "authStage" else _truth_value(value),
            "why": str(why or "")[:400],
            "evidence": ev,
        }
    return out


def _metrics_resolved(metrics) -> bool:
    if not isinstance(metrics, dict) or not metrics:
        return False
    return all(str((metrics.get(k) or {}).get("value") or "unknown") != "unknown"
               for k in ("externalReachable", "controllable", "authStage"))


def _verdict_from_metrics(metrics) -> str:
    if not isinstance(metrics, dict) or not metrics:
        return ""
    reach = str((metrics.get("externalReachable") or {}).get("value") or "unknown")
    ctrl = str((metrics.get("controllable") or {}).get("value") or "unknown")
    auth = str((metrics.get("authStage") or {}).get("value") or "unknown")
    if reach == "no" or ctrl == "no":
        return "not_triggerable"
    if reach == "yes" and ctrl == "yes" and auth in ("pre-auth", "post-auth"):
        return "triggerable"
    return "unknown"


def _normalize_call_chain(hops) -> list[dict]:
    if not isinstance(hops, list):
        return []
    out = []
    for idx, hop in enumerate(hops[:30]):
        if not isinstance(hop, dict):
            continue
        item = dict(hop)
        item.setdefault("id", f"H{idx + 1}")
        status = str(item.get("status") or "proven").strip().lower()
        item["status"] = status
        item["evidence"] = _ev_list(item.get("evidence"))
        out.append(item)
    return out


def _finalize(res: dict, sliced: dict, extra_text: str = "",
              require_chain: bool = False) -> dict:
    """规范化 verdict，并把证据不过关/低置信的结论降级为 unknown（不得提分）。"""
    res["verdict"] = _norm_verdict(res.get("verdict"))
    hv = res.get("handoffReady")
    res["handoffReady"] = (hv.strip().lower() in ("1", "true", "yes", "y")
                           if isinstance(hv, str) else bool(hv))
    res["handoffWhy"] = str(res.get("handoffWhy") or "")[:800]
    metrics = _normalize_metrics(res.get("metrics"))
    if metrics:
        res["metrics"] = metrics
        derived = _verdict_from_metrics(metrics)
        if derived and derived != res["verdict"]:
            res["modelVerdict"] = res["verdict"]
            res["verdict"] = derived
    if not res.get("chain") and isinstance(res.get("callChain"), list):
        res["chain"] = res["callChain"]
    if isinstance(res.get("callChain"), list):
        res["callChain"] = _normalize_call_chain(res["callChain"])
    if not res.get("evidence") and isinstance(res.get("chain"), list):
        collected: list = []
        for hop in res["chain"]:
            if isinstance(hop, dict):
                collected.extend(_ev_list(hop.get("evidence")))
        for metric in (metrics or {}).values():
            if isinstance(metric, dict):
                collected.extend(_ev_list(metric.get("evidence")))
        if collected:
            res["evidence"] = collected[:8]
    res["misses"] = _evidence_ok(res.get("evidence") or [], sliced, extra_text)
    res["evidenceVerified"] = not res["misses"]
    conf = str(res.get("confidence") or "low").strip().lower()
    res["confidence"] = conf if conf in ("low", "medium", "high") else "low"
    if res["verdict"] in ("triggerable", "not_triggerable") and not res["evidenceVerified"]:
        res["rawVerdict"] = res["verdict"]
        res["verdict"] = "unknown"
        res["downgraded"] = "证据核对未通过，降为证据不足"
    elif res["verdict"] == "triggerable" and res["confidence"] == "low":
        res["rawVerdict"] = "triggerable"
        res["verdict"] = "unknown"
        res["downgraded"] = "triggerable 但置信为 low，降为证据不足"
    if require_chain:
        hops = res.get("chain")
        hops = hops if isinstance(hops, list) else []
        chain_misses: list[str] = []
        if not hops:
            chain_misses.append("chain 为空")
        for i, hop in enumerate(hops):
            if not isinstance(hop, dict):
                chain_misses.append(f"chain[{i}] 不是对象")
                continue
            status = str(hop.get("status") or "proven").strip().lower()
            if status in ("open", "unknown", "blocked", "hypothesis", "unproven"):
                chain_misses.append(f"chain[{i}] 未证明（{status}）")
                continue
            ev = hop.get("evidence") or []
            if isinstance(ev, str):
                ev = [ev]
            if not ev:
                chain_misses.append(f"chain[{i}] 缺少 evidence")
                continue
            for miss in _evidence_ok(ev, sliced, extra_text):
                chain_misses.append(f"chain[{i}]: {miss}")
        res["chainMisses"] = chain_misses
        res["chainVerified"] = bool(hops) and not chain_misses
        if res["verdict"] == "triggerable" and not res["chainVerified"]:
            res["rawVerdict"] = "triggerable"
            res["verdict"] = "unknown"
            res["downgraded"] = res.get("downgraded") or "chain 逐跳证据不完整，降为证据不足"
    if res.get("handoffReady"):
        hops = res.get("callChain") or []
        reach = str((metrics.get("externalReachable") or {}).get("value") or "unknown")
        ctrl = str((metrics.get("controllable") or {}).get("value") or "unknown")
        has_proven = any(isinstance(h, dict) and str(h.get("status") or "") == "proven"
                         for h in hops)
        if (not hops or not has_proven or reach == "no" or ctrl == "no"
                or res.get("verdict") == "not_triggerable"):
            res["handoffReady"] = False
            res["handoffRejected"] = (
                "handoff 需要非空 callChain 且有 proven 跳，且 reachable/controllable 不能为 no")
    return res


def verify_chain(settings, eid: str, target: dict, chain: dict, sliced: dict,
                 closure: dict | None = None, loop: dict | None = None,
                 probe_results: list[dict] | None = None, extra_text: str = "",
                 require_chain: bool = False) -> dict:
    ctx = _make_context(eid, target, chain, sliced, closure=closure,
                        loop=loop, probe_results=probe_results)
    fallback_out = {
        "summary": "材料不足：伪代码/调用路径缺失，无法判断可控性",
        "verdict": "unknown", "entryKind": sliced.get("entryHint", "unknown"),
        "inputSource": "", "lengthCheck": "", "buffer": "", "evidence": [],
        "reasoning": "切不出伪代码或上溯路径", "confidence": "low",
        "done": True,
    }
    res = llm.run_task(
        settings, "analysis.controllability", "controllability", ctx,
        lambda: fallback_out, schema=TraceOut,
        limit=int(loop_cfg(settings).get("contextChars") or 120000)
        if closure is not None else 30000,
        meta={"eid": eid, "taskId": str(chain.get("id") or "")},
    )
    if not isinstance(res, dict):
        res = fallback_out
    return _finalize(res, sliced, extra_text=extra_text, require_chain=require_chain)


def loop_cfg(settings) -> dict:
    """Read the g6.loop settings with safe defaults (enabled defaults to False)."""
    raw = ((settings.data.get("g6") or {}).get("loop") or {}) if settings else {}

    def num(name: str, default: int, minimum: int = 0) -> int:
        try:
            return max(minimum, int(raw.get(name, default)))
        except (TypeError, ValueError):
            return default

    return {
        "enabled": bool(raw.get("enabled", False)),
        "maxRounds": num("maxRounds", 16, 1),
        "maxProbes": num("maxProbes", 80, 0),
        "wallSec": num("wallSec", 600, 1),
        "maxProbesPerRound": num("maxProbesPerRound", 6, 1),
        "maxConsecutiveNoNew": num("maxConsecutiveNoNew", 3, 1),
        "maxIdaFunc": num("maxIdaFunc", 120, 0),
        "contextChars": num("contextChars", 120000, 20000),
    }


def _g6_focus(loop: dict) -> dict:
    """当可达/可控都 yes 但 auth 未定时，剩余轮次只准查认证。"""
    metrics = loop.get("metrics") if isinstance(loop.get("metrics"), dict) else {}
    def val(key: str) -> str:
        item = metrics.get(key)
        if isinstance(item, dict):
            return str(item.get("value") or "unknown")
        return str(item or "unknown")
    if val("externalReachable") == "yes" and val("controllable") == "yes" \
            and val("authStage") == "unknown":
        return {"mode": "auth_only",
                "message": "externalReachable=yes 且 controllable=yes，只剩 authStage=unknown；"
                           "本轮 roundGoal 与 probes 只能查鉴权/认证前-认证后，不要重开其他问题。"}
    return {}


def _state_progress_sig(loop: dict) -> str:
    """G6 实质进展的签名：metrics 值 / callChain 状态与证据 / openQuestions 状态。

    旧逻辑只用“探针结果是否是新 hash”判断进展；模型用 read_evidence 复核旧
    证据、同时把 callChain 从 open 改成 proven 时会被误判为 noNewEvidence。
    """
    metrics = loop.get("metrics") if isinstance(loop.get("metrics"), dict) else {}
    mvals = {}
    for key in ("externalReachable", "controllable", "authStage"):
        item = metrics.get(key)
        mvals[key] = str(item.get("value") if isinstance(item, dict) else item or "unknown")
    chain = []
    for h in loop.get("callChain") or []:
        if not isinstance(h, dict):
            continue
        ev = tuple(str(x) for x in (h.get("evidence") or []) if isinstance(x, (str, int, float)))
        chain.append((str(h.get("id") or ""), str(h.get("status") or ""), ev))
    chain.sort(key=lambda x: x[0])
    questions = []
    for q in loop.get("openQuestions") or []:
        if not isinstance(q, dict):
            continue
        questions.append((str(q.get("id") or ""), str(q.get("status") or "")))
    questions.sort(key=lambda x: x[0])
    return json.dumps({"metrics": mvals, "callChain": chain,
                       "openQuestions": questions}, ensure_ascii=False, sort_keys=True)


def _loop_public(loop: dict) -> dict:
    """Compact per-round state card sent to the LLM (no full probe texts here)."""
    return {
        "round": int(loop.get("round") or 1),
        "maxRounds": int(loop.get("maxRounds") or 3),
        "probesUsed": int(loop.get("probesUsed") or 0),
        "maxProbes": int(loop.get("maxProbes") or 10),
        "remainingProbes": max(0, int(loop.get("maxProbes") or 10)
                              - int(loop.get("probesUsed") or 0)),
        "maxProbesPerRound": int(loop.get("maxProbesPerRound") or 5),
        "idaFuncUsed": int(loop.get("idaFuncUsed") or 0),
        "maxIdaFunc": int(loop.get("maxIdaFunc") or 0),
        "lastRound": bool(loop.get("round", 1) >= loop.get("maxRounds", 3)),
        "roundGoal": str(loop.get("roundGoal") or ""),
        "focus": _g6_focus(loop),
        "warnings": list(loop.get("warnings") or []),
        "state": {
            "metrics": loop.get("metrics") or {},
            "callChain": loop.get("callChain") or [],
            "openQuestions": loop.get("openQuestions") or [],
        },
        "newLeads": list(loop.get("leads") or []),
        "evidenceIndex": _evidence_index(loop),
        "tried": [{"op": t.get("op"), "args": t.get("args")}
                  for t in (loop.get("tried") or [])][-20:],
    }


def _loop_text(closure: dict | None, loop: dict) -> str:
    """完整证据语料（给 _evidence_ok 用，不直接塞进下一轮上下文）。"""
    parts = [g6_closure.closure_corpus(closure)]
    for result in loop.get("results") or []:
        txt = g6_probes.probe_text(result)
        if txt:
            parts.append(txt)
    return "\n".join(p for p in parts if p)


def _recent_results(loop: dict) -> list[dict]:
    """Only the last round's probe results are shown to the model."""
    ids = set(str(x) for x in (loop.get("lastProbeIds") or []))
    if not ids:
        return []
    return [r for r in (loop.get("results") or [])
            if str(r.get("probeId") or "") in ids]


def _evidence_index(loop: dict, max_chars: int = 400, max_items: int = 80) -> list[dict]:
    """长期证据卡：每一轮都发，让模型记得自己早先查到过什么。

    只放短摘录（默认 400 字），而不是完整 tool result；完整原文仍在
    loop.results 做 evidence 验证。需要全文可以用 read_evidence 取回。
    """
    out: list[dict] = []
    for result in (loop.get("results") or [])[-max_items:]:
        if not isinstance(result, dict):
            continue
        text = g6_probes.probe_text(result).strip()
        entry = {
            "probeId": str(result.get("probeId") or ""),
            "op": str(result.get("op") or ""),
            "args": result.get("args") or {},
            "status": str(result.get("status") or ""),
            "chars": len(text),
        }
        if text:
            entry["excerpt"] = text[:max_chars] + (" …" if len(text) > max_chars else "")
        err = str(result.get("error") or "")
        if err:
            entry["error"] = err[:240]
        out.append(entry)
    return out


def _probe_key(probe: dict) -> str:
    args = probe.get("args") if isinstance(probe.get("args"), dict) else {}
    try:
        blob = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    except TypeError:
        blob = str(args)
    return str(probe.get("op") or "") + "|" + blob


def _new_loop(cfg: dict) -> dict:
    return {
        "active": True,
        "round": 1,
        "maxRounds": cfg["maxRounds"],
        "probesUsed": 0,
        "maxProbes": cfg["maxProbes"],
        "startedAt": _now(),
        "updatedAt": _now(),
        "updatedEpoch": time.time(),
        "elapsedMs": 0,
        "probes": [],
        "results": [],
        "tried": [],
        "seenDigests": [],
        "noNewRounds": 0,
        "gaps": [],
        "chain": [],
        "callChain": [],
        # 第一轮为空：旧格式/旧测试的响应没有 metrics 时按原路径结束；
        # 新 prompt 每轮都会返回 metrics，然后才算“还有 unknown 未决”。
        "metrics": {},
        "openQuestions": [],
        "roundGoal": "",
        "lastProbeIds": [],
        "warnings": [],
        "leads": [],
        "stopReason": "",
        "idaFuncUsed": 0,
        "nextProbeSeq": 1,
    }


def _merge_leads(loop: dict, res: dict) -> None:
    """Remember newly discovered leads across loop rounds (deduplicated)."""
    raw = res.get("newLeads") if isinstance(res.get("newLeads"), list) else []
    bucket = loop.setdefault("leads", [])
    seen = set()
    for lead in bucket:
        try:
            seen.add(json.dumps(lead, ensure_ascii=False, sort_keys=True, default=str))
        except TypeError:
            seen.add(str(lead))
    for lead in raw[:20]:
        if not isinstance(lead, (dict, str)):
            continue
        try:
            key = json.dumps(lead, ensure_ascii=False, sort_keys=True, default=str)
        except TypeError:
            key = str(lead)
        if key in seen:
            continue
        seen.add(key)
        bucket.append(lead)
    loop["leads"] = bucket[-50:]


def _merge_round_state(loop: dict, res: dict) -> None:
    """Apply the model's structured progress state (metrics/callChain/questions)."""
    metrics = _normalize_metrics(res.get("metrics"))
    if metrics:
        loop["metrics"] = metrics
    hops = res.get("callChain")
    if not isinstance(hops, list) or not hops:
        hops = res.get("chain")
    if isinstance(hops, list):
        loop["callChain"] = _normalize_call_chain(hops)
        loop["chain"] = loop["callChain"]
    raw_questions = res.get("openQuestions")
    if isinstance(raw_questions, list):
        normalized = []
        for i, q in enumerate(raw_questions[:20]):
            if isinstance(q, str):
                normalized.append({"id": f"Q{i + 1}", "text": q[:400], "status": "open"})
            elif isinstance(q, dict):
                item = dict(q)
                item.setdefault("id", f"Q{i + 1}")
                item["status"] = str(item.get("status") or "open").lower()
                normalized.append(item)
        loop["openQuestions"] = normalized
    if isinstance(res.get("gaps"), list):
        loop["gaps"] = [str(x)[:500] for x in res["gaps"][:20]]
    elif loop.get("openQuestions"):
        loop["gaps"] = [str(q.get("text") or q.get("id") or "")[:500]
                        for q in loop["openQuestions"]]
    if res.get("roundGoal"):
        loop["roundGoal"] = str(res["roundGoal"])[:300]


def _unknown_stop(last: dict | None, reason: str, loop: dict,
                  sliced: dict, extra_text: str) -> dict:
    res = dict(last or {})
    res["done"] = True
    res["verdict"] = "unknown"
    res["confidence"] = "low"
    res["stopReason"] = reason
    res["summary"] = ("G6 loop 停止（%s），现有证据不足以闭环" % reason)[:180]
    gaps = list(res.get("gaps") or [])
    gaps.append("loop 停止原因: " + reason)
    res["gaps"] = gaps
    return _finalize(res, sliced, extra_text=extra_text, require_chain=False)


def _finish_loop(res: dict, loop: dict, sliced: dict, extra_text: str,
                 stop_reason: str = "") -> dict:
    loop["active"] = False
    loop["stopReason"] = stop_reason or str(res.get("stopReason") or "done")
    loop["updatedAt"] = _now()
    loop["updatedEpoch"] = time.time()
    res["done"] = True
    res["state"] = "done"
    res["stopReason"] = loop["stopReason"]
    res["loop"] = loop
    res["newLeads"] = list(loop.get("leads") or res.get("newLeads") or [])
    res["at"] = _now()
    return res


def _run_loop(settings, eid: str, target: dict, chain: dict, sliced: dict,
              closure: dict, cfg: dict, runs_dir: str) -> dict:
    """Per-chain G6 loop state machine.

    State is persisted in trace-llm.json after every round.  A crashed worker
    can be resumed from ``loop.active == true`` without replaying old probes.
    """
    chain_id = str(chain.get("id") or "")
    prev = load_store(runs_dir, eid).get(chain_id) or {}
    prev_loop = prev.get("loop") if isinstance(prev.get("loop"), dict) else {}
    resuming = (str(prev.get("state") or "") == "running"
                and bool(prev_loop.get("active")))
    loop = dict(prev_loop) if resuming else _new_loop(cfg)
    loop["maxRounds"] = cfg["maxRounds"]
    loop["maxProbes"] = cfg["maxProbes"]
    loop["maxProbesPerRound"] = cfg["maxProbesPerRound"]
    loop["maxIdaFunc"] = cfg["maxIdaFunc"]
    if not resuming:
        store_record(runs_dir, eid, chain_id, {
            "state": "running", "done": False, "loop": loop,
            "title": str(chain.get("title") or ""), "at": _now(),
        }, merge=False)

    t0 = time.monotonic()
    base_elapsed = float(loop.get("elapsedMs") or 0) / 1000.0
    last_res: dict | None = None
    while True:
        elapsed = base_elapsed + (time.monotonic() - t0)
        if elapsed >= cfg["wallSec"]:
            final = _unknown_stop(last_res, "wallTime", loop, sliced,
                                  _loop_text(closure, loop))
            return _finish_loop(final, loop, sliced, _loop_text(closure, loop), "wallTime")

        round_no = int(loop.get("round") or 1)
        last_round = round_no >= cfg["maxRounds"]
        loop["round"] = round_no
        loop["lastRound"] = last_round
        loop["updatedAt"] = _now()
        loop["updatedEpoch"] = time.time()
        extra_text = _loop_text(closure, loop)
        loop_ctx = _loop_public(loop)
        state_sig = _state_progress_sig(loop)
        res = verify_chain(
            settings, eid, target, chain, sliced,
            closure=closure, loop=loop_ctx,
            probe_results=_recent_results(loop),
            extra_text=extra_text, require_chain=True,
        )
        last_res = res
        _merge_leads(loop, res)
        _merge_round_state(loop, res)
        state_changed = _state_progress_sig(loop) != state_sig
        metrics_open = (bool(loop.get("metrics"))
                        and not _metrics_resolved(loop.get("metrics")))
        if res.get("handoffReady") and res.get("verdict") == "unknown":
            return _finish_loop(res, loop, sliced, extra_text, "handoff")
        if bool(res.get("done", True)) and not (metrics_open and not last_round):
            return _finish_loop(res, loop, sliced, extra_text, "done")

        if last_round:
            final = _unknown_stop(res, "maxRounds", loop, sliced, extra_text)
            return _finish_loop(final, loop, sliced, extra_text, "maxRounds")

        raw_probes = res.get("probes")
        probes = raw_probes if isinstance(raw_probes, list) else []
        probes = probes[:cfg["maxProbesPerRound"]]
        remaining = max(0, cfg["maxProbes"] - int(loop.get("probesUsed") or 0))
        tried = {_probe_key(t) for t in (loop.get("tried") or [])
                 if isinstance(t, dict)}
        accepted: list[dict] = []
        for probe in probes:
            if not isinstance(probe, dict):
                continue
            op = str(probe.get("op") or "")
            if op not in g6_probes.ALLOWED_OPS and op != "read_evidence":
                continue
            args = probe.get("args") if isinstance(probe.get("args"), dict) else {}
            normalized = {"op": op, "args": args,
                          "why": str(probe.get("why") or ""),
                          "gap": str(probe.get("gap") or "")}
            key = _probe_key(normalized)
            if key in tried:
                continue
            if (op == "ida_func" and cfg["maxIdaFunc"] > 0
                    and int(loop.get("idaFuncUsed") or 0) >= cfg["maxIdaFunc"]):
                continue
            if len(accepted) >= remaining:
                break
            accepted.append(normalized)
            tried.add(key)
        if not accepted:
            reason = "noValidProbes" if not probes else "duplicateOrBudget"
            # 不因模型重复提出旧探针就立刻判死：给它一次纠错机会，在下一轮把
            # “这些探针都试过，答案在 evidenceIndex”明确告诉它（最多 maxConsecutiveNoNew 次）。
            new_no = 0 if state_changed else int(loop.get("noNewRounds") or 0) + 1
            if not last_round and new_no < cfg["maxConsecutiveNoNew"]:
                shown = []
                for pp in probes[:cfg["maxProbesPerRound"]]:
                    if isinstance(pp, dict):
                        shown.append("%s %s" % (pp.get("op"), json.dumps(pp.get("args") or {},
                                                                            ensure_ascii=False)))
                loop["warnings"] = [
                    "上轮你提出的探针都已经试过或无效：%s。"
                    "不要再次提出相同 (op,args)；结果已经在 loop.evidenceIndex 里（需要全文用 read_evidence 查对应 probeId）。"
                    "请直接根据 evidenceIndex 更新 metrics/callChain/openQuestions，或只提出未试过的新探针。"
                    % ("、".join(shown[:6]) or "无")
                ]
                loop["noNewRounds"] = new_no
                loop["round"] = round_no + 1
                loop["elapsedMs"] = int((base_elapsed + (time.monotonic() - t0)) * 1000)
                loop["updatedAt"] = _now()
                loop["updatedEpoch"] = time.time()
                store_record(runs_dir, eid, chain_id, {
                    "state": "running", "done": False, "loop": loop,
                    "title": str(chain.get("title") or ""), "at": _now(),
                }, merge=False)
                continue
            final = _unknown_stop(res, reason, loop, sliced, extra_text)
            return _finish_loop(final, loop, sliced, extra_text, reason)

        loop["warnings"] = []
        any_new = False
        new_probe_ids: list[str] = []
        for probe in accepted:
            pid = f"p{int(loop.get('nextProbeSeq') or 1)}"
            loop["nextProbeSeq"] = int(loop.get("nextProbeSeq") or 1) + 1
            if probe["op"] == "read_evidence":
                wanted = str(probe["args"].get("probeId") or "").strip()
                source = next((rr for rr in (loop.get("results") or [])
                               if str(rr.get("probeId") or "") == wanted), None)
                if source:
                    result = {"probeId": pid, "op": "read_evidence",
                              "args": probe["args"], "why": probe["why"],
                              "status": "ok", "sourceProbeId": wanted,
                              "text": g6_probes.probe_text(source)}
                else:
                    result = {"probeId": pid, "op": "read_evidence",
                              "args": probe["args"], "why": probe["why"],
                              "status": "error", "error": "没有该 probeId: " + wanted,
                              "text": ""}
            else:
                result = g6_probes.execute_probe(
                    settings, eid, runs_dir, target or {}, sliced, probe,
                    probe_id=pid, timeout_sec=5.0,
                )
            text = g6_probes.probe_text(result).strip()
            digest = ""
            if text:
                digest = hashlib.sha1(
                    re.sub(r"\s+", " ", text).encode("utf-8", "replace")).hexdigest()
            new = bool(digest) and digest not in set(loop.get("seenDigests") or [])
            result["newEvidence"] = new
            if new:
                loop.setdefault("seenDigests", []).append(digest)
                any_new = True
            loop.setdefault("results", []).append(result)
            new_probe_ids.append(pid)
            loop.setdefault("probes", []).append({
                "probeId": pid, "round": round_no, "op": probe["op"],
                "args": probe["args"], "why": probe["why"], "gap": probe["gap"],
                "status": result.get("status"), "error": str(result.get("error") or "")[:300],
                "newEvidence": new,
            })
            loop.setdefault("tried", []).append({"op": probe["op"], "args": probe["args"]})
            loop["probesUsed"] = int(loop.get("probesUsed") or 0) + 1
            if probe["op"] == "ida_func":
                loop["idaFuncUsed"] = int(loop.get("idaFuncUsed") or 0) + 1

        loop["lastProbeIds"] = new_probe_ids
        progress = any_new or state_changed
        loop["noNewRounds"] = 0 if progress else int(loop.get("noNewRounds") or 0) + 1
        loop["round"] = round_no + 1
        loop["elapsedMs"] = int((base_elapsed + (time.monotonic() - t0)) * 1000)
        loop["updatedAt"] = _now()
        loop["updatedEpoch"] = time.time()
        store_record(runs_dir, eid, chain_id, {
            "state": "running", "done": False, "loop": loop,
            "title": str(chain.get("title") or ""), "at": _now(),
        }, merge=False)

        if (not progress
                and int(loop.get("noNewRounds") or 0) >= cfg["maxConsecutiveNoNew"]):
            final = _unknown_stop(res, "noNewEvidence", loop, sliced,
                                  _loop_text(closure, loop))
            return _finish_loop(final, loop, sliced, _loop_text(closure, loop),
                                "noNewEvidence")


def verify_and_store(settings, eid: str, target: dict, chain_row: dict,
                     runs_dir: str, facts: dict | None = None) -> dict:
    """对单条链做全局溯源并原子写回 trace-llm.json（G6 任务 / 人工按钮共用）。

    - `ida:` 链：IDA 切片（伪代码 + 上游调用者 + upstreamPseudocode）
    - 其它（`src:` 源码链）：源码切片（文件头 + 汇点前后片段），见 ida_slices.slice_source
    """
    chain = dict(chain_row)
    chain["steps"] = parse_json(chain.get("steps"), [])
    is_ida = str(chain.get("dedup_key") or "").startswith("ida:")
    slug = ida_slices.slug_from_key(chain.get("dedup_key") or "") if is_ida else ""
    sliced: dict = {}
    auto_info: dict = {}
    if is_ida:
        if facts is None:
            facts = ida_slices.find_facts(runs_dir, eid, slug) or {}
        sliced = ida_slices.slice_chain(facts, chain) if facts else {}
        facts, sliced, auto_info = _ensure_upstream_pseudo(
            settings, eid, target or {}, runs_dir, facts, chain, sliced, slug)
    else:
        chain["entryPoint"] = chain.get("entry_point") or ""
        sliced = ida_slices.slice_source(chain, target or {})
        sliced = ida_slices.expand_crossfile(sliced, chain, target or {})
    local_analysis = _chain_local_analysis(chain)
    if local_analysis and isinstance(sliced, dict):
        # G6 context shows it in chain.localAnalysis; keep it inside slices too
        # so evidence quoted from G3 (e.g. the local buffer check line) is a
        # legitimate quote for _evidence_ok().
        sliced["localAnalysis"] = local_analysis
    if sliced:
        try:
            sliced = webmap.attach(sliced, chain, target or {})
        except Exception:  # noqa: BLE001 - web 入口采集失败不影响已有材料
            pass
    has_context = bool(is_ida and (sliced.get("pseudocode") or sliced.get("upstreamPaths")))
    if not is_ida:
        has_context = bool(sliced.get("snippet"))
    if not has_context:
        res = {
            "summary": "材料不足：解不出伪代码/调用路径/源码片段，无法判断可控性",
            "verdict": "unknown", "entryKind": "unknown",
            "inputSource": "", "lengthCheck": "", "buffer": "", "evidence": [],
            "reasoning": "切不出伪代码、上溯路径或源码片段", "confidence": "low",
            "misses": [], "evidenceVerified": False, "done": True,
        }
    else:
        lcfg = loop_cfg(settings)
        if lcfg["enabled"]:
            closure = g6_closure.build_closure(target or {}, chain, sliced, facts or None)
            res = _run_loop(settings, eid, target or {}, chain, sliced,
                            closure, lcfg, runs_dir)
        else:
            res = verify_chain(settings, eid, target, chain, sliced)
    res["title"] = str(chain.get("title") or "")
    res["at"] = _now()
    res["state"] = "done"
    if auto_info:
        res["autoDecompile"] = auto_info
    store_record(runs_dir, eid, str(chain_row.get("id") or ""), res)
    return res


def record_state(runs_dir: str, eid: str, chain_id: str, state: str,
                 error: str = "") -> dict:
    """写入 running/error 状态（保留上一次成功判定字段，便于失败时不全丢）。"""
    rec = {"state": state, "at": _now()}
    if error:
        rec["error"] = error[:500]
    if state == "running":
        rec["startedAt"] = rec["at"]
    return store_record(runs_dir, eid, chain_id, rec, merge=True)


# ---------------------------------------------------------- G6 按需反编译（补上游伪代码）

AUTO_FOCUS_FILE = "auto-focus.json"
_AUTO_LOCK = threading.Lock()


def _facts_path(runs_dir: str, eid: str, slug: str = "") -> str:
    base = os.path.join(runs_dir, eid, "ida")
    folder = os.path.join(base, slug) if slug else base
    for name in ("ida-facts-new.json", "ida-facts.json"):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return ""


def _auto_focus_path(runs_dir: str, eid: str, slug: str = "") -> str:
    base = os.path.join(runs_dir, eid, "ida")
    folder = os.path.join(base, slug) if slug else base
    return os.path.join(folder, AUTO_FOCUS_FILE)


def _load_auto_focus(runs_dir: str, eid: str, slug: str = "") -> dict:
    path = _auto_focus_path(runs_dir, eid, slug)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_auto_focus(runs_dir: str, eid: str, data: dict, slug: str = "") -> None:
    path = _auto_focus_path(runs_dir, eid, slug)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _missing_upstream_pseudo(facts: dict, sliced: dict) -> list[str]:
    """切片路径上出现、facts 里有该函数、却还没有伪代码的上游函数名（去重保序）。"""
    by_name = {str(f.get("name") or ""): f for f in (facts.get("functions") or [])}
    have_up = {str(item.get("fn") or "").lower()
               for item in (sliced.get("upstreamPseudocode") or [])
               if isinstance(item, dict)}
    out: list[str] = []
    for path in sliced.get("upstreamPaths") or []:
        for node in path or []:
            name = str(node or "").replace("[函数指针表]", "").strip()
            if not name or name in out or name.lower() in have_up:
                continue
            item = by_name.get(name)
            if item is None:
                continue
            if str(item.get("pseudocode") or "").strip():
                continue
            out.append(name)
    return out


def _ensure_upstream_pseudo(settings, eid: str, target: dict, runs_dir: str,
                            facts: dict, chain: dict, sliced: dict,
                            slug: str = "") -> tuple[dict, dict, dict]:
    """G6 发现上游函数缺伪代码 → 按需调 IDA 只反编译这些函数（不重跑 collect）。

    有上限与去重（auto-focus.json 记已尝试过的函数，失败的不再反复重试）。
    返回 (facts, sliced, info)；info 为空表示没触发。失败不抛异常、不阻断判定。
    """
    cfg = settings.data.get("g6") or {}
    if not bool(cfg.get("autoDecompile", True)):
        return facts, sliced, {}
    if not facts or not sliced:
        return facts, sliced, {}
    missing = _missing_upstream_pseudo(facts, sliced)
    if not missing:
        return facts, sliced, {}
    max_todo = int(cfg.get("maxAutoFocus", 20) or 20)
    binary = str(facts.get("input") or target.get("binary_path")
                 or target.get("binaryPath") or "").strip()
    facts_path = _facts_path(runs_dir, eid, slug)
    if not binary or not facts_path:
        return facts, sliced, {}
    from . import ida_bridge
    with _AUTO_LOCK:
        af = _load_auto_focus(runs_dir, eid, slug)
        tried = {str(x) for x in (af.get("tried") or [])}
        todo = [m for m in missing if m not in tried][:max_todo]
        if not todo:
            return facts, sliced, {}
        try:
            result = ida_bridge.IdaService(settings, ida_bridge.PRODUCT_ROOT).decompile_focus(
                binary, facts_path, todo)
        except Exception as error:  # noqa: BLE001 - 按需反编译失败不影响已有判定材料
            af["tried"] = sorted(tried | set(todo))
            af["at"] = _now()
            af["lastError"] = str(error)[:300]
            try:
                _save_auto_focus(runs_dir, eid, af, slug)
            except OSError:
                pass
            return facts, sliced, {"tried": todo, "added": [], "error": str(error)[:300]}
        fresh = ida_slices.find_facts(runs_dir, eid, slug)
        added = [str(x) for x in (result.get("added") or [])]
        af["tried"] = sorted(tried | set(todo))
        af["added"] = sorted(set(af.get("added") or []) | set(added))
        af["at"] = _now()
        try:
            _save_auto_focus(runs_dir, eid, af, slug)
        except OSError:
            pass
        if fresh and added:
            new_sliced = ida_slices.slice_chain(fresh, chain)
            if new_sliced.get("pseudocode") or new_sliced.get("upstreamPaths"):
                return fresh, new_sliced, {"tried": todo, "added": added, "at": af["at"]}
        return facts, sliced, {"tried": todo, "added": added, "at": af["at"]}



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
    ap.add_argument("--settings", default=os.path.join(ROOT, "settings.json"))
    ap.add_argument("--titles", default="", help="逗号分隔的标题子串过滤")
    ap.add_argument("--ids", default="", help="逗号分隔的链 id")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=1,
                    help="并发条数（G6 引擎走 LangGraph Send 扇出；CLI 用线程池模拟同一并发）")
    ap.add_argument("--dry-run", action="store_true", help="只打印切片大小，不调模型")
    ap.add_argument("--skip-existing", action="store_true", help="已有 verdict 的链不再调用模型")
    ap.add_argument("--all", action="store_true", help="除 ida: 链外也包含 src: 源码链")
    args = ap.parse_args()

    settings = Settings(args.settings)
    db = Database(os.path.join(args.data_dir, "oracle.db"))
    usage.configure(db)  # 独立脚本没有 Engine：手动绑定，否则用量只进内存缓存、进程退出即丢
    target = db.one(
        "SELECT t.* FROM targets t JOIN engagements e ON e.target_id = t.id WHERE e.id = ?",
        (args.eid,)) or {}
    facts = ida_slices.find_facts(args.runs_dir, args.eid)
    facts_cache: dict[str, dict | None] = {"": facts}

    def facts_for(dedup_key: str) -> dict | None:
        key = ida_slices.slug_from_key(dedup_key)
        if key not in facts_cache:
            facts_cache[key] = ida_slices.find_facts(args.runs_dir, args.eid, key)
        return facts_cache[key]

    if args.all:
        rows = db.query(
            "SELECT * FROM chains WHERE engagement_id = ? "
            "AND (dedup_key LIKE 'ida:%' OR dedup_key LIKE 'src:%') ORDER BY title",
            (args.eid,))
    else:
        if not facts and not ida_slices.facts_slugs(args.runs_dir, args.eid):
            print("没有找到 ida-facts.json")
            return 2
        rows = db.query(
            "SELECT * FROM chains WHERE engagement_id = ? AND dedup_key LIKE 'ida:%' "
            "ORDER BY title", (args.eid,))
    ids = {x.strip() for x in args.ids.split(",") if x.strip()}
    titles = [x.strip().lower() for x in args.titles.split(",") if x.strip()]
    picked = []
    for row in rows:
        if ids and row.get("id") not in ids:
            continue
        if titles and not any(t in str(row.get("title") or "").lower() for t in titles):
            continue
        picked.append(row)
    if args.limit > 0:
        picked = picked[: args.limit]

    out_path = trace_path(args.runs_dir, args.eid)
    store: dict = load_store(args.runs_dir, args.eid)

    def run_one(row: dict) -> list[str]:
        """处理一条链，返回要打印的行；结果当场原子写回 trace-llm.json（中断不丢已完成条）。"""
        out: list[str] = []
        cid = str(row.get("id") or "")
        if args.skip_existing and (store.get(cid) or {}).get("verdict") in (
                "triggerable", "not_triggerable", "unknown"):
            return out
        chain = dict(row)
        chain["steps"] = parse_json(row.get("steps"), [])
        is_ida = str(row.get("dedup_key") or "").startswith("ida:")
        slug = ida_slices.slug_from_key(row.get("dedup_key") or "") if is_ida else ""
        row_facts = facts_for(str(row.get("dedup_key") or "")) if is_ida else None
        if is_ida:
            if not row_facts:
                out.append(f"\n=== {row['title'][:80]}\n"
                           f"     跳过：没有 ida-facts.json（slug={slug or '-'}）")
                return out
            sliced = ida_slices.slice_chain(row_facts, chain)
            if not args.dry_run:
                row_facts, sliced, auto_info = _ensure_upstream_pseudo(
                    settings, args.eid, target or {}, args.runs_dir,
                    row_facts, chain, sliced, slug)
                facts_cache[slug] = row_facts
                if auto_info:
                    out.append(f"     按需反编译：tried={auto_info.get('tried')} "
                               f"added={auto_info.get('added')} error={auto_info.get('error')}")
        else:
            chain["entryPoint"] = chain.get("entry_point") or ""
            sliced = ida_slices.slice_source(chain, target or {})
            sliced = ida_slices.expand_crossfile(sliced, chain, target or {})
        if sliced:
            try:
                sliced = webmap.attach(sliced, chain, target or {})
            except Exception:  # noqa: BLE001 - web 入口采集失败不影响已有材料
                pass
        size = len(json.dumps(sliced, ensure_ascii=False))
        has_pseudo = bool(sliced.get("pseudocode"))
        out.append(f"\n=== {row['title'][:80]}")
        if is_ida:
            web = sliced.get("webEntry") or {}
            out.append(
                f"     caller={sliced.get('caller')} pseudoChars={len(sliced.get('pseudocode') or '')} "
                f"truncated={sliced.get('pseudocodeTruncated')} "
                f"paths={len(sliced.get('upstreamPaths') or [])} "
                f"entryHint={sliced.get('entryHint')} sliceBytes={size}"
                + (f" webRole={web.get('role')} webTarget={web.get('target')}" if web else ""))
            for path in (sliced.get("upstreamPaths") or [])[:3]:
                out.append("     path: " + " <- ".join(path))
            if args.dry_run:
                return out
            if not has_pseudo and not sliced.get("upstreamPaths"):
                out.append("     跳过：无伪代码、无调用路径")
                return out
        else:
            out.append(f"     file={sliced.get('file')} line={sliced.get('line')} "
                       f"lines={sliced.get('lineStart')}-{sliced.get('lineEnd')} "
                       f"guards={sliced.get('guards')} sliceBytes={size}")
            if args.dry_run:
                return out
            if not sliced.get("snippet"):
                out.append("     跳过：找不到源码文件/片段")
                return out
        try:
            if loop_cfg(settings)["enabled"]:
                res = verify_and_store(
                    settings, args.eid, target or {}, row, args.runs_dir,
                    facts=row_facts if is_ida else None)
            else:
                res = verify_chain(settings, args.eid, target, chain, sliced)
        except llm.LLMUnavailable as error:
            out.append(f"     LLM 不可用：{error}")
            rec = {"title": row["title"], "verdict": "unknown",
                   "state": "error", "error": str(error), "at": _now()}
            store[cid] = rec
            if not args.dry_run:
                store_record(args.runs_dir, args.eid, cid, rec)
            return out
        res["title"] = row["title"]
        res["at"] = _now()
        res["state"] = "done"
        store[cid] = res
        if not args.dry_run:
            store_record(args.runs_dir, args.eid, cid, res)
        out.append(f"     verdict={res['verdict']} entryKind={res.get('entryKind')} "
                   f"conf={res.get('confidence')} evidenceOK={res.get('evidenceVerified')}")
        out.append(f"     summary={res.get('summary')}")
        out.append(f"     inputSource={res.get('inputSource')} | "
                   f"lengthCheck={res.get('lengthCheck')}")
        out.append(f"     buffer={res.get('buffer')}")
        out.append(f"     evidence={res.get('evidence')}")
        if res.get("misses"):
            out.append(f"     misses={res.get('misses')}")
        return out

    print(f"候选链 {len(rows)} 条，选中 {len(picked)} 条（workers={max(1, args.workers)}）")
    if args.workers <= 1 or args.dry_run:
        for row in picked:
            lines = run_one(row)
            if lines:
                print("\n".join(lines))
    else:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = {pool.submit(run_one, row): row for row in picked}
            for fut in as_completed(futs):
                row = futs[fut]
                try:
                    lines = fut.result()
                except Exception as error:  # noqa: BLE001 - 单条失败不影响其余
                    print(f"\n=== {str(row.get('title') or '')[:80]}\n     异常：{error}")
                    continue
                if lines:
                    print("\n".join(lines))

    if not args.dry_run:
        print(f"\n已写入 {out_path}（{len(load_store(args.runs_dir, args.eid))} 条）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
