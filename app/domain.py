"""领域常量与纯函数：阶段、关卡、角色、评分标尺。

所有扣分/封顶规则都写在这里，引擎、报告、前端评分卡共用同一份口径。

【阅读定位】这个文件是"字典"，不用背，用到再查：
- PHASES / PHASE_LABEL：流水线七个阶段（intake→...→reporting→done）及中文名；
- GATES / GATE_BY_ID：G0~G5 六道关卡分别在哪个阶段之后查什么；
- clamp_score / clamp_score_v2 / grade_of：分数封顶（无代码≤40、未仿真≤85…）与等级；
- new_id / short_hash / parse_json / dump_json：各模块共用的小工具。
想改"阶段顺序 / 关卡文案 / 评分上限"来这儿。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone

APP_NAME = "Oracle"
APP_VERSION = "1.0.0"
TZ = timezone.utc


# ---------------------------------------------------------------- 时间与 ID

def now_iso() -> str:
    return datetime.now(TZ).astimezone().isoformat(timespec="seconds")


def now_ts() -> float:
    return time.time()


def new_id(prefix: str) -> str:
    # 3 字节熵在数百条 finding 时已出现重复（UNIQUE constraint failed），提到 8 字节。
    return f"{prefix}_{secrets.token_hex(8)}"


def short_hash(text: str, n: int = 12) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:n]


# ---------------------------------------------------------------- 阶段 / 关卡

# 【流水线顺序】只能按这个顺序推进：intake → recon → marking → analysis → judging → audit
# → reporting → done。engine.py 里的 NEXT_PHASE / GATE_OF_PHASE 与之一一对应。
PHASES = ["intake", "recon", "marking", "analysis", "judging", "audit",
          "tracing", "reporting", "done"]
PHASE_LABEL = {
    "intake": "建档",
    "recon": "侦察",
    "marking": "标记",
    "analysis": "分析",
    "judging": "评审",
    "audit": "审计",
    "tracing": "溯源",
    "reporting": "成文",
    "done": "已交付",
}

GATES = [
    {
        "id": "G0",
        "name": "目标建档",
        "detail": "品牌必填；型号/版本缺失会降低侦察精度",
        "after": "intake",
    },
    {
        "id": "G1",
        "name": "侦察交叉核对",
        "detail": "两份侦察报告 + 互相核对（含 3–5 条 FOFA 抽样）+ 冲突已裁决",
        "after": "recon",
    },
    {
        "id": "G2",
        "name": "覆盖与任务分解",
        "detail": "函数覆盖台账 + ≥1 条候选链 + 无重复任务 + marker 漏检审计完成",
        "after": "marking",
    },
    {
        "id": "G3",
        "name": "分析收敛",
        "detail": "所有候选链均有分析结论或明确阻塞原因（缺固件/缺源码要写清）",
        "after": "analysis",
    },
    {
        "id": "G4",
        "name": "评审打分",
        "detail": "每条链六维评分 + 环境保真度判定；≥60 分链双评审",
        "after": "judging",
    },
    {
        "id": "G5",
        "name": "三类审计",
        "detail": "侦察正确性、标记遗漏、分析真实性三审通过（无 fail）",
        "after": "audit",
    },
    {
        "id": "G6",
        "name": "上下文溯源",
        "detail": "≥ 阈值的 IDA 候选链做可控性溯源：有判定且证据核对通过；可触发链提为静态已验证并重评（未仿真封顶 85）",
        "after": "tracing",
    },
]
GATE_BY_ID = {g["id"]: g for g in GATES}
GATE_AFTER = {g["after"]: g for g in GATES}


# ---------------------------------------------------------------- 角色 / 任务

ROLE_LABEL = {
    "commander": "指挥官",
    "recon": "侦察",
    "marker": "标记",
    "analysis": "分析",
    "judger": "评审",
    "inspector": "监督",
    "env": "环境准备",
}

ROLE_COLOR = {
    "commander": "commander",
    "recon": "recon",
    "marker": "marker",
    "analysis": "analysis",
    "judger": "judger",
}

TASK_KIND_LABEL = {
    "recon.fofa": "指纹与暴露面",
    "recon.artifacts": "固件/源码盘点",
    "recon.cve": "漏洞与在野历史",
    "recon.binary": "二进制与 IDA 事实",
    "recon.binaryplan": "二进制选型（分析范围）",
    "recon.crosscheck": "交叉核对",
    "recon.resolve": "冲突裁决",
    "recon.followup": "补充侦察",
    "recon.authmap": "鉴权机制测绘",
    "env.qemu": "QEMU 仿真环境",
    "judge.audit.qemu": "QEMU 复现校验",
    "mark.plan": "覆盖台账与任务分解",
    "mark.audit": "漏检与矛盾审计",
    "analysis.trace": "源码传播链追踪",
    "analysis.verify": "情报链核验",
    "analysis.fix": "补证与复审",
    "analysis.controllability": "可控性溯源",
    "judge.score": "链路评分",
    "judge.audit.recon": "侦察审计",
    "judge.audit.marker": "标记审计",
    "judge.audit.analysis": "分析审计",
    "report.build": "报告编排",
    "gap.round": "补漏轮",
}

TASK_STATUS = ["queued", "running", "blocked", "done", "failed", "cancelled"]
CHAIN_STATUS = ["candidate", "verified", "verified-static", "rejected", "patched", "infeasible", "duplicate"]
CHAIN_STATUS_LABEL = {
    "candidate": "候选",
    "verified": "已验证（实机）",
    "verified-static": "静态已验证",
    "rejected": "已否决",
    "patched": "已被补丁覆盖",
    "infeasible": "不可达",
    "duplicate": "重复",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ---------------------------------------------------------------- 评分标尺

SCORE_DIMENSIONS = [
    {"key": "reachability", "label": "可达性", "max": 25,
     "desc": "入口是否真实可达、是否需要认证、触发前置条件"},
    {"key": "controllability", "label": "输入可控性", "max": 20,
     "desc": "攻击者能否控制关键字节，传播过程中是否被截断/改写"},
    {"key": "bypass", "label": "过滤绕过", "max": 15,
     "desc": "现存过滤能否绕过；是否是对已修补 CVE 的有效绕过"},
    {"key": "exploitability", "label": "利用与影响", "max": 15,
     "desc": "汇点危险度（命令执行/反序列化/内存破坏）与稳定性"},
    {"key": "fidelity", "label": "环境保真度", "max": 15,
     "desc": "是否有仿真/实机复现；静态推断的确定性"},
    {"key": "novelty", "label": "历史新颖度", "max": 10,
     "desc": "与既有 CVE/KEV/在野利用的重叠程度"},
]
SCORE_MAX = sum(d["max"] for d in SCORE_DIMENSIONS)  # 100

CAP_RULES = [
    {
        "id": "no_code",
        "cap": 40,
        "label": "无代码/固件证据（仅公开情报或猜测）",
        "detail": "证据全部来自 NVD/FOFA/厂商公告，没有 file:line 或二进制偏移，无法证明传播链真实存在。",
    },
    {
        "id": "no_emulation",
        "cap": 85,
        "label": "未在仿真/实机复现",
        "detail": "静态分析最多给到 85 分；要突破需提供仿真环境、请求/响应或 PoC 运行记录。",
    },
    {
        "id": "kev_overlap",
        "cap": 30,
        "label": "已被 KEV/历史 RCE 覆盖且无补丁绕过",
        "detail": "同一条链若与已公开在野利用完全重合，且未证明绕过补丁，视为重复劳动。",
    },
    {
        "id": "audit_fail",
        "cap": 40,
        "label": "审计未通过（证据不可复现/存在矛盾）",
        "detail": "评审或审计指出证据无法定位、版本不符、链路断裂，分数封顶 40。",
    },
]

GRADE_BANDS = [(85, "A"), (70, "B"), (55, "C"), (40, "D"), (0, "E")]


def grade_of(total: float) -> str:
    for floor, grade in GRADE_BANDS:
        if total >= floor:
            return grade
    return "E"


def empty_score() -> dict:
    return {
        "reachability": 0,
        "controllability": 0,
        "bypass": 0,
        "exploitability": 0,
        "fidelity": 0,
        "novelty": 0,
        "total": 0,
        "grade": "E",
        "caps": [],
        "judge": "",
        "notes": "",
        "at": "",
    }


def clamp_score_v2(raw: dict) -> dict:
    """新评分模型：可达性（否决）+ 危害 50 + 验证完备度 50。"""
    def _num(value, low, high):
        try:
            return max(low, min(high, int(round(float(value)))))
        except (TypeError, ValueError):
            return low
    reachable = bool(raw.get("reachable"))
    impact = raw.get("impact") or {}
    verification = raw.get("verification") or {}
    impact_score = _num(impact.get("score"), 0, 50) if isinstance(impact, dict) else 0
    verify_score = _num(verification.get("score"), 0, 50) if isinstance(verification, dict) else 0
    total = impact_score + verify_score if reachable else 0
    caps = list(raw.get("caps") or [])
    if not reachable and not any("不可达" in str(c) for c in caps):
        caps.append("不可达：一票否决（0 分）")
    return {
        "model": "reach-impact-verify",
        "reachable": reachable,
        "reachability": raw.get("reachability") or {"ok": reachable, "why": ""},
        "impact": {"score": impact_score,
                   "class": str(impact.get("class") or "") if isinstance(impact, dict) else ""},
        "verification": {"score": verify_score,
                         "stage": str(verification.get("stage") or "none")
                         if isinstance(verification, dict) else "none"},
        "total": int(total),
        "grade": grade_of(total),
        "caps": caps,
        "judge": str(raw.get("judge", "") or ""),
        "notes": str(raw.get("notes", "") or ""),
        "at": raw.get("at") or now_iso(),
    }


def clamp_score(raw: dict) -> dict:
    """把任意来源（LLM 或启发式）的评分收敛到合法范围，并统一应用封顶规则。"""
    score = empty_score()
    for dim in SCORE_DIMENSIONS:
        key = dim["key"]
        try:
            value = int(round(float(raw.get(key, 0))))
        except (TypeError, ValueError):
            value = 0
        score[key] = max(0, min(dim["max"], value))
    total = sum(score[d["key"]] for d in SCORE_DIMENSIONS)
    caps = list(raw.get("caps") or [])
    cap_values = [int(c) for c in (raw.get("capValues") or []) if str(c).isdigit()]
    if cap_values:
        cap = min(cap_values)
        total = min(total, cap)
        if not any(str(cap) in c for c in caps):
            caps.append(f"硬性上限 {cap}")
    score["total"] = int(total)
    score["grade"] = grade_of(score["total"])
    score["caps"] = caps
    score["judge"] = str(raw.get("judge", "") or "")
    score["notes"] = str(raw.get("notes", "") or "")
    score["at"] = raw.get("at") or now_iso()
    return score


# ---------------------------------------------------------------- 杂项

def parse_json(text, default):
    if text is None or text == "":
        return default
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def dump_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def human_ms(seconds: float) -> str:
    seconds = max(0.0, float(seconds or 0))
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.0f}m"
    return f"{minutes / 60:.1f}h"
