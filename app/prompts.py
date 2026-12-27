"""提示词装配：把角色文件 + 任务上下文 + 输出契约拼成一次调用。

角色提示词是产品的核心资产，放在 prompts/*.md，改提示词不需要改代码。

【阅读定位】llm.run_task() 里调的就是这里的 build(kind, role, context, limit)：
- prompts/*.md：角色人设与规矩（00-common 通用、01-goals 目标口径、10+ 各角色），改文案不改代码；
- system_for(role)：通用 + 角色提示词 → system；
- schema_for(kind)：该任务要模型输出的 JSON 字段说明；
- fit_context(...)：按字符预算（默认 16000）裁剪超长上下文，被裁字段列出来；
- build(...)：拼成 (system, user) 两段字符串返回。
"""
from __future__ import annotations

import json
import os

PRODUCT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT_DIR = os.path.join(PRODUCT_ROOT, "prompts")

ROLE_FILES = {
    "commander": "10-commander.md",
    "env-prep": "15-env-prep.md",
    "recon-fofa": "20-recon-fofa.md",
    "recon-vuln": "21-recon-vuln.md",
    "surveyor": "22-surveyor.md",
    "binaryplan": "23-binaryplan.md",
    "marker-planner": "30-marker-planner.md",
    "marker-auditor": "31-marker-auditor.md",
    "analysis": "40-analysis.md",
    "controllability": "45-controllability.md",
    "judger": "50-judger.md",
    "inspector": "25-inspector.md",
    "report": "60-report.md",
}

TASK_ROLE = {
    "recon.fofa": "recon-fofa",
    "recon.entrymap": "recon-vuln",
    "recon.crosscheck": "recon-fofa",
    "recon.artifacts": "recon-vuln",
    "recon.binaryplan": "binaryplan",
    "recon.cve": "recon-vuln",
    "recon.resolve": "recon-vuln",
    "recon.followup": "recon-vuln",
    "mark.plan": "marker-planner",
    "mark.audit": "marker-auditor",
    "gap.round": "marker-auditor",
    "analysis.trace": "analysis",
    "analysis.verify": "analysis",
    "analysis.fix": "analysis",
    "analysis.controllability": "controllability",
    "judge.score": "judger",
    "judge.audit.recon": "judger",
    "judge.audit.marker": "judger",
    "judge.audit.analysis": "judger",
    "report.build": "report",
}

# 常驻 agent 角色 → 其名下可用的提示词角色（提示词角色从属于某个常驻角色）。
# 只用于把两层角色对上号、日志分组/校验，不改变 agent 槽位。
AGENT_PROMPT_ROLES = {
    "commander": ["commander", "report"],
    "recon": ["recon-fofa", "recon-vuln", "surveyor", "binaryplan"],
    "marker": ["marker-planner", "marker-auditor"],
    "analysis": ["analysis", "controllability"],
    "judger": ["judger"],
    "env": ["env-prep"],
    "inspector": ["inspector"],
}
ROLE_PARENT = {child: parent for parent, children in AGENT_PROMPT_ROLES.items()
               for child in children}

CACHE: dict[str, str] = {}

COMMON_FALLBACK = """你是 NAS/存储设备固件漏洞分析流水线中的专业 agent。
铁律：
1. 只输出 JSON，不要解释、不要 markdown 代码围栏。
2. 任何结论必须能被证据复核：引用 file:line / CVE ID / FOFA 记录；没有证据就写“缺失”，禁止编造。
3. 区分“事实”与“假设”：假设必须标注 confidence 与待验证项。
4. 不主动连接第三方资产；不执行破坏性命令；不提供武器化利用代码。
5. 目标版本/型号不明时，先要求补齐，不要用型号猜版本。
"""

SCHEMA_COMMON = """{
  "summary": "一句话结论（<=200字）",
  "findings": [{"kind": "recon_fact|cve|chain_gap|audit|version|coverage_note", "title": "", "detail": "", "severity": "info|low|medium|high|critical", "refs": ["file:line 或 CVE-..."]}],
  "chains": [{"dedupKey": "稳定唯一键", "title": "", "entryPoint": "", "inputSource": "具体外部输入：HTTP 方法+路径 / header 名 / 协议字段 / argv 位置", "authState": "认证前|认证后|本地入口|未知（必须写依据：哪个鉴权函数/为什么不需要登录）", "source": "", "sink": "", "steps": [{"seq": 1, "kind": "input|propagate|filter|sink", "fn": "", "file": "", "line": 0, "transform": "", "filter": "", "note": ""}], "evidence": [{"kind": "file|nvd|fofa", "ref": "", "quote": "", "hash": ""}], "confidence": "low|medium|high", "notes": ""}],
  "tasks": [{"kind": "analysis.trace|analysis.verify|recon.followup", "title": "", "brief": "", "dedupKey": "", "priority": 60, "agentRole": "analysis", "entry": "file:line 或协议点", "hypothesis": "预期漏洞类型与出现形态"}],
  "functions": [{"file": "", "name": "", "status": "pending|analyzed|skipped", "note": ""}],
  "codeReview": [{"func": "", "file": "", "summary": "这段代码干什么、漏洞在哪（中文）", "inputSource": "外部输入到底是什么：HTTP 方法+路径/header 名/协议字段/argv 位置", "sinks": ["fopen@0x805175e"], "beautified": ["必须是能看懂的 C 代码：if/else 完整写出来，并在注释里写清判断值的前后变化，例：v16 = strlen(name); if (v16 > 0xFF) { // 超过 255 字节直接 400 返回；未检查 ../ 与字符白名单"], "taint": [{"expr": "必须在 beautified 里逐字出现", "why": "为什么是污点"}]}],
  "pocWorked": "true|false（仅 judge.audit.qemu：QEMU 内是否复现）",
  "environmentLimited": "true|false（仅 judge.audit.qemu：起不来/发不进请求时置 true，分数不动）",
  "verdictKind": "proven-zero|insufficient|scored（仅 judge.score 用：已证否 / 证据不足待定 / 正常评分）",
  "authState": "认证前|认证后|库函数入口|ELF 入口|内部入口|鉴权未知（judge.score 必须写，按 authMechanism 判，并给 authEvidence）",
  "authEvidence": "鉴权依据：引用 authMechanism 的 checkFn@checkAddr，或说明该入口在报告里缺失/未知",
  "audit": {"scope": "recon|marker|analysis", "subject": "", "verdict": "pass|fail|needs-fix", "score": 0, "rubric": {"evidence": 0, "sampling": 0, "coverage": 0, "consistency": 0, "reproducibility": 0}, "samples": [{"ref": "", "expected": "", "observed": "", "match": true, "note": ""}], "notes": ""},
  "confidence": "low|medium|high",
  "escalation": {"needed": false, "reason": "depth|breadth|no-entry", "split": [{"at": "file:line 或 func@addr", "focus": "交给子 agent 的具体一步"}]},
  "payload": {}
}"""


# 读 prompts/<name> 文件（带缓存）；读不到返回空串。
def load(name: str) -> str:
    if name in CACHE:
        return CACHE[name]
    path = os.path.join(PROMPT_DIR, name)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        text = ""
    CACHE[name] = text
    return text


# 组 system 提示词：00-common.md + 01-goals.md + 角色对应的那份 md。
def system_for(role: str) -> str:
    common = load("00-common.md") or COMMON_FALLBACK
    goals = load("01-goals.md")
    specific = load(ROLE_FILES.get(role, ""))
    parts = [common.strip()]
    if goals:
        parts.append(goals.strip())
    parts.append(specific.strip())
    return "\n\n".join(part for part in parts if part).strip()


# 每种任务（kind）要模型输出的 JSON 结构说明，拼进 user 里的"输出契约"。
def schema_for(kind: str) -> str:
    if kind == "commander.chat":
        return json.dumps({
            "reply": "给用户的中文回复，<=400字",
            "actions": [{"action": "mark.entry|recon.start|recon.crosscheck|mark.plan|analysis.dispatch|analysis.scale|judge.run|audit.run|gap.round|report.build|pause|resume",
                         "params": {"entry": "要摸清的入口，如 nova/bin/www:0x8050c54（仅 mark.entry 用）",
                                    "why": "为什么先看它"}}],
        }, ensure_ascii=False, indent=2)
    if kind == "analysis.sweep":
        # 与 _prompt_context 的 sweep.rule 对齐：只要函数级判定，不要 chain/findings 脚手架。
        return json.dumps({
            "summary": "一句话说明本批函数处理结果（<=120字）",
            "functions": [{
                "file": "", "name": "",
                "status": "analyzed|skipped|pending",
                "note": "skipped/pending 必填理由；analyzed 必填证据 file:line",
                "evidence": ["file:line"],
            }],
        }, ensure_ascii=False, indent=2)
    if kind == "analysis.controllability":
        return json.dumps({
            "roundGoal": "本轮只解决哪个 openQuestion（例：Q2：funcpara1 长度上限）",
            "summary": "本轮进展一句话（<=120字）",
            "confidence": "low|medium|high",
            "metrics": {
                "externalReachable": {"value": "yes|no|unknown", "why": "", "evidence": ["逐字原文"]},
                "controllable": {"value": "yes|no|unknown", "why": "", "evidence": ["逐字原文"]},
                "authStage": {"value": "pre-auth|post-auth|unknown", "why": "", "evidence": ["逐字原文"]},
            },
            "callChain": [{"id": "H1", "from": "", "to": "", "kind": "route|call|data|filter|auth|sink",
                           "status": "proven|open|broken", "evidence": ["逐字原文"], "why": ""}],
            "openQuestions": [{"id": "Q1", "text": "尚缺什么证据", "status": "open|blocked", "links": ["H1"]}],
            "probes": [{"op": "read_file|grep|ida_func|ida_xrefs|list_funcs|elf_refs|read_evidence",
                         "args": {}, "for": "Q1", "why": "这个探针补哪条边/哪个指标"}],
            "newLeads": [{"title": "新线索（可选）", "fn": "", "ea": "0x...", "why": "", "evidence": ["逐字原文"]}],
            "done": False,
            "handoffReady": False,
            "handoffWhy": "handoffReady=true 时说明：当前 callChain 从外部入口到 sink 结构连贯；未定假设交给 G7 动态验证",
        }, ensure_ascii=False, indent=2)
    if kind == "analysis.verify":
        # 核验只需要「维持/改判 + 证据 + 缺口」，不需要 chains/tasks/functions/audit 全套脚手架。
        return json.dumps({
            "summary": "一句话结论（<=150字）",
            "chains": [{
                "dedupKey": "原样沿用上下文 chain.dedupKey",
                "title": "原样沿用上下文 chain.title",
                "status": "candidate|verified|verified-static|infeasible",
                "evidence": [{"kind": "file|ida|nvd", "ref": "file:line",
                              "quote": "<=80字原文片段"}],
                "notes": "为什么维持或改判（<=120字）",
            }],
            "findings": [{"kind": "chain_gap", "title": "", "detail": "",
                          "severity": "info|low|medium|high", "refs": []}],
            "confidence": "low|medium|high",
        }, ensure_ascii=False, indent=2)
    if kind in ("analysis.binary", "analysis.trace", "analysis.fix"):
        # G3 精简输出契约：只保留引擎会落库/ G6 会用的字段，减少无用输出 token。
        # 批量模式也用它：chains[] 一条输入对应一条输出。
        return json.dumps({
            "summary": "本地结论（<=100字）",
            "chains": [{
                "dedupKey": "原样沿用",
                "status": "candidate|infeasible|rejected",
                "localAnalysis": {
                    "verdict": "local_triggerable|needs_external_input|local_safe|unknown",
                    "summary": "<=120字", "buffer": "", "lengthCheck": "",
                    "localCallChain": [{"fn": "", "file": "", "line": 0, "note": "<=60字"}],
                    "pendingExternalInputs": [{"name": "", "origin": ""}],
                    "evidence": ["逐字原文，最多2条"],
                },
                "steps": [{"seq": 0, "kind": "input|propagate|filter|sink",
                           "fn": "", "file": "", "line": 0, "note": "<=80字"}],
                "evidence": ["逐字原文，最多4条"],
                "notes": "<=120字",
            }],
        }, ensure_ascii=False, indent=2)
    if kind == "commander.review":
        # 指挥官值守必须给"决策"，不是只报数字：派什么活 / 推进哪个关卡 / 收什么口
        return json.dumps({
            "summary": "本轮决策：一句话说清要做什么、为什么（<=200字）",
            "actions": [{
                "action": "dispatch-task|judge.run|mark.plan|recon.start|advance-gate|hold",
                "params": {"kind": "要派的任务类型，如 recon.authmap / analysis.fix",
                           "title": "任务标题", "brief": "派这个任务的具体理由与交付标准",
                           "chainId": "相关链（可选）", "why": "为什么现在做这件事"},
            }],
            "findings": [{"kind": "chain_gap|coverage_note|audit", "title": "",
                          "detail": "", "severity": "info|low|medium|high", "refs": []}],
            "confidence": "low|medium|high",
        }, ensure_ascii=False, indent=2)
    if kind == "recon.authmap":
        # 鉴权机制测绘：让模型按"一行一个入口"的固定格式输出。
        # 嵌套 JSON 它经常写成不合法（引号未转义），行格式解析起来稳得多。
        return json.dumps({
            "summary": "一句话说明测到几个入口、几处校验点（<=150字）",
            "authLines": [
                "FILE=nova/bin/www | ENTRY=HTTP /webfig/* | AUTH=pre|post|local|unknown | "
                "MECH=session cookie + token | CHECK=Headers::headerHasToken | ADDR=0x804e310 | "
                "NOTE=校验发生在动作执行前"
            ],
            "sessions": {"cookie": "", "token": "", "ttl": ""},
            "gaps": ["哪些处理器没校验"],
            "confidence": "low|medium|high",
        }, ensure_ascii=False, indent=2)
    if kind == "recon.entrymap":
        # 入口映射是一等公民：没有"URI/协议点 → handler → 取参"的 file:line，
        # 后面的链永远只能停在汇点，score 恒为 0。
        return json.dumps({
            "summary": "一句话说明映射到几个入口（<=150字）",
            "entries": [{
                "point": "HTTP URI / CGI 名 / 协议命令（如 /jsproxy、related 报文）",
                "protocol": "http|cgi|proto|file",
                "handler": "处理函数名或 demangle 名",
                "file": "相对制品路径",
                "line": 0,
                "param": "该入口取到的外部参数名/来源（GET/POST/header/报文字段）",
                "auth": "none|session|admin|unknown",
                "evidence": ["file:line 或 func@addr"],
            }],
            "findings": [{"kind": "chain_gap", "title": "", "detail": "",
                          "severity": "info|low|medium|high", "refs": []}],
            "confidence": "low|medium|high",
        }, ensure_ascii=False, indent=2)
    if kind == "recon.binaryplan":
        return json.dumps({
            "summary": "一句话：入选 N 个（一级 a / 二级 b），跳过 c 个，待定 d 个（<=150字）",
            "binaries": [{
                "path": "必须原样来自 binaryCensus.binaries 的 path",
                "slug": "小写字母数字下划线短名，如 usr_sbin_configd",
                "tier": "1|2|3（只允许数字）",
                "reason": "为什么选它：引用 census 的 file:line / 端口 / exec 证据",
                "launcher": "谁拉起它：file:line，可空",
                "ports": ["tcp/80 或 udp/161"],
                "entry": "入口形态（网络主循环 / CGI / 被 exec 调用）",
                "auth": "none|session|admin|unknown",
                "priority": "0-100（tier1 80+，tier2 60+）"
            }],
            "skipped": [{"path": "没选的路径", "why": "不选的理由"}],
            "unresolved": ["拿不准的路径或对象 + 缺什么证据"],
            "confidence": "low|medium|high"
        }, ensure_ascii=False, indent=2)
    if kind == "recon.followup":
        return json.dumps({
            "summary": "一句话结论（<=200字）",
            "findings": [{"kind": "recon_fact|version|coverage_note", "title": "",
                          "detail": "", "severity": "info|low|medium|high", "refs": ["file:line 或 CVE-…"]}],
            "tasks": [{"kind": "recon.followup|analysis.trace|analysis.verify", "title": "",
                       "brief": "", "dedupKey": "", "priority": 60, "agentRole": "analysis"}],
        }, ensure_ascii=False, indent=2)
    if kind == "judge.score":
        return json.dumps({
            "summary": "一句话结论",
            "score": {
                "model": "reach-impact-verify",
                "reachable": True,
                "reachability": {"ok": True, "why": "上游调用可达的理由"},
                "impact": {"score": 0, "class": "认证前任意读写/认证绕过/命令执行/SSRF/SQL/XML/信息泄露 之一"},
                "verification": {"score": 0, "stage": "none|unpacked|confirmed|emulated"},
                "caps": [],
                "notes": "危害与验证的依据",
            },
            "status": "candidate|verified|verified-static",
            "findings": [{"kind": "chain_gap", "title": "", "detail": "",
                          "severity": "info|low|medium|high|critical", "refs": []}],
            "confidence": "low|medium|high",
        }, ensure_ascii=False, indent=2)
    if kind.startswith("judge.audit"):
        return json.dumps({
            "summary": "",
            "audit": {"scope": kind.rsplit(".", 1)[-1], "subject": "",
                      "verdict": "pass|fail|needs-fix", "score": 0,
                      "rubric": {"evidence": 0, "sampling": 0, "coverage": 0,
                                 "consistency": 0, "reproducibility": 0},
                      "samples": [{"ref": "", "expected": "", "observed": "",
                                   "match": True, "note": ""}],
                      "notes": ""},
            "findings": [],
        }, ensure_ascii=False, indent=2)
    return SCHEMA_COMMON


# 上下文裁剪：把 context 按字符数压到 limit 以内（超长字段截断并记进 dropped）。
def fit_context(context: dict, limit: int) -> tuple[str, list[str]]:
    """按价值裁剪上下文，保证截断后仍是合法 JSON。

    顺序：先丢噪音 → 再对最大字段做截断 → 核心输入永不整体丢弃。
    """
    # 纯噪音：丢了不影响判断能力
    NOISE = ("sourceExcerpts", "archive", "artifactIndex", "artifacts", "census",
             "uriStrings", "uriXrefs", "entryPoints", "binaries", "sweep",
             "codeFacts", "focusCode", "authHints", "qemuRule", "upperLayers",
             "libKnowledge", "priorAuthMap", "authCandidates", "existingScores")
    # 核心输入：宁可截断到一半也绝不整块丢
    CORE = ("target", "phase", "task", "agent", "rule", "chain", "codeSlices",
            "controllabilityTrace", "binaryCensus",
            "filterHints", "qemuEnv", "execOutput", "authMechanism",
            "artifactDossier", "evidenceContract", "idaFacts", "idaSlices", "situation",
            "markerLedger", "uriXrefs", "uriStrings", "entryPoint",
            "verifyTarget", "verifyRule", "closure", "loop", "probeResults")

    dropped: list[str] = []
    current = dict(context)

    def size_of(data: dict) -> int:
        return len(json.dumps(data, ensure_ascii=False, indent=2))

    # 第一轮：按噪音清单丢弃（只丢非核心）
    for key in NOISE:
        if size_of(current) <= limit:
            return json.dumps(current, ensure_ascii=False, indent=2), dropped
        if key in current and key not in CORE:
            current.pop(key)
            dropped.append(key)

    # 第二轮：仍超限 → 对最大的可压缩字段做截断（不再整块丢）
    guard = 0
    while size_of(current) > limit and guard < 12:
        guard += 1
        # 找出体积最大的字段
        key = max(current, key=lambda item: len(json.dumps(current[item], ensure_ascii=False)))
        blob = json.dumps(current[key], ensure_ascii=False)
        if len(blob) < 800:
            break  # 都不大，没得截了
        # 目标：把总大小压到 limit 的 90%
        overflow = size_of(current) - int(limit * 0.9)
        keep = max(600, len(blob) - overflow - 200)
        if keep >= len(blob):
            break
        current[key] = {"_truncated": True,
                        "_droppedChars": len(blob) - keep,
                        "preview": blob[:keep]}
        if key not in dropped:
            dropped.append(f"{key}(截断)")

    digest = json.dumps(current, ensure_ascii=False, indent=2)
    if len(digest) <= limit:
        return digest, dropped
    # 极端兜底：压缩缩进
    compact = json.dumps(current, ensure_ascii=False, separators=(",", ":"))
    if len(compact) <= limit:
        return compact, dropped
    return digest[:limit], dropped


# 最终拼装：system 提示词 + 当前任务说明 + JSON 上下文 + 输出契约/篇幅/自检清单 → (system, user)。
def build(kind: str, role: str, context: dict, limit: int = 16000) -> tuple[str, str]:
    system = system_for(role)
    digest, dropped = fit_context(context, limit)
    note = f"\n…（已省略 {len(dropped)} 个超长字段：{', '.join(dropped[:6])}）" if dropped else ""
    user = f"""## 当前任务
任务类型：{kind}
角色：{role}

## 上下文（JSON，均为可复核事实或明确标注的假设）
```json
{digest}
```{note}

## 输出契约
只输出一个 JSON 对象，结构如下（只用到的键才输出，未用到的键直接省略，不要补空数组）：
```json
{schema_for(kind)}
```

## 篇幅上限（硬要求，超了会被截断成非法 JSON）
- summary ≤ 150 字；findings ≤ 5 条；chains ≤ 2 条；每条 detail/notes ≤ 120 字。
- 不要复述上下文，不要解释过程，只给结论与证据。

## 自检清单（输出前逐条过一遍）
- 每个 file:line 都来自上下文，未编造路径或行号。
- 每个 CVE ID 都能在上下文的 NVD 列表里找到。
- 没有任何“推测”被写成“事实”；假设都标了 confidence。
- dedupKey 稳定（同一对象重复分析应得到同一键）。
"""
    return system, user
