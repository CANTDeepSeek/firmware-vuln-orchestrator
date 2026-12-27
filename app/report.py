"""报告生成：Markdown（给人读）+ 自包含 HTML（可直接打印/分享）。

报告只写数据库里已有的证据；缺失项会显式写成“缺失/待补”，不会美化。

【阅读定位】入口是 build(engine, eid)：调 engine.view(eid) 拿全量视图 →
build_markdown() 生成 Markdown → md_to_html() 套 HTML_SHELL 成自包含网页 →
写到 runs/<eid>/report.md 与 report.html，并把路径记进 config。
"""
from __future__ import annotations

import html
import os
import re

from .domain import (
    APP_NAME, APP_VERSION, CAP_RULES, CHAIN_STATUS_LABEL, PHASE_LABEL,
    SCORE_DIMENSIONS, now_iso,
)

MD_ESCAPE = str.maketrans({"|": "\\|", "\n": " "})


def _cell(text) -> str:
    return str(text if text is not None else "").translate(MD_ESCAPE)[:400]


def _score_table(score: dict) -> list[str]:
    lines = ["| 维度 | 得分 | 满分 | 说明 |", "|---|---:|---:|---|"]
    if score.get("model") == "reach-impact-verify":
        # 两层评分：G4 只出局部危害分；可信度/可达性由 G6 全局溯源给出。
        reach = score.get("reachability") if isinstance(score.get("reachability"), dict) else {}
        impact = score.get("impact") if isinstance(score.get("impact"), dict) else {}
        verify = score.get("verification") if isinstance(score.get("verification"), dict) else {}
        reach_val = score.get("reachable")
        if reach_val is True:
            reach_txt = "通过（G6 全局溯源可触发）"
        elif reach_val is False:
            reach_txt = "不可触发（G6 全局溯源 / patched）"
        else:
            reach_txt = "待 G6 全局溯源（pending，当前仅局部危害分）"
        lines.append(f"| 全局可达性（G6） | {reach_txt} | — | "
                     f"{_cell(reach.get('why', ''))} |")
        lines.append(f"| 危害（局部） | {impact.get('score', 0)} | 50 | {_cell(impact.get('class', ''))} |")
        lines.append(f"| 可信度（G6 溯源给出） | {verify.get('score', 0)} | 50 | "
                     f"阶段 {_cell(verify.get('stage', ''))}（可触发 40 / 仿真 50 / "
                     f"不可触发 0 / 待定 0） |")
        lines.append(f"| **总分** | **{score.get('total', 0)}** | 100 | 等级 {score.get('grade', 'E')} |")
        return lines
    for dim in SCORE_DIMENSIONS:
        lines.append(f"| {dim['label']} | {score.get(dim['key'], 0)} | {dim['max']} | {dim['desc']} |")
    lines.append(f"| **总分** | **{score.get('total', 0)}** | 100 | 等级 {score.get('grade', 'E')} |")
    return lines


def _finding_rows(findings: list[dict], kinds: set[str], limit: int = 12) -> list[str]:
    rows = [f for f in findings if f["kind"] in kinds][:limit]
    if not rows:
        return ["_无_", ""]
    lines = ["| 严重度 | 结论 | 依据 |", "|---|---|---|"]
    for finding in rows:
        refs = ", ".join(finding.get("refs", [])[:3])
        lines.append(f"| {finding['severity']} | {_cell(finding['title'])} | {_cell(refs)} |")
    lines.append("")
    return lines


def _chain_detail(chain: dict, index: int) -> list[str]:
    score = chain.get("score") or {}
    lines = [f"### {index}. {chain['title']}", ""]
    lines.append(f"- 状态：**{CHAIN_STATUS_LABEL.get(chain['status'], chain['status'])}**"
                 f" · 置信度：{chain.get('confidence') or '未标注'}"
                 f" · 分析：{chain.get('analysisBy') or '未分析'}")
    if chain.get("entryPoint"):
        lines.append(f"- 入口：`{chain['entryPoint']}`")
    if chain.get("sink"):
        lines.append(f"- 汇点：`{chain['sink']}`")
    if chain.get("cveOverlap"):
        lines.append(f"- 关联 CVE：{', '.join(chain['cveOverlap'])}")
    if chain.get("bypassOf"):
        lines.append(f"- 补丁绕过对象：{chain['bypassOf']}")
    lines.append("")
    steps = chain.get("steps") or []
    if steps:
        lines.append("**传播链**")
        lines.append("")
        lines.append("| # | 类型 | 函数 | 位置 | 变换/过滤 | 备注 |")
        lines.append("|---:|---|---|---|---|---|")
        for step in steps:
            location = f"{step.get('file', '')}:{step.get('line', '')}" if step.get("file") else "—"
            transform = step.get("transform") or step.get("filter") or ""
            bypass = f"；绕过假设：{step['bypass']}" if step.get("bypass") else ""
            lines.append(
                f"| {step.get('seq', '')} | {step.get('kind', '')} | "
                f"`{_cell(step.get('fn', ''))}` | `{_cell(location)}` | "
                f"{_cell(transform)}{_cell(bypass)} | {_cell(step.get('note', ''))} |")
        lines.append("")
    else:
        lines.append("_没有记录到传播步骤：该链只有情报级假设。_")
        lines.append("")
    evidence = chain.get("evidence") or []
    if evidence:
        lines.append("**证据**")
        lines.append("")
        for item in evidence[:8]:
            quote = (item.get("quote") or "").strip().replace("\n", " ")[:200]
            lines.append(f"- `{item.get('kind')}` `{item.get('ref')}` — {quote}")
        lines.append("")
    if score:
        lines.extend(_score_table(score))
        lines.append("")
        if score.get("caps"):
            lines.append("**硬性上限**：" + "；".join(score["caps"]))
            lines.append("")
        if score.get("notes"):
            lines.append(f"**评审意见**：{score['notes']}")
            lines.append("")
    if chain.get("audits"):
        lines.append("**评审/审计记录**")
        lines.append("")
        for audit in chain["audits"]:
            lines.append(f"- {audit.get('auditor', '')}：{audit.get('verdict', '')} — "
                         f"{audit.get('note', '')}")
        lines.append("")
    emulation = chain.get("emulation") or {}
    lines.append(f"**环境保真度**：{'可在仿真中验证' if emulation.get('feasible') else '暂不可仿真'}"
                 f"{'（已运行）' if emulation.get('ran') else '（未运行）'}。"
                 f"{emulation.get('notes', '')}")
    lines.append("")
    if chain.get("notes"):
        lines.append(f"> {chain['notes']}")
        lines.append("")
    return lines


def _recommendations(view: dict) -> list[str]:
    metrics = view["engagement"]["metrics"]
    target = view["target"]
    chains = view["chains"]
    missing = []
    for finding in view["findings"]:
        if finding["kind"] == "coverage_note":
            missing.append(finding["detail"])
    recs = []
    if metrics["chains"] == 0:
        recs.append("当前没有任何候选链：先补固件/源码，或把目标版本收窄到具体型号，再重跑侦察。")
    verified = [c for c in chains if c["status"] == "verified"]
    capped = [c for c in chains if (c.get("score") or {}).get("caps")]
    if any("无代码" in cap for c in capped for cap in (c["score"].get("caps") or [])):
        recs.append("多条链被「无代码证据」封顶在 40：优先获取对应型号固件或源码，"
                    "把入口到汇点定位到 file:line，否则不要对外声称 RCE。")
    if any("未仿真" in cap for c in capped for cap in (c["score"].get("caps") or [])):
        recs.append("要突破 70 分，需搭仿真：解包厂商 rootfs → QEMU 用户态跑目标二进制 / "
                    "systemd-nspawn 起最小镜像 → 复现请求。没有仿真的结论只能作为线索。")
    if any(c["status"] == "patched" for c in chains):
        recs.append("存在被 KEV/历史 RCE 覆盖的链：下一步是取厂商补丁做 diff，"
                    "确认过滤是「修补」还是「可绕过」。绕过成立才算新成果。")
    if not verified:
        recs.append("暂无 verified 链：这不是失败，说明证据链还没闭合。"
                    "把资源投到「已有 file:line 但缺绕过/缺仿真」的链上，回报最高。")
    if target.get("version") and not any(f["kind"] == "version" for f in view["findings"]):
        recs.append("版本尚未与 CVE 区间机器比对：补 CPE/补丁 diff，避免把已修复版本当成受影响。")
    recs.append("交付口径：先给「已复核事实」与「未闭合假设」两张清单，再给可利用性判断，"
                "避免把候选链写成 0day。")
    return recs


# 把 view 的完整快照（目标、关卡、链、评分、审计、人工放行…）渲染成 Markdown 报告全文。
def build_markdown(view: dict, settings_kind: str = "mock") -> str:
    eng = view["engagement"]
    target = view["target"]
    metrics = eng["metrics"]
    # 1000+ 条链全量铺进正文会让报告膨胀到 3MB、也没人读得完：
    # 正文只列按分数最高的 300 条，总数在摘要里。
    all_chains = view["chains"]
    chains = sorted(all_chains, key=lambda c: (
        ((c.get("score") or {}).get("total") or -1)), reverse=True)[:300]
    findings = view["findings"]
    audits = view["audits"]
    functions = view["functions"]
    gates = view["gates"]
    lines: list[str] = []
    lines.append(f"# {target.get('brand', '')} {target.get('model', '')} 固件漏洞分析报告")
    lines.append("")
    lines.append(f"> 生成时间：{now_iso()} · 任务 `{eng['id']}` · 阶段 {eng['phaseLabel']} · "
                 f"运行模式 {'自动' if eng['mode'] == 'auto' else '手动'} · 编排运行时 {settings_kind}")
    lines.append(f"> 目标：**{target.get('brand', '')}** / {target.get('model') or '型号未填'} / "
                 f"{target.get('version') or '版本未填'}")
    if target.get("artifactsDir"):
        lines.append(f"> 制品目录：`{target['artifactsDir']}`")
    lines.append("")

    lines.append("## 0. 执行摘要")
    lines.append("")
    pending_report = any(t.get("kind") == "report.build" and t.get("status") == "running"
                         for t in view.get("tasks") or [])
    tasks_done = metrics["tasksDone"] + (1 if pending_report else 0)
    tasks_open = max(0, metrics["tasksOpen"] - (1 if pending_report else 0))
    lines.append(f"- 任务：{tasks_done}/{metrics['tasksTotal']} 完成，"
                 f"{metrics['tasksFailed']} 失败，{tasks_open} 在办。")
    lines.append(f"- 链路：{metrics['chains']} 条（已验证 {metrics['chainsVerified']}，"
                 f"被否决/覆盖 {metrics['chainsRejected']}）。")
    lines.append(f"- 情报：CVE {metrics['cves']} 条，其中 KEV {metrics['kev']} 条。")
    coverage_detail = metrics.get("coverageDetail") or {}
    code_cov = coverage_detail.get("code") or {}
    libc_cov = coverage_detail.get("libc") or {}
    lines.append(f"- 覆盖：代码 {code_cov.get('analyzed', 0)}/{code_cov.get('total', 0)}"
                 f"（{float(code_cov.get('ratio') or 0):.0%}），"
                 f"libc {libc_cov.get('analyzed', 0)}/{libc_cov.get('total', 0)}"
                 f"（{float(libc_cov.get('ratio') or 0):.0%}）。")
    scores = view["scores"]
    if scores["average"]:
        verified_text = ("—" if scores.get("verifiedAverage") is None
                         else str(scores["verifiedAverage"]))
        lines.append(f"- 评分：均分 {scores['average']}（已验证均分 {verified_text}）。")
    blocked = [g for g in gates if g["status"] in ("pending", "fail")]
    if blocked:
        lines.append(f"- 未通过关卡：{'、'.join(g['id'] for g in blocked)}。")
    lines.append("")
    all_caps = [cap for chain in chains for cap in ((chain.get("score") or {}).get("caps") or [])]
    if any("无代码" in cap for cap in all_caps):
        tail = "多数结论受「无代码证据」上限约束，只能作为线索。"
    elif any("未仿真" in cap for cap in all_caps):
        tail = "代码级复核已完成，但未仿真，按上限只能作为高置信线索。"
    elif metrics["chains"]:
        tail = "结论均已落在代码/运行证据上。"
    else:
        tail = "还没有形成任何可复核链路。"
    lines.append("**一句话结论**：" + (
        f"目前有 {metrics['chainsVerified']} 条链通过代码级复核；" if metrics["chainsVerified"]
        else "目前没有链完成代码级复核；") + tail)
    lines.append("")
    goals_for_handoff = view.get("goals") or []
    missing_goals = [goal for goal in goals_for_handoff if goal.get("status") == "missing"]
    if missing_goals:
        lines.append("### 30 秒接手")
        lines.append("")
        lines.append("先补这些目标，再谈组合利用：")
        for goal in missing_goals[:3]:
            lines.append(f"- **#{goal['id']} {goal['title']}**：{goal['covers']}。")
        lines.append("")

    lines.append("### 本报告能下的结论 / 不能下的结论")
    lines.append("")
    has_code_evidence = any(
        evidence.get("kind") in ("file", "ida")
        for chain in chains for evidence in (chain.get("evidence") or []))
    lines.append("| 能 | 不能 |")
    lines.append("|---|---|")
    if has_code_evidence:
        lines.append("| 已定位到 file:line / func@0x... 的调用与过滤事实 | 未仿真的“可利用”判断 |")
        lines.append("| 版本与 CVE/KEV 的公开映射 | 目标设备一定受影响（版本区间未核对） |")
        lines.append("| 过滤点与绕过假设 | 绕过一定成功（需 PoC/仿真） |")
    else:
        lines.append("| 版本边界与 CVE/KEV 的公开映射 | 已定位到 file:line 的调用事实（本次没有） |")
        lines.append("| 暴露面/指纹统计与历史链复盘 | 目标设备一定受影响（版本区间未核对） |")
        lines.append("| 公开情报链/组合假设（低置信） | 可利用或补丁绕过结论（需代码 + 仿真） |")
    lines.append("")

    lines.append("## 1. 目标与范围")
    lines.append("")
    lines.append("| 项 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| 品牌 | {_cell(target.get('brand'))} |")
    lines.append(f"| 型号 | {_cell(target.get('model') or '未填')} |")
    lines.append(f"| 版本 | {_cell(target.get('version') or '未填')} |")
    lines.append(f"| 备注 | {_cell(target.get('notes') or '—')} |")
    lines.append(f"| 二进制 | {_cell(target.get('binaryPath') or '未填')} |")
    summary = target.get("artifactSummary") or {}
    lines.append(f"| 制品 | {summary.get('files', 0)} 文件 / 源码 {summary.get('sourceFiles', 0)} / "
                 f"固件 {summary.get('firmware', 0)} |")
    lines.append("")
    lines.append("**关卡状态**")
    lines.append("")
    lines.append("| 关卡 | 名称 | 状态 | 说明 |")
    lines.append("|---|---|---|---|")
    for gate in gates:
        icon = {"pass": "✅", "forced": "⚠️", "fail": "❌", "pending": "⏳"}.get(gate["status"], "•")
        lines.append(f"| {gate['id']} | {gate['name']} | {icon} {gate['status']} | {_cell(gate['detail'])} |")
    lines.append("")

    lines.append("## 2. 侦察结论")
    lines.append("")
    lines.append("### 2.1 暴露面与指纹")
    families = []
    for finding in findings:
        if finding["kind"] == "recon_fact" and "指纹家族" in finding["title"]:
            families.append(finding)
    if families:
        lines.append("| 指纹家族 | 证据 |")
        lines.append("|---|---|")
        for finding in families[:8]:
            lines.append(f"| {_cell(finding['title'])} | {_cell(', '.join(finding['refs'][:2]))} |")
        lines.append("")
    else:
        lines.append("_没有指纹家族证据（可能缺少 FOFA 导出）。_")
        lines.append("")
    fofa_samples = []
    for auditing in audits:
        if auditing["scope"] == "recon":
            fofa_samples = auditing["samples"]
    if fofa_samples:
        lines.append("**抽样复核**")
        lines.append("")
        lines.append("| 样本 | 期望 | 实际 | 命中 | 备注 |")
        lines.append("|---|---|---|---|---|")
        for sample in fofa_samples:
            match = sample.get("match")
            mark = "是" if match is True else ("否" if match is False else "未判定")
            lines.append(f"| `{_cell(sample.get('ref'))}` | {_cell(sample.get('expected'))} | "
                         f"{_cell(sample.get('observed'))} | {mark} | {_cell(sample.get('note'))} |")
        lines.append("")
        lines.append("> 未做主动连接；离线样本按规则跳过。主动探测第三方资产需单独授权。")
        lines.append("")
    lines.append("### 2.2 漏洞与在野利用")
    lines.append("")
    cve_rows: dict[str, tuple[dict, bool]] = {}
    for finding in findings:
        if finding["kind"] != "cve":
            continue
        blob = " ".join([finding.get("title", "")] + [str(ref) for ref in (finding.get("refs") or [])])
        match = re.search(r"CVE-\d{4}-\d{4,}", blob, re.I)
        key = match.group(0).upper() if match else finding["title"]
        rich = "资料核验" not in finding["title"]
        previous = cve_rows.get(key)
        if previous is None or (rich and not previous[1]):
            cve_rows[key] = (finding, rich)
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    cve_findings = sorted((item[0] for item in cve_rows.values()),
                          key=lambda f: severity_rank.get(f.get("severity"), 5))[:20]
    if cve_findings:
        lines.append("| 结论 | 严重度 | 依据 |")
        lines.append("|---|---|---|")
        for finding in cve_findings:
            lines.append(f"| {_cell(finding['title'])} | {finding['severity']} | "
                         f"{_cell(', '.join(finding['refs'][:3]))} |")
        lines.append("")
    else:
        lines.append("_没有匹配到该品牌的 NVD 记录，或未提供 NVD 导出。_")
        lines.append("")
    conflicts = [f for f in findings if f["kind"] == "recon_conflict"]
    if conflicts:
        lines.append("### 2.3 交叉核对与裁决")
        lines.append("")
        for finding in conflicts[:8]:
            lines.append(f"- **{_cell(finding['title'])}**：{_cell(finding['detail'])[:500]}")
        lines.append("")

    lines.append("## 3. 覆盖台账")
    lines.append("")
    coverage_detail = metrics.get("coverageDetail") or {}
    code_cov = coverage_detail.get("code") or {}
    libc_cov = coverage_detail.get("libc") or {}
    lines.append("| 范围 | 已分析/总数 | 覆盖率 |")
    lines.append("|---|---:|---:|")
    lines.append(f"| 目标代码 | {code_cov.get('analyzed', 0)}/{code_cov.get('total', 0)} | "
                 f"{float(code_cov.get('ratio') or 0):.0%} |")
    lines.append(f"| libc | {libc_cov.get('analyzed', 0)}/{libc_cov.get('total', 0)} | "
                 f"{float(libc_cov.get('ratio') or 0):.0%} |")
    lines.append("")
    supervisor = view.get("coverageSupervisor") or {}
    if supervisor:
        code_binary = [f for f in functions if f.get("module") != "libc" and (
            str(f.get("note") or "").startswith("IDA") or "+0x" in str(f.get("file") or ""))]
        code_source = [f for f in functions if f.get("module") != "libc" and f not in code_binary]
        bin_done = sum(1 for f in code_binary if f.get("status") == "analyzed")
        src_done = sum(1 for f in code_source if f.get("status") == "analyzed")
        lines.append("### 3.0 覆盖监督（代码 + 参数传播）")
        lines.append("")
        lines.append("| 项 | 值 | 判定 |")
        lines.append("|---|---|---|")
        lines.append(f"| 代码（台账合计） | {supervisor.get('codeAnalyzed', 0)}/{supervisor.get('codeTotal', 0)} "
                     f"({float(supervisor.get('codeRatio') or 0):.0%}) | — |")
        lines.append(f"| ├ IDA 调用者函数 | {bin_done}/{len(code_binary)} | "
                     f"IDA 危险导入的调用者，无源码行号 |")
        lines.append(f"| └ 源码汇点函数 | {src_done}/{len(code_source)} | "
                     f"含危险调用（sink）的函数，按「链覆盖」计 |")
        lines.append(f"| 传播链完整 | {supervisor.get('taintComplete', 0)}/{supervisor.get('taintTotal', 0)} "
                     f"({float(supervisor.get('taintRatio') or 0):.0%}) | "
                     f"每跳有 file+fn+line（二进制跳有 0x 地址即算定位） |")
        lines.append(f"| 监督结论 | {supervisor.get('verdict', '')} | "
                     f"{supervisor.get('note', '')} |")
        lines.append("")
        lines.append("> 口径说明：这里的“已分析”指函数被某条已分析链的传播步骤引用过（链覆盖），"
                     "不是逐函数通读；台账只收「含危险汇点的源码函数」与「IDA 危险导入调用者」，"
                     "不是固件全部函数。")
        uncovered = supervisor.get("uncovered") or []
        if uncovered:
            lines.append("")
            lines.append("未覆盖函数（前 15）：" + "、".join(f"`{item}`" for item in uncovered))
        lines.append("")
    goals = view.get("goals") or []
    if goals:
        goal_label = {"covered": "已覆盖", "candidate": "有候选", "historical": "仅历史",
                      "missing": "未覆盖"}
        lines.append("### 3.1 九类目标覆盖")
        lines.append("")
        lines.append("| # | 目标 | 状态 | 链路 | 已验证 |")
        lines.append("|---:|---|---|---:|---:|")
        for goal in goals:
            lines.append(f"| {goal.get('id')} | {goal.get('title')} | "
                         f"{goal_label.get(goal.get('status'), goal.get('status'))} | "
                         f"{goal.get('chains', 0)} | {goal.get('verified', 0)} |")
        missing = [goal for goal in goals if goal.get("status") == "missing"]
        if missing:
            lines.append("")
            lines.append("未覆盖目标：" + "、".join(
                f"#{goal['id']} {goal['title']}" for goal in missing))
        lines.append("")
    combos = [
        ("认证绕过 → 文件写入 → 脚本篡改 → 代码执行", [2, 5, 8, 7],
         "先绕过 #2，用 #5 落文件，再改 #8 的启动/计划脚本，最后由 #7 执行。"),
        ("未授权接口 → SSRF/反序列化 → 内网横向", [3, 9],
         "#3 找无需登录的入口，#9 把出站请求或对象还原变成内网访问。"),
        ("默认凭据/后门 → 配置读取 → 凭据复用", [4, 5],
         "#4 拿初始访问，#5 读配置/密钥，复用其它管理面。"),
        ("内存破坏 → 信息泄露 → 代码执行", [6, 5, 7],
         "#6 先拿崩溃/越界读，#5 泄露地址或配置，#7 组合成执行。"),
        ("上传 → 路径穿越 → 落地可执行", [7, 5],
         "#7 的上传点叠加 #5 的路径控制，把可控内容写到执行目录。"),
    ]
    lines.append("### 3.2 攻击组合（假设，需逐段证据）")
    lines.append("")
    lines.append("| 组合 | 目标 | 已有链 | 还缺什么 |")
    lines.append("|---|---|---|---|")
    for title, goal_ids, why in combos:
        related = [c for c in chains
                   if any(f"目标#{gid}" in (c.get("goals") or [c.get("goal")]) for gid in goal_ids)]
        present = "、".join(c.get("title", "")[:60] for c in related[:3]) or "无"
        missing_goals = [f"#{gid}" for gid in goal_ids
                         if not any(f"目标#{gid}" in (c.get("goals") or [c.get("goal")]) for c in related)]
        lines.append(f"| {title} | {' + '.join(f'#{gid}' for gid in goal_ids)} | {present} | "
                     f"{'、'.join(missing_goals) if missing_goals else '可尝试串联'} |")
    lines.append("")
    lines.append("> 组合只表示“这些目标可以串”，不表示每一段都已被证明；缺的段必须回到分析补齐。")
    lines.append("")
    if functions:
        files = {}
        for function in functions:
            entry = files.setdefault(function["file"] or "(未知)", {"total": 0, "done": 0})
            entry["total"] += 1
            if function["status"] == "analyzed":
                entry["done"] += 1
        lines.append("| 文件 | 已分析/总数 |")
        lines.append("|---|---:|")
        for name, entry in sorted(files.items(), key=lambda kv: -kv[1]["total"])[:15]:
            lines.append(f"| `{_cell(name)}` | {entry['done']}/{entry['total']} |")
        lines.append("")
    else:
        lines.append("_覆盖台账为空：没有源码，或尚未进入标记阶段。_")
        lines.append("")

    lines.append("## 4. 链路台账与评分")
    lines.append("")
    traced = [c for c in chains if isinstance(c.get("trace"), dict)
              and c["trace"].get("verdict")]
    if traced:
        lines.append("### 4.0 LLM 可控性判定（G6 · 上下文溯源 · 静态）")
        lines.append("")
        lines.append("G6 阶段对候选链做**全局**上下文溯源（scope=all：二进制给反编译伪代码与调用路径，"
                     "源码给文件头与汇点上下文；G1–G5 只出本文件/本函数内的局部结论）。"
                     "`可触发` 且证据核对通过 → 提为「静态已验证」并按 G6 可信度重评"
                     "（未仿真/实机复现，分数封顶 85）；`不可触发` 且证据核对通过 → 标不可达"
                     "（infeasible）、终评 0 分；`证据不足` → 维持候选、可信度待定。"
                     "判定为静态结论，最终以动态验证为准。")
        lines.append("")
        lines.append("| 链 | 判定 | 入口类型 | 判定置信 | 证据引用 | 输入来源 / 长度检查 |")
        lines.append("|---|---|---|---|---|---|")
        order = {"triggerable": 0, "unknown": 1, "not_triggerable": 2}
        labels = {"triggerable": "可触发", "not_triggerable": "不可触发", "unknown": "证据不足"}
        for chain in sorted(traced, key=lambda x: (order.get((x.get("trace") or {}).get("verdict"), 3),
                                                   x.get("title", ""))):
            trace = chain["trace"]
            detail = "；".join(x for x in (trace.get("summary"), trace.get("lengthCheck")) if x)
            lines.append(
                f"| {_cell(chain.get('title', ''))} | "
                f"{labels.get(trace.get('verdict'), trace.get('verdict', ''))} | "
                f"{_cell(trace.get('entryKind') or '—')} | "
                f"{_cell(trace.get('confidence') or '—')} | "
                f"{'已核对' if trace.get('evidenceVerified') else '待核'} | "
                f"{_cell(detail)[:300]} |")
        lines.append("")
    if chains:
        ordered = sorted(chains, key=lambda c: -((c.get("score") or {}).get("total", 0)))
        lines.append("| # | 链路 | 状态 | 分数 | 等级 | 分析人 |")
        lines.append("|---:|---|---|---:|---|---|")
        for index, chain in enumerate(ordered, start=1):
            total = (chain.get("score") or {}).get("total", "—")
            grade = (chain.get("score") or {}).get("grade", "—")
            lines.append(f"| {index} | {_cell(chain['title'])} | {chain.get('statusLabel', chain['status'])} | "
                         f"{total} | {grade} | {_cell(chain.get('analysisBy') or '—')} |")
        lines.append("")
        for index, chain in enumerate(ordered, start=1):
            lines.extend(_chain_detail(chain, index))
    else:
        lines.append("_没有候选链。_")
        lines.append("")

    lines.append("## 5. 审计记录")
    lines.append("")
    if audits:
        for auditing in audits:
            lines.append(f"### {auditing['scope']} · {auditing['auditor']} · "
                         f"{auditing['verdict']}（{auditing['score']} 分）")
            lines.append("")
            lines.append(f"- 主题：{_cell(auditing['subject'])}")
            rubric = auditing.get("rubric") or {}
            if rubric:
                lines.append("- 分项：" + "，".join(f"{k} {v}" for k, v in rubric.items()))
            samples = auditing.get("samples") or []
            if samples:
                lines.append("")
                lines.append("| 抽样 | 期望 | 实际 | 判定 |")
                lines.append("|---|---|---|---|")
                for sample in samples:
                    match = sample.get("match")
                    mark = "通过" if match is True else ("不通过" if match is False else "未判定")
                    lines.append(f"| {_cell(sample.get('ref'))} | {_cell(sample.get('expected'))} | "
                                 f"{_cell(sample.get('observed'))} | {mark} |")
            if auditing.get("notes"):
                lines.append("")
                lines.append(f"> {auditing['notes']}")
            lines.append("")
    else:
        lines.append("_尚无审计记录。_")
        lines.append("")

    lines.append("## 6. 评分口径与硬性上限")
    lines.append("")
    lines.append("| 维度 | 权重 | 说明 |")
    lines.append("|---|---:|---|")
    for dim in SCORE_DIMENSIONS:
        lines.append(f"| {dim['label']} | {dim['max']} | {dim['desc']} |")
    lines.append("")
    lines.append("硬性上限（无法用主观分绕过）：")
    lines.append("")
    for rule in CAP_RULES:
        lines.append(f"- **{rule['label']}**：总分 ≤ {rule['cap']}。{rule['detail']}")
    lines.append("")

    lines.append("## 7. 仿真与复现建议")
    lines.append("")
    lines.append("1. 取对应型号/版本固件，`binwalk`/`unsquashfs` 解包 rootfs，确认目标二进制与架构。")
    lines.append("2. 能用用户态解决的（单个 CGI/bin），用 `qemu-<arch>` + `chroot` 跑；")
    lines.append("   需要完整管理面的，用 `systemd-nspawn` 或虚拟机起最小镜像。")
    lines.append("3. 复现只做到「验证可控性与过滤是否生效」：记录请求、响应、日志，不保留武器化载荷。")
    lines.append("4. 仿真通过后，把运行记录作为证据写回链路，评审可把保真度拉到 15/15。")
    lines.append("")

    lines.append("## 8. 组合拳：下一步优先级")
    lines.append("")
    for index, rec in enumerate(_recommendations(view), start=1):
        lines.append(f"{index}. {rec}")
    lines.append("")
    lines.append("> 组合拳要点：**先证伪再证真**。先用补丁 diff / 版本区间把不可能的分支砍掉，"
                 "再把资源压在「已定位到行、只差绕过或仿真」的链上。")
    lines.append("")

    lines.append("## 9. 证据索引")
    lines.append("")
    refs = {}
    for chain in chains:
        for evidence in chain.get("evidence") or []:
            refs.setdefault(str(evidence.get("ref")), set()).add(evidence.get("kind", ""))
    for finding in findings:
        for ref in finding.get("refs") or []:
            refs.setdefault(str(ref), set()).add(finding["kind"])
    if refs:
        lines.append("| 引用 | 类型 |")
        lines.append("|---|---|")
        for ref, kinds in sorted(refs.items())[:80]:
            lines.append(f"| `{_cell(ref)}` | {_cell(', '.join(sorted(kinds)))} |")
        lines.append("")
    else:
        lines.append("_没有证据引用。_")
        lines.append("")

    lines.append("## 10. 附录")
    lines.append("")
    # 10.1 人工放行：不可隐藏，进报告
    forced = list(eng.get("forcedGates") or [])
    user_audits = [f for f in findings
                   if str(f.get("provenance") or "") == "user"
                   and str(f.get("kind") or "") == "audit"]
    lines.append("### 10.1 人工放行记录")
    lines.append("")
    if forced or user_audits:
        lines.append("| 关卡 | 放行理由 | 记录 |")
        lines.append("|---|---|---|")
        for gate in forced:
            lines.append(f"| {_cell(gate)} | {_cell(eng.get('forceReason') or '人工放行')} | "
                         "人工放行（provenance=user） |")
        for item in user_audits[:20]:
            lines.append(f"| {_cell((item.get('refs') or ['-'])[0])} | "
                         f"{_cell(item.get('detail') or item.get('title'))} | {_cell(item.get('title'))} |")
        lines.append("")
    else:
        lines.append("_无人工放行记录（所有关卡均按规则通过）。_")
        lines.append("")
    # 10.2 审计保留意见：两轮补审仍 fail 的 scope 不会被洗成 pass
    audit_done = {}
    for task in view.get("tasks") or []:
        kind = str(task.get("kind") or "")
        if kind.startswith("judge.audit.") and task.get("status") == "done":
            scope = kind.split(".")[-1]
            audit_done[scope] = audit_done.get(scope, 0) + 1
    caveats = [a for a in audits
               if str(a.get("verdict")) == "fail" and audit_done.get(str(a.get("scope")), 0) >= 2]
    lines.append("### 10.2 审计保留意见")
    lines.append("")
    if caveats:
        for item in caveats:
            lines.append(f"- **{_cell(item.get('scope'))}**：经 {audit_done.get(item.get('scope'), 0)} 轮"
                         f"补审仍为 fail（{_cell(item.get('subject') or '')}），按保留意见放行，"
                         "不视为通过。")
            if item.get("notes"):
                lines.append(f"  - {_cell(item.get('notes'))}")
        lines.append("")
    else:
        lines.append("_无保留意见（审计无两轮仍 fail 的 scope）。_")
        lines.append("")
    lines.append("### 10.3 报告元信息")
    lines.append("")
    lines.append("| 项 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| 生成器 | {APP_NAME} v{APP_VERSION} |")
    lines.append(f"| 任务 | `{eng['id']}` |")
    lines.append(f"| 阶段 | {eng['phase']} |")
    lines.append(f"| 补漏轮次 | {eng.get('round', 1)} |")
    lines.append(f"| 运行时长信息 | 创建于 {eng['createdAt']} |")
    lines.append("")
    logs = view.get("logs") or []
    if logs:
        lines.append("**运行日志（尾部）**")
        lines.append("")
        lines.append("```text")
        for log in logs[-25:]:
            lines.append(f"[{log['level']}] {log['source']}: {log['text'][:300]}")
        lines.append("```")
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_本报告由编排台自动生成：所有分数、上限与审计结论均来自可复核记录；"
                 "缺固件/源码的部分已明确标注为假设，不应作为漏洞公告直接发布。_")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- HTML

def _inline(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", escaped)
    escaped = re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
                     r'<a href="\2" rel="noreferrer noopener">\1</a>', escaped)
    return escaped


def md_to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    out: list[str] = []
    index = 0
    in_code = False
    code_buffer: list[str] = []
    list_open = False
    table_open = False

    def close_list():
        nonlocal list_open
        if list_open:
            out.append("</ul>")
            list_open = False

    def close_table():
        nonlocal table_open
        if table_open:
            out.append("</table>")
            table_open = False

    while index < len(lines):
        line = lines[index]
        if line.strip().startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_buffer)) + "</code></pre>")
                code_buffer = []
                in_code = False
            else:
                close_list()
                close_table()
                in_code = True
            index += 1
            continue
        if in_code:
            code_buffer.append(line)
            index += 1
            continue
        stripped = line.strip()
        if not stripped:
            close_list()
            close_table()
            index += 1
            continue
        if stripped.startswith("|") and index + 1 < len(lines) and \
                re.match(r"^\|[\s:|-]+\|$", lines[index + 1].strip()):
            close_list()
            headers = [cell.strip() for cell in stripped.strip("|").split("|")]
            out.append("<table><thead><tr>" +
                       "".join(f"<th>{_inline(cell)}</th>" for cell in headers) + "</tr></thead><tbody>")
            table_open = True
            index += 2
            while index < len(lines) and lines[index].strip().startswith("|"):
                cells = [cell.strip() for cell in lines[index].strip().strip("|").split("|")]
                out.append("<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in cells) + "</tr>")
                index += 1
            out.append("</tbody></table>")
            table_open = False
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            close_list()
            close_table()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            index += 1
            continue
        if re.match(r"^---+$", stripped):
            close_list()
            close_table()
            out.append("<hr />")
            index += 1
            continue
        if stripped.startswith(">"):
            close_list()
            close_table()
            out.append(f"<blockquote>{_inline(stripped.lstrip('> ').strip())}</blockquote>")
            index += 1
            continue
        item = re.match(r"^[-*]\s+(.*)$", stripped)
        if item:
            close_table()
            if not list_open:
                out.append("<ul>")
                list_open = True
            out.append(f"<li>{_inline(item.group(1))}</li>")
            index += 1
            continue
        numbered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        if numbered:
            close_table()
            if not list_open:
                out.append("<ul>")
                list_open = True
            out.append(f"<li>{_inline(numbered.group(2))}</li>")
            index += 1
            continue
        close_list()
        close_table()
        out.append(f"<p>{_inline(stripped)}</p>")
        index += 1
    if in_code:
        out.append("<pre><code>" + html.escape("\n".join(code_buffer)) + "</code></pre>")
    close_list()
    close_table()
    return "\n".join(out)


HTML_SHELL = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 40px 20px 80px; background: #0d1117; color: #e6edf3;
  font: 14px/1.7 system-ui, "Segoe UI", "Microsoft YaHei", sans-serif; }}
main {{ max-width: 1000px; margin: 0 auto; }}
h1 {{ font-size: 26px; line-height: 1.3; margin: 0 0 16px; }}
h2 {{ font-size: 20px; margin: 40px 0 12px; padding-bottom: 6px;
  border-bottom: 1px solid #2a3441; }}
h3 {{ font-size: 16px; margin: 26px 0 8px; }}
p, li {{ color: #d5dde6; }}
blockquote {{ margin: 12px 0; padding: 8px 14px; border-left: 3px solid #4cc2ff;
  background: #151b23; color: #9aa7b4; }}
code {{ font-family: ui-monospace, "Cascadia Code", Consolas, monospace;
  background: #1c232d; padding: 1px 5px; border-radius: 4px; font-size: 12.5px; }}
pre {{ background: #151b23; border: 1px solid #2a3441; border-radius: 8px;
  padding: 14px; overflow: auto; }}
pre code {{ background: none; padding: 0; }}
table {{ width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 13px; }}
th, td {{ border: 1px solid #2a3441; padding: 7px 10px; text-align: left; vertical-align: top; }}
th {{ background: #1c232d; font-weight: 600; }}
tbody tr:nth-child(even) {{ background: #11171f; }}
a {{ color: #4cc2ff; }}
hr {{ border: none; border-top: 1px solid #2a3441; margin: 36px 0; }}
@media print {{ body {{ background: #fff; color: #111; }} th {{ background: #eee; }}
  blockquote, pre, code {{ background: #f6f8fa; color: #111; }} }}
</style>
</head>
<body><main>
{body}
</main></body></html>
"""


# 【入口】生成并落盘 report.md / report.html；返回 {markdown, html, path, htmlPath}。
def build(engine, eid: str) -> dict:
    view = engine.view(eid)
    runtime_kind = engine.settings.data["runtime"].get("kind", "mock")
    markdown = build_markdown(view, runtime_kind)
    target = view["target"]
    title = f"{target.get('brand', '')} {target.get('model', '')} 漏洞分析报告"
    html_text = HTML_SHELL.format(title=html.escape(title), body=md_to_html(markdown))
    run_dir = os.path.join(engine.runs_dir, eid)
    os.makedirs(run_dir, exist_ok=True)
    md_path = os.path.join(run_dir, "report.md")
    html_path = os.path.join(run_dir, "report.html")
    with open(md_path, "w", encoding="utf-8") as handle:
        handle.write(markdown)
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(html_text)
    engine._set_config(eid, {"reportPath": md_path, "reportHtml": html_path,
                             "reportAt": now_iso()})
    return {"markdown": markdown, "html": html_text, "path": md_path, "htmlPath": html_path}
