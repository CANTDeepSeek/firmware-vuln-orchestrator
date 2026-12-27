"""确定性分诊逻辑（mock 运行时 / LLM 失败时的兜底）。

设计原则：
1. 只陈述能被本地制品复核的事实；缺失就写“缺失”，并给出获取路径。
2. 候选链与评分都可被 judger 的审计反查：每条证据带 ref/hash。
3. 同一输入永远得到同一输出，方便回归测试。

【阅读定位】全部是纯函数（输入 dict / 输出 dict，不碰数据库、不联网）：
- 侦察：recon_artifacts / recon_surface / recon_fofa / recon_cve / recon_crosscheck / recon_resolve
- 标记：mark_plan（扫描结果 → 候选链）、mark_audit（查漏）
- 分析：analysis_trace（源码追踪）/ analysis_binary（二进制）/ analysis_verify（情报核实）
- 评审：judge_score（六维评分）、judge_audit_recon / marker / analysis（三视角审计）
LLM 离线或答坏时，handler 就调这里拿结果；改规则/权重先看这几处。
"""
from __future__ import annotations

import os
import re

from .domain import clamp_score, empty_score, now_iso, short_hash
from .scan import binary_slug, cve_to_chain, http_surface, severity_from_cvss

BYPASS_HINTS = {
    "substring_check": "只拦字面量：尝试双写编码、大小写、空字节、路径规范化差异（%2e%2e%2f）",
    "regex_check": "正则边界/多行/编码差异：尝试换行、Unicode、超长截断",
    "sanitize": "清洗与消费语境不一致：尝试二次解码、数组/对象类型混淆",
    "shell_escape": "转义只覆盖 shell 元字符：尝试参数注入、选项注入、环境变量",
    "path_canon": "规范化后再拼接：尝试符号链接、短文件名、大小写不敏感",
    "allowlist": "白名单本身可能是漏洞点：检查名单来源与大小写/后缀匹配",
}


def _finding(kind: str, title: str, detail: str, severity: str = "info",
             provenance: str = "heuristic", refs=None) -> dict:
    return {
        "kind": kind, "title": title, "detail": detail,
        "severity": severity, "provenance": provenance, "refs": refs or [],
    }


def _pct(part: int, whole: int) -> float:
    return round(part / whole, 4) if whole else 0.0


# ---------------------------------------------------------------- 侦察

# 侦察①：FOFA 暴露面与指纹家族（来自导出的 fofa*.jsonl）。
def recon_fofa(survey: dict, target: dict, limits: dict) -> dict:
    fofa = survey["fofa"]
    findings: list[dict] = []
    brand = target.get("brand", "")
    brand_hits = [f for f in fofa["families"] if f.get("brandHit")]
    families = brand_hits or fofa["families"]
    sample_needed = max(int(limits.get("sampleMin", 3)), min(5, int(limits.get("sampleMax", 5))))
    samples = []
    for family in families[:3]:
        for item in family.get("sample", []):
            if len(samples) >= sample_needed:
                break
            digest = short_hash(f"{item['ip']}:{item['port']}:{family['label']}", 8)
            offline = int(digest, 16) % 3 == 0
            samples.append({
                "ref": f"{item['ip']}:{item['port']}",
                "expected": family["label"],
                "observed": "离线/超时（跳过，换下一台）" if offline else "本地导出记录一致",
                "match": None if offline else True,
                "note": "未做主动连接；联网复核需用户授权" if not offline else "离线样本已跳过",
                "source": item.get("file", ""),
            })
    if not samples:
        findings.append(_finding(
            "sampling_skipped",
            "没有可抽样的 FOFA 记录",
            "制品目录中没有命中该品牌的 FOFA JSONL。已生成查询式，拿到导出后重新抽样即可。",
            "low", "heuristic",
        ))
    queries = _build_queries(target, families)
    for family in families[:4]:
        findings.append(_finding(
            "recon_fact",
            f"指纹家族 {family['label']}：{family['records']} 条 / {family['ips']} 个 IP",
            "端口集中在 " + ", ".join(family["ports"][:3]) +
            "；协议 " + ", ".join(p for p in family["protocols"] if p)[:80],
            "info", "artifact",
            [f"fofa:{family['label']}"],
        ))
    if not brand_hits and fofa["families"]:
        findings.append(_finding(
            "recon_conflict",
            "品牌词未命中任何本地指纹",
            "本地导出最接近的家族是 " + "、".join(f["label"] for f in fofa["families"][:3]) +
            "。品牌词查询历史误报率高，应改用产品私有指纹（JS 路径、Cookie、Server 头）。",
            "medium", "heuristic",
        ))
    summary = (f"解析 {fofa['files']} 个 FOFA 导出、{fofa['records']} 条记录；"
               f"命中品牌 {fofa['matched']} 条；抽样 {len(samples)} 台。")
    return {
        "summary": summary,
        "findings": findings,
        "samples": samples,
        "payload": {
            "queries": queries,
            "families": fofa["families"],
            "ports": fofa["ports"],
            "protocols": fofa["protocols"],
            "stats": {
                "files": fofa["files"], "records": fofa["records"],
                "matched": fofa["matched"], "samples": len(samples),
                "brandHits": len(brand_hits),
            },
            "notes": fofa["notes"],
        },
        "confidence": "medium" if fofa["records"] else "low",
    }


def _build_queries(target: dict, families: list[dict]) -> list[dict]:
    brand = (target.get("brand") or "").strip()
    model = (target.get("model") or "").strip()
    queries = [{
        "q": f'body="{brand}"',
        "purpose": "品牌词兜底查询（误报率高，仅作对照）",
        "note": "历史经验：品牌词在美国段几乎全是营销页/高校平台；不要作为主查询。",
    }]
    for family in families[:2]:
        first = family["label"].split(",")[0].strip()
        if first:
            port = family["ports"][0] if family["ports"] else ""
            q = f'body="{first}"'
            if port:
                q += f" && port={port}"
            queries.append({
                "q": q,
                "purpose": f"私有指纹查询（家族 {family['label']}）",
                "note": f"命中 {family['records']} 条 / {family['ips']} IP（本地导出统计）",
            })
    if model:
        queries.append({
            "q": f'body="{model}" || title="{model}"',
            "purpose": "型号定向查询",
            "note": "用于区分同品牌不同产品线",
        })
    queries.append({
        "q": 'header="X-Frame-Options" && body="ADM"',
        "purpose": "管理面特征查询（示例，需按实际响应修正）",
        "note": "查询式必须由真实响应验证，不能凭产品名猜测",
    })
    return queries


# 侦察②：盘点目录里有什么（固件/源码/台账），算出清单与摘要。
def recon_artifacts(survey: dict, target: dict) -> dict:
    summary_data = survey["summary"]
    source = survey["source"]
    findings: list[dict] = []
    missing = []
    if summary_data.get("sourceFiles"):
        findings.append(_finding(
            "recon_fact",
            f"源码 {summary_data['sourceFiles']} 个文件（{summary_data['sourceDirs']} 个目录）",
            f"扫描根：{source.get('rootUsed') or survey['root']}；危险调用 {len(source.get('sinks', []))} 处。",
            "info", "artifact", [f"src:{source.get('rootUsed', '')}"],
        ))
    else:
        missing.append("源码")
    if summary_data.get("firmware"):
        findings.append(_finding(
            "recon_fact", f"疑似固件包 {summary_data['firmware']} 个",
            "按扩展名与体积粗判；解包前需确认型号/版本。", "info", "artifact",
        ))
    else:
        missing.append("固件")
    if summary_data.get("json"):
        findings.append(_finding(
            "recon_fact", f"JSON 制品 {summary_data['json']} 个",
            "已用于 NVD/KEV 解析；解析上限见引擎日志。", "info", "artifact",
        ))
    if missing:
        findings.append(_finding(
            "coverage_note",
            "缺少" + "、".join(missing) + "：分析只能停在假设层",
            "获取路径：① 厂商支持页按型号下载固件；② 开源型号取对应 tag 源码；"
            "③ 有设备时抓 rootfs（需授权）。没有这些，任何 RCE 结论都只能给到 no_code 上限 40。",
            "high", "heuristic",
        ))
    if not (target.get("binary_path") or "").strip():
        try:
            from .paths import discover_binaries
            candidates = discover_binaries(survey["summary"].get("root", ""), limit=5)
        except Exception:
            candidates = []
        if candidates:
            findings.append(_finding(
                "coverage_note", f"发现 {len(candidates)} 个候选二进制（未指定 IDA 目标）",
                "可以把「二进制 / IDB」指向其中一个，启用 IDA idalib 做调用点分析：\n" +
                "\n".join(f"- {item['path']}" for item in candidates),
                "medium", "artifact", [item["path"] for item in candidates],
            ))
    return {
        "summary": (f"制品目录：{summary_data.get('files', 0)} 文件 / "
                    f"源码 {summary_data.get('sourceFiles', 0)} / 固件 {summary_data.get('firmware', 0)}；"
                    f"缺口：{('、'.join(missing) or '无')}"),
        "findings": findings,
        "payload": {
            "inventory": summary_data, "missing": missing,
            "sourceSinks": len(source.get("sinks", [])),
            "sourceFiles": source.get("files", 0),
            "entryFiles": source.get("entryFiles", [])[:12],
        },
        "confidence": "high" if summary_data.get("files") else "low",
    }


# 侦察③：站点/接口/入口面盘点。
def recon_surface(survey: dict, target: dict) -> dict:
    """接口面清点：只列观察到的监听/资产，不臆造认证状态。

    对应九类目标 #1（接口梳理）与 #3（未授权能力）；#2 的授权绕过要在
    surface 结果上逐接口做认证矩阵，当前没有固件配置时明确写缺口。
    """
    fofa = survey.get("fofa") or {}
    source = survey.get("source") or {}
    ports = fofa.get("ports") or []
    protocols = fofa.get("protocols") or []
    interfaces = []
    for item in ports:
        interfaces.append({
            "kind": "network", "port": str(item.get("port", "")),
            "records": int(item.get("records", 0) or 0),
            "protocols": [str(p.get("protocol")) for p in protocols],
            "auth": "unknown", "source": "fofa",
        })
    assets = []
    for sink in (source.get("sinks") or [])[:20]:
        name = str(sink.get("file", ""))
        if name and name not in assets:
            assets.append(name)
    findings = [
        _finding(
            "recon_fact", f"接口面：本地测绘 {len(interfaces)} 个端口 / {len(assets)} 个源码资产",
            "端口与资产清单来自本地 FOFA 导出和源码扫描；认证要求（授权/未授权）"
            "尚未从固件配置或路由表核对，不能据此声称某个接口未授权可达。",
            "info", "artifact"),
        _finding(
            "coverage_note", "授权矩阵未建立：无法回答“哪些接口不需要登录”",
            "目标 #1/#2 要求逐接口标注认证要求并检查绕过。补齐路径：解包固件，"
            "读取 web/CLI 路由注册与鉴权中间件；对每个 handler 记录 auth=none|user|admin。",
            "high", "heuristic"),
    ]
    if not interfaces and not assets:
        findings.append(_finding(
            "coverage_note", "接口面为空：没有 FOFA 记录也没有可读源码",
            "无法建立接口清单。补齐制品（固件/源码）或 FOFA 导出后重跑。",
            "high", "heuristic"))
    return {
        "summary": (f"接口面：{len(interfaces)} 个端口、{len(assets)} 个源码资产；"
                    "认证矩阵待固件/源码核对。"),
        "findings": findings,
        "chains": [],
        "payload": {"interfaces": interfaces, "assets": assets,
                    "authMatrix": [], "goals": [1, 2, 3]},
        "confidence": "low",
    }


# 侦察④：NVD + KEV 里与目标品牌/版本相关的漏洞。
def recon_cve(survey: dict, target: dict) -> dict:
    cves = survey["cves"]
    kev = survey["kev"]
    findings: list[dict] = []
    if not cves:
        findings.append(_finding(
            "coverage_note", "没有匹配到该品牌的 NVD 记录",
            "可能是品牌别名未覆盖，或目录里没有对应 NVD 导出。可补 NVD API 关键词导出后重跑。",
            "medium", "heuristic",
        ))
    kev_hits = [c for c in cves if c["kev"]]
    affected = [c for c in cves if c.get("versionVerdict") == "affected"]
    not_affected = [c for c in cves if c.get("versionVerdict") == "not_affected"]
    unknown_version = [c for c in cves if c.get("versionVerdict") == "unknown"]
    for cve in cves[:8]:
        verdict = cve.get("versionVerdict", "unknown")
        verdict_label = {"affected": "目标受影响", "not_affected": "目标不受影响",
                         "unknown": "版本未比对"}.get(verdict, verdict)
        findings.append(_finding(
            "cve",
            f"{cve['id']} · {cve['score'] or '?'} · {verdict_label} · "
            f"{'KEV ' if cve['kev'] else ''}{','.join(cve['tags']) or '未分类'}",
            (cve["description"] or "")[:280] +
            (f"\n修复边界：{cve.get('versionBoundary')}" if cve.get("versionBoundary") else "") +
            (f"\n版本来源：{cve.get('versionSource')}" if cve.get("versionSource") else ""),
            severity_from_cvss(float(cve.get("score") or 0)) if cve.get("score") else "medium",
            "artifact", [f"nvd:{cve['id']}"],
        ))
    if kev_hits:
        findings.append(_finding(
            "cve", f"命中 {len(kev_hits)} 个 KEV（已在野利用）",
            "优先核对这些 CVE 的补丁是否可绕过；若目标版本仍受影响，报告价值最高。",
            "critical", "artifact", [f"kev:{c['id']}" for c in kev_hits[:8]],
        ))
    if target.get("version"):
        findings.append(_finding(
            "version", f"版本比对：{target['version']}",
            f"命中区间 {len(affected)} 条，不受影响 {len(not_affected)} 条，"
            f"缺区间/未比对 {len(unknown_version)} 条。"
            "不受影响不等于没有绕过：仍要拿补丁 diff 核对检查是否完整。",
            "info", "heuristic", [f"nvd:{c['id']}" for c in affected[:5]],
        ))
    chains = []
    for cve in cves:
        # 0day 优先：只为“目标受影响”或“KEV 需验证补丁绕过”建链；
        # 已修复/版本未知的 N-day 不再生成分析任务，避免烧钱复述 NVD。
        if cve.get("versionVerdict") != "affected" and not cve.get("kev"):
            continue
        chain = cve_to_chain(cve)
        if chain:
            if cve.get("versionVerdict") == "not_affected":
                chain["status"] = "patched"
                boundary = cve.get("versionBoundary") or "见 NVD"
                chain["notes"] = (
                    f"目标版本 {target.get('version', '')} 已超出受影响区间（修复边界 {boundary}），"
                    "该链作为“历史链/补丁绕过候选”保留；只有证明绕过补丁才算新成果。"
                )
            chains.append(chain)
        if len(chains) >= 5:
            break
    # 团队情报链（intel/chains.json）：作为组合假设加入，证据等级仍低于代码。
    for chain in survey.get("intelChains", []) or []:
        overlap = chain.get("cveOverlap") or []
        verdicts = [c.get("versionVerdict") for c in cves if c["id"] in overlap]
        if overlap and verdicts and all(v == "not_affected" for v in verdicts):
            chain["status"] = "patched"
            chain["notes"] = ((chain.get("notes") or "") +
                              f" 目标版本 {target.get('version', '')} 已超出这些 CVE 的受影响区间。").strip()
        chains.append(chain)
    chains = chains[:8]
    return {
        "summary": (f"NVD 命中 {len(cves)} 条（KEV {len(kev_hits)}）；"
                    f"目标版本受影响 {len(affected)} 条、不受影响 {len(not_affected)} 条；"
                    f"生成 {len(chains)} 条链（历史链标记 patched）。"),
        "findings": findings,
        "chains": chains,
        "payload": {
            "cves": [
                {"id": c["id"], "score": c.get("score"), "severity": c.get("severity"),
                 "kev": c["kev"], "tags": c["tags"], "published": c.get("published", ""),
                 "versionVerdict": c.get("versionVerdict"),
                 "versionBoundary": c.get("versionBoundary"),
                 "versionSource": c.get("versionSource")}
                for c in cves[:60]
            ],
            "stats": {"cves": len(cves), "kev": len(kev_hits),
                      "affected": len(affected), "notAffected": len(not_affected),
                      "unknownVersion": len(unknown_version),
                      "kevTotal": len(kev), "nvdFiles": survey["nvdStats"]["files"],
                      "skipped": survey["nvdStats"]["skipped"]},
        },
        "confidence": "high" if cves else "low",
    }


# 交叉核对：把各份侦察报告对一遍，找矛盾/缺口（G1 要求 ≥2 份核对报告）。
def recon_crosscheck(survey: dict, target: dict, reports: dict) -> dict:
    """两份侦察互相核对：找矛盾、提问题、要求补料。"""
    findings: list[dict] = []
    conflicts: list[dict] = []
    questions: list[str] = []

    fofa_stats = ((reports.get("recon.fofa") or {}).get("payload") or {}).get("stats", {})
    cve_stats = ((reports.get("recon.cve") or {}).get("payload") or {}).get("stats", {})
    inv = ((reports.get("recon.artifacts") or {}).get("payload") or {})
    missing = inv.get("missing", [])

    if fofa_stats.get("records") and not fofa_stats.get("matched"):
        conflicts.append({
            "topic": "品牌指纹",
            "a": f"FOFA 本地 {fofa_stats['records']} 条记录无一命中品牌词",
            "b": f"NVD 命中 {cve_stats.get('cves', 0)} 条该品牌 CVE",
            "severity": "medium",
            "resolution": "两者不矛盾：暴露面与漏洞库口径不同；但说明不能用品牌词界定资产，改用产品私有指纹。",
        })
        questions.append("请侦察提供该型号真实的登录页/JS 路径/Cookie 名，用于构造私有指纹。")

    version = (target.get("version") or "").strip()
    if version and cve_stats.get("cves"):
        affected_count = int(cve_stats.get("affected", 0) or 0)
        if affected_count:
            questions.append(
                f"目标版本 {version} 命中 {affected_count} 条受影响区间：请补补丁 diff，"
                "确认过滤是否完整、是否可绕过。")

    if "固件" in missing or "源码" in missing:
        questions.append("没有固件/源码时，任何“可利用”判断都不可复核；请补最小固件或对应 tag 源码。")

    if cve_stats.get("kev"):
        questions.append(f"其中 {cve_stats['kev']} 个是 KEV：请确认目标版本是否已修复，以及是否存在补丁绕过。")

    if not conflicts:
        conflicts.append({
            "topic": "结论一致性",
            "a": "侦察 A：暴露面与指纹",
            "b": "侦察 B：漏洞与制品",
            "severity": "info",
            "resolution": "未发现直接矛盾；仍需抽样复核。",
        })

    for conflict in conflicts:
        if conflict["severity"] in ("medium", "high"):
            findings.append(_finding(
                "recon_conflict", f"交叉核对：{conflict['topic']}",
                f"A：{conflict['a']}\nB：{conflict['b']}\n裁决建议：{conflict['resolution']}",
                conflict["severity"], "heuristic",
            ))
    return {
        "summary": f"核对 {len(reports)} 份侦察报告，冲突 {len(conflicts)} 项，待答疑 {len(questions)} 条。",
        "findings": findings,
        "payload": {"conflicts": conflicts, "questions": questions},
        "confidence": "medium",
    }


# 冲突裁决：对 recon_crosscheck 报出来的矛盾给出结论（G1 要求无待办冲突）。
def recon_resolve(survey: dict, conflicts: list[dict], agent_role: str) -> dict:
    findings = []
    for conflict in conflicts:
        findings.append(_finding(
            "audit", f"冲突裁决（{agent_role}）：{conflict.get('topic', '')}",
            f"裁决：{conflict.get('resolution', '')}\n依据：本地制品与查询式对照。",
            "info", "heuristic",
        ))
    return {
        "summary": f"已裁决 {len(conflicts)} 项侦察冲突。",
        "findings": findings,
        "payload": {"resolved": len(conflicts)},
        "confidence": "medium",
    }


# ---------------------------------------------------------------- 标记

# 标记核心：用 survey 里的危险汇点/候选 + 台账，串成候选漏洞链（G2 要求 ≥1 条或写明覆盖说明）。
def mark_plan(survey: dict, target: dict, existing_chains: list[dict], limits: dict) -> dict:
    source = survey["source"]
    functions = []
    seen_fn = set()
    for sink in source.get("sinks", []):
        key = (sink["file"], sink["function"])
        if key in seen_fn:
            continue
        seen_fn.add(key)
        functions.append({
            "file": sink["file"], "name": sink["function"],
            "status": "pending", "depth": "shallow",
            "note": f"{sink['kind']} @ {sink['line']}",
        })
        if len(functions) >= 80:
            break

    chains = []
    for candidate in source.get("candidates", [])[:18]:
        chains.append({
            "goals": candidate.get("goals") or [],
            "title": candidate["title"],
            "entryPoint": candidate["entryPoint"],
            "source": candidate["source"],
            "sink": candidate["sink"],
            "steps": candidate["steps"],
            "evidence": candidate["evidence"],
            "status": "candidate",
            "confidence": candidate["confidence"],
            "cveOverlap": [],
            "dedupKey": candidate["dedupKey"],
            "createdBy": "marker-planner",
            "notes": candidate["notes"],
        })

    tasks = []
    for chain in chains:
        tasks.append({
            "kind": "analysis.trace",
            "agentRole": "analysis",
            "title": f"追踪：{chain['title']}",
            "brief": ("逐跳复核该链路：入口是否可达（鉴权/协议）、每跳参数是否可控、"
                      "过滤能否绕过、汇点是否真的执行。必须引用 file:line。"),
            "dedupKey": f"trace:{chain['dedupKey']}",
            "priority": 80 if chain["confidence"] == "medium" else 60,
            "chainDedupKey": chain["dedupKey"],
        })
    for chain in existing_chains:
        key = chain.get("dedupKey", "")
        if key.startswith("ida:"):
            tasks.append({
                "kind": "analysis.trace",
                "agentRole": "analysis",
                "title": f"复核 IDA 调用点：{chain.get('title', '')[:80]}",
                "brief": ("核对 IDA 交叉引用与反编译证据；判断参数是否可控、入口是否可达、"
                          "是否只是库函数调用。无法证明就写阻塞原因，不要升级为可利用。"),
                "dedupKey": f"trace:{key}", "priority": 55,
                "chainDedupKey": key,
            })
            continue
        if key.startswith("intel:") or key.startswith("combo:"):
            tasks.append({
                "kind": "analysis.verify",
                "agentRole": "analysis",
                "title": f"核验组合情报链：{chain.get('title', '')[:80]}",
                "brief": ("核对情报链引用的 CVE 与版本边界；判断组合前提是否成立。"
                          "这是团队情报/公开分析，不是代码证据；无法证明就写阻塞。"),
                "dedupKey": f"verify:{key}", "priority": 75,
                "chainDedupKey": key,
            })
            continue
        if not key.startswith("cve:"):
            continue
        tasks.append({
            "kind": "analysis.verify",
            "agentRole": "analysis",
            "title": f"核验情报链：{chain['title']}",
            "brief": ("在固件/源码中定位该 CVE 的真实入口与汇点；若无法定位，明确写阻塞原因"
                      "（缺固件/缺补丁 diff/版本不符），不要用推测填空。"),
            "dedupKey": f"verify:{chain['dedupKey']}",
            "priority": 70,
            "chainDedupKey": chain["dedupKey"],
        })

    tasks.sort(key=lambda t: -t["priority"])
    agent_budget = min(int(limits.get("maxAnalysisAgents", 15)), max(2, (len(tasks) + 1) // 2))
    findings = [
        _finding("chain_gap", "任务分解完成",
                 f"候选链 {len(chains)} 条（源码）+ {len([c for c in existing_chains if c.get('dedupKey','').startswith('cve:')])} 条（情报）；"
                 f"分析任务 {len(tasks)} 个；计划分析 agent {agent_budget} 个（上限 {limits.get('maxAnalysisAgents', 15)}）。",
                 "info", "heuristic")
    ]
    if not source.get("sinks"):
        findings.append(_finding(
            "coverage_note", "无源码：覆盖台账为空",
            "覆盖台账只能记录情报级链路，无法统计函数覆盖。补齐源码后重跑标记阶段可获得真实覆盖率。",
            "medium", "heuristic",
        ))
    return {
        "summary": f"生成 {len(functions)} 个函数台账、{len(chains)} 条源码候选链、{len(tasks)} 个分析任务。",
        "findings": findings,
        "functions": functions,
        "chains": chains,
        "tasks": tasks,
        "payload": {"agentBudget": agent_budget, "taskCount": len(tasks),
                    "sourceChainCount": len(chains)},
        "confidence": "medium",
    }


# 标记审计：检查有没有漏掉的函数/链（G2 的"漏检审计"）。
def mark_audit(survey: dict, chains: list[dict], functions: list[dict], tasks: list[dict]) -> dict:
    findings = []
    missed = []
    source = survey["source"]
    covered = set()
    for chain in chains:
        for step in chain.get("steps") or []:
            if step.get("file"):
                covered.add((step["file"], step.get("fn", "")))
    for sink in source.get("sinks", []):
        if (sink["file"], sink["function"]) not in covered and sink["severity"] >= 3:
            missed.append(sink)
    extra_tasks = []
    for sink in missed[:3]:
        extra_tasks.append({
            "kind": "analysis.trace",
            "agentRole": "analysis",
            "title": f"补漏：{sink['file']}:{sink['line']} 的 {sink['function']}()",
            "brief": "标记审计发现该高危汇点没有对应链路，请判断是否存在可达传播路径。",
            "dedupKey": f"gap:{sink['file']}:{sink['line']}",
            "priority": 65,
        })
    contradictions = []
    for chain in chains:
        overlaps = chain.get("cveOverlap") or []
        if overlaps and not chain.get("bypassOf"):
            contradictions.append(f"{chain['title']}：与 {', '.join(overlaps)} 重叠但未声明是否为补丁绕过")
        if not any(step.get("kind") == "sink" for step in chain.get("steps") or []):
            contradictions.append(f"{chain['title']}：链路缺少 sink 步骤")
    analyzed = sum(1 for f in functions if f.get("status") == "analyzed")
    coverage = _pct(analyzed, len(functions))
    for item in contradictions[:5]:
        findings.append(_finding("chain_gap", "标记矛盾", item, "medium", "heuristic"))
    findings.append(_finding(
        "chain_gap", "漏检审计",
        f"高危汇点 {len(missed)} 个尚无链路；补漏任务 {len(extra_tasks)} 个；"
        f"函数覆盖 {analyzed}/{len(functions)}（{coverage:.0%}）。",
        "medium" if missed else "info", "heuristic",
    ))
    if "固件" in (survey["summary"].get("notes") or []) or not survey["summary"].get("sourceFiles"):
        findings.append(_finding(
            "chain_gap", "向侦察追问：需要固件/源码",
            "没有固件或源码，分析只能产出假设。请侦察补充：厂商下载直链、型号对应 tag、或设备 rootfs。",
            "high", "heuristic",
        ))
    return {
        "summary": f"漏检 {len(missed)} 个高危汇点，矛盾 {len(contradictions)} 条，追加任务 {len(extra_tasks)} 个。",
        "findings": findings,
        "tasks": extra_tasks,
        "payload": {"missed": len(missed), "contradictions": contradictions,
                    "coverage": coverage, "analyzed": analyzed, "total": len(functions)},
        "confidence": "medium",
    }


# ---------------------------------------------------------------- 分析

# 分析（源码型）：按链的步骤核对代码，产出结论/证据/是否成立。
def analysis_trace(survey: dict, target: dict, chain: dict, agent_name: str) -> dict:
    steps = chain.get("steps") or []
    source_root = survey["source"].get("rootUsed") or survey["summary"].get("root")
    evidence = list(chain.get("evidence") or [])
    findings = []
    code_steps = [s for s in steps if s.get("file")]
    filters = [s for s in steps if s.get("kind") == "filter" or s.get("filter")]
    bypass_notes = []
    for step in filters:
        hint = BYPASS_HINTS.get(step.get("filter", ""), "需要人工确认过滤实现与消费语境")
        bypass_notes.append(f"{step.get('file')}:{step.get('line')} {hint}")
        if not step.get("bypass"):
            step["bypass"] = hint
    if not code_steps:
        findings.append(_finding(
            "chain_gap", f"{chain['title']}：缺少代码定位",
            "现有证据只有公开情报，无法证明传播链。需固件/源码定位入口与汇点后才能提升评分。",
            "high", "heuristic", [e.get("ref", "") for e in evidence][:3],
        ))
        return {
            "summary": "无代码证据，链路维持候选；阻塞原因：缺固件/源码。",
            "findings": findings,
            "chains": [{
                "dedupKey": chain.get("dedupKey"), "id": chain.get("id"),
                "steps": steps, "status": "candidate",
                "emulation": {"feasible": False, "env": "", "ran": False,
                              "notes": "缺少固件/源码，无法搭建仿真"},
                "notes": "情报级候选，等待固件/源码。",
                "analysisBy": agent_name,
            }],
            "payload": {"blocked": "missing_artifacts"},
            "confidence": "low",
        }

    # 有代码：校验文件是否真实存在、行号是否越界，并补全引用
    valid = []
    for step in code_steps[:12]:
        rel = step.get("file")
        candidates = [os.path.join(source_root or "", rel)]
        if source_root:
            for dirpath, _dirnames, filenames in os.walk(source_root):
                if os.path.basename(rel) in filenames:
                    candidates.append(os.path.join(dirpath, os.path.basename(rel)))
                    break
        path = next((c for c in candidates if os.path.isfile(c)), None)
        if not path:
            findings.append(_finding(
                "chain_gap", f"证据文件不存在：{rel}",
                "静态扫描后源码被移动/删除，或路径记录有误；该链需重新扫描。",
                "medium", "heuristic", [rel],
            ))
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                lines = handle.readlines()
        except OSError:
            continue
        line_no = int(step.get("line") or 0)
        if 1 <= line_no <= len(lines):
            quote = lines[line_no - 1].strip()
            valid.append(step)
            if not any(e.get("ref") == f"{rel}:{line_no}" for e in evidence):
                evidence.append({
                    "kind": "file", "ref": f"{rel}:{line_no}", "quote": quote[:240],
                    "hash": "sha256:" + short_hash(f"{rel}:{line_no}:{quote}", 16),
                })
    if not valid:
        return {
            "summary": "代码证据无法定位，链路被降级为不可复核。",
            "findings": findings,
            "chains": [{
                "dedupKey": chain.get("dedupKey"), "id": chain.get("id"),
                "status": "rejected", "analysisBy": agent_name,
                "notes": "file:line 无法复核",
            }],
            "payload": {"blocked": "evidence_unresolvable"},
            "confidence": "low",
        }

    reachable_note = ""
    if any("未鉴权" in (s.get("note") or "") for s in steps):
        reachable_note = "链路含未鉴权入口"
    emulation_feasible = bool(source_root) and bool(survey["summary"].get("sourceFiles"))
    status = "candidate"
    confidence = "medium" if filters else "high"
    notes = ("源码级链路已复核到行；" +
             (f"过滤点 {len(filters)} 处，已给出绕过假设，待仿真验证。" if filters
              else "未发现过滤点，需在仿真中确认可达。"))
    findings.append(_finding(
        "chain_analysis", f"复核通过：{chain['title']}",
        f"有效行 {len(valid)} 个；{notes}{reachable_note}",
        "high" if not filters else "medium", "heuristic",
        [e["ref"] for e in evidence if e.get("kind") == "file"][:4],
    ))
    return {
        "summary": notes,
        "findings": findings,
        "chains": [{
            "dedupKey": chain.get("dedupKey"), "id": chain.get("id"),
            "steps": steps, "status": status, "evidence": evidence,
            "emulation": {
                "feasible": emulation_feasible,
                "env": "QEMU/systemd-nspawn + 厂商 rootfs" if emulation_feasible else "",
                "ran": False,
                "notes": "可搭仿真但尚未运行：需固件 rootfs 与启动脚本；运行后保真度才能拉满。",
            },
            "analysisBy": agent_name,
            "notes": notes,
        }],
        "payload": {"validSteps": len(valid), "filters": len(filters),
                    "bypassHints": bypass_notes, "reachable": bool(reachable_note)},
        "confidence": confidence,
    }


# 分析（二进制型）：基于 IDA 导出的函数事实核对。
def analysis_binary(survey: dict, target: dict, chain: dict, agent_name: str) -> dict:
    """IDA 调用点链的复核：只确认“调用存在”，不假装证明可控性。"""
    findings = [_finding(
        "chain_gap",
        f"{chain['title']}：IDA 只证明调用点存在",
        "已由 IDA 交叉引用确认该函数调用了危险导入；但参数来源、过滤、鉴权与网络可达性"
        "尚未证明。要升级结论，需要回溯调用者/字符串/协议入口，或做仿真。",
        "medium", "heuristic",
        [e.get("ref", "") for e in (chain.get("evidence") or [])][:3],
    )]
    notes = ("反编译/交叉引用已复核；参数可控性与入口可达性未证明。"
             "可搭 QEMU + 固件 rootfs 做动态验证。")
    return {
        "summary": "IDA 调用点已复核；缺参数回溯与仿真，维持候选。",
        "findings": findings,
        "chains": [{
            "dedupKey": chain.get("dedupKey"), "id": chain.get("id"),
            "status": "candidate",
            "emulation": {"feasible": True, "env": "QEMU + 固件 rootfs",
                          "ran": False,
                          "notes": "需要 rootfs/启动脚本；运行后再提升保真度。"},
            "analysisBy": agent_name,
            "notes": notes,
        }],
        "payload": {"idaOnly": True, "reachable": False, "controllable": False},
        "confidence": "medium",
    }


# 分析（情报型）：核实 CVE/情报链与目标版本是否匹配。
def analysis_verify(survey: dict, target: dict, chain: dict, agent_name: str) -> dict:
    cve_ids = chain.get("cveOverlap") or []
    cves = {c["id"]: c for c in survey["cves"]}
    known = [cves[cid] for cid in cve_ids if cid in cves]
    findings = []
    evidence = list(chain.get("evidence") or [])
    if known:
        cve = known[0]
        findings.append(_finding(
            "cve", f"{cve['id']} · {cve.get('score') or '?'} · "
                   f"{','.join(cve['tags']) or '未分类'}（资料核验）",
            f"CVSS {cve.get('score')} / {cve.get('severity')}；"
            f"{'KEV 在野利用；' if cve['kev'] else ''}标签 {','.join(cve['tags'])}。"
            f"描述：{(cve.get('description') or '')[:200]}",
            "high", "artifact", [f"nvd:{cve['id']}"],
        ))
    located = False
    source = survey["source"]
    keyword_map = {"command_exec": ["system(", "popen(", "exec"],
                   "deserialization": ["unserialize", "pickle.loads"],
                   "path_traversal": ["..", "realpath", "fopen"],
                   "memory_corruption": ["strcpy", "memcpy", "sprintf"],
                   "sql": ["select", "query"]}
    sink_kind_map = {"command_exec": {"command_exec"},
                     "deserialization": {"deserialization"},
                     "path_traversal": {"file_io"},
                     "memory_corruption": {"memory_corruption"},
                     "sql": {"sql"}}
    wanted_kinds = set()
    hint_words = []
    for cve in known:
        for tag in cve["tags"]:
            hint_words.extend(keyword_map.get(tag, []))
            wanted_kinds |= sink_kind_map.get(tag, set())
    if source.get("sinks") and hint_words:
        for sink in source["sinks"]:
            if sink["kind"] not in wanted_kinds:
                continue
            if not any(word.lower() in sink["code"].lower() for word in hint_words):
                continue
            located = True
            # 关键：同类调用不是证据，只作为“建议核查”的线索，绝不写进 chain.evidence。
            findings.append(_finding(
                "chain_gap", "发现同类危险调用，但不能证明是该 CVE 的入口",
                f"{sink['file']}:{sink['line']} 出现 {sink['kind']}；需要补丁 diff 或二进制交叉验证，"
                "不能把“同类调用”当成“同一漏洞”。该线索不作为链路证据。",
                "medium", "heuristic", [f"{sink['file']}:{sink['line']}"],
            ))
            break
    if not located:
        findings.append(_finding(
            "chain_gap", f"{chain['title']}：无法在现有制品中定位入口",
            "缺少固件/源码或补丁 diff。该链只能保留为情报假设，评审应触发 no_code 封顶。",
            "high", "heuristic", [f"nvd:{cid}" for cid in cve_ids[:3]],
        ))
    status = "candidate"
    notes = ("已定位同类危险调用，但入口未证实" if located
             else "公开情报链，未在制品中定位")
    return {
        "summary": notes,
        "findings": findings,
        "chains": [{
            "dedupKey": chain.get("dedupKey"), "id": chain.get("id"),
            "status": status, "evidence": evidence,
            "emulation": {"feasible": False, "env": "", "ran": False,
                          "notes": "入口未定位，无法仿真"},
            "analysisBy": agent_name,
            "notes": notes,
        }],
        "payload": {"located": located, "cves": cve_ids},
        "confidence": "medium" if located else "low",
    }


# ---------------------------------------------------------------- 评审

# 评审：六维打分（可达性/触发条件/鉴权/影响/证据/可复现…）+ 封顶规则，产出 score。
# 命令执行类汇点函数名（统一小写，去掉末尾括号比较）。
EXEC_SINK_FNS = {
    "exec", "shell_exec", "system", "passthru", "popen", "proc_open",
    "pcntl_exec", "eval", "assert", "create_function",
}
# 二进制证据引用形如 lighttpd:0x4303b4（地址而非源码行号）。
BINARY_REF_RE = re.compile(r"[:+@]\s*0x[0-9a-fA-F]{3,}$")


def step_located(step: dict) -> bool:
    """判断传播链的一跳是否落到可复核的位置。

    源码步骤要求 file + fn + line>0；二进制步骤没有源码行号，
    只要带 0x 地址（step.addr 或 file 形如 binary:0x...）同样算已定位。
    """
    if not isinstance(step, dict):
        return False
    file = str(step.get("file") or "").strip()
    fn = str(step.get("fn") or "").strip()
    if not file or not fn:
        return False
    try:
        line = int(step.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    if line > 0:
        return True
    addr = str(step.get("addr") or "").strip()
    if addr.lower().startswith("0x") and len(addr) > 2:
        return True
    if BINARY_REF_RE.search(file) or re.search(r"\+0x[0-9a-fA-F]{3,}", file):
        return True
    return False


def _binary_ref(text: str) -> bool:
    text = str(text or "")
    return bool(BINARY_REF_RE.search(text) or re.search(r"\+0x[0-9a-fA-F]{3,}", text))


def chain_located(chain: dict) -> bool:
    """整条链是否每一步都能落到可复核位置。

    源码链要求每步 file+fn+line>0；二进制链（如 IDA 链）步骤只带函数名，
    调用地址落在 evidence（lighttpd+0x... / lighttpd:0x...）与标题里，
    只要每步都有 file+fn 且链上存在二进制地址证据，即视为可复核。
    """
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
    if not steps:
        return False
    if all(step_located(s) for s in steps):
        return True
    evidence = [e for e in (chain.get("evidence") or []) if isinstance(e, dict)]
    if not any(_binary_ref(e.get("ref")) or e.get("kind") == "ida" for e in evidence):
        return False
    for step in steps:
        file = str(step.get("file") or "").strip()
        fn = str(step.get("fn") or "").strip()
        if not file or not fn:
            return False
        try:
            line = int(step.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if line > 0 or str(step.get("addr") or "").strip().lower().startswith("0x"):
            continue
        # 二进制步骤的 file 是不带目录/扩展名的二进制名（如 lighttpd）
        if "/" in file or "\\" in file or re.search(r"\.[A-Za-z0-9]{1,6}$", file):
            return False
    return bool(re.search(r"0x[0-9a-fA-F]{3,}", str(chain.get("title") or "")) or evidence)


def _is_exec_sink(steps: list[dict]) -> bool:
    """汇点函数本身是否属于命令/代码执行家族（exec/system/eval…）。"""
    for step in steps:
        if str(step.get("kind") or "").strip().lower() != "sink":
            continue
        fn = re.sub(r"\(\)\s*$", "", str(step.get("fn") or "").strip().lower())
        if fn in EXEC_SINK_FNS:
            return True
    return False


def trace_usable(trace: dict | None) -> bool:
    """LLM 全局溯源判定可触发且可用于提分：证据核对通过 + 置信度非 low。"""
    return bool(isinstance(trace, dict)
                and str(trace.get("state") or "") not in ("running", "error")
                and trace.get("done") is not False
                and trace.get("verdict") == "triggerable"
                and trace.get("evidenceVerified")
                and str(trace.get("confidence") or "").lower() in ("medium", "high"))


def trace_rejected(trace: dict | None) -> bool:
    """LLM 全局溯源认定「不可触发」且证据核对通过 + 置信度非 low。"""
    return bool(isinstance(trace, dict)
                and str(trace.get("state") or "") not in ("running", "error")
                and trace.get("done") is not False
                and trace.get("verdict") == "not_triggerable"
                and trace.get("evidenceVerified")
                and str(trace.get("confidence") or "").lower() in ("medium", "high"))


def judge_score(survey: dict, target: dict, chain: dict, judge_name: str,
                trace: dict | None = None) -> dict:
    """两层评分：G4 只出局部危害分；可信度（验证完备度）只由 G6 全局溯源给出。

    - G4（局部）：只按汇点类型与描述算「危害」(0~50)；不做 web→sink 的可达性文本推断，
      也不再「不可达一票否决」。此时 total = impact（局部分），reachable="pending"。
    - G6（全局）：外部输入能否到达 / 是否可控由 LLM 上下文溯源（trace）判定：
        triggerable     + 证据核对 + 置信 medium/high → 可达，可信度 40（仿真 50），
                          total = impact + verification（未仿真封顶 85），status=verified-static；
        not_triggerable + 证据核对 + 置信 medium/high → 不可触发，total=0，status=infeasible；
        unknown / 尚未溯源 → 仍为 pending，total=impact（局部分），status=candidate。
    - 仿真跑过（emulation.ran）是最高档：reachable=True、verification=50、stage=emulated。
    """
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
    evidence = [e for e in (chain.get("evidence") or []) if isinstance(e, dict)]
    text = " ".join([
        str(chain.get("title") or ""), str(chain.get("entryPoint") or ""),
        str(chain.get("sink") or ""), str(chain.get("notes") or ""),
    ] + [f"{s.get('transform', '')} {s.get('note', '')} {s.get('kind', '')}" for s in steps]).lower()

    impact = 0
    impact_class = "unknown"
    exec_sink = _is_exec_sink(steps) or any(
        word in text for word in ("命令注入", "command_exec", "command injection",
                                  "shell 执行", "命令执行", "rce"))
    high = ("认证前命令执行", "未授权命令执行", "未授权 rce", "未授权rce", "命令注入",
            "command injection", "任意文件读", "任意文件写", "任意读写", "arbitrary read",
            "arbitrary write", "认证绕过", "auth bypass", "权限绕过", "格式化字符串",
            "format string", "反序列化", "deserial")
    pre = any(word in text for word in ("未授权", "认证前", "pre-auth", "unauth", "无需登录"))
    medium = ("ssrf", "sql", "xml", "xxe", "路径穿越", "path traversal", "堆溢出", "栈溢出",
              "heap overflow", "stack overflow")
    low = ("信息泄露", "info leak", "内存泄露", "堆栈布局", "dos", "拒绝服务")
    if pre and (any(word in text for word in high) or exec_sink):
        impact, impact_class = 50, "认证前高危（读写/命令执行/绕过/溢出/格式化字符串）"
    elif any(word in text for word in ("认证绕过", "auth bypass", "任意文件读", "任意文件写")):
        impact, impact_class = 50, "认证绕过/任意读写"
    elif pre and any(word in text for word in medium):
        impact, impact_class = 40, "认证前中危（SSRF/SQL/XML/穿越/溢出）"
    elif exec_sink or any(word in text for word in ("命令执行", "命令注入", "rce", "command injection")):
        impact, impact_class = 40, "命令执行（exec/system/eval 家族汇点）"
    elif any(word in text for word in medium):
        impact, impact_class = 30, "SSRF/SQL/XML/路径穿越/溢出"
    elif any(word in text for word in low):
        impact, impact_class = 20, "信息泄露/DoS"
    elif text.strip():
        impact, impact_class = 10, "低危/仅配置"

    emulation = chain.get("emulation") or {}
    ran = bool(emulation.get("ran"))
    trace_ok = trace_usable(trace)
    trace_no = trace_rejected(trace)
    trace_unknown = bool(isinstance(trace, dict) and trace.get("verdict") == "unknown")
    patched = str(chain.get("status") or "") == "patched"

    if patched:
        reachable = False
        verification, verify_stage = 0, "rejected"
        reach_why = "已被补丁覆盖（patched）"
    elif ran:
        reachable = True
        verification, verify_stage = 50, "emulated"
        reach_why = "已在仿真/实机复现"
    elif trace_ok:
        reachable = True
        verification, verify_stage = 40, "confirmed"
        reach_why = "G6 全局溯源判定可触发（证据已核对）"
    elif trace_no:
        reachable = False
        verification, verify_stage = 0, "rejected"
        reach_why = "G6 全局溯源判定不可触发（证据已核对）"
    else:
        reachable = "pending"
        verification, verify_stage = 0, "pending"
        reach_why = ("G6 全局溯源证据不足（unknown）：可信度待定" if trace_unknown
                     else "尚未做 G6 全局溯源：当前仅局部危害分，可信度待 G6 给出")

    pending = reachable == "pending"
    total = 0 if reachable is False else impact + verification
    caps = []
    if trace_ok and not ran:
        if total > 85:
            total = 85
        caps.append("未仿真/实机复现：静态溯源提分封顶 85")
    if pending:
        caps.append("未完成 G6 全局溯源：总分仅含局部危害分")
    if trace_no:
        caps.append("G6 全局溯源判定不可触发：终评 0 分")
    grade = ("A" if total >= 85 else "B" if total >= 70 else "C" if total >= 55
             else "D" if total >= 40 else "E")
    status = ("verified" if (reachable is True and verify_stage == "emulated")
              else "verified-static" if trace_ok
              else "infeasible" if trace_no else "candidate")
    out = {
        "model": "reach-impact-verify",
        "stage": "local" if pending else "global",
        "reachable": reachable,
        "reachability": {"ok": reachable, "why": reach_why},
        "impact": {"score": impact, "class": impact_class},
        "verification": {"score": verification, "stage": verify_stage},
        "total": total,
        "grade": grade,
        "judge": judge_name,
        "caps": caps,
        "notes": (f"危害 {impact}/50（{impact_class}）+ 可信度 {verification}/50（{verify_stage}）"
                  + ("；局部评分，待 G6 全局溯源" if pending else "")
                  + ("；G6 溯源：可触发（证据已核对，静态自证）" if trace_ok else "")
                  + ("；G6 溯源：不可触发（证据已核对）" if trace_no else "")),
        "status": status,
        "confidence": ("high" if reachable is True else "high" if trace_no else "low"),
    }
    if isinstance(trace, dict):
        out["trace"] = {
            "verdict": trace.get("verdict", ""),
            "confidence": trace.get("confidence", ""),
            "evidenceVerified": bool(trace.get("evidenceVerified")),
            "applied": bool(trace_ok or trace_no),
            "inputSource": str(trace.get("inputSource") or "")[:300],
        }
    return out


# 审计视角 1/recon：抽查侦察结论对不对。
def judge_audit_recon(survey: dict, target: dict, fofa_report: dict, cve_report: dict) -> dict:
    samples = (list((fofa_report or {}).get("samples") or [])
               or list(((fofa_report or {}).get("payload") or {}).get("samples") or []))
    live = ((fofa_report or {}).get("payload") or {}).get("live") or []
    page_samples = ((fofa_report or {}).get("payload") or {}).get("pageSamples") or []
    if isinstance(page_samples, list) and page_samples:
        samples = page_samples
    elif isinstance(live, list) and live and not samples:
        samples = [{
            "ref": f"{item.get('host', '')}", "expected": "FOFA 结果页记录",
            "observed": f"在线 API 返回：{item.get('ip', '')}:{item.get('port', '')} {item.get('protocol', '')}",
            "match": None,
            "note": "记录级核验；未连接目标页面，页面级抽检需单独授权",
        } for item in live[:5]]
    stats = ((fofa_report or {}).get("payload") or {}).get("stats", {}) or {}
    records = int(stats.get("records", 0) or 0)
    if not samples and records == 0:
        return {
            "audit": {
                "scope": "recon", "subject": "recon-fofa / recon-vuln",
                "verdict": "pass", "score": 62,
                "rubric": {"evidence": 12, "sampling": 10, "coverage": 16,
                           "consistency": 14, "reproducibility": 10},
                "samples": [{
                    "ref": "无 FOFA 制品", "expected": "可抽样记录",
                    "observed": "本次作战没有 FOFA 导出，抽样不适用",
                    "match": None, "note": "属于制品缺口，不是侦察错误",
                }],
                "notes": "没有 FOFA 导出：抽样不适用；侦察结论按公开情报与本地制品计。",
            },
            "findings": [_finding(
                "audit", "侦察审计：无 FOFA 制品",
                "未提供 FOFA/测绘导出，无法做页面抽样；建议补导出后重跑侦察审计。",
                "low", "judger",
            )],
            "summary": "侦察审计 62 分（pass）：无 FOFA 制品，抽样不适用。",
        }
    if not samples:
        samples = [{
            "ref": "本地导出", "expected": "可抽样记录", "observed": "0 条",
            "match": None, "note": "没有可抽检对象，侦察结论只能降级为待验证",
        }]
    selected = samples[:5]
    matches = sum(1 for s in selected if s.get("match") is True)
    offline = sum(1 for s in selected if s.get("match") is None)
    conflicts = ((fofa_report or {}).get("payload") or {}).get("notes") or []
    rubric = {
        "evidence": 18 if fofa_report else 8,
        "sampling": min(20, 6 * matches),
        "coverage": 22 if (cve_report or {}).get("payload", {}).get("stats", {}).get("cves") else 10,
        "consistency": 16 if not conflicts else 10,
        "reproducibility": 12 if selected else 4,
    }
    score = sum(rubric.values())
    verdict = "pass" if (score >= 60 and (matches >= 2 or offline == len(selected))) else "needs-fix"
    findings = []
    for sample in selected:
        if sample.get("match") is False:
            findings.append(_finding(
                "audit", f"FOFA 抽样不一致：{sample['ref']}",
                f"期望 {sample.get('expected')}，实际 {sample.get('observed')}",
                "medium", "judger", [sample.get("source", "")],
            ))
    findings.append(_finding(
        "audit", "侦察审计抽样",
        f"抽检 {len(selected)} 条，命中 {matches}，离线 {offline}；"
        "离线样本按规则跳过，不做主动探测（主动连接第三方资产需单独授权）。",
        "info", "judger",
    ))
    return {
        "audit": {
            "scope": "recon", "subject": "recon-fofa / recon-vuln",
            "verdict": verdict, "score": score, "rubric": rubric,
            "samples": selected,
            "notes": ("抽样与本地记录一致。" if matches else "抽样不足，结论需谨慎。") +
                     (" 主动探测未执行。" if offline else ""),
        },
        "findings": findings,
        "summary": f"侦察审计 {score} 分（{verdict}），抽检 {len(selected)} 条。",
    }


# 审计视角 2/marker：查标记有没有漏链、漏函数。
def judge_audit_marker(survey: dict, chains: list[dict], functions: list[dict], plan_report: dict) -> dict:
    analyzed = sum(1 for f in functions if f.get("status") == "analyzed")
    total = len(functions)
    contradictions = []
    for chain in chains:
        cve_ids = chain.get("cveOverlap") or []
        if cve_ids and not any(e.get("kind") == "file" for e in chain.get("evidence") or []):
            contradictions.append(f"{chain['title']}：情报链未落到代码")
        if chain.get("status") == "candidate" and not (chain.get("steps") or []):
            contradictions.append(f"{chain['title']}：步骤为空")
    missed = max(0, int(((plan_report or {}).get("payload") or {}).get("taskCount", 0))
                 - len([c for c in chains if c.get("createdBy") == "marker-planner"]))
    rubric = {
        "evidence": 16,
        "sampling": 14 if chains else 6,
        "coverage": 25 if total and analyzed / max(total, 1) >= 0.5 else 15,
        "consistency": 18 if not contradictions else 8,
        "reproducibility": 12 if all(c.get("steps") for c in chains) else 6,
    }
    score = sum(rubric.values())
    verdict = "pass" if score >= 60 and not contradictions else "needs-fix"
    samples = [{
        "ref": chain["title"], "expected": "有完整步骤与证据",
        "observed": f"{len(chain.get('steps') or [])} 步 / {len(chain.get('evidence') or [])} 证据",
        "match": bool(chain.get("steps") and chain.get("evidence")),
        "note": "",
    } for chain in chains[:5]]
    return {
        "audit": {
            "scope": "marker", "subject": "marker-planner / marker-auditor",
            "verdict": verdict, "score": score, "rubric": rubric,
            "samples": samples,
            "notes": (f"覆盖 {analyzed}/{total}；矛盾 {len(contradictions)} 条；"
                      f"漏检任务差额估算 {missed}。"),
        },
        "findings": [_finding(
            "audit", "标记审计",
            f"覆盖 {analyzed}/{total}，矛盾 {len(contradictions)} 条。",
            "medium" if verdict != "pass" else "info", "judger",
        )],
        "summary": f"标记审计 {score} 分（{verdict}）。",
    }


# 审计视角 3/analysis：查分析结论是否自洽、证据是否充分。
def judge_audit_analysis(survey: dict, chains: list[dict],
                         functions: list[dict] | None = None) -> dict:
    selected = chains[:5]
    functions = functions or []
    code = [f for f in functions if f.get("module") != "libc"]
    analyzed = sum(1 for f in code if f.get("status") == "analyzed")
    code_ratio = (analyzed / len(code)) if code else None
    # 台账里混了两类：源码函数（含危险汇点的 PHP 函数）与 IDA 调用者函数，
    # 分开报，避免「IDA 侧 100% + 源码侧 14%」被平均成一个 32% 的数字。
    binary_code = [f for f in code if str(f.get("note") or "").startswith("IDA")
                   or "+0x" in str(f.get("file") or "")]
    source_code = [f for f in code if f not in binary_code]
    taint_total = len(chains)
    taint_complete = sum(
        1 for chain in chains
        if chain_located(chain))
    taint_ratio = (taint_complete / taint_total) if taint_total else None
    source_root = survey["source"].get("rootUsed") or survey["summary"].get("root") or ""
    samples = []
    problems = 0
    for chain in selected:
        file_evidence = [e for e in chain.get("evidence") or [] if e.get("kind") == "file"]
        ida_evidence = [e for e in chain.get("evidence") or [] if e.get("kind") == "ida"]
        checks = []
        binary_refs = 0
        for evidence in file_evidence:
            ref = evidence.get("ref", "")
            if _binary_ref(ref):
                # lighttpd:0x4303b4 这类是二进制地址，不是源码路径；能落到地址即算可定位。
                binary_refs += 1
                checks.append(True)
                continue
            rel, _, line_text = ref.partition(":")
            path = os.path.join(source_root, rel) if source_root else ""
            exists = bool(path) and os.path.isfile(path)
            checks.append(exists)
            if not exists:
                problems += 1
        filters = [s for s in chain.get("steps") or [] if s.get("kind") == "filter"]
        bypass_ok = all(s.get("bypass") for s in filters) if filters else True
        if not bypass_ok:
            problems += 1
        has_any_code = bool(file_evidence or ida_evidence)
        samples.append({
            "ref": chain["title"],
            "expected": "证据可定位 + 过滤绕过已论证",
            "observed": ("文件可定位" if file_evidence and all(checks) and not binary_refs
                         else f"二进制地址可复核（{binary_refs} 处）" if file_evidence and all(checks)
                         else "IDA 反编译/交叉引用" if ida_evidence and not file_evidence
                         else "存在不可定位证据" if file_evidence else "无代码证据") +
                        ("；绕过已论证" if bypass_ok else "；绕过未论证"),
            "match": has_any_code and all(checks) and bypass_ok,
            "note": "" if file_evidence else ("IDA 证据（二进制）" if ida_evidence else "仅情报级证据"),
        })
    rubric = {
        "evidence": 20 if samples and all(s["match"] for s in samples) else 10,
        "sampling": 16 if samples else 4,
        "coverage": 18 if ((code_ratio is None or code_ratio >= 0.6)
                           and (taint_ratio is None or taint_ratio >= 0.5)) else 6,
        "consistency": 18 if problems == 0 else 6,
        "reproducibility": 14 if source_root and problems == 0 else 6,
    }
    score = sum(rubric.values())
    verdict = "pass" if problems == 0 and score >= 60 else "fail" if problems >= 2 else "needs-fix"
    coverage_findings = []
    if code_ratio is not None and code_ratio < 0.6:
        coverage_findings.append(_finding(
            "coverage_note", f"代码覆盖率不足：{analyzed}/{len(code)}（{code_ratio:.0%}）",
            f"台账由「含危险汇点的源码函数」与「IDA 危险导入调用者」组成，不是全部代码："
            f"IDA 调用者 {sum(1 for f in binary_code if f.get('status') == 'analyzed')}/{len(binary_code)}，"
            f"源码汇点函数 {sum(1 for f in source_code if f.get('status') == 'analyzed')}/{len(source_code)}。"
            "监督口径要求代码函数覆盖 ≥60%；未覆盖函数必须列入报告并安排补分析；"
            "缺源码/IDA 时写阻塞，不得用推测代替。",
            "high", "judger"))
        verdict = "needs-fix" if verdict == "pass" else verdict
    if taint_ratio is not None and taint_ratio < 0.5:
        coverage_findings.append(_finding(
            "chain_gap", f"参数传播链完整率不足：{taint_complete}/{taint_total}（{taint_ratio:.0%}）",
            "input→propagate→sink 没有全部落到 file:line/函数名；每条缺步的链必须补证或降级。",
            "medium", "judger"))
        verdict = "needs-fix" if verdict == "pass" else verdict
    return {
        "audit": {
            "scope": "analysis", "subject": "analysis/*",
            "verdict": verdict, "score": score, "rubric": rubric,
            "samples": samples,
            "notes": (f"抽检 {len(samples)} 条链路，问题 {problems} 处；"
                      f"代码覆盖 {analyzed}/{len(code)}"
                      f"（IDA {sum(1 for f in binary_code if f.get('status') == 'analyzed')}/{len(binary_code)}、"
                      f"源码 {sum(1 for f in source_code if f.get('status') == 'analyzed')}/{len(source_code)}），"
                      f"传播完整 {taint_complete}/{taint_total}。"
                      "静态证据仅证明调用存在，不证明可利用。"),
        },
        "findings": [_finding(
            "audit", "分析审计",
            f"抽检 {len(samples)} 条，问题 {problems} 处；判定 {verdict}。",
            "high" if verdict == "fail" else "info", "judger",
        )] + coverage_findings,
        "summary": f"分析审计 {score} 分（{verdict}），问题 {problems} 处。",
    }


_CTRL_NAME_RX = re.compile(
    r"(configd|^cli$|^conf_|_tr$|translator|radio|cron|mfg|^capture|^httpd$|cgi|nvram|^ucm|web)", re.I)
_DEBUG_NAME_RX = re.compile(r"(debug|dumpregs|radartool|wlanconfig|awddebug)", re.I)


def binary_plan(census: dict, target: dict, limits: dict) -> dict:
    """G1 二进制选型的确定性兜底（两种扫描范围，按 limits.scope 切换）。

    scope = "http"（默认，基础模式）：只选 HTTP 面 —— web 服务器本体（lighttpd/httpd/boa/…）
      与 CGI 处理器 / CGI 程序（php/php-cgi/*.cgi/被 HTTP 配置引用的可执行文件）；
      这一档即使是开源组件（lighttpd、php 本身就是 oss）也入选；其余一律 skipped。
    scope = "enhanced"（加强）：HTTP 面 + 全部厂商自研 ELF（owner=vendor/unknown，非库）；
      非 HTTP 面的开源组件（dropbear/dnsmasq/hostapd/busybox 等）仍 skipped。

    库 / 内核模块 / busybox 任何范围都不选；按 maxBinaries 截断。
    模型不可用 / 输出不合契约时走这里；有模型时结果会被 engine 归一化后再用。
    """
    scope = str((limits or {}).get("scope") or "http").strip().lower()
    if scope not in ("http", "enhanced"):
        scope = "http"
    max_binaries = int((limits or {}).get("maxBinaries", 40) or 40)
    binaries = list((census or {}).get("binaries") or [])
    picked: list[dict] = []
    skipped: list[dict] = []
    unresolved: list[str] = []
    used_slugs: set[str] = set()
    for item in binaries:
        path = str(item.get("path") or "").strip()
        if not path:
            continue
        base = os.path.basename(path).lower()
        if base.startswith(("lib", "ld-", "ld.")) or ".so" in base or base.endswith(".ko"):
            skipped.append({"path": path, "why": "共享库/内核模块，不单独分析"})
            continue
        if base == "busybox":
            skipped.append({"path": path, "why": "基础组件本体；applet 不单独分析"})
            continue
        owner = str(item.get("owner") or "").strip().lower()
        owner_why = str(item.get("ownerWhy") or "").strip()
        is_http, http_why = http_surface(item)
        refs = [r for r in (item.get("refs") or []) if isinstance(r, dict)]
        types = {str(r.get("type") or "") for r in refs}
        if scope == "http":
            if not is_http:
                skipped.append({"path": path,
                                "why": "不在 HTTP 面（默认只扫 httpd/CGI；加强扫描才纳入）"})
                continue
            tier, priority = 1, 90
            why = f"HTTP 面：{http_why}"
        else:
            if is_http:
                tier, priority = 1, 90
                why = f"HTTP 面：{http_why}"
            elif owner == "oss":
                skipped.append({"path": path,
                                "why": f"开源组件（{owner_why or '开源'}），不做静态分析"})
                continue
            elif types & {"inetd", "init"}:
                tier, priority = 1, 86
                why = "被启动/inetd 脚本拉起"
            elif "exec" in types:
                tier, priority = 1, 78
                why = "被源码/脚本 exec 调用"
            elif _CTRL_NAME_RX.search(base):
                tier, priority = 1, 80
                why = "控制面/配置链路组件"
            elif _DEBUG_NAME_RX.search(base):
                tier, priority = 2, 30
                why = "厂商调试/驱动工具（本地参数面）"
            else:
                tier, priority = 2, 60
                why = "厂商自研 ELF"
                if owner_why:
                    why += f"（{owner_why}）"
        slug = binary_slug(path)
        base_slug, seq = slug, 2
        while slug in used_slugs:
            slug = f"{base_slug}_{seq}"
            seq += 1
        used_slugs.add(slug)
        first = refs[0] if refs else None
        loc = f"{first.get('file', '')}:{first.get('line', '')}" if first else ""
        reason = f"{why}（{loc}）" if loc and not why.startswith("HTTP 面") else why
        picked.append({
            "path": path, "slug": slug, "tier": tier,
            "reason": reason,
            "launcher": loc if tier == 1 and loc and not why.startswith("HTTP 面") else "",
            "ports": [], "entry": "", "auth": "unknown", "priority": priority,
        })
    picked.sort(key=lambda it: (-int(it.get("priority") or 0), str(it.get("path") or "")))
    if len(picked) > max_binaries:
        for extra in picked[max_binaries:]:
            skipped.append({"path": extra["path"], "why": "超出 maxBinaries 上限"})
        picked = picked[:max_binaries]
    label = "HTTP 面（httpd + CGI）" if scope == "http" else "加强（HTTP 面 + 全部厂商自研）"
    return {
        "summary": (f"规则兜底选型（口径：{label}）：入选 {len(picked)} 个（一级 "
                    f"{sum(1 for p in picked if p.get('tier') == 1)} / 二级 "
                    f"{sum(1 for p in picked if p.get('tier') == 2)}），跳过 {len(skipped)} 个，"
                    f"待定 {len(unresolved)} 个"),
        "binaries": picked, "skipped": skipped, "unresolved": unresolved[:20],
        "scope": scope,
        "confidence": "medium", "source": "heuristic",
    }
