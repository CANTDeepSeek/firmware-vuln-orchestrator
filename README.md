# Oracle（LangGraph 重写版）

面向固件/源码的多人格漏洞分析编排台。编排层用 **LangGraph**（状态图 + `Send` 动态扇出 + `interrupt` 人工推进），
模型层用 **LangChain**（`BaseChatModel` / `ChatPromptTemplate` / `with_structured_output(Pydantic)` / `JsonOutputParser`）；
评分、封顶、关卡、去重、审计等确定性内核沿用原版规则，模型碰不到。

版本更新：[CHANGELOG.md](CHANGELOG.md)（当前 **v3**：G6 数据符号 xref、放大预算/上下文、G7 handoff 交接）。

需求与验收清单见 [`docs/开发需求清单.md`](docs/开发需求清单.md)。

## 架构

```
Web UI (web/) / HTTP API (app/api.py, server.py)
        │
        ▼
Engine (app/engine.py)  ──── 确定性内核：domain / scan / heuristics / artifacts / report / guards / prompts / runtime
        │  阶段任务补齐 ensure_phase_tasks / 关卡 G0–G5 / 补救 remediate_gate
        │  工单执行 execute_task（按 kind 派 handler，异常落 failed + finding）
        ▼
LangGraph 状态图 (app/graph.py)
  START → driver ──(有可运行工单)──► Send("worker", {eid, taskId}) × N ──► worker ──┐
            ▲                                                                       │
            └───────────────────────────────────────────────────────────────────────┘
            ├─(关卡通过, auto)   → set_phase → 下一阶段
            ├─(关卡通过, manual) → manual_enter → manual_wait(interrupt) ──resume()──► 下一阶段
            ├─(reporting)        → phase_reporting() 生成报告 → END
            ├─(关卡未过无可补救) → pause_with_reason(blockedReason) → END
            └─(paused/done)      → END
```

- 状态极简（`{eid, taskId, _route, _fanout, …}`），事实全在 SQLite；checkpoint 落 `runs/graph.sqlite`，`thread_id = engagement_id`，
  进程重启后可继续（`recover()` 把 running 任务回队、running 任务事件置 paused）。
- manual 模式每个关卡通过后由 `interrupt()` 挂起（`config.awaitingManual = {gate, phase}`，`status=paused`）；
  `resume()` / `command phase.advance` 用 `Command(resume={"advance": True})` 恢复并推进阶段。
- 每轮 driver 都会 `ensure_phase_tasks` 幂等补齐当前阶段工单（按 `dedup_key` 唯一），再用 `Send` 把可运行工单并
  发出去；worker 执行完回 driver，直到无工单可跑。
- 关卡不过先 `remediate_gate`（冲突裁决、补交叉核对、重建链、补评分、补审）；补不出可跑工单就 `pause_with_reason`，
  不空转、不假完成。返工/补审/补漏/重建链都有上限（重建链 3 次、补证 2 次、补审 2 轮、补漏 `maxRounds` 轮）。

### 模型层（app/llm.py）

- 离线：`HeuristicChatModel(BaseChatModel)`，确定性规则动作（暂停/继续/补漏/交叉核对/推进/报告/开始），零外呼。
- OpenAI 兼容：`ChatOpenAI`（`settings.runtime` 的 `baseUrl/apiKey/model/temperature/timeout`）。
- DSH：`DshChatModel(BaseChatModel)` 包装原 `runtime.DshRuntime`。
- 业务调用统一 `llm.run_task(settings, kind, role, context, fallback, schema=AnalysisOut, on_error=...)`：
  `prompts.build` → `model.with_structured_output(Pydantic)` → 失败退回 `ChatPromptTemplate | model | JsonOutputParser`
  → 再失败/字段不合契约回退规则实现并回调 `on_error`（引擎记录 `llm_errors` 与日志）。
  `llm.chat()` 同理，用 `ChatOut` 契约（reply + actions），失败退回启发式。
- 离线/无密钥时 `llm_live(settings) == False`，直接走规则，不发生任何外呼。

### 流水线语义（与原版一致）

七阶段 `intake → recon → marking → analysis → judging → audit → reporting → done`；关卡：

| 关卡 | 阶段后 | 通过条件（摘要） |
|---|---|---|
| G0 | intake | 目标已建档（品牌必填） |
| G1 | recon | 启用的侦察工单（artifacts/surface 必选，fofa/cve 按配置）全 done；配了 `binary_path` 时 `recon.binary` 必 done；交叉核对 ≥2；`recon_conflict` 必须有 `recon.resolve` 且无待办；FOFA 启用时抽样 ≥3（无本地记录豁免） |
| G2 | marking | `mark.plan` + `mark.audit` done；≥1 条非 duplicate 链，或有 `coverage_note` 缺口说明；0 链且无 note → fail（重规划 ≥3 次后措辞指人工确认） |
| G3 | analysis | 0 链且 0 真实函数 → fail；分析任务全部收敛；每条非 duplicate 链有 `analysis_by` |
| G4 | judging | 全部非 duplicate 链有 `score.total`；≥60 分需第二评审（`dualReview` 或 audits 非空） |
| G5 | audit | recon/marker/analysis 三 scope 审计齐全；某 scope fail 且该 scope 审计 done 次数 <2 → fail；≥2 次仍 fail → 以「保留意见」放行并在报告写明 |

- 证据/评分/封顶（无代码 ≤40、未仿真 ≤85、KEV ≤30、审计 fail ≤40）来自 `domain` / `heuristics`，原样复用。
- `gate.force`（参数 `gate` + `reason`，兼容 `why`）：写 `forcedGates`/`forceReason`、写 `provenance=user` 的 finding，
  报告附录「10.1 人工放行记录」如实列出；审计两轮仍 fail 的 scope 列在「10.2 审计保留意见」。
- 指令集：`pause / resume / start / recon.start / gate.force / phase.advance / recon.crosscheck / mark.plan /
  mark.entry / analysis.dispatch / analysis.scale / judge.run / audit.run / audit.rerun / gap.round / report.build`。
- 深链：有 `xrefs-*.csv` 调用图台账时按 `deep_call_chains` 拆子任务（步骤任务 → 汇总 → 独立复核），
  子任务写 `parent_id`；`mark.supply` 也会按调用图补建 `deepchain:*` 候选链。
- 视图字段：`engagement.progress/phaseIndex/phaseTotal/metrics/blockedReason/forcedGates/awaitingManual`、
  `report{available,generatedAt,path,htmlPath,at}`、`goals`、`coverageSupervisor`、`intents`、`oversight`、
  `panorama`、`workflowAudit`、`coverage`（逐文件）、`functions/tasks/findings/agentsTotal` 等。
- 只读端点真实数据：`file_inventory / file_functions / code_search / code_function（定位函数体） / call_tree（xrefs 调用图，支持空文件名聚合） / call_tree_mark / code_annotate / materialize_code / _write_kb`。

## 目录

```
app/
  graph.py      LangGraph 状态图（driver / worker / manual_enter / manual_wait）
  engine.py     编排语义 + 工单 handler + 关卡/补救 + 视图 + 只读端点
  llm.py        LangChain 模型层（契约、离线模型、DSH、OpenAI、run_task/chat）
  api.py        HTTP API + SSE；server.py 为启动入口（--port --data-dir --runs-dir --settings --open）
  domain.py scan.py heuristics.py artifacts.py report.py guards.py prompts.py runtime.py 原样复用/小修
  db.py         单连接 + 全局锁的 SQLite 持久层
web/            静态前端（单页）
prompts/        提示词模板
samples/        回归样例：lab-artifacts（源码+台账）、asustor-artifacts（仅 NVD/KEV/FOFA 情报）
tests/          回归脚本（不依赖 pytest）：
                test_pipeline.py  A1/A2/A3 + 只读端点/对话冒烟
                test_workflow.py  A4 断点恢复 / A5 manual interrupt / A6 审计保留意见 /
                                  A7 返工上限 / A8 gate.force / A10 幂等去重
                test_llm.py       A9 模型非法输出回退、离线启发式、全程垃圾模型下流水线仍正确
                test_endpoints.py xrefs 调用图：深链拆分、call_tree、标记、注释
                test_api.py       HTTP 冒烟（含 manual 推进、gate.force、未知指令 409）
```

## 运行

```bash
# 依赖（Python 3.10+）
.venv/Scripts/python.exe -m pip install -r requirements.txt
# 启动（默认 http://127.0.0.1:8791）
.venv/Scripts/python.exe server.py
# 可选参数：--port 8791 --host 127.0.0.1 --data-dir data --runs-dir runs --settings settings.json --open
```

`settings.json` 中 `runtime.kind`：`mock`（离线规则，默认）/ `openai`（需 `apiKey` 或 `apiKeyEnv`）/ `dsh`；
`recon.cveEnabled` / `recon.fofaEnabled` 开启后才会派发 `recon.cve` / `recon.fofa`（仅情报样例 A2 需开启）。
依赖版本：`langgraph==1.3.6`、`langchain-core==1.9.6`、`langchain-openai==1.8.11`、`langgraph-checkpoint-sqlite==3.2.0`。

## 测试

```bash
.venv/Scripts/python.exe tests/run_all.py       # 依次跑全部脚本
# 或单独跑
.venv/Scripts/python.exe tests/test_pipeline.py
.venv/Scripts/python.exe tests/test_workflow.py
.venv/Scripts/python.exe tests/test_llm.py
.venv/Scripts/python.exe tests/test_endpoints.py
.venv/Scripts/python.exe tests/test_api.py
```

全部离线（mock 运行时 / 测试替身模型），不触网；临时目录隔离并在结束时清理。

## 与原版/需求清单的差异说明

- 依赖：原版纯标准库；本版需安装 LangGraph/LangChain 依赖（计划内）。
- 手动模式：原版关卡过后暂停等 `phase.advance`；本版用 LangGraph `interrupt()` 实现，对外的
  `awaitingManual` / `blockedReason` / `phase.advance` 行为一致。
- `report.py` 与 `runtime.py` 相对原版有两处小改：报告附录新增「人工放行记录 / 审计保留意见」（A6/A8 要求）；
  `Settings._deep_defaults` 改深拷贝，避免多实例共享默认字典互相污染（测试中暴露的真实 bug）。
- `engine._rootfs_trees` 纳入 scan 的源码扫描根，保证源码型制品的链步骤与台账函数都归一成同一套制品相对路径。
- `server.py` 新增 `--runs-dir` / `--settings` 便于隔离测试；默认值保持不变。
