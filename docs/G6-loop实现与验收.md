# G6 Loop 实现与验收记录

> 实现日期：2026-12-26

## 已实现

### 1. `TraceOut` / prompt 契约扩展

`app/ida_verify.py` 的 `TraceOut` 新增：

- `done`（默认 `True`，兼容旧记录）
- `probes`：`{op, args, why, gap}`
- `chain`：逐跳 `{hop, from, to, evidence}`
- `gaps`：未闭环的缺口
- `stopReason`

`app/prompts.py` 的 `analysis.controllability` schema 和
`prompts/45-controllability.md` 已加入 loop 输出契约。

### 2. 确定性 closure：`app/g6_closure.py`

按链路生成 hop 包：

- `http-entry`：URL / 端口 / docroot / handler 证据
- `launch`：handler 映射
- `server-module`：`server.modules` 启用的 `.so`（如 mod_cgi.so）
- `script-bridge`：PHP docroot 下危险调用 → `zif_<name>` 映射
- `caller-chain`：IDA upstreamPaths / directCallers（或源码 crossFile.callers）
- `input-source`：getenv / read(0) / stdin / argv / `$_POST` 等
- `sink` / `bounds`

所有 hop 都有 `status`：`present / missing / review`，并生成 `gaps`。
`closure_corpus(closure)` 提供可引用原文。

### 3. 只读探针：`app/g6_probes.py`

白名单：

- `read_file`：≤80 行、≤256KB、拒绝二进制、路径锁在 rootfs 内
- `grep`：≤20 命中、≤3000 文件、5 秒超时
- `ida_func`：按 binary / name / address 取伪代码；缺伪代码时调用
  `IdaService.decompile_focus`
- `ida_xrefs`：callers / callees / 字符串搜索
- `elf_refs`：rootfs 内引用搜索

### 4. 持久化 loop 状态机

`app/ida_verify.py::_run_loop`：

- 每轮：上下文带 `closure`、`loop`（round/probesUsed/openGaps/confirmedHops/tried）
  和 `probeResults`
- `done=false` → 校验探针（≤3/轮、去重、总预算、maxIdaFunc）
- 执行探针 → 原文入 `results` / 证据语料 → 原子写 `trace-llm.json`
- `done=true` → 最终 `state=done/done=true/active=false`
- 最后一轮强制 done；超时/无新证据/重复/无有效探针 → `unknown`
- 支持 `loop.active=true` 的续跑

### 5. Gate / dispatch / view

`app/engine.py`：

- `_trace_final`：只有 `state != running/error`、`done != false` 且 verdict 合法才是最终
- G6 gate 对 `running` / `done=false` 保持 pending
- stale running 可重新派发续跑
- `trace` 视图增加 `done/chain/gaps/loop/stopReason`
- `_augment_web_modules`：把 lighttpd 配置启用但被模型跳过的 `mod_cgi.so` 等补入 binaryPlan

`app/heuristics.py`：`trace_usable` / `trace_rejected` 拒绝 running / done=false 记录。

### 6. webmap 修正

- `cgi.assign = ( ".cgi" => "" )` 这种空 target 直接执行写法现在能解析
- `webEntry.servers[]` 增加 `rootfsPrefix`
- `g6_probes` 的 docroot scope 用 rootfsPrefix + docroot 定位真实路径

## 配置

`app/runtime.py` DEFAULT_SETTINGS 和当前 `settings.json` 已加入：

```json
"g6": {
  "loop": {
    "enabled": true,
    "maxRounds": 3,
    "maxProbes": 10,
    "wallSec": 120,
    "maxProbesPerRound": 3,
    "maxConsecutiveNoNew": 2,
    "maxIdaFunc": 2
  }
}
```

## 测试

新增 `tests/test_g6_loop.py` 并加入 `tests/run_all.py`，覆盖：

- closure hops / script bridge / evidence 核对
- read_file 路径逃逸 / grep scope / docroot
- loop 两轮状态、落盘、maxRounds 强制 unknown
- gate 的 done 契约、running 的旧 verdict 不能提分
- `verify_and_store` 开启 loop 的集成路径
- mod_cgi.so 自动补入 binaryPlan

全量回归：`tests/run_all.py` 全部 PASS（含新增 `g6_loop`）。

## 当前尚未做（需要下一次 G1/G2 重跑）

- 当前 WNAP 数据里还没有 `mod_cgi.so` 的 IDA facts（G1 当时把共享库跳过了）。
  新逻辑会在下次 G1 binaryPlan 时自动把 `mod_cgi.so` 补进 plan；之后 G2 导出 facts，
  G6 才能用 `ida_func` 检查 `cgi_create_env` 是否过滤 `QUERY_STRING`。
- 尚未用真实 LLM 跑一轮 WNAP G6 验收（只做了确定性/模拟测试，避免直接消耗线上模型）。
