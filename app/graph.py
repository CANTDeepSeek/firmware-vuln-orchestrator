"""LangGraph 编排层：driver + Send 扇出 worker + manual interrupt。

【这个文件在项目里的位置】
- 它是整个"多 Agent 协作"的骨架。Agent 开发里最常听到的 StateGraph / 节点(Node) /
  边(Edge) / 条件边(Conditional Edge) / Send / interrupt / checkpoint 全都在这 160 行里。
- 图的"大脑"其实不在图里：能不能过、下一步干嘛，都由 engine.gate_status 等 Python
  确定性规则说了算；LangGraph 负责的是「按规则调度、并发执行、暂停/恢复、把进度记
  到磁盘上」。模型（LLM）只用来干某一项具体的脏活（比如给一条漏洞链写分析），碰不
  到任何关卡判定。

【图结构】状态极简，事实全在 SQLite，随时可按 thread_id 重进：

    START → driver ──(有可运行工单)──► [Send("worker", {...}) × N] ─┐
              ▲                                                     │
              └──────────────────── worker ◄────────────────────────┘
              │
              ├─(关卡通过, auto)────► driver（set_phase 后下一轮）
              ├─(关卡通过, manual)──► manual_enter → manual_wait(interrupt) ──(Command(resume=...))──► driver
              ├─(reporting)────────► END（engine.phase_reporting 生成报告并置 done）
              ├─(关卡未过且无可补救)─► pause_with_reason → END
              └─(已停止/已完成)────► END

【约定】
- 所有"能不能推进"由 engine.gate_status 的 Python 规则决定，模型碰不到；
- worker 里只调 engine.execute_task（勾单 + 跑 handler + 写回结果/失败），异常已由
  engine 捕获并落库；
- manual 模式用 LangGraph interrupt()：关卡通过后暂停等人工推进，resume() 用
  Command(resume={"advance": True}) 恢复；
- checkpoint 落在 runs/graph.sqlite，thread_id = engagement_id。
"""
from __future__ import annotations

import sqlite3
from typing import TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.types import Send, interrupt
from langgraph.checkpoint.sqlite import SqliteSaver

from .engine import GATE_OF_PHASE, NEXT_PHASE


# ---------------------------------------------------------------------------
# 1) 状态（State）：图里节点之间传递的数据。
#    TypedDict 是 LangGraph 最常见写法：它就是"一个有固定字段的 dict"，
#    节点函数返回 dict，LangGraph 会把它合并进当前状态里再传给下一个节点。
#
#    注意这里只放了很少东西：
#      eid    — 这次编排的"作战编号"(engagement id)，相当于数据库里的主键；
#      taskId — 只给 worker 用：这一个 worker 实例该干哪个工单；
#      _route/_phase/_gate/_fanout — driver 写给条件边 router 的内部信号
#                                    （下划线开头 = 内部字段，不对外）。
#    真正的数据（链、函数、审计、任务…）全在 SQLite，所以状态丢了也能重算，
#    这也是为什么 checkpoint 可以很轻、随时能从断点重进。
# ---------------------------------------------------------------------------
class OracleState(TypedDict, total=False):
    eid: str
    taskId: str
    _route: str
    _phase: str
    _gate: str
    _fanout: list[str]


def build_graph(engine):
    """用 engine 的方法装配 LangGraph 状态图，返回 compile 后的 app。

    参数 engine 是 app/engine.py 里的 Engine 实例。这里把它的方法包成节点函数，
    节点通过闭包拿到 engine，所以每个节点都能读写同一个数据库。
    """

    # -----------------------------------------------------------------------
    # 节点 1：driver（调度员 / 每轮决策的地方）
    #
    # 一次 invoke 进来，driver 会被反复执行（每次 worker 跑完都会回到 driver）。
    # 它每一轮做四件事，顺序很重要：
    #   ① 把当前阶段"应该存在但还没建"的工单补齐（ensure_phase_tasks，幂等）
    #   ② 把"能跑的"工单（status=queued 且依赖都已完成）挑出来 → 交给条件边扇出
    #   ③ 没活干了 → 看关卡 gate_status：通过就推进阶段（手动模式则去 interrupt 等）
    #   ④ 关卡没过 → 先补救 remediate_gate；补救不了就暂停并写明原因（可见失败，不空转）
    #
    # 这个"driver 守状态 + worker 干活 + 回 driver"的循环，就是 Agent 领域里的
    # ReAct 循环（Reason-Act 循环）的确定性版本：模型不决定循环，规则决定。
    # -----------------------------------------------------------------------
    def driver(state: OracleState) -> dict:
        eid = state["eid"]
        eng = engine._eng(eid)
        if not eng:
            return {"_route": "end", "_fanout": []}
        # 只有 running 状态才继续推进；paused/done/idle 都直接结束本次编排。
        if str(eng.get("status") or "") != "running":
            return {"_route": "end", "_fanout": []}
        phase = str(eng.get("phase") or "intake")
        if phase == "done":
            return {"_route": "end", "_fanout": []}
        # intake 是个"入口登记"阶段，没有自己的关卡，进来就直接切到 recon。
        if phase == "intake":
            engine.set_phase(eid, "recon")
            phase = "recon"
        # reporting 是收尾阶段：生成报告后直接结束整张图。
        if phase == "reporting":
            engine.phase_reporting(eid)
            return {"_route": "end", "_fanout": []}

        # ① 补齐当前阶段应收的工单（幂等：靠 dedup_key 去重，重复调用不会多建）
        engine.ensure_phase_tasks(eid, phase)
        # ② 找出当前阶段能立刻跑的工单（kind 属于本阶段、依赖都已完成）
        ready = engine._runnable_tasks(eid, phase)
        if ready:
            # 注意：节点里不能直接返回 [Send(...)]（LangGraph 1.x 会报错），
            # 所以这里只把工单 id 列表写进 _fanout，由下面的 route_driver 条件边
            # 真正生成 Send。Send 的作用：一个工单派一个 worker 并发跑。
            return {"_route": "worker", "_fanout": [row["id"] for row in ready]}

        # ③ 没有可运行工单：看关卡（G1~G5 由纯 Python 规则判定）
        gate_id = GATE_OF_PHASE.get(phase, "")
        if not gate_id:
            return {"_route": "end", "_fanout": []}
        status, detail = engine.gate_status(eid, gate_id)
        if status == "pass":
            # manual 模式：关卡过了也不自动走，先去 manual_wait 等人工点"推进"
            if str(eng.get("mode") or "auto") == "manual":
                return {"_route": "manual", "_phase": phase, "_gate": gate_id, "_fanout": []}
            # auto 模式：自动切到下一阶段，然后回到 driver 开始新阶段
            engine.set_phase(eid, NEXT_PHASE.get(phase, "done"))
            return {"_route": "driver", "_fanout": []}

        # ④ 关卡未过：先尝试补派（冲突裁决/补交叉核对/重建链/补评分/补审）
        #    remediate_gate 内部会自己往 tasks 表里补建工单；补成了就回 worker 干活。
        if engine.remediate_gate(eid, gate_id):
            ready = engine._runnable_tasks(eid, phase)
            if ready:
                return {"_route": "worker", "_fanout": [row["id"] for row in ready]}
        # 补都没法补（比如确实没料）：写 blockedReason 并暂停。这是"优雅失败"：
        # 不空转、不死循环，把原因摆在界面上让用户知道卡在哪。
        engine.pause_with_reason(eid, f"{gate_id} 未通过：{detail}")
        return {"_route": "end", "_fanout": []}

    # -----------------------------------------------------------------------
    # 节点 2：worker（干活的人）
    #
    # 它被 Send 为每个可运行工单各复制一份，且带上的 state 只有 {"eid", "taskId"}。
    # "真正的活"全在 engine.execute_task 里：按工单的 kind 找对应 handler 执行、
    # 成功写 done+result、失败写 failed+一条 finding。这里不写 try/except 是因为
    # execute_task 自己已经兜住了所有异常——节点函数抛异常会让整张图停掉。
    # -----------------------------------------------------------------------
    def worker(state: OracleState) -> dict:
        eid = state["eid"]
        task_id = state.get("taskId") or ""
        if eid and task_id:
            engine.execute_task(eid, task_id)
        return {}

    # -----------------------------------------------------------------------
    # 节点 3 & 4：manual 模式的人工闸门（LangGraph interrupt 的教科书用法）
    #
    # manual_enter：只做一件事——把"卡在等人工推进"写进数据库（状态变 paused、
    #               记 awaitingManual 的 gate/phase），这样界面和 API 能立即看到。
    # manual_wait ：调用 interrupt(payload)。interrupt 会立刻抛出一个特殊信号，
    #               LangGraph 把当前状态存进 checkpoint 并把这次 invoke 挂起
    #               （此时 run_job 线程正常返回）。等外部调用 resume()，
    #               引擎用 Command(resume=某个值) 重新 invoke，LangGraph 会
    #               从这个节点重放，interrupt(...) 这次返回那个 resume 值。
    # -----------------------------------------------------------------------
    def manual_enter(state: OracleState) -> dict:
        eid = state["eid"]
        gate_id = state.get("_gate") or ""
        phase = state.get("_phase") or str((engine._eng(eid) or {}).get("phase") or "")
        engine._enter_manual_wait(eid, gate_id, phase)
        return {}

    def manual_wait(state: OracleState) -> dict:
        eid = state["eid"]
        gate_id = state.get("_gate") or ""
        phase = state.get("_phase") or ""
        # 挂起在这里，直到有人用 Command(resume=...) 唤醒；decision 就是 resume 传进来的值。
        decision = interrupt({
            "eid": eid, "gate": gate_id, "phase": phase,
            "question": f"{gate_id} 已通过（手动模式），是否推进到下一阶段？",
        })
        # 如果人工明确说"不推进"（resume {"advance": False}），就停在当前阶段。
        if isinstance(decision, dict) and decision.get("advance") is False:
            engine.pause_with_reason(eid, "人工选择停留在当前阶段")
            return {"_route": "end", "_fanout": []}
        eng = engine._eng(eid) or {}
        if str(eng.get("status") or "") == "done":
            return {"_route": "end", "_fanout": []}
        nxt = NEXT_PHASE.get(phase or str(eng.get("phase") or ""), "done")
        # resume() 已把 status 置 running 并清掉 awaitingManual；这里补齐状态与阶段
        cfg = engine._config(eid)
        cfg.pop("blockedReason", None)
        cfg.pop("awaitingManual", None)
        engine.db.update("engagements", eid, {
            "status": "running", "phase": nxt, "config": cfg},
            json_fields=("config",))
        engine._emit(eid, "phase.changed", {"phase": nxt})
        engine._emit(eid, "manual.advanced", {"from": phase, "to": nxt, "gate": gate_id})
        # 推进成功，回到 driver 开始新阶段的循环。
        return {"_route": "driver", "_fanout": []}

    # -----------------------------------------------------------------------
    # 条件边（router）：决定 driver 执行完下一步去哪。
    #
    # 普通边（add_edge）是"固定去 A"；条件边（add_conditional_edges）是
    # "看当前状态返回一个去向"。特别之处：router 可以返回 Send 的列表——
    # 这就是 LangGraph 的动态扇出（map-reduce 的 map 阶段）：一个工单一个 worker，
    # 它们并发执行，全部跑完再汇合回 driver。
    # -----------------------------------------------------------------------
    def route_driver(state: OracleState):
        fanout = state.get("_fanout") or []
        if fanout:
            eid = state["eid"]
            return [Send("worker", {"eid": eid, "taskId": tid}) for tid in fanout]
        return state.get("_route") or "end"

    def route_manual(state: OracleState) -> str:
        return state.get("_route") or "end"

    # -----------------------------------------------------------------------
    # 组装图：add_node 注册节点，add_edge/add_conditional_edges 连线，compile 编译。
    # 必背的四件套：
    #   StateGraph(状态类型) → add_node → 连线 → compile(checkpointer=...)
    # -----------------------------------------------------------------------
    g = StateGraph(OracleState)
    g.add_node("driver", driver)
    g.add_node("worker", worker)
    g.add_node("manual_enter", manual_enter)
    g.add_node("manual_wait", manual_wait)

    g.add_edge(START, "driver")                     # 每次 invoke 都从 driver 进入
    g.add_conditional_edges("driver", route_driver, {   # driver 的去向由 route_driver 决定
        "worker": "worker",
        "driver": "driver",      # 自己连自己：推进阶段后立刻再跑一轮 driver
        "manual": "manual_enter",
        "end": END,
    })
    g.add_edge("worker", "driver")                  # worker 干完必须回 driver（循环）
    g.add_edge("manual_enter", "manual_wait")       # 进手动闸门后直接挂起等待
    g.add_conditional_edges("manual_wait", route_manual, {
        "driver": "driver",
        "end": END,
    })

    # -----------------------------------------------------------------------
    # Checkpointer：LangGraph 的"存档器"。
    # 每跑完一个节点，它把当前状态写进 SQLite（runs/graph.sqlite）。
    # 配合 thread_id（这里用 engagement_id），就能做到：
    #   - 断电/重启后接着跑（同一 thread_id 再 invoke 接着上次的状态）；
    #   - interrupt 挂起后能恢复（不存档就没法 resume）。
    # check_same_thread=False：同一进程里多个编排线程会共用这条连接。
    # -----------------------------------------------------------------------
    conn = sqlite3.connect(engine.graph_db, check_same_thread=False)
    conn.execute("PRAGMA busy_timeout = 15000")
    engine._graph_conn = conn
    saver = SqliteSaver(conn)
    return g.compile(checkpointer=saver)
