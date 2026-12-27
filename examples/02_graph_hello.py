"""第 2 课：LangGraph 最小循环（State / 节点 / 边 / 条件边 / Send 扇出）。

跑法（在项目根目录终端）：
    .venv/Scripts/python.exe examples/02_graph_hello.py

它用 4 个节点复刻了项目 app/graph.py 的核心结构：
    START → plan ──(Send×N)──► work(×N 并发) ──► plan（循环）──(没活了)──► END

对照项目里的名字：
    这张图            app/graph.py 项目
    ─────────         ─────────────────
    State              OracleState
    plan 节点           driver 节点（算还欠什么、决定下一步）
    work 节点           worker 节点（Send 发出去的每一份，干一个工单）
    results 累加器       任务结果写 SQLite（项目里事实不在 state 里）
    route 条件边         route_driver（返回 Send 列表）
"""
from __future__ import annotations

import operator
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send


# 1) State：节点间共享的数据。
#    total=False 表示字段可省略。
#    Annotated[list, operator.add] 是"归并方式"：多个 worker 并发返回 results 时，
#    不做覆盖而是列表相加（不然谁后写谁赢，会丢结果）。
class State(TypedDict, total=False):
    tasks: list[str]
    results: Annotated[list[str], operator.add]
    _fanout: list[str]
    _next: str


# 2) 节点就是普通函数：入参是 state，返回要合并进 state 的 dict。
def plan(state: State) -> dict:
    """派活：看还欠什么，决定下一批派谁（相当于项目的 driver）。"""
    done = set(state.get("results", []))
    todo = [t for t in state.get("tasks", []) if f"done:{t}" not in done]
    print(f"[plan] 还欠 {len(todo)} 个任务：{todo}")
    if todo:
        # 注意：节点只写信号，真正生成 Send 的是下面的条件边（LangGraph 1.x 的要求）
        return {"_next": "worker", "_fanout": todo[:2]}   # 一次并发 2 个
    return {"_next": "end", "_fanout": []}


def work(state: State) -> dict:
    """干活：被 Send 复制成多份，每份只拿到自己的 _task。"""
    task = state["_task"]
    print(f"   [work] 正在处理 {task}")
    return {"results": [f"done:{task}"]}   # 用 operator.add 归并回主状态


# 3) 条件边：看 state 决定去哪；返回 Send 列表 = 动态并发扇出（map 阶段）。
def route(state: State):
    if state.get("_fanout"):
        return [Send("work", {"_task": t}) for t in state["_fanout"]]
    return "end"


def main():
    g = StateGraph(State)
    g.add_node("plan", plan)
    g.add_node("work", work)
    g.add_edge(START, "plan")
    # 条件边要列出所有可能的去向，否则报错
    g.add_conditional_edges("plan", route, {"worker": "work", "end": END})
    g.add_edge("work", "plan")     # ★ 关键：worker 干完回到 plan，形成循环

    app = g.compile()
    out = app.invoke({"tasks": ["A", "B", "C", "D"]})
    print("最终 results:", out["results"])


if __name__ == "__main__":
    main()
