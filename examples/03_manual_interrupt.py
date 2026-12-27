"""第 3 课：interrupt 人工闸门 + checkpoint 恢复（Human-in-the-Loop）。

跑法（在项目根目录终端）：
    .venv/Scripts/python.exe examples/03_manual_interrupt.py

对应项目里：app/graph.py 的 manual_enter → manual_wait(interrupt()) 节点，
以及 engine.resume() 用 Command(resume={"advance": True}) 唤醒它。

三个要点：
    1) interrupt(payload) 会"暂停"整张图并存档 —— 本次 invoke 立即返回，不会往下跑；
    2) 必须配 checkpointer（这里用 SQLite 存到临时文件）+ thread_id，才能记住挂在哪；
    3) 恢复时用 Command(resume=值) 重新 invoke 同一个 thread_id，
       interrupt(...) 这次会返回那个"值"，从那一行继续往下。
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
from typing import TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt


class State(TypedDict, total=False):
    step: str
    decision: str


def draft(state: State) -> dict:
    print("[draft] 造了一份候选链")
    return {"step": "drafted"}


def gate(state: State) -> dict:
    print("[gate] 到达人工闸门，挂起等人批准 ...")
    answer = interrupt({"question": "关卡已过，推进到下一阶段吗？"})
    print("[gate] 被唤醒，收到人工决定:", answer)
    return {"decision": str(answer)}


def finish(state: State) -> dict:
    print("[finish] 进入下一阶段")
    return {"step": "done"}


def main():
    g = StateGraph(State)
    g.add_node("draft", draft)
    g.add_node("gate", gate)
    g.add_node("finish", finish)
    g.add_edge(START, "draft")
    g.add_edge("draft", "gate")
    g.add_edge("gate", "finish")
    g.add_edge("finish", END)

    db_path = os.path.join(tempfile.gettempdir(), "lg_hello_graph.sqlite")
    if os.path.exists(db_path):
        os.remove(db_path)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    app = g.compile(checkpointer=SqliteSaver(conn))
    config = {"configurable": {"thread_id": "demo-1"}}

    # 第一次 invoke：跑到 gate 里的 interrupt 就停住返回
    first = app.invoke({}, config)
    print("第一次 invoke 返回:", first)
    # 存档里能看到它现在卡在哪
    snapshot = app.get_state(config)
    print("next 节点（卡在哪个节点之前）:", snapshot.next)

    # 第二次：用 Command(resume=人工决定) 从 interrupt 那行继续
    second = app.invoke(Command(resume={"advance": True}), config)
    print("第二次 invoke 返回:", second)

    conn.close()
    os.remove(db_path)


if __name__ == "__main__":
    main()
