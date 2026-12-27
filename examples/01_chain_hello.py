"""第 1 课：LangChain 最小闭环（模型 / 管道 / 结构化输出 / 契约校验）。

跑法（在项目根目录终端）：
    .venv/Scripts/python.exe examples/01_chain_hello.py

四段输出对应 LangChain 最核心的四件事：
    A. 模型调用：ChatModel.invoke(消息列表) → AIMessage
    B. 管道（LCEL）：prompt | model | JsonOutputParser ，用 | 串起来
    C. 结构化输出：with_structured_output(Pydantic) 强制按字段回答
    D. 契约校验：模型答坏了 → Pydantic 抛错 → 上层靠这个触发"规则回退"

注意：这里用的是项目自带的离线假模型 HeuristicChatModel（不联网、可复现），
真模型（ChatOpenAI / DshChatModel）接口完全一样，只是 settings.json 换个 kind。
"""
import os
import sys

# 让 examples/ 里的脚本能 import 到上一级目录的 app 包
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import ChatPromptTemplate
from pydantic import ValidationError

from app.llm import ChatOut, HeuristicChatModel

model = HeuristicChatModel()

# ---- A. 模型调用：给消息，拿回复 ----
# 消息有三种角色：System(规矩) / Human(本次输入) / AI(模型回复)。
# invoke 返回值是 AIMessage，.content 是模型正文（这里是 JSON 字符串）。
msg = model.invoke([SystemMessage(content="你是指挥官助手"),
                    HumanMessage(content="暂停一下")])
print("A. 模型原始返回:", type(msg).__name__, "|", msg.content)

# ---- B. 管道（LCEL）：prompt | model | parser ----
# LangChain 的"链"就是几个组件用 | 串起来，数据从左往右流：
#   prompt(把变量填进模板) → model(调模型) → parser(把文本解析成 dict)
prompt = ChatPromptTemplate.from_messages([
    ("system", "{system}"),
    ("human", "{text}"),
])
chain = prompt | model | JsonOutputParser()
out = chain.invoke({"system": "你是指挥官助手", "text": "暂停一下"})
print("B. 管道输出:", out, "| 类型:", type(out).__name__)

# ---- C. 结构化输出：with_structured_output 走不通就退回 B 的 JSON 链 ----
# with_structured_output 需要模型后端支持工具调用/JSON schema（ChatOpenAI 支持）。
# 我们的离线假模型只实现了 _generate、没实现 bind_tools，会抛 NotImplementedError；
# 项目里的 run_task 就是用 try/except 接住它，然后自动分流到上面 B 的管道 —— 这就是
# "首选结构化输出，失败退 JSON 解析，再失败退规则" 三层回退里的前两层。
try:
    structured = model.with_structured_output(ChatOut)
    obj = structured.invoke([SystemMessage(content="你是指挥官助手"),
                             HumanMessage(content="继续跑")])
    print("C. 结构化对象:", type(obj).__name__, "|", obj.model_dump())
except NotImplementedError as exc:
    print("C. 离线假模型不支持 with_structured_output（%s）→ 项目 run_task 接住，改走 B 的 JSON 链"
          % type(exc).__name__)

# ---- D. 契约校验：坏数据进不来 ----
# 模型偶尔会胡答（字段缺失/类型不对）。用 Pydantic 校验一次，
# 过不了就抛 ValidationError —— 项目里 llm.run_task 接住这个错，改走规则回退。
try:
    ChatOut.model_validate({"reply": "x", "actions": "这不是数组"})
except ValidationError as exc:
    print("D. 契约校验拦住坏数据:", str(exc).splitlines()[0])
