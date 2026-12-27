"""调用树：按 xrefs 建树，已分析完的子树剪掉并在根节点留摘要。

目标：
- 标记（marker）只看“没分析过”的枝叶，不再重复扫全图；
- 大量节点时仍能快速用：树按需展开，单次返回节点数有上限。

【阅读定位】辅助模块：给 call_tree 端点/前端按需展开调用树用，初学可跳过。
"""
from __future__ import annotations

import os
import re

from . import artifacts as artifacts_mod
from .domain import now_iso

NODE_LIMIT = 400
SUMMARY_MAX = 160


def _norm(file: str) -> str:
    return str(file or "").replace("\\", "/")


class TreeBuilder:
    def __init__(self, root: str, trees: list[str], graph: dict[str, dict[str, set[str]]],
                 analyzed: set[tuple[str, str]], danger: dict[tuple[str, str], str],
                 alias: dict[tuple[str, str], str]):
        self.root = root
        self.trees = trees
        self.graph = graph
        self.analyzed = analyzed
        self.danger = danger
        self.alias = alias
        self.count = 0

    def canon(self, file: str) -> str:
        return artifacts_mod.resolve_product_path(self.root, file, self.trees) or _norm(file)

    def label(self, file: str, name: str) -> str:
        return self.alias.get((file, name)) or name

    def is_analyzed(self, file: str, name: str) -> bool:
        return (file, name) in self.analyzed

    def subtree_all_analyzed(self, file: str, name: str, depth: int, seen: set) -> bool:
        if not self.is_analyzed(file, name):
            return False
        if depth <= 0 or self.count > NODE_LIMIT * 4:
            return True
        for child in self.children_of(file, name):
            if child in seen:
                continue
            if not self.subtree_all_analyzed(file, child, depth - 1, seen | {child}):
                return False
        return True

    def children_of(self, file: str, name: str) -> list[str]:
        rel = _norm(file)
        parts = rel.split("/")
        for index, part in enumerate(parts[:-1]):
            if re.match(r"^root[-_]?\d", part):
                rel = "/".join(parts[index + 1:])
                break
        callers = self.graph.get(rel) or self.graph.get(_norm(file)) or {}
        return sorted(callers.get(name, set()))

    def build(self, file: str, name: str, depth: int, seen: set[str] | None = None) -> dict | None:
        if self.count >= NODE_LIMIT:
            return None
        seen = seen or set()
        key = f"{file}::{name}"
        if key in seen:
            return None
        self.count += 1
        node = {
            "id": key, "file": file, "name": name, "label": self.label(file, name),
            "status": "analyzed" if self.is_analyzed(file, name) else "pending",
            "danger": self.danger.get((file, name), ""),
            "children": [], "pruned": False, "summary": "", "hasChildren": False,
        }
        children = self.children_of(file, name)
        node["hasChildren"] = bool(children)
        if depth <= 0 or not children:
            return node
        if self.is_analyzed(file, name) and self.subtree_all_analyzed(file, name, depth, seen | {key}):
            # 整棵子树都分析完了：剪掉枝叶，根节点留摘要
            node["pruned"] = True
            node["summary"] = self.summary(file, name, children, depth)
            return node
        for child in children:
            if self.count >= NODE_LIMIT:
                node["summary"] = "节点数达上限，展开可继续加载"
                break
            child_node = self.build(file, child, depth - 1, seen | {key})
            if child_node:
                node["children"].append(child_node)
        return node

    def summary(self, file: str, name: str, children: list[str], depth: int) -> str:
        total = 1
        queue = [(child, depth - 1) for child in children]
        seen = {name}
        sinks: list[str] = []
        while queue and total < 200:
            current, left = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            total += 1
            danger = self.danger.get((file, current), "")
            if danger:
                sinks.append(f"{current}→{danger[:40]}")
            if left > 0:
                queue.extend((child, left - 1) for child in self.children_of(file, current))
        parts = [f"{total} 个函数已分析"]
        if sinks:
            parts.append("危险调用：" + "；".join(sinks[:3]))
        return ("；".join(parts))[:SUMMARY_MAX]


def build_tree(engine, eid: str, file: str, name: str, depth: int = 3) -> dict:
    root = engine._product_root(eid)
    if not root:
        return {"ok": False, "error": "目标没有制品目录", "nodes": [], "count": 0}
    idx = engine._artifact_index(eid)
    xrefs = [item for item in idx.get("ledgers", [])
             if item.get("kind") == "xrefs" and item.get("isTarget") and "elf" in item["path"].lower()]
    if not xrefs:
        return {"ok": False, "error": "没有 xrefs 台账", "nodes": [], "count": 0}
    csv_path = os.path.join(root, xrefs[0]["path"].replace("/", os.sep))
    graph = artifacts_mod.build_call_graph(csv_path)
    rows = engine.db.query(
        "SELECT file, name, status, note FROM functions WHERE engagement_id = ?", (eid,))
    analyzed = {(row["file"], row["name"]) for row in rows if row["status"] == "analyzed"}
    danger: dict[tuple[str, str], str] = {}
    for row in rows:
        note = str(row.get("note") or "")
        match = re.search(r"danger=([^ ]+)", note)
        if match:
            danger[(row["file"], row["name"])] = match.group(1)
    alias_rows = engine.db.query(
        "SELECT file, name, alias FROM code_annotations WHERE engagement_id = ? AND alias != ''", (eid,))
    alias = {(row["file"], row["name"]): row["alias"] for row in alias_rows}
    builder = TreeBuilder(root, engine._rootfs_trees(eid), graph, analyzed, danger, alias)
    canon = builder.canon(file)
    node = builder.build(canon, name, max(1, min(int(depth or 3), 6)))
    return {"ok": bool(node), "root": node, "count": builder.count,
            "analyzedTotal": len(analyzed)}


def mark_analyzed(engine, eid: str, items: list[dict]) -> int:
    marked = 0
    for item in items[:2000]:
        file = str(item.get("file") or "")
        name = str(item.get("name") or "")
        if not file or not name:
            continue
        cursor = engine.db.execute(
            "UPDATE functions SET status = 'analyzed', updated_at = ? "
            "WHERE engagement_id = ? AND file = ? AND name = ?",
            (now_iso(), eid, file, name))
        marked += int(getattr(cursor, "rowcount", 0) or 0)
    return marked
