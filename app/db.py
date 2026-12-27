"""SQLite 持久层。单连接 + 全局锁：本地单用户编排台，够用且简单。

【阅读定位】表结构在文件前半段的 SCHEMA（CREATE TABLE ...）；Engine 只通过下面几种方法读写：
- query(sql, args) -> list[dict]；one(sql, args) -> dict | None（读，走连接池）
- insert(table, dict) / update(table, id, dict)（写，json_fields 列自动 JSON 序列化）
- append_event / events_tail / events_after：事件流（/stream 推送、前端时间线）
用 DB Browser for SQLite 打开 data/oracle.db 能直观看到每张表。
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from typing import Any, Iterable

from .domain import dump_json, now_iso, parse_json

_SLOW_LOG = os.environ.get("ORACLE_SLOW_SQL") == "1"

SCHEMA = """
PRAGMA journal_mode=WAL;
-- WAL 下 synchronous=NORMAL 是标准配置：崩溃最多丢最后一两个事务，不会损坏库，
-- 但每次 commit 不再强制 fsync；读请求也就不会被写事务的刷盘拖到几十秒。
PRAGMA synchronous=NORMAL;
PRAGMA wal_autocheckpoint=1000;
-- 让热点页常驻内存：进程一起来就把视图/任务表页读进缓存，
-- 避免第一个页面请求现读 300MB 库要等几十秒。
PRAGMA cache_size=-64000;
PRAGMA mmap_size=268435456;

CREATE TABLE IF NOT EXISTS targets (
  id TEXT PRIMARY KEY,
  brand TEXT NOT NULL,
  model TEXT DEFAULT '',
  version TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  artifacts_dir TEXT DEFAULT '',
  binary_path TEXT DEFAULT '',
  artifact_summary TEXT DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'idle',
  phase TEXT NOT NULL DEFAULT 'intake',
  mode TEXT NOT NULL DEFAULT 'auto',
  round INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  config TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  role TEXT NOT NULL,
  name TEXT NOT NULL,
  slot INTEGER DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'idle',
  model TEXT DEFAULT '',
  task_done INTEGER DEFAULT 0,
  task_open INTEGER DEFAULT 0,
  turns INTEGER DEFAULT 0,
  steps INTEGER DEFAULT 0,
  tokens_in INTEGER DEFAULT 0,
  tokens_out INTEGER DEFAULT 0,
  elapsed_ms INTEGER DEFAULT 0,
  last_text TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  agent_id TEXT,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  brief TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  priority INTEGER DEFAULT 50,
  parent_id TEXT,
  dedup_key TEXT,
  deps TEXT DEFAULT '[]',
  payload TEXT DEFAULT '{}',
  result TEXT DEFAULT '{}',
  created_at TEXT NOT NULL,
  started_at TEXT,
  ended_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_dedup
  ON tasks(engagement_id, dedup_key) WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_eng ON tasks(engagement_id, status);
-- 单 agent 状态刷新是每拍的热点查询：没有这个索引就会全表扫 1 万+ 行。
CREATE INDEX IF NOT EXISTS idx_tasks_agent ON tasks(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_kind ON tasks(engagement_id, kind, status);

CREATE TABLE IF NOT EXISTS chains (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  title TEXT NOT NULL,
  entry_point TEXT DEFAULT '',
  source TEXT DEFAULT '',
  sink TEXT DEFAULT '',
  steps TEXT DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'candidate',
  evidence TEXT DEFAULT '[]',
  cve_overlap TEXT DEFAULT '[]',
  goals TEXT DEFAULT '[]',
  bypass_of TEXT,
  emulation TEXT DEFAULT '{}',
  score TEXT,
  audits TEXT DEFAULT '[]',
  created_by TEXT DEFAULT '',
  analysis_by TEXT DEFAULT '',
  confidence TEXT DEFAULT 'low',
  notes TEXT DEFAULT '',
  local_analysis TEXT DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  dedup_key TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_chains_dedup
  ON chains(engagement_id, dedup_key) WHERE dedup_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS functions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  file TEXT DEFAULT '',
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  depth TEXT DEFAULT 'shallow',
  module TEXT DEFAULT 'code',
  note TEXT DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fn_unique
  ON functions(engagement_id, file, name);

CREATE TABLE IF NOT EXISTS code_annotations (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  file TEXT NOT NULL,
  name TEXT NOT NULL,
  alias TEXT DEFAULT '',
  comment TEXT DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_code_ann
  ON code_annotations(engagement_id, file, name);

-- 代码视图快照：反汇编/伪代码在分析阶段就算好存库，点击时纯读，绝不现算。
CREATE TABLE IF NOT EXISTS code_snapshots (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  file TEXT NOT NULL,
  name TEXT NOT NULL,
  payload TEXT NOT NULL,
  bytes INTEGER DEFAULT 0,
  computed_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_code_snap
  ON code_snapshots(engagement_id, file, name);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT DEFAULT '',
  severity TEXT DEFAULT 'info',
  provenance TEXT DEFAULT 'heuristic',
  refs TEXT DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id, kind);

CREATE TABLE IF NOT EXISTS audits (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  subject TEXT DEFAULT '',
  auditor TEXT DEFAULT '',
  verdict TEXT NOT NULL,
  score INTEGER DEFAULT 0,
  rubric TEXT DEFAULT '{}',
  samples TEXT DEFAULT '[]',
  notes TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  role TEXT NOT NULL,
  agent_name TEXT DEFAULT '',
  text TEXT NOT NULL,
  meta TEXT DEFAULT '{}',
  at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  type TEXT NOT NULL,
  payload TEXT DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_eng ON events(engagement_id, id);

-- 每次模型调用的用量流水：滚动速率（近 1 分钟 tokens/s）和"近 1 小时花费"靠它算，
-- agents 表里的累计值只够算总数。
-- 成本控制：/api/usage 与 view.metrics 的 tokens/tokensIn/tokensOut 都从这张表算，
-- kind/role/model/source 用于定位"哪个阶段的哪类调用在烧 token"。
CREATE TABLE IF NOT EXISTS usage_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  agent_id TEXT DEFAULT '',
  task_id TEXT DEFAULT '',
  kind TEXT DEFAULT '',
  role TEXT DEFAULT '',
  model TEXT DEFAULT '',
  source TEXT DEFAULT '',
  estimated INTEGER DEFAULT 0,
  tokens_in INTEGER DEFAULT 0,
  tokens_out INTEGER DEFAULT 0,
  elapsed_ms INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_eng_time ON usage_log(engagement_id, created_at);
"""

TABLES = ["targets", "engagements", "agents", "tasks", "chains", "functions",
          "findings", "audits", "messages", "events"]


class Database:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 15000")
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """轻量迁移：老库补列，避免用户重跑就丢数据。"""
        columns = {row[1] for row in self._conn.execute("PRAGMA table_info(targets)")}
        if "binary_path" not in columns:
            self._conn.execute("ALTER TABLE targets ADD COLUMN binary_path TEXT DEFAULT ''")
        fn_columns = {row[1] for row in self._conn.execute("PRAGMA table_info(functions)")}
        if "module" not in fn_columns:
            self._conn.execute("ALTER TABLE functions ADD COLUMN module TEXT DEFAULT 'code'")
        chain_columns = {row[1] for row in self._conn.execute("PRAGMA table_info(chains)")}
        if "goals" not in chain_columns:
            self._conn.execute("ALTER TABLE chains ADD COLUMN goals TEXT DEFAULT '[]'")
        if "auth_state" not in chain_columns:
            # 认证前 / 认证后 / 未知：分析者给出结论，界面按它上标签和筛选
            self._conn.execute("ALTER TABLE chains ADD COLUMN auth_state TEXT DEFAULT ''")
        if "auth_evidence" not in chain_columns:
            # 鉴权结论的依据（引用鉴权机制报告的 CHECK/ADDR，或说明缺什么）
            self._conn.execute("ALTER TABLE chains ADD COLUMN auth_evidence TEXT DEFAULT ''")
        if "version" not in chain_columns:
            # 乐观锁：多个 agent 同时改同一条链时用它检测冲突，避免 last-write-wins
            self._conn.execute("ALTER TABLE chains ADD COLUMN version INTEGER DEFAULT 1")
        if "field_sources" not in chain_columns:
            # 每个字段最后是谁写的（judge/auth/analysis/...），冲突时据此合并
            self._conn.execute("ALTER TABLE chains ADD COLUMN field_sources TEXT DEFAULT '{}'")
        if "local_analysis" not in chain_columns:
            # G3 局部分析结论（G6 只据此做跨边界外部可控性，不重复本地推理）
            self._conn.execute("ALTER TABLE chains ADD COLUMN local_analysis TEXT DEFAULT '{}'")
        metric_columns = {
            "turns": "INTEGER DEFAULT 0", "steps": "INTEGER DEFAULT 0",
            "tokens_in": "INTEGER DEFAULT 0", "tokens_out": "INTEGER DEFAULT 0",
            "elapsed_ms": "INTEGER DEFAULT 0",
        }
        agent_columns = {row[1] for row in self._conn.execute("PRAGMA table_info(agents)")}
        for column, ddl in metric_columns.items():
            if column not in agent_columns:
                self._conn.execute(f"ALTER TABLE agents ADD COLUMN {column} {ddl}")
        usage_columns = {row[1] for row in self._conn.execute("PRAGMA table_info(usage_log)")}
        for column, ddl in {
            "task_id": "TEXT DEFAULT ''", "kind": "TEXT DEFAULT ''",
            "role": "TEXT DEFAULT ''", "model": "TEXT DEFAULT ''",
            "source": "TEXT DEFAULT ''", "estimated": "INTEGER DEFAULT 0",
        }.items():
            if column not in usage_columns:
                self._conn.execute(f"ALTER TABLE usage_log ADD COLUMN {column} {ddl}")

    # -- low level -------------------------------------------------------
    def execute(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(args))
            self._conn.commit()
            return cur

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.executemany(sql, [tuple(r) for r in rows])
            self._conn.commit()
            return cur

    def _reader(self):
        """读连接池：HTTP 每个请求一个新线程，早先"每线程建一条连接又不关"，
        跑几小时后会堆出上千个句柄，磁盘/句柄都变慢，视图接口能卡到几十秒。"""
        pool = getattr(self, "_reader_pool", None)
        if pool is None:
            import queue as _queue
            pool = self._reader_pool = _queue.LifoQueue()
        try:
            return pool.get_nowait()
        except Exception:  # noqa: BLE001
            conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000")
            conn.execute("PRAGMA query_only = ON")
            # 读连接也要给足页缓存/mmap：默认 2MB 缓存下，2 万行 tasks 每次都要重新读盘，
            # 单条 SELECT 就要 0.3~1.5 秒。
            try:
                conn.execute("PRAGMA cache_size = -64000")
                conn.execute("PRAGMA mmap_size = 268435456")
            except sqlite3.DatabaseError:
                pass
            return conn

    def _release_reader(self, conn) -> None:
        pool = getattr(self, "_reader_pool", None)
        if pool is not None and pool.qsize() < 16:
            pool.put(conn)
        else:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    # 【读】SELECT：返回 list[dict]（列名做 key）。HTTP 线程多，这里走只读连接池。
    def query(self, sql: str, args: Iterable[Any] = ()) -> list[dict]:
        conn = self._reader()
        started = time.time()
        try:
            rows = conn.execute(sql, tuple(args)).fetchall()
        finally:
            self._release_reader(conn)
        if _SLOW_LOG:
            cost = time.time() - started
            if cost > 0.2:
                print(f"[slow-sql] {cost:.2f}s {sql[:140]}", flush=True)
        return [dict(r) for r in rows]

    # 【读】只取第一行，没有返回 None。
    def one(self, sql: str, args: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- typed helpers ---------------------------------------------------
    # 【写】插入一行：values 的 key=列名；json_fields 里的列自动 dump 成 JSON 字符串。
    def insert(self, table: str, values: dict, *, json_fields=()) -> None:
        payload = {}
        for key, value in values.items():
            payload[key] = dump_json(value) if key in json_fields else value
        cols = ", ".join(payload.keys())
        marks = ", ".join("?" for _ in payload)
        self.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", payload.values())

    def insert_or_ignore(self, table: str, values: dict, *, json_fields=()) -> bool:
        payload = {}
        for key, value in values.items():
            payload[key] = dump_json(value) if key in json_fields else value
        cols = ", ".join(payload.keys())
        marks = ", ".join("?" for _ in payload)
        cur = self.execute(
            f"INSERT OR IGNORE INTO {table} ({cols}) VALUES ({marks})", payload.values()
        )
        return cur.rowcount > 0

    # 【写】按主键 id 更新 values 里的列。
    def update(self, table: str, row_id: str, values: dict, *, json_fields=()) -> None:
        if not values:
            return
        payload = {}
        for key, value in values.items():
            payload[key] = dump_json(value) if key in json_fields else value
        sets = ", ".join(f"{k} = ?" for k in payload)
        self.execute(f"UPDATE {table} SET {sets} WHERE id = ?", list(payload.values()) + [row_id])

    # -- events ----------------------------------------------------------
    # 【事件】给这一单记一条事件（type + payload），前端靠它知道"刚刚发生了什么"。
    def append_event(self, engagement_id: str, event_type: str, payload: dict) -> dict:
        created = now_iso()
        cur = self.execute(
            "INSERT INTO events (engagement_id, type, payload, created_at) VALUES (?,?,?,?)",
            (engagement_id, event_type, dump_json(payload), created),
        )
        return {
            "id": cur.lastrowid,
            "engagementId": engagement_id,
            "type": event_type,
            "at": created,
            "payload": payload,
        }

    def events_tail(self, engagement_id: str, limit: int = 200, kind: str = "") -> list[dict]:
        """最近 N 条事件（按类型过滤）。视图里要"最新日志"，不是从 0 取前 N 条。"""
        sql = "SELECT id, engagement_id, type, payload, created_at FROM events WHERE engagement_id = ?"
        args: list = [engagement_id]
        if kind:
            sql += " AND type = ?"
            args.append(kind)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        rows = self.query(sql, tuple(args))
        rows.reverse()
        return [
            {
                "id": row["id"],
                "engagementId": row["engagement_id"],
                "type": row["type"],
                "at": row["created_at"],
                "payload": parse_json(row["payload"], {}),
            }
            for row in rows
        ]

    def events_after(self, engagement_id: str, after: int, limit: int = 500) -> list[dict]:
        rows = self.query(
            "SELECT id, engagement_id, type, payload, created_at FROM events "
            "WHERE engagement_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
            (engagement_id, int(after or 0), int(limit)),
        )
        return [
            {
                "id": row["id"],
                "engagementId": row["engagement_id"],
                "type": row["type"],
                "at": row["created_at"],
                "payload": parse_json(row["payload"], {}),
            }
            for row in rows
        ]
