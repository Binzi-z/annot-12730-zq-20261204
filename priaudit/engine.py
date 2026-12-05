# -*- coding: utf-8 -*-
"""离线优先级继承审计器（增量引擎）。

事件按严格递增序号写入，引擎只对事件做一次性的局部状态变更；历史查询按
水位（事件序号）回答，并对同一水位的重复查询直接复读缓存。

核心数据模型
============
* 每个线程至多等待一把锁；线程 t 当前等待的锁记于 ``wait_of[t]``。
* 锁 l 有唯一持有者 ``owner_of[l]``（可能为 None）与等待队列 ``queues[l]``。
* 仅当锁有主时，等待该锁的线程 s 才向持有者 t 产生一条有效等待边
  s -> t；锁无主时队列保留，但这些边休眠，不参与传递。
* 每条有效边携带一个“最后生效序号”（stamp）：该边当前 (起点, 锁, 终点)
  形态最近一次被事件建立/重定向的序号；初始状态建立的边戳记为 0。

因此等待图是“出度至多 1”的函数图，每个连通分量是一棵指向根的树或一个
环加上挂在环上的树。从保护线程沿反向邻接洪泛，即可枚举所有能把基准
优先级传递到它的线程（环上每个线程都能到达环上其它线程）。
"""

from __future__ import annotations

import bisect
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

__all__ = ["AuditError", "Witness", "Auditor"]

# 每隔多少个事件落一个检查点。十万事件、~200 线程的图下，每个检查点
# 只深拷贝若干小字典，约 400 个检查点的内存开销可以忽略。
CHECKPOINT_EVENTS = 256


class AuditError(ValueError):
    """输入事件或查询违反审计器约束。"""


@dataclass(frozen=True)
class Witness:
    """一次见证查询的结果。

    effective_priority  有效优先级（含线程自身基准值的最大来源值）。
    source              选中的来源线程 ID。
    source_base         来源线程在该水位的基准优先级。
    chain               来源 -> ... -> 目标 的线程 ID 序列（含两端）。
    edges               链上每条边在该水位对应的锁与最后生效序号，
                        edges[i] 描述 chain[i] -> chain[i+1]。
    seq                 查询水位（事件序号）。
    target              保护线程 ID。
    visited_threads     首次计算该见证时实际访问（出队）的线程数。
    visited_edges       首次计算该见证时实际遍历的反向边数。
                        重复查询返回同一缓存对象，本次访问量为 0；请用
                        Auditor.last_query_cached 判断是否为缓存复读。
    """

    effective_priority: int
    source: Any
    source_base: int
    chain: list[Any]
    edges: list[dict[str, Any]]
    seq: int
    target: Any
    visited_threads: int = 0
    visited_edges: int = 0

    def to_dict(self, include_visits: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "seq": self.seq,
            "target": self.target,
            "effective_priority": self.effective_priority,
            "source": self.source,
            "source_base": self.source_base,
            "chain": list(self.chain),
            "edges": [dict(e) for e in self.edges],
        }
        if include_visits:
            out["visited_threads"] = self.visited_threads
            out["visited_edges"] = self.visited_edges
        return out


@dataclass
class _Edge:
    """一条有效等待边 waiter -> owner，锁为 waiter 当前等待的锁。"""

    waiter: Any
    owner: Any
    lock: Any
    stamp: int


@dataclass
class Auditor:
    """增量离线审计器。

    用法::

        aud = Auditor.from_file("fixtures/smoke.json")
        w = aud.query(seq=0, target="A")

    构造时建立初始状态，:meth:`advance_to` 按水位推进事件，:meth:`query`
    回答历史查询；同一 (seq, target) 的重复查询直接返回缓存，并通过
    :attr:`last_query_cached` 标识本次是否为缓存复读。
    """

    base: dict[Any, int]
    owner_of: dict[Any, Any]
    queues: dict[Any, list[Any]]
    wait_of: dict[Any, Any]
    events: list[dict[str, Any]] = field(default_factory=list)
    targets: list[Any] = field(default_factory=list)

    # 派生状态
    # edge_of[waiter] = 当前有效边（waiter 等的锁有主时存在）
    edge_of: dict[Any, _Edge] = field(default_factory=dict)
    # rev[owner] = 以 owner 为终点的有效边的起点集合
    rev: dict[Any, set[Any]] = field(default_factory=dict)
    applied: int = 0
    _cache: dict[tuple[Any, Any], Witness] = field(default_factory=dict)
    # 最近一次 query 是否直接命中缓存（复读）；命中时不访问任何线程或边。
    last_query_cached: bool = False
    # 周期检查点：历史查询允许以任意顺序重复到达，落在当前位置之前的
    # 查询从最近检查点恢复，再向前重放至多 CHECKPOINT_EVENTS 个事件。
    _checkpoints: list[dict[str, Any]] = field(default_factory=list)

    # ------------------------------------------------------------------ #
    # 构造 / 装载
    # ------------------------------------------------------------------ #
    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> "Auditor":
        try:
            base = dict(doc["base"])
            owners = dict(doc.get("owners", {}))
            waits = dict(doc.get("waits", {}))
            events = list(doc.get("events", []))
        except (KeyError, TypeError) as exc:
            raise AuditError(f"fixture 缺少必需字段: {exc}") from exc

        targets = list(doc.get("targets", []))
        for tid, prio in base.items():
            if not isinstance(prio, int) or isinstance(prio, bool):
                raise AuditError(f"线程 {tid!r} 的基准优先级必须是整数")
        id_types = {type(t) for t in base}
        if len(id_types) > 1:
            raise AuditError(f"线程 ID 类型不一致: {id_types}")

        queues: dict[Any, list[Any]] = {}
        wait_of: dict[Any, Any] = {}
        for tid, lock in waits.items():
            if tid not in base:
                raise AuditError(f"等待登记引用未知线程 {tid!r}")
            if tid in wait_of:
                raise AuditError(f"线程 {tid!r} 初始即等待多把锁")
            wait_of[tid] = lock
            queues.setdefault(lock, []).append(tid)

        owner_of: dict[Any, Any] = {}
        for lock, holder in owners.items():
            if holder not in base:
                raise AuditError(f"锁 {lock!r} 的初始持有者 {holder!r} 未知")
            if holder in wait_of and wait_of[holder] == lock:
                raise AuditError(f"线程 {holder!r} 不能同时持有并等待 {lock!r}")
            owner_of[lock] = holder

        aud = cls(
            base=dict(base),
            owner_of=owner_of,
            queues=queues,
            wait_of=wait_of,
            events=events,
            targets=targets,
        )
        aud._build_initial_edges()
        aud._save_checkpoint()  # 槽 0：初始状态，供最早水位快速恢复
        aud._validate_events_meta()
        return aud

    @classmethod
    def from_file(cls, path: str | Path) -> "Auditor":
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        return cls.from_dict(doc)

    def _build_initial_edges(self) -> None:
        """初始状态：锁有主时，队列中的等待者各建立一条戳记为 0 的边。"""
        for lock, queue in self.queues.items():
            holder = self.owner_of.get(lock)
            if holder is None:
                continue  # 无主锁：等待者休眠，暂不向任何线程传递
            for waiter in queue:
                self._add_edge(waiter, holder, lock, 0)

    def _validate_events_meta(self) -> None:
        last = 0
        for ev in self.events:
            if not isinstance(ev, dict) or "seq" not in ev or "op" not in ev:
                raise AuditError(f"事件必须包含 seq/op: {ev!r}")
            seq = ev["seq"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq <= last:
                raise AuditError(f"事件序号必须严格递增: {ev!r}")
            last = seq

    # ------------------------------------------------------------------ #
    # 边的局部维护
    # ------------------------------------------------------------------ #
    def _add_edge(self, waiter: Any, owner: Any, lock: Any, stamp: int) -> None:
        edge = _Edge(waiter=waiter, owner=owner, lock=lock, stamp=stamp)
        self.edge_of[waiter] = edge
        self.rev.setdefault(owner, set()).add(waiter)

    def _drop_edge(self, waiter: Any) -> None:
        edge = self.edge_of.pop(waiter, None)
        if edge is None:
            return
        bucket = self.rev.get(edge.owner)
        if bucket is not None:
            bucket.discard(waiter)
            if not bucket:
                del self.rev[edge.owner]

    def _redirect_edge(self, waiter: Any, new_owner: Any, stamp: int) -> None:
        """锁交接后把 waiter 的有效边重定向到新持有者。"""
        old = self.edge_of.get(waiter)
        if old is None:
            return
        self._drop_edge(waiter)
        self._add_edge(waiter, new_owner, old.lock, stamp)

    # ------------------------------------------------------------------ #
    # 事件应用
    # ------------------------------------------------------------------ #
    def advance_to(self, seq: int) -> None:
        """把状态推进到水位 seq（应用全部 seq' <= seq 的事件）。

        支持任意顺序的水位：落后于当前位置时从最近检查点恢复后重放，
        保证每个历史水位都能独立重建，且每次重放至多 CHECKPOINT_EVENTS
        个事件。
        """
        if seq < 0:
            raise AuditError("水位不能为负")
        if self._watermark() <= seq:
            self._advance_forward(seq)
        else:
            self._restore_and_replay(seq)

    @property
    def _seq_values(self) -> list[int]:
        return [ev["seq"] for ev in self.events]

    def _watermark(self) -> int:
        return 0 if self.applied == 0 else int(self.events[self.applied - 1]["seq"])

    def _advance_forward(self, seq: int) -> None:
        while self.applied < len(self.events):
            ev = self.events[self.applied]
            if ev["seq"] > seq:
                break
            self._apply(ev)
            self.applied += 1
            self._maybe_checkpoint()

    def _maybe_checkpoint(self) -> None:
        if self.applied % CHECKPOINT_EVENTS != 0 or self.applied >= len(self.events):
            return
        slot = self.applied // CHECKPOINT_EVENTS
        if slot < len(self._checkpoints):
            return  # 回退重放经过旧槽位：检查点已存在，不能重复追加
        if slot != len(self._checkpoints):
            raise AuditError("检查点索引错位")
        self._save_checkpoint()

    def _save_checkpoint(self) -> None:
        cp = {
            "applied": self.applied,
            "base": dict(self.base),
            "owner_of": dict(self.owner_of),
            "queues": {l: list(q) for l, q in self.queues.items()},
            "wait_of": dict(self.wait_of),
            "edge_of": {w: _Edge(e.waiter, e.owner, e.lock, e.stamp)
                        for w, e in self.edge_of.items()},
            "rev": {o: set(v) for o, v in self.rev.items()},
        }
        self._checkpoints.append(cp)

    def _restore_and_replay(self, seq: int) -> None:
        target_applied = bisect.bisect_right(self._seq_values, seq)
        # 槽位 k 对应 applied = k*CHECKPOINT_EVENTS；末事件若恰在周期
        # 倍数上则没有最后一槽，取不超过目标的最近检查点。
        slot = min(target_applied // CHECKPOINT_EVENTS, len(self._checkpoints) - 1)
        cp = self._checkpoints[slot]
        if cp["applied"] > target_applied:  # 末槽越界时回退一槽
            cp = self._checkpoints[slot - 1]
        self.applied = cp["applied"]
        self.base = dict(cp["base"])
        self.owner_of = dict(cp["owner_of"])
        self.queues = {l: list(q) for l, q in cp["queues"].items()}
        self.wait_of = dict(cp["wait_of"])
        self.edge_of = {w: _Edge(e.waiter, e.owner, e.lock, e.stamp)
                        for w, e in cp["edge_of"].items()}
        self.rev = {o: set(v) for o, v in cp["rev"].items()}
        self._advance_forward(seq)

    def _apply(self, ev: dict[str, Any]) -> None:
        op = ev["op"]
        seq = ev["seq"]
        handler = {
            "base": self._op_base,
            "wait": self._op_wait,
            "cancel": self._op_cancel,
            "release": self._op_release,
            "acquire": self._op_acquire,
            "handoff": self._op_handoff,
        }.get(op)
        if handler is None:
            raise AuditError(f"事件 {seq} 含未知操作 {op!r}")
        handler(ev, seq)

    def _require_thread(self, tid: Any, seq: int) -> None:
        if tid not in self.base:
            raise AuditError(f"事件 {seq} 引用未知线程 {tid!r}")

    def _require_lock(self, lock: Any, seq: int) -> None:
        if lock not in self.queues and lock not in self.owner_of:
            raise AuditError(f"事件 {seq} 引用未知锁 {lock!r}")

    def _op_base(self, ev: dict[str, Any], seq: int) -> None:
        tid = ev.get("thread")
        prio = ev.get("priority")
        self._require_thread(tid, seq)
        if not isinstance(prio, int) or isinstance(prio, bool):
            raise AuditError(f"事件 {seq} 的优先级必须是整数")
        # 基准值改变不改变任何边的形态，边戳记保持不变。
        self.base[tid] = prio

    def _op_wait(self, ev: dict[str, Any], seq: int) -> None:
        tid = ev.get("thread")
        lock = ev.get("lock")
        self._require_thread(tid, seq)
        if tid in self.wait_of:
            raise AuditError(
                f"事件 {seq}: 线程 {tid!r} 已在等待 {self.wait_of[tid]!r}，"
                "每个线程至多等一把锁"
            )
        if self.owner_of.get(lock) == tid:
            raise AuditError(f"事件 {seq}: 线程 {tid!r} 不能等待自己持有的 {lock!r}")
        self.wait_of[tid] = lock
        self.queues.setdefault(lock, []).append(tid)
        holder = self.owner_of.get(lock)
        if holder is not None:  # 有主锁：立即建立有效边
            self._add_edge(tid, holder, lock, seq)
        # 无主锁：入队休眠，不建边。

    def _op_cancel(self, ev: dict[str, Any], seq: int) -> None:
        tid = ev.get("thread")
        self._require_thread(tid, seq)
        lock = self.wait_of.pop(tid, None)
        if lock is None:
            raise AuditError(f"事件 {seq}: 线程 {tid!r} 当前没有等待登记")
        queue = self.queues.get(lock)
        if queue is not None and tid in queue:
            queue.remove(tid)
        self._drop_edge(tid)  # 休眠等待本就没有边，删除为 no-op

    def _op_release(self, ev: dict[str, Any], seq: int) -> None:
        tid = ev.get("thread")
        lock = ev.get("lock")
        self._require_thread(tid, seq)
        self._require_lock(lock, seq)
        if self.owner_of.get(lock) != tid:
            raise AuditError(f"事件 {seq}: {lock!r} 并非由 {tid!r} 持有")
        del self.owner_of[lock]
        # 仍排队的线程随锁变为无主而休眠：边全部撤下，队列保留。
        for waiter in list(self.queues.get(lock, ())):
            self._drop_edge(waiter)

    def _op_acquire(self, ev: dict[str, Any], seq: int) -> None:
        tid = ev.get("thread")
        lock = ev.get("lock")
        self._require_thread(tid, seq)
        if lock in self.owner_of:
            raise AuditError(f"事件 {seq}: {lock!r} 已有持有者，不能 acquire")
        if self.wait_of.get(tid) == lock:
            raise AuditError(f"事件 {seq}: {tid!r} 不能获取自己排队中的 {lock!r}")
        self.owner_of[lock] = tid
        # 休眠队列苏醒：每个等待者建立一条本事件序号的新边。
        for waiter in self.queues.get(lock, ()):
            self._add_edge(waiter, tid, lock, seq)

    def _op_handoff(self, ev: dict[str, Any], seq: int) -> None:
        lock = ev.get("lock")
        new_holder = ev.get("to")
        self._require_lock(lock, seq)
        self._require_thread(new_holder, seq)
        old_holder = self.owner_of.get(lock)
        if old_holder is None:
            raise AuditError(f"事件 {seq}: {lock!r} 无主，无法交接")
        queue = self.queues.get(lock)
        if not queue or new_holder not in queue:
            raise AuditError(
                f"事件 {seq}: 交接目标 {new_holder!r} 不在 {lock!r} 的等待队列中"
            )

        # 同一事件：删除新持有者对该锁的等待（及其入边）。
        queue.remove(new_holder)
        del self.wait_of[new_holder]
        self._drop_edge(new_holder)

        # 易主；其余等待者的边整体重定向，戳记记为本事件。
        self.owner_of[lock] = new_holder
        for waiter in list(queue):
            self._redirect_edge(waiter, new_holder, seq)

    # ------------------------------------------------------------------ #
    # 历史查询
    # ------------------------------------------------------------------ #
    def query(self, seq: int, target: Any) -> Witness:
        """回答水位 seq 下保护线程 target 的有效优先级与见证。"""
        self._require_thread(target, seq if self.events else 0)
        if seq > (self.events[-1]["seq"] if self.events else 0):
            raise AuditError(f"水位 {seq} 超过最后事件序号")
        key = (seq, target)
        cached = self._cache.get(key)
        if cached is not None:
            self.last_query_cached = True
            return cached  # 复读：不访问任何线程或边
        self.last_query_cached = False

        self.advance_to(seq)
        witness, n_threads, n_edges = self._compute_witness(seq, target)
        result = Witness(
            effective_priority=witness[0],
            source=witness[1],
            source_base=witness[2],
            chain=witness[3],
            edges=witness[4],
            seq=seq,
            target=target,
            visited_threads=n_threads,
            visited_edges=n_edges,
        )
        self._cache[key] = result
        return result

    def _compute_witness(
        self, seq: int, target: Any
    ) -> tuple[tuple[Any, Any, int, list[Any], list[dict[str, Any]]], int, int]:
        """沿反向邻接洪泛，枚举所有能传递到 target 的来源并选见证。"""
        # 选择规则（依次）：
        #   1. 基准优先级最大；
        #   2. 传递链边数最少（target 自身为 0 边）；
        #   3. 线程 ID 序列字典序最小。
        best: Optional[tuple[int, int, list[Any], list[Any]]] = None
        visited_threads = 0
        visited_edges = 0

        # 栈元素为 (线程, 来源->该线程 的链)。函数图反向洪泛中每个可达
        # 线程只有一条到 target 的简单路径，环由 seen 截断。
        stack: list[tuple[Any, list[Any]]] = [(target, [target])]
        seen: set[Any] = {target}
        while stack:
            tid, path = stack.pop()
            visited_threads += 1
            # 取最小 = 基准值最大、边数最少、线程 ID 序列字典序最小。
            cand = (-self.base[tid], len(path) - 1, path)
            if best is None or cand < best:
                best = cand
            for waiter in self.rev.get(tid, ()):
                visited_edges += 1
                if waiter in seen:
                    continue
                seen.add(waiter)
                stack.append((waiter, [waiter] + path))

        assert best is not None
        neg_prio, _n_edges, chain = best
        base_prio = -neg_prio
        edges: list[dict[str, Any]] = []
        for i in range(len(chain) - 1):
            edge = self.edge_of[chain[i]]
            assert edge.owner == chain[i + 1]
            edges.append(
                {
                    "from": chain[i],
                    "to": chain[i + 1],
                    "lock": edge.lock,
                    "last_effective_seq": edge.stamp,
                }
            )
        packed = (base_prio, chain[0], base_prio, chain, edges)
        return packed, visited_threads, visited_edges

    def current_witness(self, target: Any, seq: int) -> Witness:
        """在当前状态上直接计算见证，不做水位推进或校验。

        供 fork 出的试探副本使用：副本可能已手动 :meth:`_apply` 了一个
        尚未进入共享事件表的假设事件。
        """
        if target not in self.base:
            raise AuditError(f"未知线程 {target!r}")
        packed, n_threads, n_edges = self._compute_witness(seq, target)
        return Witness(
            effective_priority=packed[0],
            source=packed[1],
            source_base=packed[2],
            chain=packed[3],
            edges=packed[4],
            seq=seq,
            target=target,
            visited_threads=n_threads,
            visited_edges=n_edges,
        )

    def replay_all(self) -> None:
        """应用全部事件（用于基准流程的一次性推进）。"""
        self.advance_to(self.events[-1]["seq"] if self.events else 0)

    def fork(self) -> "Auditor":
        """派生一份只拷贝运行状态、共享事件表的副本。

        用于“假设追加一个事件后见证会怎样”的试探：副本上 :meth:`_apply`
        与查询不触碰本体，代价仅为若干小字典的复制，无需重放历史。
        """
        return Auditor(
            base=dict(self.base),
            owner_of=dict(self.owner_of),
            queues={l: list(q) for l, q in self.queues.items()},
            wait_of=dict(self.wait_of),
            events=self.events,
            targets=list(self.targets),
            edge_of={
                w: _Edge(e.waiter, e.owner, e.lock, e.stamp)
                for w, e in self.edge_of.items()
            },
            rev={o: set(v) for o, v in self.rev.items()},
            applied=self.applied,
        )
