# -*- coding: utf-8 -*-
"""独立全图参考实现。

与 :mod:`priaudit.engine` 故意不共享任何状态变更代码：每次查询都从初始
状态按水位从头重放整段事件，然后用两种朴素的全图算法作答：

1. 有效优先级用全局不动点松弛（反复沿等待边把高基准值推给持有者，直到
   整张图稳定），而不是引擎那种“反向洪泛直接取基准最大值”；
2. 见证用独立编写的反向洪泛重新枚举来源与链。

两份实现只有输入 JSON 与审计规则是共享前提，任何一方的局部维护 bug 都
不会被另一方原样继承，适合逐水位差分复核。
"""

from __future__ import annotations

from typing import Any, Optional

from .engine import AuditError

_KNOWN_OPS = {"base", "wait", "cancel", "release", "acquire", "handoff"}


class ReferenceAuditor:
    """逐水位全量重放的参考审计器（只读原文档，不修改它）。"""

    def __init__(self, doc: dict[str, Any]):
        self._doc = doc
        self._all_seqs = [0] + [int(ev["seq"]) for ev in doc.get("events", [])]
        if len(set(self._all_seqs)) != len(self._all_seqs):
            raise AuditError("参考实现检测到事件序号非严格递增")
        for ev in doc.get("events", []):
            if ev.get("op") not in _KNOWN_OPS:
                raise AuditError(f"参考实现检测到未知操作 {ev.get('op')!r}")

    # ------------------------------------------------------------------ #
    def _snapshot_at(self, seq: int) -> dict[str, Any]:
        """从初始状态独立重放到水位 seq，返回一份全新状态。"""
        doc = self._doc
        base = dict(doc["base"])
        owner_of: dict[Any, Any] = dict(doc.get("owners", {}))
        wait_of: dict[Any, Any] = dict(doc.get("waits", {}))
        queues: dict[Any, list[Any]] = {}
        for tid, lock in wait_of.items():
            queues.setdefault(lock, []).append(tid)
        # 独立维护的边戳记：(waiter) -> (owner, lock, stamp)
        stamps: dict[Any, tuple[Any, Any, int]] = {}
        for lock, queue in queues.items():
            holder = owner_of.get(lock)
            if holder is not None:
                for waiter in queue:
                    stamps[waiter] = (holder, lock, 0)

        for ev in doc.get("events", []):
            if ev["seq"] > seq:
                break
            op = ev["op"]
            s = int(ev["seq"])
            if op == "base":
                base[ev["thread"]] = int(ev["priority"])
            elif op == "wait":
                tid, lock = ev["thread"], ev["lock"]
                wait_of[tid] = lock
                queues.setdefault(lock, []).append(tid)
                if lock in owner_of:
                    stamps[tid] = (owner_of[lock], lock, s)
            elif op == "cancel":
                tid = ev["thread"]
                lock = wait_of.pop(tid)
                queues[lock].remove(tid)
                stamps.pop(tid, None)
            elif op == "release":
                tid, lock = ev["thread"], ev["lock"]
                if owner_of.get(lock) != tid:
                    raise AuditError("参考实现重放: release 持有者不匹配")
                del owner_of[lock]
                for waiter in queues.get(lock, ()):
                    stamps.pop(waiter, None)
            elif op == "acquire":
                tid, lock = ev["thread"], ev["lock"]
                owner_of[lock] = tid
                for waiter in queues.get(lock, ()):
                    stamps[waiter] = (tid, lock, s)
            else:  # handoff
                lock, new_holder = ev["lock"], ev["to"]
                if lock not in owner_of or new_holder not in queues.get(lock, []):
                    raise AuditError("参考实现重放: handoff 前提不成立")
                queues[lock].remove(new_holder)
                del wait_of[new_holder]
                stamps.pop(new_holder, None)
                owner_of[lock] = new_holder
                for waiter in queues[lock]:
                    stamps[waiter] = (new_holder, lock, s)

        return {
            "base": base,
            "owner_of": owner_of,
            "wait_of": wait_of,
            "queues": queues,
            "stamps": stamps,
            "seq": seq,
        }

    # ------------------------------------------------------------------ #
    @staticmethod
    def _reverse_adjacency(stamps: dict[Any, tuple[Any, Any, int]]) -> dict[Any, list[Any]]:
        rev: dict[Any, list[Any]] = {}
        for waiter, (owner, _lock, _stamp) in stamps.items():
            rev.setdefault(owner, []).append(waiter)
        return rev

    def _effective_by_relaxation(
        self,
        base: dict[Any, int],
        stamps: dict[Any, tuple[Any, Any, int]],
    ) -> dict[Any, int]:
        """全图不动点松弛：eff[v] 初始为基准值，沿边反复推送直到稳定。"""
        eff = dict(base)
        # 出度至多 1 的图，简单 worklist 即可；每次边终点被抬高就入队。
        outgoing = {waiter: owner for waiter, (owner, _l, _s) in stamps.items()}
        work = list(eff.keys())
        queued = set(work)
        head = 0
        while head < len(work):
            node = work[head]
            head += 1
            queued.discard(node)
            nxt = outgoing.get(node)
            if nxt is not None and eff[nxt] < eff[node]:
                eff[nxt] = eff[node]
                if nxt not in queued:
                    work.append(nxt)
                    queued.add(nxt)
        return eff

    # ------------------------------------------------------------------ #
    def snapshot(self, seq: int) -> dict[str, Any]:
        """从初始状态独立重放到水位 seq，返回一份全新状态快照。"""
        if seq < 0 or seq > self._all_seqs[-1]:
            raise AuditError(f"参考实现: 非法水位 {seq}")
        return self._snapshot_at(seq)

    def answer_in_snapshot(self, state: dict[str, Any], target: Any) -> dict[str, Any]:
        """在给定快照上作答；同一快照可服务多个目标，避免重复重放。"""
        base = state["base"]
        if target not in base:
            raise AuditError(f"参考实现: 未知线程 {target!r}")
        stamps = state["stamps"]
        eff = self._effective_by_relaxation(base, stamps)
        rev = self._reverse_adjacency(stamps)

        # 独立反向洪泛：枚举 target 的全部可达来源（环由 seen 截断）。
        best: Optional[tuple[int, int, list[Any]]] = None
        frontier = [(target, (target,))]
        seen = {target}
        while frontier:
            tid, path = frontier.pop()
            # 取最小 = 基准值最大、边数最少、线程 ID 序列字典序最小。
            key = (-base[tid], len(path) - 1, list(path))
            if best is None or key < best:
                best = key
            for waiter in rev.get(tid, ()):
                if waiter not in seen:
                    seen.add(waiter)
                    frontier.append((waiter, (waiter,) + path))
        assert best is not None
        neg_prio, _n_edges, chain = best
        chain = list(chain)

        edges = []
        for i in range(len(chain) - 1):
            owner, lock, stamp = stamps[chain[i]]
            edges.append(
                {
                    "from": chain[i],
                    "to": owner,
                    "lock": lock,
                    "last_effective_seq": stamp,
                }
            )
        return {
            "seq": state.get("seq", 0),
            "target": target,
            "effective_priority": eff[target],
            "source": chain[0],
            "source_base": base[chain[0]],
            "chain": chain,
            "edges": edges,
        }

    def answer(self, seq: int, target: Any) -> dict[str, Any]:
        if target not in self._doc["base"]:
            raise AuditError(f"参考实现: 未知线程 {target!r}")
        state = self.snapshot(seq)
        return self.answer_in_snapshot(state, target)
