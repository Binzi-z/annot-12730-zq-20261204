# -*- coding: utf-8 -*-
"""确定性合成事件生成器与“独立等待分量局部化”基准流程。

所有等待边都只在同一个分量内部闭合，不同分量之间永远不存在锁或等待
关系，因此修改一个分量不会改变其余分量的图。生成器自带一份独立的
影子状态来保证每个事件在生成时刻合法（与审计引擎的校验代码相互独立）。
"""

from __future__ import annotations

import random
from typing import Any

from .engine import AuditError, Auditor


class _ShadowComponent:
    """生成器私有影子状态：只用于保证合成事件合法。"""

    def __init__(self, rng: random.Random, cid: int, size: int):
        self.cid = cid
        self.threads = [f"T{cid:02d}_{i}" for i in range(size)]
        self.locks = [f"L{cid:02d}_{i}" for i in range(max(1, size - 1))]
        # 基准值拉开档次并刻意制造少量同值来源，用于并列见证测试。
        self.base: dict[str, int] = {}
        for i, t in enumerate(self.threads):
            self.base[t] = 1 + (i * 7 + cid) % 40
        for i in range(0, size - 1, 5):  # 每 5 个线程制造一对同优先级
            self.base[self.threads[i + 1]] = self.base[self.threads[i]]

        self.owner_of: dict[str, str] = {}
        self.wait_of: dict[str, str] = {}
        self.queues: dict[str, list[str]] = {l: [] for l in self.locks}
        self._build_initial_graph(rng)

    def _build_initial_graph(self, rng: random.Random) -> None:
        """造一个含环核心（2~3 线程）加挂树的初始等待图。"""
        ring_n = rng.randint(2, min(3, len(self.threads)))
        ring = self.threads[:ring_n]
        # 环：lock_i 由 ring[i] 持有；ring[i] 等待上一把环锁（持有者是
        # ring[i-1]），因此任何线程都不会等待自己持有的锁。
        for i, t in enumerate(ring):
            held = self.locks[i]
            waited = self.locks[(i - 1) % ring_n]
            self.owner_of[held] = t
            self.wait_of[t] = waited
            self.queues.setdefault(waited, []).append(t)
        # 其余线程：随机挂到某把锁的队列里，锁主来自环。
        for t in self.threads[ring_n:]:
            lock = rng.choice(self.locks[:ring_n])
            self.wait_of[t] = lock
            self.queues.setdefault(lock, []).append(t)
        # 环外的锁分给环上线程持有（它们只等待环锁，不会自等）。
        for lock in self.locks[ring_n:]:
            self.owner_of.setdefault(lock, rng.choice(ring))

    # -- 合法动作探测 -------------------------------------------------- #
    def random_event(self, rng: random.Random, seq: int) -> dict[str, Any]:
        choices = ["base", "wait", "cancel", "handoff", "release", "acquire"]
        rng.shuffle(choices)
        for op in choices:
            ev = self._try(op, rng, seq)
            if ev is not None:
                return ev
        raise AuditError("合成器找不到合法动作")

    def _try(self, op: str, rng: random.Random, seq: int):
        if op == "base":
            t = rng.choice(self.threads)
            new_prio = 1 + (self.base[t] + rng.choice([-3, 3, 8])) % 60
            return {"seq": seq, "op": "base", "thread": t, "priority": new_prio}

        if op == "cancel":
            waiting = [t for t in self.threads if t in self.wait_of]
            if not waiting:
                return None
            t = rng.choice(waiting)
            return {"seq": seq, "op": "cancel", "thread": t}

        if op == "handoff":
            candidates = [
                l for l in self.locks if l in self.owner_of and self.queues.get(l)
            ]
            if not candidates:
                return None
            lock = rng.choice(candidates)
            to = rng.choice(self.queues[lock])
            return {"seq": seq, "op": "handoff", "lock": lock, "to": to}

        if op == "release":
            held = [l for l, h in self.owner_of.items() if h]
            if not held:
                return None
            lock = rng.choice(held)
            return {"seq": seq, "op": "release", "thread": self.owner_of[lock], "lock": lock}

        if op == "acquire":
            unowned = [l for l in self.locks if l not in self.owner_of]
            if not unowned:
                return None
            lock = rng.choice(unowned)
            eligible = [
                t
                for t in self.threads
                if self.wait_of.get(t) != lock and self.owner_of.get(lock) != t
            ]
            if not eligible:
                return None
            return {"seq": seq, "op": "acquire", "thread": rng.choice(eligible), "lock": lock}

        # wait：线程当前未等待，且不能等自己持有的任何一把锁
        free_threads = [t for t in self.threads if t not in self.wait_of]
        if not free_threads:
            return None
        t = rng.choice(free_threads)
        held = self._held_locks(t)
        lock_choices = [l for l in self.locks if l not in held]
        if not lock_choices:
            return None
        lock = rng.choice(lock_choices)
        return {"seq": seq, "op": "wait", "thread": t, "lock": lock}

    def _held_locks(self, thread: str) -> set[str]:
        return {l for l, h in self.owner_of.items() if h == thread}

    # -- 影子状态推进（与引擎/参考的实现彼此独立） ---------------------- #
    def apply(self, ev: dict[str, Any]) -> None:
        op = ev["op"]
        if op == "base":
            self.base[ev["thread"]] = ev["priority"]
        elif op == "wait":
            t, lock = ev["thread"], ev["lock"]
            self.wait_of[t] = lock
            self.queues.setdefault(lock, []).append(t)
        elif op == "cancel":
            t = ev["thread"]
            lock = self.wait_of.pop(t)
            self.queues[lock].remove(t)
        elif op == "release":
            del self.owner_of[ev["lock"]]
        elif op == "acquire":
            self.owner_of[ev["lock"]] = ev["thread"]
        else:  # handoff
            lock, to = ev["lock"], ev["to"]
            self.queues[lock].remove(to)
            del self.wait_of[to]
            self.owner_of[lock] = to


def generate_dataset(
    n_events: int,
    n_components: int = 24,
    seed: int = 20261206,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """生成一份合成 fixture 与分量元数据（线程/锁归属）。"""
    rng = random.Random(seed)
    comps = [
        _ShadowComponent(rng, cid=c, size=rng.randint(6, 10))
        for c in range(n_components)
    ]
    base: dict[str, int] = {}
    owners: dict[str, str] = {}
    waits: dict[str, str] = {}
    for comp in comps:
        base.update(comp.base)
        owners.update(comp.owner_of)
        waits.update(comp.wait_of)

    events: list[dict[str, Any]] = []
    for seq in range(1, n_events + 1):
        comp = comps[(seq - 1) % n_components]  # 轮转，保持各分量独立
        ev = comp.random_event(rng, seq)
        comp.apply(ev)
        events.append(ev)

    targets = [comp.threads[0] for comp in comps]
    doc = {
        "base": base,
        "owners": owners,
        "waits": waits,
        "targets": targets,
        "events": events,
    }
    meta = [
        {
            "cid": c.cid,
            "threads": list(c.threads),
            "locks": list(c.locks),
        }
        for c in comps
    ]
    return doc, meta


def _witness_sig(auditor: "Auditor", seq: int, target: str) -> tuple:
    # fork 出的试探副本共享（且短于）事件表，可能已手动追加假设事件，
    # 因此统一用 current_witness 在当前状态上直接计算。
    w = auditor.current_witness(target, seq)
    return (
        w.effective_priority,
        w.source,
        w.source_base,
        tuple(w.chain),
        tuple((e["from"], e["to"], e["lock"], e["last_effective_seq"]) for e in w.edges),
    )


def _try_modify_component(
    aud: "Auditor",
    doc: dict[str, Any],
    comp_meta: dict[str, Any],
    new_seq: int,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
    """在单个分量上寻找一次合法修改，返回 (新文档, 事件, 见证是否改变)。

    aud 是全图一次重放得到的末态审计器，试探均在其 fork 上进行。
    """
    cid = comp_meta["cid"]
    prefix = f"T{cid:02d}_"
    lock_prefix = f"L{cid:02d}_"
    target = comp_meta["threads"][0]

    base_sig = _witness_sig(aud, new_seq - 1, target)
    witness_locks = {e["lock"] for e in aud.current_witness(target, new_seq - 1).edges}

    owned_with_queue = [
        l for l in comp_meta["locks"] if l in aud.owner_of and aud.queues.get(l)
    ]
    ranked = sorted(owned_with_queue, key=lambda l: (0 if l in witness_locks else 1, l))
    fallback_event: dict[str, Any] | None = None
    for lock in ranked:
        for to in sorted(aud.queues[lock]):
            ev = {"seq": new_seq, "op": "handoff", "lock": lock, "to": to}
            if fallback_event is None:
                fallback_event = ev
            trial = aud.fork()          # 轻量状态副本，不重放历史
            trial._apply(ev)            # 试探性地只追加这一个事件
            if _witness_sig(trial, new_seq, target) != base_sig:
                assert ev["lock"].startswith(lock_prefix)
                assert ev["to"].startswith(prefix)
                modified = dict(doc)
                modified["events"] = doc["events"] + [ev]
                return modified, ev, True

    # handoff 无法改变见证时（目标没有入边），尝试让空闲线程直接排队
    # 等待目标持有的锁：这会建立一条指向目标的新边并重排见证。
    held_by_target = [l for l, h in aud.owner_of.items() if h == target]
    free_threads = sorted(
        t for t in comp_meta["threads"] if t not in aud.wait_of and t != target
    )
    for lock in sorted(held_by_target):
        for tid in free_threads:
            ev = {"seq": new_seq, "op": "wait", "thread": tid, "lock": lock}
            trial = aud.fork()
            trial._apply(ev)
            if _witness_sig(trial, new_seq, target) != base_sig:
                assert ev["lock"].startswith(lock_prefix)
                assert ev["thread"].startswith(prefix)
                if fallback_event is None:
                    fallback_event = ev
                modified = dict(doc)
                modified["events"] = doc["events"] + [ev]
                return modified, ev, True

    if fallback_event is not None:
        modified = dict(doc)
        modified["events"] = doc["events"] + [fallback_event]
        return modified, fallback_event, False

    waiting = sorted(t for t in comp_meta["threads"] if t in aud.wait_of)
    if not waiting:
        # 最终保底：抬高目标自身基准值（必然改变其见证），事件仍只触碰
        # 本分量的线程，不跨任何分量。
        cur = aud.current_witness(target, new_seq - 1).effective_priority
        ev = {"seq": new_seq, "op": "base", "thread": target, "priority": cur + 1}
        modified = dict(doc)
        modified["events"] = doc["events"] + [ev]
        return modified, ev, True
    ev = {"seq": new_seq, "op": "cancel", "thread": waiting[0]}
    assert ev["thread"].startswith(prefix)
    trial = aud.fork()
    trial._apply(ev)
    changed = _witness_sig(trial, new_seq, target) != base_sig
    modified = dict(doc)
    modified["events"] = doc["events"] + [ev]
    return modified, ev, changed


def make_local_modification(
    doc: dict[str, Any], meta: list[dict[str, Any]], seed: int = 99
) -> tuple[dict[str, Any], int, bool]:
    """在一个独立等待分量上追加一个新事件。

    返回 (新文档, 受影响 cid, 受影响目标见证是否改变)。按随机顺序遍历
    分量，优先选择一次能改变其保护线程见证的合法 handoff（见证链上的
    锁被交接，边戳记必然更新）；所有分量都无法改变见证时退回任意合法
    结构变更并如实报告。
    """
    rng = random.Random(seed)
    order = list(meta)
    rng.shuffle(order)
    new_seq = doc["events"][-1]["seq"] + 1

    end_state = Auditor.from_dict(doc)
    end_state.replay_all()
    fallback: tuple[dict[str, Any], int, bool] | None = None
    for comp_meta in order:
        modified, ev, changed = _try_modify_component(end_state, doc, comp_meta, new_seq)
        if ev is None:
            continue
        cid = comp_meta["cid"]
        if changed:
            return modified, cid, True
        if fallback is None:
            fallback = (modified, cid, False)
    if fallback is not None:
        return fallback
    raise AuditError("没有任何分量存在可修改的等待结构")
