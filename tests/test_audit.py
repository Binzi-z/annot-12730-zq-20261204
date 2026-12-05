# -*- coding: utf-8 -*-
"""priaudit 测试（仅标准库 unittest）。

覆盖：
* fixtures/smoke.json 的精确 expected 与完整见证（含边戳记）；
* 环的外部来源被撤下后，环上不得沿用旧优先级；
* 无主锁的休眠队列在 release/acquire 之间不传递、苏醒后重新打戳；
* 同优先级来源的最少边数与字典序规则、来源切换更新见证；
* 交接前后新旧见证不混用；
* 乱序、重复历史查询与检查点回退；
* 合成数据的独立全图参考差分与局部化可复读；
* 输入约束校验；CLI 端到端。
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from priaudit.engine import AuditError, Auditor  # noqa: E402
from priaudit.reference import ReferenceAuditor  # noqa: E402
from priaudit.synth import generate_dataset, make_local_modification  # noqa: E402

SMOKE = ROOT / "fixtures" / "smoke.json"


def _witness_fields(w) -> dict:
    return w.to_dict(include_visits=False)


def _witness_content(w) -> dict:
    """跨水位比对时忽略合法变化的 seq 字段。"""
    return {k: v for k, v in _witness_fields(w).items() if k != "seq"}


class SmokeFixtureTest(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(SMOKE.read_text(encoding="utf-8"))
        self.aud = Auditor.from_dict(self.doc)
        self.ref = ReferenceAuditor(self.doc)

    def test_compact_expected(self):
        for row in self.doc["expected"]:
            seq = row["seq"]
            for target in self.doc["targets"]:
                w = self.aud.query(seq, target)
                self.assertEqual([w.effective_priority, w.chain], row[target])

    def test_full_witness_and_stamps(self):
        # seq 0：P->A 经 L1，初始边戳记为 0；B 的见证穿过 L1、L2 两条边。
        w = self.aud.query(0, "B")
        self.assertEqual(w.effective_priority, 9)
        self.assertEqual(w.source, "P")
        self.assertEqual(w.source_base, 9)
        self.assertEqual(
            [(e["lock"], e["last_effective_seq"]) for e in w.edges],
            [("L1", 0), ("L2", 0)],
        )
        # seq 2：L1 交接给 Q 后 P 已离队，A 只剩自身基准值。
        w2 = self.aud.query(2, "A")
        self.assertEqual(w2.effective_priority, 2)
        self.assertEqual(w2.source, "A")
        self.assertEqual(w2.edges, [])

    def test_reference_matches_every_watermark(self):
        for row in self.doc["expected"]:
            seq = row["seq"]
            snapshot = self.ref.snapshot(seq)
            for target in self.doc["base"]:
                got = _witness_fields(self.aud.query(seq, target))
                want = self.ref.answer_in_snapshot(snapshot, target)
                for key in ("effective_priority", "source", "source_base", "chain", "edges"):
                    self.assertEqual(got[key], want[key], (seq, target, key))


class RingExternalSourceTest(unittest.TestCase):
    DOC = {
        "base": {"X": 10, "R1": 2, "R2": 3},
        "owners": {"Lx": "R1", "L1": "R1", "L2": "R2"},
        # X 等 Lx（持有者 R1）；R1 等 L2（持有者 R2）；R2 等 L1（持有者 R1）
        "waits": {"X": "Lx", "R1": "L2", "R2": "L1"},
        "targets": ["R1", "R2"],
        "events": [{"seq": 1, "op": "cancel", "thread": "X"}],
    }

    def test_external_source_removed_from_ring(self):
        aud = Auditor.from_dict(self.DOC)
        ref = ReferenceAuditor(self.DOC)

        before_r1 = aud.query(0, "R1")
        self.assertEqual(before_r1.effective_priority, 10)
        self.assertEqual(before_r1.chain, ["X", "R1"])
        before_r2 = aud.query(0, "R2")
        self.assertEqual(before_r2.effective_priority, 10)
        self.assertEqual(before_r2.chain, ["X", "R1", "R2"])

        # 撤下外部来源后，10 必须从环上彻底消失，环上只互传 2/3。
        after_r1 = aud.query(1, "R1")
        self.assertEqual(after_r1.effective_priority, 3)
        self.assertEqual(after_r1.source, "R2")
        self.assertEqual(after_r1.chain, ["R2", "R1"])
        after_r2 = aud.query(1, "R2")
        self.assertEqual(after_r2.effective_priority, 3)
        self.assertEqual(after_r2.chain, ["R2"])
        self.assertNotIn("X", after_r1.chain + after_r2.chain)

        for target in self.DOC["targets"]:
            got = _witness_fields(aud.query(1, target))
            want = ref.answer(1, target)
            self.assertEqual(got, want)


class DormantQueueTest(unittest.TestCase):
    DOC = {
        "base": {"A": 5, "B": 9, "C": 1},
        "owners": {"L": "A"},
        "waits": {"B": "L"},
        "targets": ["A", "B", "C"],
        "events": [
            {"seq": 1, "op": "release", "thread": "A", "lock": "L"},
            {"seq": 2, "op": "acquire", "thread": "C", "lock": "L"},
        ],
    }

    def test_dormant_then_reawaken(self):
        aud = Auditor.from_dict(self.DOC)
        ref = ReferenceAuditor(self.DOC)

        self.assertEqual(aud.query(0, "A").effective_priority, 9)  # B -> A
        # 无主：B 的等待休眠，A 不再继承 9，B 也不向任何人传递。
        self.assertEqual(aud.query(1, "A").effective_priority, 5)
        self.assertEqual(aud.query(1, "B").effective_priority, 9)
        self.assertEqual(aud.edge_of.get("B"), None)
        # C 获取锁：B -> C 的新边以事件 2 为最后生效序号。
        w = aud.query(2, "C")
        self.assertEqual(w.effective_priority, 9)
        self.assertEqual(w.chain, ["B", "C"])
        self.assertEqual(w.edges[0]["lock"], "L")
        self.assertEqual(w.edges[0]["last_effective_seq"], 2)

        for seq in (0, 1, 2):
            snapshot = ref.snapshot(seq)
            for target in self.DOC["targets"]:
                self.assertEqual(
                    _witness_fields(aud.query(seq, target)),
                    ref.answer_in_snapshot(snapshot, target),
                )


class TieBreakAndSwitchTest(unittest.TestCase):
    DOC = {
        "base": {"P": 7, "Q": 7, "A": 1},
        "owners": {"L1": "A"},
        "waits": {"P": "L1", "Q": "L1"},
        "targets": ["A"],
        "events": [
            {"seq": 1, "op": "base", "thread": "P", "priority": 3},
            {"seq": 2, "op": "cancel", "thread": "Q"},
        ],
    }

    def test_lex_order_and_witness_switch(self):
        aud = Auditor.from_dict(self.DOC)
        ref = ReferenceAuditor(self.DOC)

        w0 = aud.query(0, "A")
        self.assertEqual(w0.effective_priority, 7)
        self.assertEqual(w0.source, "P")  # 同优先级、同边数，字典序取 P
        # P 降级后来源必须切换到 Q，见证不能继续挂在 P 上。
        w1 = aud.query(1, "A")
        self.assertEqual(w1.effective_priority, 7)
        self.assertEqual(w1.source, "Q")
        self.assertEqual(w1.chain, ["Q", "A"])
        # Q 撤下后：P 已降为 3，A 自身为 1，因此有效优先级为 3。
        w2 = aud.query(2, "A")
        self.assertEqual(w2.effective_priority, 3)
        self.assertEqual(w2.source, "P")
        self.assertEqual(w2.chain, ["P", "A"])

        for seq in (0, 1, 2):
            self.assertEqual(
                _witness_fields(aud.query(seq, "A")), ref.answer(seq, "A")
            )

    def test_fewer_edges_wins_over_lex(self):
        # 同为 7：来源 Z 距目标 1 条边，P 距目标 2 条边，边数优先于字典序。
        doc = {
            "base": {"P": 7, "Z": 7, "M": 2, "T": 1},
            "owners": {"La": "T", "Lb": "M"},
            "waits": {"Z": "La", "M": "La", "P": "Lb"},
            "targets": ["T"],
            "events": [],
        }
        w = Auditor.from_dict(doc).query(0, "T")
        self.assertEqual(w.effective_priority, 7)
        self.assertEqual(w.source, "Z")
        self.assertEqual(w.chain, ["Z", "T"])
        self.assertEqual(
            _witness_fields(w), ReferenceAuditor(doc).answer(0, "T")
        )


class HandoffNoMixTest(unittest.TestCase):
    DOC = {
        "base": {"P": 8, "Q": 4, "A": 2, "B": 1},
        "owners": {"L1": "A", "L2": "B"},
        # P、Q 排队等 L1（持有者 A）；A 等 L2（持有者 B）。
        "waits": {"P": "L1", "Q": "L1", "A": "L2"},
        "targets": ["A", "B", "Q"],
        "events": [
            {"seq": 1, "op": "handoff", "lock": "L1", "to": "Q"},
        ],
    }

    def test_old_and_new_witness_do_not_mix(self):
        aud = Auditor.from_dict(self.DOC)
        ref = ReferenceAuditor(self.DOC)

        before = aud.query(0, "A")
        self.assertEqual(before.effective_priority, 8)
        self.assertEqual(before.chain, ["P", "A"])
        self.assertEqual(before.edges[0]["last_effective_seq"], 0)

        # 交接：Q 成为 L1 持有者并退出等待；P 的边重定向到 Q，戳记为 1。
        after_q = aud.query(1, "Q")
        self.assertEqual(after_q.effective_priority, 8)
        self.assertEqual(after_q.chain, ["P", "Q"])
        self.assertEqual(after_q.edges[0]["lock"], "L1")
        self.assertEqual(after_q.edges[0]["last_effective_seq"], 1)
        self.assertNotIn("Q", aud.wait_of)
        # A 不再从 L1 收到任何东西，只剩经 L2 的环内/自身值。
        after_a = aud.query(1, "A")
        self.assertEqual(after_a.effective_priority, 2)
        self.assertEqual(after_a.chain, ["A"])
        # B 仍可经 A 收到值，但绝不能再收到旧见证里 P 的 8。
        after_b = aud.query(1, "B")
        self.assertEqual(after_b.effective_priority, 2)
        self.assertEqual(after_b.chain, ["A", "B"])

        snapshot = ref.snapshot(1)
        for target in self.DOC["targets"]:
            self.assertEqual(
                _witness_fields(aud.query(1, target)),
                ref.answer_in_snapshot(snapshot, target),
            )


class OutOfOrderReplayTest(unittest.TestCase):
    def test_shuffled_and_repeated_queries(self):
        doc, _meta = generate_dataset(3000, n_components=6, seed=7)
        aud = Auditor.from_dict(doc)
        ref = ReferenceAuditor(doc)
        rng = random.Random(13)
        targets = doc["targets"]
        jobs = [(rng.randrange(0, 3001), rng.choice(targets)) for _ in range(80)]
        snapshots: dict[int, dict] = {}
        for seq, target in jobs:
            if seq not in snapshots:
                snapshots[seq] = ref.snapshot(seq)
            got = _witness_fields(aud.query(seq, target))
            want = ref.answer_in_snapshot(snapshots[seq], target)
            self.assertEqual(got, want, (seq, target))

        # 精确重复：命中缓存，且内容与首次完全一致。
        seq, target = jobs[0]
        first = _witness_fields(aud.query(seq, target))
        again = aud.query(seq, target)
        self.assertTrue(aud.last_query_cached)
        self.assertEqual(_witness_fields(again), first)

        # 回退到水位 0 再前进，旧缓存依旧可复读。
        aud.advance_to(0)
        aud.advance_to(3000)
        for seq, target in jobs[:10]:
            self.assertTrue(aud.query(seq, target) is not None)
            self.assertTrue(aud.last_query_cached)


class SyntheticLocalizationTest(unittest.TestCase):
    def test_one_component_change_others_replayable(self):
        doc, meta = generate_dataset(4000, n_components=8, seed=23)
        modified, cid, changed = make_local_modification(doc, meta)
        self.assertTrue(changed)  # 选择器应找到能改变见证的分量

        final_seq = doc["events"][-1]["seq"]
        base_aud = Auditor.from_dict(doc)
        mod_aud = Auditor.from_dict(modified)
        baseline = {
            t: _witness_content(base_aud.query(final_seq, t)) for t in doc["targets"]
        }
        for target in doc["targets"]:
            got = _witness_content(mod_aud.query(final_seq + 1, target))
            if target.startswith(f"T{cid:02d}_"):
                continue  # 受影响分量允许改变
            self.assertEqual(got, baseline[target], target)
            # 访问量被限制在单个分量规模内。
            w = mod_aud.query(final_seq + 1, target)
            self.assertLessEqual(w.visited_threads, 10)
            self.assertLessEqual(w.visited_edges, 10)

        ref = ReferenceAuditor(modified)
        for seq in (0, final_seq, final_seq + 1):
            snapshot = ref.snapshot(seq)
            for target in doc["targets"]:
                self.assertEqual(
                    _witness_fields(mod_aud.query(seq, target)),
                    ref.answer_in_snapshot(snapshot, target),
                )


class ValidationTest(unittest.TestCase):
    def test_rejects_illegal_inputs(self):
        good = {
            "base": {"A": 1, "B": 2},
            "owners": {"L": "A"},
            "waits": {"B": "L"},
            "events": [],
        }
        with self.assertRaises(AuditError):
            Auditor.from_dict({**good, "base": {"A": 1.5}})
        with self.assertRaises(AuditError):
            Auditor.from_dict({**good, "events": [{"seq": 0, "op": "base"}]})

        dup_wait = {**good, "events": [
            {"seq": 1, "op": "wait", "thread": "B", "lock": "L"},
        ]}
        with self.assertRaises(AuditError):
            Auditor.from_dict(dup_wait).replay_all()

        bad_release = {**good, "events": [
            {"seq": 1, "op": "release", "thread": "B", "lock": "L"},
        ]}
        with self.assertRaises(AuditError):
            Auditor.from_dict(bad_release).replay_all()

        bad_handoff = {**good, "events": [
            {"seq": 1, "op": "handoff", "lock": "L", "to": "A"},
        ]}
        with self.assertRaises(AuditError):
            Auditor.from_dict(bad_handoff).replay_all()

        non_increasing = {**good, "events": [
            {"seq": 2, "op": "base", "thread": "A", "priority": 3},
            {"seq": 2, "op": "base", "thread": "A", "priority": 4},
        ]}
        with self.assertRaises(AuditError):
            Auditor.from_dict(non_increasing)


class CliTest(unittest.TestCase):
    def test_check_and_audit_subcommands(self):
        proc = subprocess.run(
            [sys.executable, "-m", "priaudit", "check", str(SMOKE)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('"status": "OK"', proc.stdout)

        out = ROOT / "fixtures" / "_cli_tmp.json"
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "priaudit", "audit", str(SMOKE),
                 "--seq", "0", "--target", "A", "--out", str(out)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["queries"][0]["effective_priority"], 9)
            self.assertEqual(payload["queries"][0]["edges"][0]["lock"], "L1")
        finally:
            if out.exists():
                out.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
