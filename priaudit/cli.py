# -*- coding: utf-8 -*-
"""离线命令行入口：python -m priaudit <subcommand>。

子命令
======
audit   按水位查询保护线程的有效优先级与完整见证（支持乱序、重复查询）。
check   用独立全图参考实现逐水位差分复核，并校验 fixture 内嵌 expected。
bench   生成十万级合成事件，修改一个独立等待分量，统计实际访问量并核对
        其余分量的优先级与见证可复读。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

from .engine import AuditError, Auditor
from .reference import ReferenceAuditor
from .synth import generate_dataset, make_local_modification


def _load(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _watermarks(doc: dict[str, Any]) -> list[int]:
    return [0] + [int(ev["seq"]) for ev in doc.get("events", [])]


# --------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------- #
def cmd_audit(args: argparse.Namespace) -> int:
    doc = _load(args.file)
    auditor = Auditor.from_dict(doc)
    targets = args.target or list(doc.get("targets", []))
    if not targets:
        raise AuditError("未指定 --target，且 fixture 没有 targets")
    seqs = args.seq if args.seq else _watermarks(doc)

    jobs = [(s, t) for s in seqs for t in targets]
    if args.shuffle:
        random.Random(args.seed).shuffle(jobs)
    if args.repeat:
        jobs = jobs + list(reversed(jobs))  # 重复一轮，顺序也打乱

    results = []
    for seq, target in jobs:
        w = auditor.query(seq, target)
        results.append(w.to_dict())

    payload = {"file": str(args.file), "queries": results}
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"已写入 {args.out}（{len(results)} 条查询）")
    else:
        print(text)
    return 0


# --------------------------------------------------------------------- #
# check
# --------------------------------------------------------------------- #
def cmd_check(args: argparse.Namespace) -> int:
    doc = _load(args.file)
    auditor = Auditor.from_dict(doc)
    ref = ReferenceAuditor(doc)
    targets = list(doc.get("targets", []))
    if args.all_threads:
        targets = list(doc["base"].keys())
    if not targets:
        raise AuditError("没有可复核的目标线程")

    watermarks = _watermarks(doc)
    if args.max_watermarks and len(watermarks) > args.max_watermarks:
        rng = random.Random(7)
        watermarks = sorted(rng.sample(watermarks, args.max_watermarks))
        if 0 not in watermarks:
            watermarks = [0] + watermarks

    mismatches: list[str] = []
    checked = 0
    for seq in watermarks:
        snapshot = ref.snapshot(seq)
        for target in targets:
            got = auditor.query(seq, target).to_dict(include_visits=False)
            want = ref.answer_in_snapshot(snapshot, target)
            checked += 1
            for key in ("effective_priority", "source", "source_base", "chain", "edges"):
                if got[key] != want[key]:
                    mismatches.append(
                        f"seq={seq} target={target!r} 字段 {key}: "
                        f"引擎={got[key]!r} 参考={want[key]!r}"
                    )

    # fixture 内嵌 expected（[优先级, 链] 紧凑形状，如 smoke.json）
    expected_checked = 0
    for row in doc.get("expected", []):
        seq = int(row["seq"])
        for target in targets:
            if target not in row:
                continue
            compact = [
                auditor.query(seq, target).effective_priority,
                auditor.query(seq, target).chain,
            ]
            expected_checked += 1
            if compact != row[target]:
                mismatches.append(
                    f"expected 不一致 seq={seq} target={target!r}: "
                    f"{compact} != {row[target]}"
                )

    report = {
        "file": str(args.file),
        "watermarks": len(watermarks),
        "targets": len(targets),
        "queries_checked": checked,
        "expected_checked": expected_checked,
        "mismatches": mismatches,
        "status": "OK" if not mismatches else "FAIL",
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not mismatches else 1


# --------------------------------------------------------------------- #
# bench
# --------------------------------------------------------------------- #
def _witness_signature(w: dict[str, Any]) -> str:
    """对见证内容做稳定哈希，用于可复读比对。"""
    blob = json.dumps(
        {
            k: w[k]
            for k in (
                "effective_priority",
                "source",
                "source_base",
                "chain",
                "edges",
            )
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def cmd_bench(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    doc, meta = generate_dataset(args.events, n_components=args.components)
    t_gen = time.perf_counter() - t0

    final_seq = doc["events"][-1]["seq"]
    targets = doc["targets"]
    comp_size = max(len(m["threads"]) for m in meta)

    # 1) 基线：同一实例先在末水位逐分量查询（填充缓存），再穿插回退
    #    历史查询，最后倒序复读末水位——复读必须全部命中缓存。
    auditor = Auditor.from_dict(doc)
    baseline: dict[str, dict[str, Any]] = {}
    for target in targets:
        baseline[target] = auditor.query(final_seq, target).to_dict()
    t_base = time.perf_counter() - t0

    # 触发一次跨检查点的回退再前进，证明乱序历史查询后缓存仍然有效。
    auditor.query(0, targets[0])
    auditor.advance_to(final_seq)
    repeat_old = []
    for target in reversed(targets):
        w = auditor.query(final_seq, target)
        repeat_old.append(
            {
                "target": target,
                "cache_hit": auditor.last_query_cached,
                "same_as_baseline": _witness_signature(w.to_dict())
                == _witness_signature(baseline[target]),
            }
        )

    # 2) 修改一个独立等待分量（优先选能改变其保护线程见证的交接）。
    modified_doc, cid, witness_changed = make_local_modification(doc, meta)
    extra_event = modified_doc["events"][-1]
    modified_auditor = Auditor.from_dict(modified_doc)
    modified_auditor.advance_to(final_seq + 1)
    fresh_new = []
    affected_target = meta[cid]["threads"][0]
    for target in targets:
        w = modified_auditor.query(final_seq + 1, target).to_dict()
        fresh_new.append(
            {
                "target": target,
                "signature": _witness_signature(w),
                "baseline_signature": _witness_signature(baseline[target]),
                "unchanged": _witness_signature(w)
                == _witness_signature(baseline[target]),
                "visited_threads": w["visited_threads"],
                "visited_edges": w["visited_edges"],
                "in_modified_component": target.startswith(f"T{cid:02d}_"),
            }
        )

    affected = next(r for r in fresh_new if r["in_modified_component"])
    unaffected = [r for r in fresh_new if not r["in_modified_component"]]
    locality_ok = all(
        r["visited_threads"] <= comp_size and r["visited_edges"] <= comp_size
        for r in fresh_new
    )

    # 3) 独立参考实现抽样差分（每个水位只全量重放一次）。
    ref = ReferenceAuditor(modified_doc)
    sample_seqs = sorted({0, final_seq, final_seq + 1})
    middle = sorted(
        random.Random(11).sample(range(1, final_seq), min(args.ref_samples - 2, final_seq - 1))
    )
    sample_seqs = sorted(set(sample_seqs + middle))[: args.ref_samples + 1]
    ref_mismatches: list[str] = []
    ref_checks = 0
    for seq in sample_seqs:
        snapshot = ref.snapshot(seq)
        for target in targets:
            got = modified_auditor.query(seq, target).to_dict(include_visits=False)
            want = ref.answer_in_snapshot(snapshot, target)
            ref_checks += 1
            for key in ("effective_priority", "source", "source_base", "chain", "edges"):
                if got[key] != want[key]:
                    ref_mismatches.append(f"seq={seq} target={target!r} {key} 不一致")

    report = {
        "events": args.events,
        "components": args.components,
        "threads": len(doc["base"]),
        "max_component_size": comp_size,
        "generation_seconds": round(t_gen, 3),
        "baseline_query_seconds": round(t_base, 3),
        "total_seconds": round(time.perf_counter() - t0, 3),
        "modification": {
            "component": cid,
            "event": extra_event,
            "affected_target": affected_target,
            "affected_witness_changed": witness_changed,
        },
        "cache_repeats_after_rollback": {
            "queries": len(repeat_old),
            "all_cache_hits": all(r["cache_hit"] for r in repeat_old),
            "all_replay_equal": all(r["same_as_baseline"] for r in repeat_old),
        },
        "new_watermark_queries": {
            "affected_component": affected,
            "unaffected_components": {
                "count": len(unaffected),
                "all_witnesses_unchanged": all(r["unchanged"] for r in unaffected),
                "max_visited_threads": max(r["visited_threads"] for r in unaffected),
                "max_visited_edges": max(r["visited_edges"] for r in unaffected),
            },
            "locality_within_component_bounds": locality_ok,
        },
        "reference_crosscheck": {
            "sampled_watermarks": sample_seqs,
            "queries": ref_checks,
            "mismatches": ref_mismatches,
            "status": "OK" if not ref_mismatches else "FAIL",
        },
        "status": "OK"
        if (
            all(r["cache_hit"] and r["same_as_baseline"] for r in repeat_old)
            and all(r["unchanged"] for r in unaffected)
            and locality_ok
            and not ref_mismatches
        )
        else "FAIL",
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"已写入 {args.out}")
    print(text)
    if args.save_fixture:
        Path(args.save_fixture).write_text(
            json.dumps(modified_doc, ensure_ascii=False), encoding="utf-8"
        )
        print(f"合成 fixture 已写入 {args.save_fixture}")
    return 0 if report["status"] == "OK" else 1


# --------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m priaudit",
        description="离线优先级继承审计器（Python 3.12 标准库）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="按水位查询有效优先级与见证")
    p_audit.add_argument("file")
    p_audit.add_argument("--seq", type=int, action="append", help="水位，可重复")
    p_audit.add_argument("--target", action="append", help="保护线程，可重复")
    p_audit.add_argument("--out", help="输出 JSON 文件，缺省打印到标准输出")
    p_audit.add_argument("--shuffle", action="store_true", help="乱序发起查询")
    p_audit.add_argument("--repeat", action="store_true", help="重复查询一轮")
    p_audit.add_argument("--seed", type=int, default=20261206)
    p_audit.set_defaults(func=cmd_audit)

    p_check = sub.add_parser("check", help="独立全图参考逐水位差分复核")
    p_check.add_argument("file")
    p_check.add_argument("--all-threads", action="store_true", help="复核全部线程而不仅是 targets")
    p_check.add_argument("--max-watermarks", type=int, default=0, help="大文件抽样水位上限")
    p_check.set_defaults(func=cmd_check)

    p_bench = sub.add_parser("bench", help="十万合成事件局部化基准")
    p_bench.add_argument("--events", type=int, default=100_000)
    p_bench.add_argument("--components", type=int, default=24)
    p_bench.add_argument("--ref-samples", type=int, default=8, help="参考实现抽样水位数")
    p_bench.add_argument("--out", help="报告 JSON 输出路径")
    p_bench.add_argument("--save-fixture", help="把合成 fixture 保存到该路径")
    p_bench.set_defaults(func=cmd_bench)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AuditError as exc:
        print(f"审计失败: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
