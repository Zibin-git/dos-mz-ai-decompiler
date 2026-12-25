#!/usr/bin/env python3
"""P14 T5: 假设—提问—剪枝对话引擎最小版.

从案例 JSON 的候选成因与问题模板出发:
- 每轮只问一个判别力最高的问题(按假设先验分布的期望熵降排序), 并附"怎么查",
  面向普通用户, 不要求安装逆向工具;
- 用户回答直接回写事实库并剪枝假设集合;
- 任一输出结论都经 diagnosis_report.build_report 的 citation-check, 校验不过不展示.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from diagnosis_report import build_report, render_markdown


def _entropy(ids: list[str], scores: dict[str, float]) -> float:
    if not ids:
        return 0.0
    total = sum(max(1e-9, scores.get(i, 1.0)) for i in ids)
    return -sum((max(1e-9, scores.get(i, 1.0)) / total)
                * math.log2(max(1e-9, scores.get(i, 1.0)) / total) for i in ids)


def _scores(case: dict) -> dict[str, float]:
    return {c["id"]: float(c.get("score", 1)) for c in case.get("causes") or []}


def active_causes(case: dict, active_ids: list[str] | set[str]) -> list[dict]:
    keep = set(active_ids)
    return [c for c in case.get("causes") or [] if c.get("id") in keep]


def choose_question(case: dict, active_ids: list[str],
                    asked_ids: set[str] | None = None) -> dict | None:
    """选期望熵降最大的未问问题; 并列时按可判别假设数、题目 id 稳定排序."""
    asked = asked_ids or set()
    active = set(active_ids)
    if len(active) <= 1:
        return None                       # 已收敛, 无需再问
    sc = _scores(case)
    h0 = _entropy(list(active), sc)
    best = None
    for q in case.get("questions") or []:
        if q.get("id") in asked:
            continue
        disc = q.get("discriminates") or {}
        branches = {a: sorted(active & set(ids)) for a, ids in disc.items()
                    if a != "unknown"}
        if not branches or any(not v for v in branches.values()):
            continue                      # 必须对每个非 unknown 回答都有非空结果
        covered = set().union(*branches.values())
        if not covered.issubset(active):
            continue
        total = sum(max(1e-9, sc.get(i, 1.0)) for i in active)
        gain = h0
        for a, ids in branches.items():
            p = sum(max(1e-9, sc.get(i, 1.0)) for i in ids) / total
            gain -= p * _entropy(ids, sc)
        key = (round(gain, 9), len(covered), -len(q["id"]), q["id"])
        if best is None or key > best[0]:
            best = (key, {**q, "gain": round(gain, 4), "why":
                          f"可把 {len(covered)} 条候选成因按回答分为 "
                          f"{len(branches)} 支，期望熵降 {gain:.2f} bit"})
    return best[1] if best else None


def new_state(case: dict) -> dict:
    return {"active": [c["id"] for c in case.get("causes") or []],
            "asked": [], "transcript": []}


def apply_answer(case: dict, state: dict, qid: str, answer: str) -> dict:
    """应用回答, 回写事实并剪枝假设集合; unknown 不剪枝."""
    q = next((x for x in case.get("questions") or [] if x.get("id") == qid), None)
    if q is None:
        raise ValueError(f"unknown question: {qid}")
    disc = q.get("discriminates") or {}
    if answer not in disc:
        raise ValueError(f"unknown answer {answer!r} for {qid}; valid: {sorted(disc)}")
    before = list(state["active"])
    after = before if answer == "unknown" else sorted(set(before) & set(disc[answer]))
    state["active"] = after
    if qid not in state["asked"]:
        state["asked"].append(qid)
    state["transcript"].append({
        "round": len(state["transcript"]) + 1,
        "question_id": qid,
        "question": q["text"],
        "how_to_check": q.get("how_to_check", ""),
        "answer": answer,
        "active_before": before,
        "active_after": after,
        "eliminated": sorted(set(before) - set(after)),
    })
    return state


def report_for_state(case: dict, state: dict, index, top_n: int = 3) -> dict:
    """仅对存活假设生成报告; 每条引用仍必须由 EvidenceIndex.verify 校验."""
    sub = dict(case)
    sub["causes"] = active_causes(case, state["active"])
    sub["questions"] = []
    rep = build_report(sub, index, top_n)
    rep["dialogue"] = {
        "active_hypotheses": list(state["active"]),
        "asked_questions": list(state["asked"]),
        "turns": len(state["transcript"]),
        "transcript": state["transcript"],
        "converged": (len(rep["causes"]) == 1 and rep["metrics"]["citation_pass_rate"] == 1.0),
        "unresolved_note": ("当前假设已收敛到 1 条且引用全通过；行为类结论仍需原版受控实验确认"
                            if len(rep["causes"]) == 1 else
                            "假设尚未收敛，请继续回答 next_question 或补充实际信息"),
    }
    return rep


def run_dialogue(case: dict, index, answers: dict[str, str],
                 max_turns: int = 6, top_n: int = 3) -> dict:
    """按 answers={qid: answer} 顺序自动推进(用于验收/回放); 未答问题成为 next_question."""
    state = new_state(case)
    asked_order = []
    for _ in range(max_turns):
        q = choose_question(case, state["active"], set(state["asked"]))
        if q is None:
            break
        if q["id"] not in answers:
            break
        apply_answer(case, state, q["id"], answers[q["id"]])
        asked_order.append(q["id"])
    rep = report_for_state(case, state, index, top_n)
    rep["dialogue"]["next_question"] = choose_question(case, state["active"],
                                                       set(state["asked"]))
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 对话引擎最小版")
    ap.add_argument("--case", required=True)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--answer", action="append", default=[],
                    help="qid=answer, 可多次")
    ap.add_argument("--out", help="JSON 报告路径")
    ap.add_argument("--md", help="Markdown 报告路径")
    a = ap.parse_args(argv)
    from evidence_index import EvidenceIndex
    case = json.loads(Path(a.case).read_text(encoding="utf-8"))
    answers = dict(s.split("=", 1) for s in a.answer)
    rep = run_dialogue(case, EvidenceIndex(a.exe, a.ghidra), answers)
    text = json.dumps(rep, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(render_markdown(rep), encoding="utf-8")
    if not a.out and not a.md:
        print(text)
    else:
        print(f"active={rep['dialogue']['active_hypotheses']} "
              f"turns={rep['dialogue']['turns']} "
              f"citations={rep['metrics']['citation_passed']}/{rep['metrics']['citation_total']} "
              f"-> {a.out or a.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
