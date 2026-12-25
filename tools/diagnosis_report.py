#!/usr/bin/env python3
"""P14 T3: 诊断报告 schema、成因排序与引用校验渲染.

输入案例 JSON (症状 + 发出点 + 候选成因 + 证据引用 + 未决项), 用统一证据索引
对每条引用做 citation-check: 校验不过的成因直接剔除, 绝不展示未验证结论.
输出 JSON 报告与 Markdown 诊断书.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from evidence_index import EvidenceIndex

VALID_TAGS = {"静态可判", "需实验", "需用户给信息"}


def build_report(case: dict, index: EvidenceIndex, top_n: int = 3) -> dict:
    causes = []
    rejected = []
    total_cites = 0
    ok_cites = 0
    for c in case.get("causes") or []:
        tag = c.get("tag")
        if tag not in VALID_TAGS:
            rejected.append({"cause": c.get("id"), "reason": "invalid_tag", "tag": tag})
            continue
        checked = []
        bad = False
        for ev in c.get("evidence") or []:
            total_cites += 1
            res = index.verify(ev)
            if res["ok"]:
                ok_cites += 1
                checked.append({**ev, "verified": True})
            else:
                bad = True
                rejected.append({"cause": c.get("id"), "reason": res["reason"],
                                 "evidence": ev})
        if bad:
            continue
        causes.append({
            "id": c.get("id"), "title": c.get("title"), "tag": tag,
            "score": int(c.get("score", 0)),
            "conditions": c.get("conditions") or [],
            "evidence": checked,
            "verify_steps": c.get("verify_steps") or [],
            "real_world_reason": c.get("real_world_reason") or "",
        })
    causes.sort(key=lambda x: -x["score"])
    top = causes[:top_n]
    return {
        "schema": "p14.diagnosis_report/v1",
        "symptom": case.get("symptom"),
        "exe": case.get("exe"),
        "sha256": index.lay["sha256"],
        "emission_point": case.get("emission_point"),
        "causes": top,
        "rejected_citations": rejected,
        "unresolved": case.get("unresolved") or [],
        "experiment": case.get("experiment"),
        "metrics": {
            "citation_total": total_cites,
            "citation_passed": ok_cites,
            "citation_pass_rate": (ok_cites / total_cites) if total_cites else 1.0,
            "unverified_shown": 0,
        },
    }


def _one_line(s) -> str:
    return str(s or "").replace("\r", "\\r").replace("\n", "\\n")


def render_markdown(rep: dict) -> str:
    lines = ["# 症状诊断报告", "",
             f"- **现象**：{_one_line(rep['symptom'])}",
             f"- **样本**：`{rep['exe']}`（SHA-256 `{rep['sha256']}`）", ""]
    ep = rep.get("emission_point") or {}
    if ep:
        lines += ["## 发出点", "",
                  f"- 字符串：`{_one_line(ep.get('value'))}`（地址 `{ep.get('addr')}`，文件偏移 `{ep.get('file_off')}`，字节 `{ep.get('bytes')}`）",
                  f"- 引用：`{ep.get('function')} @ {ep.get('site')}`（`{ep.get('insn')}`，字节 `{ep.get('insn_bytes')}`）", ""]
    lines += ["## 成因排序（Top-N）", ""]
    for i, c in enumerate(rep["causes"], 1):
        lines += [f"### {i}. {c['title']}  `{c['tag']}`", "",
                  f"- 现实原因：{c['real_world_reason']}",
                  f"- 对应条件：{', '.join(c['conditions']) or '—'}",
                  "- 证据（已校验）："]
        for ev in c["evidence"]:
            lines.append(f"  - `{ev.get('kind')}` @ `{ev.get('addr')}` → `{_one_line(ev.get('bytes') or ev.get('value') or '')}`")
        if c["verify_steps"]:
            lines.append("- 怎么确认 / 复现：")
            for s in c["verify_steps"]:
                lines.append(f"  1. {s}" if s == c["verify_steps"][0] else f"  2. {s}")
        lines.append("")
    dlg = rep.get("dialogue")
    if dlg:
        lines += ["## 追问记录（假设—提问—剪枝）", "",
                  f"- 当前存活假设：{', '.join(dlg.get('active_hypotheses') or []) or '无'}",
                  f"- 已问轮数：{dlg.get('turns', 0)}", ""]
        for t in dlg.get("transcript") or []:
            lines += [f"### 第 {t['round']} 轮 · `{t['question_id']}`", "",
                      f"- 问：{_one_line(t['question'])}",
                      f"- 怎么查：{_one_line(t['how_to_check'])}",
                      f"- 回答：`{t['answer']}`",
                      f"- 假设变化：{', '.join(t['active_before']) or '无'} → "
                      f"{', '.join(t['active_after']) or '无'}"
                      + (f"（排除 {', '.join(t['eliminated'])}）" if t["eliminated"] else ""), ""]
        nq = dlg.get("next_question")
        if nq:
            lines += ["### 下一问", "",
                      f"- 问：{_one_line(nq['text'])}",
                      f"- 怎么查：{_one_line(nq.get('how_to_check', ''))}",
                      f"- 理由：{_one_line(nq.get('why', ''))}", ""]
        lines.append(f"- 收敛说明：{_one_line(dlg.get('unresolved_note'))}")
        lines.append("")
    exp = rep.get("experiment")
    if exp:
        lines += ["## 受控实验验证（A 锁）", "",
                  f"- 实验报告：`{exp.get('report')}`",
                  f"- 结论：{_one_line(exp.get('summary'))}"]
        for s in exp.get("scenarios") or []:
            lines.append(f"- `{s.get('id')}` `{s.get('cmdline')}` → `{s.get('verdict')}`："
                         f"原版 `{_one_line(s.get('orig_out'))}` / 影子 `{_one_line(s.get('shadow_out'))}`")
        lines.append("")
    if rep["unresolved"]:
        lines += ["## 未决项 / 还需什么信息", ""]
        for u in rep["unresolved"]:
            lines.append(f"- {u}")
        lines.append("")
    m = rep["metrics"]
    lines += ["## 校验统计", "",
              f"- 引用校验：{m['citation_passed']}/{m['citation_total']}（{m['citation_pass_rate']:.0%}）",
              f"- 未校验即展示：{m['unverified_shown']}", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 诊断报告生成器")
    ap.add_argument("--case", required=True, help="案例 JSON")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--out", help="JSON 报告路径")
    ap.add_argument("--md", help="Markdown 报告路径")
    ap.add_argument("--top", type=int, default=3)
    a = ap.parse_args(argv)
    case = json.loads(Path(a.case).read_text(encoding="utf-8"))
    rep = build_report(case, EvidenceIndex(a.exe, a.ghidra), a.top)
    text = json.dumps(rep, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(render_markdown(rep), encoding="utf-8")
    if not a.out and not a.md:
        print(text)
    else:
        print(f"causes={len(rep['causes'])} citations={rep['metrics']['citation_passed']}"
              f"/{rep['metrics']['citation_total']} -> {a.out or a.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
