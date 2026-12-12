"""P3 技能槽: 佐证推理 (DESIGN.md §5.2).

输入交叉验证的结构化结论（探针命中/语义桥/行为链），LLM 生成综合分析
结论；不可用时降级为规则版结论. 试验版强制:
- confidence ≤ trial_max_confidence (0.6), 且只允许「降低/标注」置信度,
  不允许上调确定性证据 (LLM 无权覆盖探针/语义桥的硬结论).
- 推测性结论强制加「推测_」前缀.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_adapter import LLMAdapter, LLMUnavailable  # noqa: E402


def rule_conclusion(report: dict) -> dict:
    """规则版综合结论 (确定性, 不依赖 LLM)."""
    s = report.get("summary", {})
    fns = report.get("functions", [])
    bits = []
    if s.get("confirmed"):
        bits.append(f"{s['confirmed']} 个函数经地址级探针确认真实执行")
    if s.get("behavior_confirmed"):
        bits.append(f"{s['behavior_confirmed']} 个函数经行为证据链确认 (无地址级覆盖)")
    for b in s.get("semantic_bridges") or []:
        bits.append(f"语义桥[{b['type']}]: {b['detail']}")
    for f in fns:
        for a in f.get("annotations", []):
            if a.get("source") == "probe":
                bits.append(f"地址级证据: {a['value']}")
    if s.get("program_load_evidence") is False:
        bits.append("⚠ 未发现被测程序执行证据, 动态结果不可归因")
    conclusion = "; ".join(bits) if bits else "证据不足, 无法给出确认结论。"
    return {
        "conclusion": conclusion,
        "confidence": 0.95 if s.get("probe_hits_total") else (
            0.9 if s.get("semantic_bridges") else 0.7),
        "mode": "rule",
    }


def reason(report: dict, adapter: LLMAdapter | None = None) -> dict:
    s = report.get("summary", {})
    rule = rule_conclusion(report)

    adapter = adapter or LLMAdapter("p3_evidence_reasoning")
    if not adapter.configured:
        return {**rule, "meta": {"reason": "LLM 槽未配置, 降级规则版"}}

    facts = {
        "function_status": [{"name": f["name"], "status": f["status"],
                             "hit_source": f["hit_source"]}
                            for f in report.get("functions", [])],
        "semantic_bridges": s.get("semantic_bridges"),
        "probe_evidence": s.get("probe_evidence"),
        "program_int21_ahs": s.get("program_int21_ahs"),
        "static_int21_ahs": s.get("static_int21_ahs"),
        "output_bytes_windows": s.get("program_output_bytes_windows"),
        "load_segment_hint": s.get("runtime_load_segment_hint"),
    }
    prompt = (
        "你是 DOS 逆向分析交叉验证裁决者。以下是静态×动态交叉验证的结构化事实"
        "（探针命中=地址级硬证据；语义桥=确定性匹配）。请生成综合结论，规则：\n"
        "1) 硬证据（探针/语义桥）只能复述不能改判；\n"
        "2) 只允许对证据未覆盖的部分给出推测，且必须以"
        f"「{adapter.speculative_prefix}」前缀标注；\n"
        "3) 最后单列一行 '置信依据: <列出支撑结论的证据类型>'；\n"
        "4) ≤8 句中文。\n\n事实 JSON:\n" + json.dumps(facts, ensure_ascii=False, indent=1)
    )
    try:
        out = adapter.chat([{"role": "user", "content": prompt}])
        return {
            "conclusion": out["content"].strip(),
            "confidence": rule["confidence"],   # 综合置信取规则版 (LLM 只叙述不升权)
            "rule_fallback": rule["conclusion"],
            "mode": "llm",
            "meta": {k: out[k] for k in ("provider", "model", "latency_ms", "usage")},
        }
    except LLMUnavailable as e:
        return {**rule, "meta": {"reason": str(e)}}
