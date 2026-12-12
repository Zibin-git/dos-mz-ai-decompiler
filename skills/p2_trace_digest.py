"""P2 技能槽: trace 摘要 (DESIGN.md §5.2).

LLM 把程序窗口事件流压缩为人类可读叙述; 不可用时降级为规则版摘要.
输出一律附带证据定位 (窗口/事件计数), 不给无出处的结论.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_adapter import LLMAdapter, LLMUnavailable  # noqa: E402


def rule_digest(summary: dict, windows: list[dict]) -> str:
    """规则版摘要 (LLM 不可用时的降级, 也是 LLM 输出的结构化底稿)."""
    if not windows:
        return "未发现被测程序执行窗口 —— 动态结果不可归因, 无法摘要。"
    w = windows[0]
    bits = [f"程序 '{w.get('exec_program')}' 被 EXEC 加载执行"
            f"（窗口归因: {w.get('attribution')}）。"]
    ahs = w.get("int21_ahs") or []
    if ahs:
        bits.append("程序级 int 21h 调用: " +
                    ", ".join(f"AH={a:02X}h" for a in sorted(set(ahs))) + "。")
    if w.get("con_write_bytes"):
        bits.append(f"控制台输出 {w['con_write_bytes']} 字节 / {w['con_write_count']} 次。")
    if w.get("child_psp_segment"):
        bits.append(f"子进程 PSP 段 0x{w['child_psp_segment']:x}（装载模块 = PSP+0x10）。")
    return "".join(bits)


def summarize(trace: dict, report_summary: dict, adapter: LLMAdapter | None = None) -> dict:
    """返回 {"summary": 叙述文本, "mode": "llm"|"rule", "meta": {...}}."""
    try:
        import trace_normalizer as tn
    except ImportError:
        import os
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                        "..", "emulator"))
        import trace_normalizer as tn  # type: ignore

    windows = tn.attribute_program_window(trace, exec_name=report_summary.get("exec_program"))
    base = rule_digest(report_summary, windows)

    adapter = adapter or LLMAdapter("p2_trace_digest")
    if not adapter.configured:
        return {"summary": base, "mode": "rule",
                "meta": {"reason": "LLM 槽未配置 (无 API key), 降级规则版"}}

    # 窗口证据摘要 (紧凑, 供 LLM 叙述)
    ev = []
    for i, w in enumerate(windows[:3]):
        ev.append({
            "window": i + 1,
            "program": w.get("exec_program"),
            "int21_ahs": w.get("int21_ahs"),
            "con_write_bytes": w.get("con_write_bytes"),
            "con_write_count": w.get("con_write_count"),
            "child_psp_segment": hex(w["child_psp_segment"]) if w.get("child_psp_segment") else None,
            "probe_markers_al": (w.get("probe_markers") or [])[:16],
        })
    prompt = (
        "你是 DOS 逆向分析助手。以下是一个 16 位 MZ 程序在 DOSBox-X 克隆环境中的"
        "执行窗口证据（已按程序名归因，剔除模拟器噪声）。请用中文写一段 ≤6 句的"
        "执行行为摘要，要求：1) 每个论断后括号标注证据字段名；2) 不确定处加"
        f"「{adapter.speculative_prefix}」前缀；3) 不引入证据之外的内容。\n\n"
        "程序窗口证据 JSON:\n" + json.dumps(ev, ensure_ascii=False, indent=1) +
        "\n\n交叉验证结论（供参考）:\n" + json.dumps(
            {k: report_summary.get(k) for k in
             ("program_load_evidence", "semantic_bridges", "probe_confirmed_functions",
              "static_int21_ahs", "program_int21_ahs")}, ensure_ascii=False)
    )
    try:
        out = adapter.chat([{"role": "user", "content": prompt}])
        return {"summary": out["content"].strip(), "mode": "llm",
                "rule_fallback": base,
                "meta": {k: out[k] for k in ("provider", "model", "latency_ms", "usage")}}
    except LLMUnavailable as e:
        return {"summary": base, "mode": "rule", "meta": {"reason": str(e)}}
