#!/usr/bin/env python3
"""CTRG 抽取器 (QA 设计 §2) —— 条件-触发-结果图.

CTRG = (C, T, E, R):
  C 条件节点  : if/while/for/switch 的分支判定与循环 guard
  T 触发节点  : INT21 调用 / 端口读写(P) / 显存写(V) / 函数调用 / 退出
  E 结果节点  : 输出字节 / 退出码 / 状态变更
  R 关系边    : cause(c→t) / guard(c1⊗c2) / produce(t→e) / bind(p→v)

抽取来源:
  - Ghidra 伪代码: if/while/for 条件, 函数调用, outp/inp, 显式 return
  - 动态 trace: AH=09h/40h 输出, AH=4Ch 退出码, 端口事件 → 补充 T/E 节点

诚实边界:
  - 伪代码控制流若有 goto 未还原, guard 边可能错 → 每条边带 confidence.
  - C/T/E 用结构化 dict, 保留 snippet + 证据 ID, 可回溯到函数行号或 trace 事件.

用法:
  python tools/ctrg_extract.py --ghidra D:/tmp/oss_mode_ghidra/ghidra_export.json --json D:/tmp/ctrg_mode.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import hw_trace_forensics as hw  # noqa: E402

# 条件分支
RE_IF = re.compile(r"\bif\s*\((.+?)\)\s*\{?", re.I)
RE_WHILE = re.compile(r"\bwhile\s*\((.+?)\)", re.I)
RE_FOR = re.compile(r"\bfor\s*\((.+?)\)", re.I)
RE_SWITCH = re.compile(r"\bswitch\s*\((.+?)\)", re.I)
RE_CASE = re.compile(r"\bcase\s+([^:]+):", re.I)
# 触发
RE_CALL = re.compile(r"\b(FUN_[0-9a-fA-F_]+|[A-Za-z_]\w*)\s*\(", re.I)
RE_RETURN = re.compile(r"\breturn\s+([^;]+);", re.I)
# INT21 / 输出
RE_INT21 = re.compile(r"\bint\s*21|\bAH\s*=\s*(?:0x)?([0-9a-fA-F]{2})", re.I)


def _node_id(kind: str, func: str, line: int, seq: int) -> str:
    return f"{kind}_{hashlib.md5(f'{func}:{line}:{seq}'.encode()).hexdigest()[:8]}"


def extract_from_pseudocode(ghidra_json: str | Path | dict) -> dict:
    """从 Ghidra 伪代码抽 C/T/E 节点与 R 边."""
    d = (ghidra_json if isinstance(ghidra_json, dict)
         else json.loads(Path(ghidra_json).read_text(encoding="utf-8")))
    C, T, E, R = [], [], [], []
    functions = d.get("functions", [])
    for f in functions:
        name = f.get("name", "?")
        pc = f.get("pseudocode", "") or ""
        lines = pc.splitlines()
        local_conds = []  # 本函数内的条件节点, 用于 guard 边

        for line_no, line in enumerate(lines, 1):
            s = line.strip()
            evidence = f"{name}:L{line_no}"

            # --- C: 条件节点 ---
            for pat, ctype in ((RE_IF, "if"), (RE_WHILE, "while"),
                               (RE_FOR, "for"), (RE_SWITCH, "switch")):
                for m in pat.finditer(s):
                    cond = m.group(1).strip()
                    cid = _node_id("C", name, line_no, len(C))
                    node = {"id": cid, "type": "condition", "kind": ctype,
                            "expr": cond[:120], "function": name, "line": line_no,
                            "evidence": evidence, "confidence": "HIGH",
                            "snippet": s[:160]}
                    # 循环 guard 置信度更高 (P8 数据显示 while/for 骨架完好)
                    C.append(node)
                    local_conds.append(cid)

            # --- T: 触发节点 (端口 P / 显存 V / 调用 / 退出) ---
            # 端口: 复用 hw 探针的正则
            for m in hw.RE_OUT.finditer(s):
                port = hw.parse_port_arg(m.group(1))
                T.append({"id": _node_id("P", name, line_no, len(T)),
                          "type": "trigger", "kind": "port_write", "sub": "P",
                          "port": port, "port_expr": m.group(1).strip(),
                          "label": hw.port_label(port) if port is not None else "dynamic",
                          "function": name, "line": line_no, "evidence": evidence,
                          "confidence": "HIGH" if port is not None else "MEDIUM",
                          "snippet": s[:160]})
            for m in hw.RE_IN.finditer(s):
                port = hw.parse_port_arg(m.group(1))
                T.append({"id": _node_id("P", name, line_no, len(T)),
                          "type": "trigger", "kind": "port_read", "sub": "P",
                          "port": port, "port_expr": m.group(1).strip(),
                          "label": hw.port_label(port) if port is not None else "dynamic",
                          "function": name, "line": line_no, "evidence": evidence,
                          "confidence": "HIGH" if port is not None else "MEDIUM",
                          "snippet": s[:160]})
            for m in hw.RE_SEG.finditer(s):
                T.append({"id": _node_id("V", name, line_no, len(T)),
                          "type": "trigger", "kind": "vram_ref", "sub": "V",
                          "segment": m.group(0).upper(), "function": name,
                          "line": line_no, "evidence": evidence,
                          "confidence": "HIGH", "snippet": s[:160]})
            # 退出 (return)
            for m in RE_RETURN.finditer(s):
                T.append({"id": _node_id("T", name, line_no, len(T)),
                          "type": "trigger", "kind": "return",
                          "value_expr": m.group(1).strip()[:80],
                          "function": name, "line": line_no, "evidence": evidence,
                          "confidence": "HIGH", "snippet": s[:160]})

            # --- cause: 条件行及其后 2 行内的端口触发 (同行的 `if (...) { outp(...) }` 也算) ---
            if re.search(r"\b(if|while|for)\s*\(", s, re.I) and local_conds:
                cid = local_conds[-1]
                # lines 是 0-based: 当前行索引 = line_no-1, 含同行 + 后 2 行
                for j in range(line_no - 1, min(len(lines), line_no + 2)):
                    nxt = lines[j].strip()
                    if hw.RE_OUT.search(nxt) or hw.RE_IN.search(nxt):
                        # 触发节点 id: 从 T 里找同行同证据的那个端口节点
                        tgt = next((t["id"] for t in T
                                    if t.get("line") == j + 1 and t.get("sub") == "P"
                                    and t.get("function") == name),
                                   f"P@{name}:L{j+1}")
                        R.append({"from": cid, "to": tgt,
                                  "rel": "cause", "confidence": "MEDIUM",
                                  "evidence": f"{name}:L{j+1}"})
                        break   # 每个条件只连首个触发, 避免边爆炸

        # guard: 同函数多个 if 且相邻 → SEQ (弱证据, 标注)
        if len(local_conds) >= 2:
            for i in range(len(local_conds) - 1):
                R.append({"from": local_conds[i], "to": local_conds[i + 1],
                          "rel": "SEQ", "confidence": "LOW",
                          "evidence": f"{name}: pseudo-order"})

    return {
        "source": "ghidra_pseudocode", "C": C, "T": T, "E": E, "R": R,
        "counts": {"C": len(C), "T": len(T), "E": len(E), "R": len(R)},
        "boundary": "控制流若含未还原 goto, guard/cause 边可能错位; 低置信边已标注.",
    }


def extract_from_trace(trace_events: list[dict]) -> dict:
    """从动态 trace 事件补 E 节点 (输出字节 / 退出码) 与 produce 边."""
    E, T, R = [], [], []
    for i, ev in enumerate(trace_events):
        kind = ev.get("kind")
        if kind == "int21":
            ah = ev.get("ah")
            if ah in (0x09, 0x40):
                E.append({"id": _node_id("E", "trace", i, len(E)),
                          "type": "result", "kind": "output",
                          "bytes": ev.get("bytes"), "ah": f"{ah:02X}",
                          "evidence": ev.get("evidence", f"trace[{i}]"),
                          "confidence": "HIGH"})
            elif ah == 0x4C:
                E.append({"id": _node_id("E", "trace", i, len(E)),
                          "type": "result", "kind": "exit_code",
                          "code": ev.get("al", 0),
                          "evidence": ev.get("evidence", f"trace[{i}]"),
                          "confidence": "HIGH"})
    return {"source": "trace", "E": E, "T": T, "R": R,
            "counts": {"E": len(E)}}


def build_ctrg(ghidra_json: str | Path | dict | None = None,
               trace_events: list[dict] | None = None) -> dict:
    """总入口: 合并静态 + 动态 CTRG."""
    out = {"C": [], "T": [], "E": [], "R": [], "sources": []}
    if ghidra_json is not None:
        g = extract_from_pseudocode(ghidra_json)
        for k in ("C", "T", "E", "R"):
            out[k].extend(g[k])
        out["sources"].append({"type": "ghidra", "counts": g["counts"]})
    if trace_events is not None:
        t = extract_from_trace(trace_events)
        for k in ("C", "T", "E", "R"):
            out[k].extend(t.get(k, []))
        out["sources"].append({"type": "trace", "counts": t["counts"]})
    out["counts"] = {k: len(out[k]) for k in ("C", "T", "E", "R")}
    out["schema"] = "CTRG v1 (QA 设计 §2): C 条件 / T 触发 / E 结果 / R 关系"
    return out


def main():
    ap = argparse.ArgumentParser(description="CTRG 抽取器")
    ap.add_argument("--ghidra")
    ap.add_argument("--json")
    args = ap.parse_args()
    if not args.ghidra:
        ap.error("需要 --ghidra")
    r = build_ctrg(ghidra_json=args.ghidra)
    print(json.dumps(r, ensure_ascii=False, indent=2)[:6000])
    if args.json:
        Path(args.json).write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
        print("wrote", args.json)


if __name__ == "__main__":
    main()
