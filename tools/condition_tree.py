#!/usr/bin/env python3
"""P14 T2: 从报警发出点反推触发条件树 (机器码路径切片).

给定函数入口与报警点, 在已知函数体范围内做有界路径搜索, 收集:
  * 所有从入口到报警点的可执行路径上的条件分支 (cmp/test + jcc);
  * 所有路径必经的条件 (合取) 与部分路径条件 (析取);
  * 路径上的 call 站点 (其返回值条件标为「需实验」).
每个节点都挂 Ghidra 地址、文件偏移、指令文本与字节, 可回指机器码复核.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_16
from capstone.x86 import X86_OP_IMM

from symptom_locator import mz_layout

_COND_JCC = {
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
    "jl", "jle", "jc", "jnc", "jcxz", "loop", "loope", "loopne",
}


def _decode_range(img: bytes, start: int, end: int, base_addr: int) -> dict[int, dict]:
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.detail = True
    out = {}
    for ins in md.disasm(img[start:end], base_addr + start):
        off = ins.address - base_addr
        target = None
        ops = ins.operands
        if len(ops) == 1 and ops[0].type == X86_OP_IMM and (
                ins.mnemonic.startswith("j") or ins.mnemonic.startswith("loop")):
            target = ops[0].imm & 0xFFFFFFFF
        out[ins.address] = {
            "addr": hex(ins.address),
            "off": off,
            "insn": f"{ins.mnemonic} {ins.op_str}".strip(),
            "mn": ins.mnemonic,
            "bytes": ins.bytes.hex(),
            "size": ins.size,
            "target": target,
        }
    return out


def _ev(ins: dict, hdr: int, con) -> dict:
    return {"addr": ins["addr"], "file_off": hex(ins["off"] + hdr),
            "insn": ins["insn"], "bytes": ins["bytes"], "condition": con}


def build_condition_tree(exe: str | Path, ghidra_json: str | Path,
                         func_entry: str | int, alarm_site: str | int) -> dict:
    lay = mz_layout(exe)
    export = json.loads(Path(ghidra_json).read_text(encoding="utf-8"))
    lb = int(str(export.get("program", {}).get("load_base", "0x10000")), 16)
    entry = int(str(func_entry), 16) if isinstance(func_entry, str) else func_entry
    alarm = int(str(alarm_site), 16) if isinstance(alarm_site, str) else alarm_site
    off_e, off_a = entry - lb, alarm - lb
    if not (0 <= off_e < len(lay["img"])):
        raise ValueError("func_entry out of image")
    # 函数边界: 下一个更高入口或 +0x1000
    nexts = [int(str(f["entry"]), 16) - lb for f in export.get("functions") or []
             if off_e < int(str(f["entry"]), 16) - lb <= off_e + 0x1000]
    end = min(len(lay["img"]), off_e + (min(nexts) - off_e if nexts else 0x1000))
    insns = _decode_range(lay["img"], off_e, end, lb)
    if alarm not in insns and off_e <= off_a < off_e + 0x1000:
        # 不同 Ghidra 导出的函数边界可能提前截断; 在 0x1000 上限内延到报警点重解.
        end = min(len(lay["img"]), off_e + 0x1000, off_a + 16)
        insns = _decode_range(lay["img"], off_e, end, lb)
    if alarm not in insns:
        raise ValueError("alarm_site not decoded inside function")

    # 指令级 CFG -> 支配节点 (dominators). 用图可达性而非路径枚举,
    # 避免参数解析循环把同一条件按迭代次数重复展开/截断.
    succ: dict[int, list[int]] = {}
    pred: dict[int, list[int]] = {a: [] for a in insns}
    for a, ins in insns.items():
        mn = ins["mn"]
        nxt = a + ins["size"]
        outs = []
        if mn in _COND_JCC and ins["target"] in insns:
            outs = [ins["target"], nxt] if nxt in insns else [ins["target"]]
        elif mn in ("jmp", "ljmp") and ins["target"] in insns:
            outs = [ins["target"]]
        elif not mn.startswith("ret") and nxt in insns:
            outs = [nxt]
        outs = [x for x in outs if x in insns]
        succ[a] = outs
        for b in outs:
            pred[b].append(a)

    def _reach(start: int, edges: dict[int, list[int]]) -> set[int]:
        seen = {start}
        stack = [start]
        while stack:
            x = stack.pop()
            for y in edges.get(x, ()):
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        return seen

    relevant = _reach(entry, succ) & _reach(alarm, pred)
    dom = {a: (set(relevant) if a != entry else {entry}) for a in relevant}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for a in relevant:
            if a == entry:
                continue
            ps = [p for p in pred[a] if p in relevant]
            new = set.intersection(*(dom[p] for p in ps)) if ps else set()
            new.add(a)
            if new != dom[a]:
                dom[a] = new
                changed = True

    def cond_node(addr: int) -> dict:
        ins = insns[addr]
        # 沿唯一前驱回退最多 3 条指令, 找紧跟的 cmp/test
        cur = addr
        test = None
        for _ in range(3):
            ps = [p for p in pred[cur] if p in relevant]
            if len(ps) != 1:
                break
            cur = ps[0]
            if insns[cur]["mn"] in ("cmp", "test"):
                test = insns[cur]
                break
        return {"kind": "branch",
                "branch": _ev(ins, lay["hdr"], f"jcc {ins['insn']}"),
                "test": _ev(test, lay["hdr"], test["insn"]) if test else None,
                "tag": "静态可判" if test and "ptr" not in test["insn"] else "需实验"}

    all_conds = sorted(a for a in relevant if insns[a]["mn"] in _COND_JCC)
    required = [c for c in all_conds if c in dom[alarm]]
    alternative = [c for c in all_conds if c not in dom[alarm]]
    alarm_ins = insns[alarm]
    return {
        "exe": str(exe), "sha256": lay["sha256"],
        "function": {"entry": hex(entry), "alarm_site": hex(alarm),
                     "fired_instruction": _ev(alarm_ins, lay["hdr"], alarm_ins["insn"])},
        "relevant_nodes": len(relevant),
        "required_conditions": [cond_node(c) for c in required],
        "alternative_conditions": [cond_node(c) for c in alternative],
        "call_sites": [{"addr": hex(c), "file_off": hex(insns[c]["off"] + lay["hdr"]),
                        "insn": insns[c]["insn"], "bytes": insns[c]["bytes"],
                        "tag": "需实验"} for c in sorted(
                            a for a in relevant if insns[a]["mn"] in ("call", "lcall"))],
        "tree": {"op": "AND", "reason": "到达发出点需同时满足所有必经分支; 析取分支见 alternative_conditions",
                 "children": [cond_node(c) for c in required] +
                             [{"op": "LEAF", "evidence": _ev(alarm_ins, lay["hdr"], alarm_ins["insn"])}]},
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 条件树 (机器码路径切片)")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--func-entry", required=True)
    ap.add_argument("--alarm-site", required=True)
    ap.add_argument("--out", help="JSON 路径")
    a = ap.parse_args(argv)
    res = build_condition_tree(a.exe, a.ghidra, a.func_entry, a.alarm_site)
    text = json.dumps(res, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"nodes={res['relevant_nodes']} required={len(res['required_conditions'])} "
              f"alt={len(res['alternative_conditions'])} -> {a.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
