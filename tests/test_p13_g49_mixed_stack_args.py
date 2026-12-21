"""G49: 混合寄存器+栈参数恢复 + 影子全局宽度/段常量 测试.

背景: Ghidra 对 >4 参数的函数只把前 4 个寄存器参数写进原型, 栈参数留成函数体内
的 `in_stack_0000xxxx` 未初始化局部 (如 f_317f/f_3069), 生成 C 后按垃圾值计算,
recon 走错分支. G49 用原 exe 机器码压栈证据恢复尾随形参 + 调用点实参; 同时修
影子全局宽度 (g_7711 被误判成 long) 与运行段常量 (0x2259 -> dgroup_seg).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402


def test_g49_decl_parser_keeps_stack_variable_names():
    """栈变量声明名里的下划线不能被贪婪类型正则吞掉 (否则 bp_map 负偏移全丢)."""
    assert P._decl_line_info("  int aiStack_14 [2];") == (
        "int", "aiStack_14", False, True)
    assert P._decl_line_info("  undefined2 uStack_e;") == (
        "undefined2", "uStack_e", False, False)
    assert P._decl_line_info("  undefined2 *in_stack_00000002;") == (
        "undefined2 *", "in_stack_00000002", True, False)
    assert P._decl_line_info("  char *pcVar1;") == ("char *", "pcVar1", True, False)


def test_g49_bind_runtime_segments_runtime_para_literal():
    """原 exe 运行段常量 (dseg_off>>4, 如 0x2259) 与 Ghidra 坐标段 (0x3259)
    都要绑到 dgroup_seg —— 两者都是 DGROUP 段, 只是相差 load_base>>4."""
    lay = {"dseg_off": 0x22590}
    exp = {"program": {"load_base": "0x10000"}}
    f = {"name": "f_x", "body": "  uVar8 = f_2f5e(0xff,0x2259);\n"
                               "  f_0ef4(0,0x759c,0x3259);\n"
                               "  uVar9 = 0x2259;"}
    st = P.bind_runtime_segments([f], lay, exp)
    assert "f_2f5e(0xff,dgroup_seg)" in f["body"]
    assert "f_0ef4(0,0x759c,dgroup_seg)" in f["body"]
    assert "uVar9 = dgroup_seg;" in f["body"]
    assert st["dgroup_seg_literal_rewrites"] >= 3


def test_g49_machine_width_two_words_vs_long():
    """真实样本机器码证据: 0x7711/0x7713 是两个独立 word (Ghidra 各起 DAT 名),
    0x8c38/0x8c3a 是一个 long 的高低字 (高字无独立符号)."""
    import json
    import re
    jp = Path("D:/tmp/g48_ghidra4/ghidra_export.json")
    exe = ROOT / "samples/oss/edit/bin/edit.exe"
    if not jp.exists() or not exe.exists():
        return  # 训练产物不在时跳过硬证据部分
    exp = json.loads(jp.read_text(encoding="utf-8"))
    lay = P.shadow_layout(exp, str(exe))
    lb = 0x10000
    ds = ((lb + lay["dseg_off"]) >> 4) & 0xFFFF
    raw = "\n".join(f.get("pseudocode") or "" for f in exp["functions"])
    named = {int(m.group(3), 16) for m in re.finditer(
        r"\b(DAT|UNK|PTR)_([0-9a-fA-F]+)_([0-9a-fA-F]+)\b", raw)
        if int(m.group(2), 16) == ds}
    w = P._machine_dgroup_widths(str(exe), exp, lb, ds, lay["window"],
                                 named_offsets=named)
    assert w.get(0x7711) == "word"
    assert w.get(0x7713) == "word"
    assert w.get(0x8c38) == "long"


def test_g49_urams_alias_to_shadow_offset():
    """uRam0003b1f4 是线性地址 (0x3b1f4), 应别名到 SHADOW:0x8c64, 而非独立全局."""
    import json
    jp = Path("D:/tmp/g48_ghidra4/ghidra_export.json")
    exe = ROOT / "samples/oss/edit/bin/edit.exe"
    if not jp.exists() or not exe.exists():
        return
    exp = json.loads(jp.read_text(encoding="utf-8"))
    smap = P.symbol_map(exp["functions"])
    lay = P.shadow_layout(exp, str(exe))
    raw = P.split_functions(exp)
    funcs = [P.translate_function(n, i["pc"], smap, i) for n, i in raw.items()]
    funcs = [f for f in funcs if f]
    sh = P.shadow_global_aliases(exp, funcs, smap, lay, set(), orig_exe=str(exe))
    assert sh["uRam0003b1f4"]["off"] == 0x8C64
    assert sh["uRam0003b1c8"]["off"] == 0x8C38
    assert sh["g_7711"]["width"] == "word"
    assert sh["g_7713"]["width"] == "word"
