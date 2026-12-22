"""G53: 影子构建语义恢复的通用规则单测.

覆盖:
  * Windows CRLF 翻倍导致的编译错误行号错位
  * 全局指针/word 宽度误判收紧
  * unaff_SS/ES 段寄存器绑定
  * medium model far thunk 必须用 retf
  * mark_loose 只统计入口可达函数
  * promote_stack_args 形参名提取不能吞掉指针星号
  * ImageFlow 段模式符号内存读取与有限路径敏感
  * _val_cexpr 结构化线性项渲染
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402
from machine_flow import ImageFlow  # noqa: E402


def _mz(image: bytes) -> bytes:
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)  # 4 段 = 64 字节头
    return bytes(hdr) + image


def test_g53_norm_newlines_keeps_compiler_line_mapping(tmp_path):
    """Ghidra 伪代码带 CRLF 时, 写盘行号必须与 function_ranges 一致."""
    body = "\r\n".join([
        "/* f_a  <-  FUN_a */",
        "long f_a(void) { return 0; }",
        "/* f_b  <-  FUN_b */",
        "long f_b(void) { return undefined_symbol; }",
    ]) + "\r\n"
    norm = P._norm_newlines(body)
    assert "\r" not in norm
    path = tmp_path / "recon_p1.c"
    path.write_bytes(norm.encode("utf-8"))
    r = P.compile_cc(path, tmp_path, model="-mm", flags=["-s"])
    assert r["errors"], r["raw_tail"]
    ranges = P.function_ranges(path.read_text(encoding="utf-8"))
    assert ranges == P.function_ranges(norm)
    assert all(ranges.get(e["line"]) == "f_b" for e in r["errors"])


def test_g53_ptr_globals_word_literal_demoted():
    """被指针中转赋过值、但无指针消费用法且赋过 >0xff 整数字面量的全局是 word."""
    funcs = [
        {"name": "f_init", "params": "", "body": """
  char *p;
  g_76f6 = 0xad70;
  p = g_76f6;
  g_771c = p;
  if (g_76f6 <= param_1) { g_771c[2] = 0; }
"""},
        {"name": "f_use", "params": "uint param_1", "body": """
  if (g_76f6 <= param_1) { g_76ec = param_1; }
"""},
    ]
    names = {"g_76f6", "g_771c", "g_76ec"}
    got = P._ptr_globals_by_assignment(funcs, names)
    assert "g_771c" in got
    assert "g_76f6" not in got


def test_g53_bind_unaff_ss_es_to_dgroup():
    """未自行赋值的 unaff_SS/unaff_ES 按影子段语义绑定为 dgroup_seg."""
    funcs = [
        {"name": "f_a", "body": "int unaff_SS;\n  int unaff_ES;\n  x = unaff_SS - unaff_ES;"},
        {"name": "f_b", "body": "int unaff_SS;\n  unaff_SS = 0x1234;\n  x = unaff_SS;"},
    ]
    export = {"program": {"load_base": "0x10000"}}
    P.bind_runtime_segments(funcs, {"dseg_off": 0x22590}, export)
    assert "unaff_SS = dgroup_seg;" in funcs[0]["body"]
    assert "unaff_ES = dgroup_seg;" in funcs[0]["body"]
    assert "unaff_SS = 0x1234;" in funcs[1]["body"]
    assert "unaff_SS = dgroup_seg;" not in funcs[1]["body"]


def test_g53_far_thunk_uses_retf():
    """medium model (-mm) 下 asm 助手必须 retf, small model 保持 ret."""
    lay = {"init_bytes": b"\x00" * 16, "window": 0x8000, "stack_top": 0x7f00}
    svc = {"ah_values": [0x4A]}
    far = P.emit_shadow_asm(lay, svc, large_code=True, runtime_segs=True)
    near = P.emit_shadow_asm(lay, svc, large_code=False, runtime_segs=True)
    assert "    retf" in far
    assert "\n    ret\n" not in far
    assert "dos_int21_4a_ proc near" in far
    assert "\n    ret\n" in near
    assert "    retf" not in near


def test_g53_mark_loose_ignores_unreachable_ghost_calls():
    """幽灵函数里的少参调用不应把主路径上的真实函数降级成 loose."""
    funcs = [
        {"name": "entry", "orig": "entry", "params": "", "body": "f_real(1,2);"},
        {"name": "f_real", "orig": "FUN_real", "params": "int param_1,int param_2",
         "body": "return param_1 + param_2;"},
        {"name": "f_ghost", "orig": "FUN_ghost", "params": "", "body": "f_real();"},
    ]
    P.mark_loose(funcs)
    assert not funcs[1].get("loose")


def test_g53_promote_stack_args_keeps_pointer_params_used_in_body():
    """`char *param_1` 必须按 param_1 识别已用形参, 不得清空真实原型."""
    params = "char *param_1,undefined2 param_2,char *param_3,undefined2 param_4"
    body = """
  uint in_stack_00000004;
  pcVar4 = param_1;
  pcVar1 = param_3;
  *pcVar4 = *pcVar1;
  in_stack_00000004 = in_stack_00000004 - 1;
  return pcVar4;
"""
    f = {"name": "f_1377", "params": params, "body": body, "entry": "0x2afb7"}
    P.promote_stack_args([f], {}, {"enabled": True})
    assert f["params"] == params
    assert "uint param_1;" not in f["body"]


def test_g53_val_cexpr_symbolic_terms():
    """结构化 DGROUP 内存/移位/线性项能渲染成合法 C 实参表达式."""
    pn = ["param_1"]
    assert P._val_cexpr(("g", 0x76EE, 2), pn) == "(*(unsigned short *)0x76ee)"
    expr = P._val_cexpr(("lin", 0, ((("g", 0x76EE, 2), -1),
                                    (("seg", "dgroup_seg"), 1),
                                    (("shr", ("lin", 15, ((("slot", 0), 1),)), 4), 1))), pn)
    assert "dgroup_seg" in expr
    assert "(*(unsigned short *)0x76ee)" in expr
    assert "param_1" in expr
    low = P._reg_low_cexpr(("b", ("lb", ("g", 0x76EE, 2)), ("c", 0x4A)), pn)
    assert low and "0x76ee" in low and "0xff" in low
    from machine_flow import _val_score
    assert _val_score(("shr", ("lin", 15, ((("slot", 0), 1),)), 4)) > 4


def test_g53_imageflow_symbolic_dgroup_load_and_branch(tmp_path):
    """段模式内存读取符号化, 且分支汇合不过早退化成 UNK."""
    # mov ax,0x2259; mov ds,ax; cmp bx,1; jne +4; mov bx,0x1000;
    # mov ax,[0x76ee]; mov ah,0x4a; int 21h
    code = bytes([
        0xB8, 0x59, 0x22,                   # mov ax,0x2259
        0x8E, 0xD8,                         # mov ds,ax
        0x83, 0xFB, 0x01,                   # cmp bx,1
        0x75, 0x03,                         # jne +3 -> mov ax,[0x76ee]
        0xBB, 0x00, 0x10,                   # mov bx,0x1000
        0xA1, 0xEE, 0x76,                   # mov ax,[0x76ee]
        0xB4, 0x4A,                         # mov ah,0x4a
        0xCD, 0x21,                         # int 21h
    ])
    exe = tmp_path / "t.exe"
    exe.write_bytes(_mz(code))
    fl = ImageFlow(exe, seg_mode=True, dseg_para=0x2259)
    res = fl.analyze(0)
    assert len(res["int21"]) == 1
    regs = res["int21"][0][1]
    assert regs["AX"][0] == "b"
    assert regs["AX"][1] == ("lb", ("g", 0x76EE, 2))
    assert regs["BX"] in (("c", 0x1000), ("s", 2, "w"))
