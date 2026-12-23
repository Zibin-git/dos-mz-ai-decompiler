"""P13-G55/G56: func_0x 寄存器实参恢复 + 命名冲突/远调用栈参恢复单测.

覆盖:
  * G55: capstone 前缀 call (notrack call) 识别、pcode 32 位寄存器名归一化、
         恢复实参写回 func_0x 调用;
  * G56: 跨段同名函数 (FUN_1000_0000 vs FUN_29c4_0000) 命名消解;
         promote_mixed_stack_args 识别 `lcall seg:off` 远调用并恢复栈指针实参;
         无人引用的死函数坏调用点不否决仍被引用的候选函数.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402


def test_g55_call_mnemonic_and_regmap_normalization():
    assert P._rc_is_call("call") is True
    assert P._rc_is_call("notrack call") is True
    assert P._rc_is_call("callfar") is False
    rm = P._rc_norm_regmap({"EDI": "puVar4", "EBX": "puVar3"})
    assert rm["DI"] == "puVar4" and rm["BX"] == "puVar3"
    assert rm["EDI"] == "puVar4"


def test_g55_apply_func0x_reg_args_by_occurrence():
    pc = "uVar1 = 0;\nfunc_0x0003e16d(0x29c4,uVar1);\nfunc_0x0003e16d(0x29c4,uVar1);\n"
    rw = {"FUN_29c4_7790": [{"addr": 0x3e16d, "ord": 0, "args": ["((char *)(puVar4) + (2))"]}]}
    out, n = P.apply_func0x_reg_args("FUN_29c4_7790", pc, rw)
    assert n == 1
    assert "func_0x0003e16d(((char *)(puVar4) + (2)))" in out
    # 第二次出现 (ord=1) 不在 rewrites 中, 保持原样
    assert out.count("func_0x0003e16d(0x29c4,uVar1)") == 1


def test_g56_symbol_map_resolves_cross_segment_suffix_collision():
    smap = P.symbol_map([
        {"name": "FUN_1000_0000"}, {"name": "FUN_29c4_0000"},
        {"name": "FUN_29c4_7790"}, {"name": "FUN_29c4_452d"},
    ])
    a, b = smap["FUN_1000_0000"], smap["FUN_29c4_0000"]
    assert a != b
    assert a == "f_1000_0000" and b == "f_29c4_0000"
    assert smap["FUN_29c4_7790"] == "f_7790"
    assert smap["FUN_29c4_452d"] == "f_452d"


def _mz_fixture(tmp_path: Path) -> Path:
    """构造最小 MZ: 0x10000 处是主调函数, 0x10020 处是被调函数 (retf).

    主调机器码: push dx/si/di/bp; mov bp,sp; lea dx,[bp-4];
                push ss; push dx; lcall 2:0; retf
    lcall 2:0 的平坦目标 = load_base + 0x20 = 0x10020.
    """
    img = bytearray(0x100)
    code = bytes.fromhex("5256575589e58d56fc1652") + bytes(
        [0x9A, 0x00, 0x00, 0x02, 0x00]) + bytes([0xCB])
    img[:len(code)] = code
    img[0x20] = 0xCB
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)  # cparhdr = 4 段 = 64 字节
    exe = tmp_path / "fixture.exe"
    exe.write_bytes(bytes(hdr) + bytes(img))
    return exe


def test_g56_promote_mixed_stack_args_handles_lcall(tmp_path):
    exe = _mz_fixture(tmp_path)
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_2000_0000", "entry": "0x10000", "size": 0x20 },
        {"name": "FUN_2000_0002", "entry": "0x10020", "size": 1},
    ]}
    smap = P.symbol_map(export["functions"])
    funcs = [
        {"orig": "FUN_2000_0000", "name": "f_0000", "entry": "0x10000",
         "params": "undefined2 param_1", "body": "{\n  undefined2 uStack_c;\n  f_0002(0x21);\n}"},
        {"orig": "FUN_2000_0002", "name": "f_0002", "entry": "0x10020",
         "params": "undefined2 param_1",
         "body": "{\n  undefined2 *in_stack_00000004;\n  *in_stack_00000004 = 0;\n}"},
        # 死函数 (无人引用), 其调用点栈参不可解析; 不应否决 f_0002 的提升.
        {"orig": "FUN_2000_0006", "name": "f_0006", "entry": "0x10000",
         "params": "", "body": "{\n  int unaff_BP;\n  f_0002(0x21);\n}"},
        {"orig": "entry", "name": "entry", "entry": "0x10030",
         "params": "", "body": "{\n  f_0000(1);\n}"},
    ]
    res = P.promote_mixed_stack_args(funcs, export, str(exe), 0x10000, smap, True)
    assert res["enabled"] is True
    assert [p["func"] for p in res["promoted"]] == ["f_0002"]
    assert res["calls"][0]["site"] == "0x1000b"
    assert "f_0002(0x21,(undefined2 *)(&uStack_c))" in funcs[0]["body"]
    assert "in_stack_00000004" not in funcs[1]["body"]
    assert "param_2" in funcs[1]["body"]
    assert funcs[1]["params"].endswith("undefined2 * param_2")


def test_g59_ret_imm_synthesis_push_cs_and_push_ss(tmp_path):
    """G59: ret imm16 恢复漏标栈参 + push cs 伪实参剥离 + push ss=DGROUP + 尾逗号."""
    img = bytearray(0x100)
    # caller @0x10000: mov ax,0x1234; push ss; push ax; push cs; call 0x10014; retf
    c = bytes.fromhex("b8341216500ee80b00cb")
    img[:len(c)] = c
    # callee @0x10014: push bp; mov bp,sp; mov ax,[bp+4]; ret 4
    cal = bytes.fromhex("5589e58b4604c20400")
    img[0x14:0x14 + len(cal)] = cal
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    exe = tmp_path / "g59.exe"
    exe.write_bytes(bytes(hdr) + bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_2000_0000", "entry": "0x10000", "size": 0x14},
        {"name": "FUN_2000_0014", "entry": "0x10014", "size": 0x10},
    ]}
    smap = P.symbol_map(export["functions"])
    funcs = [
        {"orig": "FUN_2000_0000", "name": "f_0000", "entry": "0x10000",
         "params": "undefined2 param_1",
         "body": "{\r\n  f_0014(0x21,);\r\n  return;\r\n}"},
        {"orig": "FUN_2000_0014", "name": "f_0014", "entry": "0x10014",
         "params": "undefined2 param_1", "body": "{\r\n  return 0;\r\n}"},
        {"orig": "entry", "name": "entry", "entry": "0x10030", "params": "",
         "body": "{\r\n  f_0000(1);\r\n}"},
    ]
    res = P.promote_mixed_stack_args(funcs, export, str(exe), 0x10000,
                                     smap, True, dseg_raw=0x2259)
    assert res["promoted"][0]["func"] == "f_0014"
    assert res["calls"][0]["args"] == ["0x1234", "dgroup_seg"]
    assert "f_0014(0x21,0x1234,dgroup_seg)" in funcs[0]["body"]
    assert funcs[1]["params"].endswith(
        "undefined2 in_stack_00000002,undefined2 in_stack_00000004")


def test_g60_caller_window_never_spills_into_next_function(tmp_path):
    """G60: 短调用者的机器证据窗口不得串入紧邻函数的 CALL/压栈事件."""
    img = bytearray(0x100)
    # A @0x10000: 6 字节纯序言 (无 CALL)
    img[0:6] = bytes.fromhex("5256575589e5")
    # B @0x10006: mov ax,0x1234; push ax; call 0x10020; retf
    b = bytes.fromhex("b8341250e81300cb")
    img[6:6 + len(b)] = b
    # callee @0x10020: push bp; mov bp,sp; mov ax,[bp+4]; ret 2; retf
    cal = bytes.fromhex("5589e58b4604c20200cb")
    img[0x20:0x20 + len(cal)] = cal
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    exe = tmp_path / "g60_a.exe"
    exe.write_bytes(bytes(hdr) + bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_2000_0000", "entry": "0x10000", "size": 6},
        {"name": "FUN_2000_0006", "entry": "0x10006", "size": len(b)},
        {"name": "FUN_2000_0020", "entry": "0x10020", "size": len(cal)},
    ]}
    smap = P.symbol_map(export["functions"])
    funcs = [
        {"orig": "FUN_2000_0000", "name": "f_0000", "entry": "0x10000",
         "params": "undefined2 param_1", "body": "{ return 0; }"},
        # A 的 C 体里并不存在对 f_0020 的调用; B 的机器 CALL 绝不能归到 A.
        {"orig": "FUN_2000_0006", "name": "f_0006", "entry": "0x10006",
         "params": "undefined2 param_1",
         "body": "{\n  int in_stack_00000002;\n  f_0020(0x21);\n}"},
        {"orig": "FUN_2000_0020", "name": "f_0020", "entry": "0x10020",
         "params": "undefined2 param_1",
         "body": "{\n  undefined2 in_stack_00000002;\n  return in_stack_00000002;\n}"},
        {"orig": "entry", "name": "entry", "entry": "0x10050", "params": "",
         "body": "{\n  f_0006(1);\n}"},
    ]
    res = P.promote_mixed_stack_args(funcs, export, str(exe), 0x10000, smap, True)
    assert [c["caller"] for c in res["calls"]] == ["f_0006"]
    assert res["calls"][0]["site"] == "0x1000a"


def test_g60_never_duplicate_single_site_for_multiple_calls(tmp_path):
    """G60: 机器证据少于 C 调用点时不得复制同一站点凑数."""
    img = bytearray(0x100)
    # caller @0x10000: mov ax,0x1234; push ax; call 0x10010; retf
    c = bytes.fromhex("b8341250e80900cb")
    img[:len(c)] = c
    # callee @0x10010: push bp; mov bp,sp; mov ax,[bp+4]; ret 2
    cal = bytes.fromhex("5589e58b4604c20200")
    img[0x10:0x10 + len(cal)] = cal
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    exe = tmp_path / "g60_b.exe"
    exe.write_bytes(bytes(hdr) + bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_2000_0000", "entry": "0x10000", "size": 0x10},
        {"name": "FUN_2000_0010", "entry": "0x10010", "size": len(cal)},
    ]}
    smap = P.symbol_map(export["functions"])
    funcs = [
        {"orig": "FUN_2000_0000", "name": "f_0000", "entry": "0x10000",
         "params": "undefined2 param_1",
         # C 体里有两个实参不同的调用点, 机器码只有一个 CALL 证据.
         "body": "{\n  f_0010(0x21);\n  f_0010(0x22);\n}"},
        {"orig": "FUN_2000_0010", "name": "f_0010", "entry": "0x10010",
         "params": "undefined2 param_1",
         "body": "{\n  int in_stack_00000002;\n  return in_stack_00000002;\n}"},
        {"orig": "entry", "name": "entry", "entry": "0x10040", "params": "",
         "body": "{\n  f_0000(1);\n}"},
    ]
    res = P.promote_mixed_stack_args(funcs, export, str(exe), 0x10000, smap, True)
    assert res["promoted"] == []


def test_g61_indirectly_called_caller_still_provides_evidence(tmp_path):
    """G61: 经函数指针间接调用的 caller 静态无引用者, 不得跳过其机器证据."""
    img = bytearray(0x100)
    # caller @0x10000: mov ax,0x1234; push ax; call 0x10010; retf
    c = bytes.fromhex("b8341250e80900cb")
    img[:len(c)] = c
    # callee @0x10010: push bp; mov bp,sp; mov ax,[bp+4]; ret 2
    cal = bytes.fromhex("5589e58b4604c20200")
    img[0x10:0x10 + len(cal)] = cal
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    exe = tmp_path / "g61.exe"
    exe.write_bytes(bytes(hdr) + bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_2000_0000", "entry": "0x10000", "size": 0x10},
        {"name": "FUN_2000_0010", "entry": "0x10010", "size": len(cal)},
    ]}
    smap = P.symbol_map(export["functions"])
    funcs = [
        # f_0000 没有任何静态引用者 (在真实程序中由 CALL_FAR_PTR 间接调用).
        {"orig": "FUN_2000_0000", "name": "f_0000", "entry": "0x10000",
         "params": "undefined2 param_1",
         "body": "{\n  f_0010(0x21);\n}"},
        {"orig": "FUN_2000_0010", "name": "f_0010", "entry": "0x10010",
         "params": "undefined2 param_1",
         "body": "{\n  undefined2 *in_stack_00000002;\n  return *in_stack_00000002;\n}"},
        {"orig": "entry", "name": "entry", "entry": "0x10040", "params": "",
         "body": "{\n  CALL_FAR_PTR(param_1);\n}"},
    ]
    res = P.promote_mixed_stack_args(funcs, export, str(exe), 0x10000, smap, True)
    assert [p["func"] for p in res["promoted"]] == ["f_0010"]
    assert "f_0010(0x21,(undefined2 *)(0x1234))" in funcs[0]["body"]
    assert "param_2" in funcs[1]["params"]
