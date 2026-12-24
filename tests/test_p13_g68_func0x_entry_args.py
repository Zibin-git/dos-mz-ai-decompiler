"""G68: func_0x 调用点缺 pcode 寄存器快照时, 回退到 __regcall 入口形参映射.

Ghidra 在部分 func_0x 远调用点给出空 reg_high_at_calls 快照, 已有恢复器
因此放弃恢复实参, 留下被 Ghidra 错写的参数 (例如把寄存器参数写成 param_3,
下游 trim/pad 后变 (param_3,0)), 分配路径直接走错. 当求值基本块就是函数
入口块时, 未被改写的寄存器仍持有入口实参, 可按 Watcom __regcall 的
AX,DX,BX,CX 槽序映射回调用者形参名 (纯 ABI 规则, 不针对样本).
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def _make_exe(path: Path, img: bytes):
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    path.write_bytes(bytes(hdr) + img)


def _export():
    return {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_29c4_0200", "entry": "0x30100", "size": 16,
         "reg_high_at_calls": {"0x30104": {}},
         "pseudocode": (
             "void __regcall FUN_29c4_0200(undefined2 param_1,undefined2 param_2,"
             "undefined2 param_3)\n\n{\n  int iVar1;\n  \n"
             "  iVar1 = func_0x0003de51(0x29c4,param_3);\n  return;\n}\n"),
         "calls": [{"at": "0x30104", "target": "3000:de51", "regs": "DX=AX",
                    "stack": "CS"}]},
        {"name": "FUN_29c4_84c0", "entry": "0x32100", "size": 8,
         "pseudocode": (
             "undefined4 __regcall FUN_29c4_84c0(uint param_1,undefined2 param_2)"
             "\n{\n  return 0;\n}\n"),
         "calls": []},
    ]}


def test_g68_recovers_entry_reg_args_without_pcode_regmap(tmp_path):
    img = bytearray(0x22200)
    # 0x30100: push bx; mov dx, ax; push cs; call near -> 0x32100; nop
    img[0x20100:0x20108] = bytes.fromhex("5389c20ee8f91f90")
    _make_exe(tmp_path / "g68.exe", bytes(img))
    fmap = {"FUN_29c4_0200": {0x3DE51: "FUN_29c4_84c0"}}
    rep = P.recover_func0x_reg_args(_export(), str(tmp_path / "g68.exe"),
                                    fmap, dseg_para=0x2A7B)
    hit = [s for s in rep["sites"] if s["func"] == "FUN_29c4_0200"]
    assert hit, rep
    assert hit[0]["args"] == ["param_1", "param_1"]


def test_g68_no_entry_fallback_outside_entry_block(tmp_path):
    """call 所在基本块不是入口块时, 寄存器可能已被改写, 不得回退入口形参名."""
    img = bytearray(0x22200)
    # 0x30100: push bx; test ax,ax; je +3; mov dx,ax; nop; push cs; call near -> 0x32100
    # call 所在基本块首为 0x30108 (je 目标), 不等于 entry
    img[0x20100:0x20109] = bytes.fromhex("5385c0740389c2900e")
    # call at 0x30109, after call ip 0x3010C, target ip 0x84c0:
    # rel = 0x84c0 - ((0x30109-0x29c40)+3) = 0x84c0 - 0x64cc = 0x1ff4
    img[0x20109:0x2010C] = bytes.fromhex("e8f41f")
    _make_exe(tmp_path / "g68_neg.exe", bytes(img))
    exp = _export()
    exp["functions"][0]["reg_high_at_calls"] = {"0x30109": {}}
    fmap = {"FUN_29c4_0200": {0x3DE51: "FUN_29c4_84c0"}}
    rep = P.recover_func0x_reg_args(exp, str(tmp_path / "g68_neg.exe"),
                                    fmap, dseg_para=0x2A7B)
    hit = [s for s in rep["sites"] if s["func"] == "FUN_29c4_0200"]
    assert not hit, hit
