"""P13-G54: 分配链 CS 伪实参纠错 + 跑飞/重启死循环预防单测.

覆盖三条通用规则 (不依赖真实 edit.exe 或 Open Watcom):
  1) pushcs_call_targets / strip_push_cs_call_args: 去掉 Ghidra 把 medium 模型
     `push cs; call near` 误算成函数首参的段常量;
  2) guard_unresolved_in_stack_pointers: 保守桩化仍含未初始化栈参指针的函数,
     防野指针写打坏栈/远返回地址;
  3) dual_run_align.TraceDosVM 的 runaway guard: 及时识别数据段执行 / 启动重入,
     避免无穷重启烧掉指令预算.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import dual_run_align as dra  # noqa: E402
import p9_generate as P  # noqa: E402


def _mz(image: bytes, ss: int = 0) -> bytes:
    hdr = bytearray(0x20)
    hdr[0:2] = b"MZ"
    struct.pack_into("<HHHH", hdr, 2, 0x200, 1, 0, 2)  # cblp, cp, crlc, cparhdr
    struct.pack_into("<HHHH", hdr, 14, ss, 0x100, 0, 0)  # ss, sp, csum, ip
    struct.pack_into("<H", hdr, 22, 0)                   # cs
    return bytes(hdr) + image.ljust(0x1E0, b"\x00")


def test_pushcs_call_targets_only_from_push_cs_call(tmp_path):
    # 0x10: push cs; call near +0 (target 0x14); 0x20: call near (无 push cs)
    img = bytearray(0x40)
    img[0x10:0x15] = b"\x0e\xe8\x00\x00"
    img[0x20:0x25] = b"\xe8\x00\x00"
    exe = tmp_path / "p.exe"
    exe.write_bytes(_mz(bytes(img)))
    tgts = P.pushcs_call_targets(str(exe))
    assert 0x14 in tgts
    assert len(tgts) == 1


def test_strip_push_cs_call_args_requires_segment_and_machine_evidence():
    targets = {0xE16D}
    pc = "uVar1 = 0x29c4;\nfunc_0x0003e16d(0x29c4,uVar1);\n"
    out, n = P.strip_push_cs_call_args("FUN_29c4_7790", pc, targets)
    assert n == 1
    assert "func_0x0003e16d(uVar1)" in out
    # 无 push cs 机器证据时不改
    assert P.strip_push_cs_call_args("FUN_29c4_7790", pc, set())[1] == 0
    # 首参不是调用者段常量时不改
    other = "func_0x0003e16d(0x1000,uVar1);\n"
    assert P.strip_push_cs_call_args("FUN_29c4_7790", other, targets)[1] == 0
    # 只有 CS 伪实参的零参远调用也应剥掉
    zero = "func_0x0003e16d(0x29c4);\n"
    out2, n2 = P.strip_push_cs_call_args("FUN_29c4_7790", zero, targets)
    assert n2 == 1 and "func_0x0003e16d()" in out2


def test_strip_push_cs_call_args_handles_nested_parens():
    pc = "func_0x0003e16d(0x29c4,*(int *)(uVar1 + 4));\n"
    out, n = P.strip_push_cs_call_args("FUN_29c4_7790", pc, {0xE16D})
    assert n == 1
    assert "*(int *)(uVar1 + 4)" in out
    assert "0x29c4" not in out


def test_guard_unresolved_in_stack_pointers():
    funcs = [
        {"name": "f_bad", "body": (
            "long f_bad() {\n"
            "  undefined2 *in_stack_00000004;\n"
            "  *in_stack_00000004 = 1;\n"
            "}")},
        {"name": "f_readonly", "body": (
            "long f_readonly() {\n"
            "  undefined2 in_stack_00000004;\n"
            "  return in_stack_00000004;\n"
            "}")},
        {"name": "f_ok", "body": "long f_ok() { return 0; }"},
    ]
    g = P.guard_unresolved_in_stack_pointers(funcs)
    assert g["enabled"] is True
    assert g["names"] == {"f_bad"}
    assert g["guarded"][0]["ptr_vars"] == ["in_stack_00000004"]


def test_runaway_guard_catches_ivt_data_exec(tmp_path):
    exe = tmp_path / "runaway.exe"
    # ljmp 0:0x20 -> 段 0 低地址 (IVT/PSP), 典型的 retf 弹出 DGROUP 后跑飞
    exe.write_bytes(_mz(b"\xea\x20\x00\x00\x00"))
    vm = dra.TraceDosVM(trace_limit=100, guard_runaway=True)
    r = vm.run_traced(str(exe), max_insn=500)
    assert r["done"] == "runaway_ivt_data_exec"
    assert r["runaway"]["kind"] == "ivt_data_exec"
    assert r["runaway"]["cs"] == 0 and r["runaway"]["ip"] == 0x20
    assert r["insn_count"] < 10
    # 关闭守卫时不受影响
    vm2 = dra.TraceDosVM(trace_limit=100, guard_runaway=False)
    r2 = vm2.run_traced(str(exe), max_insn=500)
    assert r2["runaway"] is None
    assert r2["done"] == "insn_limit"


def test_runaway_guard_catches_startup_rerun(tmp_path):
    exe = tmp_path / "rerun.exe"
    # jmp $ (自环回到入口 CS:IP), SS 与 CS 分离以单独检验启动重入检测
    exe.write_bytes(_mz(b"\xeb\xfe", ss=0x100))
    vm = dra.TraceDosVM(trace_limit=100, guard_runaway=True)
    r = vm.run_traced(str(exe), max_insn=1000)
    assert r["done"] == "runaway_startup_rerun"
    assert r["runaway"]["kind"] == "startup_rerun"
    assert r["insn_count"] < 250
