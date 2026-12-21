"""G50: 带指令前缀的 CALL 识别 (notrack/rep/lock) 测试.

背景: capstone 把带前缀的指令助记符拼成 ``notrack call`` / ``rep movsw``,
而 ImageFlow 的控制流用 ``mn == "call"`` 精确匹配. 带 ``notrack``(0x3e) 前缀的
CALL 因此被漏判 → 调用点寄存器状态没记录 → fill_args_from_machine 无法补实参 →
callee 被 mark_loose 降级 → 真调用点参数丢失 (edit: f_42f0 被降级, f_4211 内存
分配循环空转). 修法: 规范化 mnemonic, 去掉 x86 前缀后再判断, 通用不针对样本.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import pytest  # noqa: E402

from machine_flow import ImageFlow, _norm_mnemonic  # noqa: E402


def test_g50_norm_mnemonic_strips_x86_prefixes():
    """前缀词表通用: notrack/rep/repne/lock/bnd 都要剥离, 大小写无关."""
    assert _norm_mnemonic("notrack call") == "call"
    assert _norm_mnemonic("NOTRACK Call") == "call"
    assert _norm_mnemonic("rep movsw") == "movsw"
    assert _norm_mnemonic("repne scasb") == "scasb"
    assert _norm_mnemonic("lock xchg") == "xchg"
    assert _norm_mnemonic("bnd jmp") == "jmp"
    # 无前缀的保持原样
    assert _norm_mnemonic("call") == "call"
    assert _norm_mnemonic("jmp") == "jmp"
    # 多重前缀也剥离
    assert _norm_mnemonic("lock rep movsb") == "movsb"


@pytest.mark.skipif(
    not (ROOT / "samples" / "oss" / "edit" / "bin" / "edit.exe").exists(),
    reason="需要 edit.exe 样本验证真实 notrack call 站点",
)
def test_g50_notrack_call_site_recognized():
    """真实样本: f_4225 内 0x2deae 的 `notrack call` 必须被识别为 call 站点."""
    exe = ROOT / "samples" / "oss" / "edit" / "bin" / "edit.exe"
    fl = ImageFlow(str(exe))
    entry = 0x2DE65 - 0x10000  # f_4225 入口 (Ghidra load_base=0x10000)
    sites = fl.analyze(entry)["sites"]
    notrack_site = 0x2DEAE - 0x10000
    assert notrack_site in sites, "带 0x3e 前缀的 call 未被识别为站点"
    regs = fl.regs_at_call(entry, notrack_site)
    assert regs is not None
    assert "DX" in regs  # 段值 0x2259 应可求


def test_g50_stack_var_pointer_type_upgrade():
    """被 *var 解引用的标量栈变量必须升级为指针声明, 否则 E1029 桩化整函数."""
    from p9_generate import fix_stack_var_pointer_types

    body = ("{\n"
            "  undefined1 uStack0004;\n"
            "  int iStack0006;\n"
            "  puVar4 = uStack0004;\n"
            "  *uStack0004 = local_e;\n"
            "  uVar5 = *uStack0004;\n"
            "}")
    out = fix_stack_var_pointer_types(body)
    assert "undefined1 * uStack0004;" in out
    # iStack0006 没被解引用, 保持不变
    assert "int iStack0006;" in out
    # 已是指针的不重复加星
    body2 = "{\n  undefined2 *puStack0008;\n  x = *puStack0008;\n}"
    assert fix_stack_var_pointer_types(body2) == body2


def test_g50_stack_var_upgrade_ignores_ordinary_locals():
    """普通局部变量 (非 Stack 类) 不动, 避免误改乘法表达式."""
    from p9_generate import fix_stack_var_pointer_types

    body = "{\n  int iVar1;\n  x = *iVar1;\n}"
    assert fix_stack_var_pointer_types(body) == body
