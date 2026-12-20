"""任务2: A 支 ret imm16 证据交叉参数决策的保守审计 (G44).

关键边界 (edit 实测数据驱动, 不做无证据校正):
  - loose 与 callee-clean 零交集 → 对 loose 没有可用校正证据;
  - Watcom __watcall 前 4 参走寄存器不占栈 → stack_bytes != 参数总数*2,
    直接相除会系统性误判 (G41 补 0 回归的前车之鉴).
审计只产出可追溯清单, 默认不驱动任何降级/提升.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402


def _fn(name, params="", loose=False, orig=None):
    return {"name": name, "orig": orig or name, "ret": "long", "params": params,
            "body": "{ return 0; }", "loose": loose, "decl_ret": "long",
            "entry": "0x1000", "calls": []}


def _fp(clean):
    return {"enabled": True, "convention": "mixed", "dominant": "caller_clean",
            "callee_clean_funcs": clean, "suspect_funcs": []}


def test_no_fingerprint_returns_insufficient():
    r = P.abi_stack_arg_audit([_fn("f_a", loose=True)], {"enabled": False})
    assert r["enabled"] is False
    assert r["verdict"] == "insufficient"


def test_loose_with_stack_evidence_is_actionable():
    # loose 函数同时有 callee-clean 栈字节证据 → 标记 actionable, 但不自动改
    fns = [_fn("f_a", loose=True)]
    fp = _fp([{"name": "FUN_a", "stack_arg_bytes": 4, "suspect": False}])
    r = P.abi_stack_arg_audit(fns, fp)
    assert r["verdict"] == "actionable"
    assert r["loose_with_stack_evidence"][0]["name"] == "f_a"
    assert fns[0]["loose"] is True  # 审计无副作用


def test_missing_stack_args_evidence_only():
    # 0 形参但 ret imm16>0 → 疑似漏参数, 只标注不提升
    fns = [_fn("f_a", params=""), _fn("f_b", params="")]
    fp = _fp([{"name": "FUN_a", "stack_arg_bytes": 8, "suspect": False},
              {"name": "FUN_b", "stack_arg_bytes": 4, "suspect": False}])
    r = P.abi_stack_arg_audit(fns, fp)
    assert r["verdict"] == "evidence_only"
    assert len(r["missing_stack_args"]) == 2
    assert fns[0]["params"] == ""  # 审计无副作用


def test_register_args_explained_not_counted_as_missing():
    # Ghidra 形参多于栈字节/2 → 寄存器参数不占栈, 属正常 ABI, 不算漏参数
    fns = [_fn("f_a", params="undefined2 param_1,undefined2 param_2,undefined2 param_3,")]
    fp = _fp([{"name": "FUN_a", "stack_arg_bytes": 2, "suspect": False}])
    r = P.abi_stack_arg_audit(fns, fp)
    assert r["register_arg_explained"] == 1
    assert r["missing_stack_args"] == []


def test_suspect_clean_funcs_excluded():
    # suspect (线性扫描假阳性) 不进审计
    fns = [_fn("f_a", params="")]
    fp = _fp([{"name": "FUN_a", "stack_arg_bytes": 8, "suspect": True}])
    fp["suspect_funcs"] = fp["callee_clean_funcs"]
    r = P.abi_stack_arg_audit(fns, fp)
    assert r["callee_clean_total"] == 0
    assert r["missing_stack_args"] == []
