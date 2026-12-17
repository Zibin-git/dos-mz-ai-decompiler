"""P13-G29: 无源码自适应逆向闭环 (ARL) + 生成器旋钮的单元测试.

核心断言: 闭环的输入契约里**没有源码**, 只在机器码导出 + 真机双跑差异上工作.
所有测试离线 (不跑 Ghidra / 不跑 wcc), 保证 CI 可重复.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "analysis"), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import adaptive_reverse_loop as arl  # noqa: E402
import p9_generate as pg  # noqa: E402


# ---------------------------------------------------------------- fitness
def test_byte_similarity_identical_and_edges():
    assert arl.byte_similarity(b"", b"") == 1.0
    assert arl.byte_similarity(b"abc", b"abc") == 1.0
    assert arl.byte_similarity(b"abc", b"") == 0.0
    assert arl.byte_similarity(b"", b"abc") == 0.0
    assert 0.0 < arl.byte_similarity(b"abcdef", b"abcxyz") < 1.0


def test_byte_similarity_prefix_stronger_than_lcs():
    # 公共前缀很长但尾部不同: 前缀比应占主导 (locate 首个偏差位置).
    a, b = b"X" * 100 + b"a", b"X" * 100 + b"b"
    sim = arl.byte_similarity(a, b)
    assert sim > 0.9
    assert sim < 1.0


def test_scene_fitness_weights():
    orig = {"out": b"hello", "exit": 0, "done": "exit"}
    recon = {"out": b"hello", "exit": 0, "done": "exit"}
    f = arl.scene_fitness(orig, recon)
    assert f["value"] == 1.0
    assert f["exit_ok"] and f["done_ok"]
    # 输出对但退出码错: 丢 0.25
    recon_bad = {"out": b"hello", "exit": 1, "done": "exit"}
    f2 = arl.scene_fitness(orig, recon_bad)
    assert abs(f2["value"] - 0.75) < 1e-6
    assert not f2["exit_ok"]


def test_check_parity_all_three():
    o = {"out": b"abc", "exit": 0}
    assert arl._check_parity(o, {"out": b"abc", "exit": 0})
    assert not arl._check_parity(o, {"out": b"abd", "exit": 0})
    assert not arl._check_parity(o, {"out": b"abc", "exit": 1})


# ---------------------------------------------------------------- 场景解析
def test_load_scenarios_with_escapes(tmp_path):
    p = tmp_path / "sc.json"
    p.write_text(json.dumps({"scenarios": [
        {"name": "hit", "cmdline": "prog.exe X DATA.TXT > out.txt",
         "input_files": {"DATA.TXT": "a\\r\\nb\\n"}},
    ]}), encoding="utf-8")
    sc = arl.load_scenarios(p)
    assert sc[0]["input_files"]["DATA.TXT"] == b"a\r\nb\n"


# ---------------------------------------------------------------- 无源码契约
def test_arl_rejects_source_dir_inputs(tmp_path):
    # 契约守门: 即便有人误把 src/ 路径塞进来, 也必须被拒绝.
    with pytest.raises(AssertionError):
        arl.AdaptiveReverseLoop(
            "samples/oss/find/src/find.c", "x.json",
            [{"name": "x", "cmdline": "prog.exe", "input_files": {}}],
            str(tmp_path / "work"))


def test_arl_module_has_no_source_read(tmp_path):
    # 静态检查: 源码模块里不出现 samples/.../src 读取.
    text = (ROOT / "analysis" / "adaptive_reverse_loop.py").read_text(encoding="utf-8")
    assert "src/find" not in text
    assert "/src/" not in text.replace("禁止源码输入", "")


# ---------------------------------------------------------------- 旋钮合并 & 候选
def test_merge_hints_unions_lists():
    m = arl._merge_hints({"force_unloose": ["f_a"]},
                         {"force_unloose": ["f_b"], "abi_override": {"x": 1}})
    assert m["force_unloose"] == ["f_a", "f_b"]
    assert m["abi_override"] == {"x": 1}


def test_candidates_are_single_variable_and_generic():
    report = {"loose_params": ["f_a", "f_b"], "stubbed": ["f_c"],
              "frame_functions": ["f_d"], "roots": {"effective_roots": ["entry"]},
              "segments": [{"seg": "B0"}], "entry": {"followed_jmp": False},
              "applied_hints": {"structure": {}}}
    cands = arl.AdaptiveReverseLoop.candidates(report)
    labels = [c[0] for c in cands]
    assert any(l == "unloose:f_a" for l in labels)
    assert any(l == "unstub:f_c" for l in labels)
    assert any(l == "volatile:f_d" for l in labels)      # G32 新修复动作
    assert any(l == "zerolocals" for l in labels)
    assert any(l == "prune" for l in labels)
    # 每个候选只带一个旋钮 key (单变量, 便于归因); list 值只含 1 个元素
    for label, knob in cands:
        assert isinstance(knob, dict) and len(knob) == 1
        v = list(knob.values())[0]
        if isinstance(v, list):
            assert len(v) == 1


def test_selftest_smoke():
    assert arl._selftest_smoke()


def test_default_engine_is_real_dosboxx_with_vm_fallback():
    """真机对比为主力: auto 解析为 dosbox-x, 可显式降到 dos_vm."""
    assert arl.rp._resolve_capture_engine(None) in ("dosbox-x", "dos_vm")
    # 本环境 dosbox-x 实测可用时默认应为 dosbox-x
    if arl.rp.dosboxx_runner.dosboxx_available():
        assert arl.rp._resolve_capture_engine(None) == "dosbox-x"
    assert arl.rp._resolve_capture_engine("dos_vm") == "dos_vm"


# ---------------------------------------------------------------- build 旋钮
def _tiny_export():
    """最小 Ghidra 导出: 一个 entry 函数, 无断言之外的依赖."""
    return {"functions": [
        {"name": "entry", "entry": "0x10000", "size": 8, "isThunk": False,
         "signature": "undefined entry(void)", "pseudocode": "undefined entry(void){ return 0; }"},
    ], "compiler_fingerprint": {"conclusion": {"compiler": "unknown", "confidence": "low"},
                               "abi_decision": None}}


def test_build_accepts_hints_and_reports_applied(tmp_path):
    exp = tmp_path / "export.json"
    exp.write_text(json.dumps(_tiny_export()), encoding="utf-8")
    out = tmp_path / "a" / "recon.c"
    r = pg.build(str(exp), str(out), hints={
        "force_unloose": ["entry"], "force_stub": ["entry"],
    }, max_rounds=2)
    assert "applied_hints" in r
    assert set(r["applied_hints"]) >= {"force_unloose", "force_stub",
                                       "force_loose", "force_unstub", "abi_override"}
    # build 仍产出可编译或明确编译状态 (不因 hints 崩溃)
    assert isinstance(r["compile_ok"], bool)


def test_build_hints_backward_compatible(tmp_path):
    # 不传 hints 与传空 hints 行为一致 (老调用方不受影响).
    exp = tmp_path / "export.json"
    exp.write_text(json.dumps(_tiny_export()), encoding="utf-8")
    r0 = pg.build(str(exp), str(tmp_path / "b0" / "recon.c"), max_rounds=2)
    r1 = pg.build(str(exp), str(tmp_path / "b1" / "recon.c"), max_rounds=2, hints={})
    assert r0["compile_ok"] == r1["compile_ok"]


def test_emit_c_dedups_param_name_local_decls():
    """G29: 形参名与 body 内同名局部声明冲突 → emit 只保留外层一份 (修 E1034)."""
    fn = {"orig": "FUN_x", "name": "f_x", "ret": "long", "params": "byte * param_1",
          "body": "{\n  byte * param_1;\n  f_y(param_1);\n  return;\n}",
          "loose": False}
    text = pg.emit_c([fn, {"orig": "FUN_y", "name": "f_y", "ret": "long",
                           "params": "byte *param_1", "body": "{ return; }",
                           "loose": False}],
                     ["f_x", "f_y"], {}, set(), None, None)
    # 取 f_x 的**定义块** (带 `{`), 不是开头的函数原型声明行
    m = re.search(r"long f_x\(byte \*\s*param_1\)\s*\{.*?\n\}", text, re.S)
    assert m, text[:500]
    defbody = m.group(0)
    assert not re.search(r"\bparam_1\s*;", defbody)
    assert "f_y(param_1)" in defbody


def test_emit_c_loose_dedups_existing_decls():
    """loose 函数: body 已声明的形参名局部变量不重复生成 (E1034)."""
    fn = {"orig": "FUN_x", "name": "f_x", "ret": "long", "params": "uint param_1,uint param_2",
          "body": "{\n  undefined2 param_1;\n  return param_1;\n}", "loose": True}
    text = pg.emit_c([fn], ["f_x"], {}, set(), None, None)
    m = re.search(r"long f_x\(\)\s*\{.*?\n\}", text, re.S)
    assert m, text[:500]
    defbody = m.group(0)
    # params_as_locals 给的是 uint param_1 / uint param_2, 旧的 undefined2 param_1 被剔除
    assert "undefined2 param_1;" not in defbody
    assert "uint param_1;" in defbody
    assert "uint param_2;" in defbody
