"""P13-G32: ARL 扩展修复动作 (多几只手) + 细尺 (第一处差异) 的单元测试."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "analysis"), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import adaptive_reverse_loop as arl  # noqa: E402
import p9_generate as pg  # noqa: E402
import rerun_parity as rp  # noqa: E402


# ------------------------------------------------------------ 细尺: 第一处差异
def test_first_diff_identical_byte_and_length():
    d = arl.first_diff(b"abc", b"abc")
    assert d["kind"] == "identical" and d["index"] is None and d["prefix"] == 3

    d = arl.first_diff(b"abcdef", b"abcXef")
    assert d["kind"] == "byte" and d["index"] == 3
    assert d["orig_byte"] == ord("d") and d["recon_byte"] == ord("X")

    d = arl.first_diff(b"abcdef", b"abc")
    assert d["kind"] == "length" and d["index"] == 3
    assert d["orig_byte"] == ord("d") and d["recon_byte"] is None

    d = arl.first_diff(b"", b"x")
    assert d["kind"] == "length" and d["index"] == 0


def test_trace_signature_and_first_seq_diff():
    o = {"intrs": [{"ah": 0x4A}, {"ah": 0x30}, {"ah": 0x63}]}
    r = {"intrs": [{"ah": 0x4A}, {"ah": 0x30}, {"ah": 0x00}]}
    so, sr = arl.trace_signature(o), arl.trace_signature(r)
    assert so == ["4a", "30", "63"] and sr == ["4a", "30", "00"]
    td = arl.first_seq_diff(so, sr)
    assert td["index"] == 2 and td["orig"] == "63" and td["recon"] == "00"
    assert arl.trace_similarity(so, sr) == 2 / 3
    assert arl.trace_signature({}) is None          # 引擎无轨迹 → 不参与打分


def test_scene_fitness_reports_first_diff_and_trace_gradient():
    orig = {"out": b"hello world", "exit": 0, "done": "exit",
            "intrs": [{"ah": 0x4A}, {"ah": 0x30}, {"ah": 0x63}, {"ah": 0x19}]}
    # 重建版输出为空但中断序列走到第 3 步 → 应有梯度, 且指出输出第一处差异
    recon = {"out": b"", "exit": 0, "done": "exit",
             "intrs": [{"ah": 0x4A}, {"ah": 0x30}, {"ah": 0x63}, {"ah": 0x00}]}
    f = arl.scene_fitness(orig, recon)
    assert f["first_diff"]["index"] == 0 and f["first_diff"]["kind"] == "length"
    assert f["trace"]["first_diff"]["index"] == 3
    assert f["trace"]["sim"] == 0.75
    # value = 0.50*0 + 0.15*1 + 0.05*1 + 0.30*0.75
    assert abs(f["value"] - 0.425) < 1e-6
    text = arl.divergence_text(f)
    assert "out diverges at byte 0" in text and "int21 diverges at step 3" in text
    # 同样数据但引擎没记录轨迹 → 退回旧权重, 不因缺轨迹扣分
    f2 = arl.scene_fitness({k: v for k, v in orig.items() if k != "intrs"},
                           {k: v for k, v in recon.items() if k != "intrs"})
    assert abs(f2["value"] - 0.35) < 1e-6 and f2["trace"] is None


def test_int21_trace_parser_from_dosboxx_log(tmp_path):
    log = tmp_path / "trace.log"
    log.write_text(
        "  1 DEBUG DOSMISC:Executing interrupt 21, ah=4a, al=0\n"
        "  2 DEBUG DOSMISC:Executing interrupt 21, ah=30, al=0\n"
        "  3 DEBUG DOSMISC:Executing interrupt 21, ah=9, al=0\n"
        "  4 DEBUG DOSMISC:Executing interrupt 21, ah=4c, al=7\n", encoding="utf-8")
    seq = rp.int21_seq_from_trace(log)
    assert [e["ah"] for e in seq] == [0x4A, 0x30, 0x09, 0x4C]
    assert seq[-1]["al"] == 7
    assert rp.int21_seq_from_trace(tmp_path / "missing.log") == []


# ------------------------------------------------------ 多几只手: 修复动作
def test_postprocess_locals_zero_init_and_volatile():
    body = ("{\n  undefined1 local_12;\n  undefined2 local_20[4];\n"
            "  byte *local_1a;\n  local_12 = 2;\n}")
    z = pg.postprocess_locals(body, zero_init=True)
    assert "undefined1 local_12 = 0;" in z
    assert "undefined2 local_20[4];" in z          # 数组不强行初始化
    assert "byte *local_1a = 0;" in z
    v = pg.postprocess_locals(body, volatile=True)
    assert "volatile undefined1 local_12;" in v
    assert "volatile byte *local_1a;" in v
    assert "local_12 = 2;" in v
    assert pg.postprocess_locals(body) == body


def _export_with_frame():
    return {"functions": [
        {"name": "FUN_1000_1000", "entry": "0x10000", "size": 24, "isThunk": False,
         "signature": "undefined FUN_1000_1000(void)",
         "pseudocode": ("undefined FUN_1000_1000(void)\n{\n"
                        "  undefined1 local_12;\n  undefined1 local_10;\n"
                        "  touch(&local_10);\n  return;\n}")},
        {"name": "entry", "entry": "0x10018", "size": 8, "isThunk": False,
         "signature": "undefined entry(void)",
         "pseudocode": "undefined entry(void)\n{\n  FUN_1000_1000();\n  return;\n}"},
    ], "compiler_fingerprint": {"conclusion": {"compiler": "unknown", "confidence": "low"},
                                "abi_decision": None}}


def test_build_reports_frame_functions_and_new_hints(tmp_path):
    exp = tmp_path / "export.json"
    exp.write_text(json.dumps(_export_with_frame()), encoding="utf-8")
    out = tmp_path / "a" / "recon.c"
    r = pg.build(str(exp), str(out), max_rounds=1,
                 hints={"zero_init_locals": True, "volatile_locals": ["f_1000"]})
    assert "f_1000" in r["frame_functions"]
    assert r["applied_hints"]["zero_init_locals"] is True
    assert r["applied_hints"]["volatile_locals"] == ["f_1000"]
    text = out.read_text(encoding="utf-8")
    assert "volatile undefined1 local_12;" in text

    out2 = tmp_path / "b" / "recon.c"
    r2 = pg.build(str(exp), str(out2), max_rounds=1, hints={"zero_init_locals": True})
    text2 = out2.read_text(encoding="utf-8")
    assert "undefined1 local_12 = 0;" in text2
    assert r2["applied_hints"]["volatile_locals"] == []


def test_build_structure_hints_are_reported(tmp_path):
    exp = tmp_path / "export.json"
    exp.write_text(json.dumps(_export_with_frame()), encoding="utf-8")
    r = pg.build(str(exp), str(tmp_path / "c" / "recon.c"), max_rounds=1,
                 hints={"prune": True, "drop_data_funcs": True, "entry_from_jmp": True})
    st = r["applied_hints"]["structure"]
    assert st["prune"] is True and st["drop_data_funcs"] is True
    assert st["entry_from_jmp"] is True


def test_candidates_symptom_ordering_with_new_ops():
    report = {"loose_params": ["f_a"], "stubbed": ["f_b"],
              "frame_functions": ["f_c"], "roots": {"effective_roots": ["entry"]},
              "segments": [{"seg": "B0"}], "entry": {"followed_jmp": False},
              "applied_hints": {"structure": {}}}
    zero = [c[0] for c in arl.AdaptiveReverseLoop.candidates(
        report, recon_outputs_zero=True)]
    assert zero[0].startswith("unstub:") and "volatile:f_c" in zero
    bad = [c[0] for c in arl.AdaptiveReverseLoop.candidates(
        report, compile_ok=False)]
    assert "prune" in bad[:2]            # 编译失败优先整程序结构动作
    assert "volatile:f_c" not in bad[:2]


def test_arL_run_records_first_diff_in_trail(tmp_path):
    # 不需要真实 exe: 用 monkeypatch 替换 evaluate, 检查 trail 记录第一处差异摘要
    scen = [{"name": "s", "cmdline": "prog.exe", "input_files": {}}]
    loop = arl.AdaptiveReverseLoop(str(tmp_path / "orig.exe"),
                                   str(tmp_path / "gh.json"), scen,
                                   str(tmp_path / "work"), engine="dos_vm")
    import types
    orig = {"out": b"hello", "exit": 0, "done": "exit", "intrs": [{"ah": 1}, {"ah": 2}]}
    calls = {"n": 0}

    def fake_eval(hints, tag):
        calls["n"] += 1
        rec = {"out": b"hel" if hints.get("zero_init_locals") else b"",
               "exit": 0, "done": "exit", "intrs": [{"ah": 1}, {"ah": 0}]}
        f = arl.scene_fitness(orig, rec)
        return {"tag": tag, "hints": dict(hints), "compile_ok": True,
                "fitness": f["value"], "parity": False,
                "scenes": {"s": f}, "report": str(tmp_path / "missing_report.json")}

    loop._orig_runs = {"s": orig}
    loop.evaluate = fake_eval  # type: ignore[method-assign]
    res = loop.run(max_iters=1, candidates_per_iter=20)
    assert res["trail"][0]["tag"] == "iter0_base"
    serialized = json.dumps(res, ensure_ascii=False)
    assert "first_diff" in serialized or "out diverges at byte 0" in serialized
    assert "baseline_diffs" in res
    assert any("zerolocals" == t["label"] for t in res["trail"][1]["all_tried"])
