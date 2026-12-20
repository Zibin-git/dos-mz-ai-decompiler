"""P13 真机双跑字节对齐诊断 (tools/dual_run_align.py) 单测.

不依赖外部 DOSBox-X (沙箱拦截), 用进程内 Unicorn + 合成 trace 测纯函数逻辑,
并对真实 find.exe 做一次冒烟验证轨迹捕获可用。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import dual_run_align as dra  # noqa: E402


def _trace(pairs):
    """[(bytes, cs, ip), ...] -> trace dict list."""
    return [{"n": i, "bytes": b, "cs": cs, "ip": ip}
            for i, (b, cs, ip) in enumerate(pairs)]


def test_first_byte_divergence_aligned():
    t = _trace([("eb35", 1, 0), ("fb", 1, 2), ("b97b2a", 1, 3)])
    d = dra.first_byte_divergence({"trace": t}, {"trace": t})
    assert d["aligned"] is True
    assert d["compared"] == 3


def test_first_byte_divergence_finds_first_diff():
    o = _trace([("eb35", 1, 0), ("fb", 1, 2), ("b97b2a", 1, 3)])
    r = _trace([("eb35", 9, 0), ("fb", 9, 2), ("b95126", 9, 3)])
    d = dra.first_byte_divergence({"trace": o}, {"trace": r})
    assert d["aligned"] is False
    assert d["index"] == 2
    assert d["orig"]["bytes"] == "b97b2a"
    assert d["recon"]["bytes"] == "b95126"
    # CS:IP 不同不影响对齐键 (执行序号)
    assert d["orig"]["cs"] != d["recon"]["cs"]


def test_first_byte_divergence_length_mismatch():
    o = _trace([("eb35", 1, 0)])
    r = _trace([("eb35", 1, 0), ("fb", 1, 2)])
    d = dra.first_byte_divergence({"trace": o}, {"trace": r})
    assert d["aligned"] is False
    assert d["reason"] == "trace_length_differs"
    assert d["index"] == 1


def test_int21_divergence_aligned_and_diverged():
    seq = [{"ah": 0x4A, "al": 0x12}, {"ah": 0x30, "al": 0x00}]
    assert dra.int21_divergence({"int21_seq": seq},
                                {"int21_seq": seq})["aligned"] is True
    more = seq + [{"ah": 0x35, "al": 0x02}]
    d = dra.int21_divergence({"int21_seq": seq}, {"int21_seq": more})
    assert d["aligned"] is False
    assert d["reason"] == "seq_length_differs"


def test_trace_dosvm_captures_real_machine_code():
    exe = ROOT / "samples/oss/find/bin/find.exe"
    if not exe.exists() or not dra._HAS_UC:
        pytest.skip("find.exe 或 unicorn 不可用")
    vm = dra.TraceDosVM(trace_limit=2000)
    r = vm.run_traced(str(exe), max_insn=2000)
    assert r["entry"]["ip"] >= 0
    assert len(r["trace"]) > 0
    first = r["trace"][0]
    assert isinstance(first["bytes"], str)
    assert len(first["bytes"]) >= 2  # 至少 1 字节机器码 (hex)
    assert r["insn_count"] >= len(r["trace"])


def test_align_pair_reports_three_layers():
    exe = ROOT / "samples/oss/find/bin/find.exe"
    if not exe.exists() or not dra._HAS_UC:
        pytest.skip("find.exe 或 unicorn 不可用")
    # 同一 exe 对自身: 机器码层必须 aligned, 健康层不崩溃
    res = dra.align_pair(str(exe), str(exe), max_insn=800, trace_limit=800)
    assert res["layers"]["L1_machine_code_bytes"] == "aligned"
    assert res["layers"]["L3_execution_health"] != "recon_crashed"
    assert "boundary" in res and "半虚拟" in res["boundary"]
