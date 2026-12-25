"""P0-2: 状态级检查点比较器单测 (合成轨迹 + 隔离 Unicorn 实跑)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _cp(ordinal=1, **overrides):
    regs = {k: "0000" for k in ("AX", "BX", "CX", "DX", "SI", "DI",
                                "BP", "SP", "DS", "ES", "SS", "CS", "IP",
                                "DS_rel", "ES_rel", "SS_rel")}
    regs.update(overrides)
    return {"ordinal": ordinal, "site": "0x100", "regs": regs, "mem": {}}


def _trace(cps, writes=None, exit_code=None):
    return {"checkpoints": cps, "mem_writes": writes or [],
            "exit_code": exit_code, "dgroup_seg": "2A7B",
            "insns": 100, "done": False, "err": None}


def test_p0_equivalent_allows_layout_and_absolute_segment_diffs():
    from state_checkpoint_compare import compare_traces

    a = _trace([_cp(AX="4A7B", BX="FFFF", CX="7904", DS="0812", DS_rel="0000",
                    CS="21E6", IP="0190", SP="AD70")])
    b = _trace([_cp(AX="4A7B", BX="FFFF", CX="7904", DS="2A7B", DS_rel="0000",
                    CS="0822", IP="A3DA", SP="AD54")])
    rep = compare_traces(a, b)
    assert rep["verdict"] == "equivalent"
    assert rep["matched_checkpoints"] == 1
    assert not rep["checkpoints"][0]["diffs"]
    assert any(d["reg"] == "CS" for d in rep["checkpoints"][0]["layout_diffs"])


def test_p0_reports_register_diff_at_exact_ordinal():
    from state_checkpoint_compare import compare_traces

    orig = [_cp(i, AX="4A7B", CX="7904" if i == 4 else "0000") for i in range(1, 6)]
    recon = [_cp(i, AX="4A7B", CX="0004" if i == 4 else "0000") for i in range(1, 6)]
    rep = compare_traces(_trace(orig), _trace(recon))
    assert rep["verdict"] == "diverged"
    assert rep["matched_checkpoints"] == 4
    assert rep["first_divergence"]["ordinal"] == 4
    assert rep["checkpoints"][3]["diffs"] == [
        {"reg": "CX", "orig": "7904", "recon": "0004"}]


def test_p0_detects_memory_write_and_exit_code_diffs():
    from state_checkpoint_compare import compare_traces

    w1 = [{"ordinal": 1, "off": "0x76ec", "size": 2, "val": "CD70"}]
    w2 = [{"ordinal": 1, "off": "0x76ec", "size": 2, "val": "0000"}]
    a = _trace([_cp()], w1, exit_code=0)
    b = _trace([_cp()], w2, exit_code=15)
    rep = compare_traces(a, b)
    assert rep["verdict"] == "diverged"
    assert rep["mem_write_diffs"] == [
        {"ordinal": 1, "off": "0x76ec", "size": 2, "orig": "CD70", "recon": "0000"}]
    assert rep["exit_code"] == {"orig": 0, "recon": 15, "match": False}


def test_p0_capture_run_records_int21_regs_mem_and_exit(tmp_path):
    pytest.importorskip("unicorn")
    from state_checkpoint_compare import capture_run

    # mov ax,cs; mov ds,ax; mov ax,0x1234; mov [0x7600],ax;
    # mov ah,0x4c; mov al,0x07; int 0x21
    code = bytes([
        0x8C, 0xC8, 0x8E, 0xD8,
        0xB8, 0x34, 0x12,
        0xA3, 0x00, 0x76,
        0xB4, 0x4C, 0xB0, 0x07,
        0xCD, 0x21,
    ])
    raw = bytearray(0x80)
    raw[0:2] = b"MZ"
    raw[2:4] = (0x80).to_bytes(2, "little")   # cblp: imagelen = 0x80 - 0x40 = 0x40
    raw[4:6] = (1).to_bytes(2, "little")      # cp
    raw[8:10] = (4).to_bytes(2, "little")     # cparhdr = 4 段 = 64B
    raw[64:64 + len(code)] = code
    exe = tmp_path / "cp.exe"
    exe.write_bytes(bytes(raw))

    r = capture_run(exe, mem_ranges=[(0x7600, 0x7602)], mem_reads=[0x7600])
    assert len(r["checkpoints"]) == 1
    cp = r["checkpoints"][0]
    assert cp["regs"]["AX"] == "4C07"
    assert cp["mem"]["0x7600"] == "1234"
    assert r["exit_code"] == 7
    assert any(w["off"] == "0x7600" and w["val"] == "1234"
               for w in r["mem_writes"])
