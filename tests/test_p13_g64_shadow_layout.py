"""G64: 影子 DGROUP 段布局对齐到原版 MZ 段偏移 (通用规则)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def test_g64_dgroup_pad_bytes_only_moves_forward():
    assert P.dgroup_pad_bytes(0x17D4, 0x2259) == 0xA85 * 16
    assert P.dgroup_pad_bytes(0x2259, 0x2259) == 0
    assert P.dgroup_pad_bytes(0x3000, 0x2259) == 0
    assert P.dgroup_pad_bytes(None, 0x2259) == 0
    assert P.dgroup_pad_bytes(0x10, 0) == 0


def test_g64_emit_shadow_asm_pad_segment_precedes_dgroup():
    lay = {"init_bytes": b"\x00" * 16, "window": 0x100, "stack_top": 0x80}
    asm0 = P.emit_shadow_asm(lay, None, large_code=True, runtime_segs=True)
    assert "PAD_DGROUP" not in asm0
    asm = P.emit_shadow_asm(lay, None, large_code=True, runtime_segs=True,
                            pad_code_bytes=0xA850)
    assert asm.index("PAD_DGROUP segment") < asm.index("DGROUP group SHADOW")
    assert "    db 43088 dup (0)" in asm


def test_g64_link_shadow_aligned_dgroup_moves_dgroup_to_target(tmp_path):
    """真实 wasm+wlink: 前置 PAD 段须把 SHADOW/DGROUP 精确推到目标段.

    目标段偏移来自原版 Ghidra memory_blocks 的 dseg_off >> 4; 这里用合成
    最小影子工程验证「读 map → 补差 → 重链 → 收敛」规则本身, 不依赖样本.
    """
    if P.watcom_root() is None:
        import pytest
        pytest.skip("Open Watcom toolchain unavailable")
    csrc = tmp_path / "min.c"
    csrc.write_text(
        "unsigned short psp_seg, dgroup_seg, dos_flags;\n"
        "unsigned char psp_copy[256], env_copy[2048];\n"
        "long entry(void) { return 0; }\n",
        encoding="utf-8")
    cr = P.compile_cc(csrc, tmp_path, model="-mm", flags=["-s"])
    assert cr["obj"], cr.get("errors")
    lay = {"init_bytes": b"\x00" * 16, "window": 0x100, "stack_top": 0x80}
    res = P.link_shadow_aligned_dgroup(
        tmp_path, lay, None, [cr["obj"]], target_para=0x80,
        call_relocs=False, large_code=True, runtime_segs=True,
        library="clibm", model="-mm", cflags=["-s"])
    assert res["ok"], res["link"].get("tail", "")[-400:]
    assert res["align"]["aligned"] is True
    assert res["align"]["after_para"] == 0x80
    assert res["align"]["pad_bytes"] > 0
    assert res["map"]["shadow_off"] == 0
