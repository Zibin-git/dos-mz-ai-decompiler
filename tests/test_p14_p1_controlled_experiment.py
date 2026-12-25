"""P1-5: 受控实验原型单测 (合成 MZ 场景 + 三种裁决 + BIOS 桩)."""
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _mz_exe(path: Path, text: bytes, exit_code: int = 1,
            int10: bool = False, int16: bool = False, int33: bool = False) -> Path:
    """构造最小 MZ: 写一条 INT21 AH=09 文本后 AH=4C 退出."""
    code = bytearray([
        0x8C, 0xC8, 0x8E, 0xD8,              # mov ax,cs; mov ds,ax
        0xBA, 0x40, 0x00,                    # mov dx,0x40 (image off = file off - hdr)
        0xB4, 0x09, 0xCD, 0x21,              # mov ah,09; int 21
    ])
    if int10:
        code += bytes([0xCD, 0x10])          # int 10 (视频桩)
    if int16:
        code += bytes([0xCD, 0x16])          # int 16 (键盘桩)
    if int33:
        code += bytes([0xCD, 0x33])          # int 33 (鼠标桩)
    code += bytes([0xB4, 0x4C, 0xB0, exit_code, 0xCD, 0x21])
    raw = bytearray(0x100)
    # magic, cblp, cp, crlc, cparhdr, minalloc, maxalloc, ss, sp,
    # csum, ip, cs, lfarlc, ovno
    struct.pack_into("<14H", raw, 0, 0x5A4D, 0x100, 1, 0, 4, 0, 0,
                     0, 0x100, 0, 0x00, 0, 0x40, 0)
    raw[0x40:0x40 + len(code)] = code
    raw[0x80:0x80 + len(text) + 1] = text + b"$"
    path.write_bytes(bytes(raw))
    return path


def test_p1_scenario_runs_int21_and_bios_stubs(tmp_path):
    pytest.importorskip("unicorn")
    from controlled_experiment import run_scenario

    exe = _mz_exe(tmp_path / "cp.exe", b"ALARM\r\n", exit_code=3,
                  int10=True, int16=True, int33=True)
    r = run_scenario(exe, "prog.exe /X", key_queue=b"A", alarm_image_offs=[0x02])
    assert r["out_text"] == "ALARM\r\n"
    assert r["exit"] == 3
    assert r["err"] is None
    assert r["reached_alarm"] == "0x2"
    assert r["int10"] == 1 and r["int16"] == 1
    assert r["int21"] == ["0922", "4C03"]   # AH=09 返回 AL='$'(0x22)


def test_p1_all_three_verdicts(tmp_path):
    pytest.importorskip("unicorn")
    from controlled_experiment import run_experiment

    orig_bad = _mz_exe(tmp_path / "orig_bad.exe", b"Invalid parameter - /X\r\n", 1)
    orig_ok = _mz_exe(tmp_path / "orig_ok.exe", b"ready\r\n", 0)
    shadow_bad = _mz_exe(tmp_path / "shadow_bad.exe", b"Invalid parameter - /X\r\n", 1)
    shadow_ok = _mz_exe(tmp_path / "shadow_ok.exe", b"ready\r\n", 0)
    scenarios = [{"id": f"S{i+1}", "cmdline": "prog.exe /X"} for i in range(3)]

    rep = run_experiment(orig_bad, shadow_bad, scenarios[:1], "Invalid parameter")
    assert rep["scenarios"][0]["verdict"] == "orig_reproduced_shadow_matched"

    rep = run_experiment(orig_bad, shadow_ok, scenarios[:1], "Invalid parameter")
    assert rep["scenarios"][0]["verdict"] == "orig_reproduced_shadow_missed"

    rep = run_experiment(orig_ok, shadow_bad, scenarios[:1], "Invalid parameter")
    assert rep["scenarios"][0]["verdict"] == "orig_eliminated"


def test_p1_original_is_authority_even_without_shadow(tmp_path):
    pytest.importorskip("unicorn")
    from controlled_experiment import run_experiment

    orig = _mz_exe(tmp_path / "orig.exe", b"Invalid parameter - /X\r\n", 1)
    rep = run_experiment(orig, None, [{"id": "S1", "cmdline": "prog.exe /X"}],
                         "Invalid parameter")
    s = rep["scenarios"][0]
    assert s["verdict"] == "orig_reproduced_shadow_missed"
    assert s["symptom_in_orig"] is True
    assert s["symptom_in_shadow"] is None
