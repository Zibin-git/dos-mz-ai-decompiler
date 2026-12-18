"""P13-G42: hw_trace_forensics 三处修复单测.

覆盖: COM 支持 / 通用端口降级 / 32 位 I/O 前缀. 全部用合成字节, 不依赖外部样本.
"""
import struct

from tools.hw_trace_forensics import scan_exe_io, COMMON_PORTS


def _mz(code: bytes) -> bytes:
    """最小 MZ: 头 512B + 装载模块 code, CS:IP=0:0."""
    hdr = bytearray(512)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 2, 0)      # e_cblp=0 -> 整页
    struct.pack_into("<H", hdr, 4, 2)      # e_cp=2 页 = 1024B 镜像
    struct.pack_into("<H", hdr, 8, 0)      # 重定位项数 0
    struct.pack_into("<H", hdr, 0x0C, 0x20)  # 头段 0x20 = 512B
    return bytes(hdr) + code + bytes(512 - len(code))


def test_g42_com_file_supported(tmp_path):
    """COM 无 MZ 头也能扫: out 0x70 / in 0x71 (CMOS) 应识别为强信号."""
    # out 0x70, al ; in al, 0x71
    com = bytes([0xE6, 0x70, 0xE4, 0x71, 0xC3])
    p = tmp_path / "cmos.com"
    p.write_bytes(com)
    r = scan_exe_io(p)
    assert r["file_kind"] == "com"
    strong_ports = {h["port"] for h in r["std_port_hits"]}
    assert 0x70 in strong_ports and 0x71 in strong_ports


def test_g42_common_ports_demoted(tmp_path):
    """通用端口 (0x40 PIT / 0x61 speaker) 不算强信号, 只记 common."""
    code = bytes([0xE6, 0x40, 0xE6, 0x61, 0xE6, 0x70, 0xC3])
    p = tmp_path / "mix.exe"
    p.write_bytes(_mz(code))
    r = scan_exe_io(p)
    strong_ports = {h["port"] for h in r["std_port_hits"]}
    assert 0x70 in strong_ports              # CMOS = 真强信号
    assert 0x40 not in strong_ports          # PIT 已降级
    assert 0x61 not in strong_ports
    assert r["common_port_count"] >= 2
    assert 0x40 in COMMON_PORTS and 0x61 in COMMON_PORTS


def test_g42_prefix66_detected(tmp_path):
    """66 前缀的 32 位 I/O (66 E5 imm8) 应被标注 prefix66 + width=dword."""
    # 66 E5 F0 = in eax, 0xf0 ; 66 E7 70 = out 0x70, eax
    code = bytes([0x66, 0xE5, 0xF0, 0x66, 0xE7, 0x70, 0xC3])
    p = tmp_path / "p66.exe"
    p.write_bytes(_mz(code))
    r = scan_exe_io(p)
    assert r["prefix66_count"] >= 1
    p66 = [h for h in r["candidates"] if h.get("prefix66")]
    assert p66
    assert all(h["width"] == "dword" for h in p66)
    # out 0x70 (CMOS) 即使带 66 前缀仍应是强信号
    assert any(h.get("port") == 0x70 and h["confidence"] == "high" for h in p66)
