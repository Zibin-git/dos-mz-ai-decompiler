"""MZ (DOS) 可执行文件头解析器 —— M1 静态预处理第一步.

DOS MZ 头偏移参考 (DOS 2.0+ 标准 28 字节头):
  0x00 magic 'MZ'      0x02 e_cblp (最后页字节数)   0x04 e_cp  (总页数, 512B/页)
  0x08 e_crlc (重定位项数)  0x0A e_cparhdr (头段落数, 16B/段)  0x0C/0E min/max alloc
  0x10 e_ss  0x12 e_sp  0x14 e_csum  0x16 e_ip  0x18 e_cs  0x1A e_lfarlc  0x1C e_ovno
"""
from __future__ import annotations

import hashlib
import math
import struct
from pathlib import Path

HEADER_FMT = "<2s13H"  # magic + 13 个 uint16
HEADER_SIZE = 28


def is_mz(data: bytes) -> bool:
    return len(data) >= HEADER_SIZE and data[:2] == b"MZ"


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in freq if c), 3)


def parse_mz(data: bytes) -> dict:
    """解析 MZ 头, 返回结构化信息. 非法文件抛 ValueError."""
    if not is_mz(data):
        raise ValueError("不是有效的 DOS MZ 可执行文件 (缺少 'MZ' 签名)")

    (magic, e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc,
     e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno) = struct.unpack_from(HEADER_FMT, data, 0)

    header_size = e_cparhdr * 16          # 头大小(字节)
    load_off = header_size                # 装载模块起始 = 头之后
    if e_cblp == 0:                       # 兼容 e_cblp==0 表示整 512 页
        file_img_size = e_cp * 512
    else:
        file_img_size = (e_cp - 1) * 512 + e_cblp
    load_size = max(0, min(file_img_size, len(data)) - load_off)
    load_module = data[load_off:load_off + load_size]

    # 重定位表 (e_lfarlc=0 视为 0x1E 兼容旧格式)
    reloc_off = e_lfarlc if e_lfarlc else 0x1E
    relocations = []
    # 全量读取: 旧版截断到 1024, 会让大程序(edit 1637 条)的段表恢复失真 (P12-B1)
    for i in range(e_crlc):
        # 标准 MZ 条目字节序: offset(2B) 在前, segment(2B) 在后
        # (DOSBox-X host_readd 小端后 RealSeg=高16位/RealOff=低16位 实证)
        off, seg = struct.unpack_from("<2H", data, reloc_off + i * 4)
        relocations.append({"seg": seg, "off": off, "linear": seg * 16 + off})

    # 简单加壳启发: 装载模块高熵 且 头大小异常小/入口在极前
    packed_hint = load_size > 0 and _entropy(load_module) > 7.2

    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_size": len(data),
        "header_size": header_size,
        "load_module": {"offset": load_off, "size": load_size, "entropy": _entropy(load_module)},
        "image_size": file_img_size,
        "entry": {"seg": e_cs, "ip": e_ip},
        "stack": {"seg": e_ss, "sp": e_sp},
        "min_alloc_para": e_minalloc,
        "max_alloc_para": e_maxalloc,
        "checksum": e_csum,
        "overlay_no": e_ovno,
        "relocation_count": e_crlc,
        "reloc_offset": reloc_off,
        "relocations": relocations,
        "packed_hint": packed_hint,
        "truncated": len(data) < file_img_size,
    }


def parse_file(path: str | Path) -> dict:
    return parse_mz(Path(path).read_bytes())


if __name__ == "__main__":
    import sys, json
    print(json.dumps(parse_file(sys.argv[1]), indent=2, ensure_ascii=False))
