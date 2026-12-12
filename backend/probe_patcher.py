"""MZ stub 探针补丁器 (M4.5 地址级函数命中).

原理: DOSBox-X int21 日志无 CS:IP, 无法做地址级命中. 本模块给被测 exe
打补丁: 在每个函数入口写 3 字节 near jmp 跳到段尾追加的探针 stub, stub
先发一次可观测的标记调用 INT 21h AH=30h AL=函数索引 (取 DOS 版本号,
只读无副作用; 实测 AH=F0h 等未知功能号会挂死 DOS 内核, 必须用已知功能号),
再执行被覆盖的原指令并跳回. 动态 trace 中 AH=30h+AL=idx 即该函数被真实
执行的地址级证据.

安全约束 (全部满足才补丁, 否则该函数跳过并记录原因):
- 单段模型: e_cs==0 且装载模块 <= 64KB - 余量 (near jmp 可达)
- 入口前缀存在指令边界对齐的 3..6 字节组, 组内无控制转移 (J*/CALL/RET/INT/HLT/LOOP)
- 组内不含重定位指针 (搬移会丢失段基址修正)
- 标记调用前后 push/pop AX 完整保存现场 (DOS 返回码不污染程序 AX)

v1 局限: 仅覆盖入口位于装载段 (e_cs==0 对应段) 的函数; 多段模型需
重定位扩展 (M5+). 补丁只作用于探针副本, 原 exe 不动.
"""
from __future__ import annotations

import struct

MARKER_AH = 0x30
MAX_FUNCS = 64          # AL 只有 1 字节, 最多 255; 保守取 64
MAX_ORIG_BYTES = 6
UNSAFE_MNEM_PREFIXES = ("J", "CALL", "RET", "IRET", "INT", "HLT", "LOOP", "LEAVE", "ENTER")


def _safe_group(probe: dict) -> int | None:
    """入口前缀里找指令边界对齐且全部安全的 n (>=3), 返回字节数或 None."""
    lens = probe.get("lens") or []
    mnems = probe.get("mnems") or []
    total = 0
    for i, l in enumerate(lens[:3]):
        total += int(l)
        m = (mnems[i] if i < len(mnems) else "").upper()
        if any(m.startswith(p) for p in UNSAFE_MNEM_PREFIXES):
            return None
        if total >= 3:
            return total if total <= MAX_ORIG_BYTES else None
    return None


def patch_probe(exe_bytes: bytes, mz_info: dict, functions: list[dict],
                load_base: int) -> tuple[bytes, dict]:
    """给 exe 打探针补丁. 返回 (补丁后字节, probe_map).

    probe_map: {idx(1-based): {function, entry_off, patch_len, orig_bytes,
    stub_off}}, 外加 marker_ah/count/skipped/probe_applied.
    """
    header = bytearray(exe_bytes[:mz_info["header_size"]])
    load = bytearray(exe_bytes[mz_info["load_module"]["offset"]:
                               mz_info["load_module"]["offset"] + mz_info["load_module"]["size"]])
    e_cs = mz_info["entry"]["seg"]
    relocations = mz_info.get("relocations", [])
    reloc_linears = {r["linear"] for r in relocations}

    skipped: list[dict] = []
    if e_cs != 0:
        return exe_bytes, {"probe_applied": False, "count": 0, "skipped":
                           [{"reason": f"多段模型 (e_cs=0x{e_cs:x}), v1 探针仅支持单段"}]}
    if len(load) > 0xFC00 - 64:
        return exe_bytes, {"probe_applied": False, "count": 0, "skipped":
                           [{"reason": "装载模块过大, 段尾无 stub 空间"}]}

    probe_map: dict = {"marker_ah": MARKER_AH, "skipped": skipped}
    stubs = bytearray()
    idx = 0

    for f in functions[:MAX_FUNCS]:
        try:
            entry_off = int(f["entry"], 16) - load_base
        except (KeyError, ValueError, TypeError):
            continue
        if not (0 <= entry_off < len(load)):
            skipped.append({"function": f.get("name"), "reason": "入口不在装载模块内"})
            continue
        probe = f.get("probe") or {}
        n = _safe_group(probe)
        if n is None:
            skipped.append({"function": f.get("name"), "reason": "入口指令组不可安全搬移"})
            continue
        if any(entry_off <= r < entry_off + n for r in reloc_linears):
            skipped.append({"function": f.get("name"), "reason": "入口组含重定位指针"})
            continue

        idx += 1
        stub_off = len(load) + len(stubs)
        orig = bytes(load[entry_off:entry_off + n])

        # 入口补丁: E9 rel16 -> stub
        rel = (stub_off - (entry_off + 3)) & 0xFFFF
        load[entry_off:entry_off + 3] = struct.pack("<BH", 0xE9, rel)

        # stub: push ax; mov ax, (30h<<8)|idx -> AH=30h AL=idx; int 21h; pop ax; <orig n>; jmp rel16 back
        # 注意 x86 imm16 小端: 高字节=AH, 低字节=AL (此前写反导致 AH=01h 等键盘挂死)
        stub = bytearray()
        stub += b"\x50"                                   # push ax
        stub += struct.pack("<BH", 0xB8, (MARKER_AH << 8) | idx)  # mov ax, marker
        stub += b"\xCD\x21"                               # int 21h
        stub += b"\x58"                                   # pop ax
        stub += orig                                      # 原指令
        back = ((entry_off + n) - (stub_off + len(stub) + 3)) & 0xFFFF
        stub += struct.pack("<BH", 0xE9, back)
        stubs += stub

        probe_map[str(idx)] = {"function": f.get("name"), "entry": f.get("entry"),
                               "entry_off": entry_off, "patch_len": n,
                               "orig_bytes": orig.hex(), "stub_off": stub_off}

    if idx == 0:
        skipped.append({"reason": "无可补丁函数"})
        probe_map["probe_applied"] = False
        return exe_bytes, probe_map

    # 装载模块扩容: 头 + 原 load + stubs, 重算 e_cblp/e_cp
    new_load = bytes(load) + bytes(stubs)
    total = mz_info["header_size"] + len(new_load)
    e_cblp = total % 512 or 512
    e_cp = (total + 511) // 512
    struct.pack_into("<H", header, 0x02, e_cblp)
    struct.pack_into("<H", header, 0x04, e_cp)

    probe_map["probe_applied"] = True
    probe_map["count"] = idx
    probe_map["stub_region_off"] = len(load)
    return bytes(header) + new_load, probe_map


def apply_probe(exe_path, out_path, ghidra_json: dict, mz_info: dict) -> dict:
    """读 exe + ghidra 导出, 打补丁并写出; 返回 probe_map."""
    from pathlib import Path
    exe_path, out_path = Path(exe_path), Path(out_path)
    data = exe_path.read_bytes()
    prog = ghidra_json.get("program") or {}
    try:
        load_base = int(str(prog.get("load_base") or prog.get("image_base") or "0x10000"), 16)
    except ValueError:
        load_base = 0x10000
    patched, probe_map = patch_probe(data, mz_info,
                                     ghidra_json.get("functions", []), load_base)
    out_path.write_bytes(patched)
    return probe_map


if __name__ == "__main__":
    import json
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    exe = Path(sys.argv[1])
    gh = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    out = Path(sys.argv[3]) if len(sys.argv) > 3 else exe.with_suffix(".probe.exe")
    info = mz_info = __import__("mz_parser").parse_mz(exe.read_bytes())
    patched, probe_map = apply_probe(exe, out, gh, info)
    print(json.dumps(probe_map, ensure_ascii=False, indent=1))
    print("补丁副本:", out)
