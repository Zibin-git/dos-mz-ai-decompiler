"""MZ stub 探针补丁器 v2 (M4.5 地址级函数命中, 多段模型).

原理: DOSBox-X int21 日志无 CS:IP, 无法做地址级命中. 本模块给被测 exe
打补丁: 在每个函数入口写跳转指令跳到装载模块尾部追加的探针 stub, stub
先发一次可观测的标记调用 INT 21h AH=30h AL=函数索引 (取 DOS 版本号,
只读无副作用; 实测 AH=F0h 等未知功能号会挂死 DOS 内核, 必须用已知功能号),
再执行被覆盖的原指令并跳回. 动态 trace 中 AH=30h+AL=idx 即该函数被真实
执行的地址级证据.

v2 多段模型:
- 段归属: k = 函数装载模块偏移 // 16 (MZ 段边界段对齐); e_cs 不再限制
- 跳转选择:
  * near jmp (E9 rel16, 3 字节): stub 在本段 64KB 窗口内 (stub_off - k*16 < 0xFC00)
  * far jmp (EA off seg, 5 字节): 跨段不可达时使用, seg 操作数走重定位修正
    (运行时 DOS loader 给 seg 操作数加装载段) -> 需动态追加重定位条目,
    头部空间不足时按段对齐扩头 (e_cparhdr 增大, 所有 e_cs/e_ss 段相对值不受影响)
- 回跳: stub 尾部同类型跳转回入口+组长度; far 回跳的 seg 操作数同样加重定位

安全约束 (全部满足才补丁, 否则该函数跳过并记录原因):
- 入口前缀存在指令边界对齐的 n 字节组 (near n>=3, far n>=5), 组内无控制转移
- 组内不含重定位指针 (搬移会丢失段基址修正)
- 标记调用前后 push/pop AX 完整保存现场 (DOS 返回码不污染程序 AX)

补丁只作用于探针副本, 原 exe 不动.
"""
from __future__ import annotations

import struct

MARKER_AH = 0x30
MAX_FUNCS = 64          # AL 只有 1 字节, 最多 255; 保守取 64
MAX_ORIG_BYTES = 6
NEAR_MIN = 3            # near jmp 覆盖组最小字节数
FAR_MIN = 5             # far jmp 覆盖组最小字节数
NEAR_REACH = 0xFC00     # near jmp 可达余量 (段窗口 64KB 内留 stub 头部空间)
UNSAFE_MNEM_PREFIXES = ("J", "CALL", "RET", "IRET", "INT", "HLT", "LOOP", "LEAVE", "ENTER")


def _safe_group(probe: dict, min_len: int) -> int | None:
    """入口前缀里找指令边界对齐且全部安全的 n (>=min_len), 返回字节数或 None."""
    lens = probe.get("lens") or []
    mnems = probe.get("mnems") or []
    total = 0
    for i, l in enumerate(lens[:4]):
        total += int(l)
        m = (mnems[i] if i < len(mnems) else "").upper()
        if any(m.startswith(p) for p in UNSAFE_MNEM_PREFIXES):
            return None
        if total >= min_len:
            return total if total <= MAX_ORIG_BYTES else None
    return None


def _far_group_at(entry_off: int, n: int) -> tuple[int, int]:
    """far jmp 的 seg 操作数所在字 (入口+3) 的 (seg, off) 段内分解."""
    w = entry_off + 3
    return w // 16, w % 16


def patch_probe(exe_bytes: bytes, mz_info: dict, functions: list[dict],
                load_base: int) -> tuple[bytes, dict]:
    """给 exe 打探针补丁. 返回 (补丁后字节, probe_map).

    probe_map: {"1": {function, entry, entry_off, patch_len, orig_bytes,
    stub_off, jump: near|far}, ...} 外加 marker_ah/count/skipped/
    probe_applied/relocs_added/header_size_new.
    """
    header = bytearray(exe_bytes[:mz_info["header_size"]])
    load = bytearray(exe_bytes[mz_info["load_module"]["offset"]:
                               mz_info["load_module"]["offset"] + mz_info["load_module"]["size"]])
    relocations = mz_info.get("relocations", [])
    reloc_linears = {r["linear"] for r in relocations}

    skipped: list[dict] = []
    if len(load) > 0x10000:
        # far jmp + stub 区 reloc 在实测中依赖 loader 行为且 Ghidra 对 >64KB
        # 镜像块布局不稳定 (load_base 漂移) —— 诚实跳过, 记录原因
        return exe_bytes, {"probe_applied": False, "count": 0, "skipped":
                           [{"reason": "装载模块 >64KB, 探针暂不支持 (诚实降级, 不产生误证据)"}]}

    # 第一遍: 选函数 + 定 stub 布局 (stub 长度可预先确定)
    stub_region_off = (len(load) + 15) & ~0xF   # 段对齐
    plans: list[dict] = []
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
        n_near = _safe_group(probe, NEAR_MIN)
        n_far = _safe_group(probe, FAR_MIN)
        if n_near is None and n_far is None:
            skipped.append({"function": f.get("name"), "reason": "入口指令组不可安全搬移"})
            continue
        if any(entry_off <= r < entry_off + (n_near or n_far) for r in reloc_linears):
            skipped.append({"function": f.get("name"), "reason": "入口组含重定位指针"})
            continue

        seg_k = entry_off // 16
        idx += 1
        stub_head = 7          # push ax(1) + mov ax,imm16(3) + int 21h(2) + pop ax(1)
        stub_len = stub_head + (n_far or n_near) + 5   # + 回跳上界 (far 5B)
        stub_off = stub_region_off + sum(p["stub_len"] for p in plans)
        # 跳转类型: near 可达优先, 否则 far (需 n>=5)
        use_far = n_near is None or (stub_off - seg_k * 16) >= NEAR_REACH
        n = n_far if use_far else n_near
        if n is None:
            idx -= 1
            skipped.append({"function": f.get("name"),
                            "reason": f"跨段需 far jmp (组>=5字节), 入口组仅支持 {n_near}B"})
            continue
        stub_len = stub_head + n + (5 if use_far else 3)   # 回跳: far 5B / near 3B
        plans.append({"f": f, "entry_off": entry_off, "seg_k": seg_k, "n": n,
                      "idx": idx, "stub_off": stub_off, "stub_len": stub_len,
                      "far": use_far, "orig": bytes(load[entry_off:entry_off + n])})

    if not plans:
        skipped.append({"reason": "无可补丁函数"})
        return exe_bytes, {"probe_applied": False, "count": 0, "skipped": skipped}

    # 第二遍: 写 stubs + 重定位条目收集
    stubs = bytearray()
    new_relocs: list[tuple[int, int, int]] = []   # (写入位置load内偏移, seg字段值, off字段值)
    probe_map: dict = {"marker_ah": MARKER_AH, "skipped": skipped}
    for p in plans:
        entry_off, seg_k, n = p["entry_off"], p["seg_k"], p["n"]
        stub_off, idx = p["stub_off"], p["idx"]
        orig = p["orig"]
        stub_seg = stub_off // 16
        stub = bytearray()
        stub += b"\x50"                                            # push ax
        # x86 imm16 小端: 高字节=AH, 低字节=AL (写反会变成 AH=01h 等键盘挂死)
        stub += struct.pack("<BH", 0xB8, (MARKER_AH << 8) | idx)   # mov ax, marker
        stub += b"\xCD\x21"                                        # int 21h
        stub += b"\x58"                                            # pop ax
        stub += orig
        back_off = entry_off + n
        back_ip = (back_off - seg_k * 16) & 0xFFFF
        if not p["far"]:
            rel = (stub_off - (entry_off + 3)) & 0xFFFF
            load[entry_off:entry_off + 3] = struct.pack("<BH", 0xE9, rel)
            stub += struct.pack("<BH", 0xE9, (back_off - (stub_off + len(stub) + 3)) & 0xFFFF)
            p["jump"] = "near"
        else:
            # 入口: EA <stub_ip> <stub_seg_rel>; seg 操作数加重定位
            stub_ip = stub_off - stub_seg * 16
            load[entry_off:entry_off + 5] = struct.pack("<BHH", 0xEA, stub_ip, stub_seg)
            w_seg, w_off = _far_group_at(entry_off, n)
            new_relocs.append((entry_off + 3, w_seg, w_off))
            # stub 尾: EA <back_ip> <seg_k>; seg 操作数加重定位
            # (seg 字位置 = 回跳指令起点+3, 起点须在 append 前记录)
            back_start = stub_off + len(stub)
            stub += struct.pack("<BHH", 0xEA, back_ip, seg_k)
            bw = back_start + 3
            new_relocs.append((bw, bw // 16, bw % 16))
            p["jump"] = "far"
        stubs += stub
        probe_map[str(idx)] = {"function": p["f"].get("name"), "entry": p["f"].get("entry"),
                               "entry_off": entry_off, "patch_len": n,
                               "orig_bytes": orig.hex(), "stub_off": stub_off,
                               "jump": p["jump"]}

    # ---- 头部: 重定位表扩容 (far 模式) + 长度字段重算 ----
    if new_relocs:
        e_lfarlc = struct.unpack_from("<H", header, 0x18)[0]
        e_crlc = struct.unpack_from("<H", header, 0x06)[0]
        e_cparhdr = struct.unpack_from("<H", header, 0x08)[0]
        table_end = e_lfarlc + 4 * e_crlc
        need_end = table_end + 4 * len(new_relocs)
        new_header_size = max(mz_info["header_size"],
                              (need_end + 15) & ~0xF, 32)
        new_cparhdr = new_header_size // 16
        header = bytearray(exe_bytes[:mz_info["header_size"]])
        header += b"\x00" * (new_header_size - len(header))     # 扩头补零
        for i, (_at, rseg, roff) in enumerate(new_relocs):
            # 标准 MZ 条目字节序: offset(2B) 在前, segment(2B) 在后
            struct.pack_into("<2H", header, table_end + i * 4, roff, rseg)
        struct.pack_into("<H", header, 0x06, e_crlc + len(new_relocs))
        struct.pack_into("<H", header, 0x08, new_cparhdr)
        probe_map["relocs_added"] = len(new_relocs)
        probe_map["header_size_new"] = new_header_size

    new_load = bytes(load[:stub_region_off]) + bytes(stubs)
    total = len(header) + len(new_load)
    e_cblp = total % 512 or 512
    e_cp = (total + 511) // 512
    struct.pack_into("<H", header, 0x02, e_cblp)
    struct.pack_into("<H", header, 0x04, e_cp)

    probe_map["probe_applied"] = True
    probe_map["count"] = len(plans)
    probe_map["stub_region_off"] = stub_region_off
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
    info = __import__("mz_parser").parse_mz(exe.read_bytes())
    patched, probe_map = apply_probe(exe, out, gh, info)
    print(json.dumps(probe_map, ensure_ascii=False, indent=1))
    print("补丁副本:", out)
