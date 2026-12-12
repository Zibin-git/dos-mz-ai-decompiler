"""静态 × 动态交叉验证器 (DESIGN.md §P3, M4 版).

证据源:
- Ghidra 仿真执行覆盖 (emulation.executed): headless 内 DOS 最小环境运行,
  函数入口断点记录 —— 地址级命中匹配的主证据 (M3);
- Ghidra 静态 INT21 语义 (int21_static): 指令级 MOV AH,imm 回溯 (M4);
- DOSBox-X 程序窗口 (attribute_program_window): 按被测程序名切窗归因,
  CON 输出字节数 / int21 功能号 / 加载段提示 (M4 修正误归因);
- 语义桥 (M4): 静态字符串长度 ↔ 窗口输出字节数; 静态 AH ↔ 动态 AH 交集.

M4 误归因修正: 此前 "AH=4Bh 全局出现即程序加载证据" 会把 DOSBox-X autoexec
的 mount.com 误归因给被测程序 (sha 长文件名导致程序实际未执行). 现在程序
加载证据 = 被测程序 EXEC/文件读取窗口命中, 匹配不到则诚实标记未执行.
"""
from __future__ import annotations

try:
    import trace_normalizer  # app.py 已注入 emulator 路径
except ImportError:  # 独立运行 (单测/CLI)
    import os
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "..", "emulator"))
    import trace_normalizer

# int 21h 常用功能号 -> 语义 (M2 最小集, M4 由 LLM 技能槽扩充)
INT21_FUNCS = {
    0x01: "读取键盘字符 (AH=01h)",
    0x02: "显示字符 DL (AH=02h)",
    0x09: "显示字符串 DS:DX, $ 结尾 (AH=09h)",
    0x0A: "缓冲输入 DS:DX (AH=0Ah)",
    0x25: "设置中断向量 (AH=25h)",
    0x2A: "取系统日期 (AH=2Ah)",
    0x2C: "取系统时间 (AH=2Ch)",
    0x30: "取 DOS 版本号 (AH=30h)",
    0x35: "取中断向量 (AH=35h)",
    0x3C: "创建/截断文件 DS:DX (AH=3Ch)",
    0x3D: "打开文件 DS:DX (AH=3Dh)",
    0x3E: "关闭文件 BX (AH=3Eh)",
    0x3F: "读文件 BX, CX 字节 -> DS:DX (AH=3Fh)",
    0x40: "写文件 BX, CX 字节 <- DS:DX (AH=40h)",
    0x4A: "调整已分配内存块大小 (AH=4Ah)",
    0x4B: "加载/执行程序 DS:DX (AH=4Bh)",
    0x4C: "终止程序, 返回码 AL (AH=4Ch)",
}

# DOS 装载器自身引入的功能号 (EXEC 链路), 不作为程序语义证据
LOADER_AHS = {0x4A, 0x4B}

# stub 探针标记功能号 (AH=30h), 语义统计中需剔除 (M4.5)
MARKER_AH = 0x30


def _load_functions(ghidra_json: dict) -> list[dict]:
    fns = []
    for f in ghidra_json.get("functions", []):
        entry = int(f["entry"], 16)
        fns.append({
            "name": f["name"],
            "entry": entry,
            "size": int(f.get("size", 0)),
            "pseudocode": f.get("pseudocode", ""),
            "isThunk": f.get("isThunk", False),
        })
    fns.sort(key=lambda x: x["entry"])
    return fns


def _find_function(fns: list[dict], addr: int) -> dict | None:
    for f in fns:
        if f["entry"] <= addr < f["entry"] + max(f["size"], 1):
            return f
    return None


def _static_int21(ghidra_json: dict) -> list[dict]:
    """Ghidra 静态 INT21 提取结果: [{addr, ah, function, dx, string}]"""
    out = []
    for c in ghidra_json.get("int21_static", []):
        try:
            out.append({"addr": c.get("addr"),
                        "ah": int(c["ah"]) if c.get("ah") is not None else None,
                        "function": c.get("function"),
                        "dx": int(c["dx"]) if c.get("dx") is not None else None,
                        "string": c.get("string")})
        except (ValueError, TypeError):
            continue
    return out


def cross_validate(ghidra_json: dict, trace: dict, exe_name: str | None = None,
                   probe_map: dict | None = None) -> dict:
    fns = _load_functions(ghidra_json)
    executed = set(trace.get("executed_addrs", []))
    int_events = trace.get("interrupt_events", [])
    global_int21: list[str] = []

    # Ghidra 仿真覆盖: 函数入口地址级命中 (M3 主证据)
    emu = ghidra_json.get("emulation") or {}
    emu_status = emu.get("status", "missing")
    emu_executed: set[int] = set()
    for a in emu.get("executed", []):
        try:
            emu_executed.add(int(str(a), 16))
        except ValueError:
            continue

    per_fn = {f["name"]: {"entry": f"0x{f['entry']:x}", "executed": False,
                          "hit_count": 0, "int21": [], "hit_source": []} for f in fns}
    dynamic_only = set()

    # ---- M4.5: stub 探针标记映射 ----
    marker_to_fn: dict[int, dict] = {}
    if probe_map:
        for k, v in probe_map.items():
            if k.isdigit() and isinstance(v, dict):
                marker_to_fn[int(k)] = v

    # 仿真命中 (入口地址精确匹配)
    for addr in emu_executed:
        f = _find_function(fns, addr)
        if f:
            per_fn[f["name"]]["executed"] = True
            per_fn[f["name"]]["hit_count"] += 1
            if "emulation" not in per_fn[f["name"]]["hit_source"]:
                per_fn[f["name"]]["hit_source"].append("emulation")

    # DOSBox-X 地址命中 (int21 日志无地址; heavy 模式扩展点)
    for addr in executed:
        f = _find_function(fns, addr)
        if f:
            per_fn[f["name"]]["executed"] = True
            per_fn[f["name"]]["hit_count"] += 1
            if "trace" not in per_fn[f["name"]]["hit_source"]:
                per_fn[f["name"]]["hit_source"].append("trace")
        else:
            dynamic_only.add(addr)

    for ev in int_events:
        f = _find_function(fns, ev.get("addr") or 0) if ev.get("addr") else None
        int_no = ev.get("int_no")
        ah = ev.get("ah")
        al = ev.get("al")
        if int_no == 21 and ah == MARKER_AH and al in marker_to_fn:
            continue    # 探针标记调用, 不计入语义 int21 列表
        if int_no == 21:
            if ah is not None and ah in INT21_FUNCS:
                note = f"int 21h AH={ah:02X}h: {INT21_FUNCS[ah]}"
            elif ah is not None:
                note = f"int 21h AH={ah:02X}h (未收录功能号)"
            else:
                note = "int 21h 调用"
        elif int_no is not None:
            note = f"int {int_no}h 调用"
        else:
            continue
        if f:
            per_fn[f["name"]]["int21"].append(note)
        else:
            global_int21.append(note)

    # ---- M4: 程序窗口归因 (按被测程序名切窗, 拒绝 mount.com 误归因) ----
    windows = trace_normalizer.attribute_program_window(trace, exec_name=exe_name)
    attributed = bool(windows)
    con_bytes_program = sum(w.get("con_write_bytes", 0) for w in windows)
    con_count_program = sum(w.get("con_write_count", 0) for w in windows)
    window_output_bytes = [w.get("con_write_bytes", 0) for w in windows]
    window_ahs: set[int] = set()
    for w in windows:
        window_ahs.update(w.get("int21_ahs", []))
    program_ahs = window_ahs - LOADER_AHS   # 程序自己的语义调用 (排除 4B/4A)
    program_ahs = {a for a in program_ahs if a != (probe_map or {}).get("marker_ah")}
    exec_prog = windows[0].get("exec_program") if windows else None

    # ---- M4.5: stub 探针地址级命中 ----
    # probe_patcher 在函数入口注入 INT 21h AH=30h AL=idx 标记, 窗口内出现
    # 即该函数地址级确认 (不再依赖可达性归因).
    probe_hits_total = 0
    probe_confirmed_fns: set[str] = set()
    probe_evidence: list[dict] = []
    for w in windows:
        for idx in w.get("probe_markers", []):
            info_m = marker_to_fn.get(idx)
            if not info_m:
                continue
            probe_hits_total += 1
            fname = info_m.get("function")
            if fname and fname in per_fn:
                per_fn[fname]["executed"] = True
                per_fn[fname]["hit_count"] += 1
                if "probe" not in per_fn[fname]["hit_source"]:
                    per_fn[fname]["hit_source"].append("probe")
                probe_confirmed_fns.add(fname)
            probe_evidence.append({
                "marker_al": idx,
                "function": fname,
                "entry": info_m.get("entry"),
                "window": w.get("exec_program")})

    # 加载段提示: 子进程 PSP 段 + 0x10 = 装载模块段 (MZ 镜像基址)
    psp_segs = [w["child_psp_segment"] for w in windows if w.get("child_psp_segment")]
    load_seg_hint = (min(psp_segs) + 0x10) if psp_segs else None
    try:
        ghidra_base = int(str((ghidra_json.get("program") or {}).get("image_base", "0x0")), 16)
    except ValueError:
        ghidra_base = 0

    # 全局 int21 (兼容 M3 字段): 两轮全量
    int21_ahs_all = {ev.get("ah") for ev in int_events if ev.get("int_no") == 21}
    con_writes_global = sum(1 for e in trace.get("dos_events", []) or []
                            if e.get("kind") == "con_write")

    # ---- M4: 语义桥 ----
    bridges: list[dict] = []
    static_int21 = _static_int21(ghidra_json)

    # 桥 1: 输出语义 (静态字符串长度 ↔ 窗口 CON 输出字节数)
    # 优先用 DX 回溯直接读出的 '$' 结尾字符串 (精确, 无扫描 artifact);
    # 回退到通用字符串扫描 (±1 容差, AH=09h 输出 $ 前内容, 计数含终止符差异)
    # 注意: 按单窗口比对 (多轮 trace 合并时总字节数 = 单轮 × 轮数, 不能直接比)
    strings = ghidra_json.get("strings", [])
    output_bridge = None
    bridge_kind = None
    matched_bytes = None
    for c in static_int21:
        s = c.get("string")
        if c.get("ah") == 0x09 and s and len(s) >= 4:
            for wb in window_output_bytes:
                if wb in (len(s), len(s) + 1):
                    output_bridge = {"string": s, "string_len": len(s), "addr": c.get("addr")}
                    bridge_kind = "dx_exact"
                    matched_bytes = wb
                    break
        if output_bridge:
            break
    if output_bridge is None:
        for s in strings:
            try:
                slen = len(s.get("value", ""))
            except TypeError:
                continue
            if slen < 4:
                continue
            for wb in window_output_bytes:
                if wb in (slen, slen + 1):
                    output_bridge = {"string": s.get("value"), "string_len": slen,
                                     "addr": s.get("addr")}
                    bridge_kind = "scan_approx"
                    matched_bytes = wb
                    break
            if output_bridge:
                break
    if output_bridge:
        bridges.append({
            "type": "output_semantics",
            "match": bridge_kind,
            "detail": (f"静态字符串 '{output_bridge['string']}' ({output_bridge['string_len']} 字符)"
                       f" ↔ 程序窗口 CON 输出 {matched_bytes} 字节, 长度匹配"
                       " → AH=09h 显示语义确认"),
            "confidence": 0.85 if bridge_kind == "dx_exact" else 0.8,
        })

    # 桥 2: INT21 语义 (静态 MOV AH 回溯 ↔ 动态窗口功能号交集)
    static_ahs = {c["ah"] for c in static_int21 if c["ah"] is not None}
    ah_overlap = static_ahs & program_ahs
    if ah_overlap:
        bridges.append({
            "type": "int21_semantics",
            "detail": (f"静态 INT21 提取 {sorted(f'AH={a:02X}h' for a in static_ahs)} "
                       f"∩ 动态窗口实际调用 {sorted(f'AH={a:02X}h' for a in program_ahs)}"
                       f" = {sorted(f'AH={a:02X}h' for a in ah_overlap)}"
                       f" ({'; '.join(INT21_FUNCS[a] for a in sorted(ah_overlap))})"),
            "confidence": 0.9,
        })

    # ---- 函数判定 ----
    functions_out = []
    for f in fns:
        info = per_fn[f["name"]]
        status = "confirmed" if info["executed"] else "unexecuted"
        annotations = []
        if "probe" in info["hit_source"]:
            ev = next((e for e in probe_evidence if e["function"] == f["name"]), None)
            annotations.append({
                "source": "probe",
                "value": (f"stub 探针地址级命中 (INT 21h AH={MARKER_AH:02X}h "
                          f"AL={ev['marker_al'] if ev else '?'}, 入口 {f['entry']}, "
                          "运行时真实执行)"),
                "confidence": 0.95})
        if "emulation" in info["hit_source"]:
            annotations.append({"source": "emulation", "value": "仿真执行命中该函数入口",
                                "confidence": 0.95})
        if "trace" in info["hit_source"]:
            annotations.append({"source": "dynamic", "value": "运行时 trace 命中",
                                "confidence": 0.9})
        if any("int 21h" in n for n in info["int21"]):
            annotations.append({"source": "dynamic", "value": "调用 DOS 服务 (int 21h)", "confidence": 0.9})
        functions_out.append({
            "name": f["name"], "entry": f"0x{f['entry']:x}", "size": f["size"],
            "pseudocode": f["pseudocode"], "status": status,
            "hit_count": info["hit_count"], "hit_source": info["hit_source"],
            "int21_notes": info["int21"],
            "annotations": annotations,
        })

    confirmed = sum(1 for x in functions_out if x["status"] == "confirmed")
    seen: set[str] = set()
    unique_int21 = [n for n in global_int21 if not (n in seen or seen.add(n))]

    # ---- 行为证据链 (M4 修正: 以程序窗口归因为准) ----
    # attributed=True 表示被测程序确实被 EXEC 加载执行; 窗口内的输出/系统
    # 调用为程序自身行为. 无地址级覆盖时入口函数按可达性归因 behavior_confirmed.
    behavior_evidence = attributed and (con_bytes_program > 0 or bool(program_ahs)
                                        or bool(unique_int21))
    behavior_confirmed = 0
    if emu_status in ("skipped", "error", "missing") and not emu_executed \
            and not probe_confirmed_fns and behavior_evidence and functions_out:
        conf = 0.7
        ev_bits = [f"被测程序 EXEC 加载执行 (窗口归因: {exec_prog})"]
        if con_bytes_program:
            ev_bits.append(f"窗口内 CON 输出 {con_bytes_program} 字节/{con_count_program} 次")
        if program_ahs:
            ev_bits.append("程序级 int21 " + ", ".join(
                f"AH={a:02X}h" for a in sorted(program_ahs)))
        if bridges:
            conf = max(b["confidence"] for b in bridges)
            conf = min(conf, 0.9)   # 无地址级覆盖, 封顶 0.9
        functions_out[0]["status"] = "behavior_confirmed"
        functions_out[0]["annotations"].append({
            "source": "dynamic",
            "value": ("DOS 行为证据链命中: " + "; ".join(ev_bits)
                      + (". 语义桥: " + "; ".join(b["detail"] for b in bridges)
                         if bridges else "")
                      + ". 无地址级覆盖, 入口函数按可达性归因"),
            "confidence": conf})
        behavior_confirmed = 1
    elif not attributed and functions_out and not emu_executed:
        functions_out[0]["annotations"].append({
            "source": "dynamic",
            "value": ("未发现被测程序执行证据 (无 EXEC/文件读取窗口匹配) —— "
                      "程序可能未被加载 (文件名不符 8.3?) 或运行失败, 不作行为确认"),
            "confidence": 0.3})

    return {
        "summary": {
            "static_functions": len(functions_out),
            "confirmed": confirmed,
            "behavior_confirmed": behavior_confirmed,
            "unexecuted": len(functions_out) - confirmed - behavior_confirmed,
            "emulation_status": emu_status,
            "emulation_executed_functions": sum(
                1 for x in functions_out if "emulation" in x["hit_source"]),
            "executed_addrs_total": len(executed),
            "dynamic_only_addr_count": len(dynamic_only),
            "exec_program": exec_prog,
            "program_windows": len(windows),
            "program_load_evidence": attributed,
            "program_attribution": (windows[0].get("attribution") if windows else "none"),
            "con_write_events": con_writes_global,
            "con_write_bytes_program": con_bytes_program,
            "con_write_count_program": con_count_program,
            "program_output_bytes_windows": window_output_bytes,
            "string_output_evidence": con_bytes_program > 0,
            "program_int21_ahs": sorted(program_ahs),
            "static_int21_ahs": sorted(static_ahs),
            "semantic_bridges": bridges,
            "probe_hits_total": probe_hits_total,
            "probe_confirmed_functions": sorted(probe_confirmed_fns),
            "probe_evidence": probe_evidence,
            "runtime_load_segment_hint": f"0x{load_seg_hint:x}" if load_seg_hint else None,
            "ghidra_image_base": f"0x{ghidra_base:x}",
            "int21_calls": unique_int21,
        },
        "functions": functions_out,
    }
