"""静态 × 动态交叉验证器 (DESIGN.md §P3, M3 版).

证据源:
- Ghidra 仿真执行覆盖 (emulation.executed): headless 内 DOS 最小环境运行,
  函数入口断点记录 —— 地址级命中匹配的主证据 (M3);
- DOSBox-X int21/文件 I/O 日志: DOS 行为证据 (AH 功能号语义), 无地址级信息;
- 置信度规则: 动态证据 > 静态推断 (annotations.source = emulation/dynamic).
"""
from __future__ import annotations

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


def cross_validate(ghidra_json: dict, trace: dict, exe_name: str | None = None) -> dict:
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

    # 仿真命中 (入口地址精确匹配)
    for addr in emu_executed:
        f = _find_function(fns, addr)
        if f:
            per_fn[f["name"]]["executed"] = True
            per_fn[f["name"]]["hit_count"] += 1
            if "emulation" not in per_fn[f["name"]]["hit_source"]:
                per_fn[f["name"]]["hit_source"].append("emulation")

    # DOSBox-X 地址命中 (当前 int21 日志无地址, 留作 heavy 模式扩展)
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

    # DOS 级行为证据 (无地址级 trace 时的兜底证据链)
    dos_ev = trace.get("dos_events", []) or []
    exec_progs = [e.get("program") for e in dos_ev if e.get("kind") == "exec" and e.get("program")]
    if exe_name:
        stem = exe_name.lower().rsplit(".", 1)[0]
        exec_prog = next((p for p in exec_progs if stem in str(p).lower()), None)
    else:
        exec_prog = exec_progs[-1] if exec_progs else None
    con_writes = sum(1 for e in dos_ev if e.get("kind") == "con_write")
    string_output_evidence = con_writes > 0
    # 程序加载证据: int21 AH=4Bh (EXEC 子系统日志只记 DOSBox-X 自身启动的命令,
    # 被测程序本身不出现, AH=4B 是其被 COMMAND.COM 加载执行的行为证据)
    int21_ahs = {ev.get("ah") for ev in int_events if ev.get("int_no") == 21}
    program_load_evidence = 0x4B in int21_ahs

    functions_out = []
    for f in fns:
        info = per_fn[f["name"]]
        status = "confirmed" if info["executed"] else "unexecuted"
        annotations = []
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
    # 去重保持顺序
    seen: set[str] = set()
    unique_int21 = [n for n in global_int21 if not (n in seen or seen.add(n))]

    # 行为证据降级 (M3): 仿真覆盖不可用时, DOS 行为证据链
    # (AH=4B 程序被加载执行 + CON 输出/系统调用) 可将入口函数标为
    # behavior_confirmed —— 诚实标注无地址级覆盖
    behavior_evidence = program_load_evidence and (string_output_evidence or bool(unique_int21))
    behavior_confirmed = 0
    if emu_status in ("skipped", "error", "missing") and not emu_executed \
            and behavior_evidence and functions_out:
        functions_out[0]["status"] = "behavior_confirmed"
        functions_out[0]["annotations"].append({
            "source": "dynamic",
            "value": "DOS 行为证据链命中: 程序被加载执行 (AH=4Bh) 且有输出/系统调用 "
                     f"({con_writes} 次 CON 写入; 无地址级覆盖, 入口函数按可达性归因)",
            "confidence": 0.7})
        behavior_confirmed = 1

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
            "program_load_evidence": program_load_evidence,
            "con_write_events": con_writes,
            "string_output_evidence": string_output_evidence,
            "int21_calls": unique_int21,
        },
        "functions": functions_out,
    }
