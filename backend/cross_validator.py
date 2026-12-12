"""静态 × 动态交叉验证器 (DESIGN.md §P3, M2 阶段核心自研件).

M2 范围:
- 函数命中比对: 实际执行地址 -> 落入哪个静态函数 (entry..entry+size), 标记
  confirmed / unexecuted / dynamic_only;
- int 21h 佐证: 每个函数收集 int 21h 调用事件, 按预置功能号表生成注释;
- 置信度规则: 动态证据 > 静态推断 (annotations.source = dynamic).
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

    per_fn = {f["name"]: {"entry": f"0x{f['entry']:x}", "executed": False,
                          "hit_count": 0, "int21": []} for f in fns}
    dynamic_only = set()

    for addr in executed:
        f = _find_function(fns, addr)
        if f:
            per_fn[f["name"]]["executed"] = True
            per_fn[f["name"]]["hit_count"] += 1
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

    functions_out = []
    for f in fns:
        info = per_fn[f["name"]]
        status = "confirmed" if info["executed"] else "unexecuted"
        annotations = []
        if any("int 21h" in n for n in info["int21"]):
            annotations.append({"source": "dynamic", "value": "调用 DOS 服务 (int 21h)", "confidence": 0.9})
        functions_out.append({
            "name": f["name"], "entry": f"0x{f['entry']:x}", "size": f["size"],
            "pseudocode": f["pseudocode"], "status": status,
            "hit_count": info["hit_count"], "int21_notes": info["int21"],
            "annotations": annotations,
        })

    confirmed = sum(1 for x in functions_out if x["status"] == "confirmed")
    # 去重保持顺序
    seen: set[str] = set()
    unique_int21 = [n for n in global_int21 if not (n in seen or seen.add(n))]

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

    return {
        "summary": {
            "static_functions": len(functions_out),
            "confirmed": confirmed,
            "unexecuted": len(functions_out) - confirmed,
            "executed_addrs_total": len(executed),
            "dynamic_only_addr_count": len(dynamic_only),
            "exec_program": exec_prog,
            "con_write_events": con_writes,
            "string_output_evidence": string_output_evidence,
            "int21_calls": unique_int21,
        },
        "functions": functions_out,
    }
