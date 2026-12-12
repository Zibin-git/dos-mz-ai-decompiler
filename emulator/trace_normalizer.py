"""DOSBox-X heavydebug 日志归一化器 (M2).

输出统一事件流: {ts, addr(20位线性), seg, off, kind, raw}
- 容错解析: DOSBox-X 各版本 heavydebug 行格式有差异, 用多正则 + 兜底原始行保留;
- 线性地址 = seg*16 + off (20 位), 与 Ghidra 导出的偏移同基准.
"""
from __future__ import annotations

import re
from pathlib import Path

# 常见 seg:off 形态 (十六进制 4 位或 5 位段值)
SEGOFF_RE = re.compile(r"\b([0-9A-Fa-f]{3,5}):([0-9A-Fa-f]{4})\b")
INT_RE = re.compile(r"\bINT\s*(\d{1,2})\b", re.IGNORECASE)
EXEC_RE = re.compile(r"EXEC:Execute\s+(\S+)", re.IGNORECASE)
CON_WRITE_RE = re.compile(r"FILES:Writing\s+(\d+)\s+bytes?\s+to\s+CON", re.IGNORECASE)
FILE_READ_RE = re.compile(r"FILES:Reading\s+(\d+)\s+bytes?\s+from\s+(\S+)", re.IGNORECASE)
ALLOC_RE = re.compile(
    r"DOS_AllocateMemory\(blocks=0x([0-9A-Fa-f]+)\)\s*=\s*0x([0-9A-Fa-f]+)-0x([0-9A-Fa-f]+)",
    re.IGNORECASE)
RESIZE_RE = re.compile(r"DOS_ResizeMemory\(seg=0x([0-9A-Fa-f]+)\)\s*blocks=0x([0-9A-Fa-f]+)",
                       re.IGNORECASE)
# DOSBox-X DOSMISC debug: "Executing interrupt 21, ah=9, al=0"
# al 捕获 (M4.5): stub 探针标记 INT 21h AH=30h AL=函数索引 依赖此字段
INT21_EXEC_RE = re.compile(
    r"Executing interrupt (\d{1,2}), ah=([0-9A-Fa-f]+)(?:, al=([0-9A-Fa-f]+))?",
    re.IGNORECASE)


def _classify(line: str) -> str:
    if INT21_EXEC_RE.search(line):
        return "int21"
    if EXEC_RE.search(line):
        return "exec"
    if CON_WRITE_RE.search(line):
        return "con_write"
    if FILE_READ_RE.search(line):
        return "file_read"
    if ALLOC_RE.search(line) or RESIZE_RE.search(line):
        return "mem_op"
    low = line.lower()
    if "int 21" in low or "int21" in low:
        return "int21"
    if re.search(INT_RE, line):
        return "interrupt"
    return "log"


def normalize(log_path: str | Path, max_events: int = 2_000_000) -> dict:
    """解析 trace 日志 -> 事件流 + 摘要统计."""
    log_path = Path(log_path)
    events: list[dict] = []
    executed: set[int] = set()
    int_events: list[dict] = []
    dos_events: list[dict] = []
    unparsed = 0
    total = 0

    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for ts, line in enumerate(f):
            total += 1
            line = line.rstrip("\n")
            if not line.strip():
                continue
            kind = _classify(line)
            if kind == "int21":
                im = INT21_EXEC_RE.search(line)
                ev = {"ts": ts, "addr": None, "kind": "int21", "raw": line[:200]}
                if im:
                    ev["int_no"] = int(im.group(1))
                    ev["ah"] = int(im.group(2), 16)
                    if im.group(3) is not None:
                        ev["al"] = int(im.group(3), 16)
                int_events.append(ev)
                dos_events.append(ev)
                if len(events) < max_events:
                    events.append(ev)
                continue
            m = SEGOFF_RE.search(line)
            kind = _classify(line)
            if not m:
                # DOS 级事件 (EXEC/FILES/CON/内存操作) 无 seg:off, 单独保留为事件
                if kind in ("exec", "con_write", "int21", "interrupt",
                            "file_read", "mem_op"):
                    ev = {"ts": ts, "addr": None, "kind": kind, "raw": line[:200]}
                    em = EXEC_RE.search(line)
                    if em:
                        ev["program"] = em.group(1)
                    cm = CON_WRITE_RE.search(line)
                    if cm:
                        ev["bytes"] = int(cm.group(1))
                    fm_ = FILE_READ_RE.search(line)
                    if fm_:
                        ev["bytes"] = int(fm_.group(1))
                        ev["name"] = fm_.group(2)
                    am = ALLOC_RE.search(line)
                    if am:
                        ev["blocks"] = int(am.group(1), 16)
                        ev["seg_start"] = int(am.group(2), 16)
                        ev["seg_end"] = int(am.group(3), 16)
                    rm = RESIZE_RE.search(line)
                    if rm:
                        ev["seg"] = int(rm.group(1), 16)
                        ev["blocks"] = int(rm.group(2), 16)
                    dos_events.append(ev)
                    if len(events) < max_events:
                        events.append(ev)
                else:
                    unparsed += 1
                    if len(events) < max_events:
                        events.append({"ts": ts, "addr": None, "kind": "log", "raw": line[:200]})
                continue
            seg = int(m.group(1), 16)
            off = int(m.group(2), 16)
            linear = seg * 16 + off
            executed.add(linear)
            ev = {"ts": ts, "addr": linear, "seg": seg, "off": off, "kind": kind,
                  "raw": line[:200]}
            if len(events) < max_events:
                events.append(ev)
            if kind in ("int21", "interrupt"):
                im = INT_RE.search(line)
                ev["int_no"] = int(im.group(1)) if im else None
                int_events.append(ev)

    return {
        "total_lines": total,
        "event_count": len(events),
        "executed_addrs": sorted(executed),
        "executed_count": len(executed),
        "unparsed_lines": unparsed,
        "interrupt_events": int_events,
        "dos_events": dos_events,
        "events": events,
    }


def merge(runs: list[dict], max_events: int = 2_000_000) -> dict:
    """合并多次运行的归一化结果 (INT21 日志偶发行缺失的稳定性对策).

    executed_addrs 取并集; 事件流按运行顺序拼接 (ts 重编).
    """
    merged_events: list[dict] = []
    executed: set[int] = set()
    int_events: list[dict] = []
    dos_events: list[dict] = []
    total = 0
    unparsed = 0
    ts = 0
    for r in runs:
        total += r.get("total_lines", 0)
        unparsed += r.get("unparsed_lines", 0)
        executed.update(r.get("executed_addrs", []))
        for ev in r.get("interrupt_events", []):
            e2 = dict(ev); e2["ts"] = ts; ts += 1
            int_events.append(e2)
        for ev in r.get("dos_events", []):
            e2 = dict(ev); e2["ts"] = ts; ts += 1
            dos_events.append(e2)
        for ev in r.get("events", []):
            if len(merged_events) >= max_events:
                break
            e2 = dict(ev); e2["ts"] = ts; ts += 1
            merged_events.append(e2)
    return {
        "total_lines": total,
        "event_count": len(merged_events),
        "executed_addrs": sorted(executed),
        "executed_count": len(executed),
        "unparsed_lines": unparsed,
        "interrupt_events": int_events,
        "dos_events": dos_events,
        "events": merged_events,
        "runs": len(runs),
    }


def attribute_program_window(trace: dict, exec_name: str | None = None,
                             exe_stem: str | None = None) -> list[dict]:
    """按被测程序切出执行窗口, 归属 CON 输出 / int21 / 内存证据 (M4).

    M4 修正: 此前 'AH=4Bh 即程序加载证据' 是全局匹配 —— DOSBox-X autoexec
    的 mount.com 也会产生 4B/4A/4C, 造成误归因. 现在按被测程序名匹配
    EXEC:Execute / FILES:Reading 事件切窗, 匹配不到 => 程序未被执行 (诚实信号).

    窗口边界: 程序 EXEC/首次文件读取事件 -> 下一个 int21 AH=4Ch (含).
    窗口内归因:
    - con_write: 程序自己的控制台输出 (剔除 banner/prompt 噪声);
    - int21_ahs: 程序实际调用的 DOS 功能号 (实测 AH=09h 亦有日志);
    - child_psp_segment: EXEC 后的大块内存分配基址 (加载段提示, 供地址映射).
    返回窗口列表; 空列表表示未发现被测程序执行证据.
    """
    dos = trace.get("dos_events", [])
    want_exec = exec_name.lower() if exec_name else None
    want_stem = (exe_stem or (exec_name.rsplit(".", 1)[0] if exec_name else "")).lower()

    def _hit_name(name: str | None) -> bool:
        if not name:
            return False
        n = name.lower()
        return (want_exec and n == want_exec) or (want_stem and n.rsplit(".", 1)[0] == want_stem)

    windows: list[dict] = []
    cur: dict | None = None
    for ev in dos:
        kind = ev.get("kind")
        # ---- 窗口开启: EXEC 命中 或 目标文件读取命中 ----
        opened = False
        if kind == "exec" and _hit_name(ev.get("program")):
            opened = True
        elif kind == "file_read" and _hit_name(ev.get("name")) and cur is None:
            opened = True
        if opened:
            if cur:
                windows.append(cur)
                cur = None
            cur = {"exec_program": ev.get("program") or ev.get("name"),
                   "attribution": "exec_match" if kind == "exec" else "file_read_match",
                   "start_ts": ev["ts"], "end_ts": None,
                   "con_write_count": 0, "con_write_bytes": 0,
                   "int21_ahs": [], "file_read_bytes": 0,
                   "child_psp_segment": None}
            if kind == "file_read":
                cur["file_read_bytes"] += ev.get("bytes", 0)
            continue
        if cur is None:
            continue
        # ---- 窗口内归因 ----
        if kind == "con_write":
            cur["con_write_count"] += 1
            cur["con_write_bytes"] += ev.get("bytes", 0)
        elif kind == "file_read":
            cur["file_read_bytes"] += ev.get("bytes", 0)
        elif kind == "int21" and ev.get("int_no") == 21:
            ah = ev.get("ah")
            al = ev.get("al")
            if ah is not None:
                cur["int21_ahs"].append(ah)
            # stub 探针标记: INT 21h AH=30h AL=函数索引 (probe_patcher 注入)
            if ah == 0x30 and al is not None and al >= 1:
                cur.setdefault("probe_markers", []).append(al)
            if ah == 0x4C:  # 程序终止 -> 窗口关闭
                cur["end_ts"] = ev["ts"]
                windows.append(cur)
                cur = None
                continue
        elif kind == "mem_op":
            if ev.get("seg_start") is not None and ev.get("blocks", 0) > 0x100 \
                    and cur["child_psp_segment"] is None:
                # EXEC 后的大块分配 = 子进程 PSP/镜像段 (0x97ed 量级 = maxalloc)
                cur["child_psp_segment"] = ev["seg_start"]
    if cur:
        windows.append(cur)

    for w in windows:
        seen: set[int] = set()
        w["int21_ahs"] = [a for a in w["int21_ahs"] if not (a in seen or seen.add(a))]
    return windows


if __name__ == "__main__":
    import sys, json
    result = normalize(sys.argv[1])
    result["events"] = result["events"][:50]
    result["executed_addrs"] = result["executed_addrs"][:200]
    print(json.dumps(result, indent=2, ensure_ascii=False))
