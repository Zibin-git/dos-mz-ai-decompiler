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
# DOSBox-X DOSMISC debug: "Executing interrupt 21, ah=9, al=0"
INT21_EXEC_RE = re.compile(r"Executing interrupt (\d{1,2}), ah=([0-9A-Fa-f]+)", re.IGNORECASE)


def _classify(line: str) -> str:
    if INT21_EXEC_RE.search(line):
        return "int21"
    if EXEC_RE.search(line):
        return "exec"
    if CON_WRITE_RE.search(line):
        return "con_write"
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
                int_events.append(ev)
                dos_events.append(ev)
                if len(events) < max_events:
                    events.append(ev)
                continue
            m = SEGOFF_RE.search(line)
            kind = _classify(line)
            if not m:
                # DOS 级事件 (EXEC/FILES/CON) 无 seg:off, 单独保留为事件
                if kind in ("exec", "con_write", "int21", "interrupt"):
                    ev = {"ts": ts, "addr": None, "kind": kind, "raw": line[:200]}
                    em = EXEC_RE.search(line)
                    if em:
                        ev["program"] = em.group(1)
                    cm = CON_WRITE_RE.search(line)
                    if cm:
                        ev["bytes"] = int(cm.group(1))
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


if __name__ == "__main__":
    import sys, json
    result = normalize(sys.argv[1])
    result["events"] = result["events"][:50]
    result["executed_addrs"] = result["executed_addrs"][:200]
    print(json.dumps(result, indent=2, ensure_ascii=False))
