#!/usr/bin/env python3
"""QAS 题目集生成与评分 —— 覆盖 6 个开源 DOS 样本 (D3 + S3).

设计 (承接 docs/QA_LOGIC_EVALUATION_DESIGN.md §3, WORK_PLAN T4):
  - 四层各 8 题: L1 条件识别 / L2 触发识别 / L3 关系推理 / L4 参数推断;
  - **期望值来自原程序源码 + 原 exe 受控实证**, 绝不来自 recon 自身;
  - **答案由同一探针在 recon 文本上计算** (差分法): 期望与答案走同一套抽取逻辑,
    输入不同 (source vs recon), 因此不会出现「自己判自己」的循环论证;
  - 每题带 evidence: `src:<file>:<line>` 或 `exe:<capture-id>`, 可回溯.

用法:
  python tools/qas_suite.py --capture --sample find        # 采集受控实证
  python tools/qas_suite.py --build --sample all          # 生成 samples/oss/<n>/QAS.json
  python tools/qas_suite.py --score --sample mem --recon <dir-or-file>
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import platform_env as penv  # noqa: E402

# ---------------------------------------------------------------- 样本定义
SAMPLE_SPECS: dict[str, dict] = {
    "find": {
        "category": "D", "capability": "文本搜索（stdin/文件，退出码语义）",
        "sources": ["samples/oss/find/src/src/*.c", "samples/oss/find/src/kitten/*.c",
                    "samples/oss/find/src/tnyprntf/*.c"],
        "exe": "samples/oss/find/bin/find.exe",
        "runs": [
            {"id": "exe:find-hit", "cmd": "prog.exe FINDME DATA.TXT > out.txt",
             "inputs": {"DATA.TXT": "FINDME hello\r\nother line\r\nFINDME again\r\n"},
             "scenario": "hit"},
            {"id": "exe:find-miss", "cmd": "prog.exe ABSENT DATA.TXT > out.txt",
             "inputs": {"DATA.TXT": "alpha\r\nbeta\r\n"}, "scenario": "miss"},
            {"id": "exe:find-noargs", "cmd": "prog.exe > out.txt", "inputs": {},
             "scenario": "no_args"},
            {"id": "exe:find-badswitch", "cmd": "prog.exe /Z x DATA.TXT > out.txt",
             "inputs": {"DATA.TXT": "x\r\n"}, "scenario": "bad_switch"},
        ],
    },
    "xcopy": {
        "category": "D", "capability": "文件复制（命令行/开关/退出码）",
        "sources": ["samples/oss/xcopy/src/source/xcopy.c",
                    "samples/oss/xcopy/src/source/kitten.c"],
        "exe": "samples/oss/xcopy/bin/xcopy.exe",
        "runs": [
            {"id": "exe:xcopy-noargs", "cmd": "prog.exe > out.txt", "inputs": {},
             "scenario": "no_args"},
            {"id": "exe:xcopy-missing", "cmd": "prog.exe SRC.TXT DST.TXT > out.txt",
             "inputs": {"SRC.TXT": "hello\r\n"}, "scenario": "missing_dest"},
        ],
    },
    "edlin": {
        "category": "D", "capability": "行编辑器（命令脚本/文件写回）",
        "sources": ["samples/oss/edlin/src/edlin.c", "samples/oss/edlin/src/edlib.c",
                    "samples/oss/edlin/src/defines.c"],
        "exe": "samples/oss/edlin/bin/edlin.exe",
        "runs": [
            {"id": "exe:edlin-e", "cmd": "prog.exe T.TXT < CMDS.TXT > out.txt",
             "inputs": {"T.TXT": "alpha\r\nbeta\r\n", "CMDS.TXT": "e\r\n"},
             "scenario": "edit_exit"},
        ],
    },
    "mem": {
        "category": "S", "capability": "CPU/内存管理信息（BIOS/CMOS/EMS/XMS）",
        "sources": ["samples/oss/mem/src/source/mem.c", "samples/oss/mem/src/source/mem2.c",
                    "samples/oss/mem/src/source/memtest.c"],
        "exe": "samples/oss/mem/bin/mem.exe",
        "runs": [
            {"id": "exe:mem-default", "cmd": "prog.exe > out.txt", "inputs": {},
             "scenario": "default"},
        ],
    },
    "mode": {
        "category": "S", "capability": "硬件 I/O（视频/串口/并口端口与 BIOS）",
        "sources": ["samples/oss/mode/src/mode.c", "samples/oss/mode/src/modecon.c",
                    "samples/oss/mode/src/modeser.c", "samples/oss/mode/src/modevga.c",
                    "samples/oss/mode/src/modecp.c", "samples/oss/mode/src/modeopt.c",
                    "samples/oss/mode/src/modetsr.c", "samples/oss/mode/src/modepar.c"],
        "exe": "samples/oss/mode/bin/mode.exe",
        "runs": [
            {"id": "exe:mode-status", "cmd": "prog.exe > out.txt", "inputs": {},
             "scenario": "default"},
        ],
    },
    "edit": {
        "category": "S", "capability": "UI 功能（全屏 TUI/显存/键盘/蜂鸣端口）",
        "sources": ["samples/oss/edit/src/source/edit.c", "samples/oss/edit/src/source/video.c",
                    "samples/oss/edit/src/source/console.c", "samples/oss/edit/src/source/mouse.c"],
        "exe": "samples/oss/edit/bin/edit.exe",
        "runs": [],  # 全屏 TUI 走 int 16h 直读键盘, 无 stdin 脚本入口 → 动态不可观测
    },
}


# ---------------------------------------------------------------- 归一化
def norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


def _to_int(x) -> int | None:
    if isinstance(x, int):
        return x
    try:
        return int(str(x).strip(), 0)
    except ValueError:
        return None


# ---------------------------------------------------------------- 探针
# 每个探针: (text, *args) -> 值; 源码与 recon 共用同一实现.
def p_exit_codes(t: str):
    """退出码集合: exit(N) / AH=4C,AL=N / main 内 return N."""
    codes = {int(x) for x in re.findall(r"\bexit\s*\(\s*(\d+)\s*\)", t)}
    for m in re.finditer(r"(?:ah\s*=\s*0x4c|AH\s*=\s*0x4C)", t, re.I):
        seg = t[m.end():m.end() + 60]
        am = re.search(r"al\s*=\s*(\d+|0x[0-9a-fA-F]+)", seg, re.I)
        if am:
            codes.add(int(am.group(1), 0))
    return sorted(codes)


def p_exit_after(t: str, pattern: str):
    """匹配 pattern 后 800 字符内的退出码 (条件→退出 的因果邻接)."""
    m = re.search(pattern, t, re.S | re.I)
    if not m:
        return None
    seg = t[m.end():m.end() + 800]
    em = re.search(r"\bexit\s*\(\s*(\d+)\s*\)", seg)
    if em:
        return int(em.group(1))
    am = re.search(r"ah\s*=\s*0x4c[^\n]*?al\s*=\s*(\d+|0x[0-9a-fA-F]+)", seg, re.I | re.S)
    return int(am.group(1), 0) if am else None


def p_exit_for_guard(t: str, op: str, value: int):
    """形如 `if (... <op> value)` 的守卫 → 其块内退出码."""
    op_re = {"<": r"<", "<=": r"<=", ">": r">", ">=": r">=", "==": r"==", "!=": r"!="}[op]
    for m in re.finditer(r"if\s*\(([^)]{0,160})\)", t):
        cond = norm(m.group(1))
        if re.search(op_re + r"\s*" + str(value) + r"(?!\d)", cond):
            seg = t[m.end():m.end() + 900]
            em = re.search(r"\bexit\s*\(\s*(\d+)\s*\)", seg)
            if em:
                return int(em.group(1))
            am = re.search(r"ah\s*=\s*0x4c[^\n]*?al\s*=\s*(\d+|0x[0-9a-fA-F]+)", seg, re.I | re.S)
            if am:
                return int(am.group(1), 0)
    return None


def strip_comments(text: str) -> str:
    """评分前去掉注释: 防止把「写进注释的期望值」当成还原能力."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def p_ints(t: str):
    vals = {int(x, 16) for x in re.findall(r"int86\s*\(\s*0x([0-9a-fA-F]+)", t)}
    # Ghidra 软中断惯用法: pcVar = (code *)swi(0x21); (*pcVar)();
    vals |= {int(x, 16) for x in re.findall(r"\bswi\s*\(\s*0x([0-9a-fA-F]+)", t)}
    vals |= {int(x, 16) for x in re.findall(r"\bint\s+0x([0-9a-fA-F]+)\b", t)}
    return sorted(vals)


def p_ints_of(t: str, keyword: str):
    """关键字附近出现的中断号 (语义定位探针, 如 E801→int 15h)."""
    vals = set()
    for m in re.finditer(keyword, t, re.I):
        seg = t[max(0, m.start() - 80):m.end() + 80]
        vals |= {int(x, 16) for x in re.findall(r"int86\s*\(\s*0x([0-9a-fA-F]+)", seg)}
        vals |= {int(x, 16) for x in re.findall(r"\bswi\s*\(\s*0x([0-9a-fA-F]+)", seg)}
        vals |= {int(x, 16) for x in re.findall(r"\bint\s+0x([0-9a-fA-F]+)\b", seg)}
    return sorted(vals)


def p_ports_of(t: str, keyword: str):
    vals = set()
    for m in re.finditer(keyword, t, re.I):
        seg = t[max(0, m.start() - 80):m.end() + 80]
        vals |= {int(x, 16) for x in re.findall(
            r"\b(?:outp|inp|outportb|inportb)\s*\(\s*0x([0-9a-fA-F]+)", seg)}
    return sorted(vals)


def p_ports(t: str):
    vals = {int(x, 16) for x in re.findall(
        r"\b(?:outp|inp|outportb|inportb|out|in)\s*\(\s*0x([0-9a-fA-F]+)", t)}
    return sorted(vals)


def p_port_dir(t: str, port: int):
    h = f"0x{port:x}"
    out = len(re.findall(r"\b(?:outp|outportb|out)\s*\(\s*" + h, t, re.I))
    inp = len(re.findall(r"\b(?:inp|inportb|in)\s*\(\s*" + h, t, re.I))
    if out and inp:
        return "IN+OUT"
    return "OUT" if out else ("IN" if inp else "none")


def p_vram(t: str):
    if re.search(r"0x[bB]800", t):
        return "B800"
    if re.search(r"0x[aA]000", t):
        return "A000"
    return "none"


def p_commands(t: str):
    """单字符 switch 分支 (只取字母), 归一为小写."""
    vals = {c.lower() for c in re.findall(r"case\s+'([A-Za-z])'", t)}
    return sorted(vals)


def p_int21_ah(t: str):
    vals = set()
    for m in re.finditer(r"(?:\.h\.ah|ah)\s*=\s*(0x[0-9a-fA-F]+|\d+)", t):
        v = int(m.group(1), 0)
        if 0 <= v <= 0xFF:
            vals.add(v)
    return sorted(vals)


def p_has_string(t: str, needle: str):
    return needle.lower() in t.lower()


def p_string_count(t: str):
    ss = [s for s in re.findall(r'"([^"\\\n]{8,80})"', t)
          if ".h" not in s and "#" not in s]
    return len(ss)


def p_longest_string(t: str):
    ss = [s for s in re.findall(r'"([^"\\\n]{8,80})"', t)
          if ".h" not in s and "#" not in s]
    return max(ss, key=len) if ss else ""


def p_argc_guards(t: str):
    return sorted({norm(c) for c in re.findall(r"if\s*\(([^)]{0,120}argc[^)]{0,60})\)", t)})


def p_count(t: str, pattern: str):
    return len(re.findall(pattern, t, re.I))


def p_order(t: str, a_pat: str, b_pat: str):
    """a 是否出现在 b 之前 (关系推理用)."""
    ma, mb = re.search(a_pat, t, re.I), re.search(b_pat, t, re.I)
    if not ma or not mb:
        return None
    return ma.start() < mb.start()


def p_has(t: str, pattern: str):
    return bool(re.search(pattern, t, re.I | re.S))


PROBES = {
    "exit_codes": (p_exit_codes, "set"),
    "exit_after": (p_exit_after, "num"),
    "exit_for_guard": (p_exit_for_guard, "num"),
    "ints": (p_ints, "set"),
    "ints_of": (p_ints_of, "set"),
    "ports_of": (p_ports_of, "set"),
    "ports": (p_ports, "set"),
    "port_dir": (p_port_dir, "exact"),
    "vram": (p_vram, "exact"),
    "commands": (p_commands, "set"),
    "int21_ah": (p_int21_ah, "set"),
    "has_string": (p_has_string, "bool"),
    "string_count": (p_string_count, "num"),
    "longest_string": (p_longest_string, "exact"),
    "argc_guards": (p_argc_guards, "set"),
    "count": (p_count, "num"),
    "order": (p_order, "bool"),
    "has": (p_has, "bool"),
}


def run_probe(probe: str, text: str, args: list):
    fn, kind = PROBES[probe]
    return fn(text, *args), kind


# ---------------------------------------------------------------- 题目锚点
# 每条: (layer, prompt, probe, args, evidence)
# args 为空表示无参; 期望值由源码/实证计算, 不写死.
ANCHORS: dict[str, dict[str, list]] = {
    "find": {
        "L1": [
            ("未知开关导致语法错误时程序退出码是多少？", "exit_after", [r"default:\s*usage\s*\(cat\)"], "src:find.c:130"),
            ("缺少搜索字符串时退出码是多少？", "exit_after", [r"c\s*>=\s*argc"], "src:find.c:145"),
            ("是否支持忽略大小写开关 /I？", "commands", [], "src:find.c:100"),
            ("是否支持只计数的 /C 开关？", "commands", [], "src:find.c:90"),
            ("是否支持显示行号的 /N 开关？", "commands", [], "src:find.c:113"),
            ("是否支持反向匹配的 /V 开关？", "commands", [], "src:find.c:122"),
            ("程序对命令行参数个数的检查有几处？", "argc_guards", [], "src:find.c:105"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:find.c:130,145,277"),
        ],
        "L2": [
            ("打开文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3d"], "src:find_str.c"),
            ("读取文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3f"], "src:find_str.c"),
            ("关闭文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3e"], "src:find_str.c"),
            ("写输出使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x40"], "src:find_str.c"),
            ("程序通过哪些 DOS 功能号完成文件/设备 I/O？", "int21_ah", [], "src:find_str.c"),
            ("是否定义了「无此文件」错误消息？", "has_string", ["No such file"], "src:find.c"),
            ("是否定义了「无法打开文件」错误消息？", "has_string", ["Cannot open file"], "src:find.c"),
            ("输出分隔行/文件名头是否来自程序字符串常量？", "has_string", ["----------------"], "src:find.c"),
        ],
        "L3": [
            ("开关解析是否发生在文件访问之前？", "order", [r"case\s+'[A-Za-z]'", r"\.h\.ah\s*=\s*0x3d"], "src:find.c:80"),
            ("命中与未命中是否对应不同退出码？", "exit_codes", [], "src:find.c:277"),
            ("程序是否涉及显存访问？", "vram", [], "src:find.c"),
            ("程序是否涉及端口 I/O？", "ports", [], "src:find.c"),
            ("是否用 int86 直接调 BIOS/DOS？", "ints", [], "src:find.c"),
            ("程序是否处理多文件（逐文件输出头）？", "has_string", ["----------------"], "src:find.c:240"),
            ("是否支持 /I 与 /V 的组合（各自独立开关位）？", "count", [r"ignore_case|invert_search"], "src:find.c"),
            ("搜索字符串是否来自 argv 而非内置常量？", "has", [r"needle\s*=\s*argv"], "src:find.c:152"),
        ],
        "L4": [
            ("语法错误的退出码数值是多少？", "exit_after", [r"default:\s*usage\s*\(cat\)"], "src:find.c:130"),
            ("缺少搜索串的退出码数值是多少？", "exit_after", [r"c\s*>=\s*argc"], "src:find.c:145"),
            ("是否定义了「无此文件」错误消息？", "has_string", ["No such file"], "src:find.c"),
            ("是否定义了「无法打开文件」错误消息？", "has_string", ["Cannot open file"], "src:find.c"),
            ("命令行参数检查条件有几条？", "argc_guards", [], "src:find.c"),
            ("程序中有多少个单字符开关分支？", "commands", [], "src:find.c"),
            ("文件 I/O 用到的 DOS 功能号集合是什么？", "int21_ah", [], "src:find_str.c"),
            ("程序共有多少处参数个数判断？", "count", [r"argc"], "src:find.c"),
        ],
    },
    "xcopy": {
        "L1": [
            ("文件参数少于 1 个或首个开关为 ? 时退出码是多少？", "exit_for_guard", ["<", 1], "src:xcopy.c:162"),
            ("文件参数多于 2 个时退出码是多少？", "exit_for_guard", [">", 2], "src:xcopy.c:167"),
            ("源文件未找到时退出码是多少？", "exit_after", [r"if\s*\(\s*!file_found\s*\)"], "src:xcopy.c:391"),
            ("源路径过长时退出码是多少？", "exit_after", [r"Source path too long"], "src:xcopy.c:260"),
            ("目标路径过长时退出码是多少？", "exit_after", [r"Destination path too long"], "src:xcopy.c:306"),
            ("是否检测循环复制（cyclic copy）？", "has_string", ["cyclic copy"], "src:xcopy.c:374"),
            ("程序是否解析命令行开关？", "has", [r"switchargv"], "src:xcopy.c:158"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:xcopy.c:165,394"),
        ],
        "L2": [
            ("程序输出帮助信息的触发条件是什么？", "exit_for_guard", ["<", 1], "src:xcopy.c:162"),
            ("打开源文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3d"], "src:xcopy.c"),
            ("读取源文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3f"], "src:xcopy.c"),
            ("写目标文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x40"], "src:xcopy.c"),
            ("关闭文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3e"], "src:xcopy.c"),
            ("是否在退出时统计并输出复制文件数？", "has", [r"atexit\s*\(\s*exit_fn"], "src:xcopy.c:176"),
            ("是否有「文件未找到」消息？", "has_string", ["File not found"], "src:xcopy.c:392"),
            ("是否按开关 /F 输出完整源/目标名？", "has", [r"switch_full|switch_f"], "src:xcopy.c"),
        ],
        "L3": [
            ("参数个数检查是否先于实际复制？", "order", [r"fileargc\s*<\s*1", r"xcopy_files\s*\("], "src:xcopy.c:160"),
            ("未找到文件与复制成功是否走不同退出码？", "exit_codes", [], "src:xcopy.c:394"),
            ("程序是否涉及显存访问？", "vram", [], "src:xcopy.c"),
            ("程序是否涉及端口 I/O？", "ports", [], "src:xcopy.c"),
            ("是否支持递归复制子目录（/S 或 /E）？", "has", [r"switch_subdir|switch_tree|switch_emptydir"], "src:xcopy.c:610"),
            ("是否支持覆盖确认（/Y、COPYCMD）？", "has", [r"COPYCMD|switch_confirm"], "src:xcopy.c:177"),
            ("复制流程是否按文件逐个进行（findfirst/findnext）？", "has", [r"findfirst"], "src:xcopy.c:665"),
            ("是否用 atexit 注册退出时统计？", "has", [r"atexit"], "src:xcopy.c:176"),
        ],
        "L4": [
            ("无参数运行时的退出码数值是多少？", "exit_for_guard", ["<", 1], "src:xcopy.c:162"),
            ("参数过多时的退出码数值是多少？", "exit_for_guard", [">", 2], "src:xcopy.c:167"),
            ("是否有「文件未找到」消息？", "has_string", ["File not found"], "src:xcopy.c:392"),
            ("是否有「参数个数无效」消息？", "has_string", ["Invalid number of parameters"], "src:xcopy.c:169"),
            ("程序用到的 DOS 功能号集合是什么？", "int21_ah", [], "src:xcopy.c"),
            ("是否使用 Windows 长文件名/短名转换？", "has", [r"MAXFILE|MAXEXT|MAXPATH"], "src:xcopy.c:139"),
            ("是否定义了日期比较（/D 开关）？", "has", [r"THEDATE|Invalid date"], "src:xcopy.c:206"),
            ("程序支持的开关分支有多少个？", "count", [r"strcmp\s*\(\s*tmp_switch"], "src:xcopy.c"),
        ],
    },
    "edlin": {
        "L1": [
            ("程序在什么条件下进入文件编辑（要求参数个数）？", "argc_guards", [], "src:edlin.c:266"),
            ("命令 'e' 的语义是什么？", "commands", [], "src:edlin.c:221"),
            ("命令 'q' 的语义是什么？", "commands", [], "src:edlin.c:209"),
            ("命令 'l' 的语义是什么？", "commands", [], "src:edlin.c:198"),
            ("命令 's' 的语义是什么？", "commands", [], "src:edlin.c:241"),
            ("命令 'r' 的语义是什么？", "commands", [], "src:edlin.c:249"),
            ("命令 'd' 的语义是什么？", "commands", [], "src:edlin.c:179"),
            ("程序支持哪些单字符命令？", "commands", [], "src:edlin.c:151-249"),
        ],
        "L2": [
            ("读取键盘使用哪个 BIOS 中断？", "ints", [], "src:edlin.c"),
            ("打开文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3d"], "src:edlin.c"),
            ("写文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x40"], "src:edlin.c"),
            ("读取文件使用哪个 DOS 功能号（十进制）？", "count", [r"\.h\.ah\s*=\s*0x3f"], "src:edlin.c"),
            ("程序退出时返回什么值？", "has", [r"return\s+0\s*;"], "src:edlin.c:296"),
            ("是否输出程序版本/版权信息？", "has_string", ["copyright"], "src:edlin.c"),
            ("是否使用 catgets 做消息本地化？", "has", [r"catgets"], "src:edlin.c"),
            ("是否支持 'w' 写文件命令？", "has", [r"case\s+'w'"], "src:edlin.c:222"),
        ],
        "L3": [
            ("'e' 与 'q' 是否都退出但写回行为不同？", "has", [r"case\s+'e'"], "src:edlin.c:221"),
            ("文件打开是否先于命令循环？", "order", [r"int86\s*\(\s*0x16", r"case\s+'e'"], "src:edlin.c"),
            ("命令分派是否基于单字符 switch？", "commands", [], "src:edlin.c:150"),
            ("程序是否涉及显存访问？", "vram", [], "src:edlin.c"),
            ("程序是否涉及端口 I/O？", "ports", [], "src:edlin.c"),
            ("是否使用嵌套编辑循环（读取命令→执行）？", "has", [r"while\s*\("], "src:edlin.c"),
            ("是否对参数个数做上限/下限检查？", "count", [r"argc"], "src:edlin.c"),
            ("是否输出 '*' 提示符等待命令？", "has_string", ["*"], "src:edlin.c"),
        ],
        "L4": [
            ("命令行参数检查条件是什么？", "argc_guards", [], "src:edlin.c:266"),
            ("程序支持的单字符命令集合是什么？", "commands", [], "src:edlin.c"),
            ("程序用到的 BIOS 中断号集合是什么？", "ints", [], "src:edlin.c"),
            ("程序用到的 DOS 功能号集合是什么？", "int21_ah", [], "src:edlin.c"),
            ("是否输出程序版权信息？", "has_string", ["copyright"], "src:edlin.c"),
            ("是否定义了 edlin 程序名标识？", "has_string", ["edlin"], "src:edlin.c"),
            ("程序定义的函数数量大约是多少？", "count", [r"^\w[\w\s\*]*\w+\s*\([^;]*\)\s*\{"], "src:edlin.c"),
            ("退出返回值是多少？", "has", [r"return\s+0\s*;"], "src:edlin.c:296"),
        ],
    },
    "mem": {
        "L1": [
            ("扩展内存探测（E801/E820）使用哪个 BIOS 中断（十进制）？", "ints_of", [r"e801|e820"], "src:mem.c:557"),
            ("EMS 内存探测（INT 67h）使用哪个中断（十进制）？", "ints_of", [r"int 0x67"], "src:mem.c:599"),
            ("多路复用器检测使用哪个中断（十进制）？", "ints_of", [r"0x2f|0x4300|multiplex"], "src:mem.c:637"),
            ("CMOS 访问使用哪些端口？", "ports", [], "src:mem.c"),
            ("指定模块不在内存时退出码是多少？", "exit_after", [r"is not currently in memory"], "src:mem2.c:974"),
            ("出现致命错误时退出码是多少？", "has", [r"exit\s*\(\s*1\s*\)"], "src:mem.c:1033"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:mem.c"),
            ("是否支持 /F 过滤模块名？", "has", [r"/F|filter"], "src:mem.c"),
        ],
        "L2": [
            ("输出内存表头使用什么字符串？", "has_string", ["Memory Type"], "src:mem.c"),
            ("是否输出 Conventional 段？", "has_string", ["Conventional"], "src:mem.c"),
            ("是否输出 Extended (XMS) 段？", "has_string", ["Extended (XMS)"], "src:mem.c"),
            ("是否输出 Total memory 汇总行？", "has_string", ["Total memory"], "src:mem.c"),
            ("端口 I/O 是否用于 CMOS（0x70/0x71）？", "ports", [], "src:mem.c"),
            ("程序用到的中断号集合是什么？", "ints", [], "src:mem.c"),
            ("CMOS 索引端口方向是什么？", "port_dir", [0x70], "src:mem.c"),
            ("CMOS 数据端口方向是什么？", "port_dir", [0x71], "src:mem.c"),
        ],
        "L3": [
            ("CMOS 索引端口与数据端口是否成对使用？", "ports", [], "src:mem.c"),
            ("内存探测是否先于结果输出？", "order", [r"int86\s*\(\s*0x15", r"Memory Type"], "src:mem.c"),
            ("程序是否涉及显存访问？", "vram", [], "src:mem.c"),
            ("是否同时用 BIOS(0x15) 与 EMS(0x67) 两条路径？", "ints", [], "src:mem.c"),
            ("是否用 INT 2Fh 检测 DOS 扩展？", "ints", [], "src:mem.c"),
            ("是否按参数过滤输出模块？", "has", [r"argc\s*==\s*2|argc\s*>\s*2"], "src:mem2.c"),
            ("是否有错误路径统一 exit(1)？", "has", [r"exit\s*\(\s*1\s*\)"], "src:mem.c:1033"),
            ("是否输出 Upper/Reserved 段？", "has_string", ["Upper"], "src:mem.c"),
        ],
        "L4": [
            ("CMOS 索引端口地址是多少？", "ports", [], "src:mem.c"),
            ("CMOS 数据端口地址是多少？", "ports", [], "src:mem.c"),
            ("程序用到的中断号集合是什么？", "ints", [], "src:mem.c"),
            ("程序用到的 DOS 功能号集合是什么？", "int21_ah", [], "src:mem.c"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:mem.c"),
            ("是否输出「Memory Type」表头？", "has_string", ["Memory Type"], "src:mem.c"),
            ("是否输出「Extended (XMS)」段？", "has_string", ["Extended (XMS)"], "src:mem.c"),
            ("MODULE_NOT_FOUND 的退出码是多少？", "exit_after", [r"is not currently in memory"], "src:mem2.c:974"),
        ],
    },
    "mode": {
        "L1": [
            ("无参数或 /STA 时程序做什么？", "has", [r"/STA"], "src:mode.c:40"),
            ("无效打印机端口号退出码是多少？", "exit_after", [r"Invalid printer port number"], "src:mode.c:84"),
            ("LPT 端口号合法范围是多少（1-4）？", "has", [r"args\[0\]\s*<\s*'1'"], "src:mode.c:81"),
            ("程序使用的 BIOS 中断集合是什么？", "ints", [], "src:modecon.c"),
            ("视频模式切换使用哪个 BIOS 中断（十进制）？", "ints_of", [r"0x10|setmode|video"], "src:modecon.c:179"),
            ("串口配置使用哪个 BIOS 中断（十进制）？", "ints_of", [r"0x14|serial"], "src:modeser.c"),
            ("CRTC 探测用什么端口基址？", "has", [r"testCRTC\s*\(\s*0x3b4|testCRTC\s*\(\s*0x3d4"], "src:modecon.c:392"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:mode.c"),
        ],
        "L2": [
            ("输出串口状态标题使用什么字符串？", "has_string", ["*** SERIAL PORT"], "src:modeser.c"),
            ("无效语法时输出什么提示？", "has_string", ["Unknown device or syntax error"], "src:mode.c:145"),
            ("是否输出内部错误码？", "has_string", ["Internal error"], "src:mode.c:138"),
            ("是否支持 LPT 重定向到 COM？", "has", [r"lpt1:=com1:|redirect"], "src:mode.c"),
            ("程序是否写视频显存？", "vram", [], "src:modevga.c"),
            ("视频模式设置走 int 10h 的哪个功能？", "has", [r"ah\s*=\s*0x00|0x0f"], "src:modecon.c"),
            ("程序是否读取键盘中断（0x16）？", "ints", [], "src:modecon.c"),
            ("无效参数是否统一 exit(1)？", "has", [r"exit\s*\(\s*1\s*\)"], "src:mode.c"),
        ],
        "L3": [
            ("是否先探测 CRTC 再设置模式？", "order", [r"testCRTC", r"int86\s*\(\s*0x10"], "src:modecon.c:392"),
            ("串口状态查询与设置是否走同一 int 14h 路径？", "has", [r"int86\s*\(\s*0x14"], "src:modeser.c"),
            ("打印机状态查询是否用 int 17h？", "ints", [], "src:modepar.c"),
            ("程序是否同时操作视频与串口/并口？", "ints", [], "src:mode.c"),
            ("是否为 CON 模式设置颜色/行列（BW/CO）？", "has", [r"BW40|CO40|BW80|CO80"], "src:mode.c:17"),
            ("是否处理代码页设置（CP PREP）？", "has", [r"CP\s*PREP|codepage"], "src:modecp.c"),
            ("是否检测两块活动 CRTC（单色+彩色）？", "has", [r"testCRTC\s*\(\s*0x3b4\)\s*&&\s*testCRTC\s*\(\s*0x3d4\)"], "src:modecon.c:392"),
            ("程序是否涉及显存 A000 段？", "vram", [], "src:modevga.c"),
        ],
        "L4": [
            ("无效打印机端口的退出码是多少？", "exit_after", [r"Invalid printer port number"], "src:mode.c:84"),
            ("程序用到的中断号集合是什么？", "ints", [], "src:mode.c"),
            ("程序用到的 DOS 功能号集合是什么？", "int21_ah", [], "src:mode.c"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:mode.c"),
            ("是否输出串口状态标题？", "has_string", ["SERIAL PORT"], "src:modeser.c:42"),
            ("是否有「未知设备/语法错误」提示？", "has_string", ["Unknown device"], "src:mode.c:145"),
            ("是否使用 0x3B4/0x3D4 两个 CRTC 基址？", "has", [r"0x3b4"], "src:modecon.c"),
            ("CON 模式支持哪些行列/颜色关键字？", "has", [r"BW40"], "src:mode.c:17"),
        ],
    },
    "edit": {
        "L1": [
            ("无效命令行开关时退出码是多少？", "exit_after", [r"Invalid parameter"], "src:edit.c:100"),
            ("显示帮助后退出码是多少？", "exit_after", [r"Display this help message"], "src:edit.c:116"),
            ("程序是否用 classify_args 分离文件参数与选项？", "has", [r"classify_args\s*\("], "src:edit.c:43"),
            ("文本显存段是什么？", "vram", [], "src:video.c"),
            ("视频状态端口是什么？", "ports", [], "src:video.c"),
            ("蜂鸣使用哪些定时器端口？", "ports", [], "src:console.c"),
            ("程序读取键盘使用哪个中断（十进制）？", "ints_of", [r"0x16|key"], "src:edit.c"),
            ("程序存在哪些退出码？", "exit_codes", [], "src:edit.c"),
        ],
        "L2": [
            ("渲染屏幕时写哪个显存段？", "vram", [], "src:video.c"),
            ("等待垂直回扫读取哪个端口？", "port_dir", [0x3DA], "src:video.c:293"),
            ("PIT 命令端口写入什么值？", "has", [r"outp\s*\(\s*0x43\s*,\s*0xb6"], "src:console.c:168"),
            ("PIT 通道 2 数据端口是什么？", "port_dir", [0x42], "src:console.c:169"),
            ("扬声器开关端口是什么？", "port_dir", [0x61], "src:console.c:171"),
            ("是否使用 int 16h 读键？", "ints", [], "src:edit.c"),
            ("是否使用 int 2Fh 检测驻留程序？", "ints", [], "src:edit.c"),
            ("是否有 /R 只读开关？", "has", [r"/R|read.only"], "src:edit.c"),
        ],
        "L3": [
            ("写显存前是否等待垂直回扫？", "order", [r"inp\s*\(\s*0x3da", r"0xb800"], "src:video.c:293"),
            ("PIT 编程顺序是否为 0x43→0x42→0x61？", "order", [r"outp\s*\(\s*0x43", r"outp\s*\(\s*0x61"], "src:console.c:168"),
            ("键盘读取是否发生在编辑主循环内？", "has", [r"int86\s*\(\s*0x16"], "src:edit.c"),
            ("程序是否同时涉及显存与端口 I/O？", "ports", [], "src:video.c"),
            ("是否使用 int 2Ah 取系统日期/时间？", "ints", [], "src:edit.c"),
            ("是否支持鼠标（int 33h）？", "has", [r"int86\s*\(\s*0x33|mouse"], "src:mouse.c"),
            ("是否支持多文件编辑（argv 多参数）？", "has", [r"fileargs|argc"], "src:edit.c"),
            ("蜂鸣是否通过 PIT 通道 2 实现？", "has", [r"0x42"], "src:console.c"),
        ],
        "L4": [
            ("无效开关的退出码数值是多少？", "exit_after", [r"Invalid parameter"], "src:edit.c:100"),
            ("视频状态端口地址是多少？", "ports", [], "src:video.c"),
            ("PIT 命令端口地址是多少？", "ports", [], "src:console.c"),
            ("扬声器端口地址是多少？", "ports", [], "src:console.c"),
            ("文本显存段地址是什么？", "vram", [], "src:video.c"),
            ("PIT 命令字节是多少？", "has", [r"0xb6"], "src:console.c:168"),
            ("程序用到的中断号集合是什么？", "ints", [], "src:edit.c"),
            ("是否有「无效参数」提示？", "has_string", ["Invalid parameter"], "src:edit.c:99"),
        ],
    },
}


# ---------------------------------------------------------------- 采集实证
def capture_sample(name: str, timeout: int = 90) -> dict:
    """跑原 exe 取真实输出/退出码 (类 S 全屏程序返回 unavailable)."""
    import rerun_parity as rp
    spec = SAMPLE_SPECS[name]
    ev = {"sample": name, "exe": spec["exe"], "runs": {}}
    for run in spec["runs"]:
        work = penv.work_dir("qas_runs") / name / run["scenario"]
        inputs = {k: v.encode("latin-1") for k, v in run["inputs"].items()}
        try:
            r = rp.run_capture(str(ROOT / spec["exe"]), str(work), run["cmd"], inputs, timeout)
            out = r["out_bytes"]
            ev["runs"][run["scenario"]] = {
                "id": run["id"], "cmd": run["cmd"],
                "exit_code": r["exit_code"], "out_len": len(out),
                "sha256": r["sha256"], "first_line": out.split(b"\r\n")[0].decode("latin-1", "replace"),
                "out_text_head": out[:2000].decode("latin-1", "replace"),
            }
        except Exception as e:  # noqa: BLE001 - 采集失败要如实记录, 不掩盖
            ev["runs"][run["scenario"]] = {"id": run["id"], "error": str(e)[:300]}
    if not spec["runs"]:
        ev["unavailable"] = "全屏 TUI 经 int 16h 直读键盘, 无 stdin 脚本入口, 动态不可观测"
    out_path = ROOT / "samples" / "oss" / name / "qas_evidence.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
    return ev


# ---------------------------------------------------------------- 构建题目集
def read_sources(name: str) -> tuple[str, dict]:
    parts, index = [], {}
    for pat in SAMPLE_SPECS[name]["sources"]:
        for f in sorted(glob.glob(str(ROOT / pat))):
            txt = Path(f).read_text(encoding="latin-1", errors="replace")
            rel = str(Path(f).relative_to(ROOT)).replace("\\", "/")
            index[rel] = txt
            parts.append(txt)
    return "\n".join(parts), index


def build_sample(name: str) -> dict:
    text, index = read_sources(name)
    ev_path = ROOT / "samples" / "oss" / name / "qas_evidence.json"
    evidence = json.loads(ev_path.read_text(encoding="utf-8")) if ev_path.exists() else {"runs": {}}
    questions, problems = [], []
    for layer in ("L1", "L2", "L3", "L4"):
        n = 0
        for (prompt, probe, args, evid) in ANCHORS[name][layer]:
            val, kind = run_probe(probe, text, args)
            n += 1
            ok = val not in (None, [], "", "none") or probe in ("vram", "ports", "ints")
            if not ok:
                problems.append(f"{layer}#{n} {probe}{args} -> {val!r}")
            questions.append({
                "id": f"{name}-{layer}-{n:02d}", "layer": layer, "prompt": prompt,
                "probe": probe, "args": args, "expect": val, "check": kind,
                "evidence": evid, "source_derived": True,
            })
    # 动态实证题: 退出码/输出首行 由原 exe 实跑确认
    for scen, run in (evidence.get("runs") or {}).items():
        if "exit_code" not in run or run["exit_code"] is None:
            continue
        questions.append({
            "id": f"{name}-DYN-{scen}", "layer": "DYN",
            "prompt": f"场景「{scen}」下原 exe 的真实退出码是多少？",
            "probe": "dyn_exit", "args": [scen], "expect": run["exit_code"], "check": "num",
            "evidence": run.get("id", f"exe:{scen}"), "source_derived": False,
            "dynamic_verified": True,
        })
    return {
        "sample": name, "category": SAMPLE_SPECS[name]["category"],
        "capability": SAMPLE_SPECS[name]["capability"],
        "exe": SAMPLE_SPECS[name]["exe"],
        "generated_by": "tools/qas_suite.py",
        "ground_truth": "原程序源码 + 原 exe 受控实证 (绝不含 recon)",
        "questions": questions,
        "build_problems": problems,
        "evidence_runs": {k: {"exit_code": v.get("exit_code"), "out_len": v.get("out_len")}
                          for k, v in (evidence.get("runs") or {}).items()},
    }


# ---------------------------------------------------------------- 评分
def collect_recon(paths: list[str]) -> str:
    parts = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            for f in sorted(pp.rglob("*.c")):
                parts.append(f.read_text(encoding="latin-1", errors="replace"))
        elif pp.exists():
            parts.append(pp.read_text(encoding="latin-1", errors="replace"))
    return "\n".join(parts)


def answer_dyn_exit(recon_text: str, scenario: str, qas: dict) -> int | None:
    """recon 对「某场景退出码」的回答: 找该场景守卫附近的退出码.

    只认 recon 自己编码的因果 (条件→AH=4C/exit), 不读期望值.
    """
    # 场景→守卫特征. 与语言无关: 只依赖比较结构与常量, 不依赖变量名.
    guard = {"no_args": (r"<\s*1", r"==\s*0"),
             "miss": (r"file_found|not\s*found", None),
             "hit": (r"file_found|found", None),
             "missing_dest": (r"file_found|not\s*found", None),
             "default": None, "edit_exit": None}.get(scenario)
    if guard is None:
        codes = p_exit_codes(recon_text)
        return codes[0] if len(codes) == 1 else None
    for pat in [g for g in guard if g]:
        m = re.search(pat, recon_text, re.I)
        if not m:
            continue
        # 向前后各 1200 字符找退出码
        seg = recon_text[max(0, m.start() - 1200):m.end() + 1200]
        c = p_exit_after(seg, re.escape(m.group(0)))
        if c is not None:
            return c
    return None


def score_sample(name: str, recon_paths: list[str]) -> dict:
    qas_path = ROOT / "samples" / "oss" / name / "QAS.json"
    qas = json.loads(qas_path.read_text(encoding="utf-8"))
    text = strip_comments(collect_recon(recon_paths))
    layers, details = {}, []
    for q in qas["questions"]:
        if q["probe"] == "dyn_exit":
            ans = answer_dyn_exit(text, q["args"][0], qas)
            kind = "num"
        else:
            ans, kind = run_probe(q["probe"], text, q["args"])
        ok = False
        if ans is not None and q["expect"] is not None:
            if kind in ("set",):
                ea = q["expect"] if isinstance(q["expect"], list) else [q["expect"]]
                aa = ans if isinstance(ans, list) else [ans]
                ok = sorted(map(str, ea)) == sorted(map(str, aa))
            elif kind == "num":
                ea, aa = _to_int(q["expect"]), _to_int(ans)
                ok = ea is not None and aa is not None and ea == aa
            elif kind == "bool":
                ok = bool(ans) == bool(q["expect"])
            else:
                ok = str(ans).strip() == str(q["expect"]).strip()
        details.append({"id": q["id"], "layer": q["layer"], "prompt": q["prompt"],
                        "expect": q["expect"], "answer": ans, "correct": ok,
                        "evidence": q["evidence"]})
        layers.setdefault(q["layer"], []).append(ok)
    by_layer = {k: round(sum(v) / len(v), 4) for k, v in layers.items() if k.startswith("L")}
    # 计分只用 L1-L4 各 8 题; 动态题单列 (L2 已含, 不额外加权)
    qas_score = round(sum(by_layer.values()) / len(by_layer), 4) if by_layer else 0.0
    return {"sample": name, "QAS": qas_score, "QAS_layers": by_layer,
            "pass": qas_score >= 0.9, "n_questions": len(qas["questions"]),
            "recon_chars": len(text), "details": details}


def main():
    ap = argparse.ArgumentParser(description="QAS 题目集生成/评分")
    ap.add_argument("--sample", default="all")
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--capture", action="store_true")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--recon", nargs="*", default=[])
    ap.add_argument("--json")
    args = ap.parse_args()
    names = list(SAMPLE_SPECS) if args.sample == "all" else [args.sample]
    results = {}
    for n in names:
        if n not in SAMPLE_SPECS:
            raise SystemExit(f"未知样本 {n}")
        if args.capture:
            results[n] = capture_sample(n)
        if args.build:
            built = build_sample(n)
            path = ROOT / "samples" / "oss" / n / "QAS.json"
            path.write_text(json.dumps(built, ensure_ascii=False, indent=2), encoding="utf-8")
            results[n] = {"questions": len(built["questions"]),
                          "problems": built["build_problems"], "path": str(path)}
        if args.score:
            if not args.recon:
                raise SystemExit("--score 需要 --recon <dir-or-file> ...")
            results[n] = score_sample(n, args.recon)
    print(json.dumps(results, ensure_ascii=False, indent=2)[:12000])
    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
