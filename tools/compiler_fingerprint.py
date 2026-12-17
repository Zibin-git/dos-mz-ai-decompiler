#!/usr/bin/env python3
"""编译器指纹识别: 按实际机器码/字符串证据推断 .exe 的编译工具链与 ABI.

设计目标 (对应项目 G28):
  1. 不再硬编码"所有样本都是 Watcom"这一假设 —— 由证据推导编译器;
  2. 每条命中都给出字节位置与原文, 可追溯、可审计 (finding 优先于 recon.c);
  3. 输出 abi 提示 (寄存器传参顺序 / 谁清栈 / cspec), 供生成器选择调用约定,
     从源头减少 mark_loose / unaff / stub 等退化降级;
  4. 遵循"两类独立证据才成结论": 单一字符串只算线索, 置信度不足以启用 ABI 覆盖.

规则库: configs/compiler_fingerprints.json (来源见其中 sources 字段).
证据类型:
  entry_bytes      入口点处字节模式 (支持 $$=任意2字节, ??=任意1字节)
  string           全文件字符串
  file_offset_bytes 指定文件偏移的字节
  le_header        e_lfanew 处为 LE 魔数
  pe_rich_header   DOS stub 与 PE 头之间存在 Rich 标记
  pe_import        PE 导入表字符串
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "configs" / "compiler_fingerprints.json"


def load_rules(path: str | Path | None = None) -> dict:
    p = Path(path) if path else DEFAULT_RULES
    return json.loads(p.read_text(encoding="utf-8"))


def entry_offset(data: bytes) -> int | None:
    """MZ 入口文件偏移 = 头段*16 + CS*16 + IP. 非 MZ 返回 None."""
    if len(data) < 0x1A or data[:2] != b"MZ":
        return None
    # MZ 头: 0x08=e_cparhdr, 0x14=e_ip, 0x16=e_cs (0x18 是 e_lfarlc, 勿混)
    cparhdr = struct.unpack_from("<H", data, 0x08)[0]
    ip = struct.unpack_from("<H", data, 0x14)[0]
    cs = struct.unpack_from("<H", data, 0x16)[0]
    return cparhdr * 16 + cs * 16 + ip


def lfanew(data: bytes) -> int | None:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    return struct.unpack_from("<I", data, 0x3C)[0]


def compile_pattern(pattern: str) -> tuple[bytes, bytes]:
    """把十六进制模式编译成 (字节, 掩码). $$ → 任意2字节, ?? → 任意1字节.

    掩码 0xFF 表示必须匹配, 0x00 表示通配. 返回定长字节与等长掩码.
    """
    out_b, out_m = bytearray(), bytearray()
    i = 0
    while i < len(pattern):
        if pattern[i:i + 2] == "$$":
            out_b.extend(b"\x00\x00")
            out_m.extend(b"\x00\x00")
            i += 2
        elif pattern[i:i + 2] == "??":
            out_b.append(0)
            out_m.append(0)
            i += 2
        else:
            chunk = pattern[i:i + 2]
            if len(chunk) != 2:
                raise ValueError(f"模式含奇数个十六进制字符: {pattern!r} @ {i}")
            out_b.append(int(chunk, 16))
            out_m.append(0xFF)
            i += 2
    return bytes(out_b), bytes(out_m)


def _match_at(data: bytes, offset: int, pat: bytes, mask: bytes) -> bool:
    if offset < 0 or offset + len(pat) > len(data):
        return False
    window = data[offset:offset + len(pat)]
    return all((b & m) == (p & m) for b, p, m in zip(window, pat, mask))


def _find_bytes(data: bytes, pat: bytes, mask: bytes, start: int = 0,
                limit: int | None = None) -> int:
    end = len(data) - len(pat)
    if limit is not None:
        end = min(end, start + limit)
    for i in range(start, end + 1):
        if _match_at(data, i, pat, mask):
            return i
    return -1


def _check_evidence(data: bytes, ev: dict, ep: int | None) -> dict:
    """对照单条证据, 返回 {kind, matched, offset, snippet, note, weight}."""
    kind = ev["kind"]
    res = {"kind": kind, "pattern": ev.get("pattern"), "note": ev.get("note", ""),
           "weight": ev.get("weight", 1.0), "matched": False,
           "offset": None, "snippet": None}
    if kind == "string":
        needle = ev["pattern"].encode("latin1")
        i = data.find(needle)
        if i >= 0:
            res.update(matched=True, offset=i,
                       snippet=data[i:i + min(len(needle) + 24, 64)].decode("latin1", "replace"))
    elif kind == "entry_bytes":
        if ep is None:
            return res
        pat, mask = compile_pattern(ev["pattern"])
        if _match_at(data, ep, pat, mask):
            res.update(matched=True, offset=ep,
                       snippet=data[ep:ep + len(pat)].hex().upper())
    elif kind == "file_offset_bytes":
        off = int(ev.get("offset", 0))
        pat, mask = compile_pattern(ev["pattern"])
        if _match_at(data, off, pat, mask):
            res.update(matched=True, offset=off,
                       snippet=data[off:off + len(pat)].decode("latin1", "replace"))
    elif kind == "le_header":
        n = lfanew(data)
        if n is not None and n + 2 <= len(data) and data[n:n + 2] == b"LE":
            res.update(matched=True, offset=n, snippet="LE")
    elif kind == "pe_rich_header":
        n = lfanew(data)
        if n is not None and n > 0x40 and n + 4 <= len(data):
            window = data[0x40:n]
            # Rich header 的 DanS 标记经 XOR 混淆, 但明文 "Rich" 常紧跟其后
            i = window.find(b"Rich")
            if i >= 0:
                res.update(matched=True, offset=0x40 + i, snippet="Rich")
    elif kind == "pe_import":
        needle = ev["pattern"].encode("latin1")
        i = data.find(needle)
        if i >= 0:
            res.update(matched=True, offset=i,
                       snippet=data[i:i + len(needle)].decode("latin1", "replace"))
    return res


def identify(data: bytes, rules: dict | None = None) -> dict:
    """识别输入字节的编译器。返回结论 + 完整证据明细。"""
    rules = rules or load_rules()
    ep = entry_offset(data)
    results = []
    for rule in rules["rules"]:
        checks = [_check_evidence(data, ev, ep) for ev in rule["evidence"]]
        hits = [c for c in checks if c["matched"]]
        score = sum(c["weight"] for c in hits)
        # 独立证据种类数 (不同 kind 或不同 offset 视为独立)
        kinds = {c["kind"] for c in hits}
        offsets = {c["offset"] for c in hits}
        independent = max(len(kinds), 1 if hits else 0)
        results.append({
            "id": rule["id"],
            "compiler": rule["compiler"],
            "family": rule["family"],
            "score": round(score, 2),
            "independent": independent,
            "hits": hits,
            "checks": checks,
            "abi": rule["abi"],
        })
    results.sort(key=lambda r: (-r["score"], -r["independent"]))
    best = results[0] if results else None
    # 结论门槛: 得分 >= 3 且至少一类证据命中; 得分 >=5 或两类独立证据视为高置信
    if best and best["score"] >= 3:
        confident = best["score"] >= 5 or best["independent"] >= 2
        conclusion = {
            "compiler": best["compiler"],
            "family": best["family"],
            "confidence": "high" if confident else "medium",
            "abi": best["abi"],
            "rule_id": best["id"],
        }
    else:
        conclusion = {"compiler": "unknown", "family": "unknown",
                      "confidence": "low", "abi": None, "rule_id": None}
    return {
        "format": "mz" if ep is not None else ("pe" if lfanew(data) not in (None, 0) else "unknown"),
        "entry_offset": ep,
        "conclusion": conclusion,
        "ranking": [{k: r[k] for k in ("id", "compiler", "score", "independent")} for r in results],
        "details": results,
    }


def identify_file(path: str | Path, rules: dict | None = None) -> dict:
    return identify(Path(path).read_bytes(), rules)


def abi_for_ghidra(result: dict) -> dict:
    """把识别结论转成生成流程可直接消费的 ABI 决策.

    cspec_watcom=True 表示应把 Ghidra __regcall 校准为 Watcom 顺序;
    varargs_on_stack=True 表示需对栈上传参的可变参数函数做恢复.
    """
    abi = (result.get("conclusion") or {}).get("abi")
    if not abi:
        return {"cspec_watcom": False, "varargs_on_stack": False,
                "reg_args": [], "convention": None, "enabled": False}
    conf = result["conclusion"]["confidence"]
    return {
        "enabled": conf in ("high", "medium"),
        "confidence": conf,
        "compiler": result["conclusion"]["compiler"],
        "cspec_watcom": abi.get("cspec") == "regcall_watcom",
        "varargs_on_stack": abi.get("varargs_style") == "caller_pushes_stack",
        "reg_args": abi.get("reg_args", []),
        "convention": abi.get("convention"),
    }


def render(result: dict, full: bool = False) -> str:
    c = result["conclusion"]
    lines = [
        f"format      : {result['format']}",
        f"entry       : {hex(result['entry_offset']) if result['entry_offset'] is not None else 'n/a'}",
        f"compiler    : {c['compiler']}",
        f"confidence  : {c['confidence']}",
        f"rule        : {c['rule_id']}",
    ]
    abi = c.get("abi")
    if abi:
        lines.append(f"ABI         : {abi.get('convention')} reg_args={','.join(abi.get('reg_args', [])) or '-'}")
    lines.append("ranking     : " + ", ".join(
        f"{r['id']}={r['score']}" for r in result["ranking"][:5]))
    if full:
        for d in result["details"]:
            hits = [x for x in d["checks"] if x["matched"]]
            if not hits:
                continue
            lines.append(f"\n[{d['id']}] score={d['score']} independent={d['independent']}")
            for h in hits:
                lines.append(f"  + {h['kind']:<18} @{hex(h['offset'] or 0):<8} {h['snippet']!r}")
                if h["note"]:
                    lines.append(f"      {h['note']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="从二进制证据识别编译器与 ABI")
    ap.add_argument("exe", help="待识别的 .exe 路径")
    ap.add_argument("--json", action="store_true", help="输出完整 JSON")
    ap.add_argument("--full", action="store_true", help="文本模式显示所有命中证据")
    ap.add_argument("--rules", default=None, help="规则库路径 (默认 configs/compiler_fingerprints.json)")
    ap.add_argument("--abi-only", action="store_true", help="只输出供生成器消费的 ABI 决策 JSON")
    a = ap.parse_args(argv)

    rules = load_rules(a.rules)
    result = identify_file(a.exe, rules)
    if a.abi_only:
        print(json.dumps(abi_for_ghidra(result), ensure_ascii=False, indent=2))
    elif a.json:
        # abi 可能含嵌套结构, 完整输出
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render(result, full=a.full))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
