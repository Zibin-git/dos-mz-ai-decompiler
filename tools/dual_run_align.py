#!/usr/bin/env python3
"""dual_run_align —— 原版 vs recon 的逐指令「字节对齐」双跑诊断.

为什么叫「字节对齐」
------------------
G45 诚实边界留下的问题: recon 能生成 DOS exe, 但「原版和还原版字节对字节
一样(真机双跑)还没验证」。对 edit 这类**全屏 TUI**(int16h 直读键盘/无 stdout),
传统 stdout SHA256 parity 天然「两边都空」→ 假通过, 不成立。于是改用更硬的
口径: 在进程内 8086 VM 里逐条执行两版 MZ 机器码, 比较

  1. 指令机器码字节序列 (每条指令的 CS:IP + 实际字节);
  2. INT 21h 服务调用序列 (AH/AL + 关键寄存器);
  3. 第一处分叉点 (第几条指令、哪个 CS:IP、原版/recon 各是什么字节);
  4. 非法指令崩溃地址 (UC_HOOK_INSN_INVALID)。

「字节对齐」= 这两条执行轨迹在机器码字节层面重合到哪一步。它比 stdout
parity 更底层, 能把「对不齐」定位到具体指令/字节, 而不是只给一个布尔值。

不做的事 (诚实边界)
------------------
* 不启动外部 DOSBox-X: 受限沙箱下外部进程被拦截/挂起 (实测 25s timeout +
  安全策略拦截), 本工具只用进程内 Unicorn, 是**半虚拟**证据, 不是真机验收。
* 不 stub 视频/键盘中断去「伪造」TUI 跑通: 遇到 int10/int16 等非 21 中断如实
  停在 done=intXX。可用 --stub-bios 让执行继续以获得更长轨迹, 但那会注入
  人工返回值, 结果标记 `bios_stubbed=True`, 不作为语义等价证据。
* 不改 dos_vm.py 核心 (零回归): 复用 DosVM 的加载/INT21 服务层, 自己建
  Unicorn hook 记录轨迹。

用法:
  python tools/dual_run_align.py <orig.exe> <recon.exe> [--max-insn 5000] \
      [--cmdline "prog.exe > out.txt"] [--stub-bios] [--json OUT]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "emulator")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dos_vm as dv  # noqa: E402

try:
    from unicorn import (Uc, UC_ARCH_X86, UC_MODE_16, UcError,
                         UC_HOOK_CODE, UC_HOOK_INSN_INVALID, UC_HOOK_MEM_INVALID,
                         UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED,
                         UC_MEM_FETCH_UNMAPPED)
    from unicorn.x86_const import (UC_X86_REG_CS, UC_X86_REG_IP, UC_X86_REG_AX,
                                   UC_X86_REG_BX, UC_X86_REG_CX, UC_X86_REG_DX,
                                   UC_X86_REG_SS, UC_X86_REG_SP)
    _HAS_UC = True
except ImportError:  # pragma: no cover - 环境无 unicorn
    _HAS_UC = False


class TraceDosVM(dv.DosVM):
    """DosVM 子类: 逐指令记录机器码字节 + 非法指令地址.

    复用父类 _load_mz / _handle_21 / _build_psp / parse_cmdline, 只重建执行循环
    以挂载 UC_HOOK_CODE 与 UC_HOOK_INSN_INVALID。
    """

    def __init__(self, *args, trace_limit: int = 20_000,
                 stub_bios: bool = False, guard_runaway: bool = True, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace_limit = trace_limit
        self.stub_bios = stub_bios
        self.guard_runaway = guard_runaway
        self.trace: list[dict] = []          # [{n, cs, ip, bytes, size}]
        self.invalid: dict | None = None     # 非法指令地址 + 机器码
        self.mem_fault: dict | None = None   # 内存越界访问 (读/写/取指)
        self.ints: list[dict] = []           # 非 21 中断序列 (int10/16/...)
        self.bios_stubbed = False
        # 跑飞/重启死循环早期诊断 (不修改被运行的程序, 只提前停止并记录现场)
        self.runaway: dict | None = None
        self._start_csip: tuple[int, int] | None = None
        self._data_run = 0

    def run_traced(self, exe_path: str | Path, cmdline: str = "prog.exe > out.txt",
                   max_insn: int = 5_000) -> dict:
        if not _HAS_UC:
            raise RuntimeError("unicorn 未安装: pip install unicorn")
        parsed = dv.parse_cmdline(cmdline)
        if parsed["stdin_file"]:
            self.stdin_data = bytes(self.files.get(parsed["stdin_file"], b""))
            self.stdin_pos = 0
        if parsed["stdout_file"]:
            self.stdout_file = parsed["stdout_file"]
            if parsed["append"]:
                self.files.setdefault(self.stdout_file, bytearray())
            else:
                self.files[self.stdout_file] = bytearray()

        data = Path(exe_path).read_bytes()
        mu = Uc(UC_ARCH_X86, UC_MODE_16)
        mu.mem_map(0, 0x100000)
        self.mu = mu
        info = self._load_mz(data, parsed["args_tail"] + "\r")
        self.runaway = None
        self._start_csip = (info["cs"], info["ip"])
        self._data_run = 0

        def _check_runaway(uc):
            """提前识别跑飞/重启死循环, 避免白烧 instruction budget.

            典型症状 (G54 实测): 栈被未初始化的栈参指针打坏 -> retf 弹出 DGROUP
            段值 -> 把数据段当代码执行 -> 一路执行到段 0 -> 撞进 C 启动代码 ->
            重启整个程序, 无限循环. 这些都是"地址跑飞", 不是真循环, 用简单
            段寄存器/入口重入/同址自环证据即可无样本依赖地识别.
            """
            if not self.guard_runaway:
                return False
            cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
            ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
            ds = uc.reg_read(dv.UC_X86_REG_DS) & 0xFFFF
            es = uc.reg_read(dv.UC_X86_REG_ES) & 0xFFFF
            ss = uc.reg_read(UC_X86_REG_SS) & 0xFFFF
            kind = None
            if self.insn_count > 200 and (cs, ip) == self._start_csip:
                kind = "startup_rerun"
            elif cs == 0 and ip < 0x400:
                kind = "ivt_data_exec"
            if kind is None:
                self._data_run = self._data_run + 1 if cs in (ds, es, ss) else 0
                if self._data_run >= 32:
                    kind = "data_segment_exec"
            if kind is None:
                return False
            self.runaway = {"kind": kind, "n": self.insn_count,
                            "cs": cs, "ip": ip, "ds": ds, "es": es, "ss": ss,
                            "int21": len(self.intrs)}
            self.done = "runaway_" + kind
            uc.emu_stop()
            return True

        def hook_code(uc, addr, size, ud):
            if _check_runaway(uc):
                return
            if self.insn_count < self.trace_limit:
                try:
                    raw = bytes(uc.mem_read(addr, size)) if size else b""
                except UcError:
                    # 取指到未映射区: hook_code 先于 mem hook 触发, 这里记下精确地址
                    cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
                    ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
                    if self.mem_fault is None:
                        self.mem_fault = {"kind": "fetch", "addr": addr,
                                          "size": size, "cs": cs, "ip": ip,
                                          "insn_n": self.insn_count}
                    self.insn_count += 1
                    if self.done is None:
                        self.done = "mem_fetch"
                    uc.emu_stop()
                    return
                cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
                ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
                self.trace.append({"n": self.insn_count, "cs": cs, "ip": ip,
                                   "bytes": raw.hex(), "size": size})
            self.insn_count += 1
            if self.insn_count >= max_insn and self.done is None:
                self.done = "insn_limit"
                uc.emu_stop()

        def hook_invalid(uc, addr, size, ud):
            cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
            ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
            raw = b""
            try:
                raw = bytes(uc.mem_read(addr, 8))
            except UcError:
                pass
            self.invalid = {"cs": cs, "ip": ip, "lin": addr,
                            "bytes": raw.hex()}
            self.done = self.done or "cpu_error"

        def hook_mem_invalid(uc, access, addr, size, value, ud):
            kind = {UC_MEM_READ_UNMAPPED: "read",
                    UC_MEM_WRITE_UNMAPPED: "write",
                    UC_MEM_FETCH_UNMAPPED: "fetch"}.get(access, f"access{access}")
            cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
            ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
            self.mem_fault = {"kind": kind, "addr": addr, "size": size,
                              "cs": cs, "ip": ip, "insn_n": self.insn_count}
            if self.done is None:
                self.done = f"mem_{kind}"
            return False  # 让 emu_start 正常抛 UcError, 保留 error 文本

        def hook_intr(uc, intno, ud):
            if intno == 0x21:
                self._handle_21(uc)
                return
            ax = uc.reg_read(UC_X86_REG_AX) & 0xFFFF
            self.ints.append({"int": intno, "ax": ax,
                              "n": self.insn_count})
            if intno == 0x20:
                self.exit = 0
                self.done = "exit20"
                uc.emu_stop()
            elif self.stub_bios:
                # 人工注入返回值: 让 TUI 继续执行以获得更长轨迹.
                # 不作为语义等价证据 (结果里 bios_stubbed=True 标记).
                self.bios_stubbed = True
                if intno == 0x10:            # 视频服务: 大多写状态, 直接返回
                    pass
                elif intno == 0x16:          # 键盘: 无键可读
                    uc.reg_write(UC_X86_REG_AX, 0x0000)
                elif intno == 0x1A:          # 时钟 tick
                    uc.reg_write(UC_X86_REG_AX, 0x0000)
            else:
                self.done = f"int{intno:02x}"
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hook_code)
        mu.hook_add(UC_HOOK_INSN_INVALID, hook_invalid)
        mu.hook_add(UC_HOOK_MEM_INVALID, hook_mem_invalid)
        mu.hook_add(dv.UC_HOOK_INTR, hook_intr)
        for reg, val in ((UC_X86_REG_CS, info["cs"]), (UC_X86_REG_IP, info["ip"]),
                         (UC_X86_REG_SS, info["ss"]), (UC_X86_REG_SP, info["sp"]),
                         (dv.UC_X86_REG_DS, dv.PSP_SEG),
                         (dv.UC_X86_REG_ES, dv.PSP_SEG)):
            mu.reg_write(reg, val)
        try:
            mu.emu_start(info["cs"] * 16 + info["ip"], 0, count=max_insn)
            if self.done is None:
                self.done = "limit"
        except UcError as e:
            self.error = str(e)
            self.done = self.done or "cpu_error"

        out_bytes = bytes(self.files.get(self.stdout_file, b"")) \
            if self.stdout_file is not None else bytes(self.out)
        return {
            "exe": str(exe_path),
            "entry": {"cs": info["cs"], "ip": info["ip"],
                      "lin": info["cs"] * 16 + info["ip"]},
            "done": self.done,
            "exit": self.exit,
            "error": self.error,
            "insn_count": self.insn_count,
            "trace": self.trace,
            "invalid": self.invalid,
            "mem_fault": self.mem_fault,
            "int21_seq": [{"ah": x["ah"], "al": x["al"], "n": i}
                          for i, x in enumerate(self.intrs[:200])],
            "non21_ints": self.ints[:50],
            "runaway": self.runaway,
            "bios_stubbed": self.bios_stubbed,
            "out_len": len(out_bytes),
            "out_sha256": hashlib.sha256(out_bytes).hexdigest(),
        }


def first_byte_divergence(orig: dict, recon: dict) -> dict:
    """逐条比较两版指令机器码字节, 返回第一处分叉.

    注意: 两版代码布局不同, CS:IP 绝对值天然不同, 因此对齐键是**执行序号 n**;
    比较对象是每条指令的机器码字节 (`bytes`)。首条即不同说明入口机器码都没对齐。
    """
    to, tr = orig.get("trace", []), recon.get("trace", [])
    n = min(len(to), len(tr))
    for i in range(n):
        bo, br = to[i].get("bytes", ""), tr[i].get("bytes", "")
        if bo != br:
            return {
                "aligned": False,
                "index": i,
                "orig": {"cs": to[i]["cs"], "ip": to[i]["ip"], "bytes": bo},
                "recon": {"cs": tr[i]["cs"], "ip": tr[i]["ip"], "bytes": br},
            }
    if len(to) != len(tr):
        return {"aligned": False, "index": n, "reason": "trace_length_differs",
                "orig_len": len(to), "recon_len": len(tr)}
    return {"aligned": True, "index": n, "compared": n}


def int21_divergence(orig: dict, recon: dict) -> dict:
    so = [(x["ah"], x["al"]) for x in orig.get("int21_seq", [])]
    sr = [(x["ah"], x["al"]) for x in recon.get("int21_seq", [])]
    n = min(len(so), len(sr))
    for i in range(n):
        if so[i] != sr[i]:
            return {"aligned": False, "index": i,
                    "orig": [f"{a:02X}{b:02X}" for a, b in so[max(0, i-2):i+3]],
                    "recon": [f"{a:02X}{b:02X}" for a, b in sr[max(0, i-2):i+3]]}
    if len(so) != len(sr):
        return {"aligned": False, "index": n, "reason": "seq_length_differs",
                "orig_len": len(so), "recon_len": len(sr)}
    return {"aligned": True, "index": n, "compared": n}


def align_pair(orig_exe: str | Path, recon_exe: str | Path,
               cmdline: str = "prog.exe > out.txt", max_insn: int = 5_000,
               stub_bios: bool = False, trace_limit: int = 20_000,
               guard_runaway: bool = True) -> dict:
    """双跑两版并产出字节对齐诊断。"""
    runs = {}
    for label, exe in (("orig", orig_exe), ("recon", recon_exe)):
        vm = TraceDosVM(trace_limit=trace_limit, stub_bios=stub_bios,
                        guard_runaway=guard_runaway)
        runs[label] = vm.run_traced(exe, cmdline=cmdline, max_insn=max_insn)

    o, r = runs["orig"], runs["recon"]
    first_div = first_byte_divergence(o, r)
    i21_div = int21_divergence(o, r)
    # 对齐度: 首个分叉前的相同指令数 / 两版共同执行指令数
    common = min(len(o["trace"]), len(r["trace"]))
    aligned_n = first_div.get("index", common)

    # 三层判据 (分开报, 不混成一个布尔):
    #   L1 机器码字节轨迹: 描述性, 对重编译**不是**充分判据 (重编译机器码
    #      本就不可能逐字节相同, 即使语义等价); 只用来定位分叉点。
    #   L2 INT21 行为序列: 主判据 (AH/AL 服务调用是程序对外字节级行为)。
    #   L3 执行健康度: recon 是否崩溃 (崩溃即 parity 不可能成立)。
    orig_crashed = o.get("done") in ("cpu_error", "mem_fetch", "mem_read",
                                     "mem_write")
    recon_crashed = r.get("done") in ("cpu_error", "mem_fetch", "mem_read",
                                      "mem_write")
    byte_layer = "aligned" if first_div.get("aligned") else "diverged"
    behavior_layer = "aligned" if i21_div.get("aligned") else "diverged"
    health_layer = ("both_running" if not (orig_crashed or recon_crashed)
                    else ("orig_crashed" if orig_crashed else "recon_crashed"))
    # 总体: 健康 + 行为序列对齐才叫 behavioral_parity; 机器码对齐单独标注。
    if recon_crashed or orig_crashed:
        verdict = "run_failed"
    elif behavior_layer == "aligned":
        verdict = "behavioral_parity"
    else:
        verdict = "behavior_diverged"

    return {
        "verdict": verdict,
        "layers": {
            "L1_machine_code_bytes": byte_layer,
            "L2_int21_behavior": behavior_layer,
            "L3_execution_health": health_layer,
        },
        "aligned_instructions": aligned_n,
        "common_instructions": common,
        "alignment_ratio": round(aligned_n / common, 4) if common else 0.0,
        "first_byte_divergence": first_div,
        "int21_divergence": i21_div,
        "recon_crash": r.get("mem_fault") or r.get("invalid"),
        "runaway": {"orig": o.get("runaway"), "recon": r.get("runaway")},
        "orig": _slim(o),
        "recon": _slim(r),
        "boundary": (
            "进程内 Unicorn 半虚拟证据, 非真机 DOSBox-X 验收 (外部进程被沙箱拦截); "
            "TUI 无 stdout, 传统 stdout SHA256 parity 对两边都空→假通过, 故改用 "
            "L2 INT21 行为序列 + L3 健康度; L1 机器码逐字节对齐对重编译不是充分"
            "判据 (重编译机器码本就不可能逐字节相同), 仅用于定位分叉点。"
            + (" BIOS 中断被 stub, 结果不作语义等价证据。" if stub_bios else "")),
    }


def _slim(r: dict) -> dict:
    """去掉完整 trace (太大), 保留摘要 + 前 12 条指令. """
    return {k: v for k, v in r.items() if k != "trace"} | {
        "trace_head": r.get("trace", [])[:12],
        "trace_len": len(r.get("trace", [])),
    }


def main():
    ap = argparse.ArgumentParser(description="原版 vs recon 逐指令字节对齐双跑诊断")
    ap.add_argument("orig_exe")
    ap.add_argument("recon_exe")
    ap.add_argument("--cmdline", default="prog.exe > out.txt")
    ap.add_argument("--max-insn", type=int, default=5000)
    ap.add_argument("--trace-limit", type=int, default=20000)
    ap.add_argument("--stub-bios", action="store_true",
                    help="注入人工 BIOS 返回值让 TUI 继续 (非语义等价证据)")
    ap.add_argument("--json")
    args = ap.parse_args()

    res = align_pair(args.orig_exe, args.recon_exe, args.cmdline,
                     args.max_insn, args.stub_bios, args.trace_limit)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(res, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
        print("wrote", args.json)


if __name__ == "__main__":
    main()
