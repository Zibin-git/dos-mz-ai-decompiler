"""差分测试回路 (DESIGN.md §P3 末项, M5).

回路: 还原代码 (.asm/.c) → 编译为 16 位 MZ (OpenWatcom wasm/wcc+wlink)
     → 同 DOSBox-X 克隆环境插桩重跑 → 程序窗口 int21 序列 + 输出比对
     → 一致率作为还原质量分.

抽象事件字母表 (归一化, 抹平编译器差异):
  LOAD / RESIZE / CALL:AH=xx / OUTPUT:bytes / EXIT:code
比对口径:
- 程序级 int21 序列: 剔除探针标记 (AH=30h+AL>=1) 后的有序 AH 序列;
- OUTPUT: 窗口 CON 输出字节数 (原版逐字符 09h vs 新版整块 40h, 字节数可比);
- 序列相似度: difflib.SequenceMatcher (最长公共子序列比率).
"""
from __future__ import annotations

import difflib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys_paths = [str(ROOT / "emulator"), str(ROOT / "backend")]
import sys  # noqa: E402
for p in sys_paths:
    if p not in sys.path:
        sys.path.insert(0, p)

import trace_normalizer as tn            # noqa: E402
import dosboxx_runner                    # noqa: E402

WATCOM_HOME = Path("D:/WATCOM")          # OpenWatcom 安装目录 (可 env 覆盖)
MARKER_AH = 0x30


def _watcom() -> Path:
    import os
    return Path(os.environ.get("WATCOM_HOME", str(WATCOM_HOME)))


def watcom_available() -> bool:
    w = _watcom()
    return (w / "binnt" / "wcc.exe").exists() or (w / "binw" / "wcc.exe").exists()


def compile_reconstruction(src: str | Path, out_exe: str | Path,
                           workdir: str | Path | None = None) -> dict:
    """编译还原源码为 16 位 DOS MZ exe. .asm -> wasm; .c -> wcc + wlink.

    注意: binw 下工具是 16 位 MZ 宿主 (x64 Windows 无法运行), 必须用
    binnt (NT 宿主) 下的 wasm/wcc/wlink —— 目标仍是 16 位 DOS (wcc -0 -ms).
    """
    src = Path(src).resolve()
    out_exe = Path(out_exe).resolve()
    workdir = Path(workdir or out_exe.parent).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    w = _watcom()
    binhost = w / "binnt" if (w / "binnt" / "wcc.exe").exists() else w / "binw"
    if not (binhost / "wcc.exe").exists():
        raise RuntimeError(f"OpenWatcom 未安装于 {w} (binnt/binw 无 wcc)")
    env = {"PATH": f"{binhost};{w / 'binp'};%PATH%",
           "WATCOM": str(w), "INCLUDE": str(w / "h")}

    def _run(cmd: list, cwd: Path) -> subprocess.CompletedProcess:
        import os
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                              timeout=120, env={**os.environ, **env})

    if src.suffix.lower() == ".asm":
        obj = workdir / (src.stem + ".obj")
        r = _run([str(binhost / "wasm.exe"), "-ms", str(src)], workdir)
        if r.returncode != 0 or not obj.exists():
            raise RuntimeError(f"wasm 失败: {(r.stderr or r.stdout)[-800:]}")
        lnk = _run([str(binhost / "wlink.exe"), "system", "dos",
                    "file", str(obj.with_suffix('')),
                    "name", str(out_exe)], workdir)
        if lnk.returncode != 0 or not out_exe.exists():
            raise RuntimeError(f"wlink 失败: {(lnk.stderr or lnk.stdout)[-800:]}")
        return {"tool": "wasm+wlink", "obj_log": (r.stdout or "")[-300:]}
    if src.suffix.lower() == ".c":
        obj = workdir / (src.stem + ".obj")
        r = _run([str(binhost / "wcc.exe"), "-0", "-ms", "-wx", str(src)], workdir)
        if r.returncode != 0 or not obj.exists():
            raise RuntimeError(f"wcc 失败: {(r.stderr or r.stdout)[-800:]}")
        lnk = _run([str(binhost / "wlink.exe"), "system", "dos",
                    "file", str(obj.with_suffix('')),
                    "name", str(out_exe)], workdir)
        if lnk.returncode != 0 or not out_exe.exists():
            raise RuntimeError(f"wlink 失败: {(lnk.stderr or lnk.stdout)[-800:]}")
        return {"tool": "wcc+wlink"}
    raise ValueError(f"不支持的还原源码类型: {src.suffix} (.asm/.c)")


def _program_sequence(trace: dict, exe_name: str | None) -> dict:
    """从 trace 提取程序窗口的抽象事件序列 (按窗口归因重建有序 int21)."""
    windows = tn.attribute_program_window(trace, exec_name=exe_name)
    if not windows:
        return {"events": [], "output_bytes": 0, "attributed": False}
    w = windows[0]
    events = ["LOAD"]
    seq = []
    in_win = False
    for ev in trace.get("dos_events", []):
        k = ev.get("kind")
        if k == "exec" and w.get("exec_program") and \
                str(ev.get("program", "")).lower() == w["exec_program"].lower():
            in_win = True
            continue
        if in_win and k == "int21" and ev.get("int_no") == 21:
            ah, al = ev.get("ah"), ev.get("al")
            if ah == MARKER_AH and al and al >= 1:
                continue      # 探针标记不属于程序语义
            # C runtime 启动噪声 (wcc/wlink 生成的 MZ 会调用):
            # AH=4Ah 重新分配内存 / AH=30h AL=0 查询 DOS 版本,
            # 原版汇编程序没有这些调用 —— 归入运行时脚手架, 不计入程序语义.
            if ah == 0x4A or (ah == 0x30 and not al):
                continue
            if ah == 0x4C:
                seq.append(f"EXIT:{al or 0}")
                break
            seq.append(f"CALL:{ah:02X}h")
    events += seq
    return {"events": events, "output_bytes": w.get("con_write_bytes", 0),
            "attributed": True, "int21_ahs": w.get("int21_ahs")}


def compare_sequences(a: list[str], b: list[str]) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio()


def diff_run(orig_exe: str | Path, recon_src: str | Path, work_dir: str | Path) -> dict:
    """主入口: 编译还原源码 + 同环境重跑 + 与原版 trace 比对.

    返回 {similarity, seq_orig, seq_recon, output_match, verdict}.
    """
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    recon_exe = work_dir / "recon.exe"
    compile_info = compile_reconstruction(recon_src, recon_exe, work_dir / "build")

    # 原版/还原版分别插桩运行, 各自按 DOS 8.3 短名归因
    orig_run = dosboxx_runner.run_traced(orig_exe, work_dir / "orig", timeout=180)
    orig_trace = tn.merge([tn.normalize(orig_run["log_path"])])
    recon_run = dosboxx_runner.run_traced(recon_exe, work_dir / "recon", timeout=180)
    recon_trace = tn.merge([tn.normalize(recon_run["log_path"])])

    orig_seq = _program_sequence(orig_trace, orig_run.get("exec_name"))
    recon_seq = _program_sequence(recon_trace, recon_run.get("exec_name"))
    sim = compare_sequences(orig_seq["events"], recon_seq["events"])
    out_match = orig_seq["output_bytes"] == recon_seq["output_bytes"] and \
        orig_seq["output_bytes"] > 0
    verdict = ("行为一致" if sim >= 0.999 and out_match else
               "行为部分一致" if sim >= 0.6 else "行为偏离")
    return {
        "verdict": verdict,
        "similarity": round(sim, 3),
        "seq_orig": orig_seq["events"],
        "seq_recon": recon_seq["events"],
        "output_bytes_orig": orig_seq["output_bytes"],
        "output_bytes_recon": recon_seq["output_bytes"],
        "output_match": out_match,
        "compile": compile_info,
    }


def llm_diff_run(orig_exe: str | Path, ghidra_json: str | Path | dict,
                 work_dir: str | Path, adapter=None, strict_llm: bool = False) -> dict:
    """P4 闭环: Ghidra JSON -> LLM 还原 C -> 编译 -> 差分重跑.

    ghidra_json: Ghidra 导出 JSON 的路径或已解析 dict.
    返回 diff_run 结果 + {codegen: {mode, meta, code_path}}.
    """
    import json as _json
    sys.path.insert(0, str(ROOT / "skills"))
    import p4_recon_codegen as p4  # noqa: E402

    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    d = (ghidra_json if isinstance(ghidra_json, dict)
         else _json.loads(Path(ghidra_json).read_text(encoding="utf-8")))

    # 编译校验回调: LLM 输出先试编译 (试验版模型首轮常有 C89 语法错误),
    # 失败把编译器错误反馈给 LLM 重试; 全失败由 p4 降级规则骨架.
    def _compile_check(code: str):
        probe_dir = work_dir / "codegen_probe"
        probe_dir.mkdir(parents=True, exist_ok=True)
        c = probe_dir / "probe.c"
        c.write_text(code, encoding="utf-8")
        try:
            compile_reconstruction(c, probe_dir / "probe.exe", probe_dir)
            return True, ""
        except Exception as e:
            return False, str(e)

    gen = p4.generate(d, adapter=adapter, strict=strict_llm,
                      compile_fn=_compile_check, max_retries=2)
    src = work_dir / "llm_recon.c"
    src.write_text(gen["code"], encoding="utf-8")
    result = diff_run(orig_exe, src, work_dir)
    result["codegen"] = {
        "mode": gen["mode"],
        "meta": gen.get("meta", {}),
        "code_path": str(src),
        "code": gen["code"],
    }
    return result


def array_diff_run(orig_exe: str | Path, ghidra_json: str | Path | dict,
                   work_dir: str | Path, trace: dict | None = None,
                   exec_name: str | None = None) -> dict:
    """P7 闭环(ARRAY_ALGORITHM): 静态 data 段数组 + 字符串模板 + 动态规格 -> 真算法还原.

    与 P6 区别: P6 面向网格状态机(字面量帧), P7 面向数组算法(真插入排序+二分查找).
    数组常量从 Ghidra 带地址字符串映射到 exe 文件偏移读取, 目标值从 'FIND n' 解析,
    退出码由动态 spec 交叉验证 (排序后 target 下标必须 == exit_code, 否则 unsupported).

    返回 diff_run 结果 + {codegen} + {spec} + {array_info}.
    """
    import json as _json
    sys.path.insert(0, str(ROOT / "skills"))
    import p7_array_recon as p7  # noqa: E402

    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    d = (ghidra_json if isinstance(ghidra_json, dict)
         else _json.loads(Path(ghidra_json).read_text(encoding="utf-8")))

    if trace is None:
        orig_run = dosboxx_runner.run_traced(orig_exe, work_dir / "spec_run", timeout=180)
        trace = tn.merge([tn.normalize(orig_run["log_path"])])
        exec_name = exec_name or orig_run.get("exec_name")
    exec_name = exec_name or dosboxx_runner.dos83_safe_name(Path(orig_exe).name)
    import p6_dynamic_recon as _p6  # noqa: E402
    spec = _p6.extract_behavior_spec(trace, exec_name)
    if not spec.get("output_lengths"):
        return {"verdict": "无法提取动态规格", "similarity": 0.0,
                "spec": spec, "codegen": {"mode": "no_spec",
                                          "meta": {"reason": "trace 中无输出段"}}}

    gen = p7.generate(d, spec, orig_exe)
    if gen["mode"] == "unsupported":
        return {"verdict": "P7 不支持该程序类型", "similarity": 0.0,
                "spec": spec, "codegen": gen}

    src = work_dir / "p7_recon.c"
    src.write_text(gen["code"], encoding="utf-8")
    result = diff_run(orig_exe, src, work_dir)
    result["spec"] = spec
    result["array_info"] = gen["meta"].get("info")
    result["codegen"] = {"mode": gen["mode"], "meta": gen["meta"],
                         "code_path": str(src), "code": gen["code"]}
    return result


def dynamic_diff_run(orig_exe: str | Path, ghidra_json: str | Path | dict,
                     work_dir: str | Path, trace: dict | None = None,
                     exec_name: str | None = None) -> dict:
    """P6 闭环(强化): 动态行为规格 + 静态伪代码语义 -> 行为等价还原 -> 差分.

    与 llm_diff_run 的区别: 后者只吃静态证据 (C runtime 程序会丢 AH=09h),
    P6 额外从原程序 trace 提取输出段字节数 + 退出码, 与 Ghidra 伪代码里
    保留的算法常量合流, 重建确定性状态机的逐字节行为.

    trace/exec_name: 可复用已跑过的原程序 trace; None 则现跑一次.
    返回 diff_run 结果 + {codegen: {mode, meta, code}} + {spec}.
    """
    import json as _json
    sys.path.insert(0, str(ROOT / "skills"))
    import p6_dynamic_recon as p6  # noqa: E402

    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    d = (ghidra_json if isinstance(ghidra_json, dict)
         else _json.loads(Path(ghidra_json).read_text(encoding="utf-8")))

    if trace is None:
        orig_run = dosboxx_runner.run_traced(orig_exe, work_dir / "spec_run", timeout=180)
        trace = tn.merge([tn.normalize(orig_run["log_path"])])
        exec_name = exec_name or orig_run.get("exec_name")
    exec_name = exec_name or dosboxx_runner.dos83_safe_name(Path(orig_exe).name)
    spec = p6.extract_behavior_spec(trace, exec_name)
    if not spec.get("output_lengths"):
        return {"verdict": "无法提取动态规格", "similarity": 0.0,
                "spec": spec, "codegen": {"mode": "no_spec",
                                          "meta": {"reason": "trace 中无输出段"}}}

    gen = p6.generate(d, spec)
    if gen["mode"] == "unsupported":
        return {"verdict": "P6 不支持该程序类型", "similarity": 0.0,
                "spec": spec, "codegen": gen}

    src = work_dir / "p6_recon.c"
    src.write_text(gen["code"], encoding="utf-8")
    result = diff_run(orig_exe, src, work_dir)
    result["spec"] = spec
    result["codegen"] = {"mode": gen["mode"], "meta": gen["meta"],
                         "code_path": str(src), "code": gen["code"]}
    return result


def parity_run(orig_exe: str | Path, recon_src: str | Path, work_dir: str | Path,
               cmdline: str = "prog.exe > out.txt", **kwargs) -> dict:
    """保底验证接入 (QA 设计 §4.5): recon 重编译 → 同环境对跑 → 逐字节+SHA256+退出码.

    与 diff_run 的区别: diff_run 只比抽象 int21 事件序列 (sim), parity_run 比**真实输出内容**,
    是用户拍板的布尔保底. 实现在同目录 tools/rerun_parity.py.
    """
    sys.path.insert(0, str(ROOT / "tools"))
    import rerun_parity as rp  # noqa: E402
    return rp.parity_run(orig_exe, recon_src, work_dir, cmdline, **kwargs)


if __name__ == "__main__":
    import argparse
    import json
    ap = argparse.ArgumentParser()
    ap.add_argument("orig_exe")
    ap.add_argument("recon_src")
    ap.add_argument("work_dir")
    a = ap.parse_args()
    print(json.dumps(diff_run(a.orig_exe, a.recon_src, a.work_dir),
                     ensure_ascii=False, indent=1))
