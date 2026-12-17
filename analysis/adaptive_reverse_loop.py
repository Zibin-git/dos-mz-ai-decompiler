"""ARL —— Adaptive Reverse Loop：以真机双跑为主力的自适应逆向闭环.

为什么需要它 (用户原话落实):
    训练阶段我们手里有每个 exe 的源代码, 真机双跑 + 循环逼近只是"辅助校验";
    但真实逆向解码时**没有源代码**, 真机双跑 + 循环逼近必须成为"主力".
    本模块把这件事做成程序能力:

      - 输入只有: 陌生 orig.exe + Ghidra 静态导出 + 测试场景 (命令行/输入文件).
        **构造函数不接受、模块内不读取任何源码目录** (tests 里有断言守这条).
      - 唯一的对错判据来自 dos_vm 在同环境里跑 orig.exe 与 recon.exe 的
        **逐字节输出 + 退出码差异** —— 不看源码、不看 recon.c 长得像不像.
      - 静态逆向的降级决策 (loose 参数降级 / stub 空桩 / ABI 调用约定) 被当作
        **可搜索的旋钮**. 程序自己依据差异逐轮变异 → 重编译 → 重跑 → 保留
        让差异变小的方向, 逼近 parity. 这就是"试错适应能力".

闭环:
    orig.exe ─┐
              ├─ dos_vm 同环境双跑 → fitness(逐字节相似度 + 退出码)
    recon.exe ┘                          ▲
        ▲                                │ 保留 fitness 提升的旋钮
        │ build(hints) → wcc/wlink        │
        └────────────┬───────────────────┘
              Ghidra 静态导出 (一次; 纯二进制分析, 无源码)
              + 旋钮: force_unloose / force_unstub / abi_override

fitness 设计 (连续量, 给爬山法提供梯度; parity 是它的满分特例):
    scene_fitness = 0.65 * 输出字节相似度 + 0.25 * 退出码一致 + 0.10 * 正常结束
    total         = 各场景平均
    输出字节相似度 = max(公共前缀比, difflib 序列比), 0..1
    parity=True  <=>  所有场景输出逐字节相同且退出码相同 (fitness 通常为 1)

诚实边界:
    - 旋钮只覆盖"降级方向"(把 Ghidra 的错误降级拨回来), 不能凭空创造语义;
      若静态逆向的根因不在这些旋钮可及范围内, fitness 会没有梯度, 此时
      闭环明确报告 no_gradient 而不是假装收敛.
    - fitness 高不等于逻辑正确 (硬编码输出也能拿高分); parity 是必要条件,
      完整正确性仍需 QAS 场景集 (边界见 rerun_parity.check_parity).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dos_vm  # noqa: E402
import rerun_parity as rp  # noqa: E402  (真机 DOSBox-X 双跑, dos_vm 兜底)
import p9_generate as pg  # noqa: E402

EXIT_OK = ("exit", "exit0", "exit20")


# ---------------------------------------------------------------- 场景 & 双跑
def _decode_input_files(raw: dict | None) -> dict[str, bytes]:
    """场景里的输入文件值: 字符串按 \\r\\n 转义解码, 或 {b64:...}."""
    import base64
    out: dict[str, bytes] = {}
    for name, val in (raw or {}).items():
        if isinstance(val, dict) and "b64" in val:
            out[name] = base64.b64decode(val["b64"])
        elif isinstance(val, str):
            out[name] = (val.replace("\\r", "\r").replace("\\n", "\n")
                          .replace("\\t", "\t").replace("\\\\", "\\")
                          .encode("latin-1"))
        else:
            out[name] = bytes(val)
    return out


def load_scenarios(path: str | Path) -> list[dict]:
    """场景文件格式: {"scenarios":[{"name","cmdline","input_files"?}, ...]}."""
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    items = d.get("scenarios") if isinstance(d, dict) else d
    out = []
    for s in items or []:
        out.append({"name": s.get("name", "?"),
                    "cmdline": s.get("cmdline") or s.get("cmd") or "prog.exe > out.txt",
                    "input_files": _decode_input_files(s.get("input_files"))})
    if not out:
        raise ValueError("场景文件为空")
    return out


def _run_one(exe: str | Path, scenario: dict, max_insn: int,
             engine: str | None = None, out_dir: str | Path | None = None) -> dict:
    """双跑单个 exe.

    engine=None/'auto': 走 rerun_parity 的解析 (真机 DOSBox-X 优先, 不可用回退
    dos_vm); engine='dos_vm' 强制内置 VM. 这样"真机对比"是默认主力, dos_vm 兜底.
    """
    chosen = rp._resolve_capture_engine(engine)
    if chosen == "dosbox-x":
        tag = scenario["name"]
        d = Path(out_dir or (Path(exe).parent / "arl_capture")) / tag
        try:
            cap = rp.run_capture(exe, d, cmdline=scenario["cmdline"],
                                 input_files=scenario["input_files"],
                                 timeout=120, engine="dosbox-x")
            return {"out": bytes(cap["out_bytes"]), "exit": cap["exit_code"],
                    "done": cap["done"], "insn": None,
                    "error": cap.get("stderr_tail"), "engine": "dosbox-x"}
        except Exception as e:  # noqa: BLE001 - 外部模拟器失败则回退内置 VM
            pass                                   # 落到下面的 dos_vm
    r = dos_vm.run_dos(exe, cmdline=scenario["cmdline"],
                       input_files=scenario["input_files"], max_insn=max_insn)
    return {
        "out": bytes(r["out_bytes"]),
        "exit": r["exit"],
        "done": r["done"],
        "insn": r["insn_count"],
        "error": r.get("error"),
        "engine": "dos_vm",
    }


def byte_similarity(a: bytes, b: bytes) -> float:
    """输出字节相似度: 公共前缀比与序列比取较大, 0..1."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    n = min(len(a), len(b))
    pref = 0
    for i in range(n):
        if a[i] != b[i]:
            break
        pref += 1
    prefix_ratio = pref / max(len(a), len(b))
    seq_ratio = difflib.SequenceMatcher(None, a, b).ratio()
    return max(prefix_ratio, seq_ratio)


def scene_fitness(orig: dict, recon: dict) -> dict:
    sim = byte_similarity(orig["out"], recon["out"])
    exit_ok = 1.0 if (orig["exit"] == recon["exit"] and orig["exit"] is not None) else 0.0
    done_ok = 1.0 if recon["done"] in EXIT_OK else 0.0
    value = 0.65 * sim + 0.25 * exit_ok + 0.10 * done_ok
    return {"value": round(value, 4), "byte_sim": round(sim, 4),
            "exit_ok": bool(exit_ok), "done_ok": bool(done_ok),
            "orig_len": len(orig["out"]), "recon_len": len(recon["out"]),
            "exit_orig": orig["exit"], "exit_recon": recon["exit"],
            "sha_orig": hashlib.sha256(orig["out"]).hexdigest(),
            "sha_recon": hashlib.sha256(recon["out"]).hexdigest()}


def _check_parity(orig: dict, recon: dict) -> bool:
    return (orig["out"] == recon["out"] and orig["exit"] == recon["exit"]
            and orig["exit"] is not None)


# ---------------------------------------------------------------- 闭环控制器
class AdaptiveReverseLoop:
    """无源码自适应逆向闭环.

    注意: 构造函数**刻意没有 src_dir / source 参数**, 也从不在内部读取 samples/
    oss/*/src。全部证据来自 orig_exe 的机器码 (Ghidra 导出) 与 dos_vm 双跑。
    """

    def __init__(self, orig_exe: str | Path, ghidra_json: str | Path,
                 scenarios: list[dict], work_dir: str | Path,
                 build_kwargs: dict | None = None,
                 reuse_ghidra: bool = True, max_insn: int = 300_000,
                 engine: str | None = None, out_dir: str | Path | None = None):
        self.orig_exe = str(orig_exe)
        self.ghidra_json = str(ghidra_json)
        self.scenarios = scenarios
        self.work_dir = Path(work_dir).resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.build_kwargs = dict(build_kwargs or {})
        self.max_insn = max_insn
        self.reuse_ghidra = reuse_ghidra
        self.engine = engine
        self.out_dir = Path(out_dir) if out_dir else (self.work_dir / "captures")
        self._orig_runs: dict[str, dict] | None = None

        # 硬约束: 工作目录/输入里不得出现源码目录 (防止"看答案"退化)
        forbidden = ("src/", "src\\", "/src", "\\src")
        for s in [self.orig_exe, self.ghidra_json, str(self.work_dir)]:
            assert not any(f in s for f in forbidden), \
                f"ARL 禁止源码输入: {s}"

    # ---- 原始 exe 各场景基线 (只跑一次) ----
    def _run(self, exe, scenario) -> dict:
        return _run_one(exe, scenario, self.max_insn,
                        engine=self.engine, out_dir=self.out_dir)

    def orig_runs(self) -> dict[str, dict]:
        if self._orig_runs is None:
            self._orig_runs = {s["name"]: self._run(self.orig_exe, s)
                               for s in self.scenarios}
        return self._orig_runs

    # ---- 用 hints 重建 recon、编译、双跑、打分 ----
    def evaluate(self, hints: dict, tag: str) -> dict:
        case_dir = self.work_dir / tag
        case_dir.mkdir(parents=True, exist_ok=True)
        out_c = case_dir / "recon.c"
        try:
            report = pg.build(self.ghidra_json, str(out_c),
                              hints=hints, **self.build_kwargs)
        except Exception as e:  # noqa: BLE001 - 某旋钮组合令生成器异常 → 记 0 分
            return {"tag": tag, "hints": dict(hints), "fitness": 0.0,
                    "compile_ok": False, "error": f"build: {type(e).__name__}: {e}"[:200],
                    "scenes": {}}

        result = {"tag": tag, "hints": dict(hints),
                  "compile_ok": bool(report.get("compile_ok")),
                  "applied_hints": report.get("applied_hints", {}),
                  "stub_count": report.get("stub_count"),
                  "loose_count": len(report.get("loose_params", [])),
                  "report": str(case_dir / "report.json"),
                  "recon_c": str(out_c)}
        (case_dir / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

        exe = case_dir / "build" / "new.exe"
        if not result["compile_ok"] or not exe.exists():
            result["fitness"] = 0.0
            result["scenes"] = {}
            return result

        orig = self.orig_runs()
        scenes = {}
        vals = []
        parities = []
        for s in self.scenarios:
            recon = self._run(exe, s)
            f = scene_fitness(orig[s["name"]], recon)
            scenes[s["name"]] = f
            vals.append(f["value"])
            parities.append(_check_parity(orig[s["name"]], recon))
        result["fitness"] = round(sum(vals) / len(vals), 4)
        result["parity"] = all(parities)
        result["scenes"] = scenes
        return result

    # ---- 候选旋钮: 只依据 report 里程序自己发现的 gap, 不含硬编码函数名 ----
    @staticmethod
    def candidates(report: dict, recon_outputs_zero: bool = False) -> list[tuple[str, dict]]:
        """按 gap 类型生成单变量候选.

        recon_outputs_zero: 真机双跑发现 recon 输出全空. 此时"被降级成 return 0
        的空桩"最可能是断链根因, 优先恢复空桩 (unstub); 否则优先恢复参数 (unloose).
        这是**症状驱动的通用启发式**, 不含任何具体 exe/函数名.
        """
        cands: list[tuple[str, dict]] = []
        loose = sorted(report.get("loose_params", []))
        stub = sorted(report.get("stubbed", []))
        unloose = [(f"unloose:{n}", {"force_unloose": [n]}) for n in loose[:16]]
        unstub = [(f"unstub:{n}", {"force_unstub": [n]}) for n in stub[:16]]
        restub = [(f"stub:{n}", {"force_stub": [n]}) for n in loose[:4]]
        # 输出全空 → 空桩恢复优先; 否则参数恢复优先.
        return (unstub + unloose + restub) if recon_outputs_zero \
            else (unloose + unstub + restub)

    # ---- 主闭环: 单变量爬山 + 保留最优 ----
    def run(self, max_iters: int = 4, candidates_per_iter: int = 10) -> dict:
        baseline = self.evaluate({}, "iter0_base")
        trail = [{"iter": 0, "tag": baseline["tag"],
                  "fitness": baseline["fitness"], "hints": {},
                  "compile_ok": baseline["compile_ok"],
                  "parity": baseline.get("parity", False)}]
        best = {"fitness": baseline["fitness"], "hints": {}, "result": baseline}

        report_path = Path(baseline.get("report") or (self.work_dir / "iter0_base" / "report.json"))
        report = json.loads(report_path.read_text(encoding="utf-8")) \
            if report_path.exists() else {}

        # 症状信号: baseline recon 是否所有场景输出全空 (驱动候选优先级)
        zero_out = all(s["recon_len"] == 0
                       for s in baseline.get("scenes", {}).values()) \
            if baseline.get("scenes") else False

        cur_hints: dict = {}
        explored: set[str] = set()       # 已试过的旋钮标签, 避免无提升时空转
        for it in range(1, max_iters + 1):
            tried = []
            pool = [c for c in self.candidates(report, recon_outputs_zero=zero_out)
                    if json.dumps(_merge_hints(cur_hints, c[1]), sort_keys=True) not in explored]
            for label, knob in pool[:candidates_per_iter]:
                merged = _merge_hints(cur_hints, knob)
                explored.add(json.dumps(merged, sort_keys=True))
                tag = f"iter{it}_{label.replace(':', '-').replace('/', '_')}"
                r = self.evaluate(merged, tag)
                tried.append((r["fitness"], label, knob, r))

            tried.sort(key=lambda x: x[0], reverse=True)
            top_fit, top_label, top_knob, top_res = tried[0] if tried else (0, "", {}, None)
            improved = top_res is not None and top_fit > best["fitness"] + 1e-6
            if improved:
                best = {"fitness": top_fit, "hints": dict(top_res["hints"]),
                        "result": top_res}
                cur_hints = dict(top_res["hints"])
                report_path = Path(top_res.get("report") or "")
                report = json.loads(report_path.read_text(encoding="utf-8")) \
                    if report_path.exists() else report

            trail.append({"iter": it, "best_this_iter": top_label,
                          "best_fit": top_fit, "improved": improved,
                          "kept_hints": dict(cur_hints),
                          "all_tried": [{"label": l, "fitness": f}
                                        for f, l, _, _ in tried]})
            if best["result"].get("parity") or not tried:
                break

        # gradient 只看是否真有候选把 fitness 推高; baseline 的退出码/正常结束
        # 白送分不算"逼近正确输出", 否则零输出也会假判成有梯度.
        gradient = any(t.get("improved") for t in trail[1:])
        verdict = ("parity" if best["result"].get("parity") else
                   "improved" if gradient else "no_gradient")
        return {"verdict": verdict, "best_fitness": best["fitness"],
                "best_hints": best["hints"], "baseline_fitness": baseline["fitness"],
                "trail": trail, "best_report": best["result"].get("report"),
                "work_dir": str(self.work_dir),
                "boundary": "fitness 来自 dos_vm 逐字节双跑差异, 无源码输入; parity 为必要条件非充分条件."}


def _merge_hints(base: dict, knob: dict) -> dict:
    out = dict(base)
    for k, v in knob.items():
        if isinstance(v, list):
            out[k] = sorted(set(out.get(k, [])) | set(v))
        else:
            out[k] = v
    return out


def _selftest_smoke():
    """自检: 相似度与旋钮合并的纯函数行为 (无需 Ghidra/vm)."""
    assert byte_similarity(b"abc", b"abc") == 1.0
    assert byte_similarity(b"", b"") == 1.0
    assert byte_similarity(b"abc", b"") == 0.0
    assert byte_similarity(b"abcdef", b"abcXYZ") < 1.0
    m = _merge_hints({"force_unloose": ["f_a"]}, {"force_unloose": ["f_b"]})
    assert m["force_unloose"] == ["f_a", "f_b"]
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="无源码自适应逆向闭环 (真机双跑驱动)")
    ap.add_argument("orig_exe")
    ap.add_argument("ghidra_json")
    ap.add_argument("scenarios")
    ap.add_argument("work_dir")
    ap.add_argument("--iters", type=int, default=4)
    ap.add_argument("--per-iter", type=int, default=10)
    ap.add_argument("--max-insn", type=int, default=300_000)
    ap.add_argument("--engine", default=None,
                    choices=[None, "auto", "dosbox-x", "dos_vm"],
                    help="双跑引擎: auto(默认, 真机 DOSBox-X 优先) / dosbox-x / dos_vm")
    ap.add_argument("--shadow-mem", action="store_true")
    ap.add_argument("--int21-ah-map")
    ap.add_argument("--real-int21", action="store_true")
    args = ap.parse_args(argv)

    scenarios = load_scenarios(args.scenarios)
    bk = {}
    if args.shadow_mem:
        bk["shadow_mem"] = True
        bk["orig_exe"] = args.orig_exe
    if args.real_int21:
        bk["real_int21"] = True
    if args.int21_ah_map:
        bk["int21_ah_map"] = args.int21_ah_map

    arl = AdaptiveReverseLoop(args.orig_exe, args.ghidra_json, scenarios,
                              args.work_dir, build_kwargs=bk,
                              max_insn=args.max_insn, engine=args.engine)
    res = arl.run(max_iters=args.iters, candidates_per_iter=args.per_iter)
    (Path(args.work_dir) / "arl_result.json").write_text(
        json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"verdict": res["verdict"],
                      "baseline_fitness": res["baseline_fitness"],
                      "best_fitness": res["best_fitness"],
                      "best_hints": res["best_hints"]},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
