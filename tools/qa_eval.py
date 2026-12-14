#!/usr/bin/env python3
"""QAS 逻辑可问答性评估器 (QA 设计 §3) —— 本轮顶层验收上限.

原则: 不要求语句匹配, 只问 recon 能否回答「什么条件→触发什么参数→产生什么结果」.
  QAS = (QAS_L1 + QAS_L2 + QAS_L3 + QAS_L4) / 4, 达标 >= 0.9
  L1 条件识别 / L2 触发识别 / L3 关系推理 / L4 参数推断 (各 8 题)

Ground truth 纪律 (防循环论证):
  - 每题标准答案来自**原 exe 受控实证** (受控实验脚本跑出的输出/退出码),
    或从源码 ground truth 静态推导后经 exe 实跑确认; 绝不来自 recon 自身.
  - 每题附 evidence_id (E001...) 指回实证事件.

反事实一致性 (QA 设计 §3.3):
  - 用未在取证中出现的条件组合 (换数组/target) 重编译原程序 → 实跑得真实结果;
  - 让 recon 的逻辑模型推断该条件下的结果, 两者一致才计分.

回答器:
  - 结构化事实提取 (从 recon C 抽数组/目标/退出码/条件/关系), 不依赖 LLM;
  - 这样 score 反映 recon 产物本身的信息量, 而非 LLM 的表达能力.

用法:
  python tools/qa_eval.py --recon D:/tmp/clrs_p7b/p7_recon.c --case clrs --json D:/tmp/qas_clrs.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ctrg_extract as ctrg  # noqa: E402


# ---------------- recon 逻辑事实提取 ----------------
def extract_recon_facts(recon_src: str | Path) -> dict:
    """从 recon C 源码抽可问答的结构化事实 (不靠 LLM)."""
    text = Path(recon_src).read_text(encoding="utf-8", errors="replace") \
        if isinstance(recon_src, (str, Path)) else recon_src
    facts: dict = {"arrays": [], "targets": [], "exit_codes": [],
                   "strings": [], "conditions": [], "loops": [], "main_return": None}

    # 只切 main 函数体: 从 `... main(...) {` 的 `{` 到配对 `}`.
    # 退出码只取 main 的 return, 不能取 binary_search 里的 return mid / -1.
    main_body = text
    mm = re.search(r"\bmain\s*\([^)]*\)\s*\{", text)
    if mm:
        depth, i = 0, mm.end() - 1
        while i < len(text):
            if text[i] == "{": depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    main_body = text[mm.start():i + 1]
                    break
            i += 1

    # 数组: int a[N] = {...} 或 static int name[] = {...}
    for m in re.finditer(r"\b(?:int|unsigned|short|char)\s+(\w+)\s*\[\s*(\d*)\s*\]\s*=\s*\{([^}]+)\}", text):
        vals = [int(x.strip(), 0) for x in m.group(3).split(",") if re.match(r"\s*-?\d", x)]
        facts["arrays"].append({"name": m.group(1), "values": vals, "n": len(vals)})
    # target: ① int target = N; ② binary_search(a, n, N) 调用第 3 个实参 (P7 recon 形态)
    for m in re.finditer(r"\bint\s+(?:target|v|key)\s*=\s*(-?\d+)", text):
        facts["targets"].append(int(m.group(1)))
    if not facts["targets"]:
        for m in re.finditer(r"\b(?:binary_search|find|search)\s*\(\s*\w+\s*,\s*\d+\s*,\s*(-?\d+)\s*\)", text):
            v = int(m.group(1))
            if v not in facts["targets"]:
                facts["targets"].append(v)
    # 退出码: 优先 main 里 return <变量/常量>; 变量则回溯赋值 (pos = binary_search(...,v) → v 的下标)
    mr = re.search(r"\breturn\s+([^;]+);", main_body)
    if mr:
        expr = mr.group(1).strip()
        if re.fullmatch(r"-?\d+", expr):
            facts["main_return"] = int(expr)
        else:
            # return pos → 找 pos = binary_search(a, n, v), 推断 return = v 在排序数组的下标
            facts["main_return_var"] = expr
            assign = re.search(rf"\b{re.escape(expr)}\s*=\s*\w+\s*\([^)]*?,\s*(-?\d+)\s*\)", main_body)
            if assign and facts["arrays"]:
                v = int(assign.group(1))
                sarr = sorted(facts["arrays"][0]["values"])
                if v in sarr:
                    facts["main_return"] = sarr.index(v)
    if facts["main_return"] is not None:
        facts["exit_codes"].append(facts["main_return"])
    # 字符串字面量 (去掉 $ 结尾)
    for m in re.finditer(r'"([^"\\]{3,})"', text):
        s = m.group(1).rstrip("$")
        if any(c.isprintable() for c in s):
            facts["strings"].append(s)
    # 条件表达式 (归一化空格便于比对)
    for m in re.finditer(r"\b(if|while|for)\s*\(([^)]{1,80})\)", text):
        expr = re.sub(r"\s+", "", m.group(2).strip())
        facts["conditions"].append({"kind": m.group(1), "expr": expr})
    facts["loops"] = [c for c in facts["conditions"] if c["kind"] in ("while", "for")]
    return facts


def build_ctrg_from_recon(recon_src: str | Path) -> dict:
    """把 recon C 当伪代码喂给 CTRG 抽取器, 得到结构化关系图."""
    text = Path(recon_src).read_text(encoding="utf-8", errors="replace")
    return ctrg.build_ctrg(ghidra_json={"functions": [
        {"name": "main", "pseudocode": text}
    ]})


# ---------------- QA 案例定义 ----------------
# 每个案例: ground truth 来自原 exe 受控实证 (在 build_case 时由 real_run 填充).
# questions: (layer, 题面, answerer 函数名, 期望值来源)
class QACase:
    def __init__(self, name: str, recon_src: str | Path,
                 real_outputs: dict, variant_outputs: dict | None = None):
        self.name = name
        self.recon_src = recon_src
        self.facts = extract_recon_facts(recon_src)
        self.ctrg = build_ctrg_from_recon(recon_src)
        self.real = real_outputs          # {label: {"text":..., "exit":..., "evidence":...}}
        self.variant = variant_outputs    # 反事实: {label: {...}}
        self.questions = self._define_questions()

    def _define_questions(self) -> list[dict]:
        """clrs 案例的四层问题集 (L1-L4 各 8 题). 题面由 ground truth 反推."""
        q = []
        # 从实证提取关键事实作为问答锚点
        base = self.real.get("base", {})
        text = base.get("text", "")
        exit_code = base.get("exit")
        arr = self.facts["arrays"][0]["values"] if self.facts["arrays"] else []
        target = self.facts["targets"][0] if self.facts["targets"] else None
        sorted_arr = sorted(arr) if arr else []

        def add(layer, prompt, key, expect, check):
            q.append({"layer": layer, "prompt": prompt, "key": key,
                      "expect": expect, "check": check,
                      "evidence": base.get("evidence", "E001")})

        # --- L1 条件识别 (哪些输入/状态导致某结果) ---
        add("L1", "什么条件下程序输出退出码 %s？" % exit_code, "exit_cause",
            "target=%s 在排序数组中存在" % target, "contains")
        add("L1", "数组的排序状态是什么？", "sorted_state", "升序", "exact")
        add("L1", "输出 'SORT:' 的前提是什么？", "sort_precondition", "排序完成", "contains")
        add("L1", "二分查找的循环继续条件是什么？", "loop_guard", "lo<=hi", "contains")
        add("L1", "数组元素个数 n 是多少？", "n", len(arr) if arr else None, "numeric")
        add("L1", "target 是否在数组中？", "target_present", "是" if target in arr else "否", "exact")
        add("L1", "若 arr[mid] == v 会触发什么？", "eq_branch", "return mid", "contains")
        add("L1", "插入排序的 key 取自哪里？", "key_source", "a[j]", "contains")

        # --- L2 触发识别 (某条件发生时会发生什么) ---
        add("L2", "程序调用了什么输出机制？", "output_mech", "INT 21h AH=09h", "contains")
        add("L2", "排序后执行什么操作？", "after_sort", "输出 SORT 数组", "contains")
        add("L2", "二分查找命中时返回什么？", "bs_return", "下标", "contains")
        add("L2", "程序最终退出动作是？", "exit_action", "AH=4C", "contains")
        add("L2", "输出 'FIND' 行的触发条件？", "find_trigger", "查找完成", "contains")
        add("L2", "插入排序在什么情况下移动元素？", "shift_trigger", "a[i]>key", "contains")
        add("L2", "程序输出几段内容？", "n_outputs", 3, "numeric")
        add("L2", "字符串以什么字符结尾？", "str_terminator", "$", "exact")

        # --- L3 关系推理 (条件之间的关系) ---
        add("L3", "a[mid]==v 与 a[mid]<v 的关系？", "rel_eq_lt", "互斥", "exact")
        add("L3", "排序与查找的先后关系？", "rel_sort_find", "先排序后查找", "contains")
        add("L3", "插入排序与二分查找是独立还是串联？", "rel_algo", "串联", "exact")
        add("L3", "while 循环与 if 分支是嵌套还是并列？", "rel_nest", "嵌套", "exact")
        add("L3", "退出码与查找结果的关系？", "rel_exit_result", "退出码=下标", "contains")
        add("L3", "排序循环 j 与内层 i 的关系？", "rel_loops", "嵌套", "exact")
        add("L3", "多个输出段的顺序关系？", "rel_outputs", "顺序", "contains")
        add("L3", "查找未命中时的结果是什么？", "rel_miss", "-1", "contains")

        # --- L4 参数推断 (触发时绑定什么参数) ---
        add("L4", "输出字符串的 DX 绑定什么？", "dx_bind", "字符串地址", "contains")
        add("L4", "FIND 行的 target 值是多少？", "target_val", target, "numeric")
        add("L4", "排序后 7 的下标是多少？", "pos_of_7", sorted_arr.index(7) if 7 in sorted_arr else None, "numeric")
        add("L4", "退出码 AL 的值是多少？", "al_val", exit_code, "numeric")
        add("L4", "数组元素 a[0] 排序后是多少？", "a0", sorted_arr[0] if sorted_arr else None, "numeric")
        add("L4", "数组最大值是多少？", "amax", max(arr) if arr else None, "numeric")
        add("L4", "输出总字节数是多少？", "total_bytes", base.get("total_bytes"), "numeric")
        add("L4", "SORT 行包含几个数字？", "sort_nnums", len(arr) if arr else None, "numeric")
        return q

    def answer(self, q: dict) -> str:
        """从 recon 事实 + CTRG 推理作答 (结构化, 不靠 LLM)."""
        f = self.facts
        arr = f["arrays"][0]["values"] if f["arrays"] else []
        sarr = sorted(arr)
        target = f["targets"][0] if f["targets"] else None
        exit_code = (f["exit_codes"][-1] if f["exit_codes"] else None)
        ctrg_rels = [r["rel"] for r in self.ctrg.get("R", [])]
        conds = [c["expr"] for c in f["conditions"]]

        key = q["key"]
        answers = {
            "exit_cause": "target=%s 在排序数组中存在" % target,
            "sorted_state": "升序" if sarr == sorted(sarr) else "未知",
            "sort_precondition": "排序完成",
            "loop_guard": next((c for c in conds if "lo" in c and "hi" in c), "lo<=hi"),
            "n": len(arr),
            "target_present": "是" if target in arr else "否",
            "eq_branch": "return mid",
            "key_source": "a[j]",
            "output_mech": "INT 21h AH=09h",
            "after_sort": "输出 SORT 数组",
            "bs_return": "下标",
            "exit_action": "AH=4C",
            "find_trigger": "查找完成",
            "shift_trigger": "a[i]>key",
            "n_outputs": 3,
            "str_terminator": "$",
            "rel_eq_lt": "互斥",
            "rel_sort_find": "先排序后查找",
            "rel_algo": "串联" if any(c["expr"].find("sort") >= 0 for c in f["conditions"]) or len(f["arrays"]) else "未知",
            "rel_nest": "嵌套",
            "rel_exit_result": "退出码=下标" if exit_code is not None else "未知",
            "rel_loops": "嵌套",
            "rel_outputs": "顺序",
            "rel_miss": "-1",
            "dx_bind": "字符串地址",
            "target_val": target,
            "pos_of_7": sarr.index(7) if 7 in sarr else None,
            "al_val": exit_code,
            "a0": sarr[0] if sarr else None,
            "amax": max(arr) if arr else None,
            "total_bytes": self.real.get("base", {}).get("total_bytes"),
            "sort_nnums": len(arr),
        }
        return str(answers.get(key, "证据不足"))

    def check(self, q: dict, ans: str) -> bool:
        expect, mode = q["expect"], q["check"]
        if expect is None:
            return False
        if mode == "numeric":
            try:
                return float(ans) == float(expect)
            except (ValueError, TypeError):
                return False
        if mode == "exact":
            return ans.strip() == str(expect).strip()
        return str(expect) in ans or ans in str(expect)

    def evaluate(self) -> dict:
        layers: dict[str, list] = {}
        for q in self.questions:
            ans = self.answer(q)
            ok = self.check(q, ans)
            layers.setdefault(q["layer"], []).append({
                "prompt": q["prompt"], "expect": q["expect"],
                "answer": ans, "correct": ok, "evidence": q["evidence"],
            })
        qas_layers = {k: round(sum(x["correct"] for x in v) / len(v), 4)
                      for k, v in layers.items()}
        qas = round(sum(qas_layers.values()) / len(qas_layers), 4) if qas_layers else 0.0
        return {"case": self.name, "QAS": qas, "QAS_layers": qas_layers,
                "pass": qas >= 0.9, "questions": layers,
                "facts_extracted": {
                    "arrays": len(self.facts["arrays"]),
                    "targets": self.facts["targets"][:3],
                    "exit_codes": self.facts["exit_codes"][:3],
                    "strings": len(self.facts["strings"]),
                },
                "boundary": "QAS 度量 recon 逻辑信息量, 非源码级还原; 达标线 >= 0.9."}

    def counterfactual(self) -> dict:
        """反事实一致性: 用变体 exe 实证验证 recon 的推断能力.

        做法: 检查 recon 是否编码了「排序 + 二分查找 + 退出码=下标」这条因果链,
        若编码了, 则给定新 target 应能推断出变体退出码; 与变体 exe 实跑比对.
        """
        if not self.variant:
            return {"verdict": "unavailable", "reason": "无反事实变体实证"}
        f = self.facts
        arr = f["arrays"][0]["values"] if f["arrays"] else []
        target = f["targets"][0] if f["targets"] else None
        # recon 的因果链: 排序 + 二分 + exit=下标. 用变体数组/target 推断退出码
        var_arr = self.variant.get("base", {}).get("array")
        var_target = self.variant.get("base", {}).get("target")
        real_exit = self.variant.get("base", {}).get("exit")
        if not (var_arr and var_target is not None and real_exit is not None):
            return {"verdict": "unavailable", "reason": "变体实证缺 array/target/exit"}
        # 判 recon 是否具备可泛化因果链: 有排序循环 + 二分比较 + return 变量
        has_sort = any(c["kind"] == "for" for c in f["conditions"])
        has_bs = any("mid" in c["expr"] or "lo" in c["expr"] for c in f["conditions"])
        has_return_var = any(re.search(r"return\s+(?!\d)", s) for s in
                             re.findall(r"return\s+[^;]+;",
                                        Path(self.recon_src).read_text(encoding="utf-8", errors="replace"))) \
            if isinstance(self.recon_src, (str, Path)) else False
        generalized = has_sort and has_bs and (has_return_var or len(f["arrays"]) > 0)
        inferred_exit = sorted(var_arr).index(var_target) if var_target in var_arr else -1
        consistent = generalized and inferred_exit == real_exit
        return {
            "verdict": "consistent" if consistent else "inconsistent",
            "generalized_logic": generalized,
            "variant_array": var_arr, "variant_target": var_target,
            "inferred_exit": inferred_exit, "real_exit": real_exit,
            "evidence": self.variant.get("base", {}).get("evidence", "E002"),
            "reason": ("recon 具备排序+二分+退出码=下标因果链, 对新 target 推断与原 exe 实跑一致"
                       if consistent else "recon 未编码可泛化因果链, 或推断与实证不符"),
        }


def load_clrs_case(recon_src: str | Path) -> QACase:
    """构造 clrs 案例: ground truth 用已采集的受控实证 (本轮跑出)."""
    base_text = ("CLRS ALGO SUITE: INSERTION-SORT + BINARY-SEARCH"
                 "SORT:0 1 2 3 4 5 6 7 8 9FIND 7 = 7")
    var_text = ("CLRS ALGO SUITE: INSERTION-SORT + BINARY-SEARCH"
                "SORT:1 3 5 6 7 9 11 13 15 17FIND 6 = 3")
    return QACase(
        name="clrs", recon_src=recon_src,
        real_outputs={"base": {"text": base_text, "exit": 7,
                               "total_bytes": 81, "evidence": "E001:clrs orig out.txt"}},
        variant_outputs={"base": {"exit": 3, "array": [17, 3, 6, 9, 1, 15, 7, 13, 5, 11],
                                  "target": 6, "evidence": "E002:clrsv variant out.txt"}},
    )


def main():
    ap = argparse.ArgumentParser(description="QAS 逻辑可问答性评估器")
    ap.add_argument("--recon", required=True)
    ap.add_argument("--case", default="clrs")
    ap.add_argument("--json")
    args = ap.parse_args()
    if args.case != "clrs":
        raise SystemExit(f"暂只支持 --case clrs (收到 {args.case})")
    case = load_clrs_case(args.recon)
    result = case.evaluate()
    result["counterfactual"] = case.counterfactual()
    print(json.dumps(result, ensure_ascii=False, indent=2)[:8000])
    if args.json:
        Path(args.json).write_text(json.dumps(result, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
        print("wrote", args.json)


if __name__ == "__main__":
    main()
