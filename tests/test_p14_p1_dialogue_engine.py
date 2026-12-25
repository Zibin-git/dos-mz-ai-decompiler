"""P1-6: 假设—提问—剪枝对话引擎 + citation-check 单测."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


class _StubIndex:
    lay = {"sha256": "abc123"}

    def verify(self, citation):
        if citation.get("bytes") == "b87d01" and citation.get("addr") == "0x102cf":
            return {"ok": True}
        return {"ok": False, "reason": "byte_mismatch"}


def _case():
    return {
        "symptom": "弹 ALARM",
        "exe": "edit.exe",
        "causes": [
            {"id": "R1", "title": "开关错", "tag": "需实验", "score": 9,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"}]},
            {"id": "R2", "title": "空格路径", "tag": "需实验", "score": 7,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"}]},
            {"id": "R3", "title": "脚本传参", "tag": "需用户给信息", "score": 5,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"}]},
        ],
        "questions": [
            {"id": "Q1", "text": "单个字母还是路径?", "how_to_check": "看屏幕",
             "discriminates": {"single": ["R1", "R3"],
                               "path": ["R2"], "unknown": ["R1", "R2", "R3"]}},
            {"id": "Q2", "text": "手工还是脚本?", "how_to_check": "看命令",
             "discriminates": {"manual": ["R1", "R2"],
                               "script": ["R3"], "unknown": ["R1", "R2", "R3"]}},
        ],
    }


def test_p1_chooses_highest_gain_question_and_prunes():
    from dialogue_engine import choose_question, new_state, apply_answer, report_for_state

    case = _case()
    q = choose_question(case, ["R1", "R2", "R3"])
    assert q["id"] == "Q1"
    assert q["gain"] > 0
    assert q["how_to_check"]
    st = new_state(case)
    apply_answer(case, st, "Q1", "single")
    assert st["active"] == ["R1", "R3"]
    q2 = choose_question(case, st["active"], set(st["asked"]))
    assert q2["id"] == "Q2"
    apply_answer(case, st, "Q2", "script")
    assert st["active"] == ["R3"]
    assert choose_question(case, st["active"], set(st["asked"])) is None
    rep = report_for_state(case, st, _StubIndex())
    assert [c["id"] for c in rep["causes"]] == ["R3"]
    assert rep["dialogue"]["converged"] is True
    assert len(rep["dialogue"]["transcript"]) == 2
    assert rep["metrics"]["citation_pass_rate"] == 1.0


def test_p1_unknown_answer_does_not_prune():
    from dialogue_engine import new_state, apply_answer

    case = _case()
    st = new_state(case)
    apply_answer(case, st, "Q1", "unknown")
    assert st["active"] == ["R1", "R2", "R3"]
    assert st["transcript"][0]["eliminated"] == []


def test_p1_citation_check_blocks_bad_evidence_even_if_surviving():
    from dialogue_engine import new_state, apply_answer, report_for_state

    case = _case()
    case["causes"][0]["evidence"] = [{"kind": "bytes", "addr": "0x102cf",
                                     "bytes": "deadbeef"}]
    st = new_state(case)
    apply_answer(case, st, "Q1", "single")
    rep = report_for_state(case, st, _StubIndex())
    assert [c["id"] for c in rep["causes"]] == ["R3"]
    assert rep["metrics"]["unverified_shown"] == 0
    assert any(r["cause"] == "R1" for r in rep["rejected_citations"])


def test_p1_real_case_dialogue_converges_with_verified_citations():
    from dialogue_engine import run_dialogue
    from evidence_index import EvidenceIndex

    exe = ROOT / "samples/oss/edit/bin/edit.exe"
    gh = ROOT / "data/analysis_out/edit_p12/ghidra_export.json"
    case = json.loads((ROOT / "docs/cases/p14_invalid_parameter_case.json")
                      .read_text(encoding="utf-8"))
    rep = run_dialogue(case, EvidenceIndex(exe, gh),
                       {"Q1": "single", "Q2": "script"})
    assert rep["dialogue"]["active_hypotheses"] == ["R3"]
    assert rep["dialogue"]["converged"] is True
    assert rep["dialogue"]["next_question"] is None
    assert rep["metrics"]["citation_passed"] == rep["metrics"]["citation_total"] == 1
    assert rep["metrics"]["unverified_shown"] == 0
