"""P1-4: 诊断报告排序、引用校验拦截与渲染单测."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


class _StubIndex:
    lay = {"sha256": "abc123"}

    def verify(self, citation):
        if citation.get("bytes") == "b87d01" and citation.get("addr") == "0x102cf":
            return {"ok": True, "addr": "0x102cf", "bytes": "b87d01"}
        if citation.get("kind") == "string" and citation.get("value") == "ALARM\n":
            return {"ok": True, "addr": "0x3270d", "value": "ALARM\n", "bytes": "41"}
        return {"ok": False, "reason": "byte_mismatch"}


def test_p1_report_sorts_and_rejects_unverified():
    from diagnosis_report import build_report

    case = {
        "symptom": "弹 ALARM",
        "exe": "edit.exe",
        "emission_point": {"value": "ALARM\n", "addr": "0x3270d",
                           "file_off": "0x240cd", "bytes": "41"},
        "causes": [
            {"id": "low", "title": "低分", "tag": "需实验", "score": 2,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"}]},
            {"id": "badbytes", "title": "证据错", "tag": "静态可判", "score": 99,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "deadbeef"}]},
            {"id": "badtag", "title": "标签错", "tag": "猜的", "score": 99,
             "evidence": [{"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"}]},
            {"id": "high", "title": "高分", "tag": "需用户给信息", "score": 9,
             "evidence": [{"kind": "string", "addr": "0x3270d", "value": "ALARM\n"}]},
        ],
        "unresolved": ["待实验"],
    }
    rep = build_report(case, _StubIndex(), top_n=3)
    assert [c["id"] for c in rep["causes"]] == ["high", "low"]
    assert rep["metrics"]["citation_passed"] == 2
    assert rep["metrics"]["citation_total"] == 3
    assert rep["metrics"]["unverified_shown"] == 0
    assert len(rep["rejected_citations"]) == 2
    assert rep["unresolved"] == ["待实验"]


def test_p1_report_markdown_escapes_newlines():
    from diagnosis_report import build_report, render_markdown

    case = {"symptom": "弹 ALARM\n退出",
            "emission_point": {"value": "ALARM\n", "addr": "0x3270d",
                               "file_off": "0x240cd", "bytes": "41"},
            "causes": [{"id": "r1", "title": "原因", "tag": "需实验", "score": 5,
                        "evidence": [{"kind": "string", "addr": "0x3270d",
                                      "value": "ALARM\n"}],
                        "verify_steps": ["第一步"]}]}
    md = render_markdown(build_report(case, _StubIndex()))
    assert "ALARM\\n" in md
    assert "\n退出" not in md
