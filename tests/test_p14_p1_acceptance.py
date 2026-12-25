"""P1-7: 端到端验收脚本单测 (可复现链路 + 诚实指标)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def test_p1_acceptance_full_chain_and_honest_shadow_gap():
    from p1_acceptance import run_acceptance, render_markdown

    rep = run_acceptance()
    assert rep["verdict"] == "p1_closed_loop_pass_with_shadow_gap"
    s = rep["stages"]
    assert s["locator"]["site_verified"] is True
    assert s["condition_tree"]["required_conditions"] >= 10
    assert s["diagnosis"]["ranked_causes"][0] == "R1"
    assert s["experiment"]["orig_reproduced"] == ["S1"]
    assert s["experiment"]["shadow_matched"] == []
    assert s["dialogue"]["converged"] is True
    m = rep["metrics"]
    assert m["top1_hit"] is True and m["top3_hit"] is True
    assert m["citation_pass_rate"] == 1.0
    assert m["unlocked_false_claims"] == 0
    assert m["orig_reproducible_rate"] == 1.0
    assert m["a_lock_shadow_matched"] is False
    md = render_markdown(rep)
    assert "orig_reproduced_shadow_missed" in md
    assert "A 锁等价未达成" in md
