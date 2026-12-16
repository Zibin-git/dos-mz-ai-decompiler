"""P0 regression: cross-platform discovery, config fallback and Tier-0 smoke."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "skills")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import platform_env as penv  # noqa: E402
import smoke_all  # noqa: E402
from llm_adapter import _load_config  # noqa: E402


class PlatformEnvTest(unittest.TestCase):
    def test_work_dir_override(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"WORKBUDDY_WORK_DIR": td}):
                self.assertEqual(penv.work_dir("a", "b"), Path(td) / "a" / "b")

    def test_ghidra_headless_without_windows_shell(self):
        with tempfile.TemporaryDirectory() as td:
            support = Path(td) / "support"
            support.mkdir()
            script = support / "analyzeHeadless"
            script.write_text("#!/bin/sh\n", encoding="utf-8")
            prefix, found = penv.ghidra_headless(Path(td))
            self.assertEqual(found, script)
            self.assertEqual(prefix, [str(script)])
            self.assertNotIn("cmd", prefix)

    def test_dosboxx_explicit_bin_and_home_scan(self):
        with tempfile.TemporaryDirectory() as td:
            explicit = Path(td) / "dosbox-x"
            explicit.write_text("stub", encoding="utf-8")
            with patch.dict(os.environ, {"DOSBOXX_BIN": str(explicit)}, clear=False):
                self.assertEqual(penv.dosboxx_exe(), explicit)
            home = Path(td) / "home"
            (home / "bin").mkdir(parents=True)
            posix = home / "bin" / "dosbox-x"
            posix.write_text("stub", encoding="utf-8")
            env = {"DOSBOXX_HOME": str(home)}
            env.pop("DOSBOXX_BIN", None)
            with patch.dict(os.environ, env, clear=True):
                self.assertEqual(penv.dosboxx_exe(), posix)

    def test_watcom_bin_prefers_explicit_dir_and_posix_name(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = Path(td) / "binl"
            bindir.mkdir()
            wcc = bindir / "wcc"
            wcc.write_text("stub", encoding="utf-8")
            with patch.dict(os.environ, {"WATCOM_BIN": str(bindir)}, clear=False):
                self.assertEqual(penv.watcom_bin(Path(td), "wcc"), wcc)
                env = penv.watcom_env(Path(td), bindir)
                self.assertTrue(env["PATH"].startswith(str(bindir)))


class ConfigFallbackTest(unittest.TestCase):
    def test_missing_models_yaml_falls_back_to_example(self):
        with tempfile.TemporaryDirectory() as td:
            example = Path(td) / "models.yaml.example"
            example.write_text("profile: trial\n", encoding="utf-8")
            cfg = _load_config(Path(td) / "models.yaml")
            self.assertEqual(cfg.get("profile"), "trial")


class SmokeTest(unittest.TestCase):
    def test_judge_accepts_known_terminals(self):
        for done in ("exit", "exit20", "limit", "int21_63", "int21_02", "too_many_intrs"):
            ok, problems = smoke_all.judge({"done": done, "error": None,
                                            "low_writes": [], "insn_count": 10})
            self.assertTrue(ok, (done, problems))
        ok, problems = smoke_all.judge({"done": "cpu_error", "error": "bad",
                                        "low_writes": [{"addr": 1}], "insn_count": 0})
        self.assertFalse(ok)
        self.assertEqual(len(problems), 4)

    def test_smoke_sample_records_failure_without_raising(self):
        fake = {"done": "cpu_error", "error": "Invalid instruction", "low_writes": [],
                "insn_count": 3, "exit": None}
        with patch.object(smoke_all.emu_probe, "run_exe", return_value=fake):
            rec = smoke_all.smoke_sample(ROOT / "samples/oss/find/bin/find.exe")
        self.assertFalse(rec["ok"])
        self.assertIn("cpu_error", rec["problems"][0])

    def test_discover_samples_finds_tracked_exes(self):
        samples = smoke_all.discover_samples()
        self.assertGreaterEqual(len(samples), 6)
        self.assertTrue(any(p.name == "find.exe" for p in samples))


if __name__ == "__main__":
    unittest.main()
