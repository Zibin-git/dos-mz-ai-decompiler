"""Cross-platform discovery of optional external tools and writable work dirs.

The platform deliberately keeps Ghidra / DOSBox-X / Open Watcom as external
subprocesses.  This module only resolves their locations; it never bundles or
modifies their code.  Everything is overridable by environment variables:

  GHIDRA_HOME, JAVA_HOME, JAVA_HOME_CANDIDATES
  DOSBOXX_HOME, DOSBOXX_BIN
  WATCOM_HOME, WATCOM, WATCOM_BIN
  WORKBUDDY_WORK_DIR

Path separation uses os.pathsep, executable suffix is derived from os.name, so
the same source works on Windows, Linux and macOS (x86-64 / ARM64 hosts).
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def is_windows() -> bool:
    return os.name == "nt"


def exe_suffix() -> str:
    return ".exe" if is_windows() else ""


def pathsep() -> str:
    return os.pathsep


def env_paths(name: str) -> list[Path]:
    raw = os.environ.get(name, "")
    return [Path(p).expanduser() for p in raw.split(os.pathsep) if p.strip()]


def first_existing(paths: list[Path]) -> Path | None:
    for p in paths:
        if p.exists():
            return p
    return None


def work_dir(*parts: str) -> Path:
    """Cross-platform replacement for hardcoded ``D:/tmp/...`` defaults."""
    override = os.environ.get("WORKBUDDY_WORK_DIR")
    base = Path(override).expanduser() if override else Path(tempfile.gettempdir()) / "dos-mz-ai-decompiler"
    return base.joinpath(*parts)


# --------------------------------------------------------------------- Ghidra

def ghidra_home() -> Path:
    explicit = os.environ.get("GHIDRA_HOME")
    if explicit:
        return Path(explicit).expanduser()
    which = shutil.which("analyzeHeadless")
    if which:
        p = Path(which).resolve()
        # <root>/support/analyzeHeadless[.bat]
        return p.parent.parent
    candidates = [
        Path("D:/tools/ghidra_12.2_PUBLIC"),
        Path("C:/tools/ghidra_12.2_PUBLIC"),
        Path("/opt/ghidra"),
        Path("/usr/local/ghidra"),
        Path.home() / "ghidra",
    ]
    return first_existing(candidates) or candidates[0]


def ghidra_headless(home: Path | None = None) -> tuple[list[str], Path]:
    """Return (argv prefix, executable path) for the host platform."""
    root = Path(home) if home else ghidra_home()
    support = root / "support"
    names = ["analyzeHeadless.bat", "analyzeHeadless"] if is_windows() else ["analyzeHeadless", "analyzeHeadless.bat"]
    for name in names:
        p = support / name
        if p.exists():
            prefix = ["cmd", "/c", str(p)] if name.endswith(".bat") else [str(p)]
            return prefix, p
    which = shutil.which("analyzeHeadless")
    if which:
        return [which], Path(which)
    raise FileNotFoundError(f"找不到 analyzeHeadless: {support} (检查 GHIDRA_HOME)")


def java_env() -> dict:
    """Return JAVA_HOME/PATH additions; never hardcode a single local JDK."""
    env = dict(os.environ)
    if env.get("JAVA_HOME"):
        return env
    candidates: list[Path] = []
    for name in ("JAVA_HOME_CANDIDATES", "JDK_HOME_CANDIDATES"):
        raw = os.environ.get(name, "")
        sep = ";" if ";" in raw else os.pathsep
        candidates.extend(Path(p).expanduser() for p in raw.split(sep) if p.strip())
    candidates += [Path("D:/tools/jdk-25.0.5.1+2"), Path("D:/tools/jdk-21.0.13.1+2"),
                   Path("/usr/lib/jvm/java-25-openjdk"), Path("/usr/lib/jvm/java-21-openjdk"),
                   Path("/opt/java"), Path("/Library/Java/JavaVirtualMachines")]
    for c in candidates:
        if (c / "bin").exists() or (is_windows() and (c / "bin" / "java.exe").exists()):
            env["JAVA_HOME"] = str(c)
            env["PATH"] = os.pathsep.join([str(c / "bin"), env.get("PATH", "")])
            break
    return env


# ------------------------------------------------------------------- DOSBox-X

def dosboxx_exe() -> Path:
    explicit = os.environ.get("DOSBOXX_BIN")
    if explicit:
        p = Path(explicit).expanduser()
        if p.exists():
            return p
        raise FileNotFoundError(f"DOSBOXX_BIN 指向的文件不存在: {p}")
    which = shutil.which("dosbox-x")
    if which:
        return Path(which).resolve()
    home_raw = os.environ.get("DOSBOXX_HOME", "D:/tools/dosbox-x")
    home = Path(home_raw).expanduser()
    names = ("dosbox-x.exe", "dosbox-x", "DOSBox-X.exe", "DOSBox-X")
    for name in names:
        for p in home.rglob(name):
            return p
    raise FileNotFoundError(f"在 {home} 下找不到 dosbox-x (检查 DOSBOXX_HOME / DOSBOXX_BIN)")


# ---------------------------------------------------------------- Open Watcom

def watcom_root() -> Path:
    for name in ("WATCOM_HOME", "WATCOM"):
        raw = os.environ.get(name)
        if raw:
            return Path(raw).expanduser()
    candidates = [Path("D:/WATCOM"), Path("C:/WATCOM"), Path("/opt/watcom"),
                  Path("/usr/local/watcom"), Path.home() / "watcom"]
    return first_existing(candidates) or candidates[0]


def watcom_bin(root: Path | None = None, tool: str = "wcc") -> Path:
    """Resolve wcc/wlink/wasm for the host OS, with .exe suffix fallback."""
    w = Path(root) if root else watcom_root()
    explicit = os.environ.get("WATCOM_BIN")
    dirs: list[Path] = []
    if explicit:
        dirs.append(Path(explicit).expanduser())
    dirs += [w / "binnt", w / "binl", w / "binw", w / "binp"]
    names = [tool + exe_suffix(), tool]
    if not is_windows():
        names = [tool, tool + ".exe"]
    for d in dirs:
        for n in names:
            p = d / n
            if p.exists():
                return p
    # Return the canonical missing path so error messages stay informative.
    return dirs[0] / names[0]


def watcom_env(root: Path | None = None, bin_dir: Path | None = None) -> dict:
    env = dict(os.environ)
    w = Path(root) if root else watcom_root()
    b = Path(bin_dir) if bin_dir else watcom_bin(w).parent
    env.setdefault("WATCOM", str(w))
    env["INCLUDE"] = env.get("INCLUDE") or str(w / "h")
    env["PATH"] = os.pathsep.join([str(b), env.get("PATH", "")])
    return env


def watcom_available() -> bool:
    return watcom_bin(tool="wcc").exists()
