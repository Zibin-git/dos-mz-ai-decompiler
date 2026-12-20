"""G47: 影子 DGROUP (shadow-mem) + 分片编译兼容 测试.

背景: edit 折叠 138 个数据假函数后仍需 ~98 万字符源码, 单 TU small model 编译撞
E1118 (segment too large, 代码段 >64KB) 拿不到 exe, 无法做 shadow A/B 双跑.
修法: shadow 大样本走既有分片机制 (large model, 每片独立代码段), 差异仅在于:
  - 每片都带 DGROUP 命名全局别名宏 (宏是 TU 局部), 实体只在首片定义;
  - 首片零初始化非别名全局; 不含字符串常量表;
  - 启动桩按 far 外部符号调 entry_, 并定义 large model 需要的 `_big_code_`;
  - SHADOW 段用 BEGDATA 类放在 DGROUP:0000 (clibl 的 _NULL/_AFTERNULL 会
    占 BEGDATA 头部, 若 SHADOW 用 DATA 类会被挤到 0022h, 绝对偏移别名错位).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402


def _fn(name, body="{ return 0; }"):
    return {"name": name, "orig": "FUN_" + name, "ret": "long", "params": "",
            "body": body, "loose": False, "decl_ret": "long", "entry": "0x1000",
            "calls": []}


def test_emit_parts_shadow_aliases_every_part():
    fns = [_fn("f_a", "{ return g_756a; }"), _fn("f_b", "{ return g_1111; }")]
    sh = {"g_756a": {"ctype": "unsigned char", "off": 0x756A, "width": "byte",
                     "src": "DAT_3259_756a"}}
    parts = P.emit_parts(fns, ["f_a", "f_b"], {}, set(), "f_a",
                         globals_extra=["g_756a", "g_1111"],
                         groups=[["f_a"], ["f_b"]], seg_names=["S1", "S2"],
                         shadow_globals=sh, zero_init_globals=True)
    assert len(parts) == 2
    for p in parts:
        # 宏必须每个 TU 都有, 且指向 DGROUP 绝对偏移
        assert "#define g_756a (*( unsigned char *)0x756a)" in p
        # 被别名到 SHADOW 的全局不能再生成独立实体/声明
        assert "unsigned char g_756a" not in p
    # 非别名全局: 首片零初始化定义, 其它片 extern
    assert "unsigned char g_1111 = 0;" in parts[0]
    assert "extern unsigned char g_1111;" in parts[1]
    # dos_flags 仍首片定义/其余 extern
    assert "unsigned short dos_flags = 0;" in parts[0]
    assert "extern unsigned short dos_flags;" in parts[1]


def test_emit_parts_shadow_no_strings_and_code_relocs_first_part_only():
    fns = [_fn("f_a", "{ return 0; }")]
    relocs = [{"off": 0x2B4, "sym": "f_a", "orig": "FUN_x", "orig_off": 0x1000,
               "kind": "data_code_ptr"},
              {"off": 0x2B6, "sym": "stub_ret_0dc6", "orig": "orig_ret_stub@0xdc6",
               "orig_off": 0xDC6, "kind": "data_code_ptr"}]
    parts = P.emit_parts(fns, ["f_a"], {}, set(), "f_a", strings=None,
                         groups=[["f_a"], ["f_a"]], seg_names=["S1", "S2"],
                         code_relocs=relocs)
    assert "void relocate_code_tables(void)" in parts[0]
    assert "long stub_ret_0dc6(void)" in parts[0]
    assert "relocate_code_tables" not in parts[1]


def test_emit_shadow_asm_large_code_far_entry():
    lay = {"init_bytes": b"\x01\x02\x03\x04", "init_len": 4,
           "stack_top": 0x3310, "window": 0x3410}
    asm = P.emit_shadow_asm(lay, large_code=True, call_relocs=True)
    # para 对齐 + BEGDATA: 保证 SHADOW 落在 DGROUP:0000 (非初始组偏移)
    assert "SHADOW segment para public 'BEGDATA'" in asm
    assert "extrn entry_:far" in asm
    assert "extrn relocate_code_tables_:far" in asm
    assert "call entry_" in asm
    assert "public _big_code_" in asm
    assert "_big_code_ label byte" in asm
    assert "_small_code_" not in asm
    # 默认 (小样本单 TU small model) 行为不变
    asm_small = P.emit_shadow_asm(lay)
    assert "SHADOW segment word public 'DATA'" in asm_small
    assert "extrn entry_:near" in asm_small
    assert "public _small_code_" in asm_small
    assert "_big_code_" not in asm_small


def test_parse_shadow_map_accepts_begdata_class():
    import tempfile
    txt = ("Segment                Class          Group          Address         Size\n"
           "=======                =====          =====          =======         ====\n"
           "SHADOW                 BEGDATA        DGROUP         0000:0000       0000ae70\n")
    with tempfile.NamedTemporaryFile("w", suffix=".map", delete=False) as f:
        f.write(txt)
        p = f.name
    try:
        info = P.parse_shadow_map(p)
    finally:
        Path(p).unlink(missing_ok=True)
    assert info == {"shadow_para": 0, "shadow_off": 0, "shadow_size": 0xAE70}
