"""生成 M1/M2 验证样例: 手工构造最小 16 位 MZ exe (带对应汇编源码 ground truth).

程序语义: push cs/pop ds; 显示 "Hello, DOS MZ AI Decompiler!" (int 21h AH=09h);
正常退出 (int 21h AH=4Ch). 预期验证点:
- Ghidra 反编译应出现字符串引用;
- DOSBox-X trace 应出现 int 21h 且地址落在入口函数范围内.
"""
from __future__ import annotations

import struct
from pathlib import Path

MSG = "Hello, DOS MZ AI Decompiler!$"

CODE = bytes([
    0x0E,           # push cs
    0x1F,           # pop ds
    0xB4, 0x09,     # mov ah, 09h
    0xBA, 0x00, 0x00,  # mov dx, msg_offset  (占位, 回填)
    0xCD, 0x21,     # int 21h
    0xB4, 0x4C,     # mov ah, 4Ch
    0xB0, 0x00,     # mov al, 0
    0xCD, 0x21,     # int 21h
])
MSG_OFF = len(CODE)                      # 15 (0x0F)
code = bytearray(CODE)
code[5] = MSG_OFF & 0xFF                # 回填 mov dx, imm16 (imm 位于字节 5-6)
code[6] = (MSG_OFF >> 8) & 0xFF
load = bytes(code) + MSG.encode("ascii")  # 装载模块: 代码 + 字符串

HEADER_PARA = 2                          # 头 32 字节
header_size = HEADER_PARA * 16
total = header_size + len(load)
e_cblp = total % 512 or 512
e_cp = (total + 511) // 512

header = struct.pack(
    "<2s13H",
    b"MZ",
    e_cblp, e_cp,
    0,             # e_crlc: 无重定位 (无绝对段引用)
    HEADER_PARA,   # e_cparhdr
    0x0100,        # e_minalloc: 预留栈空间 (段)
    0xFFFF,        # e_maxalloc
    0x0000,        # e_ss  (SS = 装载段基址)
    0x1000,        # e_sp  (栈顶, 在 minalloc 保留区内)
    0x0000,        # e_csum
    0x0000,        # e_ip  (入口 CS:0x0000)
    0x0000,        # e_cs
    0x1E,          # e_lfarlc
    0x0000,        # e_ovno
)
blob = header + b"\x00" * (header_size - len(header)) + load


def main(out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / "hello.exe"
    exe.write_bytes(blob)

    src = out_dir / "hello.asm"
    src.write_text(f"""; ground truth 源码 (MASM 风格, 与 make_sample_mz.py 生成的 exe 等价)
CODE SEGMENT
    ASSUME CS:CODE, DS:CODE
START:
    PUSH CS
    POP  DS
    MOV  AH, 09H          ; 显示字符串
    MOV  DX, OFFSET MSG
    INT  21H              ; int 21h AH=09h
    MOV  AH, 4CH          ; 退出
    MOV  AL, 00H
    INT  21H              ; int 21h AH=4Ch
MSG DB '{MSG}'
CODE ENDS
    END START
""", encoding="utf-8")
    print(f"样例已生成: {exe} ({len(blob)} 字节), 源码: {src}")
    print(f"装载模块: 头 {header_size}B + 代码 {MSG_OFF}B + 字符串 {len(MSG)}B")


if __name__ == "__main__":
    import sys
    root = Path(__file__).resolve().parent.parent
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else root / "samples" / "bin")
