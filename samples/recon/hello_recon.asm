; 还原代码样例 (差分测试回路 demo) —— 从 hello.exe 静态分析重建的等价源码
; 语义: DS=CS (tiny), int 21h AH=09h 显示字符串, AH=4Ch 退出
; 语法: WATCOM wasm (MASM 兼容)
.8086
TEXT    SEGMENT PUBLIC 'CODE'
        ASSUME  CS:TEXT, DS:TEXT
START:
        PUSH    CS
        POP     DS
        MOV     AH, 09H              ; 显示字符串 (静态: MOV AH 回溯)
        MOV     DX, OFFSET MSG       ; 静态: MOV DX 回溯 -> 字符串偏移
        INT     21H
        MOV     AX, 4C00H            ; 终止, 返回码 0
        INT     21H
MSG     DB      'Hello, DOS MZ AI Decompiler!$'
TEXT    ENDS
        END     START
