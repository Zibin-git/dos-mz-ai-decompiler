; ground truth 源码 (MASM 风格, 与 make_sample_mz.py 生成的 exe 等价)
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
MSG DB 'Hello, DOS MZ AI Decompiler!$'
CODE ENDS
    END START
