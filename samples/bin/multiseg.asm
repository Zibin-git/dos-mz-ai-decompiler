; ground truth 源码 (多段版, 与 make_sample_mz2.py 等价)
SEG0 SEGMENT
    ASSUME CS:SEG0, DS:SEG0
START:
    MOV  AH, 09H
    MOV  DX, OFFSET MSG1
    PUSH CS
    POP  DS
    INT  21H              ; 显示 msg1
    CALL FAR PTR FUNC_B   ; 跨段调用 (seg 操作数重定位)
    MOV  AH, 4CH          ; 兜底 (正常不执行)
    MOV  AL, 00H
    INT  21H
MSG1 DB 'Hello, DOS multi-seg probe!$'
SEG0 ENDS

SEG1 SEGMENT
    ASSUME CS:SEG1, DS:SEG1
FUNC_B:
    MOV  AH, 09H
    MOV  DX, OFFSET MSG2
    PUSH CS
    POP  DS
    INT  21H              ; 显示 msg2
    MOV  AH, 4CH
    MOV  AL, 00H
    INT  21H              ; EXIT:0
MSG2 DB 'Segment two reached!$'
SEG1 ENDS
    END START
