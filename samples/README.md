# samples — 测试样例

## 样例清单

| 样例 | 源码 | 说明 |
|---|---|---|
| `bin/hello.asm` / `bin/hello.exe` | 手写汇编 | 最小 INT21 输出样例 |
| `bin/multiseg.asm` / `scripts/make_sample_mz2.py` | 生成脚本 | 32KB 双段样例（far call + 重定位），用于多段探针验证 |
| `src/snake_demo.c` | C 源码 | 自动演示版贪吃蛇（38 函数 C runtime 程序），用于对比 matrix |

## 二进制重建

`*.exe` 被 `.gitignore` 忽略（避免大文件入库）。用以下命令重建：

```bash
# 手写汇编样例
python scripts/make_sample_mz.py
python scripts/make_sample_mz2.py          # multiseg.exe

# 贪吃蛇样例（需 OpenWatcom，默认 D:/WATCOM，可用 WATCOM_HOME 覆盖）
python -c "
import sys; sys.path.insert(0, 'analysis')
from diff_loop import compile_reconstruction
compile_reconstruction('samples/src/snake_demo.c', 'samples/bin/snake.exe', 'build/snake')
"
```

贪吃蛇设计为**自动演示**（固定路径 + 固定食物，无键盘输入），保证 DOSBox-X 无头 trace 可重复：
输出走 `INT 21h AH=09h`，退出 `AH=4Ch` 返回得分（2 = 吃到两个食物）。
详见 [docs/SNAKE_COMPARISON_MATRIX.md](../docs/SNAKE_COMPARISON_MATRIX.md)。
