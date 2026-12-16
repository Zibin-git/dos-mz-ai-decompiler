# samples — 测试样例

> 授权提示：`samples/oss/` 下为第三方评测样本（多数 GPL-2），不随平台 Apache-2.0 授权，详见仓库根目录 [`NOTICE`](../NOTICE)。

## 样例清单

| 样例 | 源码 | 说明 |
|---|---|---|
| `bin/hello.asm` / `bin/hello.exe` | 手写汇编 | 最小 INT21 输出样例 |
| `bin/multiseg.asm` / `scripts/make_sample_mz2.py` | 生成脚本 | 32KB 双段样例（far call + 重定位），用于多段探针验证 |
| `src/snake_demo.c` | C 源码 | 自动演示版贪吃蛇（38 函数 C runtime 程序），用于对比 matrix |
| `src/clrs_algo_suite.c` | C 源码 | CLRS Ch.2 `INSERTION-SORT` + `BINARY-SEARCH` 联合（ARRAY_ALGORITHM 类），阶段评估协议 v1.0 首份评估样例 |

## 二进制样本（训练/评测资产）

`samples/oss/*/bin/*.exe` 共 6 个主样本 **已入库**，用于训练/评测与回归；
另有 `edit/bin_extract/`、`find/src/src/`、`mouse/src/` 下的附带 exe。
第三方样本按各自上游许可证授权（见根目录 `NOTICE`），**不随平台 Apache-2.0 重新授权**。
recon C / new.exe 是内部中间产物，不入库、不作为交付物。

`samples/bin/*.exe` 与 `samples/env/*.img` 默认被 `.gitignore` 忽略（避免大文件入库）。
用以下命令重建：

```bash
# 手写汇编样例
python scripts/make_sample_mz.py
python scripts/make_sample_mz2.py          # multiseg.exe

# 贪吃蛇样例（需 OpenWatcom，默认 D:/WATCOM，可用 WATCOM_HOME 覆盖）
python -c "
import sys; sys.path.insert(0, 'analysis')
from diff_loop import compile_reconstruction
compile_reconstruction('samples/src/snake_demo.c', 'samples/bin/snake.exe', 'build/snake')
compile_reconstruction('samples/src/clrs_algo_suite.c', 'samples/bin/clrs.exe', 'build/clrs')
"
```

贪吃蛇设计为**自动演示**（固定路径 + 固定食物，无键盘输入），保证 DOSBox-X 无头 trace 可重复：
输出走 `INT 21h AH=09h`，退出 `AH=4Ch` 返回得分（2 = 吃到两个食物）。
详见 [docs/SNAKE_COMPARISON_MATRIX.md](../docs/SNAKE_COMPARISON_MATRIX.md)。

CLRS 样例是阶段评估协议 v1.0 的首份评估对象：插入排序 + 二分查找联合，退出码 = 查找下标（7）。
评估方法与结果见 [docs/EVALUATION_PROTOCOL.md](../docs/EVALUATION_PROTOCOL.md) 与
[docs/CLRS_ALGO_EVALUATION.md](../docs/CLRS_ALGO_EVALUATION.md)。
