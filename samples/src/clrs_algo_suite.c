/*
 * clrs_algo_suite.c -- 阶段评估样例 v1.0 (类别: ARRAY_ALGORITHM)
 *
 * 算法来源: Cormen/Leiserson/Rivest/Stein, Introduction to Algorithms (CLRS), Ch.2
 *   - INSERTION-SORT(A)  : CLRS p.17 伪代码
 *   - BINARY-SEARCH(A,v) : CLRS p.25 伪代码 (这里用 0-based 下标)
 * 联合方式: 先插入排序, 再在排好序的数组上二分查找目标值, 输出下标.
 *
 * 设计约束(满足 EVALUATION_PROTOCOL.md §2):
 *   - 确定性: 固定输入数组, 无键盘/时钟/随机
 *   - 可观测: 输出走 int21 AH=09h '$' 结尾串, 退出码 = 查找下标 (AH=4C)
 *   - 16 位可编译: wcc -0 -ms
 */
#include <dos.h>

/* ---- CLRS INSERTION-SORT(A) ------------------------------------------ */
/* for j = 2 to A.length: key=A[j]; i=j-1; while i>0 and A[i]>key:
 *     A[i+1]=A[i]; i=i-1; A[i+1]=key                                     */
void insertion_sort(int a[], int n)
{
    int j, i, key;
    for (j = 1; j < n; ++j) {
        key = a[j];
        i = j - 1;
        while (i >= 0 && a[i] > key) {
            a[i + 1] = a[i];
            --i;
        }
        a[i + 1] = key;
    }
}

/* ---- CLRS BINARY-SEARCH(A,v) ----------------------------------------- */
/* 返回 v 在升序 A[0..n-1] 中的下标, 未找到返回 -1                         */
int binary_search(int a[], int n, int v)
{
    int lo = 0, hi = n - 1, mid;
    while (lo <= hi) {
        mid = (lo + hi) / 2;
        if (a[mid] == v) return mid;
        if (a[mid] < v)  lo = mid + 1;
        else             hi = mid - 1;
    }
    return -1;
}

/* ---- 输出辅助: int -> 十进制串 (原地写, '$' 结尾供 AH=09h) ------------ */
void itoa_dollar(int v, char *buf)
{
    char tmp[8];
    int i = 0, neg = 0;
    if (v < 0) { neg = 1; v = -v; }
    if (v == 0) tmp[i++] = '0';
    while (v > 0) { tmp[i++] = (char)('0' + v % 10); v /= 10; }
    if (neg) buf[0] = '-'; else neg = 0;
    {
        int k = 0;
        for (k = 0; k < i; ++k) buf[neg + k] = tmp[i - 1 - k];
        buf[neg + i] = '$';
        buf[neg + i + 1] = 0;
    }
}

void put_str(const char *s)
{
    union REGS r;
    r.h.ah = 0x09;
    r.x.dx = (unsigned int)s;   /* 小模型: DS 隐式正确 */
    intdos(&r, &r);
}

/* 输出排序数组: "SORT:" + 各元素(空格分隔) + "$" */
void print_array(int a[], int n)
{
    char line[80];
    int p = 0, i, k;
    const char *tag = "SORT:";
    for (k = 0; tag[k]; ++k) line[p++] = tag[k];
    for (i = 0; i < n; ++i) {
        char num[10];
        if (i) line[p++] = ' ';
        itoa_dollar(a[i], num);
        for (k = 0; num[k] != '$'; ++k) line[p++] = num[k];
    }
    line[p++] = '$';
    line[p] = 0;
    put_str(line);
}

int main(void)
{
    /* CLRS INSERTION-SORT 示例数组, 打乱顺序 */
    int a[10] = {5, 2, 8, 1, 9, 3, 7, 4, 6, 0};
    int target = 7;
    int pos;
    char msg[40];
    int k;

    put_str("CLRS ALGO SUITE: INSERTION-SORT + BINARY-SEARCH$");
    insertion_sort(a, 10);
    print_array(a, 10);

    pos = binary_search(a, 10, target);
    /* "FIND 7 = <pos>$" */
    {
        const char *tag = "FIND 7 = ";
        k = 0;
        while (*tag) msg[k++] = *tag++;
        itoa_dollar(pos, msg + k);
        /* itoa_dollar 已带 '$', 覆盖末尾 0 */
        put_str(msg);
    }
    return pos;   /* 7 -> AH=4C AL=7 (可观测算法结果) */
}
