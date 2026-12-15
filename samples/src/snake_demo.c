/* 贪吃蛇自动演示版 (16-bit DOS / OpenWatcom small model).
 *
 * 设计目的: 作为「原程序 vs 逆向还原程序」对比 matrix 的被测样例.
 * - 不用键盘输入 (DOSBox-X 无头环境读键会阻塞) -> 固定移动路径 + 固定食物,
 *   trace 可完全重复;
 * - 输出统一走 INT 21h AH=09h (DS:DX -> '$' 结尾串), 退出 AH=4Ch 返回得分,
 *   与差分回路的抽象事件字母表对齐;
 * - 多函数 + 二维状态 + 字符串常量 -> 给 Ghidra 静态导出和 LLM 逆向提供
 *   足够证据 (伪代码 / int21 回溯 / 字符串 / 动态 trace).
 *
 * 编译: wcc -0 -ms -wx snake_demo.c && wlink system dos file snake_demo name snake.exe
 */
#include <dos.h>
#include <string.h>

#define W 10
#define H 5
#define MAXLEN 12

/* 8 方向: 0=右 1=下 2=左 3=上 */
static const int DX[4] = { 1, 0, -1, 0 };
static const int DY[4] = { 0, 1, 0, -1 };

/* 固定演示路径: 右右右下下左左左上右右上... (走到食物即吃, 撞墙即停) */
static const int PATH[] = {
    0, 0, 0, 1, 1, 2, 2, 2, 3, 3, 0, 0, 1, 2, 3, 0, 1, 1, 2, 2
};
#define PATHLEN (sizeof(PATH) / sizeof(PATH[0]))

static int sx[MAXLEN], sy[MAXLEN];
static int head, len;
static int foodx, foody;
static int score;

static char frame[W * H + W + 64];

/* INT 21h AH=09h: 显示 '$' 结尾字符串 */
static void put_string(const char *s)
{
    union REGS r;
    r.h.ah = 0x09;
    r.x.dx = (unsigned int)s;
    intdos(&r, &r);
}

/* 清屏锚点: 输出空行 + 标题 (AH=09h) */
static void show_title(void)
{
    put_string("=== SNAKE DEMO (auto) ===\r\n$");
}

/* 把二维棋盘渲染成 '$' 结尾帧并输出 */
static void draw_board(void)
{
    char cell;
    int x, y, p, i, on_snake;
    p = 0;
    for (y = 0; y < H; y++) {
        for (x = 0; x < W; x++) {
            on_snake = 0;
            for (i = 0; i < len; i++) {
                if (sx[i] == x && sy[i] == y) { on_snake = 1; break; }
            }
            if (x == foodx && y == foody) cell = '*';
            else if (i == 0 && on_snake) cell = '@';
            else if (on_snake) cell = 'o';
            else cell = '.';
            frame[p++] = cell;
        }
        frame[p++] = '\r';
        frame[p++] = '\n';
    }
    frame[p++] = '$';
    put_string(frame);
}

static void init_game(void)
{
    head = 0;
    len = 3;
    sx[0] = 4; sy[0] = 2;
    sx[1] = 3; sy[1] = 2;
    sx[2] = 2; sy[2] = 2;
    foodx = 7; foody = 2;   /* 第 3 步右移到 (7,2) 吃到 */
    score = 0;
}

/* 返回 1=吃到食物, 0=普通移动, -1=撞墙 */
static int step(int dir)
{
    int nx = sx[head] + DX[dir];
    int ny = sy[head] + DY[dir];
    int i;
    if (nx < 0 || nx >= W || ny < 0 || ny >= H) return -1;
    if (len < MAXLEN) len++;
    head = (head + 1) % MAXLEN;
    sx[head] = nx; sy[head] = ny;
    if (nx == foodx && ny == foody) {
        score++;
        /* 食物换到固定第二位置 (可预测, 便于 trace 重复) */
        foodx = (score == 1) ? 7 : 1;
        foody = (score == 1) ? 4 : 4;
        return 1;
    }
    i = 1;
    while (i < len) {
        int k = (head - i + MAXLEN) % MAXLEN;
        if (sx[k] == nx && sy[k] == ny) { len--; return 0; }
        i++;
    }
    return 0;
}

int main(void)
{
    unsigned int i;
    int r;
    init_game();
    show_title();
    draw_board();
    for (i = 0; i < PATHLEN; i++) {
        r = step(PATH[i]);
        if (r < 0) break;
        draw_board();
        if (score >= 2) break;
    }
    if (score >= 2) put_string("YOU WIN! score=2\r\n$");
    else put_string("GAME OVER\r\n$");
    /* AH=4Ch: 退出码 = 得分 (0..2) */
    {
        union REGS rr;
        rr.h.ah = 0x4C;
        rr.h.al = (unsigned char)score;
        intdos(&rr, &rr);
    }
    return score;
}
