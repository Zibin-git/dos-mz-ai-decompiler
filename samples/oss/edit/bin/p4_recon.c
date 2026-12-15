/* 推测_规则骨架: 仅按静态 INT21 证据生成, 未经 LLM 推理 */
#include <dos.h>

static void print_msg(char *s) {
    union REGS r;
    r.h.ah = 0x09; r.x.dx = (unsigned int)s;
    intdos(&r, &r);
}
int main(void) {
    return 0;  /* AH=4Ch */
}
