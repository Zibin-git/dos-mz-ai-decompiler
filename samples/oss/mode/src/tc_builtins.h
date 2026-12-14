/* Turbo C -> OpenWatcom builtin compat, for P8 static-structure eval only.
 * Maps Turbo C dos.h intrinsics to OpenWatcom equivalents. Does NOT alter program logic. */
#ifndef TC_BUILTINS_H
#define TC_BUILTINS_H
#include <dos.h>
#define peekb(seg,off)    (*(unsigned char far *)MK_FP((seg),(off)))
#define pokeb(seg,off,v)  (*(unsigned char far *)MK_FP((seg),(off)) = (unsigned char)(v))
#define peek(seg,off)     (*(unsigned int far *)MK_FP((seg),(off)))
#define poke(seg,off,v)   (*(unsigned int far *)MK_FP((seg),(off)) = (unsigned int)(v))
#define inportb(port)     inp((unsigned)(port))
#define outportb(port,v)  outp((unsigned)(port),(unsigned char)(v))
#define inport(port)      inpw((unsigned)(port))
#define outport(port,v)   outpw((unsigned)(port),(unsigned)(v))
#define disable()         _disable()
#define enable()          _enable()
#endif
