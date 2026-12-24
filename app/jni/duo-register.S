// SPDX-License-Identifier: GPL-3.0-or-later
// Return the register in hexadecimal on stdout. A restricted MRS may end
// this individual reader with SIGILL; its Android parent remains alive.
.text
.globl _start
_start:
#ifdef ISAR1
    mrs x3, S3_0_C0_C6_1
#else
    mrs x3, S3_0_C0_C6_2
#endif
    sub sp, sp, #16
    mov x2, #16
1:  sub x2, x2, #1
    and w4, w3, #15
    add w5, w4, #48
    add w6, w4, #87
    cmp w4, #10
    csel w5, w5, w6, lo
    strb w5, [sp, x2]
    lsr x3, x3, #4
    cbnz x2, 1b
    mov x0, #1
    mov x1, sp
    mov x2, #16
    mov x8, #64
    svc #0
    mov x0, #0
    mov x8, #93
    svc #0
