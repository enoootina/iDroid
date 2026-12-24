// SPDX-License-Identifier: GPL-3.0-or-later
// QARMA two-modifier computation on a CPU with architected pointer authentication.
// This standalone conformance probe never installs an exception handler or edits guest code.
// x0: unsigned/signed test pointer, x1 and x2: the two architectural modifiers.
// Returns the native sign/authenticate result in x0. This is not a guest return instruction.
.arch armv8.3-a
.text
.macro operation name, op
.global \name
.type \name, %function
\name:
    ubfx x1, x1, #4, #32
    ubfx x2, x2, #5, #32
    orr x1, x1, x2, lsl #32
    \op x0, x1
    ret
.size \name, .-\name
.endm
operation duo_sign_a, pacia
operation duo_verify_a, autia
operation duo_sign_b, pacib
operation duo_verify_b, autib
.section .note.GNU-stack,"",%progbits
