/* Linux process entry point and six-argument syscall ABI for the EC2 demo guest. */
.text
.globl _start
.globl guest_syscall
#if defined(__x86_64__)
_start:
    mov (%rsp), %rdi
    lea 8(%rsp), %rsi
    call guest_main

guest_syscall:
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov %r9, %r8
    mov 8(%rsp), %r9
    syscall
    ret
#elif defined(__aarch64__)
_start:
    ldr x0, [sp]
    add x1, sp, #8
    bl guest_main

guest_syscall:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
    ret
#else
#error "The EC2 guest requires a supported Linux architecture"
#endif
.section .note.GNU-stack,"",%progbits
