#include <generated/BuildConfig.h>

.intel_syntax noprefix

#if CHARON_USE_INDIRECT_SYSCALL

.extern SyscallAddress
.extern g_SyscallSSNs

.text

/* 共享间接系统调用跳板：eax 已载入 SSN，保持 Win64 ABI 参数寄存器与栈帧不变 */
.Lsyscall_exec:
    cmp eax, 0xFFFF
    je .Lsyscall_fail
    mov r11, qword ptr [rip + SyscallAddress]
    test r11, r11
    jz .Lsyscall_fail
    mov r10, rcx
    jmp r11

.Lsyscall_fail:
    mov eax, 0xC0000001         /* STATUS_UNSUCCESSFUL */
    ret

/* 按 SyscallTable.def 顺序生成间接系统调用存根，与 g_SyscallSSNs 索引严格对齐 */
.set _sys_idx, 0
.macro DEFINE_SYSCALL sym
.globl \sym
\sym:
    movzx eax, word ptr [rip + g_SyscallSSNs + (_sys_idx * 2)]
    jmp .Lsyscall_exec
.set _sys_idx, _sys_idx + 1
.endm

#define SYSCALL_ENTRY(ret, cc, name, args) DEFINE_SYSCALL Sys##name
#include "SyscallTable.def"
#undef SYSCALL_ENTRY

#endif
