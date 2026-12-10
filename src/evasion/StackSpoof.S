.intel_syntax noprefix

.extern g_SpoofConfig
.extern InitSpoofConfig

.text
.globl ShadowCall
/* ULONG_PTR ShadowCall(PVOID func [rcx], Parameter* para [rdx]) */
ShadowCall:
    push rbx                    /* 保存非易失寄存器 rbx, rbp, r12 */
    push rbp
    push r12
    sub rsp, 16                 /* 分配 SPOOF_CALL_CTX (16B) 并保持 rsp 16 字节对齐 */

    test rcx, rcx
    jz .Lfail

    mov rax, qword ptr [rip + g_SpoofConfig]
    test rax, rax
    jnz .Lready

    /* 首次调用时惰性解析系统模块 .pdata / UNWIND_INFO 构造 Moonwalk 配置 */
    push rcx
    push rdx
    sub rsp, 32
    call InitSpoofConfig
    add rsp, 32
    pop rdx
    pop rcx

    test eax, eax
    jz .Lfail

.Lready:
    /* 填写恢复上下文：rbx 指向 SPOOF_CALL_CTX（[rbx+0]=.Lcleanup, [rbx+8]=原 rsp_ctx） */
    lea rax, [rip + .Lcleanup]
    mov qword ptr [rsp], rax
    mov qword ptr [rsp + 8], rsp
    mov rbx, rsp

    mov r11, rcx                /* r11 = 目标函数指针 */
    mov r12, rdx                /* r12 = Parameter* para */
    lea r10, [rip + g_SpoofConfig]

    /* 自底向上构造与 .pdata / UNWIND_INFO 严格对齐的合成栈帧链 */
    sub rsp, 8
    mov qword ptr [rsp], 0                      /* 线程栈底 0 终止返回地址 */

    /* Frame 3: ntdll!RtlUserThreadStart */
    mov eax, dword ptr [r10 + 0x38]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x30]
    mov qword ptr [rsp], rax

    /* Frame 2: kernel32!BaseThreadInitThunk */
    mov eax, dword ptr [r10 + 0x28]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x20]
    mov qword ptr [rsp], rax

    /* Frame 1: 从 Frame1Pool 随机选取系统模块干净中间帧（rdtsc % Frame1PoolCount） */
    mov ecx, dword ptr [r10 + 0x40]
    test ecx, ecx
    jz .Luse_default_f1
    rdtsc
    xor eax, edx
    xor edx, edx
    div ecx
    shl edx, 4
    lea r8, [r10 + 0x48]
    mov eax, dword ptr [r8 + rdx + 8]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r8 + rdx]
    mov qword ptr [rsp], rax
    jmp .Lf1_done

.Luse_default_f1:
    mov eax, dword ptr [r10 + 0x18]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x10]
    mov qword ptr [rsp], rax

.Lf1_done:
    /* Frame 0: ntdll jmp qword ptr [rbx] 所在帧（容纳 Shadow Space + 第 5~12 栈参数） */
    mov eax, dword ptr [r10 + 0x08]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x00]
    mov qword ptr [rsp], rax                    /* 栈顶返回地址指向 jmp qword ptr [rbx] */

    test r12, r12
    jz .Lcall

    /* 若存在 5+ 参数，按 Frame 0 可用槽位上限拷贝第 5~12 个栈参数 */
    movzx eax, byte ptr [r12]
    cmp eax, 4
    jle .Lreg_args

    cmp eax, 12
    jle .Largs_max_ok
    mov eax, 12
.Largs_max_ok:
    mov edx, dword ptr [r10 + 0x08]
    sub edx, 8
    shr edx, 3
    cmp eax, edx
    jle .Lstack_arg_init
    mov eax, edx
.Lstack_arg_init:
    mov rcx, 4
.Lstack_arg_loop:
    cmp rcx, rax
    jge .Lreg_args
    mov rdx, qword ptr [r12 + rcx * 8 + 8]
    mov qword ptr [rsp + rcx * 8 + 8], rdx
    inc rcx
    jmp .Lstack_arg_loop

.Lreg_args:
    /* 按 Win64 ABI 从 Parameter->Par[0..3]（偏移 +8..+32）加载前 4 个寄存器参数 */
    mov rcx, qword ptr [r12 + 8]
    mov rdx, qword ptr [r12 + 16]
    mov r8,  qword ptr [r12 + 24]
    mov r9,  qword ptr [r12 + 32]

.Lcall:
    jmp r11                     /* 切入目标函数；目标函数 ret 时经 jmp [rbx] 回到 .Lcleanup */

.Lcleanup:
    mov rsp, qword ptr [rbx + 8]
    add rsp, 16
    pop r12
    pop rbp
    pop rbx
    ret

.Lfail:
    xor eax, eax
    add rsp, 16
    pop r12
    pop rbp
    pop rbx
    ret
