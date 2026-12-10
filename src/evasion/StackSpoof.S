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

    /* Frame 1: 系统模块干净中间帧 */
    mov eax, dword ptr [r10 + 0x18]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x10]
    mov qword ptr [rsp], rax

    /* Frame 0: ntdll jmp qword ptr [rbx] 所在帧（容纳 Shadow Space + 第 5/6 参数） */
    mov eax, dword ptr [r10 + 0x08]
    sub rsp, rax
    sub rsp, 8
    mov rax, qword ptr [r10 + 0x00]
    mov qword ptr [rsp], rax                    /* 栈顶返回地址指向 jmp qword ptr [rbx] */

    test r12, r12
    jz .Lcall

    /* 映射第 5/6 个栈参数（Parameter->Par[4..5]，偏移 +40/+48） */
    mov rax, qword ptr [r12 + 40]
    mov qword ptr [rsp + 40], rax
    mov rax, qword ptr [r12 + 48]
    mov qword ptr [rsp + 48], rax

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
