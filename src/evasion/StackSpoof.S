.intel_syntax noprefix

.extern gad
.extern InitSpoofGadget

.text
.globl ShadowCall
/* ULONG_PTR ShadowCall(PVOID func [rcx], Parameter* para [rdx]) */
ShadowCall:
    mov rax, qword ptr [rip + gad]
    test rax, rax
    jnz .Lready

    /* 首次调用时惰性搜索 ntdll 中的 jmp qword ptr [rbx] gadget */
    push rcx
    push rdx
    sub rsp, 40                 /* 32 字节 Shadow Space + 8 字节栈对齐 */
    call InitSpoofGadget
    add rsp, 40
    pop rdx
    pop rcx

    test rax, rax
    jz .Lfail

.Lready:
    /* 将目标函数指针写入 [rsp] 并由 rbx 指向该槽位，供 jmp qword ptr [rbx] 跳转 */
    push rcx
    lea rbx, [rsp]
    pop rcx

    /* 按 Win64 ABI 从 Parameter->Par[0..3]（偏移 +8..+32）加载前 4 个寄存器参数 */
    mov rcx, qword ptr [rdx + 8]
    mov r8,  qword ptr [rdx + 24]
    mov r9,  qword ptr [rdx + 32]
    mov rdx, qword ptr [rdx + 16]

    jmp rax

.Lfail:
    xor eax, eax
    ret
