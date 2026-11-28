.intel_syntax noprefix

.extern gad
.extern InitSpoofGadget

.text
.globl ShadowCall
ShadowCall:
    mov rax, qword ptr [rip + gad]
    test rax, rax
    jnz .Lready

    push rcx
    push rdx
    sub rsp, 40
    call InitSpoofGadget
    add rsp, 40
    pop rdx
    pop rcx

    test rax, rax
    jz .Lfail

.Lready:
    push rcx
    lea rbx, [rsp]
    pop rcx

    mov rcx, qword ptr [rdx + 8]
    mov r8,  qword ptr [rdx + 24]
    mov r9,  qword ptr [rdx + 32]
    mov rdx, qword ptr [rdx + 16]

    jmp rax

.Lfail:
    xor eax, eax
    ret
