extern gad : QWORD

.code
PUBLIC Spoof

Spoof:
	lea rsp, [rbp+148h]
	pop rdi
	pop rbp

	push rcx
	lea rbx, [rsp]
	pop rcx
	mov rcx, [rdx+8h]
	mov r8, [rdx+18h]
	mov r9, [rdx+20h]
	mov rdx, [rdx+10h]

	mov rax, gad
	jmp rax
end