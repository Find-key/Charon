# 间接系统调用（Indirect Syscalls）与双模式路由

**对应源码**：[SyscallTable.def](../../../include/SyscallTable.def)、[Syscalls.h](../../../include/Syscalls.h)、[Syscalls.c](../../../src/syscalls/Syscalls.c)、[SyscallsAsm.S](../../../src/syscalls/SyscallsAsm.S)

---

## 1. 为什么要研究间接系统调用

Windows 用户态进入内核的标准路径是：

```text
应用代码 -> kernel32/kernelbase -> ntdll!NtXxx -> syscall; ret -> 内核 SSDT
```

许多用户态监控组件会在 `ntdll!Nt*` 入口放置内联跳转（Inline Hook）来拦截或检查参数。对比两种绕开用户态入口的做法：

| 对比项 | 直接系统调用（Direct） | 间接系统调用（Indirect） |
| :--- | :--- | :--- |
| `syscall` 指令位置 | 位于主映像或私有可执行内存 | 借用 `ntdll.dll` `.text` 节内现有的 `syscall; ret` |
| 内核看到的 `RIP` | 不在 `ntdll.dll`（强异常特征） | 落在合法 `ntdll.dll` `.text` 范围内 |
| 返回地址（栈顶） | 主映像 / 私有内存 | 同样指向调用方（`SysNt*` 不压栈，上层栈帧仍需另行关注） |
| 所需前置数据 | 目标 SSN | 目标 SSN + 干净 `syscall; ret` 地址 |

---

## 2. X-Macro 与编译期 `syscall` / `api` 双模式

受管 NT 原语统一登记在 `include/SyscallTable.def`：

```c
SYSCALL_ENTRY(NTSTATUS, NTAPI, NtClose, (
    HANDLE Handle
))
```

业务代码统一通过 `CHARON_NT(Name)(...)` 调用，由 `-Dinvoke=syscall|api` 在编译期选择路由：
- **`invoke=syscall`（`CHARON_USE_INDIRECT_SYSCALL == 1`）**：`CHARON_NT(NtClose)` 展开为 `SysNtClose`，链接汇编存根与 `SysInit()`。
- **`invoke=api`（`CHARON_USE_INDIRECT_SYSCALL == 0`）**：`CHARON_NT(NtClose)` 展开为 `(API.NtClose)`，完全裁剪汇编存根、SSN 表和 `SysInit()`（便于做对照组实验或排查问题）。

---

## 3. 共享跳板与 Win64 ABI（`SyscallsAsm.S`）

```asm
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
```

每条 `SYSCALL_ENTRY` 按顺序生成存根，与 `g_SyscallSSNs[]` 索引严格对齐：

```asm
SysNtXxx:
    movzx eax, word ptr [rip + g_SyscallSSNs + (_sys_idx * 2)]
    jmp .Lsyscall_exec
```

三个核心细节：
1. **尾调用 `jmp` 保持栈帧不变**：存根不压栈、不分配栈空间，所以返回地址以及第 5~11 个栈参数（例如 11 参 `NtCreateThreadEx`）偏移完全与普通函数调用一致，也无需 `.seh_proc`。
2. **`mov r10, rcx`**：x64 `syscall` 指令会把用户态返回地址写入 `rcx`，Windows 内核约定第 1 个参数改从 `r10` 读取。
3. **未初始化保护**：`g_SyscallSSNs` 初始填满哨兵值 `CHARON_INVALID_SSN`（`0xFFFF`）；跳板遇 `0xFFFF` 或 `SyscallAddress == NULL` 直接返回 `STATUS_UNSUCCESSFUL`。

---

## 4. `SysInit()` 初始化与回退

1. 定位 `ntdll.dll` 的 `.text` 节区范围。
2. 优先查找 `ntdll!ZwCompactKeys`，在其往后最多 `10 * 0x20` 字节内（不越过 `.text` 末尾）查找 `0F 05 C3`（`syscall; ret`）。
3. 未命中则调用 `FindGadget(&ntdllText, &(GadgetInfo){ 3, 0xC3050F })` 回退扫描整个 `ntdll` `.text`。
4. 为 `SyscallTable.def` 全表解析 SSN 并写入 `g_SyscallSSNs`；**任一失败即重置全表**并返回 `false`，全部成功后才最后发布 `SyscallAddress`。

---

## 5. 局限与检测视角

- **不覆盖内核遥测**：内核态 ETW（如 `Threat-Intelligence`）与对象/进程回调不依赖用户态 Hook，间接系统调用依然完全可见。
- **不隐藏上层调用栈**：虽然 `RIP` 落在 `ntdll`，但完整回溯仍会看到调用方帧（需要配合栈检查/栈伪造机制研究对比）。
