# Moonwalk 调用栈伪造

**对应源码**：[StackSpoof.h](../../../include/StackSpoof.h)、[StackSpoof.c](../../../src/evasion/StackSpoof.c)、[StackSpoof.S](../../../src/evasion/StackSpoof.S)

---

## 1. x64 为什么能通过表驱动“合成”调用栈

在 Windows x86_64 上，系统不再用 `RBP` 链表回溯栈帧，而是依据 PE 的 **`.pdata`（异常目录 `IMAGE_DIRECTORY_ENTRY_EXCEPTION`）**：
- `.pdata` 中存放按 `BeginAddress` 升序排列的 `RUNTIME_FUNCTION { BeginAddress, EndAddress, UnwindData }`。
- `UnwindData` 指向 `UNWIND_INFO`，其中的 `UNWIND_CODE` 精确记录该函数序言分配的栈大小 `FrameSize`。
- `RtlCaptureStackBackTrace` 等展开器只看：
  1. 当前 `RIP` 落在哪个 `RUNTIME_FUNCTION` 内；
  2. 根据其 `UNWIND_INFO` 计算 `FrameSize`，直接令 `RSP += FrameSize`；
  3. 取出栈上 `[RSP]` 作为上一层的返回地址，重复以上步骤直到遇到 `0`。

**Moonwalk 核心思路**：只要我们按系统 DLL 中真实函数的 `FrameSize` 精确布置栈帧，填入对应函数内部的合法 `call` 后返回地址，并借助 `ntdll` 里真实的 `jmp qword ptr [rbx]`（`FF 23`）作为返程跳板，展开器就能一路回溯出 `GadJmpRbx -> Frame1 -> BaseThreadInitThunk -> RtlUserThreadStart -> 0`。

---

## 2. 配置结构 `SPOOF_CONFIG`（与汇编硬编码偏移严格对齐）

| 偏移 | 字段 | 作用 |
| :--- | :--- | :--- |
| `+0x00` | `GadJmpRbx` | `ntdll` `.text` 中 `jmp qword ptr [rbx]`（`FF 23`） |
| `+0x08` | `GadFrameSize` | Frame 0 大小（优先 `>= 0x68` 支持 12 参，回退 `>= 0x38`） |
| `+0x10` / `+0x18` | `Frame1RetAddr` / `Frame1Size` | 默认中间合法帧 |
| `+0x20` / `+0x28` | `BaseThreadRet` / `BaseThreadSize` | `kernel32!BaseThreadInitThunk` 内 `call` 后返回地址与帧大小 |
| `+0x30` / `+0x38` | `RtlThreadRet` / `RtlThreadSize` | `ntdll!RtlUserThreadStart` 内 `call` 后返回地址与帧大小 |
| `+0x40` | `Frame1PoolCount` | 候选中间帧数量（`1..8`） |
| `+0x48` | `Frame1Pool[8]` | 跨 `kernel32`/`ntdll` 收集的 8 个干净帧（每项 16B） |
| `+0xC8` / `+0xD0` | `SleepRetGadget` / `SleepFrameSize` | `add rsp, imm8; ret` 尾声帧（供 Foliage 合成栈使用） |

`InitSpoofConfig()` 通过 `g_SpoofInitState`（`0/1/2`）和 `__atomic_compare_exchange_n` + release/acquire 屏障实现多线程并发安全初始化，全部字段就绪后才发布 `GadJmpRbx`。

---

## 3. `.pdata` / `UNWIND_INFO` 静态解析（`CalcUnwindFrameSizeBounded`）

- 支持 **`UnwindData & 1`** 间接 `RUNTIME_FUNCTION` 跳转与 **`UNW_FLAG_CHAININFO`** 链式展开累加，均限制 `CHARON_MAX_UNWIND_CHAIN` 防死循环。
- 处理 `UWOP_PUSH_NONVOL`（+8）、`UWOP_ALLOC_SMALL`（`OpInfo*8+8`）、`UWOP_ALLOC_LARGE`（`OpInfo=0` / `1`），跳过寄存器保存码。
- 保守拒绝 `FrameRegister != 0`、`UWOP_SET_FPREG`、`UWOP_EPILOG`、`UWOP_SPARE_CODE`、`UWOP_PUSH_MACHFRAME`、错误版本及非 `16k+8` 对齐帧。
- **帧池检索**：
  - `FindJmpRbxFrame` 扫描 `FF 23`；
  - `FindSleepRetFrame` 扫描 `48 83 C4 <frameSize> C3`（`0x28..0x78`）；
  - `ResolveAnchorFrame` / `CollectExportedCallFrames` / `CollectCleanCallFrames` 扫描 `FF 15`（间接 `call`）与 `E8`（相对 `call`）并校验目标/槽位在映像合法范围内。

---

## 4. `ShadowCall` 汇编跳板与 4 层合成栈（`StackSpoof.S`）

```text
[高地址]
  SPOOF_CALL_CTX { .Lcleanup, saved_rsp }    <-- rbx 指向这里（非易失寄存器）
  0                                          <-- 栈底 0 终止帧
  RtlUserThreadStart 帧 + RtlThreadRet       (Frame 3)
  BaseThreadInitThunk 帧 + BaseThreadRet     (Frame 2)
  Frame1Pool[rdtsc % count] 帧 + RetAddr     (Frame 1，随机选取)
  GadFrame 帧 + GadJmpRbx (jmp [rbx])        (Frame 0，栈顶返回地址)
[低地址 / 目标函数看到的 rsp]
```

1. **序言（带完整 `.seh_proc`/`.seh_endproc`）**：保存 `rbx`/`rbp`/`r12`，分配 16 字节 `SPOOF_CALL_CTX`。
2. **前置容量校验**：校验 `func != NULL`、`GadFrameSize >= 0x28`、`NumberOfParameter <= 12`，并在参数 `> 4` 时校验 `<= (GadFrameSize - 8) / 8`，禁止静默截断栈参数。
3. **参数转发**：拷贝第 5~12 栈参数至 `[rsp + 0x28 .. +0x60]`，再将 `Parameter->Par[0..3]`（`+0x08..+0x20`）载入 `rcx`/`rdx`/`r8`/`r9`。
4. **切入与无损返回**：`jmp r11`（不压真实返回地址）；目标函数 `ret` 时弹到 `GadJmpRbx`，经 `jmp qword ptr [rbx]` 跳回 `.Lcleanup`，恢复 `saved_rsp`、`r12`/`rbp`/`rbx` 后返回调用方。

---

## 5. 局限与检测视角

- **启发式字节扫描**：未内置完整 x64 反汇编解码器，扫描 `FF 23` / `FF 15` / `E8` / `add rsp; ret` 理论上有命中立即数巧合字节的可能。
- **异常展开待验证**：常规返回路径已通过 `RtlCaptureStackBackTrace` 验证 4 帧干净回溯，但目标函数内部主动抛 SEH 异常时的展开路径及更多 Windows 版本兼容性仍待实测。
- **检测信号**：校验栈上返回地址前是否真为 `call` 指令（`jmp [rbx]` 前并不是 `call`）、比对内核栈与用户栈一致性、以及硬件控制流跟踪（LBR/IPT）。
