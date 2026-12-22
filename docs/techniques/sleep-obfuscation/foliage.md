# Foliage 实现详解（挂起线程 + APC 链 + 合成栈）

**对应源码**：[SleepObf.c](../../../src/evasion/SleepObf.c)（`SleepObfFoliage`、`BuildSpoofedSleepStack`）

不同于 Ekko 依赖定时器的固定时间间隔，Foliage **创建一个挂起的新线程**，把所有阶段封装成 `NtContinue` APC 排队进该线程，靠内核 APC 投递顺序串行执行。

---

## 执行流程（逐步）

```text
主线程                                       新工作线程（起始例程：ntdll!NtTestAlert）
  │
  ├─ 创建手动复位事件 EvtSync
  ├─ NtCreateThreadEx(CREATE_SUSPENDED) ────► (挂起态，尚未执行用户代码)
  ├─ MemAlloc(0x10000) 申请独立 64KB apcStack
  ├─ NtGetContextThread(&OriginCtx)
  ├─ OriginCtx.Rsp = BuildSpoofedSleepStack(apcStack, 0x10000)
  ├─ GenerateEphemeralKey + InitSleepCipherChain
  ├─ 排队 7 个 NtContinue APC：
  │     1. CtxWait  (NtWaitForSingleObject(EvtSync))
  │     2. ProtRW   (VirtualProtect -> RW)
  │     3. Encode   (SystemFunction032 加密)
  │     4. ToSleep  (WaitForSingleObjectEx 休眠 time ms)
  │     5. Decode   (SystemFunction032 解密)
  │     6. ProtRX   (VirtualProtect -> RX)
  │     7. CtxExit  (RtlExitUserThread(0))
  ├─ NtAlertResumeThread(hThread) ──────────► 进入用户态，按序执行 7 个 APC
  ├─ NtSignalAndWaitForSingleObject(EvtSync, hThread, FALSE, &timeout)
  │                                           (释放 CtxWait，等待线程正常退出)
  ├─ 若超时或失败：NtTerminateThread + 等待退出
  ├─ WipeKeyBuffer(keyBytes) & 关闭句柄
  └─ 仅在确认 threadExited == true 后 MemFree(&apcStack)
```

---

## 独立合成栈布局（`BuildSpoofedSleepStack`）

为了避免 `LdrInitializeThunk` 覆写线程栈并在休眠期间呈现合法 `.pdata` 展开链，Charon 在申请的 64 KB `apcStack` 顶部自底向上铺设以下栈帧：

```text
[高地址]
  0                                   <-- 栈底终止返回地址
  RtlUserThreadStart 帧 + RtlThreadRet
  BaseThreadInitThunk 帧 + BaseThreadRet
  Frame1 (从 Frame1Pool 随机选取)
  ntdll!NtTestAlert                   <-- 8 字节返回槽位
  SleepRetGadget (add rsp, N; ret)    <-- FrameSize >= 0x28 且 % 16 == 8
[低地址 / 初始 OriginCtx.Rsp]
```

- 起始地址先做 16 字节对齐再减 8，使整条帧链叠加完成后满足最终 `RSP % 16 == 8`。
- 若 `InitSpoofConfig()` 尚未完成，会触发初始化；若未找到合格 `SleepRetGadget`，退化为仅压入 `NtTestAlert` 返回地址。

---

## 关键安全与工程细节

1. **为什么使用 `NtSignalAndWaitForSingleObject`？**
   主线程需要同时“放行 `CtxWait`”和“开始等待 `hThread` 退出”。用该原语在内核里原子完成，避免中间状态竞态。
2. **为什么严格要求 `threadExited == true` 才 `MemFree(&apcStack)`？**
   工作线程的 `RSP` 就指着 `apcStack`；如果超时后线程仍在运行却强行释放 `apcStack`，会直接造成 Use-After-Free 崩溃。

---

## 局限与检测信号

- **TEB 栈界异常（原型固有特征）**：`apcStack` 是 `NtAllocateVirtualMemory` 申请的私有内存，不在工作线程 `TEB.StackBase` / `TEB.StackLimit` 范围内——任何校对 `RSP` 与 TEB 栈界关系的检测器都能直接发现。
- **典型检测信号**：`CREATE_SUSPENDED` 新建线程紧接多次 `NtQueueApcThread(NtContinue)` + `NtAlertResumeThread`、线程栈指针越出 TEB 范围、`.text` 节被改为 `RW` 并做 RC4 改写。
