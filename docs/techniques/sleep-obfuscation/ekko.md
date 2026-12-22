# Ekko 实现详解（TimerQueue + 同步捕获 + NtContinue）

**对应源码**：[SleepObf.c](../../../src/evasion/SleepObf.c)（`SleepObfEkko`）

Ekko 的思路是借用 Windows **NT 计时器队列线程池**，在不同时间点依次唤醒计时器线程执行 `NtContinue(ctx, FALSE)`，把自身 `.text` 的保护属性切换、加解密和休眠全部放到系统 DLL 线程上下文中完成。

---

## 执行流程（逐步）

```text
主线程                                   计时器队列 Worker 线程
  │
  ├─ RtlCreateTimerQueue()
  ├─ 创建手动复位事件 EvtCtxReady / EvtAwake
  ├─ 投递 t=0ms CaptureContextCallback ────► RtlCaptureContext(&OriginCtx)
  ├─ 等待 EvtCtxReady (超时 5000ms)    ◄──── NtSetEvent(EvtCtxReady)
  │
  ├─ OriginCtx.Rsp -= 8 (对齐 ABI 返回槽位)
  ├─ GenerateEphemeralKey(keyBytes)
  ├─ InitSleepCipherChain(&chain, ...)
  ├─ 构造 Awaking (Rip = ntdll!NtSetEvent)
  │
  ├─ 按 (i+1)*100ms 注册 6 个 NtContinue 计时器：
  │     t=100ms: ProtRW   (VirtualProtect -> RW)
  │     t=200ms: Encode   (SystemFunction032 加密)
  │     t=300ms: ToSleep  (WaitForSingleObjectEx 休眠 time ms)
  │     t=400ms: Decode   (SystemFunction032 解密)
  │     t=500ms: ProtRX   (VirtualProtect -> RX)
  │     t=600ms: Awaking  (NtSetEvent(EvtAwake))
  │
  ├─ 阻塞等待 EvtAwake (超时 time + 5000ms)
  ├─ RtlDeleteTimerQueueEx(q, -1) (等待所有在途回调退出)
  ├─ WipeKeyBuffer(keyBytes)
  └─ 关闭事件句柄
```

---

## 关键实现细节

1. **为什么不用固定 `Sleep` 等待 `CaptureContextCallback`？**
   早期原型常见 `RtlCreateTimer(..., 0)` 后固定睡 `100ms`，系统高负载下可能出现上下文未捕获完就开始读 `OriginCtx` 的竞态。Charon 改用 `EKKO_CAPTURE_CTX { OutCtx, EvtReady }` 做事件同步，确定捕获完成后再往下走。
2. **为什么要执行 `OriginCtx.Rsp -= 8`？**
   `RtlCaptureContext` 捕获的是正常函数内（`RSP % 16 == 0` 或按回调栈偏移）的寄存器状态；当 `NtContinue` 直接把 `RIP` 设为目标函数入口时，没有经历 `call` 压入 8 字节返回地址，因此减 8 预留返回槽位以满足 x64 Win64 ABI 的栈对齐约定。
3. **为什么 `Awaking` 直接指向 `ntdll!NtSetEvent`？**
   如果唤醒逻辑写在主映像 `.text` 里，在 `ProtRX` 失败或时序偏差时会直接执行密文崩溃；直接指向 `ntdll` 导出的 `NtSetEvent` 可以保证最后一步不依赖自身代码节。
4. **安全清理顺序**
   `RtlDeleteTimerQueueEx(hTimerQueue, (HANDLE)(LONG_PTR)-1)` 会阻塞到队列中全部在途回调返回。只有确认回调都退出后，才调用 `WipeKeyBuffer` 擦除栈上的 `keyBytes` 并离开函数作用域。

---

## 局限与检测信号

- **时序敏感**：依赖前序回调在 `100ms` 间隔内完成（如大映像 `.text` 加密耗时过长，可能出现阶段重叠风险）。
- **并发约束**：整个休眠期内不能有其他线程正在执行主映像 `.text`。
- **典型检测信号**：计时器回调直接指向 `NtContinue`、`VirtualProtect(RW)` 与 `SystemFunction032` 的周期性组合、`.text` 节出现写时复制（CoW）脏页。
