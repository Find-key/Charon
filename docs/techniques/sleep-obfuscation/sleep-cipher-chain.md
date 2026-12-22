# 睡眠混淆公共 5 阶段链、动态密钥与策略对比

**对应源码**：[SleepObf.h](../../../include/SleepObf.h)、[SleepObf.c](../../../src/evasion/SleepObf.c)

---

## 1. 为什么要做睡眠混淆

常驻进程在大部分时间里处于休眠等待状态。此时内存里的 `.text` 节保持明文可执行（`RX`），静态内存扫描很容易匹配到代码特征。

**睡眠混淆**的核心目标是在休眠期间：
1. 把主映像 `.text` 从 `PAGE_EXECUTE_READ`（`RX`）改为 `PAGE_READWRITE`（`RW`）；
2. 用 RC4（`advapi32!SystemFunction032`）原地加密 `.text`；
3. 休眠指定毫秒数；
4. 醒来后原地解密并恢复 `RX` 权限。

**核心难点**：一旦 `.text` 被加密，**当前程序自身代码一个字节都不能再执行**。因此整个 5 阶段链必须全部由 **系统 DLL 里的现成函数**（`VirtualProtect`、`SystemFunction032`、`WaitForSingleObjectEx`）通过预设 `CONTEXT` + `ntdll!NtContinue` 驱动。

---

## 2. 公共 5 阶段上下文链（`InitSleepCipherChain`）

两种策略共用同一套 `SLEEP_CIPHER_CHAIN` 构造逻辑：

| 阶段 | `Rip` | `Rcx` / `Rdx` / `R8` / `R9` | 作用 |
| :--- | :--- | :--- | :--- |
| 1. `ProtRW` | `kernel32!VirtualProtect` | `Text.addr`, `Text.size`, `PAGE_READWRITE`, `&ProtVal` | 取消执行、允许写入 |
| 2. `Encode` | `advapi32!SystemFunction032` | `&textBuf`, `&keyBuf` | RC4 原地加密 `.text` |
| 3. `ToSleep` | `kernel32!WaitForSingleObjectEx` | `-1`, `time`, `FALSE` | 停留在系统 DLL 内休眠 |
| 4. `Decode` | `advapi32!SystemFunction032` | `&textBuf`, `&keyBuf` | RC4 原地解密 `.text` |
| 5. `ProtRX` | `kernel32!VirtualProtect` | `Text.addr`, `Text.size`, `PAGE_EXECUTE_READ`, `&ProtVal` | 恢复 `.text` 可执行 |

### 动态临时密钥与擦除
- `GenerateEphemeralKey` 在每次休眠周期基于 `__rdtsc()` 与栈地址熵混合（xorshift + 乘法常量）生成新的 16 字节 RC4 密钥。
- 休眠结束且确认没有在途回调后，`WipeKeyBuffer` 通过 `volatile BYTE*` 擦除栈上密钥，防止编译器优化掉清零操作。

---

## 3. Ekko 与 Foliage 对比

| 维度 | Ekko（`SLEEP_OBF_EKKO`） | Foliage（`SLEEP_OBF_FOLIAGE`） |
| :--- | :--- | :--- |
| **调度机制** | `RtlCreateTimerQueue` + `RtlCreateTimer`（每 100 ms 触发） | `NtCreateThreadEx(CREATE_SUSPENDED)` + `NtQueueApcThread` |
| **上下文来源** | 投递 `CaptureContextCallback` 同步 `RtlCaptureContext` | `NtGetContextThread` 挂起态获取，并改写 `Rsp` 指向合成栈 |
| **执行顺序保证** | 依赖固定 `100ms` 定时器间隔依次触发 | 由内核 APC 队列顺序 + `NtTestAlert` 串行弹出执行 |
| **唤醒 / 退出** | 第 6 阶段 `Awaking` 直接调用 `ntdll!NtSetEvent` | 第 7 阶段 `CtxExit` 调用 `ntdll!RtlExitUserThread`，主线程等待线程对象 |
| **栈特征** | 依赖计时器线程池原有栈布局（`OriginCtx.Rsp -= 8`） | 独立申请 64 KB `apcStack` 铺设 `.pdata` 合成帧（位于 TEB 栈界外） |
| **资源清理** | `RtlDeleteTimerQueueEx(q, -1)` 同步排空在途回调 | 异常先 `NtTerminateThread` 并等退出，确认后才释放 `apcStack` |

---

## 4. 统一入口与边界

`SleepObf(DWORD time, SLEEP_OBF_METHOD method)` 会拒绝 `time < 100` ms 以及非法枚举值。两者都假设**休眠期间主映像 `.text` 无其他并发执行线程**，因此默认自测中将其实际 `.text` 加密周期标记为 `[SKIP]`。
