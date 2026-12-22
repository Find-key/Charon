# ApcInject 与 EarlyBirdApcInject 实现详解

**对应源码**：[Inject.h](../../../include/Inject.h)、[Inject.c](../../../src/inject/Inject.c)

两者都使用 **用户态 APC（Asynchronous Procedure Call，`NtQueueApcThread`）** 触发负载执行，而不是创建新线程。核心差异在于：**向已有运行中进程的线程排队，还是向新建挂起进程的主线程排队**。

---

## 1. `ApcInject(HANDLE hProcess, ShellCode* sc)`

### 核心机制与执行条件
用户态 APC 只有在目标线程进入 **alertable（可警报）等待状态**（例如调用 `SleepEx(..., TRUE)`、`WaitForSingleObjectEx(..., TRUE)` 或 `NtTestAlert`）时才会被内核分发执行。

### 为什么用 `NtGetNextThread` 而不是 `NtQuerySystemInformation(5)`
早期实现通常拉取全局进程/线程快照再按 PID 过滤，存在两个问题：
1. 缓冲区大且需循环扩容；
2. 快照后按 PID/TID 重新 `NtOpenThread` 存在 **PID/TID 复用竞态**。

Charon 当前改用 `CHARON_NT(NtGetNextThread)(hProcess, hThread, THREAD_SET_CONTEXT, 0, 0, &nextThread)` 直接以已打开的 `hProcess` 句柄为起点逐个枚举线程，并只申请 `THREAD_SET_CONTEXT` 最小线程权限。

### 执行流程与注意点
1. 调用 `InjectStageRemotePayload` 在目标中布置 `RX` 负载。
2. 循环 `NtGetNextThread` 获取线程句柄 → 调用 `NtQueueApcThread(hThread, remoteAddr, NULL, NULL, NULL)` → 及时关闭上一个线程句柄。
3. 若 `queuedCount == 0`，释放远程内存并返回 `false`。
- **副作用提醒**：函数会向**所有枚举到的线程**排队 APC。如果目标有多个线程同时进入 alertable 等待，**同一份负载可能会被执行多次**。
- **最小权限**：`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION`。

---

## 2. `EarlyBirdApcInject(targetPath, commandLine, sc, piOut)`

### 为什么“EarlyBird”比普通 APC 更确定
普通 `ApcInject` 依赖目标自己刚好进入 alertable 等待；而 **EarlyBird** 在新进程刚被创建、**挂起且尚未执行任何用户态代码**时就向主线程排队 APC：
- 进程恢复后，系统在 `LdrInitializeThunk` 末尾会调用 `NtTestAlert` 清空初始 APC 队列；
- 因此主线程**无需自己写 alertable 等待**，也会确定性地在主入口之前触发 APC。

### 执行流程
1. 将只读 `commandLine` 复制到栈上可变缓冲 `cmdBuffer[CHARON_INJECT_CMDLINE_CHARS]`（因为 `CreateProcessW` 可能会原地修改命令行字符串）。
2. 调用 `API.CreateProcessW(..., CREATE_SUSPENDED, ...)` 创建挂起子进程。
3. `InjectStageRemotePayload(pi.hProcess, sc)` 布置 `RX` 负载。
4. `CHARON_NT(NtQueueApcThread)(pi.hThread, remoteAddr, NULL, NULL, NULL)`。
5. `CHARON_NT(NtResumeThread)(pi.hThread, NULL)`。
6. 成功时将 `pi` 写入 `*piOut`（句柄交由调用方负责等待与 `NtClose`）；任一步失败则释放远程内存、`NtTerminateProcess(pi.hProcess, 1)` 并关闭句柄。

---

## 3. 检测信号

- **`ApcInject`**：非预期进程对目标大量线程申请 `THREAD_SET_CONTEXT` 并批量调用 `NtQueueApcThread`，且 APC 例程落在私有 `RX` 内存。
- **`EarlyBirdApcInject`**：典型的“三连序列”——`CreateProcessW(CREATE_SUSPENDED)` → 跨进程 `Write` + `Protect(RW->RX)` → `NtQueueApcThread` → `NtResumeThread`，且恢复前目标映像尚未完成正常初始化。
