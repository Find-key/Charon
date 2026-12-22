# PoolParty 变体 7（TP_DIRECT）与 Windows 线程池机制

**对应源码**：[WinTypes.h](../../../include/WinTypes.h)、[Inject.h](../../../include/Inject.h)、[Inject.c](../../../src/inject/Inject.c)、[InjectUtil.c](../../../src/inject/InjectUtil.c)、[InjectProbe.h](../../../tests/InjectProbe.h)、[InjectProbe.c](../../../tests/InjectProbe.c)

---

## 1. Windows 用户态线程池核心架构

只要进程调用过 `CreateThreadpool*`、`TpAlloc*` 或异步 I/O，内核与 `ntdll` 就会维护一套线程池基础设施，包含 4 个关键对象：

1. **`TpWorkerFactory`（内核对象）**：Worker 线程工厂。通过 `NtQueryInformationWorkerFactory(WorkerFactoryBasicInformation = 7)` 可读取：
   - `StartRoutine`（偏移 `+0x48`）：新建 Worker 线程入口，正常指向 `ntdll!TppWorkerThread`；
   - `StartParameter`（偏移 `+0x50`）：指向进程内 `TP_POOL` 结构体。
2. **`TP_POOL`（用户态结构）**：维护普通任务双向链表（`TaskQueue`）与计时器红黑树（`TimerQueue`）。
3. **`IoCompletion`（内核对象，IOCP）**：Worker 线程空闲时阻塞等待完成包；有包入队即唤醒并分发回调。
4. **`IRTimer`（内核对象）**：与 `TP_POOL->TimerQueue` 配合触发定时回调。

---

## 2. PoolParty 8 种变体总览

**PoolParty**（Alon Leviev / SafeBreach，Black Hat Europe 2023）的核心思想是：**不创建远程线程、不投递 APC，而是借用目标进程已有的合法线程池对象触发回调**。

| 变体 | 依赖目标句柄 | 机制概要 |
| :--- | :--- | :--- |
| 1. `WorkerFactory` | `TpWorkerFactory` | 覆写 `StartRoutine` 代码页（触发 CoW）并提高 `WorkerFactoryThreadMinimum` |
| 2. `TP_WORK` | `TpWorkerFactory` | 构造 `TP_WORK` 并拼接进远程 `TP_POOL->TaskQueue` 双向链表 |
| 3. `TP_WAIT` | `IoCompletion` | `TpAllocWait` + `NtAssociateWaitCompletionPacket` 将事件绑定至目标 IOCP |
| 4. `TP_IO` | `IoCompletion` | `TpAllocIoCompletion` + `NtSetInformationFile(FileReplaceCompletionInformation)` |
| 5. `TP_ALPC` | `IoCompletion` | `TpAllocAlpcCompletion` + `NtAlpcSetInformation` 关联目标 IOCP |
| 6. `TP_JOB` | `IoCompletion` | `TpAllocJobNotification` + `SetInformationJobObject` 关联目标 IOCP |
| **7. `TP_DIRECT`** | **`IoCompletion`** | **构造 `0x48` 字节 `TP_DIRECT` 写入目标，直接 `NtSetIoCompletion` 投递** |
| 8. `TP_TIMER` | `TpWorkerFactory` + `IRTimer` | 构造 `TP_TIMER` 插入远程 `TimerQueue` 红黑树并以 `NtSetTimer2` 触发 |

Charon 选择实现 **变体 7（`TP_DIRECT`）**，因为它最干净：不需要文件/ALPC/Job 辅助对象，不改写 `ntdll` `.text`，也不依赖容易随 Windows Build 变化的 `TP_POOL` 链表/红黑树内部偏移。

---

## 3. `TP_DIRECT` x64 布局（[WinTypes.h](../../../include/WinTypes.h)）

```text
+0x00  TP_TASK     Task                         (0x20 字节)
+0x20  ULONG_PTR   Lock                         (0x08 字节)
+0x28  LIST_ENTRY  IoCompletionInformationList  (0x10 字节)
+0x38  PVOID       Callback                     (0x08 字节 <-- Worker 执行的回调指针)
+0x40  ULONG       NumaNode                     (0x04 字节)
+0x44  UCHAR       IdealProcessor               (0x01 字节 + 3 字节填充)
总大小 = 0x48 字节（由 _Static_assert 静态校验）
```

---

## 4. `PoolPartyTpDirectInject` 实现流程

```text
1. AcquireRemoteIoCompletion(hProcess, &hIoCompletion)
   ├── InjectQueryProcessHandleSnapshot(hProcess) 读取目标句柄表（class 51）
   ├── 按 ObjectTypeIndex 缓存类型判断（0=未知, 1=否, 2=IoCompletion）
   ├── 仅筛选 GrantedAccess 含 IO_COMPLETION_MODIFY_STATE (0x0002) 的条目
   └── NtDuplicateObject(DUPLICATE_SAME_ACCESS) 复制到当前进程
         └── NtQueryObject(ObjectTypeInformation = 2) 确认 TypeName == "IoCompletion"

2. 写入远程负载与伪造 TP_DIRECT
   ├── remoteCode   = InjectStageRemotePayload(hProcess, sc)        // RX
   ├── remoteDirect = NtAllocateVirtualMemory(PAGE_READWRITE, 0x48) // RW
   ├── direct = { 0 }; direct.Callback = remoteCode;
   └── NtWriteVirtualMemory(remoteDirect, &direct, sizeof(direct))

3. 触发分发与清理
   ├── NtSetIoCompletion(hIoCompletion, remoteDirect, remoteDirect, 0, 0)
   ├── 成功：remoteCode / remoteDirect 留待目标异步读取直至退出
   ├── 失败：释放本次分配的 remoteDirect 与 remoteCode
   └── 无论成败都关闭本地复制的 hIoCompletion 副本
```

**前置条件与最小权限**：
- `hProcess` 至少需要：`PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE`。
- 目标进程必须已经初始化默认线程池并存在正在该 `IoCompletion` 上等待的 Worker 线程（否则完成包只会排队不会被执行）。

---

## 5. 自测观测探针（`tests/InjectProbe.*`）

`InjectProbe.h/.c` 独立于核心库，仅编入 `CharonSelfTest` 用于理解与观测线程池行为：
- `EnsureSelfThreadPoolInitialized`：通过 `TpAllocWork` / `TpPostWork` 启动当前进程默认线程池。
- `InspectSelfThreadPoolHandles`：只读统计当前进程 `TpWorkerFactory`、`IoCompletion`、`IRTimer` 句柄与访问掩码。
- `InspectWorkerFactoryBasicInfo`：读取 `StartRoutine`（验证位于 `ntdll` `.text`）与 `StartParameter`（`TP_POOL`）。
- `VerifySelfTpDirectDispatch`：在本进程 `IoCompletion` 投递无害 C 回调，观测 `CallerTid -> WorkerTid` 线程切换及 `RtlCaptureStackBackTrace` 调用栈。
- `RunInjectSampleTarget`：样例目标入口，初始化默认线程池并在主线程循环执行可警报等待。

---

## 6. 检测与防御视角

- **句柄与系统调用组合**：跨进程申请 `PROCESS_DUP_HANDLE`、`NtDuplicateObject` 复制 `IoCompletion` 对象后紧接 `NtSetIoCompletion`，在正常桌面软件中极少出现。
- **跨进程内存**：`TP_DIRECT` 所在结构与 `Callback` 指向地址位于私有分配页而非已签名的 DLL/EXE 映射。
- **调用栈顶帧校验**：虽然线程底部栈帧看似合法（`RtlUserThreadStart -> BaseThreadInitThunk -> TppWorkerThread -> TppDirectExecuteCallback`），但**真正执行的用户回调地址**若落在未映射/私有 `RX` 内存，仍可被栈采样与 ETW 捕获识别。
