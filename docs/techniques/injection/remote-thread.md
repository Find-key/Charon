# RemoteThreadInject 实现详解

**对应源码**：[Inject.h](../../../include/Inject.h)、[Inject.c](../../../src/inject/Inject.c)

`RemoteThreadInject` 是最经典、最直接的跨进程执行原语：在目标进程写入负载后，通过 `ntdll!NtCreateThreadEx` 直接新建一条远程线程从负载入口开始执行。

---

## 执行流程

```text
RemoteThreadInject(HANDLE hProcess, ShellCode* sc)
  ├── 1. 校验 hProcess, sc, sc->code, sc->len
  ├── 2. InjectStageRemotePayload(hProcess, sc)
  │        ├── NtAllocateVirtualMemory(PAGE_READWRITE)
  │        ├── NtWriteVirtualMemory(写入负载)
  │        └── NtProtectVirtualMemory(PAGE_EXECUTE_READ)
  ├── 3. NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, NULL, hProcess, remoteAddr, ...)
  │        └── 失败时调用 InjectFreeRemoteRegion 释放远程内存
  └── 4. 仅 NtClose(hThread)（hProcess 始终归调用方所有）
```

---

## 关键设计与约束

- **按句柄操作**：接口接收调用方已打开的 `HANDLE hProcess`，不自行按 PID 打开目标（避免 PID 复用竞态，也把最小权限选择交给调用方）。
- **最小权限**：`PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE`。
- **异步语义**：返回 `true` **仅表示远程线程已创建**，不保证负载已执行完毕；调用方需通过目标进程内的可观测副作用（如事件、退出码）确认结果。
- **注意内存生命周期**：创建成功后远程内存 `remoteAddr` 交由新线程运行，函数不立即释放。

---

## 检测信号

`RemoteThreadInject` 也是最容易被监测的原语：
- 内核线程创建回调（`PsSetCreateThreadNotifyRoutine`）与 ETW 直接记录**源进程 != 目标进程**的跨进程线程创建；
- 新线程起始地址（`Win32StartAddress`）落在未映射任何磁盘映像的私有 `RX` 页上，属于极高置信度异常。
