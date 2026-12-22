# 远程负载分阶段布置（InjectUtil）与四类原语对比

**对应源码**：[InjectUtil.h](../../../src/inject/InjectUtil.h)、[InjectUtil.c](../../../src/inject/InjectUtil.c)、[Inject.h](../../../include/Inject.h)

---

## 公共工具层（[InjectUtil.h](../../../src/inject/InjectUtil.h) / [InjectUtil.c](../../../src/inject/InjectUtil.c)）

四种实现共用的内部辅助（不对外暴露）：

| 工具函数 | 作用 |
| :--- | :--- |
| `InjectZeroMemory` | `volatile BYTE*` 无 CRT 清零，用于初始化 `TP_DIRECT` 等结构 |
| `InjectFreeRemoteRegion` | 封装 `CHARON_NT(NtFreeVirtualMemory)` 以 `MEM_RELEASE` 释放远程内存 |
| `InjectStageRemotePayload` | 分阶段布置远程负载：`NtAllocateVirtualMemory(RW)` → `NtWriteVirtualMemory` → `NtProtectVirtualMemory(RX)`（避免直接申请 `RWX`，任一步失败自动释放） |
| `InjectQueryProcessHandleSnapshot` | 查询 `NtQueryInformationProcess(ProcessHandleInformation = 51)`，遇缓冲不足错误动态扩容（最多 8 次） |

---

## 四种实现横向对比

| 原语 | 最小目标权限 | 触发方式 | 目标是否需特殊状态 | 句柄归属 |
| :--- | :--- | :--- | :--- | :--- |
| **`RemoteThreadInject`** | `CREATE_THREAD \| VM_OPERATION \| VM_WRITE` | 新建远程线程 | 无 | `hProcess` 归调用方 |
| **`ApcInject`** | `VM_OPERATION \| VM_WRITE \| QUERY_INFORMATION` | 枚举线程排队 APC | 需至少一线程进入 alertable 等待 | `hProcess` 归调用方 |
| **`EarlyBirdApcInject`** | 由 `CreateProcessW` 创建 | 挂起态主线程排队 APC 后恢复 | 新建挂起进程 | 成功时 `piOut` 交回调用方 |
| **`PoolPartyTpDirectInject`** | `DUP_HANDLE \| QUERY_INFORMATION \| VM_OPERATION \| VM_WRITE` | 复制目标 `IoCompletion` 并投递 `TP_DIRECT` | 目标须已初始化默认线程池且有空闲 Worker | `hProcess` 归调用方 |

---

## 共同检测遥测面

- **跨进程内存生命周期**：`NtAllocateVirtualMemory` + `NtWriteVirtualMemory` + `NtProtectVirtualMemory(RW -> RX)` 组合是所有变体共同的强信号（ETW `Threat-Intelligence` 与内核回调均可见）。
- **执行入口异常**：无论是新线程起始地址（`RemoteThread`）、APC 例程（`APC`/`EarlyBird`），还是线程池 Worker 回调（`TP_DIRECT`），最终控制流都落在未映射/私有 `RX` 内存区域上，结合调用栈与内存属性校验即可定位。
