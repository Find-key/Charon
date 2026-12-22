#pragma once

#include "Inject.h"

/* 注入模块内部共享工具，不属于对外公开接口 */

#define CHARON_TYPE_CACHE_SLOTS 256U

/** @brief 通用缓冲清零（避免引入 memset CRT 依赖） */
VOID InjectZeroMemory(PVOID ptr, SIZE_T size);

/** @brief 释放目标进程中已申请的远程内存区域 */
VOID InjectFreeRemoteRegion(HANDLE hProcess, PVOID remoteAddr);

/** @brief 在目标进程中分配 RX 内存并写入负载，失败时自动释放已分配区域 */
PVOID InjectStageRemotePayload(HANDLE hProcess, const ShellCode* sc);

/** @brief 查询指定进程句柄表快照（调用方需通过 MemFree 释放） */
PBYTE InjectQueryProcessHandleSnapshot(HANDLE hProcess, ULONG* outSize);
