#pragma once

#include "Inject.h"

/* ==================== 线程池研究与自测观测接口（仅测试目标使用） ==================== */

#define CHARON_TP_MAX_HANDLES      16U
#define CHARON_TP_MAX_STACK_FRAMES 16U

/** @brief 内核对象类型分类（用于本进程句柄表筛选与线程池机制研究） */
typedef enum _THREAD_POOL_OBJECT_KIND {
    TP_OBJ_OTHER = 0,
    TP_OBJ_WORKER_FACTORY,
    TP_OBJ_IO_COMPLETION,
    TP_OBJ_IR_TIMER
} THREAD_POOL_OBJECT_KIND;

/** @brief 当前进程线程池相关句柄快照（仅限自进程只读观测） */
typedef struct _THREAD_POOL_HANDLE_SNAPSHOT {
    ULONG       TotalProcessHandles;
    ULONG       WorkerFactoryCount;
    ULONG       IoCompletionCount;
    ULONG       IrTimerCount;
    HANDLE      WorkerFactories[CHARON_TP_MAX_HANDLES];
    HANDLE      IoCompletions[CHARON_TP_MAX_HANDLES];
    HANDLE      IrTimers[CHARON_TP_MAX_HANDLES];
    ACCESS_MASK WorkerFactoryAccess[CHARON_TP_MAX_HANDLES];
    ACCESS_MASK IoCompletionAccess[CHARON_TP_MAX_HANDLES];
    ACCESS_MASK IrTimerAccess[CHARON_TP_MAX_HANDLES];
} THREAD_POOL_HANDLE_SNAPSHOT;

/** @brief 本进程 TP_DIRECT 分发验证（同源 IOCP 路径）结果 */
typedef struct _THREAD_POOL_DIRECT_REPORT {
    bool   Executed;
    DWORD  CallerTid;
    DWORD  WorkerTid;
    USHORT CapturedFrames;
    PVOID  Frames[CHARON_TP_MAX_STACK_FRAMES];
    PVOID  ObservedArg1;
    PVOID  ObservedArg2;
    PVOID  ObservedArg3;
} THREAD_POOL_DIRECT_REPORT;

/** @brief 根据 NtQueryObject 返回的对象类型名分类线程池相关内核对象 */
THREAD_POOL_OBJECT_KIND ClassifyThreadPoolObjectType(const UNICODE_STRING* typeName);

/** @brief 通过 TpAllocWork / TpPostWork 初始化当前进程默认线程池并等待完成 */
bool EnsureSelfThreadPoolInitialized(DWORD* workerTidOut);

/** @brief 枚举当前进程句柄表并筛选 TpWorkerFactory / IoCompletion / IRTimer 句柄 */
bool InspectSelfThreadPoolHandles(THREAD_POOL_HANDLE_SNAPSHOT* out);

/** @brief 只读查询指定 TpWorkerFactory 句柄的 WORKER_FACTORY_BASIC_INFORMATION */
bool InspectWorkerFactoryBasicInfo(HANDLE hWorkerFactory, WORKER_FACTORY_BASIC_INFORMATION* out);

/** @brief 在本进程内向指定 IoCompletion 句柄投递无害 TP_DIRECT 回调并捕获 Worker 调用栈 */
bool VerifySelfTpDirectDispatch(HANDLE hIoCompletion, THREAD_POOL_DIRECT_REPORT* report);

/**
 * @brief 内置样例目标入口（CharonSelfTest.exe --sample-target）
 *
 * @details 初始化默认线程池以保留空闲 Worker，随后在主线程上循环进行可警报等待，
 *          为 APC / EarlyBird / TP_DIRECT 提供确定落点；最长等待 60 秒后自行退出。
 *
 * @return int  正常超时退出返回 0，初始化或等待失败返回 -1
 */
int RunInjectSampleTarget(VOID);
