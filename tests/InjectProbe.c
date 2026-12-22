#include "InjectProbe.h"
#include "../src/inject/InjectUtil.h"
#include "Common.h"
#include "Globals.h"
#include "Memory.h"
#include "NativeUtils.h"
#include "Syscalls.h"

/* ==================== 自测用线程池观测 / TP_DIRECT 探针 ==================== */

typedef struct _TP_BOOT_CTX {
    HANDLE Event;
    DWORD  WorkerTid;
    bool   Executed;
} TP_BOOT_CTX;

typedef struct _TP_DIRECT_PROBE_CTX {
    TP_DIRECT                  Direct;
    HANDLE                     Event;
    THREAD_POOL_DIRECT_REPORT* Report;
    volatile LONG              Active;
} TP_DIRECT_PROBE_CTX;

static TP_DIRECT_PROBE_CTX* volatile g_ActiveDirectProbe = NULL;

/** @brief 读取当前线程 TEB.ClientId.UniqueThread（gs:[0x48]） */
static DWORD GetCurrentThreadIdFast(VOID) {
    return (DWORD)__readgsqword(0x48);
}

/** @brief 确保默认线程池初始化用的无害工作项回调 */
static VOID NTAPI TpBootstrapWorkCallback(
    PTP_CALLBACK_INSTANCE instance,
    PVOID                 context,
    PTP_WORK              work) {
    (VOID)instance;
    (VOID)work;

    TP_BOOT_CTX* ctx = (TP_BOOT_CTX*)context;
    if (!ctx) {
        return;
    }

    ctx->WorkerTid = GetCurrentThreadIdFast();
    ctx->Executed = true;
    if (ctx->Event) {
        CHARON_NT(NtSetEvent)(ctx->Event, NULL);
    }
}

/** @brief 本进程 TP_DIRECT 研究回调：记录 Worker 线程 TID、观察参数与调用栈 */
static VOID NTAPI TpDirectProbeCallback(
    PVOID arg1,
    PVOID arg2,
    PVOID arg3) {
    TP_DIRECT_PROBE_CTX* ctx = g_ActiveDirectProbe;
    if (!ctx || !ctx->Active || !ctx->Report) {
        return;
    }

    THREAD_POOL_DIRECT_REPORT* rep = ctx->Report;
    rep->WorkerTid = GetCurrentThreadIdFast();
    rep->ObservedArg1 = arg1;
    rep->ObservedArg2 = arg2;
    rep->ObservedArg3 = arg3;
    rep->CapturedFrames = API.RtlCaptureStackBackTrace(
        0,
        CHARON_TP_MAX_STACK_FRAMES,
        rep->Frames,
        NULL);
    rep->Executed = true;

    _ReadWriteBarrier();
    if (ctx->Event) {
        CHARON_NT(NtSetEvent)(ctx->Event, NULL);
    }
}

THREAD_POOL_OBJECT_KIND ClassifyThreadPoolObjectType(const UNICODE_STRING* typeName) {
    if (!typeName || !typeName->Buffer || typeName->Length == 0 || (typeName->Length % sizeof(WCHAR)) != 0) {
        return TP_OBJ_OTHER;
    }

    SIZE_T charLen = typeName->Length / sizeof(WCHAR);
    if (CmpStrAndUniIgnCaseN("TpWorkerFactory", typeName->Buffer, charLen)) {
        return TP_OBJ_WORKER_FACTORY;
    }
    if (CmpStrAndUniIgnCaseN("IoCompletion", typeName->Buffer, charLen)) {
        return TP_OBJ_IO_COMPLETION;
    }
    if (CmpStrAndUniIgnCaseN("IRTimer", typeName->Buffer, charLen)) {
        return TP_OBJ_IR_TIMER;
    }

    return TP_OBJ_OTHER;
}

/**
 * @brief 通过 TpAllocWork / TpPostWork 初始化当前进程默认线程池并等待完成
 *
 * @param[out]  workerTidOut  可选输出执行该工作项的 Worker 线程 TID（可为 NULL）
 *
 * @return bool  默认线程池工作项执行完成返回 true，否则返回 false
 */
bool EnsureSelfThreadPoolInitialized(DWORD* workerTidOut) {
    if (workerTidOut) {
        *workerTidOut = 0;
    }

    if (!API.TpAllocWork || !API.TpPostWork || !API.TpWaitForWork || !API.TpReleaseWork) {
        return false;
    }

    HANDLE   hEvent = NULL;
    NTSTATUS evtStatus = CHARON_NT(NtCreateEvent)(&hEvent, 0x1F0003, NULL, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(evtStatus) || !hEvent) {
        return false;
    }

    TP_BOOT_CTX ctx = { hEvent, 0, false };
    PTP_WORK    work = NULL;
    bool        ok = false;

    if (NT_SUCCESS(API.TpAllocWork(&work, TpBootstrapWorkCallback, &ctx, NULL)) && work) {
        API.TpPostWork(work);
        API.TpWaitForWork(work, FALSE);

        LARGE_INTEGER timeout = { 0 };
        timeout.QuadPart = -20000000LL; /* 2 秒 */
        NTSTATUS waitStatus = CHARON_NT(NtWaitForSingleObject)(hEvent, FALSE, &timeout);
        if (waitStatus == 0 && ctx.Executed) {
            if (workerTidOut) {
                *workerTidOut = ctx.WorkerTid;
            }
            ok = true;
        }

        API.TpReleaseWork(work);
    }

    CHARON_NT(NtClose)(hEvent);
    return ok;
}

/**
 * @brief 枚举当前进程句柄表并筛选 TpWorkerFactory / IoCompletion / IRTimer 句柄
 *
 * @param[out]  out  接收句柄快照与访问掩码的输出结构体指针
 *
 * @return bool  成功枚举当前进程句柄表返回 true，否则返回 false
 */
bool InspectSelfThreadPoolHandles(THREAD_POOL_HANDLE_SNAPSHOT* out) {
    if (!out) {
        return false;
    }

    InjectZeroMemory(out, sizeof(*out));

    ULONG bufSize = 0;
    PBYTE rawBuf = InjectQueryProcessHandleSnapshot(NtCurrentProcess(), &bufSize);
    if (!rawBuf) {
        return false;
    }

    if (bufSize < sizeof(ULONG_PTR) * 2) {
        MemFree((PVOID*)&rawBuf);
        return false;
    }

    PPROCESS_HANDLE_SNAPSHOT_INFORMATION snap = (PPROCESS_HANDLE_SNAPSHOT_INFORMATION)rawBuf;
    ULONG_PTR maxPossible = (bufSize - offsetof(PROCESS_HANDLE_SNAPSHOT_INFORMATION, Handles)) /
                            sizeof(PROCESS_HANDLE_TABLE_ENTRY_INFO);
    ULONG_PTR count = (snap->NumberOfHandles <= maxPossible) ? snap->NumberOfHandles : maxPossible;

    out->TotalProcessHandles = (ULONG)count;

    /* 按 ObjectTypeIndex 缓存已解析的对象类型，避免对同类型句柄重复执行 NtQueryObject */
    BYTE typeCache[CHARON_TYPE_CACHE_SLOTS] = { 0 };
    BYTE objBuf[1024];

    for (ULONG_PTR i = 0; i < count; i++) {
        const PROCESS_HANDLE_TABLE_ENTRY_INFO* entry = &snap->Handles[i];
        if (!entry->HandleValue) {
            continue;
        }

        THREAD_POOL_OBJECT_KIND kind = TP_OBJ_OTHER;
        ULONG                   typeIdx = entry->ObjectTypeIndex;

        if (typeIdx < CHARON_TYPE_CACHE_SLOTS && typeCache[typeIdx] != 0) {
            kind = (THREAD_POOL_OBJECT_KIND)(typeCache[typeIdx] - 1);
        } else {
            ULONG    retLen = 0;
            NTSTATUS qStatus = CHARON_NT(NtQueryObject)(
                entry->HandleValue,
                ObjectTypeInformation,
                objBuf,
                sizeof(objBuf),
                &retLen);
            if (!NT_SUCCESS(qStatus)) {
                continue;
            }

            POBJECT_TYPE_INFORMATION typeInfo = (POBJECT_TYPE_INFORMATION)objBuf;
            kind = ClassifyThreadPoolObjectType(&typeInfo->TypeName);
            if (typeIdx < CHARON_TYPE_CACHE_SLOTS) {
                typeCache[typeIdx] = (BYTE)(kind + 1);
            }
        }

        if (kind == TP_OBJ_WORKER_FACTORY && out->WorkerFactoryCount < CHARON_TP_MAX_HANDLES) {
            ULONG idx = out->WorkerFactoryCount++;
            out->WorkerFactories[idx] = entry->HandleValue;
            out->WorkerFactoryAccess[idx] = entry->GrantedAccess;
        } else if (kind == TP_OBJ_IO_COMPLETION && out->IoCompletionCount < CHARON_TP_MAX_HANDLES) {
            ULONG idx = out->IoCompletionCount++;
            out->IoCompletions[idx] = entry->HandleValue;
            out->IoCompletionAccess[idx] = entry->GrantedAccess;
        } else if (kind == TP_OBJ_IR_TIMER && out->IrTimerCount < CHARON_TP_MAX_HANDLES) {
            ULONG idx = out->IrTimerCount++;
            out->IrTimers[idx] = entry->HandleValue;
            out->IrTimerAccess[idx] = entry->GrantedAccess;
        }
    }

    MemFree((PVOID*)&rawBuf);
    return true;
}

/**
 * @brief 只读查询指定 TpWorkerFactory 句柄的 WORKER_FACTORY_BASIC_INFORMATION
 *
 * @param[in]   hWorkerFactory  当前进程内的 TpWorkerFactory 句柄
 * @param[out]  out             接收基础信息（含 StartRoutine 与 StartParameter）的输出结构体
 *
 * @return bool  查询成功返回 true，否则返回 false
 */
bool InspectWorkerFactoryBasicInfo(HANDLE hWorkerFactory, WORKER_FACTORY_BASIC_INFORMATION* out) {
    if (!hWorkerFactory || !out) {
        return false;
    }

    InjectZeroMemory(out, sizeof(*out));
    ULONG    retLen = 0;
    NTSTATUS status = CHARON_NT(NtQueryInformationWorkerFactory)(
        hWorkerFactory,
        WorkerFactoryBasicInformation,
        out,
        sizeof(*out),
        &retLen);
    return NT_SUCCESS(status);
}

/**
 * @brief 在本进程内向指定 IoCompletion 句柄投递无害 TP_DIRECT 回调并捕获 Worker 调用栈
 *
 * @param[in]   hIoCompletion  当前进程内的 IoCompletion 句柄
 * @param[out]  report         接收执行线程 TID、参数与回溯栈帧的结果结构体
 *
 * @return bool  成功投递并在 Worker 线程中执行回调返回 true，否则返回 false
 */
bool VerifySelfTpDirectDispatch(HANDLE hIoCompletion, THREAD_POOL_DIRECT_REPORT* report) {
    if (!hIoCompletion || !report || !API.RtlCaptureStackBackTrace) {
        return false;
    }

    InjectZeroMemory(report, sizeof(*report));
    report->CallerTid = GetCurrentThreadIdFast();

    HANDLE   hEvent = NULL;
    NTSTATUS evtStatus = CHARON_NT(NtCreateEvent)(&hEvent, 0x1F0003, NULL, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(evtStatus) || !hEvent) {
        return false;
    }

    TP_DIRECT_PROBE_CTX* ctx = (TP_DIRECT_PROBE_CTX*)MemAlloc(sizeof(TP_DIRECT_PROBE_CTX));
    if (!ctx) {
        CHARON_NT(NtClose)(hEvent);
        return false;
    }

    InjectZeroMemory(ctx, sizeof(*ctx));
    ctx->Direct.Callback = (PVOID)TpDirectProbeCallback;
    ctx->Event = hEvent;
    ctx->Report = report;
    ctx->Active = 1;

    g_ActiveDirectProbe = ctx;
    _ReadWriteBarrier();

    bool     ok = false;
    bool     queued = false;
    NTSTATUS ioStatus = CHARON_NT(NtSetIoCompletion)(hIoCompletion, &ctx->Direct, ctx, 0, 0);
    if (NT_SUCCESS(ioStatus)) {
        queued = true;
        LARGE_INTEGER timeout = { 0 };
        timeout.QuadPart = -10000000LL; /* 1 秒 */
        NTSTATUS waitStatus = CHARON_NT(NtWaitForSingleObject)(hEvent, FALSE, &timeout);
        if (waitStatus == 0 && report->Executed) {
            /* 等待极短时间窗口确保 TppDirectExecuteCallback 完成返回后再释放 ctx */
            LARGE_INTEGER grace = { 0 };
            grace.QuadPart = -50000LL; /* 5 ms */
            CHARON_NT(NtWaitForSingleObject)(hEvent, FALSE, &grace);
            ok = true;
        }
    }

    ctx->Active = 0;
    _ReadWriteBarrier();
    g_ActiveDirectProbe = NULL;

    if (ok || !queued) {
        MemFree((PVOID*)&ctx);
    }
    CHARON_NT(NtClose)(hEvent);
    return ok;
}

int RunInjectSampleTarget(VOID) {
    if (!EnsureSelfThreadPoolInitialized(NULL)) {
        return -1;
    }

    HANDLE   hEvent = NULL;
    NTSTATUS status = CHARON_NT(NtCreateEvent)(&hEvent, 0x1F0003, NULL, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(status) || !hEvent) {
        return -1;
    }

    LARGE_INTEGER timeout = { 0 };
    timeout.QuadPart = -600000000LL; /* 60 秒 */
    NTSTATUS waitStatus = 0;
    for (;;) {
        waitStatus = CHARON_NT(NtWaitForSingleObject)(hEvent, FALSE, &timeout);
        if (waitStatus == STATUS_USER_APC) {
            continue;
        }
        break;
    }

    CHARON_NT(NtClose)(hEvent);
    return (waitStatus == STATUS_TIMEOUT) ? 0 : -1;
}
