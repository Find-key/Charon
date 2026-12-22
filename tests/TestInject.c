#include "SelfTest.h"
#include "Common.h"
#include "Globals.h"
#include "Inject.h"
#include "InjectProbe.h"
#include "PEBWalk.h"
#include "Syscalls.h"

#include <stdio.h>

/* ==================== 跨进程注入自测：自建样例目标 ==================== */

#define TEST_INJECT_PATH_CHARS      1024U
#define TEST_INJECT_CMDLINE_CHARS   1200U
#define TEST_INJECT_WAIT_TIMEOUT_MS 10000U
#define TEST_INJECT_EXIT_CODE       0x43484152U /* 验证负载经 NtTerminateProcess 回传的退出码 */

static bool TestResolveSampleTarget(LPWSTR imagePath, DWORD pathCapacity, LPWSTR cmdLine, DWORD cmdCapacity) {
    if (!imagePath || !cmdLine || pathCapacity == 0 || cmdCapacity == 0) {
        return false;
    }

    DWORD selfLen = API.GetModuleFileNameW(NULL, imagePath, pathCapacity);
    if (selfLen == 0 || selfLen >= pathCapacity) {
        return false;
    }

    static const WCHAR suffix[] = L" --sample-target";
    const DWORD        suffixLen = (DWORD)(sizeof(suffix) / sizeof(WCHAR) - 1);
    if ((SIZE_T)selfLen + suffixLen + 3 > cmdCapacity) {
        return false;
    }

    DWORD at = 0;
    cmdLine[at++] = L'"';
    for (DWORD i = 0; i < selfLen; i++) {
        cmdLine[at++] = imagePath[i];
    }
    cmdLine[at++] = L'"';
    for (DWORD i = 0; i < suffixLen; i++) {
        cmdLine[at++] = suffix[i];
    }
    cmdLine[at] = L'\0';
    return true;
}

/* CREATE_NO_WINDOW 防止子进程输出混入自测控制台 */
static bool TestSpawnSampleTarget(PROCESS_INFORMATION* pi) {
    if (!pi) {
        return false;
    }

    WCHAR imagePath[TEST_INJECT_PATH_CHARS];
    WCHAR cmdLine[TEST_INJECT_CMDLINE_CHARS];
    if (!TestResolveSampleTarget(imagePath, TEST_INJECT_PATH_CHARS, cmdLine, TEST_INJECT_CMDLINE_CHARS)) {
        return false;
    }

    STARTUPINFOW        si = { 0 };
    PROCESS_INFORMATION child = { 0 };
    si.cb = sizeof(STARTUPINFOW);
    if (!API.CreateProcessW(
            imagePath,
            cmdLine,
            NULL,
            NULL,
            FALSE,
            CREATE_NO_WINDOW,
            NULL,
            NULL,
            &si,
            &child)) {
        return false;
    }

    *pi = child;
    return true;
}

/* 复用本机进程共享的 ntdll 基址，构造以 TEST_INJECT_EXIT_CODE 退出的验证负载 */
static DWORD TestBuildExitPayload(PBYTE buf, DWORD capacity) {
    static const BYTE prefix[] = {
        0x48, 0x83, 0xEC, 0x08,                    /* sub rsp, 8 */
        0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF,  /* mov rcx, -1 */
        0xBA                                       /* mov edx, imm32 */
    };
    if (!buf || capacity < 32 || !API.NtTerminateProcess) {
        return 0;
    }

    DWORD at = 0;
    for (SIZE_T i = 0; i < sizeof(prefix); i++) {
        buf[at++] = prefix[i];
    }
    for (DWORD shift = 0; shift < 32; shift += 8) {
        buf[at++] = (BYTE)((TEST_INJECT_EXIT_CODE >> shift) & 0xFF);
    }

    buf[at++] = 0x48; /* mov rax, imm64 */
    buf[at++] = 0xB8;
    unsigned long long routine = (unsigned long long)(ULONG_PTR)API.NtTerminateProcess;
    for (DWORD shift = 0; shift < 64; shift += 8) {
        buf[at++] = (BYTE)((routine >> shift) & 0xFF);
    }

    buf[at++] = 0xFF; /* call rax */
    buf[at++] = 0xD0;
    buf[at++] = 0xCC; /* 负载命中后不应返回 */
    return at;
}

static bool TestWaitTargetExit(HANDLE hProcess, DWORD timeoutMs, DWORD* exitCodeOut) {
    if (!hProcess || !exitCodeOut) {
        return false;
    }
    if (API.WaitForSingleObjectEx(hProcess, timeoutMs, FALSE) != WAIT_OBJECT_0) {
        return false;
    }
    return API.GetExitCodeProcess(hProcess, exitCodeOut) != 0;
}

static VOID TestCleanupTarget(PROCESS_INFORMATION* pi) {
    if (!pi) {
        return;
    }
    if (pi->hProcess) {
        if (API.WaitForSingleObjectEx(pi->hProcess, 0, FALSE) != WAIT_OBJECT_0) {
            CHARON_NT(NtTerminateProcess)(pi->hProcess, 1);
            API.WaitForSingleObjectEx(pi->hProcess, 5000U, FALSE);
        }
        CHARON_NT(NtClose)(pi->hProcess);
    }
    if (pi->hThread) {
        CHARON_NT(NtClose)(pi->hThread);
    }
    pi->hProcess = NULL;
    pi->hThread = NULL;
    pi->dwProcessId = 0;
    pi->dwThreadId = 0;
}

VOID TestInject(TEST_STATS* stats) {
    printf("=== Inject (boundaries, self-process ThreadPool/TP_DIRECT & sample target) ===\n");

    TEST_CHECK(stats, !RemoteThreadInject(NULL, NULL), "Boundary: RemoteThreadInject(NULL, NULL) returns false");
    TEST_CHECK(stats, !ApcInject(NULL, NULL), "Boundary: ApcInject(NULL, NULL) returns false");
    ShellCode           dummySc = { 0 };
    PROCESS_INFORMATION probePi = { 0 };
    TEST_CHECK(stats,
        !EarlyBirdApcInject(NULL, NULL, NULL, NULL) &&
        !EarlyBirdApcInject(L"", NULL, NULL, &probePi) &&
        !EarlyBirdApcInject(L"x", NULL, NULL, &probePi) &&
        !EarlyBirdApcInject(L"x", NULL, &dummySc, NULL),
        "Boundary: EarlyBirdApcInject rejects NULL/empty inputs");
    ShellCode emptySc = { 0 };
    TEST_CHECK(stats,
        !PoolPartyTpDirectInject(NULL, NULL) &&
        !PoolPartyTpDirectInject(NtCurrentProcess(), NULL) &&
        !PoolPartyTpDirectInject(NtCurrentProcess(), &emptySc),
        "Boundary: PoolPartyTpDirectInject rejects NULL/empty inputs");

    UNICODE_STRING wfName = { (USHORT)(15 * sizeof(WCHAR)), (USHORT)(16 * sizeof(WCHAR)), L"TpWorkerFactory" };
    UNICODE_STRING iocpName = { (USHORT)(12 * sizeof(WCHAR)), (USHORT)(13 * sizeof(WCHAR)), L"IoCompletion" };
    UNICODE_STRING timerName = { (USHORT)(7 * sizeof(WCHAR)), (USHORT)(8 * sizeof(WCHAR)), L"IRTimer" };
    TEST_CHECK(stats,
        ClassifyThreadPoolObjectType(NULL) == TP_OBJ_OTHER &&
        ClassifyThreadPoolObjectType(&wfName) == TP_OBJ_WORKER_FACTORY &&
        ClassifyThreadPoolObjectType(&iocpName) == TP_OBJ_IO_COMPLETION &&
        ClassifyThreadPoolObjectType(&timerName) == TP_OBJ_IR_TIMER,
        "ClassifyThreadPoolObjectType matches TpWorkerFactory/IoCompletion/IRTimer");

    THREAD_POOL_HANDLE_SNAPSHOT     snap = { 0 };
    WORKER_FACTORY_BASIC_INFORMATION wfInfo = { 0 };
    THREAD_POOL_DIRECT_REPORT       directRep = { 0 };
    TEST_CHECK(stats,
        !InspectSelfThreadPoolHandles(NULL) &&
        !InspectWorkerFactoryBasicInfo(NULL, &wfInfo) &&
        !VerifySelfTpDirectDispatch(NULL, &directRep),
        "Boundary: ThreadPool helpers reject NULL inputs");

    DWORD bootTid = 0;
    bool  bootOk = EnsureSelfThreadPoolInitialized(&bootTid);
    TEST_CHECK(stats, bootOk && bootTid != 0, "EnsureSelfThreadPoolInitialized executes TpPostWork on worker");

    bool snapOk = InspectSelfThreadPoolHandles(&snap);
    TEST_CHECK(stats,
        snapOk && snap.TotalProcessHandles > 0 && snap.WorkerFactoryCount >= 1 && snap.IoCompletionCount >= 1,
        "InspectSelfThreadPoolHandles discovers WorkerFactory & IoCompletion handles");

    printf("  [INFO] Handles=%lu, WorkerFactory=%lu, IoCompletion=%lu, IRTimer=%lu\n",
        (unsigned long)snap.TotalProcessHandles,
        (unsigned long)snap.WorkerFactoryCount,
        (unsigned long)snap.IoCompletionCount,
        (unsigned long)snap.IrTimerCount);

    SectionInfo ntdllText = { 0 };
    bool        gotNtdllText = GetSectionAddrByName(pNtdll, ".text", &ntdllText);
    bool        wfOk = snapOk && snap.WorkerFactoryCount >= 1 &&
                       InspectWorkerFactoryBasicInfo(snap.WorkerFactories[0], &wfInfo);
    bool        startInNtdll = wfOk && gotNtdllText &&
                               (PBYTE)wfInfo.StartRoutine >= ntdllText.addr &&
                               (PBYTE)wfInfo.StartRoutine < ntdllText.addr + ntdllText.size;
    TEST_CHECK(stats,
        wfOk && wfInfo.StartRoutine != NULL && wfInfo.StartParameter != NULL && startInNtdll,
        "InspectWorkerFactoryBasicInfo StartRoutine resides in ntdll .text (TppWorkerThread)");

    if (wfOk) {
        printf("  [INFO] WorkerFactory[0]=0x%p StartRoutine=%p TP_POOL=%p Workers=%lu/%lu\n",
            snap.WorkerFactories[0],
            wfInfo.StartRoutine,
            wfInfo.StartParameter,
            (unsigned long)wfInfo.WaitingWorkerCount,
            (unsigned long)wfInfo.TotalWorkerCount);
    }

    bool directOk = false;
    for (ULONG i = 0; i < snap.IoCompletionCount; i++) {
        if (VerifySelfTpDirectDispatch(snap.IoCompletions[i], &directRep)) {
            directOk = true;
            break;
        }
    }

    bool hasNtdllCaller = false;
    if (directOk && gotNtdllText) {
        for (USHORT f = 1; f < directRep.CapturedFrames; f++) {
            PBYTE ip = (PBYTE)directRep.Frames[f];
            if (ip >= ntdllText.addr && ip < ntdllText.addr + ntdllText.size) {
                hasNtdllCaller = true;
                break;
            }
        }
    }

    TEST_CHECK(stats,
        directOk && directRep.Executed && directRep.WorkerTid != 0 &&
        directRep.WorkerTid != directRep.CallerTid &&
        directRep.CapturedFrames >= 2 && hasNtdllCaller,
        "VerifySelfTpDirectDispatch runs callback via IOCP on worker thread with ntdll stack frames");

    if (directOk) {
        printf("  [INFO] TP_DIRECT CallerTid=%lu WorkerTid=%lu Frames=%u Args=(%p, %p, %p)\n",
            (unsigned long)directRep.CallerTid,
            (unsigned long)directRep.WorkerTid,
            (unsigned)directRep.CapturedFrames,
            directRep.ObservedArg1,
            directRep.ObservedArg2,
            directRep.ObservedArg3);
    }

    /* 跨进程注入实跑：每个用例各自创建一个全新的内置样例目标 */
    BYTE  payload[48] = { 0 };
    DWORD payloadLen = TestBuildExitPayload(payload, sizeof(payload));
    TEST_CHECK(stats, payloadLen > 0, "Inject: exit-code verification payload assembled");
    if (payloadLen == 0) {
        return;
    }
    ShellCode sc = { payloadLen, payload };

    /* RemoteThreadInject：CreateProcessW 创建样例目标，远程线程执行负载 */
    {
        PROCESS_INFORMATION pi = { 0 };
        bool injected = TestSpawnSampleTarget(&pi) && RemoteThreadInject(pi.hProcess, &sc);
        TEST_CHECK(stats, injected, "RemoteThreadInject injects into a self-created sample target");
        if (injected) {
            printf("  [INFO] RemoteThreadInject -> sample pid=%lu\n", (unsigned long)pi.dwProcessId);
            DWORD exitCode = 0;
            bool  executed = TestWaitTargetExit(pi.hProcess, TEST_INJECT_WAIT_TIMEOUT_MS, &exitCode);
            TEST_CHECK(stats, executed && exitCode == TEST_INJECT_EXIT_CODE,
                "RemoteThreadInject payload executes in sample target (exit code matches)");
        }
        TestCleanupTarget(&pi);
    }

    /* ApcInject：向样例目标全部线程排队 APC，由目标的可警报等待触发负载 */
    {
        PROCESS_INFORMATION pi = { 0 };
        bool injected = TestSpawnSampleTarget(&pi) && ApcInject(pi.hProcess, &sc);
        TEST_CHECK(stats, injected, "ApcInject injects into a self-created sample target");
        if (injected) {
            printf("  [INFO] ApcInject -> sample pid=%lu\n", (unsigned long)pi.dwProcessId);
            DWORD exitCode = 0;
            bool  executed = TestWaitTargetExit(pi.hProcess, TEST_INJECT_WAIT_TIMEOUT_MS, &exitCode);
            TEST_CHECK(stats, executed && exitCode == TEST_INJECT_EXIT_CODE,
                "ApcInject payload executes in sample target (exit code matches)");
        }
        TestCleanupTarget(&pi);
    }

    /* EarlyBirdApcInject：挂起创建样例目标，写入负载并排队 APC 后恢复主线程 */
    {
        PROCESS_INFORMATION pi = { 0 };
        WCHAR               imagePath[TEST_INJECT_PATH_CHARS];
        WCHAR               cmdLine[TEST_INJECT_CMDLINE_CHARS];
        bool injected = TestResolveSampleTarget(imagePath, TEST_INJECT_PATH_CHARS, cmdLine, TEST_INJECT_CMDLINE_CHARS) &&
                        EarlyBirdApcInject(imagePath, cmdLine, &sc, &pi);
        TEST_CHECK(stats, injected, "EarlyBirdApcInject injects into a self-created sample target");
        if (injected) {
            printf("  [INFO] EarlyBirdApcInject -> sample pid=%lu\n", (unsigned long)pi.dwProcessId);
            DWORD exitCode = 0;
            bool  executed = TestWaitTargetExit(pi.hProcess, TEST_INJECT_WAIT_TIMEOUT_MS, &exitCode);
            TEST_CHECK(stats, executed && exitCode == TEST_INJECT_EXIT_CODE,
                "EarlyBirdApcInject payload executes in sample target (exit code matches)");
        }
        TestCleanupTarget(&pi);
    }

    /* PoolPartyTpDirectInject：等目标初始化默认线程池后，将其 TP_DIRECT 排入 IoCompletion */
    {
        PROCESS_INFORMATION pi = { 0 };
        bool                injected = false;
        if (TestSpawnSampleTarget(&pi)) {
            for (DWORD attempt = 0; attempt < 500; attempt++) {
                if (PoolPartyTpDirectInject(pi.hProcess, &sc)) {
                    injected = true;
                    break;
                }
                if (API.WaitForSingleObjectEx(pi.hProcess, 20U, FALSE) != WAIT_TIMEOUT) {
                    break;
                }
            }
        }
        TEST_CHECK(stats, injected, "PoolPartyTpDirectInject queues TP_DIRECT on a self-created sample target");
        if (injected) {
            printf("  [INFO] PoolPartyTpDirectInject -> sample pid=%lu\n", (unsigned long)pi.dwProcessId);
            DWORD exitCode = 0;
            bool  executed = TestWaitTargetExit(pi.hProcess, TEST_INJECT_WAIT_TIMEOUT_MS, &exitCode);
            TEST_CHECK(stats, executed && exitCode == TEST_INJECT_EXIT_CODE,
                "PoolPartyTpDirectInject payload executes in sample target worker (exit code matches)");
        }
        TestCleanupTarget(&pi);
    }
}
