#include "SelfTest.h"
#include "Common.h"
#include "Globals.h"
#include "PEBWalk.h"
#include "Syscalls.h"
#include <generated/BuildConfig.h>

#include <stdio.h>

VOID TestSyscalls(TEST_STATS* stats) {
    printf("=== Syscalls (invoke=%s) ===\n", CHARON_INVOKE_MODE_NAME);

    WORD  ssn = 0;
    WORD  matchSsn = 0;
    WORD  calcSsn = 0;
    PVOID ntAlloc = GetFuncAddrByName(pNtdll, "NtAllocateVirtualMemory");
    bool  gotSsn = ntAlloc != NULL && GetSSN(ntAlloc, &ssn);

#if CHARON_USE_INDIRECT_SYSCALL
    SectionInfo ntdllText = { 0 };
    bool        gotNtdllText = GetSectionAddrByName(pNtdll, ".text", &ntdllText);
    bool        validGadget = SyscallAddress != NULL &&
                              gotNtdllText &&
                              SyscallAddress >= ntdllText.addr &&
                              SyscallAddress + 3 <= ntdllText.addr + ntdllText.size &&
                              SyscallAddress[0] == 0x0F &&
                              SyscallAddress[1] == 0x05 &&
                              SyscallAddress[2] == 0xC3;
    TEST_CHECK(stats, validGadget, "SyscallAddress initialized to ntdll syscall; ret");

    bool allBound = true;
    for (SIZE_T i = 0; i < SYS_COUNT; i++) {
        if (GetSyscallSSN((SYSCALL_ID)i) == CHARON_INVALID_SSN) {
            allBound = false;
            break;
        }
    }
    TEST_CHECK(stats, allBound, "All managed syscall SSNs bound");

    TEST_CHECK(stats,
        gotSsn && ssn == GetSyscallSSN(SYS_NtAllocateVirtualMemory),
        "GetSSN(NtAllocateVirtualMemory) matches bound SSN");
    TEST_CHECK(stats, GetSyscallSSN(SYS_COUNT) == CHARON_INVALID_SSN, "Boundary: SYS_COUNT returns CHARON_INVALID_SSN");
#else
    TEST_CHECK(stats, SyscallAddress == NULL, "SyscallAddress uninitialized in api mode");
    TEST_CHECK(stats, gotSsn, "GetSSN(NtAllocateVirtualMemory)");
    TEST_SKIP(stats, "Indirect syscall SSN table & trampoline", "CHARON_USE_INDIRECT_SYSCALL=0 (invoke=api)");
#endif

    WORD sortSsn = 0;
    TEST_CHECK(stats,
        ntAlloc != NULL && MatchSSN(ntAlloc, &matchSsn) && CalculateSSN(ntAlloc, &calcSsn) && matchSsn == calcSsn,
        "CalculateSSN neighbor inference matches MatchSSN");
    TEST_CHECK(stats,
        ntAlloc != NULL && SortSSN(ntAlloc, &sortSsn) && sortSsn == matchSsn,
        "SortSSN Zw* RVA ordering matches MatchSSN");

    BYTE hookJmp32[32] = { 0xE9, 0x11, 0x22, 0x33, 0x44 };
    BYTE hookJmp8[32] = { 0xEB, 0x10 };
    BYTE hookIndirect[32] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    BYTE hookTartarus[32] = { 0x4C, 0x8B, 0xD1, 0xE9, 0x11, 0x22, 0x33, 0x44 };
    TEST_CHECK(stats,
        !GetSSN(NULL, &ssn) &&
        !GetSSN(ntAlloc, NULL) &&
        !MatchSSN(NULL, &ssn) &&
        !CalculateSSN(NULL, &ssn) &&
        !SortSSN(NULL, &ssn) &&
        !SortSSN(ntAlloc, NULL) &&
        !SortSSN(hookJmp32, &ssn) &&
        !MatchSSN(hookJmp32, &ssn) &&
        !MatchSSN(hookJmp8, &ssn) &&
        !MatchSSN(hookIndirect, &ssn) &&
        !MatchSSN(hookTartarus, &ssn) &&
        !CalculateSSN(hookJmp32, &ssn),
        "Boundary: invalid SSN inputs, hooks, and out-of-section rejected");

    PVOID    baseAddr = NULL;
    SIZE_T   regionSize = 4096;
    ULONG    oldProtect = 0;
    SIZE_T   freeSize = 0;
    NTSTATUS allocStatus = CHARON_NT(NtAllocateVirtualMemory)(
        NtCurrentProcess(), &baseAddr, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    bool memOk = NT_SUCCESS(allocStatus) && baseAddr != NULL;
    if (memOk) {
        ((PBYTE)baseAddr)[0] = 0x5A;
        NTSTATUS protStatus = CHARON_NT(NtProtectVirtualMemory)(
            NtCurrentProcess(), &baseAddr, &regionSize, PAGE_EXECUTE_READ, &oldProtect);
        NTSTATUS freeStatus = CHARON_NT(NtFreeVirtualMemory)(
            NtCurrentProcess(), &baseAddr, &freeSize, MEM_RELEASE);
        memOk = NT_SUCCESS(protStatus) && oldProtect == PAGE_READWRITE && NT_SUCCESS(freeStatus);
    }
    TEST_CHECK(stats, memOk, "CHARON_NT VM lifecycle (Alloc/Protect/Free)");

    HANDLE        hEvent = NULL;
    LARGE_INTEGER zeroTimeout = { 0 };
    NTSTATUS      evtCreate = CHARON_NT(NtCreateEvent)(&hEvent, 0x1F0003, NULL, SynchronizationEvent, FALSE);
    bool          evtOk = NT_SUCCESS(evtCreate) && hEvent != NULL;
    if (evtOk) {
        NTSTATUS evtSigWait = CHARON_NT(NtSignalAndWaitForSingleObject)(hEvent, hEvent, FALSE, &zeroTimeout);
        NTSTATUS evtClose = CHARON_NT(NtClose)(hEvent);
        evtOk = (evtSigWait == 0) && NT_SUCCESS(evtClose);
    }
    TEST_CHECK(stats, evtOk, "CHARON_NT event (Create/SignalAndWait/Close)");

    HANDLE   hThread = NULL;
    NTSTATUS thrStatus = CHARON_NT(NtCreateThreadEx)(
        &hThread,
        THREAD_ALL_ACCESS,
        NULL,
        NtCurrentProcess(),
        (PVOID)API.RtlExitUserThread,
        NULL,
        0,
        0,
        0,
        0,
        NULL);
    bool thrOk = NT_SUCCESS(thrStatus) && hThread != NULL;
    if (thrOk) {
        DWORD    waitRes = API.WaitForSingleObjectEx(hThread, 5000, FALSE);
        NTSTATUS clsRes = CHARON_NT(NtClose)(hThread);
        thrOk = (waitRes == 0) && NT_SUCCESS(clsRes);
    }
    TEST_CHECK(stats, thrOk, "CHARON_NT 11-arg NtCreateThreadEx");
}
