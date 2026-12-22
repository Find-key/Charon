#include "SelfTest.h"
#include "Globals.h"
#include "NativeUtils.h"
#include "PEBWalk.h"
#include <generated/ApiHashes.h>
#include <generated/BuildConfig.h>

#include <stdio.h>

VOID TestApiResolve(TEST_STATS* stats) {
    printf("=== ApiResolve (invoke=%s, api=%s, mod=%s, sec=%s, sys=%s, obfMod=%s, algo=%s) ===\n",
        CHARON_INVOKE_MODE_NAME,
        CHARON_USE_HASH_API ? "hash" : "name",
        CHARON_USE_HASH_MODULE ? "hash" : "name",
        CHARON_USE_HASH_SECTION ? "hash" : "name",
        CHARON_USE_HASH_SYSCALL ? "hash" : "name",
        CHARON_OBFUSCATE_MODULE_NAMES ? "on" : "off",
        CHARON_HASH_ALGO_NAME);
    TEST_CHECK(stats, pNtdll != NULL, "Module base: ntdll.dll");
    TEST_CHECK(stats, pKernel32 != NULL, "Module base: kernel32.dll");
    TEST_CHECK(stats, pAdvapi32 != NULL, "Module base: advapi32.dll");
    TEST_CHECK(stats, Text.addr != NULL && Text.size > 0, "Main image .text section resolved");
    TEST_CHECK(stats, API.LdrLoadDll != NULL, "API.LdrLoadDll resolved");
    TEST_CHECK(stats, API.LdrGetProcedureAddress != NULL, "API.LdrGetProcedureAddress resolved");
    TEST_CHECK(stats, API.SystemFunction032 != NULL, "API.SystemFunction032 resolved");

    const PVOID* slots = (const PVOID*)&API;
    SIZE_T       slotCount = sizeof(WIN_API) / sizeof(PVOID);
    bool         allResolved = true;
    for (SIZE_T i = 0; i < slotCount; i++) {
        if (slots[i] == NULL) {
            allResolved = false;
            break;
        }
    }
    TEST_CHECK(stats, allResolved, "All WIN_API slots non-NULL");
}

VOID TestPebWalk(TEST_STATS* stats) {
    printf("=== PEBWalk & Forwarders ===\n");

    TEST_CHECK(stats,
        Hash("NtAllocateVirtualMemory") == CHARON_HASH_NtAllocateVirtualMemory &&
        HashUni(L"KERNEL32.DLL") == CHARON_MOD_HASH_KERNEL32 &&
        HashIgnCaseN(".TEXT", 8) == CHARON_HASH_SEC_TEXT,
        "Compile-time vs runtime hash consistency");
    TEST_CHECK(stats,
        Hash(NULL) == 0 && HashUni(NULL) == 0 && HashIgnCaseN(NULL, 8) == 0,
        "Boundary: NULL hash input returns 0");

    TEST_CHECK(stats, GetDLLBaseAddrByHash(HashUni(L"ntdll.dll")) == pNtdll,
        "GetDLLBaseAddrByHash(ntdll.dll)");
    TEST_CHECK(stats,
        GetDLLBaseAddrByHash(HashUni(L"kernel32.dll")) == pKernel32 &&
        GetDLLBaseAddrByHash(HashUni(L"KERNEL32.DLL")) == pKernel32,
        "GetDLLBaseAddrByHash(kernel32.dll) case-insensitive");
    TEST_CHECK(stats, GetDLLBaseAddrByHash(HashUni(L"advapi32.dll")) == pAdvapi32,
        "GetDLLBaseAddrByHash(advapi32.dll)");
    TEST_CHECK(stats, GetDLLBaseAddrByHash(0) == NULL, "Boundary: DLL hash 0 returns NULL");

    SectionInfo secByName = { 0 };
    SectionInfo secByHash = { 0 };
    TEST_CHECK(stats,
        GetSectionAddrByName(pNtdll, ".text", &secByName) &&
        GetSectionAddrByHash(pNtdll, Hash(".text"), &secByHash) &&
        secByName.addr == secByHash.addr && secByName.size == secByHash.size,
        "ntdll .text section name == hash");
    TEST_CHECK(stats,
        !GetSectionAddrByHash(NULL, Hash(".text"), &secByHash) &&
        !GetSectionAddrByHash(pNtdll, 0, &secByHash),
        "Boundary: GetSectionAddrByHash invalid input returns false");

    PVOID ntReadByName = GetFuncAddrByName(pNtdll, "NtReadFile");
    PVOID ntReadByHash = GetFuncAddrByHash(pNtdll, Hash("NtReadFile"));
    TEST_CHECK(stats, ntReadByName != NULL && ntReadByName == ntReadByHash, "ntdll!NtReadFile name == hash");

    PVOID sysFnByName = GetFuncAddrByName(pAdvapi32, "SystemFunction032");
    PVOID sysFnByHash = GetFuncAddrByHash(pAdvapi32, Hash("SystemFunction032"));
    TEST_CHECK(stats,
        sysFnByName != NULL && sysFnByName == (PVOID)API.SystemFunction032 &&
        sysFnByHash == (PVOID)API.SystemFunction032,
        "advapi32!SystemFunction032 forwarder (name & hash)");

    PVOID srwByName = GetFuncAddrByName(pKernel32, "AcquireSRWLockExclusive");
    PVOID srwByHash = GetFuncAddrByHash(pKernel32, Hash("AcquireSRWLockExclusive"));
    TEST_CHECK(stats, srwByName != NULL && srwByName == srwByHash,
        "kernel32!AcquireSRWLockExclusive -> ntdll forwarder");

    PVOID apiSetAddr = GetFuncAddrByName(pKernel32, "AddDllDirectory");
    TEST_CHECK(stats, apiSetAddr != NULL, "kernel32!AddDllDirectory ApiSet forwarder");

    TEST_CHECK(stats, GetFuncAddrByName(NULL, "NtReadFile") == NULL, "Boundary: NULL module returns NULL");
    TEST_CHECK(stats, GetFuncAddrByName(pNtdll, "ntreadfile") == NULL,
        "Boundary: GetFuncAddrByName is case-sensitive");
    TEST_CHECK(stats, GetFuncAddrByName(pNtdll, "CharonNonExistentExport") == NULL,
        "Boundary: missing export returns NULL");
    TEST_CHECK(stats, GetFuncAddrByOrdinal(pNtdll, 0) == NULL, "Boundary: ordinal 0 returns NULL");
}
