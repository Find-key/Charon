#include "SelfTest.h"
#include "Memory.h"

#include <stdio.h>

VOID TestMemory(TEST_STATS* stats) {
    printf("=== Memory ===\n");

    PVOID mem = MemAlloc(4096);
    TEST_CHECK(stats, mem != NULL, "MemAlloc(4096)");

    if (mem) {
        static const BYTE pattern[8] = { 0x43, 0x68, 0x61, 0x72, 0x6F, 0x6E, 0x30, 0x31 };
        MemCopy(mem, pattern, sizeof(pattern));

        bool match = true;
        for (SIZE_T i = 0; i < sizeof(pattern); i++) {
            if (((PBYTE)mem)[i] != pattern[i]) {
                match = false;
                break;
            }
        }
        TEST_CHECK(stats, match, "MemCopy data integrity");
        TEST_CHECK(stats, MemChg(mem, 4096, PAGE_READWRITE), "MemChg(PAGE_READWRITE)");
        TEST_CHECK(stats, MemFree(&mem) && mem == NULL, "MemFree releases memory and zeroes pointer");
    }
    TEST_CHECK(stats, !MemFree(NULL) && !MemFree(&mem), "Boundary: MemFree rejects NULL and already-freed pointer");
}
