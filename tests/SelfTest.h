#pragma once

#include "WinTypes.h"

#include <stdio.h>

typedef struct _TEST_STATS {
    DWORD Passed;
    DWORD Failed;
    DWORD Skipped;
} TEST_STATS;

static inline VOID TestRecord(TEST_STATS* stats, bool passed, PCSTR name) {
    if (passed) {
        stats->Passed++;
        printf("[PASS] %s\n", name);
    } else {
        stats->Failed++;
        printf("[FAIL] %s\n", name);
    }
}

static inline VOID TestSkip(TEST_STATS* stats, PCSTR name, PCSTR reason) {
    stats->Skipped++;
    if (reason && reason[0] != '\0') {
        printf("[SKIP] %s (%s)\n", name, reason);
    } else {
        printf("[SKIP] %s\n", name);
    }
}

#define TEST_CHECK(stats, cond, name)  TestRecord((stats), (bool)(cond), (name))
#define TEST_SKIP(stats, name, reason) TestSkip((stats), (name), (reason))

VOID TestApiResolve(TEST_STATS* stats);
VOID TestPebWalk(TEST_STATS* stats);
VOID TestMemory(TEST_STATS* stats);
VOID TestEvasion(TEST_STATS* stats);
VOID TestSyscalls(TEST_STATS* stats);
VOID TestInject(TEST_STATS* stats);
