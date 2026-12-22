#include "SelfTest.h"
#include "Globals.h"
#include "SleepObf.h"
#include "StackSpoof.h"

#include <stdio.h>

static ULONG_PTR SpoofTestNoArgs(VOID) {
    return 0x12345678ULL;
}

static ULONG_PTR SpoofTestSixArgs(
    ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5, ULONG_PTR p6) {
    return p1 + p2 * 2 + p3 * 3 + p4 * 5 + p5 * 7 + p6 * 11;
}

static ULONG_PTR SpoofTestTwelveArgs(
    ULONG_PTR p1,  ULONG_PTR p2,  ULONG_PTR p3,  ULONG_PTR p4,
    ULONG_PTR p5,  ULONG_PTR p6,  ULONG_PTR p7,  ULONG_PTR p8,
    ULONG_PTR p9,  ULONG_PTR p10, ULONG_PTR p11, ULONG_PTR p12) {
    return p1 + p2 * 2 + p3 * 3 + p4 * 4 +
           p5 * 5 + p6 * 6 + p7 * 7 + p8 * 8 +
           p9 * 9 + p10 * 10 + p11 * 11 + p12 * 12;
}

static ULONG_PTR SpoofTestCaptureStack(PVOID* frames, DWORD maxFrames) {
    return (ULONG_PTR)API.RtlCaptureStackBackTrace(1, maxFrames, frames, NULL);
}

static ULONG_PTR g_RejectSideEffectCount = 0;

static ULONG_PTR SpoofTestRejectTarget(VOID) {
    g_RejectSideEffectCount++;
    return 0xDEADULL;
}

static VOID TestStackSpoof(TEST_STATS* stats) {
    printf("=== StackSpoof ===\n");

    TEST_CHECK(stats, InitSpoofGadget() != NULL, "InitSpoofGadget locates jmp [rbx]");
    bool poolValid = g_SpoofConfig.Frame1PoolCount >= 1 &&
                     g_SpoofConfig.Frame1PoolCount <= CHARON_SPOOF_POOL_SIZE;
    for (DWORD i = 0; i < g_SpoofConfig.Frame1PoolCount && poolValid; i++) {
        if (!g_SpoofConfig.Frame1Pool[i].RetAddr || (g_SpoofConfig.Frame1Pool[i].FrameSize & 0xF) != 8) {
            poolValid = false;
        }
    }
    TEST_CHECK(stats,
        g_SpoofConfig.GadJmpRbx != NULL &&
        g_SpoofConfig.Frame1RetAddr != NULL &&
        g_SpoofConfig.BaseThreadRet != NULL &&
        g_SpoofConfig.RtlThreadRet != NULL &&
        (g_SpoofConfig.GadFrameSize & 0xF) == 8 &&
        (g_SpoofConfig.BaseThreadSize & 0xF) == 8 &&
        (g_SpoofConfig.RtlThreadSize & 0xF) == 8 &&
        g_SpoofConfig.SleepRetGadget != NULL &&
        g_SpoofConfig.SleepFrameSize >= 0x28 &&
        (g_SpoofConfig.SleepFrameSize & 0xF) == 8 &&
        poolValid,
        "InitSpoofConfig resolves aligned Moonwalk frames & pool");

    TEST_CHECK(stats, ShadowCall(NULL, NULL) == 0, "Boundary: ShadowCall(NULL, NULL) returns 0");
    TEST_CHECK(stats, ShadowCall((PVOID)SpoofTestNoArgs, NULL) == 0x12345678ULL, "ShadowCall 0-arg with NULL Parameter");
    g_RejectSideEffectCount = 0;
    Parameter p13 = { 13, { 0 } };
    TEST_CHECK(stats,
        ShadowCall((PVOID)SpoofTestRejectTarget, &p13) == 0 && g_RejectSideEffectCount == 0,
        "Boundary: ShadowCall rejects >12 args without calling target");

    ULONG_PTR sixSum = 0;
    for (ULONG_PTR i = 1; i <= 4; i++) {
        Parameter p6 = { 6, { i, 2, 3, 4, 5, 6 } };
        sixSum += ShadowCall((PVOID)SpoofTestSixArgs, &p6);
    }
    /* 单轮期望：1 + 4 + 9 + 20 + 35 + 66 = 135；4 轮累加 135*4 + (0+1+2+3) = 546 */
    TEST_CHECK(stats, sixSum == 546, "ShadowCall 6-arg & non-volatile rbx preservation");

    if (g_SpoofConfig.GadFrameSize >= 0x68) {
        Parameter p12 = { 12, { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 } };
        /* sum(i^2, i=1..12) = 12 * 13 * 25 / 6 = 650 */
        TEST_CHECK(stats, ShadowCall((PVOID)SpoofTestTwelveArgs, &p12) == 650, "ShadowCall 12-arg stack forwarding");
    } else {
        TEST_SKIP(stats, "ShadowCall 12-arg stack forwarding", "GadFrameSize < 0x68");
    }

    bool unwindAllOk = true;
    for (DWORD round = 0; round < 8; round++) {
        PVOID     captured[8] = { 0 };
        Parameter pCap = { 2, { (ULONG_PTR)captured, 8 } };
        ULONG_PTR capCount = ShadowCall((PVOID)SpoofTestCaptureStack, &pCap);
        bool      inPool = false;
        for (DWORD j = 0; j < g_SpoofConfig.Frame1PoolCount; j++) {
            if (captured[1] == g_SpoofConfig.Frame1Pool[j].RetAddr) {
                inPool = true;
                break;
            }
        }
        if (capCount != 4 ||
            captured[0] != g_SpoofConfig.GadJmpRbx ||
            !inPool ||
            captured[2] != g_SpoofConfig.BaseThreadRet ||
            captured[3] != g_SpoofConfig.RtlThreadRet) {
            unwindAllOk = false;
            break;
        }
    }
    TEST_CHECK(stats, unwindAllOk, "Moonwalk RtlCaptureStackBackTrace clean 4-frame unwind (8 rounds)");
}

static VOID TestSleepObf(TEST_STATS* stats) {
    printf("=== SleepObf ===\n");

    TEST_CHECK(stats, !SleepObf(50, SLEEP_OBF_EKKO), "Boundary: SleepObf(time < 100) returns false");
    TEST_CHECK(stats, !SleepObf(200, (SLEEP_OBF_METHOD)99), "Boundary: SleepObf(invalid method) returns false");
    TEST_SKIP(stats, "ShadowCall(SleepObf, EKKO) 2 cycles",
        "modifies own .text RW/RX; skipped in default self-test");
    TEST_SKIP(stats, "ShadowCall(SleepObf, FOLIAGE) 2 cycles",
        "modifies own .text RW/RX and uses private stack; skipped in default self-test");
}

VOID TestEvasion(TEST_STATS* stats) {
    TestStackSpoof(stats);
    TestSleepObf(stats);
}
