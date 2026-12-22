#include "SelfTest.h"
#include "InjectProbe.h"
#include "Common.h"
#include "NativeUtils.h"
#include "StackSpoof.h"
#include "Syscalls.h"
#include <generated/BuildConfig.h>

#include <stdio.h>

typedef struct _TEST_SUITE_ENTRY {
    PCSTR Name;
    VOID (*Run)(TEST_STATS* stats);
} TEST_SUITE_ENTRY;

static const TEST_SUITE_ENTRY g_TestSuites[] = {
    { "api",      TestApiResolve },
    { "peb",      TestPebWalk },
    { "memory",   TestMemory },
    { "evasion",  TestEvasion },
    { "syscalls", TestSyscalls },
    { "inject",   TestInject },
};

static bool SelfTestInit(VOID) {
    if (!ApiInit()) {
        fprintf(stderr, "CharonSelfTest: ApiInit() failed\n");
        return false;
    }

#if CHARON_USE_INDIRECT_SYSCALL
    if (!SysInit()) {
        fprintf(stderr, "CharonSelfTest: SysInit() failed\n");
        return false;
    }
#endif

    if (!InitSpoofConfig()) {
        fprintf(stderr, "CharonSelfTest: InitSpoofConfig() failed\n");
        return false;
    }

    return true;
}

static PCSTR ParseRequestedSuite(int argc, char** argv) {
    if (argc <= 1) {
        return NULL;
    }
    if (CmpStrs(argv[1], "--suite") && argc >= 3) {
        return argv[2];
    }
    return argv[1];
}

/* 退出码：0=通过/部分跳过，1=存在失败，2=未执行有效检查 */
static int PrintSummary(const TEST_STATS* stats) {
    printf("Summary: Passed=%lu, Failed=%lu, Skipped=%lu\n",
        (unsigned long)stats->Passed,
        (unsigned long)stats->Failed,
        (unsigned long)stats->Skipped);
    if (stats->Failed > 0) {
        return 1;
    }
    return (stats->Passed == 0) ? 2 : 0;
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);

    if (!SelfTestInit()) {
        return 1;
    }

    if (argc > 1 && CmpStrs(argv[1], "--sample-target")) {
        return RunInjectSampleTarget();
    }

    PCSTR  filter = ParseRequestedSuite(argc, argv);
    SIZE_T suiteCount = sizeof(g_TestSuites) / sizeof(g_TestSuites[0]);

    if (filter && CmpStrs(filter, "--list")) {
        printf("Available suites:");
        for (SIZE_T i = 0; i < suiteCount; i++) {
            printf(" %s", g_TestSuites[i].Name);
        }
        printf("\n");
        return 0;
    }

    TEST_STATS stats = { 0 };
    SIZE_T     ranSuites = 0;
    for (SIZE_T i = 0; i < suiteCount; i++) {
        if (!filter || CmpStrsIgnCase(filter, g_TestSuites[i].Name)) {
            g_TestSuites[i].Run(&stats);
            ranSuites++;
        }
    }

    if (filter && ranSuites == 0) {
        fprintf(stderr, "CharonSelfTest: unknown suite '%s' (use --list to view suites)\n", filter);
        return 1;
    }

    return PrintSummary(&stats);
}
