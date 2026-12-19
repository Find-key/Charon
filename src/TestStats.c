#include "TestStats.h"

#include <stdarg.h>
#include <stdio.h>

/** @brief 安全追加格式化文本到固定大小缓冲区，截断后不再推进有效长度 */
static bool AppendFmt(char* buf, SIZE_T bufSize, SIZE_T* offset, int* totalNeeded, const char* fmt, ...) {
    if (!buf || bufSize == 0 || !offset || !totalNeeded) {
        return false;
    }

    SIZE_T avail = (*offset < bufSize) ? (bufSize - *offset) : 0;
    char*  dst = (avail > 0) ? (buf + *offset) : NULL;

    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(dst, avail, fmt, args);
    va_end(args);

    if (written < 0) {
        return false;
    }

    *totalNeeded += written;
    if (avail > 0) {
        SIZE_T advance = ((SIZE_T)written < avail) ? (SIZE_T)written : (avail - 1);
        *offset += advance;
    }
    return true;
}

VOID TestRecordResult(TEST_STATS* stats, TEST_RESULT result, PCSTR name, PCSTR reason) {
    if (!stats) {
        return;
    }

    PCSTR label = (name && name[0] != '\0') ? name : "(unnamed)";

    switch (result) {
    case TEST_RESULT_PASS:
        stats->Passed++;
        if (!stats->Quiet) {
            printf("[PASS] %s\n", label);
        }
        break;
    case TEST_RESULT_FAIL:
        stats->Failed++;
        if (stats->FailedNameCount < TEST_MAX_FAILED_NAMES) {
            stats->FailedNames[stats->FailedNameCount++] = label;
        } else {
            stats->FailedNameOverflow++;
        }
        if (!stats->Quiet) {
            printf("[FAIL] %s\n", label);
        }
        break;
    case TEST_RESULT_SKIP:
        stats->Skipped++;
        if (!stats->Quiet) {
            if (reason && reason[0] != '\0') {
                printf("[SKIP] %s (%s)\n", label, reason);
            } else {
                printf("[SKIP] %s\n", label);
            }
        }
        break;
    default:
        /* 未知状态不计为通过，按跳过计入并保留原因 */
        stats->Skipped++;
        if (!stats->Quiet) {
            printf("[SKIP] %s (invalid test result status)\n", label);
        }
        break;
    }
}

VOID TestRecord(TEST_STATS* stats, bool passed, PCSTR name) {
    TestRecordResult(stats, passed ? TEST_RESULT_PASS : TEST_RESULT_FAIL, name, NULL);
}

VOID TestSkip(TEST_STATS* stats, PCSTR name, PCSTR reason) {
    TestRecordResult(stats, TEST_RESULT_SKIP, name, reason);
}

TEST_SUMMARY_STATUS TestClassifySummary(const TEST_STATS* stats) {
    if (!stats) {
        return TEST_SUMMARY_ALL_SKIPPED;
    }
    if (stats->Failed > 0) {
        return TEST_SUMMARY_FAILED;
    }
    if (stats->Passed == 0) {
        return TEST_SUMMARY_ALL_SKIPPED;
    }
    if (stats->Skipped > 0) {
        return TEST_SUMMARY_PARTIAL_SKIPPED;
    }
    return TEST_SUMMARY_ALL_PASSED;
}

int TestExitCode(const TEST_STATS* stats) {
    switch (TestClassifySummary(stats)) {
    case TEST_SUMMARY_ALL_PASSED:
    case TEST_SUMMARY_PARTIAL_SKIPPED:
        return 0;
    case TEST_SUMMARY_FAILED:
        return 1;
    case TEST_SUMMARY_ALL_SKIPPED:
    default:
        return 2;
    }
}

int TestFormatSummary(const TEST_STATS* stats, char* buf, SIZE_T bufSize) {
    if (!stats || !buf || bufSize == 0) {
        return -1;
    }

    buf[0] = '\0';
    SIZE_T offset = 0;
    int    total = 0;

    if (!AppendFmt(buf, bufSize, &offset, &total,
            "Summary: Passed=%lu, Failed=%lu, Skipped=%lu\n",
            (unsigned long)stats->Passed,
            (unsigned long)stats->Failed,
            (unsigned long)stats->Skipped)) {
        return -1;
    }

    if (!AppendFmt(buf, bufSize, &offset, &total,
            "Required suites: ApiResolve, PEBWalk, Memory & StackSpoof (12-arg skipped if GadFrameSize < 0x68), Syscalls (indirect checks required when invoke=syscall), Inject boundaries\n"
            "Optional/skipped: SleepObf Ekko/Foliage cycles (modifies own .text RW/RX)\n")) {
        return -1;
    }

    if (stats->Failed > 0) {
        if (!AppendFmt(buf, bufSize, &offset, &total,
                "Failed checks (%lu):\n",
                (unsigned long)stats->Failed)) {
            return -1;
        }
        for (DWORD i = 0; i < stats->FailedNameCount; i++) {
            PCSTR failName = stats->FailedNames[i] ? stats->FailedNames[i] : "(unnamed)";
            if (!AppendFmt(buf, bufSize, &offset, &total, "  - %s\n", failName)) {
                return -1;
            }
        }
        if (stats->FailedNameOverflow > 0) {
            if (!AppendFmt(buf, bufSize, &offset, &total,
                    "  ... (+%lu more)\n",
                    (unsigned long)stats->FailedNameOverflow)) {
                return -1;
            }
        }
    }

    TEST_SUMMARY_STATUS status = TestClassifySummary(stats);
    switch (status) {
    case TEST_SUMMARY_ALL_PASSED:
        if (!AppendFmt(buf, bufSize, &offset, &total,
                "SELFTEST: PASSED (all checks passed)\n")) {
            return -1;
        }
        break;
    case TEST_SUMMARY_PARTIAL_SKIPPED:
        if (!AppendFmt(buf, bufSize, &offset, &total,
                "SELFTEST: PARTIAL (executed checks passed, %lu skipped)\n",
                (unsigned long)stats->Skipped)) {
            return -1;
        }
        break;
    case TEST_SUMMARY_ALL_SKIPPED:
        if (!AppendFmt(buf, bufSize, &offset, &total,
                "SELFTEST: NO_CHECKS_RUN (0 effective checks executed, %lu skipped)\n",
                (unsigned long)stats->Skipped)) {
            return -1;
        }
        break;
    case TEST_SUMMARY_FAILED:
    default:
        if (!AppendFmt(buf, bufSize, &offset, &total,
                "SELFTEST: FAILED (%lu failed, %lu passed, %lu skipped)\n",
                (unsigned long)stats->Failed,
                (unsigned long)stats->Passed,
                (unsigned long)stats->Skipped)) {
            return -1;
        }
        break;
    }

    return total;
}

int TestPrintSummary(const TEST_STATS* stats) {
    char summary[4096];
    if (TestFormatSummary(stats, summary, sizeof(summary)) >= 0) {
        fputs(summary, stdout);
    } else {
        fputs("SELFTEST: FAILED (failed to format summary)\n", stdout);
        return 1;
    }
    return TestExitCode(stats);
}
