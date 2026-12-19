#include "TestStats.h"

#include <stdio.h>
#include <string.h>

typedef enum _FAKE_OUTCOME {
    FAKE_NO_RESULT = 0,
    FAKE_FAIL = 1,
    FAKE_PASS = 2,
} FAKE_OUTCOME;

static VOID RunFakeCheck(TEST_STATS* stats, FAKE_OUTCOME outcome, PCSTR name) {
    switch (outcome) {
    case FAKE_PASS:
        TestRecordResult(stats, TEST_RESULT_PASS, name, NULL);
        break;
    case FAKE_FAIL:
        TestRecordResult(stats, TEST_RESULT_FAIL, name, NULL);
        break;
    case FAKE_NO_RESULT:
    default:
        TestRecordResult(stats, TEST_RESULT_SKIP, name, "no observable result");
        break;
    }
}

static bool Assert(bool cond, PCSTR msg) {
    if (!cond) {
        fprintf(stderr, "[UNIT-FAIL] %s\n", msg);
        return false;
    }
    return true;
}

static bool TestThreeStateStubs(VOID) {
    bool ok = true;

    TEST_STATS sSkip = { .Quiet = true };
    RunFakeCheck(&sSkip, FAKE_NO_RESULT, "stub-no-result");
    ok &= Assert(sSkip.Passed == 0 && sSkip.Failed == 0 && sSkip.Skipped == 1,
        "FAKE_NO_RESULT increments only Skipped once");

    TEST_STATS sFail = { .Quiet = true };
    RunFakeCheck(&sFail, FAKE_FAIL, "stub-fail");
    ok &= Assert(sFail.Passed == 0 && sFail.Failed == 1 && sFail.Skipped == 0,
        "FAKE_FAIL increments only Failed once");
    ok &= Assert(sFail.FailedNameCount == 1 && strcmp(sFail.FailedNames[0], "stub-fail") == 0,
        "FAKE_FAIL records failed check name");

    TEST_STATS sPass = { .Quiet = true };
    RunFakeCheck(&sPass, FAKE_PASS, "stub-pass");
    ok &= Assert(sPass.Passed == 1 && sPass.Failed == 0 && sPass.Skipped == 0,
        "FAKE_PASS increments only Passed once");

    TEST_STATS sAll = { .Quiet = true };
    RunFakeCheck(&sAll, FAKE_NO_RESULT, "combined-skip");
    RunFakeCheck(&sAll, FAKE_FAIL, "combined-fail");
    RunFakeCheck(&sAll, FAKE_PASS, "combined-pass");
    ok &= Assert(sAll.Passed == 1 && sAll.Failed == 1 && sAll.Skipped == 1,
        "Combined three-state run counts each case exactly once");

    TEST_STATS sInvalid = { .Quiet = true };
    TestRecordResult(&sInvalid, (TEST_RESULT)99, "invalid-status", NULL);
    ok &= Assert(sInvalid.Passed == 0 && sInvalid.Failed == 0 && sInvalid.Skipped == 1,
        "Unknown TEST_RESULT never increments Passed");

    return ok;
}

static bool TestSummaryMatrix(VOID) {
    bool ok = true;
    char buf[4096];

    /* Case 1: (3, 0, 0) -> all passed, exit 0 */
    TEST_STATS s1 = { 0 };
    s1.Passed = 3;
    ok &= Assert(TestClassifySummary(&s1) == TEST_SUMMARY_ALL_PASSED, "(3,0,0) classified ALL_PASSED");
    ok &= Assert(TestExitCode(&s1) == 0, "(3,0,0) exit code == 0");
    ok &= Assert(TestFormatSummary(&s1, buf, sizeof(buf)) > 0, "(3,0,0) formatted");
    ok &= Assert(strstr(buf, "SELFTEST: PASSED (all checks passed)") != NULL, "(3,0,0) text says all passed");

    /* Case 2: (2, 0, 1) -> partial skipped, exit 0 */
    TEST_STATS s2 = { 0 };
    s2.Passed = 2;
    s2.Skipped = 1;
    ok &= Assert(TestClassifySummary(&s2) == TEST_SUMMARY_PARTIAL_SKIPPED, "(2,0,1) classified PARTIAL_SKIPPED");
    ok &= Assert(TestExitCode(&s2) == 0, "(2,0,1) exit code == 0");
    ok &= Assert(TestFormatSummary(&s2, buf, sizeof(buf)) > 0, "(2,0,1) formatted");
    ok &= Assert(strstr(buf, "SELFTEST: PARTIAL (executed checks passed, 1 skipped)") != NULL, "(2,0,1) text reports partial + skipped count");
    ok &= Assert(strstr(buf, "all checks passed") == NULL, "(2,0,1) must not claim all checks passed");

    /* Case 3: (0, 0, 3) -> no effective checks executed, never PASSED, exit 2 */
    TEST_STATS s3 = { 0 };
    s3.Skipped = 3;
    ok &= Assert(TestClassifySummary(&s3) == TEST_SUMMARY_ALL_SKIPPED, "(0,0,3) classified ALL_SKIPPED");
    ok &= Assert(TestExitCode(&s3) == 2, "(0,0,3) exit code == 2");
    ok &= Assert(TestFormatSummary(&s3, buf, sizeof(buf)) > 0, "(0,0,3) formatted");
    ok &= Assert(strstr(buf, "SELFTEST: NO_CHECKS_RUN (0 effective checks executed, 3 skipped)") != NULL, "(0,0,3) text reports no effective checks");
    ok &= Assert(strstr(buf, "PASSED") == NULL, "(0,0,3) must not print PASSED");

    /* Case 4: (2, 1, 1) -> failed with count, failed name, exit 1 */
    TEST_STATS s4 = { .Quiet = true };
    TestRecord(&s4, true, "ok-1");
    TestRecord(&s4, true, "ok-2");
    TestRecord(&s4, false, "StubCaseFail");
    TestSkip(&s4, "skip-1", "optional");
    ok &= Assert(s4.Passed == 2 && s4.Failed == 1 && s4.Skipped == 1, "(2,1,1) counts match");
    ok &= Assert(TestClassifySummary(&s4) == TEST_SUMMARY_FAILED, "(2,1,1) classified FAILED");
    ok &= Assert(TestExitCode(&s4) == 1, "(2,1,1) exit code == 1");
    ok &= Assert(TestFormatSummary(&s4, buf, sizeof(buf)) > 0, "(2,1,1) formatted");
    ok &= Assert(strstr(buf, "SELFTEST: FAILED (1 failed, 2 passed, 1 skipped)") != NULL, "(2,1,1) text reports counts");
    ok &= Assert(strstr(buf, "StubCaseFail") != NULL, "(2,1,1) text preserves failed check name");

    /* Case 5: (0, 0, 0) -> no effective checks executed, never PASSED, exit 2 */
    TEST_STATS s5 = { 0 };
    ok &= Assert(TestClassifySummary(&s5) == TEST_SUMMARY_ALL_SKIPPED, "(0,0,0) classified ALL_SKIPPED");
    ok &= Assert(TestExitCode(&s5) == 2, "(0,0,0) exit code == 2");
    ok &= Assert(TestFormatSummary(&s5, buf, sizeof(buf)) > 0, "(0,0,0) formatted");
    ok &= Assert(strstr(buf, "PASSED") == NULL, "(0,0,0) must not print PASSED");

    /* Case 6: Failed name list overflow */
    TEST_STATS s6 = { .Quiet = true };
    for (DWORD i = 0; i < TEST_MAX_FAILED_NAMES + 1; i++) {
        TestRecord(&s6, false, "overflow-fail");
    }
    ok &= Assert(s6.Failed == TEST_MAX_FAILED_NAMES + 1, "overflow keeps exact Failed count");
    ok &= Assert(s6.FailedNameCount == TEST_MAX_FAILED_NAMES, "overflow caps stored names");
    ok &= Assert(s6.FailedNameOverflow == 1, "overflow records dropped name count");
    ok &= Assert(TestFormatSummary(&s6, buf, sizeof(buf)) > 0, "overflow formatted");
    ok &= Assert(strstr(buf, "(+1 more)") != NULL, "overflow text reports remaining failures");

    return ok;
}

int main(void) {
    bool ok = true;
    ok &= TestThreeStateStubs();
    ok &= TestSummaryMatrix();

    if (!ok) {
        fprintf(stderr, "TestStatsUnit: FAILED\n");
        return 1;
    }

    printf("TestStatsUnit: PASSED\n");
    return 0;
}
