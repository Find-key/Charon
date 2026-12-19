#pragma once

#include "WinTypes.h"

/* ==================== 测试结果与统计类型 ==================== */

#define TEST_MAX_FAILED_NAMES 32

/** @brief 单项测试结果三态（避免把无结果项计为通过） */
typedef enum _TEST_RESULT {
    TEST_RESULT_PASS = 0,
    TEST_RESULT_FAIL = 1,
    TEST_RESULT_SKIP = 2,
} TEST_RESULT;

/** @brief 测试汇总状态分类 */
typedef enum _TEST_SUMMARY_STATUS {
    TEST_SUMMARY_ALL_PASSED = 0,
    TEST_SUMMARY_PARTIAL_SKIPPED = 1,
    TEST_SUMMARY_ALL_SKIPPED = 2,
    TEST_SUMMARY_FAILED = 3,
} TEST_SUMMARY_STATUS;

/** @brief 自测统计结构（保留失败项名称以便汇总展示） */
typedef struct _TEST_STATS {
    DWORD Passed;
    DWORD Failed;
    DWORD Skipped;
    PCSTR FailedNames[TEST_MAX_FAILED_NAMES];
    DWORD FailedNameCount;
    DWORD FailedNameOverflow;
    bool  Quiet; /* 为 true 时仅记录统计与失败名，不逐条打印 */
} TEST_STATS;

/* ==================== 统计记录与汇总接口 ==================== */

/**
 * @brief 按三态结果记录一次测试，确保每项仅计入通过、失败或跳过之一
 */
VOID TestRecordResult(TEST_STATS* stats, TEST_RESULT result, PCSTR name, PCSTR reason);

/**
 * @brief 记录布尔断言结果（true -> PASS，false -> FAIL）
 */
VOID TestRecord(TEST_STATS* stats, bool passed, PCSTR name);

/**
 * @brief 记录被跳过或暂无法独立验证的用例及原因
 */
VOID TestSkip(TEST_STATS* stats, PCSTR name, PCSTR reason);

/**
 * @brief 依据通过/失败/跳过计数判断整体汇总状态
 */
TEST_SUMMARY_STATUS TestClassifySummary(const TEST_STATS* stats);

/**
 * @brief 返回汇总退出码（全部通过或部分跳过为 0，存在失败为 1，未执行有效检查为 2）
 */
int TestExitCode(const TEST_STATS* stats);

/**
 * @brief 将汇总统计、失败名称清单与最终状态写入缓冲区
 *
 * @return int  snprintf 返回的所需字符数（不含结尾 '\0'），参数无效返回 -1
 */
int TestFormatSummary(const TEST_STATS* stats, char* buf, SIZE_T bufSize);

/**
 * @brief 打印测试汇总并返回进程退出码
 */
int TestPrintSummary(const TEST_STATS* stats);
