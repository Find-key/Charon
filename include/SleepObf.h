#pragma once

#include "WinTypes.h"

/* ==================== 睡眠混淆策略枚举 ==================== */

/** @brief 睡眠混淆实现策略 */
typedef enum _SLEEP_OBF_METHOD {
    SLEEP_OBF_EKKO = 0, /* TimerQueue + RtlCaptureContext + NtContinue */
    SLEEP_OBF_FOLIAGE   /* 挂起工作线程 + NtQueueApcThread + NtContinue */
} SLEEP_OBF_METHOD;

/* ==================== 睡眠混淆接口 ==================== */

/**
 * @brief 按指定策略执行 .text 节加密休眠
 *
 * @details 先将 .text 节改为可读写并使用 SystemFunction032（RC4）加密，
 *          休眠指定毫秒后解密并恢复可执行权限，最后同步唤醒或退出。
 *          调用方需确保休眠期间无其他应用线程正在执行主映像 .text。
 *
 * @param[in]  time    休眠时长（毫秒，小于 100 时直接返回 false）
 * @param[in]  method  睡眠混淆策略（SLEEP_OBF_EKKO | SLEEP_OBF_FOLIAGE）
 *
 * @return bool  休眠流程完整同步结束返回 true；参数非法或任一阶段失败返回 false
 */
bool SleepObf(DWORD time, SLEEP_OBF_METHOD method);
