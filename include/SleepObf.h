#pragma once

#include "WinTypes.h"

/* ==================== 睡眠混淆接口 ==================== */

/**
 * @brief 通过计时器队列与 NtContinue 执行 .text 节加密休眠
 *
 * @details 先将 .text 节改为可读写并使用 SystemFunction032（RC4）加密，
 *          休眠指定毫秒后解密并恢复可执行权限，最后触发唤醒事件。
 *
 * @param[in]  time  休眠时长（毫秒，小于 100 时直接返回）
 */
VOID SleepObf(DWORD time);
