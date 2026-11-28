#pragma once

/*
 * 定义全局常量、公共头文件与全局宏
 */

#include "WinTypes.h"
#include "WinApi.h"

/* ==================== 状态检查与伪句柄宏 ==================== */

/** @brief 判断 NTSTATUS 是否表示成功（非负值） */
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

/** @brief 获取当前进程伪句柄 */
#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)

/** @brief 获取当前线程伪句柄 */
#define NtCurrentThread()  ((HANDLE)(LONG_PTR)-2)
