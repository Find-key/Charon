#pragma once

#include "WinTypes.h"

/* ==================== 无 CRT 字符串与哈希接口 ==================== */

/**
 * @brief 忽略大小写比较两个 ANSI 字符串
 *
 * @param[in]  str1  第一个以 '\0' 结尾的 ANSI 字符串
 * @param[in]  str2  第二个以 '\0' 结尾的 ANSI 字符串
 *
 * @return bool  相等返回 true，否则返回 false
 */
bool CmpStrsIgnCase(PCSTR str1, PCSTR str2);

/**
 * @brief 忽略大小写比较 ANSI 字符串与 UTF-16LE 宽字符串
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 * @param[in]  uni  以 L'\0' 结尾的宽字符串
 *
 * @return bool  相等返回 true，否则返回 false
 */
bool CmpStrAndUniIgnCase(PCSTR str, PCWSTR uni);

/**
 * @brief 计算 ANSI 字符串的 DJB2 哈希值（区分大小写）
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 *
 * @return DWORD64  64 位 DJB2 哈希值
 */
DWORD64 Hash(PCSTR str);

/**
 * @brief 计算 UTF-16LE 宽字符串的 DJB2 哈希值（区分大小写）
 *
 * @param[in]  str  以 L'\0' 结尾的宽字符串
 *
 * @return DWORD64  64 位 DJB2 哈希值
 */
DWORD64 HashUni(PCWSTR str);
