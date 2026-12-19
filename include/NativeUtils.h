#pragma once

#include "WinTypes.h"

/* ==================== 自实现字符串与哈希接口 ==================== */

/**
 * @brief 区分大小写比较两个以 '\0' 结尾的 ANSI 字符串（任一为 NULL 返回 false）
 */
bool CmpStrs(PCSTR str1, PCSTR str2);

/**
 * @brief 忽略 ASCII 大小写比较两个 ANSI 字符串（任一为 NULL 返回 false）
 */
bool CmpStrsIgnCase(PCSTR str1, PCSTR str2);

/**
 * @brief 忽略 ASCII 大小写比较以 '\0' 结尾的 ANSI 字符串与定长字符缓冲（如 PE 8 字节节区名）
 */
bool CmpStrToFixedIgnCase(PCSTR str, PCSTR fixedBuf, SIZE_T fixedLen);

/**
 * @brief 忽略 ASCII 大小写比较 ANSI 字符串与 UTF-16LE 宽字符串（任一为 NULL 返回 false）
 */
bool CmpStrAndUniIgnCase(PCSTR str, PCWSTR uni);

/**
 * @brief 忽略 ASCII 大小写比较 ANSI 字符串与指定字符长度的 UTF-16LE 缓冲（如 UNICODE_STRING）
 */
bool CmpStrAndUniIgnCaseN(PCSTR str, PCWSTR uni, SIZE_T uniCharLen);

/**
 * @brief 计算 ANSI 字符串的哈希值（区分大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 Hash(PCSTR str);

/**
 * @brief 计算 UTF-16LE 宽字符串的哈希值（忽略 ASCII 大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str  以 L'\0' 结尾的宽字符串
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 HashUni(PCWSTR str);

/**
 * @brief 计算定长 UTF-16LE 宽字符缓冲的哈希值（忽略 ASCII 大小写，遇 L'\0' 或到达 charLen 停止）
 */
DWORD64 HashUniLen(PCWSTR str, SIZE_T charLen);

/**
 * @brief 计算定长上限 ANSI 字符串的哈希值（忽略 ASCII 大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str     ANSI 字符串起始地址（如 PE 8 字节节区名）
 * @param[in]  maxLen  最多读取的字节数（遇到 '\0' 提前结束）
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 HashIgnCaseN(PCSTR str, SIZE_T maxLen);
