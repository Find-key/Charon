#pragma once

#include "WinTypes.h"

/* ==================== 间接系统调用与 SSN 解析接口 ==================== */

/**
 * @brief 在 ntdll 中定位可用的 syscall; ret 指令地址并写入 SyscallAddress
 */
VOID SysInit(VOID);

/**
 * @brief 解析系统调用函数对应的系统调用号（SSN）
 *
 * @details 优先直接匹配存根字节序；若函数已被 Hook，则尝试通过邻近存根推算。
 *
 * @param[in]   funcaddr  ntdll 中 Nt/Zw 导出函数地址
 * @param[out]  ssn       接收系统调用号的输出指针
 *
 * @return bool  解析成功返回 true，失败返回 false
 */
bool GetSSN(PVOID funcaddr, PWORD ssn);

/**
 * @brief 通过直接匹配未 Hook 的 mov r10, rcx; mov eax, <ssn> 指令提取 SSN
 *
 * @param[in]   funcaddr  目标系统调用函数起始地址
 * @param[out]  ssn       接收系统调用号的输出指针
 *
 * @return bool  匹配成功返回 true，否则返回 false
 */
bool MatchSSN(PVOID funcaddr, PWORD ssn);

/**
 * @brief 当目标存根被 Hook 时，按 32 字节步长扫描邻近存根推算 SSN
 *
 * @param[in]   funcaddr  目标系统调用函数起始地址
 * @param[out]  ssn       接收推算系统调用号的输出指针
 *
 * @return bool  推算成功返回 true，否则返回 false
 */
bool CalculateSSN(PVOID funcaddr, PWORD ssn);
