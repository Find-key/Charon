#pragma once

#include "WinTypes.h"
#include <generated/BuildConfig.h>

/* ==================== 编译期 NT 原语调用分发宏 ==================== */

#if CHARON_USE_INDIRECT_SYSCALL

/** @brief 依据编译期配置将 NT 原语路由至间接系统调用存根 (SysNt*) */
#define CHARON_NT(name) Sys##name

/* ==================== 间接系统调用编号与表定义 ==================== */

/** @brief 无效或未解析的系统调用号哨兵值 */
#define CHARON_INVALID_SSN ((WORD)0xFFFFU)

/** @brief 受管间接系统调用索引（与 SyscallTable.def 严格对齐） */
typedef enum _SYSCALL_ID {
#define SYSCALL_ENTRY(ret, cc, name, args) SYS_##name,
#include "SyscallTable.def"
#undef SYSCALL_ENTRY
    SYS_COUNT
} SYSCALL_ID;

#ifndef CHARON_UNPACK_ARGS
#define CHARON_UNPACK_ARGS(...) __VA_ARGS__
#endif

/* ==================== 间接系统调用存根声明 (SyscallsAsm.S) ==================== */

#define SYSCALL_ENTRY(ret, cc, name, args) \
    ret cc Sys##name(CHARON_UNPACK_ARGS args);
#include "SyscallTable.def"
#undef SYSCALL_ENTRY

/* ==================== 初始化与 SSN 表查询接口 ==================== */

/**
 * @brief 初始化间接系统调用跳板地址（SyscallAddress）并绑定全部受管 SSN
 *
 * @details 优先从 ntdll!ZwCompactKeys 提取干净的 syscall; ret (0F 05 C3) 地址，
 *          未命中时回退扫描 ntdll .text 节；随后为 SyscallTable.def 内全部系统调用解析 SSN。
 *
 * @return bool  跳板地址与全部受管 SSN 均初始化成功返回 true，否则返回 false
 */
bool SysInit(VOID);

/**
 * @brief 查询指定受管系统调用已绑定的 SSN
 *
 * @param[in]  id  受管系统调用枚举索引
 *
 * @return WORD  成功返回对应 SSN，未初始化或索引越界返回 CHARON_INVALID_SSN
 */
WORD GetSyscallSSN(SYSCALL_ID id);

#else

/** @brief 依据编译期配置将 NT 原语路由至动态解析的 WIN_API 表 (API.Nt*) */
#define CHARON_NT(name) (API.name)

#endif

/* ==================== 通用 SSN 解析接口 ==================== */

/**
 * @brief 解析系统调用函数对应的系统调用号（SSN）
 *
 * @details 优先直接匹配存根字节序；若函数已被 Hook，依次尝试邻近存根推算（CalculateSSN）
 *          与 ntdll Zw* 导出地址排序推算（SortSSN）。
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

/**
 * @brief 通过对 ntdll 全部 Zw* 导出函数 RVA 升序排序推算目标存根的 SSN（NR）
 *
 * @details 不依赖存根内部字节序（对全量内联 Hook 免疫），排序后目标 RVA 的 0 起始下标即为 SSN。
 *
 * @param[in]   funcaddr  ntdll 中 Nt/Zw 系统调用函数起始地址
 * @param[out]  ssn       接收推算系统调用号的输出指针
 *
 * @return bool  推算成功返回 true，否则返回 false
 */
bool SortSSN(PVOID funcaddr, PWORD ssn);
