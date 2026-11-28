#pragma once

#include "Common.h"
#include "PEBWalk.h"

/* ==================== 全局状态与模块句柄 ==================== */

extern WIN_API     API;          /* 动态解析得到的系统 API 函数指针表 */
extern PVOID       ImageAddress; /* 当前进程主映像基址（来自 PEB->ImageBaseAddress） */
extern SIZE_T      ImageSize;    /* 当前进程主映像大小（SizeOfImage） */
extern SectionInfo Text;         /* 当前进程主映像 .text 节范围 */

extern HMODULE     g_Modules[MOD_COUNT]; /* 已加载的核心系统模块基址表 */
#define pNtdll     (g_Modules[MOD_NTDLL])
#define pKernel32  (g_Modules[MOD_KERNEL32])
#define pAdvapi32  (g_Modules[MOD_ADVAPI32])

extern PBYTE       SyscallAddress; /* ntdll 中可用的 syscall; ret 指令地址 */
