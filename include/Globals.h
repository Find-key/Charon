#pragma once

#include "Common.h"
#include "PEBWalk.h"

extern WIN_API     API;
extern PVOID       ImageAddress;
extern SIZE_T      ImageSize;
extern SectionInfo Text;

extern HMODULE     g_Modules[MOD_COUNT];
#define pNtdll     (g_Modules[MOD_NTDLL])
#define pKernel32  (g_Modules[MOD_KERNEL32])
#define pAdvapi32  (g_Modules[MOD_ADVAPI32])

extern PBYTE       NtAddress;
extern PBYTE       SyscallAddress;
