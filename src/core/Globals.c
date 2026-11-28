#include "Globals.h"

/* ==================== 全局运行时状态定义 ==================== */

WIN_API     API = { 0 };
PVOID       ImageAddress = NULL;
SIZE_T      ImageSize = 0;
SectionInfo Text = { 0 };

HMODULE     g_Modules[MOD_COUNT] = { 0 };

PBYTE       SyscallAddress = NULL;
