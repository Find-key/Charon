#include "WinApi.h"
#include "Globals.h"
#include "Memory.h"
#include "PEBWalk.h"

/* ==================== 模块与 API 描述表 ==================== */

typedef struct _API_MODULE_INFO {
    PCSTR  AnsiName;
    PCWSTR WideName;
} API_MODULE_INFO;

typedef struct _API_DESCRIPTOR {
    API_MODULE_ID Module;
    PCSTR         Name;
    SIZE_T        Offset;
} API_DESCRIPTOR;

static const API_MODULE_INFO g_ModuleInfos[MOD_COUNT] = {
    [MOD_NTDLL]    = { "ntdll.dll",    L"ntdll.dll"    },
    [MOD_KERNEL32] = { "kernel32.dll", L"kernel32.dll" },
    [MOD_ADVAPI32] = { "advapi32.dll", L"advapi32.dll" },
};

static const API_DESCRIPTOR g_ApiTable[] = {
#define API_ENTRY(mod, ret, cc, name, args) \
    { mod, #name, offsetof(WIN_API, name) },
#include "ApiTable.def"
#undef API_ENTRY
};

/* ==================== 内部辅助函数 ==================== */

/** @brief 计算以 '\0' 结尾的 ANSI 字符串字符数 */
static USHORT AnsiStrLen(PCSTR str) {
    USHORT len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}

/** @brief 计算以 L'\0' 结尾的宽字符串字符数 */
static USHORT WideStrLen(PCWSTR str) {
    USHORT len = 0;
    while (str[len] != L'\0') {
        len++;
    }
    return len;
}

/** @brief 解析单个 API（优先手写 EAT 遍历与转发，异常场景回退 LdrGetProcedureAddress） */
static PVOID ResolveSingleApi(HMODULE moduleBase, PCSTR name) {
    PVOID addr = GetFuncAddrByName(moduleBase, name);
    if (addr) {
        return addr;
    }

    /* 若手写 EAT 解析未命中，回退使用 ntdll!LdrGetProcedureAddress */
    if (API.LdrGetProcedureAddress) {
        USHORT len = AnsiStrLen(name);
        ANSI_STRING procName = { len, (USHORT)(len + 1), (PCHAR)name };
        if (NT_SUCCESS(API.LdrGetProcedureAddress(moduleBase, &procName, 0, &addr))) {
            return addr;
        }
    }

    return NULL;
}

/** @brief 确保目标模块已载入进程空间并缓存其基址到 g_Modules */
static bool EnsureModuleLoaded(API_MODULE_ID mod) {
    if (g_Modules[mod]) {
        return true;
    }

    g_Modules[mod] = GetDLLBaseAddrByName(g_ModuleInfos[mod].AnsiName);
    if (g_Modules[mod]) {
        return true;
    }

    if (API.LdrLoadDll) {
        USHORT len = WideStrLen(g_ModuleInfos[mod].WideName);
        UNICODE_STRING dllName = {
            (USHORT)(len * sizeof(WCHAR)),
            (USHORT)((len + 1) * sizeof(WCHAR)),
            (PWSTR)g_ModuleInfos[mod].WideName
        };
        if (NT_SUCCESS(API.LdrLoadDll(NULL, NULL, &dllName, (PVOID*)&g_Modules[mod]))) {
            return g_Modules[mod] != NULL;
        }
    }

    return false;
}

/** @brief 加载指定模块并填充属于该模块的全部 WIN_API 字段 */
static bool ResolveModuleApis(API_MODULE_ID mod) {
    if (!EnsureModuleLoaded(mod)) {
        return false;
    }

    SIZE_T count = sizeof(g_ApiTable) / sizeof(g_ApiTable[0]);
    for (SIZE_T i = 0; i < count; i++) {
        if (g_ApiTable[i].Module != mod) {
            continue;
        }

        PVOID addr = ResolveSingleApi(g_Modules[mod], g_ApiTable[i].Name);
        if (!addr) {
            return false;
        }

        MemCopy((PBYTE)&API + g_ApiTable[i].Offset, &addr, sizeof(PVOID));
    }

    return true;
}

/* ==================== 对外接口 ==================== */

/**
 * @brief 初始化 PEB 遍历状态并按模块解析所有动态 API
 *
 * @return bool  全部必需模块与 API 解析成功返回 true，否则返回 false
 */
bool ApiInit(VOID) {
    PLIInit();

    for (API_MODULE_ID mod = 0; mod < MOD_COUNT; mod++) {
        if (!ResolveModuleApis(mod)) {
            return false;
        }
    }

    return true;
}
