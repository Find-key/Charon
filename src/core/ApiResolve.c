#include "WinApi.h"
#include "Globals.h"
#include "Memory.h"
#include "PEBWalk.h"
#include "generated/BuildConfig.h"
#if CHARON_USE_HASH_API || CHARON_USE_HASH_MODULE || CHARON_OBFUSCATE_MODULE_NAMES
#include "generated/ApiHashes.h"
#endif

/* ==================== 模块与 API 描述表 ==================== */

typedef struct _API_MODULE_INFO {
#if CHARON_USE_HASH_MODULE
    DWORD64 NameHash;
#else
    PCSTR   AnsiName;
#endif
#if CHARON_OBFUSCATE_MODULE_NAMES
    USHORT  WideLen;
    WCHAR   EncWideName[CHARON_MAX_MOD_WLEN];
#else
    PCWSTR  WideName;
#endif
} API_MODULE_INFO;

typedef struct _API_DESCRIPTOR {
    API_MODULE_ID Module;
#if CHARON_USE_HASH_API
    DWORD64       Hash;
#else
    PCSTR         Name;
#endif
    SIZE_T        Offset;
} API_DESCRIPTOR;

#if CHARON_USE_HASH_MODULE && CHARON_OBFUSCATE_MODULE_NAMES
#define CHARON_MOD_ENTRY(id, ansi, wide) \
    { CHARON_MOD_HASH_##id, CHARON_MOD_WLEN_##id, CHARON_MOD_WENC_##id }
#elif CHARON_USE_HASH_MODULE && !CHARON_OBFUSCATE_MODULE_NAMES
#define CHARON_MOD_ENTRY(id, ansi, wide) \
    { CHARON_MOD_HASH_##id, wide }
#elif !CHARON_USE_HASH_MODULE && CHARON_OBFUSCATE_MODULE_NAMES
#define CHARON_MOD_ENTRY(id, ansi, wide) \
    { ansi, CHARON_MOD_WLEN_##id, CHARON_MOD_WENC_##id }
#else
#define CHARON_MOD_ENTRY(id, ansi, wide) \
    { ansi, wide }
#endif

static const API_MODULE_INFO g_ModuleInfos[MOD_COUNT] = {
    [MOD_NTDLL]    = CHARON_MOD_ENTRY(NTDLL,    "ntdll.dll",    L"ntdll.dll"),
    [MOD_KERNEL32] = CHARON_MOD_ENTRY(KERNEL32, "kernel32.dll", L"kernel32.dll"),
    [MOD_ADVAPI32] = CHARON_MOD_ENTRY(ADVAPI32, "advapi32.dll", L"advapi32.dll"),
};

#undef CHARON_MOD_ENTRY

static const API_DESCRIPTOR g_ApiTable[] = {
#if CHARON_USE_HASH_API
#define API_ENTRY(mod, ret, cc, name, args) \
    { mod, CHARON_HASH_##name, offsetof(WIN_API, name) },
#else
#define API_ENTRY(mod, ret, cc, name, args) \
    { mod, #name, offsetof(WIN_API, name) },
#endif
#include "ApiTable.def"
#undef API_ENTRY
};

/* ==================== 内部辅助函数 ==================== */

#if !CHARON_USE_HASH_API
/** @brief 计算以 '\0' 结尾的 ANSI 字符串字符数 */
static USHORT AnsiStrLen(PCSTR str) {
    USHORT len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}
#endif

#if !CHARON_OBFUSCATE_MODULE_NAMES
/** @brief 计算以 L'\0' 结尾的宽字符串字符数 */
static USHORT WideStrLen(PCWSTR str) {
    USHORT len = 0;
    while (str[len] != L'\0') {
        len++;
    }
    return len;
}
#endif

/** @brief 根据编译期配置按 Hash 或 Name 解析单个 API */
static PVOID ResolveSingleApi(HMODULE moduleBase, const API_DESCRIPTOR* desc) {
#if CHARON_USE_HASH_API
    return GetFuncAddrByHash(moduleBase, desc->Hash);
#else
    PVOID addr = GetFuncAddrByName(moduleBase, desc->Name);
    if (addr) {
        return addr;
    }

    /* 若手写 EAT 解析未命中，回退使用 ntdll!LdrGetProcedureAddress */
    if (API.LdrGetProcedureAddress) {
        USHORT      len = AnsiStrLen(desc->Name);
        ANSI_STRING procName = { len, (USHORT)(len + 1), (PCHAR)desc->Name };
        if (NT_SUCCESS(API.LdrGetProcedureAddress(moduleBase, &procName, 0, &addr))) {
            return addr;
        }
    }

    return NULL;
#endif
}

/** @brief 确保目标模块已载入进程空间并缓存其基址到 g_Modules */
static bool EnsureModuleLoaded(API_MODULE_ID mod) {
    if (g_Modules[mod]) {
        return true;
    }

#if CHARON_USE_HASH_MODULE
    g_Modules[mod] = GetDLLBaseAddrByHash(g_ModuleInfos[mod].NameHash);
#else
    g_Modules[mod] = GetDLLBaseAddrByName(g_ModuleInfos[mod].AnsiName);
#endif
    if (g_Modules[mod]) {
        return true;
    }

    if (API.LdrLoadDll) {
#if CHARON_OBFUSCATE_MODULE_NAMES
        if (g_ModuleInfos[mod].WideLen == 0 || g_ModuleInfos[mod].WideLen > CHARON_MAX_MOD_WLEN) {
            return false;
        }

        WCHAR  wideBuf[CHARON_MAX_MOD_WLEN + 1];
        USHORT len = g_ModuleInfos[mod].WideLen;
        for (USHORT i = 0; i < len; i++) {
            wideBuf[i] = g_ModuleInfos[mod].EncWideName[i] ^ CHARON_MOD_MASK(mod, i);
        }
        wideBuf[len] = L'\0';

        UNICODE_STRING dllName = {
            (USHORT)(len * sizeof(WCHAR)),
            (USHORT)((len + 1) * sizeof(WCHAR)),
            wideBuf
        };
        NTSTATUS status = API.LdrLoadDll(NULL, NULL, &dllName, (PVOID*)&g_Modules[mod]);

        /* 及时擦除栈上临时解码的模块名称 */
        volatile WCHAR* scrub = wideBuf;
        for (USHORT i = 0; i <= len; i++) {
            scrub[i] = L'\0';
        }

        if (NT_SUCCESS(status)) {
            return g_Modules[mod] != NULL;
        }
#else
        USHORT         len = WideStrLen(g_ModuleInfos[mod].WideName);
        UNICODE_STRING dllName = {
            (USHORT)(len * sizeof(WCHAR)),
            (USHORT)((len + 1) * sizeof(WCHAR)),
            (PWSTR)g_ModuleInfos[mod].WideName
        };
        if (NT_SUCCESS(API.LdrLoadDll(NULL, NULL, &dllName, (PVOID*)&g_Modules[mod]))) {
            return g_Modules[mod] != NULL;
        }
#endif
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

        PVOID addr = ResolveSingleApi(g_Modules[mod], &g_ApiTable[i]);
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
            /* 失败时清理已部分写入的全局状态，避免调用方误用半初始化表 */
            volatile BYTE* apiBytes = (volatile BYTE*)&API;
            for (SIZE_T i = 0; i < sizeof(API); i++) {
                apiBytes[i] = 0;
            }
            for (API_MODULE_ID m = 0; m < MOD_COUNT; m++) {
                g_Modules[m] = NULL;
            }
            return false;
        }
    }

    return true;
}
