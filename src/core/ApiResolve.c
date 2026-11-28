#include "Common.h"
#include "Globals.h"
#include "Memory.h"
#include "PEBWalk.h"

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

static USHORT AnsiStrLen(PCSTR str) {
    USHORT len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}

static USHORT WideStrLen(PCWSTR str) {
    USHORT len = 0;
    while (str[len] != L'\0') {
        len++;
    }
    return len;
}

static PVOID ResolveSingleApi(HMODULE moduleBase, PCSTR name) {
    PVOID addr = GetFuncAddrByName(moduleBase, name);
    if (addr) {
        return addr;
    }

    /* 导出转发（如 advapi32!SystemFunction032）回退使用 LdrGetProcedureAddress */
    if (API.LdrGetProcedureAddress) {
        USHORT len = AnsiStrLen(name);
        ANSI_STRING procName = { len, (USHORT)(len + 1), (PCHAR)name };
        if (NT_SUCCESS(API.LdrGetProcedureAddress(moduleBase, &procName, 0, &addr))) {
            return addr;
        }
    }

    return NULL;
}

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

bool ApiInit(VOID) {
    PLIInit();

    for (API_MODULE_ID mod = 0; mod < MOD_COUNT; mod++) {
        if (!ResolveModuleApis(mod)) {
            return false;
        }
    }

    return true;
}
