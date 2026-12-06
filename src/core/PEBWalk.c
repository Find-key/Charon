#include "PEBWalk.h"
#include "Globals.h"
#include "NativeUtils.h"
#include "generated/BuildConfig.h"
#if CHARON_USE_HASH_API || CHARON_USE_HASH_MODULE || CHARON_USE_HASH_SECTION
#include "generated/ApiHashes.h"
#endif

#define CHARON_MAX_FORWARD_DEPTH 16
#define CHARON_MAX_DLL_NAME      260

typedef struct _EAT_INFO {
    PBYTE  Base;
    DWORD  EatRva;
    DWORD  EatSize;
    DWORD  OrdinalBase;
    DWORD  NumberOfFunctions;
    DWORD  NumberOfNames;
    PDWORD AddressOfFunctions;
    PDWORD AddressOfNames;
    PWORD  AddressOfNameOrdinals;
} EAT_INFO;

static PBYTE PEBAddress = NULL;
static PBYTE LdrAddress = NULL;
static PBYTE InLoadOrderListHead = NULL;

static PVOID GetFuncAddrByNameImpl(HMODULE dll, PCSTR funcname, DWORD depth);
static PVOID GetFuncAddrByHashImpl(HMODULE dll, DWORD64 hash, DWORD depth);
static PVOID GetFuncAddrByOrdinalImpl(HMODULE dll, ULONG ordinal, DWORD depth);

/**
 * @brief 提取 DLL 导出目录（EAT）的关键表指针与边界信息
 */
static bool GetEatInfo(HMODULE dll, EAT_INFO* eat) {
    if (!dll || !eat) {
        return false;
    }

    PBYTE base = (PBYTE)dll;
    if (*(PWORD)base != 0x5A4D) {
        return false;
    }

    PBYTE ntHeader = *(PDWORD)(base + 0x3C) + base;
    if (*(PDWORD)ntHeader != 0x00004550) {
        return false;
    }

    DWORD eatRva = *(PDWORD)(ntHeader + 0x88);
    DWORD eatSize = *(PDWORD)(ntHeader + 0x8C);
    if (!eatRva || !eatSize) {
        return false;
    }

    PBYTE eatAddr = base + eatRva;
    DWORD funcsRva = *(PDWORD)(eatAddr + 0x1C);
    if (!funcsRva) {
        return false;
    }

    DWORD namesRva = *(PDWORD)(eatAddr + 0x20);
    DWORD ordinalsRva = *(PDWORD)(eatAddr + 0x24);

    eat->Base = base;
    eat->EatRva = eatRva;
    eat->EatSize = eatSize;
    eat->OrdinalBase = *(PDWORD)(eatAddr + 0x10);
    eat->NumberOfFunctions = *(PDWORD)(eatAddr + 0x14);
    eat->NumberOfNames = *(PDWORD)(eatAddr + 0x18);
    eat->AddressOfFunctions = (PDWORD)(funcsRva + base);
    eat->AddressOfNames = namesRva ? (PDWORD)(namesRva + base) : NULL;
    eat->AddressOfNameOrdinals = ordinalsRva ? (PWORD)(ordinalsRva + base) : NULL;
    return true;
}

/**
 * @brief 获取 LdrLoadDll 函数地址（优先复用全局 API 表，未初始化时从 ntdll 解析）
 */
static pfnLdrLoadDll GetLdrLoadDll(VOID) {
    if (API.LdrLoadDll) {
        return API.LdrLoadDll;
    }

#if CHARON_USE_HASH_MODULE
    HMODULE ntdll = pNtdll ? pNtdll : GetDLLBaseAddrByHash(CHARON_MOD_HASH_NTDLL);
#else
    HMODULE ntdll = pNtdll ? pNtdll : GetDLLBaseAddrByName("ntdll.dll");
#endif
    if (!ntdll) {
        return NULL;
    }

#if CHARON_USE_HASH_API
    /* 限制转发深度，防止在 LdrLoadDll 解析路径上触发重入 */
    return (pfnLdrLoadDll)GetFuncAddrByHashImpl(ntdll, CHARON_HASH_LdrLoadDll, CHARON_MAX_FORWARD_DEPTH);
#else
    /* 限制转发深度，防止在 LdrLoadDll 解析路径上触发重入 */
    return (pfnLdrLoadDll)GetFuncAddrByNameImpl(ntdll, "LdrLoadDll", CHARON_MAX_FORWARD_DEPTH);
#endif
}

/**
 * @brief 按需加载转发目标 DLL（兼容未加载 DLL 与 API Set 虚拟模块）
 */
static HMODULE LoadForwardedDll(PCWSTR dllNameW, USHORT charLen) {
    pfnLdrLoadDll ldrLoadDll = GetLdrLoadDll();
    if (!ldrLoadDll || !dllNameW || charLen == 0) {
        return NULL;
    }

    UNICODE_STRING dllUnicode = {
        (USHORT)(charLen * sizeof(WCHAR)),
        (USHORT)((charLen + 1) * sizeof(WCHAR)),
        (PWSTR)dllNameW
    };

    HMODULE targetDll = NULL;
    if (NT_SUCCESS(ldrLoadDll(NULL, NULL, &dllUnicode, (PVOID*)&targetDll))) {
        return targetDll;
    }

    return NULL;
}

/**
 * @brief 解析 "#<Ordinal>" 中的十进制序号
 */
static bool ParseOrdinalStr(PCSTR str, PULONG ordinal) {
    if (!str || str[0] == '\0' || !ordinal) {
        return false;
    }

    ULONG val = 0;
    for (DWORD i = 0; str[i] != '\0'; i++) {
        CHAR ch = str[i];
        if (ch < '0' || ch > '9') {
            return false;
        }

        val = val * 10 + (ULONG)(ch - '0');
        if (val > 0xFFFF) {
            return false;
        }
    }

    if (val == 0) {
        return false;
    }

    *ordinal = val;
    return true;
}

/**
 * @brief 解析 EAT 中的导出转发字符串（支持链式转发、API Set 与序号转发）
 */
static PVOID ResolveForwarder(PCSTR forwarder, DWORD depth) {
    if (!forwarder || depth >= CHARON_MAX_FORWARD_DEPTH) {
        return NULL;
    }

    /* 转发字符串格式为 "<Module>.<Export>" 或 "<Module>.#<Ordinal>" */
    DWORD dotIdx = 0;
    bool  foundDot = false;
    for (DWORD i = 0; forwarder[i] != '\0'; i++) {
        if (forwarder[i] == '.') {
            dotIdx = i;
            foundDot = true;
        }
    }

    if (!foundDot || dotIdx == 0) {
        return NULL;
    }

    PCSTR target = forwarder + dotIdx + 1;
    if (target[0] == '\0') {
        return NULL;
    }

    /* 若模块名不含扩展名分隔符，按 PE 规则补全 ".dll" */
    bool hasModuleExt = false;
    for (DWORD i = 0; i < dotIdx; i++) {
        if (forwarder[i] == '.') {
            hasModuleExt = true;
            break;
        }
    }

    SIZE_T extraLen = hasModuleExt ? 0 : 4;
    if ((SIZE_T)dotIdx + extraLen + 1 > CHARON_MAX_DLL_NAME) {
        return NULL;
    }

    CHAR  dllName[CHARON_MAX_DLL_NAME];
    WCHAR dllNameW[CHARON_MAX_DLL_NAME];
    for (DWORD i = 0; i < dotIdx; i++) {
        dllName[i] = forwarder[i];
        dllNameW[i] = (WCHAR)(BYTE)forwarder[i];
    }

    DWORD totalLen = dotIdx;
    if (!hasModuleExt) {
        static const CHAR dllExt[4] = { '.', 'd', 'l', 'l' };
        for (DWORD i = 0; i < 4; i++) {
            dllName[totalLen + i] = dllExt[i];
            dllNameW[totalLen + i] = (WCHAR)dllExt[i];
        }
        totalLen += 4;
    }
    dllName[totalLen] = '\0';
    dllNameW[totalLen] = L'\0';

    HMODULE targetDll = GetDLLBaseAddrByName(dllName);
    if (!targetDll) {
        targetDll = LoadForwardedDll(dllNameW, (USHORT)totalLen);
    }
    if (!targetDll) {
        return NULL;
    }

    if (target[0] == '#') {
        ULONG ordinal = 0;
        if (!ParseOrdinalStr(target + 1, &ordinal)) {
            return NULL;
        }
        return GetFuncAddrByOrdinalImpl(targetDll, ordinal, depth + 1);
    }

    return GetFuncAddrByNameImpl(targetDll, target, depth + 1);
}

/**
 * @brief 将导出项 RVA 解析为最终函数地址（若落在 EAT 区间内则处理导出转发）
 */
static PVOID ResolveExportRva(const EAT_INFO* eat, DWORD funcRva, DWORD depth) {
    if (!funcRva) {
        return NULL;
    }

    if (eat->EatRva <= funcRva && funcRva < eat->EatRva + eat->EatSize) {
        return ResolveForwarder((PCSTR)(eat->Base + funcRva), depth);
    }

    return eat->Base + funcRva;
}

static PVOID GetFuncAddrByNameImpl(HMODULE dll, PCSTR funcname, DWORD depth) {
    EAT_INFO eat;
    if (!funcname || !GetEatInfo(dll, &eat)) {
        return NULL;
    }

    if (!eat.NumberOfNames || !eat.AddressOfNames || !eat.AddressOfNameOrdinals) {
        return NULL;
    }

    for (DWORD i = 0; i < eat.NumberOfNames; i++) {
        if (CmpStrsIgnCase(funcname, (PCSTR)(eat.AddressOfNames[i] + eat.Base))) {
            WORD ordIdx = eat.AddressOfNameOrdinals[i];
            if (ordIdx >= eat.NumberOfFunctions) {
                return NULL;
            }
            return ResolveExportRva(&eat, eat.AddressOfFunctions[ordIdx], depth);
        }
    }

    return NULL;
}

static PVOID GetFuncAddrByOrdinalImpl(HMODULE dll, ULONG ordinal, DWORD depth) {
    EAT_INFO eat;
    if (!GetEatInfo(dll, &eat)) {
        return NULL;
    }

    if (ordinal < eat.OrdinalBase) {
        return NULL;
    }

    DWORD funcIdx = ordinal - eat.OrdinalBase;
    if (funcIdx >= eat.NumberOfFunctions) {
        return NULL;
    }

    return ResolveExportRva(&eat, eat.AddressOfFunctions[funcIdx], depth);
}

/**
 * @brief 提取 PE 映像基址、节区数量及节表起始地址
 */
static bool GetSectionsTable(PVOID img, PBYTE* baseOut, WORD* countOut, PBYTE* tableOut) {
    if (!img || !baseOut || !countOut || !tableOut) {
        return false;
    }

    PBYTE base = (PBYTE)img;
    if (*(PWORD)base != 0x5A4D) {
        return false;
    }

    PBYTE ntHeader = *(PDWORD)(base + 0x3C) + base;
    if (*(PDWORD)ntHeader != 0x00004550) {
        return false;
    }

    *baseOut = base;
    *countOut = *(PWORD)(ntHeader + 6);
    *tableOut = *(PWORD)(ntHeader + 4 + 0x10) + 4 + 20 + ntHeader;
    return true;
}

/**
 * @brief 获取 PE 映像中指定名称节区的内存地址与大小
 *
 * @param[in]   img   PE 映像基址
 * @param[in]   name  节区名称（如 ".text"）
 * @param[out]  sec   接收节区信息的输出结构体指针
 *
 * @return bool  找到并写入 sec 返回 true，否则返回 false
 */
bool GetSectionAddrByName(PVOID img, PCSTR name, SectionInfo* sec) {
    PBYTE base = NULL;
    WORD  numberOfSections = 0;
    PBYTE sectionsTable = NULL;
    if (!name || !sec || !GetSectionsTable(img, &base, &numberOfSections, &sectionsTable)) {
        return false;
    }

    for (WORD i = 0; i < numberOfSections; i++) {
        /* 通过比对 SectionsTable 每项的 SectionName 字段定位目标节区 */
        if (CmpStrsIgnCase(name, (PCSTR)(sectionsTable + i * 0x28))) {
            sec->addr = *(PDWORD)(sectionsTable + 0x28 * i + 0xC) + base;
            sec->size = *(PDWORD)(sectionsTable + 0x28 * i + 0x8);
            return true;
        }
    }

    return false;
}

/**
 * @brief 通过节区名称哈希获取 PE 映像中指定节区的内存地址与大小
 *
 * @param[in]   img   PE 映像基址
 * @param[in]   hash  由 Hash 计算的节区名称哈希值（忽略 ASCII 大小写）
 * @param[out]  sec   接收节区信息的输出结构体指针
 *
 * @return bool  找到并写入 sec 返回 true，否则返回 false
 */
bool GetSectionAddrByHash(PVOID img, DWORD64 hash, SectionInfo* sec) {
    PBYTE base = NULL;
    WORD  numberOfSections = 0;
    PBYTE sectionsTable = NULL;
    if (!sec || !GetSectionsTable(img, &base, &numberOfSections, &sectionsTable)) {
        return false;
    }

    for (WORD i = 0; i < numberOfSections; i++) {
        if (hash == HashIgnCaseN((PCSTR)(sectionsTable + i * 0x28), 8)) {
            sec->addr = *(PDWORD)(sectionsTable + 0x28 * i + 0xC) + base;
            sec->size = *(PDWORD)(sectionsTable + 0x28 * i + 0x8);
            return true;
        }
    }

    return false;
}

/**
 * @brief 初始化 PEB、Ldr、InLoadOrderModuleList 及主映像全局信息
 */
VOID PLIInit(VOID) {
    PEBAddress = (PBYTE)__readgsqword(0x60);
    LdrAddress = *(PBYTE*)(PEBAddress + 0x18);
    InLoadOrderListHead = LdrAddress + 0x10;

    ImageAddress = *(PVOID*)(PEBAddress + 0x10);
    PBYTE NtHeader = *(PDWORD)((PBYTE)ImageAddress + 0x3C) + (PBYTE)ImageAddress;
    ImageSize = *(PDWORD)(NtHeader + 0x50);

#if CHARON_USE_HASH_SECTION
    GetSectionAddrByHash(ImageAddress, CHARON_HASH_SEC_TEXT, &Text);
#else
    GetSectionAddrByName(ImageAddress, ".text", &Text);
#endif
}

/**
 * @brief 通过动态链接库（DLL）的名称来获取在内存中的基地址
 *
 * @details 不断比对 InLoadOrderModuleList 中每一项的 BaseDllName 的值
 *
 * @param[in]  dllname  动态链接库的名称
 *
 * @return HMODULE  成功返回动态链接库基址，失败返回 NULL
 */
HMODULE GetDLLBaseAddrByName(PCSTR dllname) {
    if (!dllname || !InLoadOrderListHead) {
        return NULL;
    }

    for (PBYTE entry = *(PBYTE*)InLoadOrderListHead;
         entry != InLoadOrderListHead;
         entry = *(PBYTE*)entry) {
        PCWSTR baseName = *(PCWSTR*)(entry + 0x60);
        if (baseName && CmpStrAndUniIgnCase(dllname, baseName)) {
            return *(HMODULE*)(entry + 0x30);
        }
    }

    return NULL;
}

/**
 * @brief 通过动态链接库（DLL）名称的哈希值来获取在内存中的基地址
 *
 * @param[in]  hash  动态链接库名称的哈希值
 *
 * @return HMODULE  成功返回动态链接库基址，失败返回 NULL
 */
HMODULE GetDLLBaseAddrByHash(DWORD64 hash) {
    if (!InLoadOrderListHead) {
        return NULL;
    }

    for (PBYTE entry = *(PBYTE*)InLoadOrderListHead;
         entry != InLoadOrderListHead;
         entry = *(PBYTE*)entry) {
        PCWSTR baseName = *(PCWSTR*)(entry + 0x60);
        if (baseName && hash == HashUni(baseName)) {
            return *(HMODULE*)(entry + 0x30);
        }
    }

    return NULL;
}

/**
 * @brief 根据函数名称从动态链接库中获取函数地址
 *
 * @details 解析动态链接库的导出地址表，比对导出的函数名
 *
 * @param[in]  dll       动态链接库基址
 * @param[in]  funcname  函数名称
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByName(HMODULE dll, PCSTR funcname) {
    return GetFuncAddrByNameImpl(dll, funcname, 0);
}

static PVOID GetFuncAddrByHashImpl(HMODULE dll, DWORD64 hash, DWORD depth) {
    EAT_INFO eat;
    if (!GetEatInfo(dll, &eat)) {
        return NULL;
    }

    if (!eat.NumberOfNames || !eat.AddressOfNames || !eat.AddressOfNameOrdinals) {
        return NULL;
    }

    for (DWORD i = 0; i < eat.NumberOfNames; i++) {
        if (hash == Hash((PCSTR)(eat.AddressOfNames[i] + eat.Base))) {
            WORD ordIdx = eat.AddressOfNameOrdinals[i];
            if (ordIdx >= eat.NumberOfFunctions) {
                return NULL;
            }
            return ResolveExportRva(&eat, eat.AddressOfFunctions[ordIdx], depth);
        }
    }

    return NULL;
}

/**
 * @brief 根据函数名称的哈希值从动态链接库中获取函数地址
 *
 * @param[in]  dll   动态链接库基址
 * @param[in]  hash  函数名称的哈希值
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByHash(HMODULE dll, DWORD64 hash) {
    return GetFuncAddrByHashImpl(dll, hash, 0);
}

/**
 * @brief 根据导出函数的序号从动态链接库中获取函数地址
 *
 * @param[in]  dll      动态链接库基址
 * @param[in]  ordinal  导出函数的序号（基于 EAT Ordinal Base）
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByOrdinal(HMODULE dll, ULONG ordinal) {
    return GetFuncAddrByOrdinalImpl(dll, ordinal, 0);
}
