#include "PEBWalk.h"
#include "Globals.h"
#include "NativeUtils.h"
#include <generated/BuildConfig.h>
#if CHARON_USE_HASH_API || CHARON_USE_HASH_MODULE || CHARON_USE_HASH_SECTION
#include <generated/ApiHashes.h>
#endif

#define CHARON_MAX_FORWARD_DEPTH 16
#define CHARON_MAX_DLL_NAME      260

static PBYTE g_PEBAddress = NULL;
static PBYTE g_LdrAddress = NULL;
static PLIST_ENTRY g_InLoadOrderListHead = NULL;

static PVOID GetFuncAddrByNameImpl(HMODULE dll, PCSTR funcname, DWORD depth);
static PVOID GetFuncAddrByHashImpl(HMODULE dll, DWORD64 hash, DWORD depth);
static PVOID GetFuncAddrByOrdinalImpl(HMODULE dll, ULONG ordinal, DWORD depth);

/** @brief 校验 RVA 区间 [rva, rva + size) 是否安全落在 [0, imageSize] 内（防整数溢出） */
static bool IsRvaRangeInImage(DWORD imageSize, DWORD rva, SIZE_T size) {
    return rva <= imageSize && size <= (SIZE_T)(imageSize - rva);
}

/** @brief 校验以 '\0' 结尾的字符串在给定上界内完整结束（防越界读） */
static bool IsBoundedCStrValid(PBYTE base, DWORD limitSize, DWORD rva) {
    if (!base || rva >= limitSize) {
        return false;
    }
    for (DWORD off = rva; off < limitSize; off++) {
        if (base[off] == '\0') {
            return true;
        }
    }
    return false;
}

bool GetPeNtHeaders64(PVOID img, PIMAGE_NT_HEADERS64* outNt, DWORD* outImageSize) {
    if (!img || !outNt || !outImageSize) {
        return false;
    }

    PBYTE             base = (PBYTE)img;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    if (dos->e_lfanew < sizeof(IMAGE_DOS_HEADER) || dos->e_lfanew > 0x10000000U) {
        return false;
    }

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    if (nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    if (!IsRvaRangeInImage(imageSize, dos->e_lfanew, sizeof(IMAGE_NT_HEADERS64))) {
        return false;
    }

    *outNt = nt;
    *outImageSize = imageSize;
    return true;
}

bool GetEatInfo(HMODULE dll, EAT_INFO* eat) {
    if (!dll || !eat) {
        return false;
    }

    PIMAGE_NT_HEADERS64 nt = NULL;
    DWORD               imageSize = 0;
    if (!GetPeNtHeaders64(dll, &nt, &imageSize)) {
        return false;
    }

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        return false;
    }

    DWORD eatRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD eatSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!eatRva || eatSize < sizeof(IMAGE_EXPORT_DIRECTORY) || !IsRvaRangeInImage(imageSize, eatRva, eatSize)) {
        return false;
    }

    PBYTE                   base = (PBYTE)dll;
    PIMAGE_EXPORT_DIRECTORY dir = (PIMAGE_EXPORT_DIRECTORY)(base + eatRva);
    if (!dir->NumberOfFunctions || !dir->AddressOfFunctions) {
        return false;
    }
    if (!IsRvaRangeInImage(imageSize, dir->AddressOfFunctions, (SIZE_T)dir->NumberOfFunctions * sizeof(DWORD))) {
        return false;
    }

    PDWORD addrNames = NULL;
    PWORD  addrOrds = NULL;
    if (dir->NumberOfNames > 0) {
        if (!dir->AddressOfNames || !dir->AddressOfNameOrdinals) {
            return false;
        }
        if (!IsRvaRangeInImage(imageSize, dir->AddressOfNames, (SIZE_T)dir->NumberOfNames * sizeof(DWORD)) ||
            !IsRvaRangeInImage(imageSize, dir->AddressOfNameOrdinals, (SIZE_T)dir->NumberOfNames * sizeof(WORD))) {
            return false;
        }
        addrNames = (PDWORD)(base + dir->AddressOfNames);
        addrOrds = (PWORD)(base + dir->AddressOfNameOrdinals);
    }

    eat->Base = base;
    eat->ImageSize = imageSize;
    eat->EatRva = eatRva;
    eat->EatSize = eatSize;
    eat->OrdinalBase = dir->Base;
    eat->NumberOfFunctions = dir->NumberOfFunctions;
    eat->NumberOfNames = dir->NumberOfNames;
    eat->AddressOfFunctions = (PDWORD)(base + dir->AddressOfFunctions);
    eat->AddressOfNames = addrNames;
    eat->AddressOfNameOrdinals = addrOrds;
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
    if (!funcRva || funcRva >= eat->ImageSize) {
        return NULL;
    }

    if (eat->EatRva <= funcRva && funcRva < eat->EatRva + eat->EatSize) {
        if (!IsBoundedCStrValid(eat->Base, eat->EatRva + eat->EatSize, funcRva)) {
            return NULL;
        }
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
        DWORD nameRva = eat.AddressOfNames[i];
        if (!IsBoundedCStrValid(eat.Base, eat.ImageSize, nameRva)) {
            continue;
        }
        if (CmpStrs(funcname, (PCSTR)(eat.Base + nameRva))) {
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
 * @brief 提取 PE32+ 映像基址、节区数量、节表起始地址及映像大小（含边界校验）
 */
static bool GetSectionsTable(
    PVOID                 img,
    PBYTE*                baseOut,
    WORD*                 countOut,
    PIMAGE_SECTION_HEADER* tableOut,
    DWORD*                imageSizeOut) {
    if (!img || !baseOut || !countOut || !tableOut || !imageSizeOut) {
        return false;
    }

    PIMAGE_NT_HEADERS64 nt = NULL;
    DWORD               imageSize = 0;
    if (!GetPeNtHeaders64(img, &nt, &imageSize)) {
        return false;
    }

    PBYTE                 base = (PBYTE)img;
    WORD                  numSections = nt->FileHeader.NumberOfSections;
    PIMAGE_SECTION_HEADER table = (PIMAGE_SECTION_HEADER)(
        (PBYTE)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    DWORD tableOffset = (DWORD)((PBYTE)table - base);
    if (!IsRvaRangeInImage(imageSize, tableOffset, (SIZE_T)numSections * sizeof(IMAGE_SECTION_HEADER))) {
        return false;
    }

    *baseOut = base;
    *countOut = numSections;
    *tableOut = table;
    *imageSizeOut = imageSize;
    return true;
}

bool GetSectionAddrByName(PVOID img, PCSTR name, SectionInfo* sec) {
    PBYTE                 base = NULL;
    WORD                  numberOfSections = 0;
    PIMAGE_SECTION_HEADER sectionsTable = NULL;
    DWORD                 imageSize = 0;
    if (!name || !sec || !GetSectionsTable(img, &base, &numberOfSections, &sectionsTable, &imageSize)) {
        return false;
    }

    for (WORD i = 0; i < numberOfSections; i++) {
        PIMAGE_SECTION_HEADER sh = &sectionsTable[i];
        if (CmpStrToFixedIgnCase(name, (PCSTR)sh->Name, IMAGE_SIZEOF_SHORT_NAME)) {
            if (!IsRvaRangeInImage(imageSize, sh->VirtualAddress, sh->Misc.VirtualSize)) {
                return false;
            }
            sec->addr = base + sh->VirtualAddress;
            sec->size = sh->Misc.VirtualSize;
            return true;
        }
    }

    return false;
}

bool GetSectionAddrByHash(PVOID img, DWORD64 hash, SectionInfo* sec) {
    PBYTE                 base = NULL;
    WORD                  numberOfSections = 0;
    PIMAGE_SECTION_HEADER sectionsTable = NULL;
    DWORD                 imageSize = 0;
    if (!sec || !GetSectionsTable(img, &base, &numberOfSections, &sectionsTable, &imageSize)) {
        return false;
    }

    for (WORD i = 0; i < numberOfSections; i++) {
        PIMAGE_SECTION_HEADER sh = &sectionsTable[i];
        if (hash == HashIgnCaseN((PCSTR)sh->Name, IMAGE_SIZEOF_SHORT_NAME)) {
            if (!IsRvaRangeInImage(imageSize, sh->VirtualAddress, sh->Misc.VirtualSize)) {
                return false;
            }
            sec->addr = base + sh->VirtualAddress;
            sec->size = sh->Misc.VirtualSize;
            return true;
        }
    }

    return false;
}

/**
 * @brief 初始化 PEB、Ldr、InLoadOrderModuleList 及主映像全局信息
 */
VOID PLIInit(VOID) {
    PPEB peb = (PPEB)__readgsqword(0x60);
    g_PEBAddress = (PBYTE)peb;
    g_LdrAddress = (PBYTE)peb->Ldr;
    g_InLoadOrderListHead = &peb->Ldr->InLoadOrderModuleList;

    ImageAddress = peb->ImageBaseAddress;
    PIMAGE_NT_HEADERS64 nt = NULL;
    DWORD               imgSize = 0;
    if (GetPeNtHeaders64(ImageAddress, &nt, &imgSize)) {
        ImageSize = imgSize;
    }

#if CHARON_USE_HASH_SECTION
    GetSectionAddrByHash(ImageAddress, CHARON_HASH_SEC_TEXT, &Text);
#else
    GetSectionAddrByName(ImageAddress, ".text", &Text);
#endif
}

HMODULE GetDLLBaseAddrByName(PCSTR dllname) {
    if (!dllname || !g_InLoadOrderListHead) {
        return NULL;
    }

    for (PLIST_ENTRY link = g_InLoadOrderListHead->Flink;
         link != g_InLoadOrderListHead;
         link = link->Flink) {
        PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)link;
        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0) {
            SIZE_T charLen = entry->BaseDllName.Length / sizeof(WCHAR);
            if (CmpStrAndUniIgnCaseN(dllname, entry->BaseDllName.Buffer, charLen)) {
                return (HMODULE)entry->DllBase;
            }
        }
    }

    return NULL;
}

HMODULE GetDLLBaseAddrByHash(DWORD64 hash) {
    if (!g_InLoadOrderListHead) {
        return NULL;
    }

    for (PLIST_ENTRY link = g_InLoadOrderListHead->Flink;
         link != g_InLoadOrderListHead;
         link = link->Flink) {
        PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)link;
        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0) {
            SIZE_T charLen = entry->BaseDllName.Length / sizeof(WCHAR);
            if (hash == HashUniLen(entry->BaseDllName.Buffer, charLen)) {
                return (HMODULE)entry->DllBase;
            }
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
        DWORD nameRva = eat.AddressOfNames[i];
        if (!IsBoundedCStrValid(eat.Base, eat.ImageSize, nameRva)) {
            continue;
        }
        if (hash == Hash((PCSTR)(eat.Base + nameRva))) {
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
